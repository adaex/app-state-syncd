package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/adaex/app-state-syncd/internal/config"
	"github.com/adaex/app-state-syncd/internal/server"
	"github.com/adaex/app-state-syncd/internal/tlsutil"
)

var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "app-state-syncd serve: %v\n", err)
			os.Exit(1)
		}
	case "init-tls":
		if err := runInitTLS(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "app-state-syncd init-tls: %v\n", err)
			os.Exit(1)
		}
	case "fingerprint":
		if err := runFingerprint(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "app-state-syncd fingerprint: %v\n", err)
			os.Exit(1)
		}
	case "gen-token":
		if err := runGenToken(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "app-state-syncd gen-token: %v\n", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Println(version)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `app-state-syncd %s — lightweight multi-app HTTPS state synchronization daemon

Usage:
  app-state-syncd serve --config <path>
  app-state-syncd init-tls --cert <path> --key <path> [--hosts 127.0.0.1] [--days 3650]
  app-state-syncd fingerprint --cert <path>
  app-state-syncd gen-token [--bytes 32]
  app-state-syncd version
`, version)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "/etc/app-state-syncd/config.json", "path to JSON config file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := log.New(os.Stdout, "[app-state-syncd] ", log.LstdFlags|log.LUTC)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("ensure data_dir: %w", err)
	}

	certReloader, err := tlsutil.NewCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	if err != nil {
		return err
	}
	fp, _ := tlsutil.FingerprintFile(cfg.TLS.CertFile)

	handler := server.New(cfg, logger)

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: certReloader.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		ErrorLog:          log.New(os.Stderr, "[app-state-syncd/tls] ", log.LstdFlags|log.LUTC),
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Printf("listening https://%s (tokens=%d namespaces=%d proxies=%d cert_sha256=%s)",
			cfg.Listen, len(cfg.Tokens), len(cfg.Namespaces), len(cfg.Proxies), fp)
		if err := httpSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	for {
		select {
		case err := <-errCh:
			return err
		case sig := <-sigCh:
			if sig == syscall.SIGHUP {
				nextCfg, err := config.Load(*cfgPath)
				if err != nil {
					logger.Printf("reload failed (config): %v", err)
					continue
				}
				if err := os.MkdirAll(nextCfg.DataDir, 0o700); err != nil {
					logger.Printf("reload failed (data_dir): %v", err)
					continue
				}
				if err := certReloader.Reload(nextCfg.TLS.CertFile, nextCfg.TLS.KeyFile); err != nil {
					logger.Printf("reload failed (tls): %v", err)
					continue
				}
				if nextCfg.Listen != cfg.Listen {
					logger.Printf("warning: listen address change (%s -> %s) requires restart", cfg.Listen, nextCfg.Listen)
				}
				handler.Reload(nextCfg)
				nextFP, _ := tlsutil.FingerprintFile(nextCfg.TLS.CertFile)
				logger.Printf("reloaded config & tls (tokens=%d namespaces=%d proxies=%d cert_sha256=%s)",
					len(nextCfg.Tokens), len(nextCfg.Namespaces), len(nextCfg.Proxies), nextFP)
				continue
			}
			logger.Printf("received %s, shutting down...", sig)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := httpSrv.Shutdown(ctx)
			cancel()
			return err
		}
	}
}

func runInitTLS(args []string) error {
	fs := flag.NewFlagSet("init-tls", flag.ContinueOnError)
	certPath := fs.String("cert", "", "output certificate PEM path")
	keyPath := fs.String("key", "", "output private key PEM path")
	hostsRaw := fs.String("hosts", "127.0.0.1", "comma-separated IP addresses or DNS names for SAN")
	days := fs.Int("days", 3650, "certificate validity in days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*certPath) == "" || strings.TrimSpace(*keyPath) == "" {
		return errors.New("--cert and --key are required")
	}
	hosts := strings.Split(*hostsRaw, ",")
	fp, err := tlsutil.GenerateSelfSignedCert(*certPath, *keyPath, hosts, *days)
	if err != nil {
		return err
	}
	fmt.Printf("cert=%s\nkey=%s\nsha256=%s\n", *certPath, *keyPath, fp)
	return nil
}

func runFingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	certPath := fs.String("cert", "", "certificate PEM path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*certPath) == "" {
		return errors.New("--cert is required")
	}
	fp, err := tlsutil.FingerprintFile(*certPath)
	if err != nil {
		return err
	}
	fmt.Println(fp)
	return nil
}

func runGenToken(args []string) error {
	fs := flag.NewFlagSet("gen-token", flag.ContinueOnError)
	numBytes := fs.Int("bytes", 32, "number of random bytes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *numBytes < 16 || *numBytes > 128 {
		return errors.New("--bytes must be between 16 and 128")
	}
	buf := make([]byte, *numBytes)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(buf))
	return nil
}
