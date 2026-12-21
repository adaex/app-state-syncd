package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const (
	DefaultListen          = "0.0.0.0:13346"
	DefaultMaxBodyBytes    = 4 * 1024 * 1024 // 4 MiB
	DefaultMaxSnapshots    = 20
	DefaultMaxLogEvents    = 10_000
	DefaultAuthFailLimit   = 30
	DefaultAuthFailWindowS = 300
)

var validNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type Config struct {
	Listen          string                     `json:"listen"`
	DataDir         string                     `json:"data_dir"`
	TLS             TLSConfig                  `json:"tls"`
	AuthFailLimit   int                        `json:"auth_fail_limit,omitempty"`
	AuthFailWindowS int                        `json:"auth_fail_window_sec,omitempty"`
	Namespaces      map[string]NamespaceConfig `json:"namespaces"`
	Proxies         map[string]ProxyConfig     `json:"proxies,omitempty"`
}

type TLSConfig struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

type NamespaceConfig struct {
	Tokens       []string `json:"tokens"`
	MaxBodyBytes int64    `json:"max_body_bytes,omitempty"`
	MaxSnapshots int      `json:"max_snapshots,omitempty"`
	MaxLogEvents int      `json:"max_log_events,omitempty"`
	AllowKV      *bool    `json:"allow_kv,omitempty"`
	AllowLog     *bool    `json:"allow_log,omitempty"`
}

type ProxyConfig struct {
	Upstream         string   `json:"upstream"`
	Tokens           []string `json:"tokens"`
	StripPrefix      *bool    `json:"strip_prefix,omitempty"`
	PassThroughToken bool     `json:"pass_through_token,omitempty"`
}

func (n NamespaceConfig) KVEnabled() bool {
	if n.AllowKV == nil {
		return true
	}
	return *n.AllowKV
}

func (n NamespaceConfig) LogEnabled() bool {
	if n.AllowLog == nil {
		return true
	}
	return *n.AllowLog
}

func (p ProxyConfig) ShouldStripPrefix() bool {
	if p.StripPrefix == nil {
		return true
	}
	return *p.StripPrefix
}

func IsValidIdentifier(s string) bool {
	if !validNameRe.MatchString(s) {
		return false
	}
	return s != "." && s != ".." && !strings.Contains(s, "..")
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &cfg, nil
}

func (c *Config) NormalizeAndValidate() error {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = DefaultListen
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("data_dir is required")
	}
	if strings.TrimSpace(c.TLS.CertFile) == "" || strings.TrimSpace(c.TLS.KeyFile) == "" {
		return errors.New("tls.cert_file and tls.key_file are required")
	}
	if c.AuthFailLimit <= 0 {
		c.AuthFailLimit = DefaultAuthFailLimit
	}
	if c.AuthFailWindowS <= 0 {
		c.AuthFailWindowS = DefaultAuthFailWindowS
	}
	if len(c.Namespaces) == 0 && len(c.Proxies) == 0 {
		return errors.New("at least one namespace or proxy must be configured")
	}

	normalizedNS := make(map[string]NamespaceConfig, len(c.Namespaces))
	for name, ns := range c.Namespaces {
		if !IsValidIdentifier(name) {
			return fmt.Errorf("invalid namespace name %q", name)
		}
		cleanTokens, err := validateTokens(ns.Tokens, fmt.Sprintf("namespace %q", name))
		if err != nil {
			return err
		}
		ns.Tokens = cleanTokens
		if ns.MaxBodyBytes <= 0 {
			ns.MaxBodyBytes = DefaultMaxBodyBytes
		}
		if ns.MaxSnapshots < 0 {
			ns.MaxSnapshots = 0
		} else if ns.MaxSnapshots == 0 {
			ns.MaxSnapshots = DefaultMaxSnapshots
		}
		if ns.MaxLogEvents <= 0 {
			ns.MaxLogEvents = DefaultMaxLogEvents
		}
		normalizedNS[name] = ns
	}
	c.Namespaces = normalizedNS

	if len(c.Proxies) > 0 {
		normalizedProxies := make(map[string]ProxyConfig, len(c.Proxies))
		for name, p := range c.Proxies {
			if !IsValidIdentifier(name) {
				return fmt.Errorf("invalid proxy name %q", name)
			}
			u, err := url.Parse(strings.TrimSpace(p.Upstream))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("proxy %q has invalid upstream %q", name, p.Upstream)
			}
			host := u.Hostname()
			if host != "127.0.0.1" && host != "::1" && host != "localhost" {
				return fmt.Errorf("proxy %q upstream must target loopback (got %q)", name, host)
			}
			cleanTokens, err := validateTokens(p.Tokens, fmt.Sprintf("proxy %q", name))
			if err != nil {
				return err
			}
			p.Upstream = u.String()
			p.Tokens = cleanTokens
			normalizedProxies[name] = p
		}
		c.Proxies = normalizedProxies
	}

	return nil
}

func validateTokens(tokens []string, scope string) ([]string, error) {
	if len(tokens) == 0 {
		return nil, fmt.Errorf("%s must define at least one token", scope)
	}
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		trimmed := strings.TrimSpace(tok)
		if len(trimmed) < 16 {
			return nil, fmt.Errorf("%s token must be at least 16 characters", scope)
		}
		out = append(out, trimmed)
	}
	return out, nil
}
