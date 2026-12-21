#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT_DIR/dist/app-state-syncd-linux-amd64}"
VERSION="${VERSION:-$(git -C "$ROOT_DIR" describe --tags --always --dirty 2>/dev/null || echo dev)}"

mkdir -p "$(dirname "$OUT")"
cd "$ROOT_DIR"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
  -trimpath \
  -ldflags="-s -w -X main.version=$VERSION" \
  -o "$OUT" \
  ./cmd/app-state-syncd

echo "Built $OUT ($VERSION)"
ls -lh "$OUT"
