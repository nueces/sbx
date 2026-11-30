#!/usr/bin/env bash
set -euo pipefail

: "${GO:=go}"
export GOTOOLCHAIN=local
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) goos=linux; goarch=amd64 ;;
  Darwin/x86_64) goos=darwin; goarch=amd64 ;;
  Darwin/arm64) goos=darwin; goarch=arm64 ;;
  *) echo "unsupported gateway build host: $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac
if ! command -v "$GO" >/dev/null; then
  minimum="$(awk '/^go / {print $2}' "$root/gateway/go.mod")"
  echo "source installation requires Go $minimum or newer; install a GitHub release wheel to use sbx without Go" >&2
  exit 1
fi
out="$root/src/sbx/gateway_runtime"
mkdir -p "$out/bin" "$out/mediator"
worker="$out/bin/sbx-gateway-$goos-$goarch"
temporary="$(mktemp "$out/bin/.worker.XXXXXX")"
trap 'rm -f "$temporary"' EXIT
CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" "$GO" -C "$root/gateway" build \
  -trimpath -buildvcs=false -ldflags='-s -w' -o "$temporary" ./cmd/sbx-gateway
chmod 0555 "$temporary"
mv -f "$temporary" "$worker"
for file in launch.py hardening.py sbx_gateway_mediator.py sbx_gateway_web.py; do
  cp "$root/gateway/mediator/$file" "$out/mediator/$file"
done
