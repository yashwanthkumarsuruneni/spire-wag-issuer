#!/usr/bin/env bash
# Builds the Linux binaries and downloads a checksum-verified SPIRE release into e2e/bin.
# Run from the repo root: ./e2e/setup.sh
set -euo pipefail
SPIRE_VERSION=1.16.0
ARCH=$(go env GOARCH)   # arm64 on Apple Silicon, amd64 on Intel; Docker runs the same arch
case "$ARCH" in arm64|amd64) ;; *) echo "unsupported arch: $ARCH" >&2; exit 1;; esac

mkdir -p e2e/bin
for p in . ./e2e/mockas ./e2e/mockmcp ./e2e/agentclient; do
  n=$(basename "$p"); [ "$p" = . ] && n=issuer
  echo "building $n (linux/$ARCH)"
  GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go build -o "e2e/bin/$n" "$p"
done

tarball="spire-${SPIRE_VERSION}-linux-${ARCH}-musl.tar.gz"
base="https://github.com/spiffe/spire/releases/download/v${SPIRE_VERSION}"
echo "downloading $tarball"
(cd e2e/bin &&
  curl -fsSLO "$base/$tarball" &&
  curl -fsSLO "$base/${tarball%.tar.gz}_sha256sum.txt" &&
  { shasum -a 256 -c "${tarball%.tar.gz}_sha256sum.txt" 2>/dev/null || sha256sum -c "${tarball%.tar.gz}_sha256sum.txt"; } &&
  mv "$tarball" spire.tar.gz)
echo "ready: docker run --rm -v \"\$PWD\":/work:ro debian:bookworm-slim /work/e2e/run.sh"
