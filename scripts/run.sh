#!/usr/bin/env bash
# NetPulse (IPvN7 v2) - Lanzador multiplataforma POSIX (Linux / macOS / BSD)
set -euo pipefail

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." >/dev/null 2>&1 && pwd )"
BIN="$DIR/dist/netpulse"

if [ -x "$BIN" ]; then
    exec "$BIN" "$@"
fi

if command -v go >/dev/null 2>&1; then
    cd "$DIR"
    if [ "$#" -eq 0 ]; then
        exec go run ./cmd/netpulse serve
    fi
    exec go run ./cmd/netpulse "$@"
fi

echo "[ERROR] No se encontro $BIN ni el compilador Go en PATH." >&2
exit 1
