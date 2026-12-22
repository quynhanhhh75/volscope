#!/bin/bash
# Build volscope-agent into standalone .exe (Windows) and ELF (Linux).
# Requires Go 1.21+ in PATH. No external modules.
set -e
cd "$(dirname "$0")"
if ! command -v go >/dev/null 2>&1; then
    echo "Go toolchain not installed - get it from https://go.dev/dl/ and retry."
    exit 1
fi
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o volscope-agent.exe volscope-agent.go
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o volscope-agent volscope-agent.go
GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o volscope-agent-arm64 volscope-agent.go
echo "Build xong:"
ls -la volscope-agent*
