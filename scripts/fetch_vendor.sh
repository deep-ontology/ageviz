#!/usr/bin/env bash
# Refresh the vendored vis-network bundle (pinned version, no CDN at runtime).
set -euo pipefail
VER="9.1.2"
curl -fsSL "https://cdn.jsdelivr.net/npm/vis-network@${VER}/standalone/umd/vis-network.min.js" \
  -o "$(dirname "$0")/../vendor/vis-network.min.js"
echo "vis-network ${VER} -> vendor/vis-network.min.js"
