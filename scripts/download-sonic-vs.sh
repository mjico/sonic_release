#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Use the same lab.env loader, HTTPS policy and atomic cache update as the UI.
exec python3 -B "$SCRIPT_DIR/component_image.py" "$@"
