#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

mkdir -p "$SONIC_VS_CACHE_DIR"
OUT_FILE="$SONIC_VS_CACHE_DIR/docker-sonic-vs.gz"
rm -f "$OUT_FILE"
echo "START $(date -Is) -> $OUT_FILE"
curl --http1.1 -L --fail --retry 5 --retry-all-errors --retry-delay 5 -o "$OUT_FILE" "$SONIC_VS_URL"
ls -lh "$OUT_FILE"
file "$OUT_FILE"
echo "DOWNLOAD_OK (加载命令: docker load < $OUT_FILE)"
