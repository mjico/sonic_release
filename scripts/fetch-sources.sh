#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
cd "$(dirname "$0")/.."

# Stage beside the destination. Never reset a user's existing checkout.
tmp=''
trap 'if [[ -n "$tmp" ]]; then rm -rf -- "$tmp"; fi' EXIT
fetch() {
  local path=$1 repo=$2 rev=$3
  shift 3
  if [[ -e "$path" ]]; then
    if [[ ! -d "$path/.git" ]] || [[ "$(git -C "$path" rev-parse HEAD)" != "$rev" ]]; then
      echo "已有目录与所需版本不符，保留原文件：$path（需要 $rev）" >&2
      exit 1
    fi
    return
  fi
  mkdir -p "$(dirname "$path")"
  tmp=$(mktemp -d "${path}.tmp.XXXXXX")
  git init -q "$tmp"
  git -C "$tmp" remote add origin "https://github.com/$repo.git"
  if (( $# )); then
    git -C "$tmp" sparse-checkout set --cone "$@"
    git -C "$tmp" fetch --depth 1 --filter=blob:none origin "$rev"
  else
    git -C "$tmp" fetch --depth 1 origin "$rev"
  fi
  git -C "$tmp" checkout -q --detach "$rev"
  mv -T "$tmp" "$path"
  tmp=''
}

case "${1:-}" in
  host)
    fetch src/libteam jpirko/libteam 36282dd3d685402fa179e2da4bef7d0c46ee3f9f
    ;;
  iccpd|sdk)
    fetch ref-src/sonic-buildimage sonic-net/sonic-buildimage 58b893e941f0dd37f7f1a232b26f9f3d35aead1d src/iccpd src/libteam
    test -f ref-src/sonic-buildimage/src/iccpd/configure.ac
    if [[ $1 == sdk ]]; then
      test -s ref-src/sonic-buildimage/src/libteam/patch/series
      fetch src/sonic-swss sonic-net/sonic-swss b2dbefc33fb6d53cf7fab3b6aa7a483446f1c4bd
      fetch src/sonic-sairedis sonic-net/sonic-sairedis 3e6c8a1620abd76a32f475da50761ceca02719d1
      fetch ref-src/sonic-swss-common-vs sonic-net/sonic-swss-common 88889bcb051e1e03567b46d09bdaadefb72d11d1
    fi
    ;;
  *) echo "Usage: bash scripts/fetch-sources.sh host|iccpd|sdk" >&2; exit 2 ;;
esac
