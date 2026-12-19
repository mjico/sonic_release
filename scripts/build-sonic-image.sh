#!/bin/bash
# ==============================================================================
# SONiC VS 镜像管理与构建工具
#
# 支持两种镜像构建流水线：
#   1) derive（默认，秒级派生自研镜像）：
#      将已编译就绪的自研组件（iccpd / teamd / mclagsyncd / orchagent）连同版本清单
#      /etc/sonic/workbench-image.json 固化打包为带版本标签的 docker-sonic-vs:<tag> 镜像，
#      与运行时「开发热更注入」严格区分，可直接用于新建 SONiC 节点或实验 C。
#
#   2) upstream（完整上游 sonic-buildimage 构建环境预检与流水线）：
#      在独立 Linux 原生 ext4 目录（默认 /root/sonic-buildimage，避开 /mnt/d NTFS）执行
#      环境预检、非 root 构建账号准备与 make PLATFORM=vs target/docker-sonic-vs.gz。
#
# 用法：
#   sudo bash scripts/build-sonic-image.sh derive --tag wb-dev [--base docker-sonic-vs:latest] [--apps auto|iccpd,mclagsyncd]
#   sudo bash scripts/build-sonic-image.sh upstream --preflight [--dir /root/sonic-buildimage]
#   sudo bash scripts/build-sonic-image.sh upstream --init-env  [--dir /root/sonic-buildimage]
#   sudo bash scripts/build-sonic-image.sh --print-cmd
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

SUBCMD="${1:-derive}"
if [[ "$SUBCMD" == "--print-cmd" || "$SUBCMD" == "--dry-run" ]]; then
  SUBCMD="print-cmd"
elif [[ "$SUBCMD" == "-h" || "$SUBCMD" == "--help" ]]; then
  sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
else
  shift || true
fi

BASE_IMAGE="${MCLAG_VS_IMAGE:-docker-sonic-vs:latest}"
TAG="wb-$(date +%Y%m%d)"
APPS_SPEC="auto"
UPSTREAM_DIR="${SONIC_BUILDIMAGE_DIR:-/root/sonic-buildimage}"
UPSTREAM_ACT="preflight"
PRINT_CMD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag) TAG="${2:-}"; shift 2 ;;
    --base) BASE_IMAGE="${2:-}"; shift 2 ;;
    --apps) APPS_SPEC="${2:-auto}"; shift 2 ;;
    --dir) UPSTREAM_DIR="${2:-/root/sonic-buildimage}"; shift 2 ;;
    --preflight) UPSTREAM_ACT="preflight"; shift ;;
    --init-env) UPSTREAM_ACT="init-env"; shift ;;
    --build-vs) UPSTREAM_ACT="build-vs"; shift ;;
    --print-cmd|--dry-run) PRINT_CMD=1; shift ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

if [[ "$SUBCMD" == "print-cmd" || "$PRINT_CMD" -eq 1 ]]; then
  cat <<EOF
# [流水线 A] 基于已编译组件打包带版本标签的自研镜像 docker-sonic-vs:$TAG
sudo bash $SCRIPT_DIR/build-sonic-image.sh derive --tag $TAG --base $BASE_IMAGE --apps $APPS_SPEC

# [流水线 B-1] 上游 sonic-buildimage 全量构建环境预检 (独立 Linux ext4 目录: $UPSTREAM_DIR)
sudo bash $SCRIPT_DIR/build-sonic-image.sh upstream --preflight --dir $UPSTREAM_DIR

# [流水线 B-2] 初始化 sonicbuilder 构建账号与上游仓库，并执行 VS 平台全量构建
sudo bash $SCRIPT_DIR/build-sonic-image.sh upstream --init-env --dir $UPSTREAM_DIR
su - sonicbuilder -c "cd $UPSTREAM_DIR && make init && make configure PLATFORM=vs && SONIC_BUILD_JOBS=\$(nproc) make target/docker-sonic-vs.gz"
EOF
  exit 0
fi

if [[ "$SUBCMD" == "upstream" ]]; then
  echo "==== [UPSTREAM SONiC-BUILDIMAGE] 模式: $UPSTREAM_ACT (目录: $UPSTREAM_DIR) ===="
  parent_dir="$(dirname "$UPSTREAM_DIR")"
  mkdir -p "$parent_dir"
  fs_type="$(stat -f -c %T "$parent_dir" 2>/dev/null || echo unknown)"
  avail_gb="$(df -BG --output=avail "$parent_dir" | tail -n1 | tr -dc '0-9')"
  mem_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"
  swap_mb="$(awk '/SwapTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"
  cores="$(nproc)"

  echo "  文件系统类型 : $fs_type (要求原生 Linux ext4/xfs/btrfs，禁止 drvfs/9p/ntfs)"
  echo "  可用磁盘空间 : ${avail_gb} GB (完整构建建议 >= 80 GB)"
  echo "  系统内存/交换: ${mem_mb} MB RAM + ${swap_mb} MB Swap (${cores} 核 CPU)"

  if [[ "$fs_type" == "9p" || "$fs_type" == "drvfs" || "$fs_type" == "fuseblk" || "$UPSTREAM_DIR" == /mnt/* ]]; then
    echo "FAIL: $UPSTREAM_DIR 位于 Windows 挂载盘 ($fs_type)，sonic-buildimage 必须放在原生 Linux 分区（如 /root/sonic-buildimage 或 /home/sonicbuilder/sonic-buildimage）！" >&2
    exit 3
  fi
  if [[ "${avail_gb:-0}" -lt 60 ]]; then
    echo "FAIL: 可用磁盘空间不足 60 GB（当前 ${avail_gb} GB），无法容纳完整 sonic-buildimage 构建产物。" >&2
    exit 3
  fi

  if [[ "$UPSTREAM_ACT" == "preflight" ]]; then
    echo "==== PREFLIGHT_OK: 当前环境满足完整 sonic-buildimage 构建条件 ===="
    exit 0
  fi

  # 确保存在非 root 构建用户 sonicbuilder（上游 sonic-buildimage 拒绝以 root 直接跑 make）
  if ! id -u sonicbuilder >/dev/null 2>&1; then
    echo "[INIT] 创建非 root 构建账号 sonicbuilder 并加入 docker/sudo 组..."
    useradd -m -s /bin/bash sonicbuilder
  fi
  usermod -aG docker,sudo sonicbuilder
  echo "sonicbuilder ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/sonicbuilder
  chmod 0440 /etc/sudoers.d/sonicbuilder

  if [[ "$UPSTREAM_DIR" == /root/* ]]; then
    UPSTREAM_DIR="/home/sonicbuilder/$(basename "$UPSTREAM_DIR")"
    echo "[INFO] 自动将非 root 构建目录调整至 $UPSTREAM_DIR"
  fi
  if [[ ! -d "$UPSTREAM_DIR/.git" ]]; then
    echo "[INIT] 克隆上游 sonic-buildimage 仓库到 $UPSTREAM_DIR ..."
    su - sonicbuilder -c "git clone --depth 1 https://github.com/sonic-net/sonic-buildimage.git '$UPSTREAM_DIR'"
  fi
  echo "==== INIT_ENV_OK: $UPSTREAM_DIR ===="
  echo "可执行下一步完整构建："
  echo "  su - sonicbuilder -c 'cd $UPSTREAM_DIR && make init && make configure PLATFORM=vs && SONIC_BUILD_JOBS=$(nproc) make target/docker-sonic-vs.gz'"

  if [[ "$UPSTREAM_ACT" == "build-vs" ]]; then
    exec su - sonicbuilder -c "cd '$UPSTREAM_DIR' && make init && make configure PLATFORM=vs && SONIC_BUILD_JOBS=\$(nproc) make target/docker-sonic-vs.gz"
  fi
  exit 0
fi

# ==================== derive 模式：打包带版本标签的 docker-sonic-vs:<tag> ====================
if [[ ! "$TAG" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$ ]] || [[ "$TAG" == "latest" ]]; then
  echo "FAIL: 非法或受保护的镜像标签 '$TAG'（请指定自定义版本标签，例如 wb-20261219，不要直接覆盖 latest）" >&2
  exit 2
fi
if ! docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
  echo "FAIL: 基底镜像 $BASE_IMAGE 不存在" >&2
  exit 2
fi

TARGET_IMAGE="docker-sonic-vs:$TAG"
CTX_DIR="$(mktemp -d)"
trap 'rm -rf "$CTX_DIR"' EXIT
mkdir -p "$CTX_DIR/rootfs/etc/sonic" "$CTX_DIR/rootfs/usr/bin"

declare -a INCLUDED_APPS=()
declare -A APP_SHAS=()

include_app() {
  local app="$1"
  case "$app" in
    iccpd)
      local pfx="${ICCPD_PREFIX:-/opt/iccpd-dev}"
      if [[ -x "$pfx/bin/iccpd" && -x "$pfx/bin/mclagdctl" ]]; then
        cp -p "$pfx/bin/iccpd" "$pfx/bin/mclagdctl" "$CTX_DIR/rootfs/usr/bin/"
        mkdir -p "$CTX_DIR/rootfs/etc/supervisor/conf.d"
        cat >"$CTX_DIR/rootfs/etc/supervisor/conf.d/mclag.conf" <<'EOF'
[program:mclagsyncd]
command=/usr/bin/mclagsyncd
priority=4
autostart=false
autorestart=unexpected
stdout_logfile=syslog
stderr_logfile=syslog

[program:iccpd]
command=/usr/bin/iccpd
priority=5
autostart=false
autorestart=unexpected
stdout_logfile=syslog
stderr_logfile=syslog
EOF
        INCLUDED_APPS+=("iccpd")
        APP_SHAS["iccpd"]="$(sha256sum "$pfx/bin/iccpd" | awk '{print substr($1,1,12)}')"
      elif [[ "$APPS_SPEC" != "auto" ]]; then
        echo "FAIL: 请求打包 iccpd 但 $pfx/bin/iccpd 未编译就绪" >&2; exit 3
      fi
      ;;
    teamd)
      local stg="/opt/sonic-dev/teamd"
      if [[ -x "$stg/usr/bin/teamd" && -x "$stg/usr/bin/teamdctl" ]]; then
        cp -p "$stg/usr/bin/teamd" "$stg/usr/bin/teamdctl" "$CTX_DIR/rootfs/usr/bin/"
        mkdir -p "$CTX_DIR/rootfs/usr/lib/x86_64-linux-gnu"
        cp -a "$stg/lib/x86_64-linux-gnu"/libteam*.so* "$CTX_DIR/rootfs/usr/lib/x86_64-linux-gnu/"
        INCLUDED_APPS+=("teamd")
        APP_SHAS["teamd"]="$(sha256sum "$stg/usr/bin/teamd" | awk '{print substr($1,1,12)}')"
      elif [[ "$APPS_SPEC" != "auto" ]]; then
        echo "FAIL: 请求打包 teamd 但 $stg/usr/bin/teamd 未编译就绪" >&2; exit 3
      fi
      ;;
    mclagsyncd)
      local stg="/opt/sonic-dev/mclagsyncd"
      if [[ -x "$stg/usr/bin/mclagsyncd" ]]; then
        cp -p "$stg/usr/bin/mclagsyncd" "$CTX_DIR/rootfs/usr/bin/"
        INCLUDED_APPS+=("mclagsyncd")
        APP_SHAS["mclagsyncd"]="$(sha256sum "$stg/usr/bin/mclagsyncd" | awk '{print substr($1,1,12)}')"
      elif [[ "$APPS_SPEC" != "auto" ]]; then
        echo "FAIL: 请求打包 mclagsyncd 但 $stg/usr/bin/mclagsyncd 未编译就绪" >&2; exit 3
      fi
      ;;
    orchagent)
      local stg="/opt/sonic-dev/orchagent"
      if [[ -x "$stg/usr/bin/orchagent" ]]; then
        cp -p "$stg/usr/bin/orchagent" "$CTX_DIR/rootfs/usr/bin/"
        [[ -x "$stg/usr/bin/routeresync" ]] && cp -p "$stg/usr/bin/routeresync" "$CTX_DIR/rootfs/usr/bin/"
        [[ -x "$stg/usr/bin/orchagent_restart_check" ]] && cp -p "$stg/usr/bin/orchagent_restart_check" "$CTX_DIR/rootfs/usr/bin/"
        if compgen -G "$stg/usr/share/swss/*.lua" >/dev/null; then
          mkdir -p "$CTX_DIR/rootfs/usr/share/swss"
          cp -p "$stg/usr/share/swss/"*.lua "$CTX_DIR/rootfs/usr/share/swss/"
        fi
        INCLUDED_APPS+=("orchagent")
        APP_SHAS["orchagent"]="$(sha256sum "$stg/usr/bin/orchagent" | awk '{print substr($1,1,12)}')"
      elif [[ "$APPS_SPEC" != "auto" ]]; then
        echo "FAIL: 请求打包 orchagent 但 $stg/usr/bin/orchagent 未编译就绪" >&2; exit 3
      fi
      ;;
    *)
      echo "FAIL: 未知组件 '$app'" >&2; exit 2
      ;;
  esac
}

if [[ "$APPS_SPEC" == "auto" ]]; then
  for a in iccpd teamd mclagsyncd orchagent; do include_app "$a"; done
else
  IFS=',' read -ra REQ <<< "$APPS_SPEC"
  for a in "${REQ[@]}"; do
    [[ -n "${a// /}" ]] && include_app "${a// /}"
  done
fi

if [[ "${#INCLUDED_APPS[@]}" -eq 0 ]]; then
  echo "FAIL: 当前没有任何已编译就绪的组件可供打包，请先编译至少一个组件（如 iccpd / mclagsyncd / teamd / orchagent）。" >&2
  exit 3
fi

BUILT_AT="$(date '+%Y-%m-%d %H:%M:%S')"
BASE_ID="$(docker image inspect -f '{{.Id}}' "$BASE_IMAGE" | sed 's/^sha256://' | cut -c1-12)"
APPS_CSV="$(IFS=,; echo "${INCLUDED_APPS[*]}")"

python3 - "$CTX_DIR/rootfs/etc/sonic/workbench-image.json" "$TARGET_IMAGE" "$BASE_IMAGE" "$BASE_ID" "$BUILT_AT" "$APPS_CSV" "$(
  for k in "${INCLUDED_APPS[@]}"; do echo "$k=${APP_SHAS[$k]}"; done
)" <<'PY'
import json, sys
out_path, image, base, base_id, built_at, apps_csv, pairs = sys.argv[1:8]
comp = {}
for line in pairs.splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        comp[k] = {"short_sha": v, "origin": "image_baked"}
data = {
    "image": image,
    "base_image": base,
    "base_image_id": base_id,
    "built_at": built_at,
    "apps": [x for x in apps_csv.split(",") if x],
    "components": comp,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
PY

chmod 0755 "$CTX_DIR/rootfs/usr/bin/"* 2>/dev/null || true

cat >"$CTX_DIR/Dockerfile" <<EOF
FROM $BASE_IMAGE
COPY rootfs/ /
RUN ldconfig
LABEL sonic.workbench.built="true" \\
      sonic.workbench.tag="$TAG" \\
      sonic.workbench.base="$BASE_IMAGE" \\
      sonic.workbench.apps="$APPS_CSV" \\
      sonic.workbench.built_at="$BUILT_AT"
EOF

echo "==== [IMAGE BUILD] 生成 Dockerfile 并构建自研镜像 $TARGET_IMAGE ===="
cat "$CTX_DIR/Dockerfile"
echo "[CMD] docker build -t $TARGET_IMAGE $CTX_DIR"
docker build -t "$TARGET_IMAGE" "$CTX_DIR"

echo "==== IMAGE_BUILD_OK: $TARGET_IMAGE (内置组件: $APPS_CSV) ===="
docker images "$TARGET_IMAGE" --format "table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}"
