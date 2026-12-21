#!/bin/bash
# 供所有 Bash 脚本 source 的统一配置加载器
# 用法：
#   SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
#   source "$SCRIPT_DIR/load-lab-env.sh"

_LOADER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export REPO_ROOT="$(cd "$_LOADER_DIR/.." && pwd)"

_load_kv_file() {
  local file="$1"
  [[ -f "$file" ]] || return 0
  local line key val kernel_out=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    # 去首尾空白
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" || "${line:0:1}" == "#" ]] && continue
    [[ "$line" == export\ * ]] && line="${line#export }"
    [[ "$line" != *=* ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    if [[ "${val:0:1}" == '"' && "${val: -1}" == '"' ]]; then
      val="${val:1:${#val}-2}"
    elif [[ "${val:0:1}" == "'" && "${val: -1}" == "'" ]]; then
      val="${val:1:${#val}-2}"
    else
      val="${val%% #*}"
      val="${val%"${val##*[![:space:]]}"}"
    fi
    # 同一份 lab.env 中，手填路径优先于模板残留的 auto。
    if [[ "$2" == override && "$key" == WSL_KERNEL_OUT ]]; then
      if [[ -n "$kernel_out" && ( -z "$val" || "$val" == auto ) ]]; then
        echo "WARN: $file 中 WSL_KERNEL_OUT 重复，保留显式路径：$kernel_out" >&2
        continue
      fi
      if [[ "$val" != auto ]]; then
        kernel_out="$val"
      fi
    fi
    # 仅在外部调用者未通过环境变量显式指定时赋值（或由后加载的 lab.env 覆盖模板）
    if [[ "$2" == "override" || -z "${!key+x}" ]]; then
      export "$key=$val"
    fi
  done < "$file"
}

# 先读取模板默认值（不覆盖调用者已 export 的环境变量），再读取本机 lab.env 覆盖模板
_load_kv_file "$REPO_ROOT/lab.env.example" "default"
_load_kv_file "$REPO_ROOT/lab.env" "override"

# 默认兜底值
: "${LAB_WEB_HOST:=127.0.0.1}"
: "${LAB_WEB_PORT:=8765}"
: "${LIBTEAM_SRC_SUBDIR:=src/libteam}"
: "${LIBTEAM_BUILD_DIR:=/root/src/libteam}"
: "${LIBTEAM_PREFIX:=/opt/libteam-dev}"
: "${USE_CUSTOM_TEAMD:=auto}"
: "${SYSLOG_PATH:=auto}"
: "${FRR_BIN_DIR:=auto}"
: "${FRR_USER:=frr}"
: "${FRR_VTY_GROUP:=frrvty}"
: "${PROTECTED_HOST_IFACES:=lo,eth0,docker0}"
: "${PROTECT_DEFAULT_ROUTE_IFACE:=true}"
: "${WSL_KERNEL_SRC_DIR:=/root/WSL2-Linux-Kernel}"
: "${WSL_KERNEL_TAG:=auto}"
: "${WSL_KERNEL_OUT:=auto}"
: "${SONIC_VS_CACHE_DIR:=/var/tmp/sonic}"
: "${SONIC_VS_URL:=https://sonic-build.azurewebsites.net/api/sonic/artifacts?branchName=master&platform=vs&target=target/docker-sonic-vs.gz}"
: "${CMD_LOG_PATH:=auto}"
: "${CMD_LOG_MAX_MB:=20}"
: "${ICCPD_SRC_SUBDIR:=ref-src/sonic-buildimage/src/iccpd}"
: "${ICCPD_BUILD_DIR:=/root/src/iccpd}"
: "${ICCPD_PREFIX:=/opt/iccpd-dev}"
: "${MCLAG_VS_IMAGE:=docker-sonic-vs:latest}"

if [[ "$CMD_LOG_PATH" == "auto" || -z "$CMD_LOG_PATH" ]]; then
  export RESOLVED_CMD_LOG="$REPO_ROOT/logs/console-commands.log"
elif [[ "$CMD_LOG_PATH" == /* ]]; then
  export RESOLVED_CMD_LOG="$CMD_LOG_PATH"
else
  export RESOLVED_CMD_LOG="$REPO_ROOT/$CMD_LOG_PATH"
fi

# 当用户直接在终端运行独立脚本（非 Web 工作台子进程调用）时，记录脚本调用命令行到 console-commands.log
if [[ "${_WB_CMD_LOGGED:-0}" != "1" && "${BASH_SOURCE[-1]:-}" != "${BASH_SOURCE[0]}" ]]; then
  _caller_script="${BASH_SOURCE[-1]}"
  mkdir -p "$(dirname "$RESOLVED_CMD_LOG")" 2>/dev/null || true
  if [[ -w "$(dirname "$RESOLVED_CMD_LOG")" ]]; then
    {
      echo "================================================================================"
      printf "[%s] [CLI_SCRIPT] rc=BG (0.0ms)\n" "$(date '+%Y-%m-%d %H:%M:%S.%3N')"
      printf "$ bash %s %s\n" "$_caller_script" "$*"
      echo "--- OUTPUT ---"
      echo "(终端直接执行脚本启动)"
    } >> "$RESOLVED_CMD_LOG" 2>/dev/null || true
  fi
fi

# 自动挂载私有编译的 teamd 与 libteam.so
if [[ "$USE_CUSTOM_TEAMD" == "true" ]] || { [[ "$USE_CUSTOM_TEAMD" == "auto" ]] && [[ -x "$LIBTEAM_PREFIX/bin/teamd" ]]; }; then
  case ":${PATH:-}:" in
    *":$LIBTEAM_PREFIX/bin:"*) ;;
    *) export PATH="$LIBTEAM_PREFIX/bin:${PATH:-}" ;;
  esac
  case ":${LD_LIBRARY_PATH:-}:" in
    *":$LIBTEAM_PREFIX/lib:"*) ;;
    *) export LD_LIBRARY_PATH="$LIBTEAM_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ;;
  esac
fi

is_wsl_env() {
  [[ -n "${WSL_DISTRO_NAME:-}" ]] || grep -qiE "microsoft|wsl" /proc/sys/kernel/osrelease 2>/dev/null
}
