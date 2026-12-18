#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Iran-Kharej Dual-Core Tunnel Manager (Brook + Ligolo-ng)
# Supports: Direct & Reverse, IPv4 / IPv6 / Simultaneous Dual-Stack,
#           Comma-Separated Port Forwarding (P -> 127.0.0.1:P, TCP+UDP),
#           Live Status Dashboard, Protocol Benchmark, and Clean Uninstall.
# ==============================================================================

TM_VERSION="1.0.0"
CONF_DIR="${TM_CONF_DIR:-/etc/tunnel-mgr}"
CERT_DIR="${CONF_DIR}/certs"
CONFIG_FILE="${CONF_DIR}/config.env"
STATE_FILE="${CONF_DIR}/active.state"
LIB_DIR="${TM_LIB_DIR:-/usr/local/lib/tunnel-mgr}"
RUN_DIR="${TM_RUN_DIR:-/run/tunnel-mgr}"
BIN_DIR="${TM_BIN_DIR:-/usr/local/bin}"
SYSTEMD_DIR="${TM_SYSTEMD_DIR:-/etc/systemd/system}"
SYSCTL_FILE="${TM_SYSCTL_FILE:-/etc/sysctl.d/99-tunnel-mgr.conf}"
SELF_BIN="${TM_SELF_BIN:-/usr/local/sbin/tunnel-mgr}"

# Default runtime config values
ROLE="${ROLE:-}"
CORE="${CORE:-}"
PROTOCOL="${PROTOCOL:-}"
DIRECTION="${DIRECTION:-}"
IP_MODE="${IP_MODE:-}"
IRAN_IPV4="${IRAN_IPV4:-}"
IRAN_IPV6="${IRAN_IPV6:-}"
KHAREJ_IPV4="${KHAREJ_IPV4:-}"
KHAREJ_IPV6="${KHAREJ_IPV6:-}"
TUNNEL_PORT_V4="${TUNNEL_PORT_V4:-8443}"
TUNNEL_PORT_V6="${TUNNEL_PORT_V6:-8444}"
BROOK_SECRET="${BROOK_SECRET:-}"
TLS_SNI="${TLS_SNI:-cdn.example.com}"
CERT_MODE="${CERT_MODE:-selfsigned}"
CUSTOM_CERT_PATH="${CUSTOM_CERT_PATH:-}"
CUSTOM_KEY_PATH="${CUSTOM_KEY_PATH:-}"
LIGOLO_FINGERPRINT="${LIGOLO_FINGERPRINT:-}"
WS_HEADER="${WS_HEADER:-}"
FWD_PORTS="${FWD_PORTS:-}"
DUAL_STACK_POLICY="${DUAL_STACK_POLICY:-split}"
GITHUB_MIRROR="${GITHUB_MIRROR:-}"
ENABLE_BBR="${ENABLE_BBR:-1}"

# Probed Ligolo flags
LIGOLO_IGNORE_FLAG="${LIGOLO_IGNORE_FLAG:--ignore-cert}"
LIGOLO_START_CMD="${LIGOLO_START_CMD:-tunnel_start}"
LIGOLO_BIND_SUPPORTS_CERT="${LIGOLO_BIND_SUPPORTS_CERT:-0}"

# ANSI Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log_info() { printf "${CYAN}[INFO]${NC} %s\n" "$*"; }
log_ok()   { printf "${GREEN}[OK]${NC}   %s\n" "$*"; }
log_warn() { printf "${YELLOW}[WARN]${NC} %s\n" "$*" >&2; }
log_err()  { printf "${RED}[ERR]${NC}  %s\n" "$*" >&2; }

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    log_err "This script must be run as root (sudo bash $0)."
    exit 1
  fi
}

detect_ssh_ports() {
  local -a ports=()
  local -A seen=()
  local p cfg_file

  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    p="$(awk '{print $4}' <<< "$SSH_CONNECTION" 2>/dev/null || true)"
    if [[ "$p" =~ ^[0-9]+$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 )) && [[ -z "${seen[$((10#$p))]:-}" ]]; then
      seen[$((10#$p))]=1
      ports+=("$((10#$p))")
    fi
  fi

  local -a cfg_files=("/etc/ssh/sshd_config")
  if [[ -d /etc/ssh/sshd_config.d ]]; then
    shopt -s nullglob
    for cfg_file in /etc/ssh/sshd_config.d/*.conf; do
      cfg_files+=("$cfg_file")
    done
    shopt -u nullglob
  fi

  for cfg_file in "${cfg_files[@]}"; do
    [[ -r "$cfg_file" ]] || continue
    while read -r p; do
      if [[ "$p" =~ ^[0-9]+$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 )) && [[ -z "${seen[$((10#$p))]:-}" ]]; then
        seen[$((10#$p))]=1
        ports+=("$((10#$p))")
      fi
    done < <(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' "$cfg_file" 2>/dev/null || true)
  done

  if [[ "${#ports[@]}" -eq 0 ]]; then
    echo "22"
  else
    echo "${ports[*]}"
  fi
}

detect_ssh_port() {
  local all
  all="$(detect_ssh_ports)"
  awk '{print $1}' <<< "$all"
}

normalize_ipv6() {
  local ip="${1:-}"
  ip="${ip#"${ip%%[![:space:]]*}"}"
  ip="${ip%"${ip##*[![:space:]]}"}"
  ip="${ip#[}"
  ip="${ip%]}"
  echo "$ip"
}

validate_ipv4() {
  local ip="${1:-}"
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS='.'
  local -a octets
  read -r -a octets <<< "$ip"
  [[ "${#octets[@]}" -eq 4 ]] || return 1
  local o
  for o in "${octets[@]}"; do
    [[ "$o" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
    (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
  done
  return 0
}

validate_ipv6() {
  local raw="${1:-}"
  local ip
  ip="$(normalize_ipv6 "$raw")"
  [[ -n "$ip" && "$ip" == *:* ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import ipaddress, sys; ipaddress.IPv6Address(sys.argv[1])' "$ip" >/dev/null 2>&1
    return $?
  fi
  [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || return 1
  local dbl_count
  dbl_count="$(awk -F'::' '{print NF-1}' <<< "$ip")"
  (( dbl_count <= 1 )) || return 1
  return 0
}

format_host_port() {
  local host="${1:-}" port="${2:-}"
  if [[ "$host" == *:* ]]; then
    local bare
    bare="$(normalize_ipv6 "$host")"
    echo "[${bare}]:${port}"
  else
    echo "${host}:${port}"
  fi
}

parse_ports() {
  local csv="${1:-}"
  csv="${csv//[[:space:]]/}"
  [[ -n "$csv" ]] || return 1
  [[ "$csv" != ,* && "$csv" != *, && "$csv" != *,,* ]] || return 1

  local IFS=','
  local -a raw_tokens
  read -r -a raw_tokens <<< "$csv"

  local -A seen=()
  local -a valid=()
  local tok
  for tok in "${raw_tokens[@]}"; do
    [[ -n "$tok" ]] || return 1
    [[ "$tok" =~ ^[0-9]+$ ]] || return 1
    local num=$((10#$tok))
    (( num >= 1 && num <= 65535 )) || return 1
    if [[ -z "${seen[$num]:-}" ]]; then
      seen["$num"]=1
      valid+=("$num")
    fi
  done
  [[ "${#valid[@]}" -gt 0 ]] || return 1
  echo "${valid[*]}"
}

validate_disjoint_ports() {
  local fwd_csv="${1:-}"
  local tunnel_csv="${2:-}"
  local ssh_ports_arg="${3:-$(detect_ssh_ports)}"

  local tunnel_list ssh_p tp
  tunnel_list="$(parse_ports "$tunnel_csv")" || {
    log_err "Invalid tunnel port specification: '${tunnel_csv}'."
    return 1
  }

  for tp in $tunnel_list; do
    for ssh_p in $ssh_ports_arg; do
      if (( tp == ssh_p )); then
        log_err "Tunnel port ${tp} conflicts with active SSH port (${ssh_p})."
        return 1
      fi
    done
  done

  # Kharej may pass empty fwd_csv; only validate fwd_csv when provided
  [[ -n "$fwd_csv" ]] || return 0

  local fwd_list fp
  fwd_list="$(parse_ports "$fwd_csv")" || {
    log_err "Invalid comma-separated port list: '${fwd_csv}'."
    return 1
  }

  for fp in $fwd_list; do
    for ssh_p in $ssh_ports_arg; do
      if (( fp == ssh_p )); then
        log_err "Forwarded port ${fp} conflicts with active SSH port (${ssh_p})."
        return 1
      fi
    done
    if (( (fp >= 41000 && fp <= 41099) || (fp >= 42000 && fp <= 42099) || fp == 11601 || fp == 11602 )); then
      log_err "Forwarded port ${fp} conflicts with reserved internal relay ports (11601-11602, 41000-41099, 42000-42099)."
      return 1
    fi
    for tp in $tunnel_list; do
      if (( fp == tp )); then
        log_err "Forwarded port ${fp} overlaps with tunnel transport port ${tp}."
        return 1
      fi
    done
  done
  return 0
}

systemd_escape() {
  local val="${1:-}"
  val="${val//%/%%}"
  val="${val//\\/\\\\}"
  val="${val//\"/\\\"}"
  printf '"%s"' "$val"
}

validate_core_protocol_direction() {
  local core="${1:-}" protocol="${2:-}" direction="${3:-}"
  case "$core" in
    brook)
      [[ "$direction" == "direct" ]] || return 1
      case "$protocol" in
        brook-native|brook-ws|brook-wss|brook-quic) return 0 ;;
        *) return 1 ;;
      esac
      ;;
    ligolo)
      case "${protocol}:${direction}" in
        ligolo-tls:direct|ligolo-tls:reverse|ligolo-wss:reverse) return 0 ;;
        *) return 1 ;;
      esac
      ;;
    *)
      return 1
      ;;
  esac
}

load_config() {
  local path="${1:-$CONFIG_FILE}"
  if [[ -f "$path" ]]; then
    # shellcheck source=/dev/null
    source "$path"
  fi
}

save_config() {
  local path="${1:-$CONFIG_FILE}"
  mkdir -p "$(dirname "$path")"
  (
    umask 077
    cat > "$path" <<EOF
ROLE=$(printf '%q' "$ROLE")
CORE=$(printf '%q' "$CORE")
PROTOCOL=$(printf '%q' "$PROTOCOL")
DIRECTION=$(printf '%q' "$DIRECTION")
IP_MODE=$(printf '%q' "$IP_MODE")
IRAN_IPV4=$(printf '%q' "$IRAN_IPV4")
IRAN_IPV6=$(printf '%q' "$IRAN_IPV6")
KHAREJ_IPV4=$(printf '%q' "$KHAREJ_IPV4")
KHAREJ_IPV6=$(printf '%q' "$KHAREJ_IPV6")
TUNNEL_PORT_V4=$(printf '%q' "$TUNNEL_PORT_V4")
TUNNEL_PORT_V6=$(printf '%q' "$TUNNEL_PORT_V6")
BROOK_SECRET=$(printf '%q' "$BROOK_SECRET")
TLS_SNI=$(printf '%q' "$TLS_SNI")
CERT_MODE=$(printf '%q' "$CERT_MODE")
CUSTOM_CERT_PATH=$(printf '%q' "$CUSTOM_CERT_PATH")
CUSTOM_KEY_PATH=$(printf '%q' "$CUSTOM_KEY_PATH")
LIGOLO_FINGERPRINT=$(printf '%q' "$LIGOLO_FINGERPRINT")
WS_HEADER=$(printf '%q' "$WS_HEADER")
FWD_PORTS=$(printf '%q' "$FWD_PORTS")
DUAL_STACK_POLICY=$(printf '%q' "$DUAL_STACK_POLICY")
GITHUB_MIRROR=$(printf '%q' "$GITHUB_MIRROR")
ENABLE_BBR=$(printf '%q' "$ENABLE_BBR")
EOF
  )
  chmod 600 "$path"
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "$raw" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      log_err "Unsupported CPU architecture: ${raw}"
      return 1
      ;;
  esac
}

ensure_dependencies() {
  local missing=()
  local cmd pkg
  local -A pkg_map=(
    [curl]="curl"
    [tar]="tar"
    [gzip]="gzip"
    [openssl]="openssl"
    [ip]="iproute2"
    [iptables]="iptables"
    [socat]="socat"
    [python3]="python3"
    [ping]="iputils-ping"
  )
  for cmd in "${!pkg_map[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("${pkg_map[$cmd]}")
    fi
  done
  if [[ "${#missing[@]}" -gt 0 ]]; then
    log_info "Installing required packages: ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
  fi
}

build_download_url() {
  local raw_url="${1:-}" mirror="${2:-}"
  mirror="${mirror%/}"
  if [[ -n "$mirror" ]]; then
    echo "${mirror}/${raw_url}"
  else
    echo "$raw_url"
  fi
}

is_executable_payload() {
  local file_path="${1:-}"
  [[ -s "$file_path" ]] || return 1
  local magic
  magic="$(LC_ALL=C head -c 4 "$file_path" 2>/dev/null || true)"
  [[ "$magic" == $'\x7fELF' || "${magic:0:2}" == "#!" ]]
}

verify_binary_exec() {
  local bin_path="${1:-}" check_flag="${2:---help}"
  is_executable_payload "$bin_path" || return 1
  chmod +x "$bin_path"
  local out="" rc=0
  out="$(timeout 5 "$bin_path" "$check_flag" 2>&1)" || rc=$?
  if (( rc == 126 || rc == 127 )); then
    return 1
  fi
  if [[ -z "$out" && rc -ne 0 ]]; then
    return 1
  fi
  return 0
}

download_and_verify_binary() {
  local url="${1:-}" dest="${2:-}" check_flag="${3:---help}"
  local dest_dir tmpdir tmpfile
  dest_dir="$(dirname "$dest")"
  mkdir -p "$dest_dir"
  tmpdir="$(mktemp -d -p "$dest_dir" .tm-dl-XXXXXX)"
  tmpfile="${tmpdir}/payload.bin"

  if ! curl -fSL --connect-timeout 15 --max-time 120 --speed-limit 1024 --speed-time 30 --retry 2 -o "$tmpfile" "$url"; then
    rm -rf "$tmpdir"
    return 1
  fi
  if ! verify_binary_exec "$tmpfile" "$check_flag"; then
    rm -rf "$tmpdir"
    return 1
  fi

  chmod 755 "$tmpfile"
  mv -f "$tmpfile" "$dest"
  rm -rf "$tmpdir"
  return 0
}

resolve_github_latest_version() {
  local repo="${1:-}" mirror="${2:-}" fallback="${3:-}"
  local api_url tag=""
  api_url="https://api.github.com/repos/${repo}/releases/latest"
  tag="$(curl -fsSL --connect-timeout 10 --max-time 20 "$api_url" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1 || true)"
  if [[ -z "$tag" && -n "$mirror" ]]; then
    local mirrored_api
    mirrored_api="$(build_download_url "$api_url" "$mirror")"
    tag="$(curl -fsSL --connect-timeout 10 --max-time 20 "$mirrored_api" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1 || true)"
  fi
  if [[ ! "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)?$ ]]; then
    tag="$fallback"
  fi
  echo "$tag"
}

install_brook() {
  local mirror="${1:-$GITHUB_MIRROR}"
  local arch raw_url url
  arch="$(detect_arch)" || return 1
  raw_url="https://github.com/txthinking/brook/releases/latest/download/brook_linux_${arch}"
  url="$(build_download_url "$raw_url" "$mirror")"
  log_info "Downloading Brook (${arch}) from ${url}..."
  if download_and_verify_binary "$url" "${BIN_DIR}/brook" "-v"; then
    log_ok "Brook installed at ${BIN_DIR}/brook ($("${BIN_DIR}/brook" -v 2>&1 | head -n1 || true))"
  else
    log_err "Failed to install Brook; existing binary (if any) was left untouched."
    return 1
  fi
}

install_ligolo() {
  local mirror="${1:-$GITHUB_MIRROR}"
  local arch tag ver tmpdir component raw_url url archive bin_found
  arch="$(detect_arch)" || return 1
  tag="$(resolve_github_latest_version "nicocha30/ligolo-ng" "$mirror" "v0.8.2")"
  ver="${tag#v}"

  mkdir -p "$BIN_DIR"
  tmpdir="$(mktemp -d -p "$BIN_DIR" .tm-ligolo-XXXXXX)"

  for component in proxy agent; do
    raw_url="https://github.com/nicocha30/ligolo-ng/releases/download/${tag}/ligolo-ng_${component}_${ver}_linux_${arch}.tar.gz"
    url="$(build_download_url "$raw_url" "$mirror")"
    archive="${tmpdir}/${component}.tar.gz"
    log_info "Downloading Ligolo-ng ${component} (${tag}, ${arch})..."
    if ! curl -fSL --connect-timeout 15 --max-time 120 --speed-limit 1024 --speed-time 30 --retry 2 -o "$archive" "$url"; then
      rm -rf "$tmpdir"
      log_err "Failed to download Ligolo-ng ${component} from ${url}; existing binaries untouched."
      return 1
    fi
    mkdir -p "${tmpdir}/extract-${component}"
    if ! tar -xzf "$archive" -C "${tmpdir}/extract-${component}" 2>/dev/null; then
      rm -rf "$tmpdir"
      log_err "Corrupted archive for Ligolo-ng ${component}; existing binaries untouched."
      return 1
    fi
    bin_found="$(find "${tmpdir}/extract-${component}" -maxdepth 2 -type f \( -name "$component" -o -name "ligolo-${component}" \) | head -n1 || true)"
    if [[ -z "$bin_found" ]] || ! verify_binary_exec "$bin_found" "-h"; then
      rm -rf "$tmpdir"
      log_err "Binary '${component}' verification failed; existing binaries untouched."
      return 1
    fi
    chmod 755 "$bin_found"
    mv -f "$bin_found" "${tmpdir}/staged-${component}"
  done

  # Atomic same-filesystem install only after BOTH binaries pass verification
  mv -f "${tmpdir}/staged-proxy" "${BIN_DIR}/ligolo-proxy"
  mv -f "${tmpdir}/staged-agent" "${BIN_DIR}/ligolo-agent"
  rm -rf "$tmpdir"
  log_ok "Ligolo-ng proxy & agent (${tag}) installed at ${BIN_DIR}/ligolo-{proxy,agent}"
  probe_ligolo_flags "${BIN_DIR}/ligolo-proxy" "${BIN_DIR}/ligolo-agent"
}

probe_ligolo_flags() {
  local proxy_bin="${1:-${BIN_DIR}/ligolo-proxy}"
  local agent_bin="${2:-${BIN_DIR}/ligolo-agent}"
  local agent_help="" proxy_help=""

  if [[ -x "$agent_bin" ]]; then
    agent_help="$("$agent_bin" -h 2>&1 || true)"
    if grep -q -- "-ignorecert" <<< "$agent_help"; then
      LIGOLO_IGNORE_FLAG="-ignorecert"
    else
      LIGOLO_IGNORE_FLAG="-ignore-cert"
    fi
    if grep -q -- "-certfile" <<< "$agent_help"; then
      LIGOLO_BIND_SUPPORTS_CERT="1"
    else
      LIGOLO_BIND_SUPPORTS_CERT="0"
    fi
  fi

  if [[ -x "$proxy_bin" ]]; then
    proxy_help="$("$proxy_bin" -h 2>&1 || true)"
    if grep -q "tunnel_start" <<< "$proxy_help"; then
      LIGOLO_START_CMD="tunnel_start"
    elif grep -qE '(^|[[:space:]])start([[:space:]]|$)' <<< "$proxy_help"; then
      LIGOLO_START_CMD="start"
    else
      # Default to v0.8+ tunnel_start; ligolo-ctl.py auto-falls back to start bidirectionally
      LIGOLO_START_CMD="tunnel_start"
    fi
  fi
}

ensure_tls_certs() {
  local certs_dir="${1:-$CERT_DIR}" sni="${2:-cdn.example.com}" prefix="${3:-ligolo}"
  mkdir -p "$certs_dir"
  local crt="${certs_dir}/${prefix}.crt"
  local key="${certs_dir}/${prefix}.key"
  if [[ ! -s "$crt" || ! -s "$key" ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -nodes -days 3650 \
      -keyout "$key" -out "$crt" \
      -subj "/CN=${sni}" \
      -addext "subjectAltName=DNS:${sni}" >/dev/null 2>&1
    chmod 600 "$key"
    chmod 644 "$crt"
  fi
}

get_cert_sha256() {
  local cert_path="${1:-}"
  [[ -r "$cert_path" ]] || return 1
  openssl x509 -in "$cert_path" -noout -fingerprint -sha256 \
    | sed 's/.*=//' \
    | tr -d ':[:space:]' \
    | tr '[:upper:]' '[:lower:]'
}

apply_sysctl_tuning() {
  local sysctl_file="${1:-$SYSCTL_FILE}"
  mkdir -p "$(dirname "$sysctl_file")"
  local bbr_block=""
  if [[ "${ENABLE_BBR:-1}" == "1" ]]; then
    modprobe tcp_bbr >/dev/null 2>&1 || true
    if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
      bbr_block=$'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n'
    fi
  fi
  cat > "$sysctl_file" <<EOF
# Managed by tunnel-manager.sh
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
${bbr_block}
EOF
  chmod 644 "$sysctl_file"
  sysctl --system >/dev/null 2>&1 || sysctl -p "$sysctl_file" >/dev/null 2>&1 || true
}

render_ligolo_ctl() {
  local dest_path="${1:-${LIB_DIR}/ligolo-ctl.py}"
  mkdir -p "$(dirname "$dest_path")"
  cat > "$dest_path" <<'PYEOF'
#!/usr/bin/env python3
"""Headless PTY supervisor for ligolo-proxy (Reverse & Direct/Bind modes)."""

import argparse
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def run_cmd(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def ensure_tun_ready(iface, route_table):
    r1 = run_cmd(["ip", "tuntap", "add", "user", "root", "mode", "tun", iface])
    if r1.returncode != 0 and "exists" not in r1.stderr.lower() and "busy" not in r1.stderr.lower():
        sys.stderr.write(f"[ligolo-ctl] tun add note ({iface}): {r1.stderr.strip()}\n")
    r2 = run_cmd(["ip", "link", "set", iface, "up"])
    if r2.returncode != 0:
        sys.stderr.write(f"[ligolo-ctl] link up failed ({iface}): {r2.stderr.strip()}\n")
    route_cmd = ["ip", "route", "replace", "240.0.0.1/32", "dev", iface]
    if route_table and route_table != "main":
        route_cmd.extend(["table", str(route_table)])
    r3 = run_cmd(route_cmd)
    if r3.returncode != 0:
        sys.stderr.write(f"[ligolo-ctl] route replace note ({iface}): {r3.stderr.strip()}\n")


def write_status(status_file, state, iface, detail=""):
    if not status_file:
        return
    os.makedirs(os.path.dirname(status_file), exist_ok=True)
    tmp = f"{status_file}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(f"STATE={state}\nIFACE={iface}\nUPDATED={int(time.time())}\nDETAIL={detail}\n")
    os.replace(tmp, status_file)


def main():
    parser = argparse.ArgumentParser(description="Ligolo-ng PTY controller")
    parser.add_argument("--proxy-bin", required=True)
    parser.add_argument("--laddr", required=True)
    parser.add_argument("--cert", default="")
    parser.add_argument("--key", default="")
    parser.add_argument("--require-cert", action="store_true")
    parser.add_argument("--iface", required=True)
    parser.add_argument("--route-table", default="main")
    parser.add_argument("--mode", choices=["reverse", "direct"], required=True)
    parser.add_argument("--connect-target", default="")
    parser.add_argument("--start-cmd", default="tunnel_start")
    parser.add_argument("--status-file", default="")
    args = parser.parse_args()

    ensure_tun_ready(args.iface, args.route_table)
    write_status(args.status_file, "STARTING", args.iface, args.laddr)

    proxy_cmd = [args.proxy_bin, "-laddr", args.laddr]
    if args.cert and args.key:
        if os.path.isfile(args.cert) and os.path.isfile(args.key):
            proxy_cmd.extend(["-certfile", args.cert, "-keyfile", args.key])
        elif args.require_cert:
            sys.stderr.write(f"[ligolo-ctl] Missing required TLS cert/key: {args.cert} / {args.key}\n")
            write_status(args.status_file, "ERROR", args.iface, "Missing TLS cert/key")
            return 1
        else:
            proxy_cmd.append("-selfcert")
    else:
        proxy_cmd.append("-selfcert")

    master_fd, slave_fd = pty.openpty()
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    proc = subprocess.Popen(
        proxy_cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        start_new_session=True,
        close_fds=True,
    )
    os.close(slave_fd)

    stop_requested = False

    def handle_sig(signum, frame):
        nonlocal stop_requested
        stop_requested = True
        try:
            proc.terminate()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    buf = ""
    initialized = False
    connected = False
    active_start_cmd = args.start_cmd or "tunnel_start"
    switched_start_cmd = False
    pending_actions = []
    last_connect_try = 0.0

    def send_line(text):
        os.write(master_fd, (text + "\r").encode("utf-8"))

    while not stop_requested:
        now = time.monotonic()
        for due, action in list(pending_actions):
            if now >= due:
                pending_actions.remove((due, action))
                if action == "iface":
                    send_line(f"interface_create --name {args.iface}")
                elif action == "session":
                    send_line("session")
                elif action == "enter":
                    os.write(master_fd, b"\r")
                elif action == "start":
                    send_line(f"{active_start_cmd} --tun {args.iface}")
                elif action == "route":
                    ensure_tun_ready(args.iface, args.route_table)

        if initialized and args.mode == "direct" and not connected and args.connect_target:
            if now - last_connect_try >= 8.0:
                last_connect_try = now
                write_status(args.status_file, "CONNECTING", args.iface, args.connect_target)
                send_line(f"connect_agent --ip {args.connect_target} --ignore-cert")

        if proc.poll() is not None:
            break

        rlist, _, _ = select.select([master_fd], [], [], 0.25)
        if master_fd not in rlist:
            continue

        try:
            chunk = os.read(master_fd, 4096).decode("utf-8", errors="replace")
        except OSError:
            break
        if not chunk:
            break

        sys.stdout.write(chunk)
        sys.stdout.flush()
        clean = ANSI_RE.sub("", chunk)
        buf = (buf + clean)[-8192:]
        low_buf = buf.lower()

        if not initialized and ("ligolo-ng" in low_buf or "»" in buf):
            initialized = True
            pending_actions.append((now + 0.2, "iface"))
            if args.mode == "reverse":
                write_status(args.status_file, "LISTENING", args.iface, args.laddr)

        if "agent joined" in low_buf:
            idx = low_buf.rfind("agent joined")
            buf = buf[idx + len("agent joined"):]
            low_buf = buf.lower()
            connected = True
            pending_actions.clear()
            write_status(args.status_file, "CONNECTED", args.iface, "Agent joined")
            pending_actions.append((now + 0.5, "session"))
            pending_actions.append((now + 1.1, "enter"))
            pending_actions.append((now + 1.7, "start"))
            pending_actions.append((now + 2.4, "route"))

        if "unknown command" in low_buf and not switched_start_cmd:
            idx = low_buf.rfind("unknown command")
            buf = buf[idx + len("unknown command"):]
            low_buf = buf.lower()
            switched_start_cmd = True
            active_start_cmd = "start" if active_start_cmd == "tunnel_start" else "tunnel_start"
            pending_actions.append((now + 0.2, "start"))

        if "agent dropped" in low_buf or "connection closed" in low_buf:
            for marker in ("agent dropped", "connection closed"):
                if marker in low_buf:
                    idx = low_buf.rfind(marker)
                    buf = buf[idx + len(marker):]
                    low_buf = buf.lower()
            connected = False
            pending_actions.clear()
            write_status(args.status_file, "DISCONNECTED", args.iface, "Waiting for peer")

    write_status(args.status_file, "STOPPED", args.iface, "Exited")
    try:
        os.close(master_fd)
    except OSError:
        pass
    try:
        return proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait()


if __name__ == "__main__":
    sys.exit(main())
PYEOF
  chmod 755 "$dest_path"
}

_build_brook_relay_server_args() {
  local kharej_ip="${1:-}" tport="${2:-}"
  local ep
  ep="$(format_host_port "$kharej_ip" "$tport")"
  case "$PROTOCOL" in
    brook-native)
      echo "-s ${ep}"
      ;;
    brook-ws)
      echo "-s ws://${ep}/ws"
      ;;
    brook-wss)
      local tls_flag="--insecure"
      if [[ "$CERT_MODE" == "custom" && -n "$CUSTOM_CERT_PATH" ]]; then
        tls_flag="--ca $(systemd_escape "$CUSTOM_CERT_PATH")"
      fi
      echo "-s wss://${TLS_SNI}:${tport}/ws --address ${ep} ${tls_flag}"
      ;;
    brook-quic)
      local q_flag="--insecure"
      if [[ "$CERT_MODE" == "custom" && -n "$CUSTOM_CERT_PATH" ]]; then
        q_flag="--ca $(systemd_escape "$CUSTOM_CERT_PATH")"
      fi
      echo "-s quic://${TLS_SNI}:${tport} --address ${ep} ${q_flag}"
      ;;
  esac
}

_build_brook_server_cmd() {
  local listen_addr="${1:-}" tport="${2:-}"
  local cert_file="${CERT_DIR}/brook.crt"
  local key_file="${CERT_DIR}/brook.key"
  if [[ "$CERT_MODE" == "custom" && -n "$CUSTOM_CERT_PATH" && -n "$CUSTOM_KEY_PATH" ]]; then
    cert_file="$CUSTOM_CERT_PATH"
    key_file="$CUSTOM_KEY_PATH"
  fi
  local esc_secret esc_cert esc_key
  esc_secret="$(systemd_escape "$BROOK_SECRET")"
  esc_cert="$(systemd_escape "$cert_file")"
  esc_key="$(systemd_escape "$key_file")"

  case "$PROTOCOL" in
    brook-native)
      echo "${BIN_DIR}/brook server -l ${listen_addr} -p ${esc_secret}"
      ;;
    brook-ws)
      echo "${BIN_DIR}/brook wsserver -l ${listen_addr} -p ${esc_secret} --path /ws"
      ;;
    brook-wss)
      if [[ "$CERT_MODE" == "acme" ]]; then
        echo "${BIN_DIR}/brook wssserver --domainaddress ${TLS_SNI}:${tport} -p ${esc_secret} --path /ws"
      else
        echo "${BIN_DIR}/brook wssserver --domainaddress ${TLS_SNI}:${tport} -p ${esc_secret} --path /ws --cert ${esc_cert} --certkey ${esc_key}"
      fi
      ;;
    brook-quic)
      if [[ "$CERT_MODE" == "acme" ]]; then
        echo "${BIN_DIR}/brook quicserver --domainaddress ${TLS_SNI}:${tport} -p ${esc_secret}"
      else
        echo "${BIN_DIR}/brook quicserver --domainaddress ${TLS_SNI}:${tport} -p ${esc_secret} --cert ${esc_cert} --certkey ${esc_key}"
      fi
      ;;
  esac
}

render_brook_units() {
  local systemd_dir="${1:-$SYSTEMD_DIR}"
  local lib_dir="${2:-$LIB_DIR}"
  mkdir -p "$systemd_dir" "$lib_dir"

  local esc_secret
  esc_secret="$(systemd_escape "$BROOK_SECRET")"

  if [[ "$ROLE" == "kharej" ]]; then
    local stacks=()
    if [[ "$IP_MODE" == "both" ]]; then
      if [[ "$TUNNEL_PORT_V4" == "$TUNNEL_PORT_V6" ]] || [[ "$PROTOCOL" == "brook-wss" || "$PROTOCOL" == "brook-quic" ]]; then
        if [[ "$TUNNEL_PORT_V4" == "$TUNNEL_PORT_V6" ]]; then
          stacks=("dual")
        else
          stacks=("v4" "v6")
        fi
      else
        stacks=("v4" "v6")
      fi
    elif [[ "$IP_MODE" == "v4" ]]; then
      stacks=("v4")
    else
      stacks=("v6")
    fi

    local st listen_addr tport exec_cmd
    for st in "${stacks[@]}"; do
      if [[ "$st" == "v4" ]]; then
        tport="$TUNNEL_PORT_V4"
        listen_addr="0.0.0.0:${tport}"
      elif [[ "$st" == "v6" ]]; then
        tport="$TUNNEL_PORT_V6"
        # Use [::] wildcard rather than literal IPv6 so 1:1 NATed VPSs do not EADDRNOTAVAIL
        listen_addr="[::]:${tport}"
      else
        tport="$TUNNEL_PORT_V4"
        listen_addr="[::]:${tport}"
      fi
      exec_cmd="$(_build_brook_server_cmd "$listen_addr" "$tport")"
      cat > "${systemd_dir}/tm-brook-server@${st}.service" <<EOF
[Unit]
Description=Tunnel Manager Brook Server (${PROTOCOL} - ${st})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${exec_cmd}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 "${systemd_dir}/tm-brook-server@${st}.service"
    done
    return 0
  fi

  # Iran role: create per-port relay units
  local ports_str
  ports_str="$(parse_ports "$FWD_PORTS")"
  local -a ports
  read -r -a ports <<< "$ports_str"

  local idx=0 port server_args listen_f
  for port in "${ports[@]}"; do
    if [[ "$IP_MODE" == "both" ]]; then
      local p4=$((41000 + idx))
      local p6=$((42000 + idx))
      local s4 s6
      s4="$(_build_brook_relay_server_args "$KHAREJ_IPV4" "$TUNNEL_PORT_V4")"
      s6="$(_build_brook_relay_server_args "$KHAREJ_IPV6" "$TUNNEL_PORT_V6")"

      cat > "${systemd_dir}/tm-brook-relay@v4-${port}.service" <<EOF
[Unit]
Description=Tunnel Manager Brook Relay v4 (Port ${port} -> 127.0.0.1:${port})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/brook relayoverbrook -f 127.0.0.1:${p4} -t 127.0.0.1:${port} ${s4} -p ${esc_secret}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 "${systemd_dir}/tm-brook-relay@v4-${port}.service"

      cat > "${systemd_dir}/tm-brook-relay@v6-${port}.service" <<EOF
[Unit]
Description=Tunnel Manager Brook Relay v6 (Port ${port} -> 127.0.0.1:${port})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/brook relayoverbrook -f 127.0.0.1:${p6} -t 127.0.0.1:${port} ${s6} -p ${esc_secret}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 "${systemd_dir}/tm-brook-relay@v6-${port}.service"
    elif [[ "$IP_MODE" == "v4" ]]; then
      server_args="$(_build_brook_relay_server_args "$KHAREJ_IPV4" "$TUNNEL_PORT_V4")"
      listen_f="0.0.0.0:${port}"
      cat > "${systemd_dir}/tm-brook-relay@v4-${port}.service" <<EOF
[Unit]
Description=Tunnel Manager Brook Relay v4 (Port ${port})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/brook relayoverbrook -f ${listen_f} -t 127.0.0.1:${port} ${server_args} -p ${esc_secret}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 "${systemd_dir}/tm-brook-relay@v4-${port}.service"
    else
      server_args="$(_build_brook_relay_server_args "$KHAREJ_IPV6" "$TUNNEL_PORT_V6")"
      listen_f="[::]:${port}"
      cat > "${systemd_dir}/tm-brook-relay@v6-${port}.service" <<EOF
[Unit]
Description=Tunnel Manager Brook Relay v6 (Port ${port})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/brook relayoverbrook -f ${listen_f} -t 127.0.0.1:${port} ${server_args} -p ${esc_secret}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 "${systemd_dir}/tm-brook-relay@v6-${port}.service"
    fi
    idx=$((idx + 1))
  done
}

render_ligolo_units() {
  local systemd_dir="${1:-$SYSTEMD_DIR}"
  local lib_dir="${2:-$LIB_DIR}"
  mkdir -p "$systemd_dir" "$lib_dir"

  if [[ -x "${BIN_DIR}/ligolo-proxy" || -x "${BIN_DIR}/ligolo-agent" ]]; then
    probe_ligolo_flags "${BIN_DIR}/ligolo-proxy" "${BIN_DIR}/ligolo-agent"
  fi

  local stacks=()
  case "$IP_MODE" in
    v4) stacks=("v4") ;;
    v6) stacks=("v6") ;;
    both) stacks=("v4" "v6") ;;
  esac

  local cert_file="${CERT_DIR}/ligolo.crt"
  local key_file="${CERT_DIR}/ligolo.key"
  local req_cert_arg=""
  if [[ "$CERT_MODE" == "custom" && -n "$CUSTOM_CERT_PATH" && -n "$CUSTOM_KEY_PATH" ]]; then
    cert_file="$CUSTOM_CERT_PATH"
    key_file="$CUSTOM_KEY_PATH"
    req_cert_arg="--require-cert"
  elif [[ "$ROLE" == "iran" && "$DIRECTION" == "reverse" ]]; then
    req_cert_arg="--require-cert"
  fi
  local esc_cert esc_key
  esc_cert="$(systemd_escape "$cert_file")"
  esc_key="$(systemd_escape "$key_file")"

  local st tport iran_ip kharej_ip iface route_tbl laddr connect_arg trust_arg header_arg
  for st in "${stacks[@]}"; do
    if [[ "$st" == "v4" ]]; then
      tport="$TUNNEL_PORT_V4"
      iran_ip="$IRAN_IPV4"
      kharej_ip="$KHAREJ_IPV4"
      if [[ "$IP_MODE" == "both" ]]; then
        iface="ligolo4"
        route_tbl="104"
      else
        iface="ligolo"
        route_tbl="main"
      fi
    else
      tport="$TUNNEL_PORT_V6"
      iran_ip="$IRAN_IPV6"
      kharej_ip="$KHAREJ_IPV6"
      if [[ "$IP_MODE" == "both" ]]; then
        iface="ligolo6"
        route_tbl="106"
      else
        iface="ligolo"
        route_tbl="main"
      fi
    fi

    if [[ "$ROLE" == "iran" ]]; then
      local extra_direct=""
      if [[ "$DIRECTION" == "reverse" ]]; then
        if [[ "$st" == "v4" ]]; then
          laddr="0.0.0.0:${tport}"
        else
          # Bind [::] (dual-stack ports differ in both mode) to work behind 1:1 IPv6 NAT
          laddr="[::]:${tport}"
        fi
      else
        if [[ "$st" == "v4" ]]; then
          laddr="127.0.0.1:11601"
        else
          laddr="127.0.0.1:11602"
        fi
        extra_direct="--connect-target $(format_host_port "$kharej_ip" "$tport")"
      fi

      cat > "${systemd_dir}/tm-ligolo-proxy@${st}.service" <<EOF
[Unit]
Description=Tunnel Manager Ligolo Proxy (${PROTOCOL}/${DIRECTION} - ${st})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 ${lib_dir}/ligolo-ctl.py --proxy-bin ${BIN_DIR}/ligolo-proxy --laddr ${laddr} --cert ${esc_cert} --key ${esc_key} ${req_cert_arg} --iface ${iface} --route-table ${route_tbl} --mode ${DIRECTION} --start-cmd ${LIGOLO_START_CMD} --status-file ${RUN_DIR}/ligolo-${st}.status ${extra_direct}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 "${systemd_dir}/tm-ligolo-proxy@${st}.service"
    else
      # Kharej role: ligolo-agent
      if [[ "$DIRECTION" == "reverse" ]]; then
        local target_ep
        target_ep="$(format_host_port "$iran_ip" "$tport")"
        if [[ "$PROTOCOL" == "ligolo-wss" ]]; then
          connect_arg="wss://${target_ep}"
        else
          connect_arg="${target_ep}"
        fi
        if [[ -n "$LIGOLO_FINGERPRINT" ]]; then
          trust_arg="-accept-fingerprint ${LIGOLO_FINGERPRINT}"
        else
          trust_arg="${LIGOLO_IGNORE_FLAG}"
        fi
        header_arg=""
        if [[ "$PROTOCOL" == "ligolo-wss" && -n "$WS_HEADER" ]]; then
          header_arg="-header $(systemd_escape "$WS_HEADER")"
        fi
        cat > "${systemd_dir}/tm-ligolo-agent@${st}.service" <<EOF
[Unit]
Description=Tunnel Manager Ligolo Agent Reverse (${PROTOCOL} - ${st})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/ligolo-agent -connect ${connect_arg} ${trust_arg} ${header_arg}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
        chmod 644 "${systemd_dir}/tm-ligolo-agent@${st}.service"
      else
        # Direct bind mode
        local bind_addr cert_args=""
        if [[ "$st" == "v4" ]]; then
          bind_addr="0.0.0.0:${tport}"
        else
          bind_addr="[::]:${tport}"
        fi
        if [[ "$LIGOLO_BIND_SUPPORTS_CERT" == "1" && -s "$cert_file" && -s "$key_file" ]]; then
          cert_args="-certfile ${esc_cert} -keyfile ${esc_key}"
        fi
        cat > "${systemd_dir}/tm-ligolo-agent@${st}.service" <<EOF
[Unit]
Description=Tunnel Manager Ligolo Agent Direct Bind (${st})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_DIR}/ligolo-agent -bind ${bind_addr} ${cert_args}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
        chmod 644 "${systemd_dir}/tm-ligolo-agent@${st}.service"
      fi
    fi
  done
}

render_socat_units() {
  local systemd_dir="${1:-$SYSTEMD_DIR}"
  local lib_dir="${2:-$LIB_DIR}"
  local run_dir="${3:-$RUN_DIR}"
  mkdir -p "$systemd_dir" "$lib_dir"

  cat > "${lib_dir}/socat-v6-wrap.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
PORT="\${1:?port required}"
MODE="\${2:?mode required}"
PRIMARY_TARGET="\${3:?primary target required}"
FALLBACK_TARGET="\${4:-}"
RUN_DIR="${run_dir}"

PIDS=()
cleanup() {
  for p in "\${PIDS[@]}"; do
    kill "\$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup TERM INT EXIT

ov=""
if [[ -r "\${RUN_DIR}/override.state" ]]; then
  ov="\$(cat "\${RUN_DIR}/override.state" 2>/dev/null || true)"
fi

TARGET="\$PRIMARY_TARGET"
EXTRA_SOCKOPTS=""

if [[ "\$MODE" == "brook-both" ]]; then
  if [[ "\$ov" == "v4" && -n "\$FALLBACK_TARGET" ]]; then
    TARGET="\$FALLBACK_TARGET"
  fi
elif [[ "\$MODE" == "ligolo-both" ]]; then
  so_mark_opt="\$(python3 -c 'import socket; print(f"{socket.SOL_SOCKET}:{socket.SO_MARK}")')"
  if [[ "\$ov" == "v4" ]]; then
    EXTRA_SOCKOPTS="setsockopt-int=\${so_mark_opt}:104"
  else
    EXTRA_SOCKOPTS="setsockopt-int=\${so_mark_opt}:106"
  fi
fi

TCP_TARGET="TCP4:\${TARGET}"
UDP_TARGET="UDP4:\${TARGET}"
if [[ -n "\$EXTRA_SOCKOPTS" ]]; then
  TCP_TARGET="\${TCP_TARGET},\${EXTRA_SOCKOPTS}"
  UDP_TARGET="\${UDP_TARGET},\${EXTRA_SOCKOPTS}"
fi

socat "TCP6-LISTEN:\${PORT},ipv6only=1,reuseaddr,fork" "\$TCP_TARGET" &
PIDS+=(\$!)
socat -T 30 "UDP6-LISTEN:\${PORT},ipv6only=1,reuseaddr,fork" "\$UDP_TARGET" &
PIDS+=(\$!)
wait -n
EOF
  chmod 755 "${lib_dir}/socat-v6-wrap.sh"

  [[ "$ROLE" == "iran" ]] || return 0
  if [[ "$CORE" == "brook" && "$IP_MODE" != "both" ]]; then
    return 0
  fi

  local ports_str
  ports_str="$(parse_ports "$FWD_PORTS")"
  local -a ports
  read -r -a ports <<< "$ports_str"

  local idx=0 port mode primary_t fallback_t after_dep
  for port in "${ports[@]}"; do
    if [[ "$CORE" == "brook" ]]; then
      mode="brook-both"
      primary_t="127.0.0.1:$((42000 + idx))"
      fallback_t="127.0.0.1:$((41000 + idx))"
      after_dep="network-online.target tm-brook-relay@v6-${port}.service"
    elif [[ "$IP_MODE" == "both" ]]; then
      mode="ligolo-both"
      primary_t="240.0.0.1:${port}"
      fallback_t="240.0.0.1:${port}"
      after_dep="network-online.target tm-ligolo-proxy@v6.service"
    else
      mode="ligolo-single"
      primary_t="240.0.0.1:${port}"
      fallback_t=""
      after_dep="network-online.target tm-ligolo-proxy@${IP_MODE}.service"
    fi

    cat > "${systemd_dir}/tm-socat-v6@${port}.service" <<EOF
[Unit]
Description=Tunnel Manager IPv6 Ingress Forwarder (Port ${port})
After=${after_dep}
Wants=network-online.target

[Service]
Type=simple
ExecStart=${lib_dir}/socat-v6-wrap.sh ${port} ${mode} ${primary_t} ${fallback_t}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "${systemd_dir}/tm-socat-v6@${port}.service"
    idx=$((idx + 1))
  done
}

render_fw_flush() {
  local dest_path="${1:-${LIB_DIR}/fw-flush.sh}"
  mkdir -p "$(dirname "$dest_path")"
  cat > "$dest_path" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail

KEEP_TUNS=0
if [[ "${1:-}" == "--keep-tuns" ]]; then
  KEEP_TUNS=1
fi

unlink_chain() {
  local tool="$1" table="$2" parent="$3" chain="$4"
  while "$tool" -t "$table" -D "$parent" -j "$chain" >/dev/null 2>&1; do :; done
  "$tool" -t "$table" -F "$chain" >/dev/null 2>&1 || true
  "$tool" -t "$table" -X "$chain" >/dev/null 2>&1 || true
}

if command -v iptables >/dev/null 2>&1; then
  unlink_chain iptables filter INPUT TM_INPUT
  unlink_chain iptables filter FORWARD TM_FORWARD
  unlink_chain iptables nat PREROUTING TM_PREROUTING
  unlink_chain iptables nat POSTROUTING TM_POSTROUTING
  unlink_chain iptables mangle PREROUTING TM_MANGLE
fi

if command -v ip6tables >/dev/null 2>&1; then
  unlink_chain ip6tables filter INPUT TM_INPUT
  unlink_chain ip6tables filter FORWARD TM_FORWARD
fi

if [[ "$KEEP_TUNS" == "0" ]] && command -v ip >/dev/null 2>&1; then
  while ip rule del priority 1040 >/dev/null 2>&1; do :; done
  while ip rule del priority 1060 >/dev/null 2>&1; do :; done
  ip route flush table 104 >/dev/null 2>&1 || true
  ip route flush table 106 >/dev/null 2>&1 || true
  ip route del 240.0.0.1/32 dev ligolo >/dev/null 2>&1 || true
  for tun in ligolo ligolo4 ligolo6; do
    ip link delete "$tun" >/dev/null 2>&1 || true
  done
fi

exit 0
EOF
  chmod 755 "$dest_path"
}

render_fw_apply() {
  local dest_path="${1:-${LIB_DIR}/fw-apply.sh}"
  local flush_path="${2:-${LIB_DIR}/fw-flush.sh}"
  mkdir -p "$(dirname "$dest_path")"

  local ssh_ports_str
  ssh_ports_str="$(detect_ssh_ports)"
  local bare_iran_v6 bare_kharej_v6
  bare_iran_v6="$(normalize_ipv6 "$IRAN_IPV6")"
  bare_kharej_v6="$(normalize_ipv6 "$KHAREJ_IPV6")"

  local ports_csv=""
  if [[ "$ROLE" == "iran" && -n "$FWD_PORTS" ]]; then
    ports_csv="$(parse_ports "$FWD_PORTS")"
  fi

  cat > "$dest_path" <<EOF
#!/usr/bin/env bash
set -euo pipefail

OVERRIDE_STACK="\${1:-}"
FLUSH_OPT="\${2:-}"
FLUSH_BIN=$(printf '%q' "$flush_path")
ROLE=$(printf '%q' "$ROLE")
CORE=$(printf '%q' "$CORE")
PROTOCOL=$(printf '%q' "$PROTOCOL")
DIRECTION=$(printf '%q' "$DIRECTION")
IP_MODE=$(printf '%q' "$IP_MODE")
IRAN_IPV4=$(printf '%q' "$IRAN_IPV4")
IRAN_IPV6=$(printf '%q' "$bare_iran_v6")
KHAREJ_IPV4=$(printf '%q' "$KHAREJ_IPV4")
KHAREJ_IPV6=$(printf '%q' "$bare_kharej_v6")
TUNNEL_PORT_V4=$(printf '%q' "$TUNNEL_PORT_V4")
TUNNEL_PORT_V6=$(printf '%q' "$TUNNEL_PORT_V6")
DUAL_STACK_POLICY=$(printf '%q' "$DUAL_STACK_POLICY")
SSH_PORTS=$(printf '%q' "$ssh_ports_str")
PORTS_STR=$(printf '%q' "$ports_csv")

# Clean prior TM_* rules; preserve TUN interfaces when --keep-tuns or failover override is active
if [[ -n "\$OVERRIDE_STACK" || "\$FLUSH_OPT" == "--keep-tuns" ]]; then
  "\$FLUSH_BIN" --keep-tuns
else
  "\$FLUSH_BIN"
fi

ensure_chain() {
  local tool="\$1" table="\$2" parent="\$3" chain="\$4"
  "\$tool" -t "\$table" -N "\$chain" 2>/dev/null || "\$tool" -t "\$table" -F "\$chain"
  if ! "\$tool" -t "\$table" -C "\$parent" -j "\$chain" >/dev/null 2>&1; then
    "\$tool" -t "\$table" -I "\$parent" 1 -j "\$chain"
  fi
}

ensure_chain iptables filter INPUT TM_INPUT
ensure_chain iptables filter FORWARD TM_FORWARD
ensure_chain iptables nat PREROUTING TM_PREROUTING
ensure_chain iptables nat POSTROUTING TM_POSTROUTING
ensure_chain iptables mangle PREROUTING TM_MANGLE

if [[ "\$IP_MODE" == "v6" || "\$IP_MODE" == "both" ]] && command -v ip6tables >/dev/null 2>&1; then
  ensure_chain ip6tables filter INPUT TM_INPUT
  ensure_chain ip6tables filter FORWARD TM_FORWARD
fi

# Ligolo-ng Peer-IP allowlist (prevents unauthenticated internet hijack of TUN)
if [[ "\$CORE" == "ligolo" ]]; then
  if [[ "\$ROLE" == "iran" && "\$DIRECTION" == "reverse" ]]; then
    if [[ ( "\$IP_MODE" == "v4" || "\$IP_MODE" == "both" ) && -n "\$KHAREJ_IPV4" ]]; then
      iptables -t filter -A TM_INPUT -s "\$KHAREJ_IPV4" -p tcp --dport "\$TUNNEL_PORT_V4" -j ACCEPT
      iptables -t filter -A TM_INPUT -p tcp --dport "\$TUNNEL_PORT_V4" -j DROP
    fi
    if [[ ( "\$IP_MODE" == "v6" || "\$IP_MODE" == "both" ) && -n "\$KHAREJ_IPV6" ]] && command -v ip6tables >/dev/null 2>&1; then
      ip6tables -t filter -A TM_INPUT -s "\$KHAREJ_IPV6" -p tcp --dport "\$TUNNEL_PORT_V6" -j ACCEPT
      ip6tables -t filter -A TM_INPUT -p tcp --dport "\$TUNNEL_PORT_V6" -j DROP
    fi
  elif [[ "\$ROLE" == "kharej" && "\$DIRECTION" == "direct" ]]; then
    if [[ ( "\$IP_MODE" == "v4" || "\$IP_MODE" == "both" ) && -n "\$IRAN_IPV4" ]]; then
      iptables -t filter -A TM_INPUT -s "\$IRAN_IPV4" -p tcp --dport "\$TUNNEL_PORT_V4" -j ACCEPT
      iptables -t filter -A TM_INPUT -p tcp --dport "\$TUNNEL_PORT_V4" -j DROP
    fi
    if [[ ( "\$IP_MODE" == "v6" || "\$IP_MODE" == "both" ) && -n "\$IRAN_IPV6" ]] && command -v ip6tables >/dev/null 2>&1; then
      ip6tables -t filter -A TM_INPUT -s "\$IRAN_IPV6" -p tcp --dport "\$TUNNEL_PORT_V6" -j ACCEPT
      ip6tables -t filter -A TM_INPUT -p tcp --dport "\$TUNNEL_PORT_V6" -j DROP
    fi
  fi
fi

# Iran ingress port forwarding & policy routing
if [[ "\$ROLE" == "iran" && -n "\$PORTS_STR" ]]; then
  read -r -a PORTS <<< "\$PORTS_STR"

  # Protect active SSH ports from NAT/mangle hijack
  for sp in \$SSH_PORTS; do
    iptables -t nat -A TM_PREROUTING -p tcp --dport "\$sp" -j RETURN
    iptables -t mangle -A TM_MANGLE -p tcp --dport "\$sp" -j RETURN
  done

  effective_policy="\$DUAL_STACK_POLICY"
  if [[ -n "\$OVERRIDE_STACK" ]]; then
    effective_policy="\$OVERRIDE_STACK"
  fi

  if [[ "\$CORE" == "brook" && "\$IP_MODE" == "both" ]]; then
    sysctl -w net.ipv4.conf.all.route_localnet=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.default.route_localnet=1 >/dev/null 2>&1 || true
    idx=0
    for port in "\${PORTS[@]}"; do
      p4=\$((41000 + idx))
      p6=\$((42000 + idx))
      for proto in tcp udp; do
        if [[ "\$effective_policy" == "roundrobin" ]]; then
          iptables -t nat -A TM_PREROUTING -m addrtype --dst-type LOCAL -p "\$proto" --dport "\$port" -m statistic --mode nth --every 2 --packet 0 -j DNAT --to-destination "127.0.0.1:\${p4}"
          iptables -t nat -A TM_PREROUTING -m addrtype --dst-type LOCAL -p "\$proto" --dport "\$port" -j DNAT --to-destination "127.0.0.1:\${p6}"
        elif [[ "\$effective_policy" == "v6" ]]; then
          iptables -t nat -A TM_PREROUTING -m addrtype --dst-type LOCAL -p "\$proto" --dport "\$port" -j DNAT --to-destination "127.0.0.1:\${p6}"
        else
          iptables -t nat -A TM_PREROUTING -m addrtype --dst-type LOCAL -p "\$proto" --dport "\$port" -j DNAT --to-destination "127.0.0.1:\${p4}"
        fi
      done
      idx=\$((idx + 1))
    done
  elif [[ "\$CORE" == "ligolo" ]]; then
    if [[ "\$IP_MODE" == "both" ]]; then
      ip tuntap add user root mode tun ligolo4 >/dev/null 2>&1 || true
      ip tuntap add user root mode tun ligolo6 >/dev/null 2>&1 || true
      ip link set ligolo4 up >/dev/null 2>&1 || true
      ip link set ligolo6 up >/dev/null 2>&1 || true
      ip route replace 240.0.0.1/32 dev ligolo4 table 104
      ip route replace 240.0.0.1/32 dev ligolo6 table 106
      while ip rule del priority 1040 >/dev/null 2>&1; do :; done
      while ip rule del priority 1060 >/dev/null 2>&1; do :; done
      ip rule add fwmark 104 table 104 priority 1040
      ip rule add fwmark 106 table 106 priority 1060

      # Scope CONNMARK save/restore strictly to marks 104 (0x68) & 106 (0x6a) matching 0x60/0xf0
      iptables -t mangle -A TM_MANGLE -m connmark --mark 0x60/0xf0 -j CONNMARK --restore-mark
      for port in "\${PORTS[@]}"; do
        for proto in tcp udp; do
          if [[ "\$effective_policy" == "roundrobin" ]]; then
            iptables -t mangle -A TM_MANGLE -p "\$proto" --dport "\$port" -m mark ! --mark 0x60/0xf0 -m statistic --mode nth --every 2 --packet 0 -j MARK --set-mark 104
            iptables -t mangle -A TM_MANGLE -p "\$proto" --dport "\$port" -m mark ! --mark 0x60/0xf0 -j MARK --set-mark 106
          elif [[ "\$effective_policy" == "v6" ]]; then
            iptables -t mangle -A TM_MANGLE -p "\$proto" --dport "\$port" -m mark ! --mark 0x60/0xf0 -j MARK --set-mark 106
          else
            iptables -t mangle -A TM_MANGLE -p "\$proto" --dport "\$port" -m mark ! --mark 0x60/0xf0 -j MARK --set-mark 104
          fi
          iptables -t nat -A TM_PREROUTING -m addrtype --dst-type LOCAL -p "\$proto" --dport "\$port" -j DNAT --to-destination "240.0.0.1:\${port}"
        done
      done
      iptables -t mangle -A TM_MANGLE -m mark --mark 0x60/0xf0 -j CONNMARK --save-mark
      iptables -t nat -A TM_POSTROUTING -d 240.0.0.1/32 -o ligolo4 -j MASQUERADE
      iptables -t nat -A TM_POSTROUTING -d 240.0.0.1/32 -o ligolo6 -j MASQUERADE
      iptables -t filter -A TM_FORWARD -d 240.0.0.1/32 -o ligolo4 -j ACCEPT
      iptables -t filter -A TM_FORWARD -d 240.0.0.1/32 -o ligolo6 -j ACCEPT
      iptables -t filter -A TM_FORWARD -i ligolo4 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
      iptables -t filter -A TM_FORWARD -i ligolo6 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    else
      ip tuntap add user root mode tun ligolo >/dev/null 2>&1 || true
      ip link set ligolo up >/dev/null 2>&1 || true
      ip route replace 240.0.0.1/32 dev ligolo
      for port in "\${PORTS[@]}"; do
        for proto in tcp udp; do
          iptables -t nat -A TM_PREROUTING -m addrtype --dst-type LOCAL -p "\$proto" --dport "\$port" -j DNAT --to-destination "240.0.0.1:\${port}"
        done
      done
      iptables -t nat -A TM_POSTROUTING -d 240.0.0.1/32 -o ligolo -j MASQUERADE
      iptables -t filter -A TM_FORWARD -d 240.0.0.1/32 -o ligolo -j ACCEPT
      iptables -t filter -A TM_FORWARD -i ligolo -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    fi
  fi
fi
EOF
  chmod 755 "$dest_path"
}

render_health_failover() {
  local dest_path="${1:-${LIB_DIR}/health-failover.sh}"
  local systemd_dir="${2:-$SYSTEMD_DIR}"
  mkdir -p "$(dirname "$dest_path")" "$systemd_dir"

  cat > "$dest_path" <<EOF
#!/usr/bin/env bash
set -uo pipefail

CONF=$(printf '%q' "$CONFIG_FILE")
FW_APPLY=$(printf '%q' "${LIB_DIR}/fw-apply.sh")
RUN_DIR=$(printf '%q' "$RUN_DIR")

# shellcheck source=/dev/null
source "\$CONF"

check_stack_up() {
  local stack="\$1"
  if [[ "\$CORE" == "ligolo" ]]; then
    local st_file="\${RUN_DIR}/ligolo-\${stack}.status"
    [[ -r "\$st_file" ]] && grep -q "^STATE=CONNECTED" "\$st_file"
    return \$?
  else
    local host port
    if [[ "\$stack" == "v4" ]]; then
      host="\$KHAREJ_IPV4"
      port="\$TUNNEL_PORT_V4"
    else
      host="\$(sed 's/^\\[//; s/\\]\$//' <<< "\$KHAREJ_IPV6")"
      port="\$TUNNEL_PORT_V6"
    fi
    if [[ "\$PROTOCOL" == "brook-quic" ]]; then
      ping -c 1 -W 2 "\$host" >/dev/null 2>&1
    else
      python3 -c 'import socket,sys; f=socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET; s=socket.socket(f,socket.SOCK_STREAM); s.settimeout(3); s.connect((sys.argv[1],int(sys.argv[2]))); s.close()' "\$host" "\$port" >/dev/null 2>&1
    fi
    return \$?
  fi
}

LAST_MODE="__INIT__"
while true; do
  v4_ok=0
  v6_ok=0
  check_stack_up v4 && v4_ok=1
  check_stack_up v6 && v6_ok=1

  target_mode=""
  if (( v4_ok == 1 && v6_ok == 1 )); then
    target_mode=""
  elif (( v4_ok == 1 && v6_ok == 0 )); then
    target_mode="v4"
  elif (( v4_ok == 0 && v6_ok == 1 )); then
    target_mode="v6"
  else
    target_mode=""
  fi

  if [[ "\$target_mode" != "\$LAST_MODE" ]]; then
    mkdir -p "\$RUN_DIR"
    if [[ "\$LAST_MODE" != "__INIT__" || -n "\$target_mode" ]]; then
      printf '%s' "\$target_mode" > "\${RUN_DIR}/override.state"
      "\$FW_APPLY" "\$target_mode" --keep-tuns || true
      if [[ "\$LAST_MODE" != "__INIT__" ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl restart 'tm-socat-v6@*.service' >/dev/null 2>&1 || true
      fi
    fi
    LAST_MODE="\$target_mode"
  fi
  sleep 10
done
EOF
  chmod 755 "$dest_path"

  if [[ "$ROLE" == "iran" && "$IP_MODE" == "both" ]]; then
    cat > "${systemd_dir}/tm-health-failover.service" <<EOF
[Unit]
Description=Tunnel Manager Dual-Stack Health & Failover Watchdog
After=network-online.target

[Service]
Type=simple
ExecStart=${dest_path}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "${systemd_dir}/tm-health-failover.service"
  fi
}

stop_all_tunnels() {
  local systemd_dir="${1:-$SYSTEMD_DIR}"
  local lib_dir="${2:-$LIB_DIR}"
  if command -v systemctl >/dev/null 2>&1; then
    local unit_file unit_name
    shopt -s nullglob
    for unit_file in "${systemd_dir}"/tm-*.service; do
      unit_name="$(basename "$unit_file")"
      [[ "$unit_name" == *"@.service" ]] && continue
      systemctl stop "$unit_name" >/dev/null 2>&1 || true
      systemctl disable "$unit_name" >/dev/null 2>&1 || true
    done
    shopt -u nullglob
    rm -f "${systemd_dir}"/tm-*.service
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed 'tm-*' >/dev/null 2>&1 || true
  fi
  if [[ -x "${lib_dir}/fw-flush.sh" ]]; then
    "${lib_dir}/fw-flush.sh" || true
  else
    local tmp_flush
    tmp_flush="$(mktemp)"
    render_fw_flush "$tmp_flush"
    "$tmp_flush" || true
    rm -f "$tmp_flush"
  fi
}

deploy_tunnel() {
  load_config "$CONFIG_FILE"
  validate_core_protocol_direction "$CORE" "$PROTOCOL" "$DIRECTION" || {
    log_err "Invalid core/protocol/direction combination: ${CORE} / ${PROTOCOL} / ${DIRECTION}"
    return 1
  }

  local ssh_ports tports
  ssh_ports="$(detect_ssh_ports)"
  if [[ "$IP_MODE" == "v4" ]]; then
    tports="$TUNNEL_PORT_V4"
  elif [[ "$IP_MODE" == "v6" ]]; then
    tports="$TUNNEL_PORT_V6"
  else
    tports="${TUNNEL_PORT_V4},${TUNNEL_PORT_V6}"
  fi

  if [[ "$ROLE" == "iran" ]]; then
    validate_disjoint_ports "$FWD_PORTS" "$tports" "$ssh_ports" || return 1
  else
    validate_disjoint_ports "" "$tports" "$ssh_ports" || return 1
  fi

  ensure_dependencies
  stop_all_tunnels "$SYSTEMD_DIR" "$LIB_DIR"
  mkdir -p "$CONF_DIR" "$CERT_DIR" "$LIB_DIR" "$RUN_DIR"
  rm -f "${RUN_DIR}/override.state" "${RUN_DIR}"/ligolo-*.status

  if [[ "$CORE" == "brook" && ( "$PROTOCOL" == "brook-wss" || "$PROTOCOL" == "brook-quic" ) && "$CERT_MODE" == "selfsigned" ]]; then
    ensure_tls_certs "$CERT_DIR" "$TLS_SNI" "brook"
  fi
  if [[ "$CORE" == "ligolo" && "$CERT_MODE" == "selfsigned" ]]; then
    ensure_tls_certs "$CERT_DIR" "$TLS_SNI" "ligolo"
    if [[ "$ROLE" == "iran" && "$DIRECTION" == "reverse" ]]; then
      LIGOLO_FINGERPRINT="$(get_cert_sha256 "${CERT_DIR}/ligolo.crt")"
      save_config "$CONFIG_FILE"
    fi
  fi

  render_ligolo_ctl "${LIB_DIR}/ligolo-ctl.py"
  render_fw_flush "${LIB_DIR}/fw-flush.sh"
  render_fw_apply "${LIB_DIR}/fw-apply.sh" "${LIB_DIR}/fw-flush.sh"

  if [[ "$CORE" == "brook" ]]; then
    render_brook_units "$SYSTEMD_DIR" "$LIB_DIR"
  else
    render_ligolo_units "$SYSTEMD_DIR" "$LIB_DIR"
  fi
  render_socat_units "$SYSTEMD_DIR" "$LIB_DIR" "$RUN_DIR"
  render_health_failover "${LIB_DIR}/health-failover.sh" "$SYSTEMD_DIR"

  apply_sysctl_tuning "$SYSCTL_FILE"
  "${LIB_DIR}/fw-apply.sh"

  systemctl daemon-reload
  local unit_file unit_name
  shopt -s nullglob
  for unit_file in "${SYSTEMD_DIR}"/tm-*.service; do
    unit_name="$(basename "$unit_file")"
    [[ "$unit_name" == *"@.service" || "$unit_name" == "tm-iperf3.service" ]] && continue
    systemctl enable --now "$unit_name"
  done
  shopt -u nullglob

  cat > "$STATE_FILE" <<EOF
ACTIVE=1
ROLE=${ROLE}
CORE=${CORE}
PROTOCOL=${PROTOCOL}
DIRECTION=${DIRECTION}
IP_MODE=${IP_MODE}
FWD_PORTS=${FWD_PORTS}
UPDATED_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
EOF
  log_ok "Tunnel deployed successfully (${ROLE} | ${CORE}/${PROTOCOL} | ${DIRECTION} | ${IP_MODE})."
}

uninstall_all() {
  local remove_bins="${1:-0}"
  log_info "Stopping all Tunnel Manager services and cleaning network rules..."
  stop_all_tunnels "$SYSTEMD_DIR" "$LIB_DIR"
  rm -rf "$CONF_DIR" "$LIB_DIR" "$RUN_DIR"
  rm -f "$SYSCTL_FILE"
  sysctl --system >/dev/null 2>&1 || true

  if [[ "$remove_bins" == "1" ]]; then
    rm -f "${BIN_DIR}/brook" "${BIN_DIR}/ligolo-proxy" "${BIN_DIR}/ligolo-agent" "$SELF_BIN"
    log_ok "Core binaries and CLI wrapper removed."
  fi
  log_ok "Complete uninstall finished cleanly."
}

auto_detect_ipv4() {
  local ip=""
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  if ! validate_ipv4 "$ip"; then
    ip="$(curl -4fsS --connect-timeout 3 https://api.ipify.org 2>/dev/null || true)"
  fi
  validate_ipv4 "$ip" && echo "$ip" || true
}

auto_detect_ipv6() {
  local ip=""
  ip="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6 / && !/temporary/ {sub(/\/.*/,"",$2); print $2; exit}' || true)"
  if ! validate_ipv6 "$ip"; then
    ip="$(curl -6fsS --connect-timeout 3 https://api64.ipify.org 2>/dev/null || true)"
  fi
  validate_ipv6 "$ip" && normalize_ipv6 "$ip" || true
}

prompt_val() {
  local prompt_text="$1" default_val="${2:-}" ans=""
  if [[ -n "$default_val" ]]; then
    read -r -p "${prompt_text} [${default_val}]: " ans
    echo "${ans:-$default_val}"
  else
    read -r -p "${prompt_text}: " ans
    echo "$ans"
  fi
}

prompt_secret() {
  local default_val="${1:-}" ans=""
  if [[ -z "$default_val" ]]; then
    default_val="$(openssl rand -hex 12 2>/dev/null || echo "tmsecret2026")"
  fi
  read -r -p "Brook Password / Secret [${default_val}]: " ans
  echo "${ans:-$default_val}"
}

prompt_core_protocol_direction() {
  echo ""
  echo "Select Tunnel Core & Protocol:"
  echo "  1) Brook      - Native (TCP+UDP, highest raw speed)     [Direct only]"
  echo "  2) Brook      - WebSocket (ws://)                       [Direct only]"
  echo "  3) Brook      - Secure WebSocket (wss:// TLS)           [Direct only]"
  echo "  4) Brook      - QUIC (UDP multiplexed TLS)              [Direct only]"
  echo "  5) Ligolo-ng  - TCP+TLS (TUN interface)                 [Direct or Reverse]"
  echo "  6) Ligolo-ng  - WebSocket Secure (wss:// TUN)           [Reverse only]"
  local ch=""
  while true; do
    read -r -p "Choice [1-6]: " ch
    case "$ch" in
      1) CORE="brook"; PROTOCOL="brook-native"; DIRECTION="direct"; break ;;
      2) CORE="brook"; PROTOCOL="brook-ws";     DIRECTION="direct"; break ;;
      3) CORE="brook"; PROTOCOL="brook-wss";    DIRECTION="direct"; break ;;
      4) CORE="brook"; PROTOCOL="brook-quic";   DIRECTION="direct"; break ;;
      5)
        CORE="ligolo"; PROTOCOL="ligolo-tls"
        local dch=""
        echo "  Direction for Ligolo-ng TLS:"
        echo "    1) Reverse (Kharej agent connects -> Iran proxy listens) [Recommended]"
        echo "    2) Direct  (Iran proxy connects  -> Kharej agent binds)"
        read -r -p "  Direction [1-2, default 1]: " dch
        if [[ "$dch" == "2" ]]; then DIRECTION="direct"; else DIRECTION="reverse"; fi
        break
        ;;
      6) CORE="ligolo"; PROTOCOL="ligolo-wss";   DIRECTION="reverse"; break ;;
      *) log_warn "Invalid choice. Enter 1-6." ;;
    esac
  done
}

prompt_ip_mode_and_endpoints() {
  local role="$1"
  echo ""
  echo "Select Tunnel IP Transport Mode:"
  echo "  1) IPv4 only"
  echo "  2) IPv6 only"
  echo "  3) Both IPv4 + IPv6 simultaneously (Dual-Stack)"
  local im=""
  while true; do
    read -r -p "IP Mode [1-3, default 3]: " im
    case "${im:-3}" in
      1) IP_MODE="v4"; break ;;
      2) IP_MODE="v6"; break ;;
      3) IP_MODE="both"; break ;;
      *) log_warn "Enter 1, 2, or 3." ;;
    esac
  done

  if [[ "$IP_MODE" == "both" ]]; then
    echo "Dual-Stack Ingress Policy on Iran:"
    echo "  1) split      (IPv4 users -> v4 tunnel, IPv6 users -> v6 tunnel + failover)"
    echo "  2) roundrobin (50/50 IPv4 balance across v4 & v6 tunnels + failover)"
    local dp=""
    read -r -p "Policy [1-2, default 1]: " dp
    if [[ "$dp" == "2" ]]; then DUAL_STACK_POLICY="roundrobin"; else DUAL_STACK_POLICY="split"; fi
  fi

  local det_v4 det_v6
  det_v4="$(auto_detect_ipv4)"
  det_v6="$(auto_detect_ipv6)"

  local ssh_ports_list
  ssh_ports_list="$(detect_ssh_ports)"

  if [[ "$IP_MODE" == "v4" || "$IP_MODE" == "both" ]]; then
    if [[ "$role" == "iran" ]]; then
      while true; do
        IRAN_IPV4="$(prompt_val "This Iran Server IPv4" "${IRAN_IPV4:-$det_v4}")"
        validate_ipv4 "$IRAN_IPV4" && break || log_warn "Invalid IPv4 address."
      done
      while true; do
        KHAREJ_IPV4="$(prompt_val "Peer Kharej Server IPv4" "$KHAREJ_IPV4")"
        validate_ipv4 "$KHAREJ_IPV4" && break || log_warn "Invalid IPv4 address."
      done
    else
      while true; do
        KHAREJ_IPV4="$(prompt_val "This Kharej Server IPv4" "${KHAREJ_IPV4:-$det_v4}")"
        validate_ipv4 "$KHAREJ_IPV4" && break || log_warn "Invalid IPv4 address."
      done
      while true; do
        IRAN_IPV4="$(prompt_val "Peer Iran Server IPv4" "$IRAN_IPV4")"
        validate_ipv4 "$IRAN_IPV4" && break || log_warn "Invalid IPv4 address."
      done
    fi
    while true; do
      TUNNEL_PORT_V4="$(prompt_val "Tunnel Transport Port (IPv4)" "${TUNNEL_PORT_V4:-8443}")"
      if [[ "$TUNNEL_PORT_V4" =~ ^[0-9]+$ ]] && (( 10#$TUNNEL_PORT_V4 >= 1 && 10#$TUNNEL_PORT_V4 <= 65535 )); then
        TUNNEL_PORT_V4="$((10#$TUNNEL_PORT_V4))"
        if validate_disjoint_ports "" "$TUNNEL_PORT_V4" "$ssh_ports_list"; then
          break
        fi
      else
        log_warn "Invalid port."
      fi
    done
  fi

  if [[ "$IP_MODE" == "v6" || "$IP_MODE" == "both" ]]; then
    if [[ "$role" == "iran" ]]; then
      while true; do
        IRAN_IPV6="$(normalize_ipv6 "$(prompt_val "This Iran Server IPv6" "${IRAN_IPV6:-$det_v6}")")"
        validate_ipv6 "$IRAN_IPV6" && break || log_warn "Invalid IPv6 address."
      done
      while true; do
        KHAREJ_IPV6="$(normalize_ipv6 "$(prompt_val "Peer Kharej Server IPv6" "$KHAREJ_IPV6")")"
        validate_ipv6 "$KHAREJ_IPV6" && break || log_warn "Invalid IPv6 address."
      done
    else
      while true; do
        KHAREJ_IPV6="$(normalize_ipv6 "$(prompt_val "This Kharej Server IPv6" "${KHAREJ_IPV6:-$det_v6}")")"
        validate_ipv6 "$KHAREJ_IPV6" && break || log_warn "Invalid IPv6 address."
      done
      while true; do
        IRAN_IPV6="$(normalize_ipv6 "$(prompt_val "Peer Iran Server IPv6" "$IRAN_IPV6")")"
        validate_ipv6 "$IRAN_IPV6" && break || log_warn "Invalid IPv6 address."
      done
    fi
    while true; do
      local def_v6p="${TUNNEL_PORT_V6:-8444}"
      if [[ "$IP_MODE" == "both" && "$def_v6p" == "$TUNNEL_PORT_V4" ]]; then
        def_v6p=$(( (TUNNEL_PORT_V4 % 65000) + 1 ))
      fi
      TUNNEL_PORT_V6="$(prompt_val "Tunnel Transport Port (IPv6)" "$def_v6p")"
      if [[ "$TUNNEL_PORT_V6" =~ ^[0-9]+$ ]] && (( 10#$TUNNEL_PORT_V6 >= 1 && 10#$TUNNEL_PORT_V6 <= 65535 )); then
        TUNNEL_PORT_V6="$((10#$TUNNEL_PORT_V6))"
        if [[ "$IP_MODE" == "both" && "$CORE" == "ligolo" && "$TUNNEL_PORT_V6" == "$TUNNEL_PORT_V4" ]]; then
          log_warn "In Ligolo Dual-Stack mode, IPv4 and IPv6 tunnel ports must differ."
          continue
        fi
        if validate_disjoint_ports "" "$TUNNEL_PORT_V6" "$ssh_ports_list"; then
          break
        fi
      else
        log_warn "Invalid port."
      fi
    done
  fi
}

prompt_protocol_auth_options() {
  local role="$1"
  if [[ "$CORE" == "brook" ]]; then
    BROOK_SECRET="$(prompt_secret "$BROOK_SECRET")"
    if [[ "$PROTOCOL" == "brook-wss" || "$PROTOCOL" == "brook-quic" ]]; then
      TLS_SNI="$(prompt_val "TLS SNI / Domain Hostname" "${TLS_SNI:-cdn.example.com}")"
      while true; do
        CERT_MODE="$(prompt_val "Certificate mode (selfsigned/custom/acme)" "${CERT_MODE:-selfsigned}")"
        case "$CERT_MODE" in
          selfsigned|custom|acme) break ;;
          *) log_warn "Enter selfsigned, custom, or acme." ;;
        esac
      done
      if [[ "$CERT_MODE" == "custom" ]]; then
        while true; do
          CUSTOM_CERT_PATH="$(prompt_val "Path to Cert / CA PEM" "$CUSTOM_CERT_PATH")"
          [[ -r "$CUSTOM_CERT_PATH" ]] && break || log_warn "Readable file not found at ${CUSTOM_CERT_PATH}."
        done
        if [[ "$role" == "kharej" ]]; then
          while true; do
            CUSTOM_KEY_PATH="$(prompt_val "Path to Private Key PEM" "$CUSTOM_KEY_PATH")"
            [[ -r "$CUSTOM_KEY_PATH" ]] && break || log_warn "Readable private key not found at ${CUSTOM_KEY_PATH}."
          done
        fi
      fi
    fi
  else
    # Ligolo-ng
    if [[ "$DIRECTION" == "reverse" ]]; then
      if [[ "$role" == "iran" ]]; then
        ensure_tls_certs "$CERT_DIR" "$TLS_SNI" "ligolo"
        LIGOLO_FINGERPRINT="$(get_cert_sha256 "${CERT_DIR}/ligolo.crt")"
        log_info "Iran Ligolo TLS SHA-256 Fingerprint: ${LIGOLO_FINGERPRINT}"
      else
        while true; do
          LIGOLO_FINGERPRINT="$(prompt_val "Iran TLS SHA-256 Fingerprint (leave empty for ${LIGOLO_IGNORE_FLAG})" "$LIGOLO_FINGERPRINT")"
          LIGOLO_FINGERPRINT="$(tr -d ':[:space:]' <<< "$LIGOLO_FINGERPRINT" | tr '[:upper:]' '[:lower:]')"
          if [[ -z "$LIGOLO_FINGERPRINT" || "$LIGOLO_FINGERPRINT" =~ ^[0-9a-f]{64}$ ]]; then
            break
          fi
          log_warn "Fingerprint must be 64 hex characters (or empty)."
        done
      fi
      if [[ "$PROTOCOL" == "ligolo-wss" && "$role" == "kharej" ]]; then
        WS_HEADER="$(prompt_val "Optional custom WS header (e.g. Host: cdn.example.com)" "$WS_HEADER")"
      fi
    fi
  fi
}

_save_and_deploy_atomic() {
  local bak=""
  if [[ -f "$CONFIG_FILE" ]]; then
    bak="$(mktemp)"
    cp -f "$CONFIG_FILE" "$bak"
  fi
  save_config "$CONFIG_FILE"
  if ! deploy_tunnel; then
    if [[ -n "$bak" ]]; then
      cp -f "$bak" "$CONFIG_FILE"
      rm -f "$bak"
      load_config "$CONFIG_FILE"
    fi
    return 1
  fi
  [[ -n "$bak" ]] && rm -f "$bak"
  return 0
}

show_pairing_summary() {
  load_config "$CONFIG_FILE"
  echo ""
  echo "=================================================================="
  echo "              TUNNEL PAIRING SUMMARY (COPY TO PEER)"
  echo "=================================================================="
  echo "  Role              : ${ROLE}"
  echo "  Core / Protocol   : ${CORE} / ${PROTOCOL}"
  echo "  Direction         : ${DIRECTION}"
  echo "  IP Mode           : ${IP_MODE} (Policy: ${DUAL_STACK_POLICY})"
  [[ -n "$IRAN_IPV4" ]]   && echo "  Iran IPv4         : ${IRAN_IPV4}"
  [[ -n "$IRAN_IPV6" ]]   && echo "  Iran IPv6         : ${IRAN_IPV6}"
  [[ -n "$KHAREJ_IPV4" ]] && echo "  Kharej IPv4       : ${KHAREJ_IPV4}"
  [[ -n "$KHAREJ_IPV6" ]] && echo "  Kharej IPv6       : ${KHAREJ_IPV6}"
  [[ "$IP_MODE" != "v6" ]] && echo "  Tunnel Port v4    : ${TUNNEL_PORT_V4}"
  [[ "$IP_MODE" != "v4" ]] && echo "  Tunnel Port v6    : ${TUNNEL_PORT_V6}"
  [[ "$CORE" == "brook" ]] && echo "  Brook Secret      : ${BROOK_SECRET}"
  [[ "$CORE" == "brook" && ( "$PROTOCOL" == "brook-wss" || "$PROTOCOL" == "brook-quic" ) ]] && echo "  TLS SNI / Mode    : ${TLS_SNI} (${CERT_MODE})"
  [[ "$CORE" == "ligolo" && -n "$LIGOLO_FINGERPRINT" ]] && echo "  Ligolo SHA-256 FP : ${LIGOLO_FINGERPRINT}"
  [[ "$ROLE" == "iran" ]] && echo "  Forwarded Ports   : ${FWD_PORTS} (-> 127.0.0.1:P on Kharej)"
  echo "=================================================================="
}

ensure_selected_core_installed() {
  if [[ "$CORE" == "brook" && ! -x "${BIN_DIR}/brook" ]]; then
    log_warn "Brook binary is not installed yet."
    install_brook "$GITHUB_MIRROR"
  elif [[ "$CORE" == "ligolo" && ( ! -x "${BIN_DIR}/ligolo-proxy" || ! -x "${BIN_DIR}/ligolo-agent" ) ]]; then
    log_warn "Ligolo-ng binaries are not installed yet."
    install_ligolo "$GITHUB_MIRROR"
  fi
}

wizard_iran() {
  load_config "$CONFIG_FILE"
  ROLE="iran"
  echo ""
  log_info "Configuring this node as IRAN ENTRY SERVER (Port-Forwarding Bridge)"
  prompt_core_protocol_direction
  ensure_selected_core_installed
  prompt_ip_mode_and_endpoints "iran"
  prompt_protocol_auth_options "iran"

  local ssh_ports tports
  ssh_ports="$(detect_ssh_ports)"
  if [[ "$IP_MODE" == "v4" ]]; then tports="$TUNNEL_PORT_V4"
  elif [[ "$IP_MODE" == "v6" ]]; then tports="$TUNNEL_PORT_V6"
  else tports="${TUNNEL_PORT_V4},${TUNNEL_PORT_V6}"; fi

  while true; do
    FWD_PORTS="$(prompt_val "Comma-separated ports to forward (e.g. 443,2053,8443)" "${FWD_PORTS:-443,2053}")"
    if validate_disjoint_ports "$FWD_PORTS" "$tports" "$ssh_ports"; then
      break
    fi
    log_warn "Ensure valid ports (1-65535), distinct from SSH (${ssh_ports}) and tunnel port(s) (${tports})."
  done

  _save_and_deploy_atomic || return 1
  show_pairing_summary
}

wizard_kharej() {
  load_config "$CONFIG_FILE"
  ROLE="kharej"
  echo ""
  log_info "Configuring this node as KHAREJ EXIT SERVER / CLIENT"
  prompt_core_protocol_direction
  ensure_selected_core_installed
  prompt_ip_mode_and_endpoints "kharej"
  prompt_protocol_auth_options "kharej"

  _save_and_deploy_atomic || return 1
  show_pairing_summary
}

quick_switch_or_edit_ports() {
  load_config "$CONFIG_FILE"
  if [[ -z "$ROLE" ]]; then
    log_err "No saved configuration found. Run Iran or Kharej setup first."
    return 1
  fi
  echo ""
  echo "Quick Modify (Saved Role: ${ROLE} | Current: ${CORE}/${PROTOCOL}/${DIRECTION}/${IP_MODE}):"
  echo "  1) Switch Core / Protocol / Direction (reuses IPs & ports)"
  echo "  2) Edit Comma-Separated Forwarded Ports (Iran)"
  echo "  3) Switch IP Mode (v4 / v6 / both)"
  echo "  0) Back"
  local ch=""
  read -r -p "Choice: " ch
  case "$ch" in
    1)
      prompt_core_protocol_direction
      ensure_selected_core_installed
      prompt_protocol_auth_options "$ROLE"
      _save_and_deploy_atomic || return 1
      show_pairing_summary
      ;;
    2)
      if [[ "$ROLE" != "iran" ]]; then
        log_warn "Forwarded ports are configured on the Iran server."
        return 0
      fi
      local ssh_ports tports
      ssh_ports="$(detect_ssh_ports)"
      if [[ "$IP_MODE" == "v4" ]]; then tports="$TUNNEL_PORT_V4"
      elif [[ "$IP_MODE" == "v6" ]]; then tports="$TUNNEL_PORT_V6"
      else tports="${TUNNEL_PORT_V4},${TUNNEL_PORT_V6}"; fi
      while true; do
        FWD_PORTS="$(prompt_val "Comma-separated ports to forward" "$FWD_PORTS")"
        validate_disjoint_ports "$FWD_PORTS" "$tports" "$ssh_ports" && break
      done
      _save_and_deploy_atomic || return 1
      ;;
    3)
      prompt_ip_mode_and_endpoints "$ROLE"
      _save_and_deploy_atomic || return 1
      show_pairing_summary
      ;;
    0|"") return 0 ;;
  esac
}

show_status() {
  load_config "$CONFIG_FILE"
  echo ""
  echo "==================== TUNNEL MANAGER STATUS ===================="
  echo "Binaries:"
  if [[ -x "${BIN_DIR}/brook" ]]; then
    echo "  brook       : installed ($("${BIN_DIR}/brook" -v 2>&1 | head -n1 || true))"
  else
    echo "  brook       : NOT installed"
  fi
  if [[ -x "${BIN_DIR}/ligolo-proxy" && -x "${BIN_DIR}/ligolo-agent" ]]; then
    echo "  ligolo-ng   : installed (proxy + agent)"
  else
    echo "  ligolo-ng   : NOT installed"
  fi

  echo ""
  echo "Active Profile:"
  if [[ -f "$STATE_FILE" ]]; then
    cat "$STATE_FILE"
  else
    echo "  No active deployment recorded."
  fi

  echo ""
  echo "Systemd Units (tm-*):"
  systemctl list-units 'tm-*' --all --no-pager 2>/dev/null || true

  if [[ -d "$RUN_DIR" ]]; then
    local sf
    shopt -s nullglob
    for sf in "${RUN_DIR}"/ligolo-*.status; do
      echo ""
      echo "Ligolo Session (${sf}):"
      cat "$sf"
    done
    shopt -u nullglob
  fi

  echo ""
  echo "TUN Interfaces & Policy Rules:"
  ip -brief addr show dev ligolo 2>/dev/null || true
  ip -brief addr show dev ligolo4 2>/dev/null || true
  ip -brief addr show dev ligolo6 2>/dev/null || true
  ip rule show | grep -E '1040:|1060:' || echo "  (no policy rules active)"
  ip route show table 104 2>/dev/null || true
  ip route show table 106 2>/dev/null || true

  echo ""
  echo "Listening Tunnel / Forwarded Sockets:"
  ss -tulnp 2>/dev/null | grep -E 'brook|ligolo|socat|iperf3' || echo "  (none listening)"

  echo ""
  echo "Firewall Counters (TM_*):"
  iptables -L TM_INPUT -v -n 2>/dev/null || true
  iptables -L TM_FORWARD -v -n 2>/dev/null || true
  iptables -t nat -L TM_PREROUTING -v -n 2>/dev/null || true
  iptables -t mangle -L TM_MANGLE -v -n 2>/dev/null || true
  if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -L TM_INPUT -v -n 2>/dev/null || true
    ip6tables -L TM_FORWARD -v -n 2>/dev/null || true
  fi

  echo ""
  echo "Recent Logs (journalctl -u 'tm-*'):"
  journalctl -u 'tm-*' -n 15 --no-pager 2>/dev/null || true
  echo "==============================================================="
}

run_benchmark() {
  load_config "$CONFIG_FILE"
  echo ""
  echo "==================== TUNNEL BENCHMARK ===================="
  if [[ -z "$ROLE" ]]; then
    log_err "Configure a tunnel first before running benchmarks."
    return 1
  fi

  local endpoints=()
  if [[ "$ROLE" == "iran" ]]; then
    [[ "$IP_MODE" != "v6" && -n "$KHAREJ_IPV4" ]] && endpoints+=("${KHAREJ_IPV4}:${TUNNEL_PORT_V4}")
    [[ "$IP_MODE" != "v4" && -n "$KHAREJ_IPV6" ]] && endpoints+=("$(format_host_port "$KHAREJ_IPV6" "$TUNNEL_PORT_V6")")
  else
    [[ "$IP_MODE" != "v6" && -n "$IRAN_IPV4" ]] && endpoints+=("${IRAN_IPV4}:${TUNNEL_PORT_V4}")
    [[ "$IP_MODE" != "v4" && -n "$IRAN_IPV6" ]] && endpoints+=("$(format_host_port "$IRAN_IPV6" "$TUNNEL_PORT_V6")")
  fi

  echo "[1] Tunnel Endpoint RTT / TCP Handshake Probe:"
  local ep
  for ep in "${endpoints[@]}"; do
    python3 - "$ep" <<'PYPROBE'
import socket, sys, time
ep = sys.argv[1]
if ep.startswith("["):
    host, port = ep[1:].split("]:", 1)
    fam = socket.AF_INET6
else:
    host, port = ep.rsplit(":", 1)
    fam = socket.AF_INET
port = int(port)
times = []
for _ in range(3):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(3)
    t0 = time.perf_counter()
    try:
        s.connect((host, port))
        times.append((time.perf_counter() - t0) * 1000.0)
    except Exception as e:
        print(f"  {ep}: probe note ({e})")
        break
    finally:
        s.close()
if times:
    print(f"  {ep}: TCP connect avg={sum(times)/len(times):.2f}ms (min={min(times):.2f}ms)")
PYPROBE
  done

  if [[ "$ROLE" == "iran" && -n "$FWD_PORTS" ]]; then
    echo ""
    echo "[2] Local Forwarded Port Check:"
    local p_list p
    p_list="$(parse_ports "$FWD_PORTS")"
    for p in $p_list; do
      if ss -tuln | grep -qE ":${p}([[:space:]]|$)" || iptables -t nat -L TM_PREROUTING -n 2>/dev/null | grep -qE "dpt:${p}([[:space:]]|$)"; then
        echo "  Port ${p}: READY"
      else
        echo "  Port ${p}: NOT DETECTED"
      fi
    done
  fi

  echo ""
  echo "[3] Optional iperf3 Throughput Benchmark:"
  local run_ipf=""
  read -r -p "Run iperf3 bandwidth test? [y/N]: " run_ipf
  if [[ "${run_ipf,,}" == "y" ]]; then
    if ! command -v iperf3 >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iperf3
    fi
    local test_port
    while true; do
      test_port="$(prompt_val "Forwarded port used for iperf3 (e.g. 5201)" "5201")"
      if [[ "$test_port" =~ ^[0-9]+$ ]] && (( 10#$test_port >= 1 && 10#$test_port <= 65535 )); then
        test_port="$((10#$test_port))"
        break
      fi
      log_warn "Invalid port."
    done

    if [[ "$ROLE" == "kharej" ]]; then
      cleanup_iperf_srv() {
        systemctl stop tm-iperf3.service >/dev/null 2>&1 || true
        rm -f "${SYSTEMD_DIR}/tm-iperf3.service"
        systemctl daemon-reload >/dev/null 2>&1 || true
      }
      trap cleanup_iperf_srv INT TERM RETURN
      cat > "${SYSTEMD_DIR}/tm-iperf3.service" <<EOF
[Unit]
Description=Tunnel Manager Temporary iperf3 Benchmark Target
[Service]
ExecStart=/usr/bin/iperf3 -s -B 127.0.0.1 -p ${test_port}
EOF
      chmod 644 "${SYSTEMD_DIR}/tm-iperf3.service"
      systemctl daemon-reload
      systemctl restart tm-iperf3.service
      log_ok "iperf3 server listening on Kharej 127.0.0.1:${test_port}. Run benchmark on Iran, then press Enter to stop."
      read -r -p "Press Enter to stop tm-iperf3.service..." _
      cleanup_iperf_srv
      trap - INT TERM RETURN
    else
      if [[ "$CORE" == "ligolo" && "$IP_MODE" == "both" ]]; then
        for stack_pair in "v4:104:43001" "v6:106:43002"; do
          local st mark lport fwd_pid=""
          IFS=':' read -r st mark lport <<< "$stack_pair"
          log_info "Testing Ligolo ${st} tunnel (fwmark ${mark}) throughput -> 240.0.0.1:${test_port}..."
          python3 - "$lport" "240.0.0.1" "$test_port" "$mark" <<'PYMARKFWD' &
import socket, sys, threading
lport, dst, dport, mark = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", lport))
srv.listen(16)
srv.settimeout(25)
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except Exception:
        pass
    finally:
        for x in (a, b):
            try: x.close()
            except Exception: pass
try:
    while True:
        c, _ = srv.accept()
        u = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        u.connect((dst, dport))
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()
except Exception:
    pass
PYMARKFWD
          fwd_pid=$!
          sleep 0.5
          iperf3 -c 127.0.0.1 -p "$lport" -P 4 -t 10 || log_warn "Ligolo ${st} iperf3 failed."
          kill "$fwd_pid" >/dev/null 2>&1 || true
          wait "$fwd_pid" >/dev/null 2>&1 || true
        done
      elif [[ "$CORE" == "ligolo" ]]; then
        log_info "Testing Ligolo-ng tunnel throughput -> 240.0.0.1:${test_port} (ensure Kharej iperf3 target is running)..."
        iperf3 -c 240.0.0.1 -p "$test_port" -P 4 -t 10 || log_warn "iperf3 failed — verify Ligolo session & Kharej iperf3 target."
      elif [[ "$CORE" == "brook" && "$IP_MODE" == "both" ]]; then
        local ports_str idx=0 p found_idx=""
        ports_str="$(parse_ports "$FWD_PORTS" 2>/dev/null || true)"
        for p in $ports_str; do
          if [[ "$p" == "$test_port" ]]; then
            found_idx="$idx"
            break
          fi
          idx=$((idx + 1))
        done
        if [[ -z "$found_idx" ]]; then
          log_warn "Port ${test_port} is not in FWD_PORTS (${FWD_PORTS}). Add it via Quick Edit Ports first."
        else
          log_info "Testing Brook IPv4 tunnel throughput via relay loopback 127.0.0.1:$((41000 + found_idx))..."
          iperf3 -c 127.0.0.1 -p "$((41000 + found_idx))" -P 4 -t 10 || true
          log_info "Testing Brook IPv6 tunnel throughput via relay loopback 127.0.0.1:$((42000 + found_idx))..."
          iperf3 -c 127.0.0.1 -p "$((42000 + found_idx))" -P 4 -t 10 || true
        fi
      else
        log_info "Testing Brook tunnel throughput -> 127.0.0.1:${test_port}..."
        iperf3 -c 127.0.0.1 -p "$test_port" -P 4 -t 10 || log_warn "iperf3 failed — verify Kharej iperf3 target & port ${test_port} forwarding."
      fi
    fi
  fi
}

install_self() {
  local src
  src="$(readlink -f "${BASH_SOURCE[0]}")"
  if [[ "$src" != "$SELF_BIN" ]]; then
    mkdir -p "$(dirname "$SELF_BIN")"
    cp -f "$src" "$SELF_BIN"
    chmod 755 "$SELF_BIN"
    log_ok "Installed CLI shortcut: you can now run 'tunnel-mgr' from anywhere."
  fi
}

main_menu() {
  require_root
  load_config "$CONFIG_FILE"
  install_self

  while true; do
    echo ""
    echo -e "${BOLD}${CYAN}=== Iran-Kharej Tunnel Manager v${TM_VERSION} (Brook + Ligolo-ng) ===${NC}"
    if [[ -n "$ROLE" ]]; then
      echo -e "Current Profile: ${GREEN}${ROLE}${NC} | ${CORE}/${PROTOCOL} | ${DIRECTION} | ${IP_MODE} | Ports: ${FWD_PORTS:-none}"
    fi
    echo "  1) Install / Update Cores (Brook & Ligolo-ng)"
    echo "  2) Setup / Deploy on IRAN Server (Entry + Port-Forward)"
    echo "  3) Setup / Deploy on KHAREJ Server / Client (Exit)"
    echo "  4) Quick Switch Protocol / Edit Ports / Change IP Mode"
    echo "  5) Status & Diagnostics"
    echo "  6) Speed & Tunnel Benchmark"
    echo "  7) Restart / Stop All Tunnels"
    echo "  8) Uninstall Everything (Clean Wipe)"
    echo "  0) Exit"
    local choice=""
    read -r -p "Select option: " choice
    case "$choice" in
      1)
        GITHUB_MIRROR="$(prompt_val "Optional GitHub Mirror prefix (Enter for direct)" "$GITHUB_MIRROR")"
        if ensure_dependencies && install_brook "$GITHUB_MIRROR" && install_ligolo "$GITHUB_MIRROR"; then
          save_config "$CONFIG_FILE"
        else
          log_err "Core install/update failed."
        fi
        ;;
      2) wizard_iran || log_err "Iran setup failed." ;;
      3) wizard_kharej || log_err "Kharej setup failed." ;;
      4) quick_switch_or_edit_ports || log_err "Quick switch failed." ;;
      5) show_status || true ;;
      6) run_benchmark || log_err "Benchmark failed." ;;
      7)
        local act=""
        read -r -p "1) Restart active tunnel   2) Stop all tunnels: " act
        if [[ "$act" == "1" ]]; then
          deploy_tunnel || log_err "Restart failed."
        elif [[ "$act" == "2" ]]; then
          stop_all_tunnels "$SYSTEMD_DIR" "$LIB_DIR"
          log_ok "All tunnel services and rules stopped."
        fi
        ;;
      8)
        local confirm="" rm_bins="0"
        read -r -p "Type YES to stop services, flush rules/TUNs, and remove configs: " confirm
        if [[ "$confirm" == "YES" ]]; then
          local ans_b=""
          read -r -p "Also remove Brook & Ligolo binaries? [y/N]: " ans_b
          [[ "${ans_b,,}" == "y" ]] && rm_bins="1"
          uninstall_all "$rm_bins"
          exit 0
        fi
        ;;
      0) exit 0 ;;
      *) log_warn "Invalid selection." ;;
    esac
  done
}

cli_entry() {
  case "${1:-}" in
    --help|-h)
      cat <<'HELP'
Usage: tunnel-mgr [OPTION]
  (no args)                      Launch interactive menu (root required)
  --status                       Show active tunnel status and logs
  --apply                        Re-apply saved config.env and restart services
  --uninstall [0|1]              Stop services & remove rules/configs (1 = also remove binaries)
  --install-self                 Install shortcut to /usr/local/sbin/tunnel-mgr
  --test-ports <fwd> <tunnel>    Validate comma-separated port list against tunnel/SSH ports
  --help                         Show this help
HELP
      return 0
      ;;
    --test-ports)
      local ssh_ports
      ssh_ports="$(detect_ssh_ports)"
      validate_disjoint_ports "${2:-}" "${3:-}" "$ssh_ports"
      return $?
      ;;
    --install-self)
      require_root
      install_self
      ;;
    --status)
      require_root
      show_status
      ;;
    --apply)
      require_root
      deploy_tunnel
      ;;
    --uninstall)
      require_root
      uninstall_all "${2:-0}"
      ;;
    "")
      main_menu
      ;;
    *)
      log_err "Unknown option: $1"
      return 1
      ;;
  esac
}

if [[ "${TUNNEL_MGR_LIB_ONLY:-0}" != "1" ]]; then
  cli_entry "$@"
fi

