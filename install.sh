#!/usr/bin/env bash
# Iran Tunnel Manager - Ubuntu 22.04/24.04+ (Debian-compatible)
# Maps public TCP port(s) P on the Iran host -> 127.0.0.1:P on the abroad host.
# No apt update/upgrade is run automatically; only missing dependencies are installed.
#
# Features:
#   - 10 engines with full protocol selection:
#       * GOST v3     (Direct / Reverse) : mtcp-yamux, mtcp-smux, tcp, ws, wss, mwss, tls, mtls, quic, kcp
#       * Brook       (Reverse)          : ws, server (native), wss, quic (+ optional --withoutBrookProtocol)
#       * Wstunnel    (Direct / Reverse) : wss (TLS), ws (plain WS for raw TCP comparison)
#       * Ligolo-ng   (Direct / Reverse) : TUN + 240.0.0.1 + socat (with v0.8 autobind helper) / agent listener_add
#       * Backhaul    (Direct)           : tcpmux, tcp, ws, wss, wsmux, wssmux (+ optional accept_udp)
#       * FRP         (Direct / Reverse) : tcp, kcp, quic, websocket (Reverse uses stcp + local frpc + visitors)
#       * Rathole     (Direct)           : tcp, websocket, noise
#       * Chisel      (Direct / Reverse) : http, https (TLS)
#       * WaterWall   (Direct / Reverse) : tcp, mux (multi-port HeaderClient/HeaderServer + Bridge)
#       * Raw TCP     (Direct baseline)  : socat zero-overhead baseline for A/B comparison
#   - Simultaneous IPv4 + IPv6 dual-stack binding ([::] when IPv6 active, 0.0.0.0 fallback)
#   - Multi-profile support (run multiple tunnels or IPv4 + IPv6 paths side-by-side)
#   - Full Benchmark & Diagnostics suite: RAM/CPU/FD snapshot, iperf3 single/multi-stream mux
#     throughput + resource delta, TCP connect RTT/jitter probe, and long-lived stability soak test.
set -Eeuo pipefail
umask 077

APP="iran-tunnel-manager"
BASE="/etc/${APP}"
PROFILES_DIR="${BASE}/profiles"
BIN="/usr/local/bin"
UNIT_PREFIX="itun-"
LOG_DIR="/var/log/${APP}"

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'; CYN='\033[0;36m'; BLD='\033[1m'; RST='\033[0m'
info(){ echo -e "${CYN}[*]${RST} $*"; }
ok(){ echo -e "${GRN}[+]${RST} $*"; }
warn(){ echo -e "${YLW}[!]${RST} $*"; }
err(){ echo -e "${RED}[x]${RST} $*" >&2; }
pause(){ read -r -p $'\nPress Enter to continue... ' _ || true; }

require_root(){ [[ ${EUID:-$(id -u)} -eq 0 ]] || { err 'Run this script as root.'; exit 1; }; }
require_ubuntu(){
  [[ -r /etc/os-release ]] || return 0
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ ${ID:-} == ubuntu || ${ID_LIKE:-} == *debian* ]] || warn "This script targets Ubuntu/Debian; detected: ${PRETTY_NAME:-unknown}"
}

ensure_pkg(){
  local p miss=()
  for p in "$@"; do
    case "$p" in
      iproute2) command -v ip >/dev/null 2>&1 || miss+=("$p") ;;
      ca-certificates) dpkg -s "$p" >/dev/null 2>&1 || miss+=("$p") ;;
      *) command -v "$p" >/dev/null 2>&1 || miss+=("$p") ;;
    esac
  done
  if ((${#miss[@]})); then
    info "Installing missing package(s): ${miss[*]} (no apt update/upgrade)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y "${miss[@]}" || { err "Failed to install: ${miss[*]} (try 'apt-get update' manually if needed)."; return 1; }
  fi
}

ensure_tools(){
  ensure_pkg curl jq tar unzip openssl iproute2 ca-certificates python3
}

arch_tag(){
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) err "Unsupported CPU architecture: $(uname -m)"; return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# IPv4 / IPv6 dual-stack helpers
# ---------------------------------------------------------------------------
has_ipv6(){
  [[ -f /proc/net/if_inet6 ]] || return 1
  local dis
  dis="$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 1)"
  [[ "$dis" == "0" ]]
}

bind_host(){
  if has_ipv6; then printf '[::]'; else printf '0.0.0.0'; fi
}

bind_host_raw(){
  if has_ipv6; then printf '::'; else printf '0.0.0.0'; fi
}

ensure_dualstack_ready(){
  has_ipv6 || { warn 'Kernel IPv6 is disabled; binding IPv4 (0.0.0.0) only.'; return 0; }
  local v
  v="$(sysctl -n net.ipv6.bindv6only 2>/dev/null || echo unknown)"
  if [[ "$v" == "1" ]]; then
    warn 'net.ipv6.bindv6only is currently 1: [::] listeners will reject IPv4 traffic!'
    read -r -p 'Set net.ipv6.bindv6only=0 now (recommended for IPv4+IPv6 dual-stack)? [Y/n]: ' ans
    ans="${ans:-y}"
    if [[ "${ans,,}" == y || "${ans,,}" == yes ]]; then
      sysctl -w net.ipv6.bindv6only=0 >/dev/null
      echo 'net.ipv6.bindv6only = 0' > "/etc/sysctl.d/99-${APP}.conf"
      ok "Set net.ipv6.bindv6only=0 and persisted in /etc/sysctl.d/99-${APP}.conf."
    else
      warn 'Kept net.ipv6.bindv6only=1; IPv4 clients may not reach [::] listeners.'
    fi
  fi
}

# ---------------------------------------------------------------------------
# GitHub release downloader (handles archives AND raw binaries like Brook)
# ---------------------------------------------------------------------------
gh_release_install(){
  local repo="$1" pattern="$2" wanted="$3" dest="$4"
  local owner_marker="$BASE/.owns-$(basename "$dest")"
  if [[ -e "$dest" && ! -e "$owner_marker" ]]; then
    warn "$dest already exists and is not managed by ${APP}; leaving it untouched."
    return 0
  fi

  local tmp api url asset found=""
  tmp="$(mktemp -d)"
  api="https://api.github.com/repos/${repo}/releases/latest"
  info "Fetching latest release metadata from ${repo} ..."
  url="$(curl -fsSL --retry 3 --connect-timeout 15 "$api" | jq -r --arg re "$pattern" '.assets[]? | select(.name | test($re; "i")) | .browser_download_url' | head -n1 || true)"
  if [[ -z "$url" || "$url" == null ]]; then
    rm -rf "$tmp"
    err "No matching release asset found for ${repo} (regex: ${pattern})."
    return 1
  fi
  info "Downloading $(basename "$url") ..."
  asset="$tmp/$(basename "$url")"
  if ! curl -fL --retry 3 --connect-timeout 20 "$url" -o "$asset"; then
    rm -rf "$tmp"
    err "Download failed: ${url}"
    return 1
  fi

  case "$asset" in
    *.tar.gz|*.tgz) tar -xzf "$asset" -C "$tmp" ;;
    *.tar.xz)       tar -xJf "$asset" -C "$tmp" ;;
    *.zip)          unzip -oq "$asset" -d "$tmp" ;;
    *.gz)
      gzip -dc "$asset" > "$tmp/$wanted"
      chmod 0755 "$tmp/$wanted"
      ;;
    *)
      # Raw executable binary (e.g. brook_linux_amd64)
      chmod 0755 "$asset"
      found="$asset"
      ;;
  esac

  if [[ -z "$found" && -n "$wanted" ]]; then
    found="$(find "$tmp" -type f -iname "$wanted" -perm /111 2>/dev/null | head -n1 || true)"
    [[ -n "$found" ]] || found="$(find "$tmp" -type f -iname "$wanted" 2>/dev/null | head -n1 || true)"
  fi
  if [[ -z "$found" ]]; then
    found="$(find "$tmp" -type f -perm /111 ! -name '*.sh' ! -name '*.so*' 2>/dev/null | head -n1 || true)"
  fi
  if [[ -z "$found" ]]; then
    rm -rf "$tmp"
    err "Could not locate binary inside $(basename "$url")."
    return 1
  fi

  install -m 0755 "$found" "$dest"
  touch "$owner_marker"
  rm -rf "$tmp"
  ok "Installed: $dest"
}

random_token(){ openssl rand -hex 24; }

generate_self_cert(){
  local crt="$1" key="$2" cn="${3:-Tunnel-Node}"
  openssl req -x509 -nodes -newkey rsa:2048 -keyout "$key" -out "$crt" -days 825 -subj "/CN=${cn}" >/dev/null 2>&1
  chmod 600 "$key"; chmod 644 "$crt"
}

# ---------------------------------------------------------------------------
# Input validation & normalization
# ---------------------------------------------------------------------------
strip_host_wrappers(){
  local h="$1"
  h="${h#http://}"; h="${h#https://}"; h="${h#ws://}"; h="${h#wss://}"
  h="${h%%/*}"
  h="${h#[}"; h="${h%]}"
  printf '%s' "$h"
}

validate_remote_host(){
  local h
  h="$(strip_host_wrappers "$1")"
  [[ -n "$h" ]] || { err 'Host address cannot be empty.'; return 1; }
  if [[ "$h" == *:* ]]; then
    # Must contain >= 2 colons for IPv6 (reject accidental host:port or 1.2.3.4:7000)
    [[ "$h" == *:*:* ]] || { err 'Enter only the IP or hostname without a :port suffix.'; return 1; }
    [[ "$h" =~ ^[0-9A-Fa-f:.%A-Za-z0-9_-]+$ ]] || { err 'Invalid IPv6 address.'; return 1; }
  else
    [[ "$h" =~ ^[A-Za-z0-9.-]+$ && "$h" != .* && "$h" != *..* && "$h" != *.-* && "$h" != *-. ]] || {
      err 'Invalid IPv4 address or hostname.'
      return 1
    }
  fi
}

normalize_host(){
  local h
  h="$(strip_host_wrappers "$1")"
  if [[ "$h" == *:* ]]; then printf '[%s]' "$h"; else printf '%s' "$h"; fi
}

normalize_host_raw(){
  strip_host_wrappers "$1"
}

validate_token(){
  [[ "$1" =~ ^[A-Za-z0-9._-]{12,128}$ ]] || { err 'Invalid token; use 12-128 characters of letters, digits, . _ -'; return 1; }
}

valid_port(){ [[ "$1" =~ ^[0-9]+$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535)); }

parse_ports(){
  local raw="$1" p
  raw="${raw// /}"
  [[ -n "$raw" ]] || { err 'Enter at least one port.'; return 1; }
  IFS=',' read -r -a PORT_ARRAY <<< "$raw"
  local -A seen=()
  local i
  for i in "${!PORT_ARRAY[@]}"; do
    p="${PORT_ARRAY[$i]}"
    valid_port "$p" || { err "Invalid port: $p"; return 1; }
    p="$((10#$p))"
    [[ -z ${seen[$p]+x} ]] || { err "Duplicate port: $p"; return 1; }
    seen[$p]=1
    PORT_ARRAY[$i]="$p"
  done
  PORTS_CSV="$(IFS=,; echo "${PORT_ARRAY[*]}")"
}

validate_profile_name(){
  [[ "$1" =~ ^[a-z0-9][a-z0-9_-]{0,23}$ ]] || {
    err 'Profile name must be 1-24 chars: lowercase letters, digits, - or _ (starting with letter/digit).'
    return 1
  }
}

# Check if TCP/UDP port is already listening locally
check_port_conflicts(){
  local proto="$1"; shift
  local p busy=() line
  local ss_flag="-lntH"
  [[ "$proto" == udp ]] && ss_flag="-lnuH"
  local listening
  listening="$(ss $ss_flag 2>/dev/null || true)"
  for p in "$@"; do
    line="$(printf '%s\n' "$listening" | awk -v port="$p" '$4 ~ ("(^|:)" port "$") {print; exit}')"
    [[ -n "$line" ]] && busy+=("${p}/${proto} -> ${line}")
  done
  if ((${#busy[@]})); then
    warn 'Port conflict(s) detected on this host:'
    for line in "${busy[@]}"; do echo "  $line"; done
    read -r -p 'Continue anyway (e.g., if replacing this same profile)? [y/N]: ' ans
    [[ "${ans,,}" == y || "${ans,,}" == yes ]] || return 1
  fi
}

# ---------------------------------------------------------------------------
# Systemd unit & profile state management
# ---------------------------------------------------------------------------
declare -a CURRENT_UNITS=()

make_unit_with_workdir(){
  local workdir="$1" name="$2"; shift 2
  local runfile="${workdir}/${name}.sh" unit="/etc/systemd/system/${name}.service"
  mkdir -p "$workdir"
  {
    echo '#!/usr/bin/env bash'
    echo 'set -Eeuo pipefail'
    printf 'exec'
    local arg
    for arg in "$@"; do printf ' %q' "$arg"; done
    printf '\n'
  } > "$runfile"
  chmod 700 "$runfile"
  cat > "$unit" <<EOF
[Unit]
Description=Iran Tunnel Manager - ${name}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${workdir}
ExecStart=/bin/bash ${runfile}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${name}.service" >/dev/null 2>&1 || true
  if systemctl is-active --quiet "${name}.service"; then
    systemctl restart "${name}.service"
  else
    systemctl start "${name}.service"
  fi
  CURRENT_UNITS+=("${name}.service")
  ok "Service ${name}.service is active."
}

make_unit(){
  local name="$1"; shift
  make_unit_with_workdir "$BASE" "$name" "$@"
}

cleanup_profile_units(){
  local profile="$1" role="$2"
  local ufile="${PROFILES_DIR}/${profile}.${role}.units" u
  if [[ -f "$ufile" ]]; then
    while IFS= read -r u; do
      [[ -n "$u" ]] || continue
      systemctl disable --now "$u" >/dev/null 2>&1 || true
      rm -f "/etc/systemd/system/${u}"
    done < "$ufile"
    rm -f "$ufile"
    systemctl daemon-reload
  fi
}

save_state(){
  local profile="$1" role="$2" engine="$3" tun="$4" ports="$5" token="$6" host="${7:-}" transport="${8:-}" mode="${9:-}"
  mkdir -p "$PROFILES_DIR" "$BASE/$profile"
  cat > "${PROFILES_DIR}/${profile}.${role}.state" <<EOF
PROFILE='${profile}'
ROLE='${role}'
ENGINE='${engine}'
TUN_PORT='${tun}'
PORTS='${ports}'
TOKEN='${token}'
REMOTE_HOST='${host}'
TRANSPORT='${transport}'
MODE='${mode}'
EOF
  chmod 600 "${PROFILES_DIR}/${profile}.${role}.state"
  printf '%s\n' "${CURRENT_UNITS[@]}" > "${PROFILES_DIR}/${profile}.${role}.units"
  chmod 600 "${PROFILES_DIR}/${profile}.${role}.units"
}

# ---------------------------------------------------------------------------
# Engine metadata & selection
# ---------------------------------------------------------------------------
engine_modes(){
  case "$1" in
    backhaul|rathole|rawtcp) echo direct ;;
    chisel|wstunnel|gost|frp|ligolo|waterwall) echo both ;;
    brook) echo reverse ;;
  esac
}

dialer_role_for(){
  local engine="$1" mode="$2"
  case "$engine" in
    backhaul|rathole|rawtcp) echo abroad ;;
    brook) echo iran ;;
    chisel|wstunnel|gost|frp|ligolo|waterwall)
      if [[ "$mode" == 1 ]]; then echo abroad; else echo iran; fi
      ;;
  esac
}

select_engine(){
  echo
  echo -e "${BLD}Select Tunnel Engine:${RST}"
  echo '   1) GOST v3    (MTCP+YAMUX / SMUX / TCP / WS / WSS / MWSS / TLS / QUIC / KCP) - Direct or Reverse'
  echo '   2) Brook      (WS / Native / WSS / QUIC + Brook encryption)                   - Reverse only'
  echo '   3) Wstunnel   (WSS encrypted / WS plain WebSocket)                            - Direct or Reverse'
  echo '   4) Ligolo-ng  (L3 TUN pivot 240.0.0.1 + socat / Agent listener_add)           - Direct or Reverse'
  echo '   5) Backhaul   (TCP / TCPMux / WS / WSS / WSMux / WSSMux)                      - Direct only'
  echo '   6) FRP        (TCP / KCP / QUIC / WebSocket; Reverse via STCP)                - Direct or Reverse'
  echo '   7) Rathole    (TCP / WebSocket / Noise X25519)                                - Direct only'
  echo '   8) Chisel     (HTTP / HTTPS SSH-over-WS tunnel)                               - Direct or Reverse'
  echo '   9) WaterWall  (C-core TCP / Mux + Header multi-port)                          - Direct or Reverse'
  echo '  10) Raw TCP    (socat direct baseline - compare against WS / Mux)              - Direct only'
  read -r -p 'Engine number: ' e
  case "$e" in
    1) ENGINE=gost ;;
    2) ENGINE=brook ;;
    3) ENGINE=wstunnel ;;
    4) ENGINE=ligolo ;;
    5) ENGINE=backhaul ;;
    6) ENGINE=frp ;;
    7) ENGINE=rathole ;;
    8) ENGINE=chisel ;;
    9) ENGINE=waterwall ;;
    10) ENGINE=rawtcp ;;
    *) err 'Invalid choice.'; return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# Engine installers
# ---------------------------------------------------------------------------
ww_asset_pattern(){
  local a="$1"
  if [[ "$a" == amd64 ]]; then
    if grep -qwm1 avx512f /proc/cpuinfo 2>/dev/null; then
      echo 'Waterwall-linux-clang-avx512f-x64\.zip'
    elif grep -qwm1 avx2 /proc/cpuinfo 2>/dev/null; then
      echo 'Waterwall-linux-(clang|gcc)-x64\.zip'
    else
      echo 'Waterwall-linux-gcc-x64(-old-cpu)?\.zip'
    fi
  else
    echo 'Waterwall-linux-gcc-arm64(-old-cpu)?\.zip'
  fi
}

install_engine(){
  local e="$1" a
  a="$(arch_tag)"
  case "$e" in
    rawtcp) ensure_pkg socat ;;
    backhaul) gh_release_install Musixal/Backhaul "linux_${a}\.(tar\.gz|tgz)$" backhaul "$BIN/backhaul" ;;
    frp)
      gh_release_install fatedier/frp "linux_${a}\.(tar\.gz|tgz)$" frps "$BIN/frps" || return 1
      if [[ ! -x "$BIN/frpc" ]]; then
        local owner_marker="$BASE/.owns-frpc"
        if [[ -e "$BIN/frpc" && ! -e "$owner_marker" ]]; then
          err "$BIN/frpc exists and is not managed by ${APP}; refusing to overwrite."
          return 1
        fi
        local tmp url found
        tmp="$(mktemp -d)"
        url="$(curl -fsSL --retry 3 https://api.github.com/repos/fatedier/frp/releases/latest | jq -r --arg re "linux_${a}\.(tar\.gz|tgz)$" '.assets[]? | select(.name | test($re;"i")) | .browser_download_url' | head -n1 || true)"
        if [[ -z "$url" || "$url" == null ]]; then rm -rf "$tmp"; err 'Could not find frp release archive.'; return 1; fi
        curl -fL --retry 3 "$url" -o "$tmp/frp.tgz" || { rm -rf "$tmp"; return 1; }
        tar -xzf "$tmp/frp.tgz" -C "$tmp" || { rm -rf "$tmp"; return 1; }
        found="$(find "$tmp" -type f -name frpc | head -n1 || true)"
        [[ -n "$found" ]] || { rm -rf "$tmp"; err 'frpc binary not found inside archive.'; return 1; }
        install -m 0755 "$found" "$BIN/frpc"
        touch "$owner_marker"
        rm -rf "$tmp"
        ok "Installed: $BIN/frpc"
      fi
      ;;
    rathole)
      local rr
      [[ "$a" == amd64 ]] && rr='x86_64-unknown-linux-(gnu|musl).*zip$' || rr='aarch64-unknown-linux-(gnu|musl).*zip$'
      gh_release_install rathole-org/rathole "$rr" rathole "$BIN/rathole"
      ;;
    chisel)
      gh_release_install jpillora/chisel "linux_${a}\.(gz|tar\.gz)$" chisel "$BIN/chisel"
      ;;
    wstunnel)
      local arch_rust
      [[ "$a" == amd64 ]] && arch_rust='x86_64' || arch_rust='aarch64'
      gh_release_install erebe/wstunnel "(linux_${a}|${arch_rust}-unknown-linux-musl).*\.(tar\.gz|tgz)$" wstunnel "$BIN/wstunnel"
      ;;
    gost)
      gh_release_install go-gost/gost "linux_${a}\.(tar\.gz|tgz)$" gost "$BIN/gost"
      ;;
    brook)
      gh_release_install txthinking/brook "^brook_linux_${a}$" brook "$BIN/brook"
      ;;
    waterwall)
      local wp
      wp="$(ww_asset_pattern "$a")"
      gh_release_install radkesvat/WaterWall "$wp" Waterwall "$BIN/Waterwall" || \
        gh_release_install radkesvat/WaterWall "Waterwall-linux-.*(x64|amd64|arm64).*\.zip$" Waterwall "$BIN/Waterwall"
      ;;
    ligolo)
      gh_release_install nicocha30/ligolo-ng "agent.*linux.*${a}\.(tar\.gz|tgz|zip)$" agent "$BIN/ligolo-agent" || return 1
      gh_release_install nicocha30/ligolo-ng "proxy.*linux.*${a}\.(tar\.gz|tgz|zip)$" proxy "$BIN/ligolo-proxy" || return 1
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Shared prompt helper
# ---------------------------------------------------------------------------
ask_flexible(){
  local engine="$1" role="$2" mode="$3" need_token="${4:-1}" dialer
  dialer="$(dialer_role_for "$engine" "$mode")"
  if [[ "$role" == "$dialer" ]]; then
    read -r -p 'Remote host (IPv4 / IPv6 / DNS) of the other side: ' REMOTE_HOST
    validate_remote_host "$REMOTE_HOST" || return 1
    read -r -p 'Tunnel control port (must match the other side): ' TUN_PORT
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    read -r -p 'Forwarded ports, comma-separated (must match the other side): ' raw
    parse_ports "$raw" || return 1
    if ((need_token)); then
      read -r -p 'Shared token (from the other side): ' TOKEN
      validate_token "$TOKEN" || return 1
    else
      TOKEN=""
    fi
  else
    REMOTE_HOST=""
    read -r -p 'Tunnel control port (e.g. 7000): ' TUN_PORT
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    read -r -p 'Public ports to forward on Iran, comma-separated (e.g. 80,443,2053): ' raw
    parse_ports "$raw" || return 1
    if ((need_token)); then
      TOKEN="$(random_token)"
      echo
      warn 'Shared token generated (copy for the other side):'
      echo "$TOKEN"
    else
      TOKEN=""
    fi
  fi
}

# ---------------------------------------------------------------------------
# Engine setup functions
# ---------------------------------------------------------------------------
emit_gost_mux_metadata(){
  local indent="$1" mux_type="$2"
  cat <<EOF
${indent}metadata:
${indent}  mux.type: ${mux_type}
${indent}  mux.version: 2
${indent}  mux.keepaliveInterval: 10s
${indent}  mux.keepaliveTimeout: 30s
${indent}  mux.maxFrameSize: 32768
${indent}  mux.maxReceiveBuffer: 4194304
${indent}  mux.maxStreamBuffer: 65536
EOF
}

setup_gost(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" token="$6" transport="$7" mode="$8"
  install_engine gost || return 1
  local dir="$BASE/$profile" config="$BASE/$profile/${role}.yaml" name="${UNIT_PREFIX}${profile}-${role}"
  local bh dialer
  mkdir -p "$dir"
  bh="$(bind_host)"
  dialer="$(dialer_role_for gost "$mode")"

  local gtype="$transport" mux_type="" need_tls=0
  case "$transport" in
    mtcp-yamux) gtype="mtcp"; mux_type="yamux" ;;
    mtcp-smux)  gtype="mtcp"; mux_type="smux" ;;
    mwss)       gtype="mwss"; mux_type="yamux"; need_tls=1 ;;
    mtls)       gtype="mtls"; mux_type="yamux"; need_tls=1 ;;
    wss|tls|quic) need_tls=1 ;;
  esac

  if [[ "$role" != "$dialer" ]]; then
    local proto_check="tcp"
    [[ "$gtype" == quic || "$gtype" == kcp ]] && proto_check="udp"
    check_port_conflicts "$proto_check" "$tun" || return 1
    cat > "$config" <<EOF
services:
  - name: itun-relay
    addr: "${bh}:${tun}"
    handler:
      type: relay
      auth:
        username: "itun"
        password: "${token}"
      metadata:
        bind: true
    listener:
      type: ${gtype}
EOF
    if ((need_tls)); then
      generate_self_cert "${dir}/server.crt" "${dir}/server.key" "Tunnel-GOST"
      cat >> "$config" <<EOF
      tls:
        certFile: "${dir}/server.crt"
        keyFile: "${dir}/server.key"
EOF
    fi
    if [[ -n "$mux_type" ]]; then
      emit_gost_mux_metadata "      " "$mux_type" >> "$config"
    fi
  else
    if [[ "$role" == iran ]]; then
      IFS=',' read -r -a _chk <<< "$ports"
      check_port_conflicts tcp "${_chk[@]}" || return 1
    fi
    local h; h="$(normalize_host "$host")"
    cat > "$config" <<EOF
services:
EOF
    local p
    IFS=',' read -r -a arr <<< "$ports"
    if [[ "$mode" == 1 ]]; then
      for p in "${arr[@]}"; do
        cat >> "$config" <<EOF
  - name: remote_tcp_${p}
    addr: ":${p}"
    handler:
      type: rtcp
    listener:
      type: rtcp
      chain: relay_chain
    forwarder:
      nodes:
        - name: local_target_${p}
          addr: "127.0.0.1:${p}"
EOF
      done
    else
      for p in "${arr[@]}"; do
        cat >> "$config" <<EOF
  - name: public_tcp_${p}
    addr: "${bh}:${p}"
    handler:
      type: tcp
      chain: relay_chain
    listener:
      type: tcp
    forwarder:
      nodes:
        - name: remote_target_${p}
          addr: "127.0.0.1:${p}"
EOF
      done
    fi
    cat >> "$config" <<EOF
chains:
  - name: relay_chain
    hops:
      - name: relay_hop
        nodes:
          - name: remote_relay
            addr: "${h}:${tun}"
            connector:
              type: relay
              auth:
                username: "itun"
                password: "${token}"
            dialer:
              type: ${gtype}
EOF
    if ((need_tls)); then
      cat >> "$config" <<EOF
              tls:
                secure: false
EOF
    fi
    if [[ -n "$mux_type" ]]; then
      emit_gost_mux_metadata "              " "$mux_type" >> "$config"
    fi
  fi
  chmod 600 "$config"
  cleanup_profile_units "$profile" "$role"
  make_unit "$name" "$BIN/gost" -C "$config"
  save_state "$profile" "$role" gost "$tun" "$ports" "$token" "$host" "$transport" "$mode"
}

setup_brook(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" token="$6" transport="$7"
  install_engine brook || return 1
  local dir="$BASE/$profile" bh name p
  mkdir -p "$dir"
  bh="$(bind_host)"
  cleanup_profile_units "$profile" "$role"

  local proto="${transport%%:*}"
  local raw_flag="${transport#*:}"
  [[ "$raw_flag" == "$proto" ]] && raw_flag="enc"

  local sni=""
  if [[ "$proto" == wss || "$proto" == quic ]]; then
    read -r -p 'Domain/SNI for Brook TLS cert [tunnel.local]: ' sni
    sni="${sni:-tunnel.local}"
  fi

  local srv_extra=()
  if [[ "$raw_flag" == raw && "$proto" != server ]]; then
    srv_extra=(--withoutBrookProtocol)
  fi

  if [[ "$role" == abroad ]]; then
    local pcheck="tcp"; [[ "$proto" == quic ]] && pcheck="udp"
    check_port_conflicts "$pcheck" "$tun" || return 1
    name="${UNIT_PREFIX}${profile}-abroad"
    case "$proto" in
      ws)
        make_unit "$name" "$BIN/brook" wsserver -l "${bh}:${tun}" -p "$token" "${srv_extra[@]}"
        ;;
      server)
        make_unit "$name" "$BIN/brook" server -l "${bh}:${tun}" -p "$token"
        ;;
      wss)
        generate_self_cert "${dir}/cert.pem" "${dir}/key.pem" "$sni"
        make_unit "$name" "$BIN/brook" wssserver --domainaddress "${sni}:${tun}" -p "$token" --cert "${dir}/cert.pem" --certkey "${dir}/key.pem" "${srv_extra[@]}"
        ;;
      quic)
        generate_self_cert "${dir}/cert.pem" "${dir}/key.pem" "$sni"
        make_unit "$name" "$BIN/brook" quicserver --domainaddress "${sni}:${tun}" -p "$token" --cert "${dir}/cert.pem" --certkey "${dir}/key.pem" "${srv_extra[@]}"
        ;;
    esac
  else
    IFS=',' read -r -a _chk <<< "$ports"
    check_port_conflicts tcp "${_chk[@]}" || return 1
    local h srv_arg extra_args=()
    h="$(normalize_host "$host")"
    case "$proto" in
      ws)
        srv_arg="ws://${h}:${tun}"
        ;;
      server)
        srv_arg="${h}:${tun}"
        ;;
      wss)
        srv_arg="wss://${sni}:${tun}"
        extra_args=(--address "${h}:${tun}" --insecure --tlsfingerprint chrome)
        ;;
      quic)
        srv_arg="quic://${sni}:${tun}"
        extra_args=(--address "${h}:${tun}" --insecure)
        ;;
    esac
    extra_args+=("${srv_extra[@]}")

    IFS=',' read -r -a arr <<< "$ports"
    for p in "${arr[@]}"; do
      name="${UNIT_PREFIX}${profile}-iran-${p}"
      make_unit "$name" "$BIN/brook" relayoverbrook --from "${bh}:${p}" --to "127.0.0.1:${p}" --server "$srv_arg" --password "$token" "${extra_args[@]}"
    done
    warn 'Brook starts one relay process per port (supports TCP + UDP on each port).'
  fi
  save_state "$profile" "$role" brook "$tun" "$ports" "$token" "$host" "$transport" 2
}

setup_wstunnel(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" token="$6" transport="$7" mode="$8"
  install_engine wstunnel || return 1
  local dir="$BASE/$profile" name="${UNIT_PREFIX}${profile}-${role}" bh dialer
  mkdir -p "$dir"
  bh="$(bind_host)"
  dialer="$(dialer_role_for wstunnel "$mode")"
  cleanup_profile_units "$profile" "$role"

  if [[ "$role" != "$dialer" ]]; then
    check_port_conflicts tcp "$tun" || return 1
    make_unit "$name" "$BIN/wstunnel" server --restrict-http-upgrade-path-prefix "$token" "${transport}://${bh}:${tun}"
  else
    if [[ "$role" == iran ]]; then
      IFS=',' read -r -a _chk <<< "$ports"
      check_port_conflicts tcp "${_chk[@]}" || return 1
    fi
    local h; h="$(normalize_host "$host")"
    local args=(client --http-upgrade-path-prefix "$token")
    local p; IFS=',' read -r -a arr <<< "$ports"
    if [[ "$mode" == 1 ]]; then
      for p in "${arr[@]}"; do args+=(-R "tcp://${bh}:${p}:127.0.0.1:${p}"); done
    else
      for p in "${arr[@]}"; do args+=(-L "tcp://${bh}:${p}:127.0.0.1:${p}"); done
    fi
    args+=("${transport}://${h}:${tun}")
    make_unit "$name" "$BIN/wstunnel" "${args[@]}"
  fi
  save_state "$profile" "$role" wstunnel "$tun" "$ports" "$token" "$host" "$transport" "$mode"
}

setup_chisel(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" token="$6" transport="$7" mode="$8"
  install_engine chisel || return 1
  local dir="$BASE/$profile" name="${UNIT_PREFIX}${profile}-${role}" bh_raw bh dialer
  mkdir -p "$dir"
  bh_raw="$(bind_host_raw)"
  bh="$(bind_host)"
  dialer="$(dialer_role_for chisel "$mode")"
  cleanup_profile_units "$profile" "$role"

  if [[ "$role" != "$dialer" ]]; then
    check_port_conflicts tcp "$tun" || return 1
    local srv_args=(server --host "$bh_raw" --port "$tun" --auth "itun:${token}" --keepalive 20s)
    [[ "$mode" == 1 ]] && srv_args+=(--reverse)
    if [[ "$transport" == https ]]; then
      generate_self_cert "${dir}/server.crt" "${dir}/server.key" "Tunnel-Chisel"
      srv_args+=(--tls-cert "${dir}/server.crt" --tls-key "${dir}/server.key")
    fi
    make_unit "$name" "$BIN/chisel" "${srv_args[@]}"
  else
    if [[ "$role" == iran ]]; then
      IFS=',' read -r -a _chk <<< "$ports"
      check_port_conflicts tcp "${_chk[@]}" || return 1
    fi
    local h; h="$(normalize_host "$host")"
    local args=(client --auth "itun:${token}" --keepalive 20s --max-retry-interval 10s)
    [[ "$transport" == https ]] && args+=(--tls-skip-verify)
    args+=("${transport}://${h}:${tun}")
    local p; IFS=',' read -r -a arr <<< "$ports"
    if [[ "$mode" == 1 ]]; then
      for p in "${arr[@]}"; do args+=("R:${bh}:${p}:127.0.0.1:${p}"); done
    else
      for p in "${arr[@]}"; do args+=("${bh}:${p}:127.0.0.1:${p}"); done
    fi
    make_unit "$name" "$BIN/chisel" "${args[@]}"
  fi
  save_state "$profile" "$role" chisel "$tun" "$ports" "$token" "$host" "$transport" "$mode"
}

setup_backhaul(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" token="$6" transport="$7" accept_udp="$8"
  install_engine backhaul || return 1
  local dir="$BASE/$profile" config="$BASE/$profile/${role}.toml" name="${UNIT_PREFIX}${profile}-${role}" bh
  mkdir -p "$dir"
  bh="$(bind_host)"
  cleanup_profile_units "$profile" "$role"

  if [[ "$role" == iran ]]; then
    IFS=',' read -r -a arr <<< "$ports"
    check_port_conflicts tcp "$tun" "${arr[@]}" || return 1
    local p_arr="" p
    for p in "${arr[@]}"; do
      [[ -n "$p_arr" ]] && p_arr+=", "
      p_arr+="\"${p}\""
    done
    local tls_block=""
    if [[ "$transport" == wss || "$transport" == wssmux ]]; then
      generate_self_cert "${dir}/server.crt" "${dir}/server.key" "Tunnel-Backhaul"
      tls_block="tls_cert = \"${dir}/server.crt\"
tls_key = \"${dir}/server.key\"
"
    fi
    cat > "$config" <<EOF
[server]
bind_addr = "${bh}:${tun}"
transport = "${transport}"
token = "${token}"
accept_udp = ${accept_udp}
keepalive_period = 30
nodelay = true
heartbeat = 20
channel_size = 4096
mux_con = 8
mux_version = 2
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
${tls_block}log_level = "info"
web_port = 0
ports = [${p_arr}]
EOF
  else
    local h; h="$(normalize_host "$host")"
    cat > "$config" <<EOF
[client]
remote_addr = "${h}:${tun}"
transport = "${transport}"
token = "${token}"
connection_pool = 8
aggressive_pool = true
keepalive_period = 30
dial_timeout = 10
nodelay = true
retry_interval = 1
mux_version = 2
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
log_level = "info"
web_port = 0
EOF
  fi
  chmod 600 "$config"
  make_unit "$name" "$BIN/backhaul" -c "$config"
  save_state "$profile" "$role" backhaul "$tun" "$ports" "$token" "$host" "$transport" 1
}

write_frps_config(){
  local cfg="$1" bh_raw="$2" tun="$3" token="$4" transport="$5" set_proxy_bind="$6"
  cat > "$cfg" <<EOF
bindAddr = "${bh_raw}"
bindPort = ${tun}
auth.method = "token"
auth.token = "${token}"
transport.tls.force = true
EOF
  ((set_proxy_bind)) && echo "proxyBindAddr = \"${bh_raw}\"" >> "$cfg"
  [[ "$transport" == kcp ]] && echo "kcpBindPort = ${tun}" >> "$cfg"
  [[ "$transport" == quic ]] && echo "quicBindPort = ${tun}" >> "$cfg"
  chmod 600 "$cfg"
}

setup_frp(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" token="$6" transport="$7" mode="$8"
  install_engine frp || return 1
  local dir="$BASE/$profile" bh_raw p
  mkdir -p "$dir"
  bh_raw="$(bind_host_raw)"
  cleanup_profile_units "$profile" "$role"

  if [[ "$mode" == 1 ]]; then
    # Direct: Iran = frps, Abroad = frpc
    local config="$dir/${role}.toml" name="${UNIT_PREFIX}${profile}-${role}"
    if [[ "$role" == iran ]]; then
      IFS=',' read -r -a arr <<< "$ports"
      local pcheck="tcp"; [[ "$transport" == kcp || "$transport" == quic ]] && pcheck="udp"
      check_port_conflicts "$pcheck" "$tun" || return 1
      check_port_conflicts tcp "${arr[@]}" || return 1
      write_frps_config "$config" "$bh_raw" "$tun" "$token" "$transport" 1
      make_unit "$name" "$BIN/frps" -c "$config"
    else
      local h_raw; h_raw="$(normalize_host_raw "$host")"
      cat > "$config" <<EOF
serverAddr = "${h_raw}"
serverPort = ${tun}
auth.method = "token"
auth.token = "${token}"
transport.protocol = "${transport}"
transport.tls.enable = true
transport.poolCount = 8
transport.tcpMux = true
EOF
      IFS=',' read -r -a arr <<< "$ports"
      for p in "${arr[@]}"; do
        cat >> "$config" <<EOF

[[proxies]]
name = "tcp_${p}"
type = "tcp"
localIP = "127.0.0.1"
localPort = ${p}
remotePort = ${p}
EOF
      done
      make_unit "$name" "$BIN/frpc" -c "$config"
    fi
    chmod 600 "$config"
  else
    # Reverse: Abroad = frps + local frpc (stcp proxy), Iran = frpc (stcp visitor)
    if [[ "$role" == abroad ]]; then
      local pcheck="tcp"; [[ "$transport" == kcp || "$transport" == quic ]] && pcheck="udp"
      check_port_conflicts "$pcheck" "$tun" || return 1
      local s_cfg="$dir/frps.toml" c_cfg="$dir/frpc.toml"
      write_frps_config "$s_cfg" "$bh_raw" "$tun" "$token" "$transport" 0
      cat > "$c_cfg" <<EOF
serverAddr = "127.0.0.1"
serverPort = ${tun}
auth.method = "token"
auth.token = "${token}"
transport.protocol = "tcp"
transport.tls.enable = true
transport.poolCount = 8
transport.tcpMux = true
EOF
      IFS=',' read -r -a arr <<< "$ports"
      for p in "${arr[@]}"; do
        cat >> "$c_cfg" <<EOF

[[proxies]]
name = "stcp_${p}"
type = "stcp"
secretKey = "${token}"
localIP = "127.0.0.1"
localPort = ${p}
EOF
      done
      chmod 600 "$s_cfg" "$c_cfg"
      make_unit "${UNIT_PREFIX}${profile}-frps" "$BIN/frps" -c "$s_cfg"
      sleep 1
      make_unit "${UNIT_PREFIX}${profile}-frpc" "$BIN/frpc" -c "$c_cfg"
    else
      IFS=',' read -r -a arr <<< "$ports"
      check_port_conflicts tcp "${arr[@]}" || return 1
      local h_raw; h_raw="$(normalize_host_raw "$host")"
      local i_cfg="$dir/iran.toml"
      cat > "$i_cfg" <<EOF
serverAddr = "${h_raw}"
serverPort = ${tun}
auth.method = "token"
auth.token = "${token}"
transport.protocol = "${transport}"
transport.tls.enable = true
transport.poolCount = 8
transport.tcpMux = true
EOF
      for p in "${arr[@]}"; do
        cat >> "$i_cfg" <<EOF

[[visitors]]
name = "vis_${p}"
type = "stcp"
serverName = "stcp_${p}"
secretKey = "${token}"
bindAddr = "${bh_raw}"
bindPort = ${p}
EOF
      done
      chmod 600 "$i_cfg"
      make_unit "${UNIT_PREFIX}${profile}-iran" "$BIN/frpc" -c "$i_cfg"
    fi
  fi
  save_state "$profile" "$role" frp "$tun" "$ports" "$token" "$host" "$transport" "$mode"
}

setup_rathole(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" token="$6" transport="$7"
  install_engine rathole || return 1
  local dir="$BASE/$profile" config="$BASE/$profile/${role}.toml" name="${UNIT_PREFIX}${profile}-${role}" bh p
  mkdir -p "$dir"
  bh="$(bind_host)"
  cleanup_profile_units "$profile" "$role"

  local noise_pub="" noise_priv=""
  if [[ "$transport" == noise ]]; then
    if [[ "$role" == iran ]]; then
      local kp
      kp="$("$BIN/rathole" --genkey)"
      noise_priv="$(printf '%s\n' "$kp" | awk -F': ' '/Private Key:/ {print $2}')"
      noise_pub="$(printf '%s\n' "$kp" | awk -F': ' '/Public Key:/ {print $2}')"
      [[ -n "$noise_priv" && -n "$noise_pub" ]] || { err 'Failed to generate Rathole Noise keypair.'; return 1; }
      echo
      warn 'Rathole Noise Public Key (copy this for the abroad side):'
      echo "$noise_pub"
    else
      read -r -p 'Rathole Noise Public Key (generated on Iran): ' noise_pub
      [[ -n "$noise_pub" ]] || { err 'Public key cannot be empty.'; return 1; }
    fi
  fi

  if [[ "$role" == iran ]]; then
    IFS=',' read -r -a arr <<< "$ports"
    check_port_conflicts tcp "$tun" "${arr[@]}" || return 1
    cat > "$config" <<EOF
[server]
bind_addr = "${bh}:${tun}"

[server.transport]
type = "${transport}"
EOF
    if [[ "$transport" == noise ]]; then
      cat >> "$config" <<EOF

[server.transport.noise]
local_private_key = "${noise_priv}"
EOF
    fi
    for p in "${arr[@]}"; do
      cat >> "$config" <<EOF

[server.services.tcp_${p}]
bind_addr = "${bh}:${p}"
token = "${token}"
EOF
    done
  else
    local h; h="$(normalize_host "$host")"
    cat > "$config" <<EOF
[client]
remote_addr = "${h}:${tun}"

[client.transport]
type = "${transport}"
EOF
    if [[ "$transport" == noise ]]; then
      cat >> "$config" <<EOF

[client.transport.noise]
remote_public_key = "${noise_pub}"
EOF
    fi
    IFS=',' read -r -a arr <<< "$ports"
    for p in "${arr[@]}"; do
      cat >> "$config" <<EOF

[client.services.tcp_${p}]
local_addr = "127.0.0.1:${p}"
token = "${token}"
EOF
    done
  fi
  chmod 600 "$config"
  make_unit "$name" "$BIN/rathole" -c "$config"
  save_state "$profile" "$role" rathole "$tun" "$ports" "$token" "$host" "$transport" 1
}

write_ligolo_proxy_runner(){
  local run_proxy="$1" bh="$2" tun="$3" cfg="$4"
  cat > "$run_proxy" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
args=(-selfcert -laddr "${bh}:${tun}" -config "${cfg}")
if "${BIN}/ligolo-proxy" -h 2>&1 | grep -q -- '-daemon'; then
  args+=(-daemon)
  exec "${BIN}/ligolo-proxy" "\${args[@]}"
else
  exec bash -c 'sleep infinity | exec "\$0" "\$@"' "${BIN}/ligolo-proxy" "\${args[@]}"
fi
EOF
  chmod 700 "$run_proxy"
}

setup_ligolo(){
  local profile="$1" role="$2" mode="$3"
  install_engine ligolo || return 1
  local dir="$BASE/$profile" bh dialer
  mkdir -p "$dir"
  bh="$(bind_host)"
  dialer="$(dialer_role_for ligolo "$mode")"
  cleanup_profile_units "$profile" "$role"

  if [[ "$role" != "$dialer" ]]; then
    read -r -p 'Ligolo-proxy control port [11601]: ' TUN_PORT
    TUN_PORT="${TUN_PORT:-11601}"
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    read -r -p 'Forwarded ports, comma-separated (e.g. 80,443,2053): ' raw
    parse_ports "$raw" || return 1
    check_port_conflicts tcp "$TUN_PORT" || return 1

    local ifname="ligolo"
    if [[ "$profile" != ligolo ]]; then
      ifname="itun_${profile:0:10}"
    fi

    local cfg="${dir}/ligolo-ng.yaml"
    if [[ "$mode" == 1 ]]; then
      ensure_pkg socat || return 1
      IFS=',' read -r -a arr <<< "$PORTS_CSV"
      check_port_conflicts tcp "${arr[@]}" || return 1
      cat > "$cfg" <<EOF
interface:
  ${ifname}:
    routes:
      - 240.0.0.1/32
EOF
      chmod 600 "$cfg"
      # Wrapper script adds -daemon only when supported by installed ligolo-proxy binary
      local run_proxy="${dir}/run-proxy.sh"
      write_ligolo_proxy_runner "$run_proxy" "$bh" "$TUN_PORT" "$cfg"
      make_unit "${UNIT_PREFIX}${profile}-proxy" /bin/bash "$run_proxy"

      local p socat_listen
      for p in "${arr[@]}"; do
        if has_ipv6; then
          socat_listen="TCP6-LISTEN:${p},ipv6only=0,fork,reuseaddr"
        else
          socat_listen="TCP4-LISTEN:${p},fork,reuseaddr"
        fi
        make_unit "${UNIT_PREFIX}${profile}-fwd-${p}" "$(command -v socat)" "$socat_listen" "TCP:240.0.0.1:${p}"
      done
      save_state "$profile" "$role" ligolo "$TUN_PORT" "$PORTS_CSV" '' '' tun-pivot "$mode"
      ok 'Ligolo-ng proxy and socat per-port forwarders started.'
      cat <<MSG

${YLW}Next step once the abroad agent connects:${RST}
  Run menu option 12 -> "Ligolo-ng Auto-Bind & Start Route" on Iran!
  It will inspect the connected agent ID in logs, configure autobind in
  ${cfg}, ensure the '${ifname}' TUN route to 240.0.0.1/32 exists, and
  restart the daemon automatically (persists across reboots/reconnects).

  (Manual fallback if using an older pre-v0.8 binary without -daemon:
   systemctl stop ${UNIT_PREFIX}${profile}-proxy
   ${BIN}/ligolo-proxy -selfcert -laddr ${bh}:${TUN_PORT}
   -> session -> interface_create --name ${ifname} -> start
   -> ip route add 240.0.0.1/32 dev ${ifname} )
MSG
    else
      # Reverse mode: Abroad runs ligolo-proxy, Iran runs ligolo-agent and opens listeners
      cat > "$cfg" <<EOF
interface: {}
EOF
      chmod 600 "$cfg"
      local run_proxy="${dir}/run-proxy.sh"
      write_ligolo_proxy_runner "$run_proxy" "$bh" "$TUN_PORT" "$cfg"
      make_unit "${UNIT_PREFIX}${profile}-proxy" /bin/bash "$run_proxy"
      save_state "$profile" "$role" ligolo "$TUN_PORT" "$PORTS_CSV" '' '' tun-listener "$mode"
      ok 'Ligolo-ng proxy (Abroad listener) started.'
      echo -e "${YLW}Once Iran's ligolo-agent joins, attach to proxy and add listeners on Iran:${RST}"
      echo "  systemctl stop ${UNIT_PREFIX}${profile}-proxy && ${BIN}/ligolo-proxy -selfcert -laddr ${bh}:${TUN_PORT}"
      echo "  Inside ligolo console -> session (pick Iran agent), then run (use 0.0.0.0 if Iran has IPv6 disabled):"
      local p
      IFS=',' read -r -a arr <<< "$PORTS_CSV"
      for p in "${arr[@]}"; do
        echo "    listener_add --addr ${bh}:${p} --to 127.0.0.1:${p} --tcp"
      done
    fi
  else
    read -r -p 'Remote host (IPv4 / IPv6 / DNS) of the proxy side: ' REMOTE_HOST
    validate_remote_host "$REMOTE_HOST" || return 1
    read -r -p 'Proxy control port [11601]: ' TUN_PORT
    TUN_PORT="${TUN_PORT:-11601}"
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    PORTS_CSV=""
    local h; h="$(normalize_host "$REMOTE_HOST")"
    make_unit "${UNIT_PREFIX}${profile}-agent" "$BIN/ligolo-agent" -connect "${h}:${TUN_PORT}" -ignore-cert -retry
    save_state "$profile" "$role" ligolo "$TUN_PORT" '' '' "$REMOTE_HOST" tun-pivot "$mode"
    ok 'Ligolo-ng agent installed and started (auto-retry enabled).'
  fi
}

setup_waterwall(){
  local profile="$1" role="$2" host="${3:-}" tun="$4" ports="$5" transport="$6" mode="$7"
  install_engine waterwall || return 1
  local dir="$BASE/$profile" name="${UNIT_PREFIX}${profile}-${role}" bh_raw
  mkdir -p "$dir" "$dir/log" "$dir/libs"
  bh_raw="$(bind_host_raw)"
  cleanup_profile_units "$profile" "$role"

  IFS=',' read -r -a arr <<< "$ports"
  local port_expr use_hdr=0 out_port="${arr[0]}"
  if ((${#arr[@]} == 1)); then
    port_expr="${arr[0]}"
    use_hdr=0
  else
    port_expr="[$(IFS=,; echo "${arr[*]}")]"
    out_port='"dest_context->port"'
    use_hdr=1
  fi

  local mux_s="" mux_c="" rev_s_next="bridge1" rev_c_next="peer_sock"
  local dir_i_next="peer_sock" dir_a_next=""
  if [[ "$transport" == mux ]]; then
    mux_s='{ "name": "mux_s", "type": "MuxServer", "settings": { "flow-control": "credit", "adaptive-window": true, "keepalive": true }, "next": "NEXT_TARGET" },'
    mux_c='{ "name": "mux_c", "type": "MuxClient", "settings": { "mode": "fixed-connections-count", "per-worker-connections-count": 8, "flow-control": "credit", "adaptive-window": true, "keepalive": true, "ping-interval": 5000, "tolerance-ms": 15000 }, "next": "peer_sock" },'
    rev_s_next="mux_s"
    rev_c_next="mux_c"
    dir_i_next="mux_c"
    dir_a_next="mux_s"
  fi

  local tun_json="${dir}/tunnel.json" core_json="${dir}/core.json"
  local tcp_buf='"nodelay": true, "large-send-buffer": true, "large-recv-buffer": true'

  if [[ "$mode" == 1 ]]; then
    # Direct: Abroad dials Iran
    if [[ "$role" == iran ]]; then
      check_port_conflicts tcp "$tun" "${arr[@]}" || return 1
      local hdr_node="" u_next="bridge2"
      if ((use_hdr)); then
        u_next="hdr_c"
        hdr_node="{ \"name\": \"hdr_c\", \"type\": \"HeaderClient\", \"settings\": { \"data\": \"src_context->port\" }, \"next\": \"bridge2\" },"
      fi
      local mid_srv="" carrier_next="rev_srv"
      if [[ "$transport" == mux ]]; then
        carrier_next="mux_s"
        mid_srv="${mux_s/NEXT_TARGET/rev_srv}"
      fi
      cat > "$tun_json" <<EOF
{
  "name": "iran_direct_${profile}",
  "nodes": [
    { "name": "users_in", "type": "TcpListener", "settings": { "address": "${bh_raw}", "port": ${port_expr}, ${tcp_buf} }, "next": "${u_next}" },
    ${hdr_node}
    { "name": "bridge2", "type": "Bridge", "settings": { "pair": "bridge1" } },
    { "name": "bridge1", "type": "Bridge", "settings": { "pair": "bridge2" } },
    { "name": "rev_srv", "type": "ReverseServer", "settings": {}, "next": "bridge1" },
    ${mid_srv}
    { "name": "peer_in", "type": "TcpListener", "settings": { "address": "${bh_raw}", "port": ${tun}, ${tcp_buf} }, "next": "${carrier_next}" }
  ]
}
EOF
    else
      local h_raw; h_raw="$(normalize_host_raw "$host")"
      local hdr_node="" b1_next="core_out" mid_cli=""
      if ((use_hdr)); then
        b1_next="hdr_s"
        hdr_node="{ \"name\": \"hdr_s\", \"type\": \"HeaderServer\", \"settings\": { \"override\": \"dest_context->port\" }, \"next\": \"core_out\" },"
      fi
      [[ "$transport" == mux ]] && mid_cli="$mux_c"
      cat > "$tun_json" <<EOF
{
  "name": "abroad_direct_${profile}",
  "nodes": [
    { "name": "core_out", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": ${out_port}, ${tcp_buf} } },
    ${hdr_node}
    { "name": "bridge1", "type": "Bridge", "settings": { "pair": "bridge2" }, "next": "${b1_next}" },
    { "name": "bridge2", "type": "Bridge", "settings": { "pair": "bridge1" }, "next": "rev_cli" },
    { "name": "rev_cli", "type": "ReverseClient", "settings": { "minimum-unused": 16, "unused-timeout-ms": 60000 }, "next": "${rev_c_next}" },
    ${mid_cli}
    { "name": "peer_sock", "type": "TcpConnector", "settings": { "address": "${h_raw}", "port": ${tun}, ${tcp_buf} } }
  ]
}
EOF
    fi
  else
    # Reverse: Iran dials Abroad
    if [[ "$role" == iran ]]; then
      check_port_conflicts tcp "${arr[@]}" || return 1
      local h_raw; h_raw="$(normalize_host_raw "$host")"
      local hdr_node="" u_next="$dir_i_next" mid_cli=""
      if ((use_hdr)); then
        u_next="hdr_c"
        hdr_node="{ \"name\": \"hdr_c\", \"type\": \"HeaderClient\", \"settings\": { \"data\": \"src_context->port\" }, \"next\": \"${dir_i_next}\" },"
      fi
      [[ "$transport" == mux ]] && mid_cli="$mux_c"
      cat > "$tun_json" <<EOF
{
  "name": "iran_reverse_${profile}",
  "nodes": [
    { "name": "users_in", "type": "TcpListener", "settings": { "address": "${bh_raw}", "port": ${port_expr}, ${tcp_buf} }, "next": "${u_next}" },
    ${hdr_node}
    ${mid_cli}
    { "name": "peer_sock", "type": "TcpConnector", "settings": { "address": "${h_raw}", "port": ${tun}, ${tcp_buf} } }
  ]
}
EOF
    else
      check_port_conflicts tcp "$tun" || return 1
      local after_srv="core_out" hdr_node="" mid_srv=""
      if ((use_hdr)); then
        after_srv="hdr_s"
        hdr_node="{ \"name\": \"hdr_s\", \"type\": \"HeaderServer\", \"settings\": { \"override\": \"dest_context->port\" }, \"next\": \"core_out\" },"
      fi
      local in_next="$after_srv"
      if [[ "$transport" == mux ]]; then
        in_next="mux_s"
        mid_srv="${mux_s/NEXT_TARGET/$after_srv}"
      fi
      cat > "$tun_json" <<EOF
{
  "name": "abroad_reverse_${profile}",
  "nodes": [
    { "name": "core_out", "type": "TcpConnector", "settings": { "address": "127.0.0.1", "port": ${out_port}, ${tcp_buf} } },
    ${hdr_node}
    ${mid_srv}
    { "name": "peer_in", "type": "TcpListener", "settings": { "address": "${bh_raw}", "port": ${tun}, ${tcp_buf} }, "next": "${in_next}" }
  ]
}
EOF
    fi
  fi

  local workers=2 dns_strat="prefer-ipv4"
  has_ipv6 || dns_strat="only-ipv4"
  cat > "$core_json" <<EOF
{
  "log": {
    "path": "log/",
    "internal": { "loglevel": "WARN", "file": "internal.log", "console": false },
    "core": { "loglevel": "INFO", "file": "core.log", "console": true },
    "network": { "loglevel": "ERROR", "file": "network.log", "console": false },
    "dns": { "loglevel": "ERROR", "file": "dns.log", "console": false }
  },
  "dns": { "domain-strategy": "${dns_strat}" },
  "misc": {
    "workers": ${workers},
    "ram-profile": "server",
    "mtu": 1500,
    "splice": true,
    "tcp-tune": true,
    "try-enabling-bbr": false,
    "libs-path": "libs/"
  },
  "configs": [ "tunnel.json" ]
}
EOF
  chmod 600 "$tun_json" "$core_json"
  make_unit_with_workdir "$dir" "$name" "$BIN/Waterwall" "--config:${core_json}"
  save_state "$profile" "$role" waterwall "$tun" "$ports" "" "$host" "$transport" "$mode"
}

setup_rawtcp(){
  local profile="$1" role="$2" host="${3:-}" ports="$4"
  install_engine rawtcp || return 1
  local p socat_listen socat_bin
  socat_bin="$(command -v socat)"
  cleanup_profile_units "$profile" "$role"
  IFS=',' read -r -a arr <<< "$ports"
  if has_ipv6; then
    socat_listen="ipv6only=0,fork,reuseaddr"
    local listen_cmd="TCP6-LISTEN"
  else
    socat_listen="fork,reuseaddr"
    local listen_cmd="TCP4-LISTEN"
  fi
  if [[ "$role" == iran ]]; then
    check_port_conflicts tcp "${arr[@]}" || return 1
    local h; h="$(normalize_host "$host")"
    for p in "${arr[@]}"; do
      make_unit "${UNIT_PREFIX}${profile}-iran-${p}" "$socat_bin" "${listen_cmd}:${p},${socat_listen}" "TCP:${h}:${p}"
    done
    save_state "$profile" iran rawtcp "" "$ports" "" "$host" raw-tcp 1
  else
    check_port_conflicts tcp "${arr[@]}" || return 1
    for p in "${arr[@]}"; do
      make_unit "${UNIT_PREFIX}${profile}-abroad-${p}" "$socat_bin" "${listen_cmd}:${p},${socat_listen}" "TCP:127.0.0.1:${p}"
    done
    save_state "$profile" abroad rawtcp "" "$ports" "" "" raw-tcp 1
  fi
}

# ---------------------------------------------------------------------------
# Main Setup Wizard
# ---------------------------------------------------------------------------
setup_flow(){
  local role="$1" rc=0 transport="" mode=0 accept_udp="false"
  CURRENT_UNITS=()
  select_engine || return 1

  echo
  read -r -p "Profile name [default: ${ENGINE}]: " PROFILE
  PROFILE="${PROFILE:-$ENGINE}"
  validate_profile_name "$PROFILE" || return 1

  local modes; modes="$(engine_modes "$ENGINE")"
  case "$modes" in
    both)
      echo
      echo 'Connection direction:'
      echo '  1) Direct  - abroad side dials in to Iran listener'
      echo '  2) Reverse - Iran dials out to abroad listener (Iran still opens public ports)'
      read -r -p 'Choice [1]: ' mode; mode="${mode:-1}"
      [[ "$mode" == 1 || "$mode" == 2 ]] || { err 'Invalid choice.'; return 1; }
      ;;
    direct)
      mode=1
      info "${ENGINE} uses Direct mode (Iran opens public ports; abroad connects to Iran)."
      ;;
    reverse)
      mode=2
      info "${ENGINE} uses Reverse mode (Iran opens public ports and dials out to abroad)."
      ;;
  esac

  ensure_dualstack_ready

  case "$ENGINE" in
    ligolo)
      setup_ligolo "$PROFILE" "$role" "$mode" || rc=$?
      ;;
    rawtcp)
      if [[ "$role" == iran ]]; then
        read -r -p 'Abroad host (IPv4 / IPv6 / DNS) for direct TCP forward: ' REMOTE_HOST
        validate_remote_host "$REMOTE_HOST" || return 1
      else
        REMOTE_HOST=""
      fi
      read -r -p 'Ports to forward, comma-separated (e.g. 80,443,5201): ' raw
      parse_ports "$raw" || return 1
      setup_rawtcp "$PROFILE" "$role" "${REMOTE_HOST:-}" "$PORTS_CSV" || rc=$?
      ;;
    waterwall)
      local dialer; dialer="$(dialer_role_for waterwall "$mode")"
      if [[ "$role" == "$dialer" ]]; then
        read -r -p 'Remote host (IPv4 / IPv6 / DNS) of the other side: ' REMOTE_HOST
        validate_remote_host "$REMOTE_HOST" || return 1
      else
        REMOTE_HOST=""
      fi
      read -r -p 'Tunnel control port (e.g. 7000): ' TUN_PORT
      valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
      TUN_PORT="$((10#$TUN_PORT))"
      read -r -p 'Public ports to forward, comma-separated (e.g. 80,443,2053): ' raw
      parse_ports "$raw" || return 1
      for p in "${PORT_ARRAY[@]}"; do
        [[ "$p" != "$TUN_PORT" ]] || { err 'Control port cannot match a forwarded port.'; return 1; }
      done
      echo 'WaterWall transport:  1) tcp (raw)   2) mux (MuxClient/MuxServer credit flow)'
      read -r -p 'Choice [1]: ' wt; wt="${wt:-1}"
      case "$wt" in 1) transport=tcp ;; 2) transport=mux ;; *) err 'Invalid transport.'; return 1 ;; esac
      setup_waterwall "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$transport" "$mode" || rc=$?
      ;;
    *)
      ask_flexible "$ENGINE" "$role" "$mode" 1 || return 1
      local p
      for p in "${PORT_ARRAY[@]}"; do
        [[ "$p" != "$TUN_PORT" ]] || { err 'The control port must not match any forwarded port.'; return 1; }
      done
      case "$ENGINE" in
        gost)
          echo
          echo 'GOST transport:'
          echo '  1) mtcp-yamux  (Multiplexed TCP + YAMUX)   [Recommended]'
          echo '  2) mtcp-smux   (Multiplexed TCP + SMUX)'
          echo '  3) tcp         (Raw TCP relay baseline)'
          echo '  4) ws          (Plain WebSocket)'
          echo '  5) wss         (WebSocket over TLS)'
          echo '  6) mwss        (Multiplexed WebSocket over TLS)'
          echo '  7) tls         (TLS)'
          echo '  8) mtls        (Multiplexed TLS)'
          echo '  9) quic        (QUIC over UDP - no TCP head-of-line blocking)'
          echo ' 10) kcp         (KCP over UDP - low latency on packet loss)'
          read -r -p 'Transport [1]: ' gt; gt="${gt:-1}"
          case "$gt" in
            1) transport=mtcp-yamux ;; 2) transport=mtcp-smux ;; 3) transport=tcp ;;
            4) transport=ws ;; 5) transport=wss ;; 6) transport=mwss ;;
            7) transport=tls ;; 8) transport=mtls ;; 9) transport=quic ;; 10) transport=kcp ;;
            *) err 'Invalid GOST transport.'; return 1 ;;
          esac
          setup_gost "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" "$mode" || rc=$?
          ;;
        brook)
          echo
          echo 'Brook transport:'
          echo '  1) ws      (WebSocket + Brook encryption, works with raw IP/IPv6) [Default]'
          echo '  2) server  (Standard Brook TCP+UDP encrypted, lowest overhead)'
          echo '  3) wss     (WebSocket over TLS + Chrome TLS fingerprint)'
          echo '  4) quic    (QUIC over UDP)'
          read -r -p 'Transport [1]: ' bt; bt="${bt:-1}"
          case "$bt" in
            1) transport=ws ;; 2) transport=server ;; 3) transport=wss ;; 4) transport=quic ;;
            *) err 'Invalid Brook transport.'; return 1 ;;
          esac
          if [[ "$transport" != server ]]; then
            read -r -p 'Disable inner Brook encryption (--withoutBrookProtocol)? [y/N]: ' nb
            if [[ "${nb,,}" == y || "${nb,,}" == yes ]]; then
              transport="${transport}:raw"
            else
              transport="${transport}:enc"
            fi
          fi
          setup_brook "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" || rc=$?
          ;;
        wstunnel)
          echo
          echo 'Wstunnel transport:'
          echo '  1) wss  (WebSocket over TLS - blends with HTTPS) [Default]'
          echo '  2) ws   (Plain WebSocket without TLS - for raw WS comparison)'
          read -r -p 'Transport [1]: ' wt2; wt2="${wt2:-1}"
          case "$wt2" in 1) transport=wss ;; 2) transport=ws ;; *) err 'Invalid transport.'; return 1 ;; esac
          setup_wstunnel "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" "$mode" || rc=$?
          ;;
        chisel)
          echo
          echo 'Chisel transport:  1) http (faster)   2) https (TLS encrypted)'
          read -r -p 'Transport [1]: ' ct; ct="${ct:-1}"
          case "$ct" in 1) transport=http ;; 2) transport=https ;; *) err 'Invalid transport.'; return 1 ;; esac
          setup_chisel "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" "$mode" || rc=$?
          ;;
        backhaul)
          echo
          echo 'Backhaul transport: tcp / tcpmux / ws / wss / wsmux / wssmux'
          read -r -p 'Transport [tcpmux]: ' transport; transport="${transport:-tcpmux}"
          [[ "$transport" =~ ^(tcp|tcpmux|ws|wss|wsmux|wssmux)$ ]] || { err 'Invalid Backhaul transport.'; return 1; }
          read -r -p 'Enable UDP forwarding (accept_udp)? [y/N]: ' au
          [[ "${au,,}" == y || "${au,,}" == yes ]] && accept_udp="true" || accept_udp="false"
          setup_backhaul "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" "$accept_udp" || rc=$?
          ;;
        frp)
          echo
          echo 'FRP transport:  1) tcp   2) kcp (UDP)   3) quic (UDP)   4) websocket'
          read -r -p 'Transport [1]: ' ft; ft="${ft:-1}"
          case "$ft" in
            1) transport=tcp ;; 2) transport=kcp ;; 3) transport=quic ;; 4) transport=websocket ;;
            *) err 'Invalid FRP transport.'; return 1 ;;
          esac
          setup_frp "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" "$mode" || rc=$?
          ;;
        rathole)
          echo
          echo 'Rathole transport:  1) tcp   2) websocket   3) noise (X25519 encrypted)'
          read -r -p 'Transport [1]: ' rt; rt="${rt:-1}"
          case "$rt" in
            1) transport=tcp ;; 2) transport=websocket ;; 3) transport=noise ;;
            *) err 'Invalid Rathole transport.'; return 1 ;;
          esac
          setup_rathole "$PROFILE" "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" || rc=$?
          ;;
      esac
      ;;
  esac

  if ((rc == 0)); then
    echo
    [[ "$ENGINE" == ligolo ]] && return 0
    ok "Profile '${PROFILE}' (${role}) configured and active."
    local mode_label; [[ "$mode" == 1 ]] && mode_label=Direct || mode_label=Reverse
    echo "Profile: $PROFILE | Engine: $ENGINE | Transport: ${transport:-raw} | Role: $role | Mode: $mode_label"
    [[ -n "${TUN_PORT:-}" ]] && echo "Control port: $TUN_PORT | Forwarded ports: $PORTS_CSV" || echo "Forwarded ports: $PORTS_CSV"

    local dialer ctrl_owner ctrl_proto="tcp"
    dialer="$(dialer_role_for "$ENGINE" "$mode")"
    [[ "$mode" == 1 ]] && ctrl_owner=iran || ctrl_owner=abroad
    [[ "${transport:-}" =~ ^(quic|kcp|.*quic.*)$ ]] && ctrl_proto="udp"

    echo -e "${YLW}Firewall / Datacenter panel checklist:${RST}"
    if [[ -n "${TUN_PORT:-}" ]]; then
      echo "  - Control port ${TUN_PORT}/${ctrl_proto} on ${ctrl_owner^^}"
      [[ "$ENGINE" == frp && "$ctrl_proto" == udp ]] && echo "  - Also open ${TUN_PORT}/tcp on ${ctrl_owner^^} (FRP control fallback)"
    fi
    echo "  - Forwarded ports ${PORTS_CSV} (tcp) on IRAN"
    [[ "$ENGINE" == brook ]] && echo "  - Brook also relays UDP on ${PORTS_CSV}; open UDP if needed."

    if [[ -n "${TOKEN:-}" && "$role" != "$dialer" ]]; then
      warn "Now run option $([[ "$role" == iran ]] && echo 2 || echo 1) on the OTHER server with:"
      echo "  Engine=$ENGINE | Profile=$PROFILE | Mode=$mode_label | Transport=${transport} | ControlPort=$TUN_PORT | Ports=$PORTS_CSV"
      echo "  Token: $TOKEN"
    fi
  fi
  return "$rc"
}

# ---------------------------------------------------------------------------
# Ligolo-ng v0.8+ Auto-Bind Helper
# ---------------------------------------------------------------------------
ligolo_autobind_helper(){
  echo -e "${CYN}=== Ligolo-ng Auto-Bind & TUN Route Helper ===${RST}"
  local st files=() i=0
  while IFS= read -r st; do files+=("$st"); done < <(find "$PROFILES_DIR" -maxdepth 1 -name '*.iran.state' -type f 2>/dev/null | sort || true)
  local lig_profiles=() f
  for f in "${files[@]}"; do
    # shellcheck disable=SC1090
    ( . "$f"; [[ "$ENGINE" == ligolo && "$MODE" == 1 ]] ) && lig_profiles+=("$f")
  done
  if ((${#lig_profiles[@]} == 0)); then
    warn 'No Direct-mode Ligolo-ng Iran profile found.'
    return 0
  fi
  for f in "${lig_profiles[@]}"; do
    i=$((i + 1))
    echo "  ${i}) $(basename "$f" .iran.state)"
  done
  read -r -p 'Select profile [1]: ' idx; idx="${idx:-1}"
  [[ "$idx" =~ ^[0-9]+$ ]] && ((idx >= 1 && idx <= ${#lig_profiles[@]})) || { err 'Invalid choice.'; return 1; }
  local chosen="${lig_profiles[$((idx - 1))]}"
  # shellcheck disable=SC1090
  . "$chosen"

  local unit="${UNIT_PREFIX}${PROFILE}-proxy.service"
  local cfg="${BASE}/${PROFILE}/ligolo-ng.yaml"
  local ifname="ligolo"
  [[ "$PROFILE" != ligolo ]] && ifname="itun_${PROFILE:0:10}"

  local agent_id
  agent_id="$(journalctl -u "$unit" -n 200 --no-pager 2>/dev/null | grep -oE 'id="?([0-9A-Za-z_-]+)"?' | tail -n1 | sed -E 's/^id="?([^"]+)"?$/\1/' || true)"
  if [[ -z "$agent_id" ]]; then
    warn "Could not find an 'Agent joined ... id=...' line in ${unit} logs yet."
    read -r -p 'Enter the agent SessionID manually (or press Enter to cancel): ' agent_id
    [[ -n "$agent_id" ]] || return 0
  else
    ok "Detected connected agent SessionID: ${agent_id}"
  fi

  cat > "$cfg" <<EOF
daemon: true
agent:
  ${agent_id}:
    autobind: true
    interface: ${ifname}
interface:
  ${ifname}:
    routes:
      - 240.0.0.1/32
EOF
  chmod 600 "$cfg"

  if ! ip link show "$ifname" >/dev/null 2>&1; then
    ip tuntap add user root mode tun "$ifname" 2>/dev/null || true
    ip link set "$ifname" up 2>/dev/null || true
  fi
  ip route replace 240.0.0.1/32 dev "$ifname" 2>/dev/null || true

  systemctl restart "$unit"
  sleep 2
  systemctl status "$unit" --no-pager -n 10 || true
  echo
  ip route show dev "$ifname" 2>/dev/null || warn "Interface ${ifname} not up yet; check 'journalctl -u ${unit} -n 50'."
}

# ---------------------------------------------------------------------------
# Status, Resource Profiling, Logs, Service Control, Uninstall
# ---------------------------------------------------------------------------
print_unit_resources(){
  local unit="$1" pid rss cpu_ns restarts state active_since fds
  state="$(systemctl is-active "$unit" 2>/dev/null || echo inactive)"
  pid="$(systemctl show -p MainPID --value "$unit" 2>/dev/null || echo 0)"
  restarts="$(systemctl show -p NRestarts --value "$unit" 2>/dev/null || echo 0)"
  active_since="$(systemctl show -p ActiveEnterTimestamp --value "$unit" 2>/dev/null || echo -)"
  if [[ "$pid" =~ ^[0-9]+$ ]] && ((pid > 0)) && [[ -d "/proc/$pid" ]]; then
    rss="$(ps -p "$pid" -o rss= 2>/dev/null | awk '{printf "%.1f MB", $1/1024}')"
    cpu_ns="$(ps -p "$pid" -o %cpu= 2>/dev/null | xargs || echo 0)"
    fds="$(ls -1 "/proc/$pid/fd" 2>/dev/null | wc -l || echo '?')"
    printf "  %-32s %-10s PID=%-7s RSS=%-10s CPU=%-5s%% FDs=%-5s Restarts=%s\n" "$unit" "$state" "$pid" "$rss" "$cpu_ns" "$fds" "$restarts"
  else
    printf "  %-32s %-10s (not running, Restarts=%s, Since=%s)\n" "$unit" "$state" "$restarts" "$active_since"
  fi
}

status_all(){
  echo -e "${CYN}=== Managed Tunnel Services & Live Resources ===${RST}"
  local units=() u
  while IFS= read -r u; do
    [[ -n "$u" ]] && units+=("$u")
  done < <(systemctl list-unit-files --no-legend "${UNIT_PREFIX}*.service" 2>/dev/null | awk '{print $1}' | sort || true)

  if ((${#units[@]} == 0)); then
    warn 'No managed tunnel services installed.'
  else
    for u in "${units[@]}"; do
      print_unit_resources "$u"
    done
  fi

  echo
  echo -e "${CYN}=== Configured Profiles ===${RST}"
  local sf found=0
  while IFS= read -r sf; do
    found=1
    # shellcheck disable=SC1090
    (
      . "$sf"
      local m="Direct"; [[ "${MODE:-1}" == 2 ]] && m="Reverse"
      echo "  - ${PROFILE} (${ROLE}) | engine=${ENGINE} | transport=${TRANSPORT} | mode=${m} | ctrl=${TUN_PORT:-none} | ports=${PORTS:-none} | remote=${REMOTE_HOST:-listener}"
    )
  done < <(find "$PROFILES_DIR" -maxdepth 1 -name '*.state' -type f 2>/dev/null | sort || true)
  ((found)) || echo '  (none)'

  echo
  echo -e "${CYN}=== Listening TCP/UDP Ports ===${RST}"
  ss -lntup 2>/dev/null | head -n 60 || true

  echo
  local v6_avail="no" v6only="n/a"
  has_ipv6 && v6_avail="yes"
  v6only="$(sysctl -n net.ipv6.bindv6only 2>/dev/null || echo unknown)"
  echo "IPv6 stack active: ${v6_avail} | net.ipv6.bindv6only=${v6only} (0 = [::] serves IPv4+IPv6 simultaneously)"
}

pick_unit(){
  local units=() u i=0
  while IFS= read -r u; do
    [[ -n "$u" ]] && units+=("$u")
  done < <(systemctl list-unit-files --no-legend "${UNIT_PREFIX}*.service" 2>/dev/null | awk '{print $1}' | sort || true)
  ((${#units[@]})) || { warn 'No managed services found.'; return 1; }
  echo
  for u in "${units[@]}"; do
    i=$((i + 1))
    echo "  ${i}) ${u} ($(systemctl is-active "$u" 2>/dev/null || echo unknown))"
  done
  read -r -p 'Select service number: ' idx
  [[ "$idx" =~ ^[0-9]+$ ]] && ((idx >= 1 && idx <= ${#units[@]})) || { err 'Invalid choice.'; return 1; }
  PICKED_UNIT="${units[$((idx - 1))]}"
}

show_logs(){
  pick_unit || return 0
  read -r -p 'Follow live logs? [y/N]: ' f
  if [[ "${f,,}" == y || "${f,,}" == yes ]]; then
    journalctl -u "$PICKED_UNIT" -n 50 -f || true
  else
    journalctl -u "$PICKED_UNIT" -n 120 --no-pager || true
  fi
}

service_action(){
  local action="$1"
  [[ "$action" =~ ^(start|stop|restart)$ ]] || { err 'Invalid action.'; return 1; }
  echo "  1) Apply '${action}' to ALL managed services"
  echo "  2) Apply '${action}' to ONE service"
  read -r -p 'Choice [1]: ' sc; sc="${sc:-1}"
  if [[ "$sc" == 2 ]]; then
    pick_unit || return 0
    systemctl "$action" "$PICKED_UNIT" || warn "Failed to ${action} ${PICKED_UNIT}"
    ok "${action} applied to ${PICKED_UNIT}."
    return 0
  fi
  local f unit found=0
  for f in /etc/systemd/system/${UNIT_PREFIX}*.service; do
    [[ -e "$f" ]] || continue
    found=1
    unit="$(basename "$f")"
    systemctl "$action" "$unit" || warn "Failed to ${action}: ${unit}"
  done
  ((found)) || warn 'No managed services found.'
  systemctl daemon-reload
  ok "Action '${action}' applied to all managed services."
}

uninstall_menu(){
  echo
  echo '  1) Uninstall a SINGLE profile'
  echo '  2) Uninstall ALL tunnels, configs and manager-installed binaries'
  read -r -p 'Choice: ' uc
  case "$uc" in
    1)
      local sfs=() sf i=0
      while IFS= read -r sf; do sfs+=("$sf"); done < <(find "$PROFILES_DIR" -maxdepth 1 -name '*.state' -type f 2>/dev/null | sort || true)
      ((${#sfs[@]})) || { warn 'No installed profiles found.'; return 0; }
      for sf in "${sfs[@]}"; do
        i=$((i + 1))
        echo "  ${i}) $(basename "$sf" .state)"
      done
      read -r -p 'Select profile number to remove: ' idx
      [[ "$idx" =~ ^[0-9]+$ ]] && ((idx >= 1 && idx <= ${#sfs[@]})) || { err 'Invalid choice.'; return 1; }
      local target="${sfs[$((idx - 1))]}"
      # shellcheck disable=SC1090
      . "$target"
      cleanup_profile_units "$PROFILE" "$ROLE"
      rm -f "$target"
      # Remove profile directory only if no other role state uses it
      if ! find "$PROFILES_DIR" -maxdepth 1 -name "${PROFILE}.*.state" -type f 2>/dev/null | grep -q .; then
        rm -rf "${BASE:?}/${PROFILE}"
      fi
      ok "Removed profile '${PROFILE}' (${ROLE})."
      ;;
    2)
      echo -e "${RED}This removes every ${UNIT_PREFIX}*.service, ${BASE}, and binaries installed by ${APP}.${RST}"
      read -r -p 'Type DELETE to confirm: ' confirm
      [[ "$confirm" == DELETE ]] || { warn 'Cancelled.'; return 0; }
      local f unit marker binname
      for f in /etc/systemd/system/${UNIT_PREFIX}*.service; do
        [[ -e "$f" ]] || continue
        unit="$(basename "$f")"
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
        rm -f "$f"
      done
      systemctl daemon-reload
      for marker in "$BASE"/.owns-*; do
        [[ -e "$marker" ]] || continue
        binname="${marker##*.owns-}"
        rm -f "${BIN}/${binname}"
      done
      rm -rf "$BASE" "$LOG_DIR"
      ok 'All managed services, profiles, and binaries removed.'
      ;;
    *) warn 'Invalid choice.' ;;
  esac
}

# ---------------------------------------------------------------------------
# IPv6 Dual-Stack & Connectivity Probe
# ---------------------------------------------------------------------------
check_ipv6_dualstack(){
  echo -e "${CYN}=== IPv4 / IPv6 Dual-Stack Diagnostic ===${RST}"
  if has_ipv6; then
    ok 'Kernel IPv6 stack is active (/proc/net/if_inet6 present).'
  else
    warn 'Kernel IPv6 is disabled (net.ipv6.conf.all.disable_ipv6=1 or no IPv6 interface).'
  fi
  local v
  v="$(sysctl -n net.ipv6.bindv6only 2>/dev/null || echo unknown)"
  echo "net.ipv6.bindv6only = ${v}"
  if [[ "$v" == "1" ]]; then
    warn '[::] listeners will NOT accept IPv4 connections while net.ipv6.bindv6only=1.'
    read -r -p 'Set net.ipv6.bindv6only=0 now and persist it? [Y/n]: ' ans
    ans="${ans:-y}"
    if [[ "${ans,,}" == y || "${ans,,}" == yes ]]; then
      sysctl -w net.ipv6.bindv6only=0 >/dev/null
      echo 'net.ipv6.bindv6only = 0' > "/etc/sysctl.d/99-${APP}.conf"
      ok "Applied and saved to /etc/sysctl.d/99-${APP}.conf. Restart tunnel services to rebind."
    fi
  elif [[ "$v" == "0" ]]; then
    ok 'net.ipv6.bindv6only=0: [::] listeners accept both IPv4 and IPv6 simultaneously.'
  fi
  echo
  read -r -p 'Test TCP reachability to a remote host:port? (press Enter to skip, or enter host): ' th
  if [[ -n "$th" ]]; then
    read -r -p 'Port: ' tp
    valid_port "$tp" || { err 'Invalid port.'; return 1; }
    local raw_h; raw_h="$(normalize_host_raw "$th")"
    python3 - "$raw_h" "$tp" <<'PY'
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
for fam, label in ((socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
    try:
        infos = socket.getaddrinfo(host, port, fam, socket.SOCK_STREAM)
    except socket.gaierror as e:
        print(f"  [{label}] DNS/address unavailable: {e}")
        continue
    for _, socktype, proto, _, sa in infos[:1]:
        t0 = time.perf_counter()
        s = socket.socket(fam, socktype, proto)
        s.settimeout(4.0)
        try:
            s.connect(sa)
            ms = (time.perf_counter() - t0) * 1000
            print(f"  [{label}] Connected to {sa[0]}:{port} in {ms:.2f} ms")
        except Exception as e:
            print(f"  [{label}] Failed ({sa[0]}:{port}): {e}")
        finally:
            s.close()
PY
  fi
}

# ---------------------------------------------------------------------------
# Benchmark & Stability Suite (Throughput, Mux, Latency, RAM/CPU, Soak)
# ---------------------------------------------------------------------------
snapshot_resources(){
  local u
  while IFS= read -r u; do
    [[ -n "$u" ]] && print_unit_resources "$u"
  done < <(systemctl list-units --state=active --type=service --no-legend "${UNIT_PREFIX}*.service" 2>/dev/null | awk '{print $1}' | sort || true)
}

tcp_latency_probe(){
  read -r -p 'Target host (e.g. Iran IP or 127.0.0.1) [127.0.0.1]: ' h; h="${h:-127.0.0.1}"
  read -r -p 'Target forwarded port: ' p
  valid_port "$p" || { err 'Invalid port.'; return 1; }
  read -r -p 'Number of TCP connect probes [20]: ' cnt; cnt="${cnt:-20}"
  [[ "$cnt" =~ ^[0-9]+$ ]] && ((cnt >= 1 && cnt <= 500)) || { err 'Invalid count.'; return 1; }
  local raw_h; raw_h="$(normalize_host_raw "$h")"
  info "Probing TCP connect RTT to ${raw_h}:${p} (${cnt} samples) ..."
  python3 - "$raw_h" "$p" "$cnt" <<'PY'
import socket, statistics, sys, time
host, port, cnt = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
samples, fails = [], 0
for _ in range(cnt):
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=5.0):
            samples.append((time.perf_counter() - t0) * 1000.0)
    except Exception:
        fails += 1
    time.sleep(0.1)
if not samples:
    print(f"All {cnt} TCP probes failed.")
    sys.exit(1)
s = sorted(samples)
p95 = s[min(len(s) - 1, int(0.95 * len(s)))]
jit = statistics.stdev(samples) if len(samples) > 1 else 0.0
print(f"Success: {len(samples)}/{cnt} | Failures: {fails}")
print(f"RTT ms -> min: {min(samples):.2f} | avg: {statistics.mean(samples):.2f} | p95: {p95:.2f} | max: {max(samples):.2f} | jitter(sd): {jit:.2f}")
PY
}

stability_soak_test(){
  read -r -p 'Target host (e.g. Iran IP or 127.0.0.1) [127.0.0.1]: ' h; h="${h:-127.0.0.1}"
  read -r -p 'Target forwarded port: ' p
  valid_port "$p" || { err 'Invalid port.'; return 1; }
  read -r -p 'Concurrent keepalive connections to hold [16]: ' conns; conns="${conns:-16}"
  read -r -p 'Duration in seconds [60]: ' dur; dur="${dur:-60}"
  [[ "$conns" =~ ^[0-9]+$ ]] && ((conns >= 1 && conns <= 256)) || { err 'Invalid connection count.'; return 1; }
  [[ "$dur" =~ ^[0-9]+$ ]] && ((dur >= 5 && dur <= 3600)) || { err 'Invalid duration.'; return 1; }

  echo -e "${CYN}--- Initial Tunnel Resource Snapshot ---${RST}"
  snapshot_resources

  local raw_h; raw_h="$(normalize_host_raw "$h")"
  info "Holding ${conns} concurrent TCP connections to ${raw_h}:${p} for ${dur}s (sampling every 10s)..."
  python3 - "$raw_h" "$p" "$conns" "$dur" <<'PY' &
import socket, sys, time
host, port, conns, dur = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
socks = []
failed = 0
for _ in range(conns):
    try:
        s = socket.create_connection((host, port), timeout=5.0)
        socks.append(s)
    except Exception:
        failed += 1
print(f"[soak] Opened {len(socks)}/{conns} connections (initial failures: {failed})", flush=True)
end = time.time() + dur
while time.time() < end:
    alive = 0
    for s in socks:
        try:
            s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            alive += 1
        except Exception:
            pass
    time.sleep(min(5.0, max(0.1, end - time.time())))
for s in socks:
    try:
        s.close()
    except Exception:
        pass
print(f"[soak] Completed {dur}s soak test.", flush=True)
PY
  local py_pid=$!
  local elapsed=0
  while kill -0 "$py_pid" 2>/dev/null; do
    sleep 10
    elapsed=$((elapsed + 10))
    if kill -0 "$py_pid" 2>/dev/null; then
      echo -e "${CYN}--- Snapshot @ ${elapsed}s ---${RST}"
      snapshot_resources
    fi
  done
  wait "$py_pid" || true
  echo -e "${CYN}--- Final Tunnel Resource Snapshot ---${RST}"
  snapshot_resources
}

benchmark_menu(){
  echo
  echo -e "${CYN}=== Benchmark, Multiplexing & Diagnostics ===${RST}"
  echo '  1) Run iperf3 SERVER on 127.0.0.1:PORT (Abroad target)'
  echo '  2) Run iperf3 CLIENT test (Single-stream / Multi-stream MUX / Reverse) + RAM/CPU delta'
  echo '  3) TCP Connect Latency & Jitter probe (RTT min/avg/p95/max)'
  echo '  4) Long-lived Connection Stability & Memory-Leak soak test'
  echo '  5) Live RAM / CPU / FD / Socket snapshot of active tunnels'
  read -r -p 'Choice: ' c
  case "$c" in
    1)
      ensure_pkg iperf3 || return 1
      read -r -p 'Local port to listen on (match forwarded port): ' p
      valid_port "$p" || { err 'Invalid port.'; return 1; }
      info "Starting iperf3 server on 127.0.0.1:${p} (Ctrl+C to stop)..."
      iperf3 -s -B 127.0.0.1 -p "$p" || true
      ;;
    2)
      ensure_pkg iperf3 || return 1
      read -r -p 'Target host (Iran IP, or 127.0.0.1 if testing locally on Iran): ' h
      read -r -p 'Target forwarded port: ' p
      valid_port "$p" || { err 'Invalid port.'; return 1; }
      read -r -p 'Parallel streams (-P, use 1 for single stream or 8+ to test MUX) [8]: ' streams
      streams="${streams:-8}"
      [[ "$streams" =~ ^[0-9]+$ ]] && ((streams >= 1 && streams <= 64)) || { err 'Invalid stream count.'; return 1; }
      read -r -p 'Duration in seconds [15]: ' d; d="${d:-15}"
      [[ "$d" =~ ^[0-9]+$ ]] && ((d >= 1 && d <= 300)) || { err 'Invalid duration.'; return 1; }
      read -r -p 'Direction: 1) Upload (Client->Server)  2) Download (-R, Server->Client) [1]: ' dir_c
      dir_c="${dir_c:-1}"
      local extra=()
      [[ "$dir_c" == 2 ]] && extra+=(-R)
      echo -e "${CYN}--- Before Test: Tunnel Resources ---${RST}"
      snapshot_resources
      echo
      iperf3 -c "$(normalize_host_raw "$h")" -p "$p" -P "$streams" -t "$d" "${extra[@]}" || true
      echo
      echo -e "${CYN}--- After Test: Tunnel Resources ---${RST}"
      snapshot_resources
      ;;
    3) tcp_latency_probe ;;
    4) stability_soak_test ;;
    5) snapshot_resources ;;
    *) warn 'Invalid choice.' ;;
  esac
}

firewall_hint(){
  echo
  echo 'Firewall notes: ensure the control port (on the listener side) and all'
  echo 'forwarded ports (always on Iran) are open in ufw/iptables and cloud panels.'
}

architecture_guide(){
  cat <<'EOF'
=== Topology ===
  End User -> Iran Public IP:P -> [Tunnel] -> Abroad 127.0.0.1:P

=== Direct vs Reverse ===
  - Direct : Abroad connects IN to Iran's tunnel control port.
  - Reverse: Iran connects OUT to Abroad's tunnel control port (while Iran
             still listens publicly on the forwarded ports).

=== Protocol Comparison Notes ===
  1) GOST v3 (mtcp-yamux / mtcp-smux / tcp / ws / wss / mwss / quic / kcp):
     - mtcp+yamux multiplexes all streams over one TCP socket; great for many
       short connections, low RAM (~tens of MB), check multi-stream iperf3 (-P 8)
       for head-of-line blocking vs GOST QUIC (no HoL blocking) or GOST raw TCP.
  2) Brook (ws / server / wss / quic):
     - Spins up one relay process per port (TCP+UDP). Very fast in native
       'server' or 'ws' mode; toggle --withoutBrookProtocol to isolate
       encryption CPU cost vs speed.
  3) Wstunnel (wss vs ws) vs Raw TCP (option 10 or GOST tcp):
     - Compare Wstunnel 'ws' vs Raw TCP to measure WebSocket framing cost,
       and 'wss' vs 'ws' to measure TLS overhead vs DPI camouflage.
  4) Ligolo-ng (L3 TUN 240.0.0.1 + socat):
     - Uses gVisor userland TCP/IP stack over TLS. After agent joins, run
       menu option 12 to configure persistent autobind in ligolo-ng.yaml.

=== IPv4 + IPv6 Simultaneously ===
  - Listeners bind to [::] whenever IPv6 is active, and net.ipv6.bindv6only=0
    lets the SAME socket serve IPv4 and IPv6 clients simultaneously.
  - To run an explicit IPv4 tunnel and IPv6 tunnel simultaneously on separate
    ports, give each setup its own Profile name (e.g. 'gost-v4' and 'gost-v6').
EOF
}

main_menu(){
  while true; do
    clear 2>/dev/null || true
    echo -e "${CYN}=====================================================${RST}"
    echo -e "${CYN}         IRAN TUNNEL MANAGER  |  Ubuntu 22/24+${RST}"
    echo -e "${CYN}=====================================================${RST}"
    echo '  1) Install / configure IRAN side (public port endpoint)'
    echo '  2) Install / configure ABROAD side (127.0.0.1 target)'
    echo '  3) Status, live RAM/CPU/FD usage & active ports'
    echo '  4) View service logs'
    echo '  5) Architecture & protocol comparison guide'
    echo '  6) Uninstall a profile or ALL tunnels'
    echo '  7) Start service(s)'
    echo '  8) Stop service(s)'
    echo '  9) Restart service(s)'
    echo ' 10) Check / fix IPv6 dual-stack & test IPv4/IPv6 connectivity'
    echo ' 11) Benchmark & Diagnostics (iperf3 mux, latency, soak, resources)'
    echo ' 12) Ligolo-ng Auto-Bind & TUN Route helper (Iran Direct)'
    echo '  0) Exit'
    read -r -p 'Choice: ' choice
    case "$choice" in
      1) if setup_flow iran; then firewall_hint; fi; pause ;;
      2) if setup_flow abroad; then firewall_hint; fi; pause ;;
      3) status_all || true; pause ;;
      4) show_logs || true; pause ;;
      5) architecture_guide; pause ;;
      6) uninstall_menu || true; pause ;;
      7) service_action start || true; pause ;;
      8) service_action stop || true; pause ;;
      9) service_action restart || true; pause ;;
      10) check_ipv6_dualstack || true; pause ;;
      11) benchmark_menu || true; pause ;;
      12) ligolo_autobind_helper || true; pause ;;
      0) exit 0 ;;
      *) warn 'Invalid choice.'; sleep 1 ;;
    esac
  done
}

require_root
mkdir -p "$BASE" "$PROFILES_DIR" "$LOG_DIR"
require_ubuntu
ensure_tools
main_menu
