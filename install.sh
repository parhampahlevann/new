#!/usr/bin/env bash
# Iran Tunnel Manager - Ubuntu 22.04/24.04+ (best-effort support across listed engines)
# Public TCP port P on the Iran host -> 127.0.0.1:P on the abroad host.
# No apt update/upgrade is run. Only missing helper packages may be installed.
#
# Changes in this revision:
#   - All user-facing text rewritten in English.
#   - Direct (abroad dials in to Iran) AND Reverse (Iran dials out to abroad,
#     while still publicly exposing the ports) are now both offered for every
#     engine whose own protocol actually allows it:
#       * Backhaul, FRP, Rathole  -> Direct only. Their protocol always makes
#         the side that opens the public ports be the listener, so Iran must
#         be the listener and there is no way to reverse the dial direction
#         without moving the public ports off Iran. This is a property of
#         those tools, not a limitation added by this script.
#       * Chisel, Wstunnel, GOST  -> Direct or Reverse (both implemented).
#       * Brook                   -> Reverse only (relayoverbrook always
#         dials out to the wsserver; same architectural reasoning as above).
#       * Ligolo-ng               -> Reverse only (the agent always dials the
#         proxy). Now actually wired up as a port forwarder (see below),
#         instead of install-only.
#       * WaterWall                -> install-only, unchanged: its node-chain
#         config is too environment-specific to template safely here.
#   - Ligolo-ng is now a real forwarder: the proxy (Iran) gets a TUN route to
#     the agent's (abroad) loopback, and one socat redirector per requested
#     port bridges the real public port to that route. Only the one-time
#     "session / start / ip route add" step is still manual (Ligolo-ng has no
#     non-interactive API for that in the stable CLI), everything else is a
#     systemd service like the other engines.
#   - New menu options: check/fix IPv6 dual-stack (net.ipv6.bindv6only), and
#     an iperf3-based benchmark helper so you can A/B the engines yourself.
#   - Fixed a latent bug in the GOST reverse-proxy config (the outbound chain
#     reference belongs under `handler.chain`, not invented ad hoc) and in
#     ensure_tools (two of the original package checks tested for a command
#     that can never exist, so they always looked "missing").
set -Eeuo pipefail
umask 077

APP="iran-tunnel-manager"
BASE="/etc/${APP}"
BIN="/usr/local/bin"
UNIT_PREFIX="itun-"
LOG_DIR="/var/log/${APP}"

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'; CYN='\033[0;36m'; RST='\033[0m'
info(){ echo -e "${CYN}[*]${RST} $*"; }
ok(){ echo -e "${GRN}[+]${RST} $*"; }
warn(){ echo -e "${YLW}[!]${RST} $*"; }
err(){ echo -e "${RED}[x]${RST} $*" >&2; }
pause(){ read -r -p $'\nPress Enter to continue... ' _ || true; }

require_root(){ [[ ${EUID:-$(id -u)} -eq 0 ]] || { err 'Run this script as root.'; exit 1; }; }
require_ubuntu(){ [[ -r /etc/os-release ]] || return 0; . /etc/os-release; [[ ${ID:-} == ubuntu || ${ID_LIKE:-} == *debian* ]] || warn "This script targets Ubuntu/Debian; current system: ${PRETTY_NAME:-unknown}"; }

# Install a single on-demand package, used by engines that need an extra
# helper (socat for Ligolo-ng, iperf3 for the benchmark menu).
ensure_pkg(){
  local p miss=()
  for p in "$@"; do command -v "$p" >/dev/null 2>&1 || miss+=("$p"); done
  if ((${#miss[@]})); then
    info "Installing: ${miss[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y "${miss[@]}" || { err 'Failed to install required package(s).'; return 1; }
  fi
}

ensure_tools(){
  local missing=() p c
  # iproute2 and ca-certificates are package names, not commands; everything
  # else maps 1:1 to its own binary.
  for p in curl jq tar unzip openssl iproute2 ca-certificates; do
    case "$p" in
      iproute2) c=ip ;;
      ca-certificates) c="" ;;
      *) c="$p" ;;
    esac
    if [[ -n "$c" ]]; then
      command -v "$c" >/dev/null 2>&1 || missing+=("$p")
    else
      dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p")
    fi
  done
  if ((${#missing[@]})); then
    info "Installing required tools: ${missing[*]} (no apt update/upgrade)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y "${missing[@]}" || { err 'Failed to install dependencies.'; return 1; }
  fi
}

arch_tag(){
  case "$(uname -m)" in
    x86_64|amd64) echo amd64;;
    aarch64|arm64) echo arm64;;
    *) err "Unsupported architecture: $(uname -m)"; return 1;;
  esac
}

# Download the first matching asset from the latest GitHub release.
# Pattern is an ERE; archives are unpacked and the requested executable is located.
gh_release_install(){
  local repo="$1" pattern="$2" wanted="$3" dest="$4"
  local tmp api url asset
  tmp="$(mktemp -d)"
  api="https://api.github.com/repos/${repo}/releases/latest"
  info "Fetching latest release from ${repo} ..."
  url="$(curl -fsSL --retry 3 "$api" | jq -r --arg re "$pattern" '.assets[]? | select(.name | test($re; "i")) | .browser_download_url' | head -n1)"
  if [[ -z "$url" || "$url" == null ]]; then rm -rf "$tmp"; err "No matching binary found for ${repo}. The asset naming or architecture may have changed upstream."; return 1; fi
  asset="$tmp/$(basename "$url")"
  curl -fL --retry 3 --connect-timeout 20 "$url" -o "$asset"
  case "$asset" in
    *.tar.gz|*.tgz) tar -xzf "$asset" -C "$tmp" ;;
    *.tar.xz) tar -xJf "$asset" -C "$tmp" ;;
    *.zip) unzip -oq "$asset" -d "$tmp" ;;
    *.gz) gzip -dc "$asset" > "$tmp/$wanted" 2>/dev/null || true; chmod 0755 "$tmp/$wanted" 2>/dev/null || true ;;
  esac
  local found=""
  if [[ -n "$wanted" ]]; then
    found="$(find "$tmp" -type f -name "$wanted" -perm /111 2>/dev/null | head -n1 || true)"
    [[ -n "$found" ]] || found="$(find "$tmp" -type f -name "$wanted" 2>/dev/null | head -n1 || true)"
  fi
  if [[ -z "$found" ]]; then
    found="$(find "$tmp" -type f -perm /111 ! -name '*.sh' 2>/dev/null | head -n1 || true)"
  fi
  [[ -n "$found" ]] || { rm -rf "$tmp"; err "Could not locate a binary inside ${url}."; return 1; }
  local owner_marker="$BASE/.owns-$(basename "$dest")"
  if [[ -e "$dest" && ! -e "$owner_marker" ]]; then
    warn "$dest already exists and is not owned by this manager; leaving it untouched to avoid overwriting it."
    rm -rf "$tmp"
    return 0
  fi
  install -m 0755 "$found" "$dest"
  touch "$owner_marker"
  rm -rf "$tmp"
  ok "Installed: $dest"
}

random_token(){ openssl rand -hex 24; }

validate_remote_host(){
  local h="$1"
  h="${h#http://}"; h="${h#https://}"; h="${h#[}"; h="${h%]}"
  [[ -n "$h" ]] || { err 'Host address cannot be empty.'; return 1; }
  if [[ "$h" == *:* ]]; then
    [[ "$h" =~ ^[0-9A-Fa-f:.]+$ ]] || { err 'Invalid IPv6 address; enter it without brackets and without a port.'; return 1; }
  else
    [[ "$h" =~ ^[A-Za-z0-9.-]+$ && "$h" != .* && "$h" != *..* && "$h" != *.-* && "$h" != *-. ]] || { err 'Invalid IPv4 address or hostname; enter only an IP or a hostname.'; return 1; }
  fi
}
validate_token(){
  [[ "$1" =~ ^[A-Za-z0-9._-]{16,128}$ ]] || { err 'Invalid token; it must be 16-128 characters of letters/digits/._-'; return 1; }
}

normalize_host(){
  local h="$1"
  h="${h#http://}"; h="${h#https://}"; h="${h#[}"; h="${h%]}"
  if [[ "$h" == *:* ]]; then printf '[%s]' "$h"; else printf '%s' "$h"; fi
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

shell_quote(){ printf '%q' "$1"; }
make_unit(){
  local name="$1"; shift
  local runfile="${BASE}/${name}.sh" unit="/etc/systemd/system/${name}.service"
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
WorkingDirectory=${BASE}
ExecStart=/bin/bash ${runfile}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${name}.service"
  if systemctl is-active --quiet "${name}.service"; then
    systemctl restart "${name}.service"
  else
    systemctl start "${name}.service"
  fi
  ok "Service ${name} is active."
}
make_config_unit(){
  local name="$1" binary="$2" config="$3"
  make_unit "$name" "$binary" -c "$config"
}

save_state(){
  local role="$1" engine="$2" tun="$3" ports="$4" token="$5" host="${6:-}" transport="${7:-}" mode="${8:-}"
  mkdir -p "$BASE/$engine"
  cat > "$BASE/$engine/${role}.state" <<EOF
ROLE='${role}'
ENGINE='${engine}'
TUN_PORT='${tun}'
PORTS='${ports}'
TOKEN='${token}'
REMOTE_HOST='${host}'
TRANSPORT='${transport}'
MODE='${mode}'
EOF
  chmod 600 "$BASE/$engine/${role}.state"
}

# ---------------------------------------------------------------------------
# Per-engine mode support. "direct"  = only the abroad side may dial in to
# Iran (the engine's own protocol requires whoever opens the public ports to
# be the listener). "reverse" = only Iran may dial out, while still holding
# the public ports (the engine's protocol requires the opposite fixed role).
# "both"    = this script implements both directions. "special" = install-only
# engines that are not wired as a generic port forwarder here.
# ---------------------------------------------------------------------------
engine_modes(){
  case "$1" in
    backhaul|frp|rathole) echo direct ;;
    chisel|wstunnel|gost) echo both ;;
    brook|ligolo) echo reverse ;;
    waterwall) echo special ;;
  esac
}

# For engines with "both" modes, which logical role (iran/abroad) dials out
# to establish the control/tunnel connection, given the chosen mode (1/2).
# For fixed-direction engines, mode is ignored.
dialer_role_for(){
  local engine="$1" mode="$2"
  case "$engine" in
    backhaul|frp|rathole) echo abroad ;;
    brook) echo iran ;;
    ligolo) echo abroad ;;
    chisel|wstunnel|gost)
      if [[ "$mode" == 1 ]]; then echo abroad; else echo iran; fi
      ;;
  esac
}

select_engine(){
  echo
  echo '  1) Backhaul  (TCP/TCPMux/WS/WSS/WSMux/WSSMux)        - Direct only'
  echo '  2) FRP       (TCP)                                   - Direct only'
  echo '  3) Rathole   (TCP)                                   - Direct only'
  echo '  4) Chisel    (HTTP + SSH tunnel)                     - Direct or Reverse'
  echo '  5) Wstunnel  (WebSocket, TLS by default)              - Direct or Reverse'
  echo '  6) GOST      (Relay + MTCP/YAMUX)                    - Direct or Reverse'
  echo '  7) Brook     (WS + Brook protocol encryption)         - Reverse only'
  echo '  8) WaterWall (advanced node-chain)                   - install-only in this release'
  echo '  9) Ligolo-ng (TUN network pivot)                     - Reverse only, one manual step'
  read -r -p 'Engine number: ' e
  case "$e" in
    1) ENGINE=backhaul;; 2) ENGINE=frp;; 3) ENGINE=rathole;; 4) ENGINE=chisel;; 5) ENGINE=wstunnel;; 6) ENGINE=gost;; 7) ENGINE=brook;; 8) ENGINE=waterwall;; 9) ENGINE=ligolo;; *) err 'Invalid choice.'; return 1;;
  esac
}

install_engine(){
  local e="$1" a
  mkdir -p "$BASE/$e"
  a="$(arch_tag)"
  case "$e" in
    backhaul) gh_release_install Musixal/Backhaul "linux_${a}.*(tar.gz|tgz)" backhaul "$BIN/backhaul" ;;
    frp)
         gh_release_install fatedier/frp "linux_${a}.*(tar.gz|tgz)" frps "$BIN/frps" || return 1
         # The official archive contains both frps and frpc; fetch it again only when frpc is absent.
         if [[ ! -x "$BIN/frpc" ]]; then
           local tmp url found
           if [[ -e "$BIN/frpc" && ! -e "$BASE/.owns-frpc" ]]; then
             err "$BIN/frpc exists but is not executable and is not owned by this manager; refusing to overwrite it."
             return 1
           fi
           tmp="$(mktemp -d)"
           url="$(curl -fsSL --retry 3 https://api.github.com/repos/fatedier/frp/releases/latest | jq -r --arg re "linux_${a}.*(tar.gz|tgz)" '.assets[]? | select(.name | test($re;"i")) | .browser_download_url' | head -n1)" || { rm -rf "$tmp"; return 1; }
           if [[ -z "$url" || "$url" == null ]]; then rm -rf "$tmp"; err 'Could not find the frpc archive.'; return 1; fi
           curl -fL --retry 3 "$url" -o "$tmp/frp.tgz" || { rm -rf "$tmp"; return 1; }
           tar -xzf "$tmp/frp.tgz" -C "$tmp" || { rm -rf "$tmp"; return 1; }
           found="$(find "$tmp" -type f -name frpc | head -n1)"
           [[ -n "$found" ]] || { rm -rf "$tmp"; err 'frpc binary not found inside the archive.'; return 1; }
           install -m 0755 "$found" "$BIN/frpc"
           touch "$BASE/.owns-frpc"
           rm -rf "$tmp"
         fi
         ;;
    rathole)
         local rr
         [[ "$a" == amd64 ]] && rr='x86_64-unknown-linux-(gnu|musl).*zip' || rr='aarch64-unknown-linux-(gnu|musl).*zip'
         gh_release_install rathole-org/rathole "$rr" rathole "$BIN/rathole" ;;
    chisel) gh_release_install jpillora/chisel "linux_${a}.*(gz|tar.gz)" chisel "$BIN/chisel" ;;
    wstunnel)
         local rr2
         [[ "$a" == amd64 ]] && rr2='x86_64-unknown-linux-musl.*(tar.gz|tgz)' || rr2='aarch64-unknown-linux-musl.*(tar.gz|tgz)'
         gh_release_install erebe/wstunnel "$rr2" wstunnel "$BIN/wstunnel" ;;
    gost) gh_release_install go-gost/gost "linux_${a}.*(tar.gz|tgz)" gost "$BIN/gost" ;;
    brook) gh_release_install txthinking/brook "brook.*linux.*${a}.*(gz|zip|tar.gz)?$" brook "$BIN/brook" ;;
    waterwall)
         warn 'This release only attempts to install/detect WaterWall; automatic multi-port chain generation is not wired up yet.'
         gh_release_install radkesvat/WaterWall "(linux|Linux).*(x64|amd64|x86_64).*(tar.gz|tgz|zip)?$" WaterWall "$BIN/WaterWall" ;;
    ligolo)
         gh_release_install nicocha30/ligolo-ng "agent.*linux.*${a}.*(tar.gz|tgz|zip)" agent "$BIN/ligolo-agent" || return 1
         gh_release_install nicocha30/ligolo-ng "proxy.*linux.*${a}.*(tar.gz|tgz|zip)" proxy "$BIN/ligolo-proxy" || return 1
         ;;
  esac
}

# ---------------------------------------------------------------------------
# Shared prompt for every engine that needs: counterpart host (only if this
# side is the dialer) + control port + comma-separated port list + a shared
# token (generated by whichever side is NOT the dialer). Covers Backhaul,
# FRP, Rathole, Chisel, Wstunnel, GOST and Brook.
# ---------------------------------------------------------------------------
ask_flexible(){
  local engine="$1" role="$2" mode="$3" dialer
  dialer="$(dialer_role_for "$engine" "$mode")"
  if [[ "$role" == "$dialer" ]]; then
    read -r -p 'Remote host (IPv4 / IPv6 / DNS) of the other side: ' REMOTE_HOST
    validate_remote_host "$REMOTE_HOST" || return 1
    read -r -p 'Tunnel control port (must match the other side): ' TUN_PORT
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    read -r -p 'Forwarded ports, comma-separated (must match the other side exactly): ' raw
    parse_ports "$raw" || return 1
    read -r -p 'Shared token (generated by the other side): ' TOKEN
    validate_token "$TOKEN" || return 1
  else
    REMOTE_HOST=""
    read -r -p 'Tunnel control port (e.g. 7000): ' TUN_PORT
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    read -r -p 'Public ports to forward, comma-separated (e.g. 80,443,2053): ' raw
    parse_ports "$raw" || return 1
    TOKEN="$(random_token)"
    echo
    warn 'Shared token generated - copy it for the other side:'
    echo "$TOKEN"
  fi
}

setup_backhaul(){
  local role="$1" host="${2:-}" tun="$3" ports="$4" token="$5" transport="$6" config name
  install_engine backhaul || return 1
  name="${UNIT_PREFIX}backhaul-${role}"
  config="$BASE/backhaul/${role}.toml"
  if [[ "$role" == iran ]]; then
    local p_arr="" p
    IFS=',' read -r -a arr <<< "$ports"; for p in "${arr[@]}"; do p_arr+="\"${p}\", "; done
    if [[ "$transport" == wss || "$transport" == wssmux ]]; then
      openssl req -x509 -nodes -newkey rsa:2048 -keyout "$BASE/backhaul/server.key" -out "$BASE/backhaul/server.crt" -days 825 -subj '/CN=Tunnel-Backhaul' >/dev/null 2>&1
      chmod 600 "$BASE/backhaul/server.key"; chmod 644 "$BASE/backhaul/server.crt"
      cat > "$config" <<EOF
[server]
bind_addr = "[::]:${tun}"
transport = "${transport}"
token = "${token}"
keepalive_period = 30
nodelay = true
heartbeat = 20
channel_size = 4096
mux_con = 8
mux_version = 2
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
tls_cert = "${BASE}/backhaul/server.crt"
tls_key = "${BASE}/backhaul/server.key"
log_level = "info"
web_port = 0
ports = [${p_arr}]
EOF
    else
      cat > "$config" <<EOF
[server]
bind_addr = "[::]:${tun}"
transport = "${transport}"
token = "${token}"
keepalive_period = 30
nodelay = true
heartbeat = 20
channel_size = 4096
mux_con = 8
mux_version = 2
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
log_level = "info"
web_port = 0
ports = [${p_arr}]
EOF
    fi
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
  chmod 600 "$config"; make_config_unit "$name" "$BIN/backhaul" "$config"
  save_state "$role" backhaul "$tun" "$ports" "$token" "$host" "$transport" direct
}

setup_frp(){
  local role="$1" host="${2:-}" tun="$3" ports="$4" token="$5" config name p
  install_engine frp || return 1
  name="${UNIT_PREFIX}frp-${role}"; config="$BASE/frp/${role}.toml"
  if [[ "$role" == iran ]]; then
    cat > "$config" <<EOF
bindAddr = "::"
bindPort = ${tun}
proxyBindAddr = "::"
auth.method = "token"
auth.token = "${token}"
transport.tls.force = true
EOF
    make_unit "$name" "$BIN/frps" -c "$config"
  else
    local h; h="$(normalize_host "$host")"; h="${h#[}"; h="${h%]}"
    cat > "$config" <<EOF
serverAddr = "${h}"
serverPort = ${tun}
auth.method = "token"
auth.token = "${token}"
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
  chmod 600 "$config"; save_state "$role" frp "$tun" "$ports" "$token" "$host" tcp direct
}

setup_rathole(){
  local role="$1" host="${2:-}" tun="$3" ports="$4" token="$5" config name p
  install_engine rathole || return 1
  name="${UNIT_PREFIX}rathole-${role}"; config="$BASE/rathole/${role}.toml"
  if [[ "$role" == iran ]]; then
    cat > "$config" <<EOF
[server]
bind_addr = "[::]:${tun}"
EOF
    IFS=',' read -r -a arr <<< "$ports"
    for p in "${arr[@]}"; do
      cat >> "$config" <<EOF

[server.services.tcp_${p}]
bind_addr = "[::]:${p}"
token = "${token}"
EOF
    done
  else
    local h; h="$(normalize_host "$host")"
    cat > "$config" <<EOF
[client]
remote_addr = "${h}:${tun}"
EOF
    IFS=',' read -r -a arr <<< "$ports"
    for p in "${arr[@]}"; do
      cat >> "$config" <<EOF

[client.services.tcp_${p}]
local_addr = "127.0.0.1:${p}"
token = "${token}"
EOF
    done
  fi
  chmod 600 "$config"; make_config_unit "$name" "$BIN/rathole" "$config"
  save_state "$role" rathole "$tun" "$ports" "$token" "$host" tcp direct
}

setup_chisel(){
  local role="$1" host="${2:-}" tun="$3" ports="$4" token="$5" mode="$6" name dialer
  install_engine chisel || return 1
  name="${UNIT_PREFIX}chisel-${role}"
  dialer="$(dialer_role_for chisel "$mode")"
  if [[ "$role" != "$dialer" ]]; then
    # Listener side (chisel server). --reverse is only required in Direct
    # mode, where the dialer (abroad) asks the server to open public ports.
    if [[ "$mode" == 1 ]]; then
      make_unit "$name" "$BIN/chisel" server --host :: --port "$tun" --reverse --auth "itun:${token}" --keepalive 20s
    else
      make_unit "$name" "$BIN/chisel" server --host :: --port "$tun" --auth "itun:${token}" --keepalive 20s
    fi
  else
    local h; h="$(normalize_host "$host")"
    local args=(client --auth "itun:${token}" --keepalive 20s --max-retry-interval 10s "${h}:${tun}")
    local p; IFS=',' read -r -a arr <<< "$ports"
    if [[ "$mode" == 1 ]]; then
      # Direct: abroad is the dialer and asks the Iran server to reverse-forward.
      for p in "${arr[@]}"; do args+=("R:[::]:${p}:127.0.0.1:${p}"); done
    else
      # Reverse: Iran is the dialer and opens a LOCAL (public) listener that
      # chisel tunnels out to the abroad server, which connects onward to its
      # own 127.0.0.1:P. No --reverse / R: needed for this direction.
      for p in "${arr[@]}"; do args+=("[::]:${p}:127.0.0.1:${p}"); done
    fi
    make_unit "$name" "$BIN/chisel" "${args[@]}"
  fi
  save_state "$role" chisel "$tun" "$ports" "$token" "$host" tcp "$mode"
}

setup_wstunnel(){
  local role="$1" host="${2:-}" tun="$3" ports="$4" token="$5" mode="$6" name dialer
  install_engine wstunnel || return 1
  name="${UNIT_PREFIX}wstunnel-${role}"
  dialer="$(dialer_role_for wstunnel "$mode")"
  if [[ "$role" != "$dialer" ]]; then
    # The server command is identical for both modes; only the client's flag
    # (-R vs -L) changes. tls-verify-certificate is disabled by default on
    # the client, so the embedded self-signed cert needs no extra flags here.
    make_unit "$name" "$BIN/wstunnel" server --restrict-http-upgrade-path-prefix "$token" "wss://[::]:${tun}"
  else
    local h; h="$(normalize_host "$host")"
    local args=(client --http-upgrade-path-prefix "$token")
    local p; IFS=',' read -r -a arr <<< "$ports"
    if [[ "$mode" == 1 ]]; then
      for p in "${arr[@]}"; do args+=(-R "tcp://[::]:${p}:127.0.0.1:${p}"); done
    else
      for p in "${arr[@]}"; do args+=(-L "tcp://[::]:${p}:127.0.0.1:${p}"); done
    fi
    args+=("wss://${h}:${tun}")
    make_unit "$name" "$BIN/wstunnel" "${args[@]}"
  fi
  save_state "$role" wstunnel "$tun" "$ports" "$token" "$host" wss "$mode"
}

setup_gost(){
  local role="$1" host="${2:-}" tun="$3" ports="$4" token="$5" mode="$6" config name p dialer
  install_engine gost || return 1
  name="${UNIT_PREFIX}gost-${role}"; config="$BASE/gost/${role}.yaml"
  dialer="$(dialer_role_for gost "$mode")"
  if [[ "$role" != "$dialer" ]]; then
    # Listener side: a relay server over MTCP+YAMUX, auth only (no TLS in
    # this preset - see the architecture guide for the trade-off).
    cat > "$config" <<EOF
services:
  - name: itun-relay
    addr: "[::]:${tun}"
    handler:
      type: relay
      auth:
        username: "itun"
        password: "${token}"
      metadata:
        bind: true
    listener:
      type: mtcp
      metadata:
        mux.type: yamux
        mux.keepaliveInterval: 10s
        mux.keepaliveTimeout: 30s
        mux.maxFrameSize: 32768
        mux.maxReceiveBuffer: 4194304
        mux.maxStreamBuffer: 65536
EOF
  else
    local h; h="$(normalize_host "$host")"
    cat > "$config" <<EOF
services:
EOF
    IFS=',' read -r -a arr <<< "$ports"
    if [[ "$mode" == 1 ]]; then
      # Direct: this host (abroad) asks the Iran relay to open each public
      # port via rtcp, and forwards the traffic to its own local target.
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
      # Reverse: this host (Iran) opens the public port itself; the chain is
      # only used to reach the forwarding target on the far end, so the
      # chain reference lives on the HANDLER, not the listener.
      for p in "${arr[@]}"; do
        cat >> "$config" <<EOF
  - name: public_tcp_${p}
    addr: "[::]:${p}"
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
              type: mtcp
              metadata:
                mux.type: yamux
EOF
  fi
  chmod 600 "$config"; make_unit "$name" "$BIN/gost" -C "$config"
  save_state "$role" gost "$tun" "$ports" "$token" "$host" mtcp-yamux "$mode"
}

setup_brook(){
  local role="$1" host="${2:-}" tun="$3" ports="$4" token="$5" name p f unit
  install_engine brook || return 1
  # Remove stale Brook units for this same role before replacing the port list.
  if [[ "$role" == abroad ]]; then
    for f in /etc/systemd/system/${UNIT_PREFIX}brook-abroad.service; do
      [[ -e "$f" ]] || continue
      unit="$(basename "$f")"; systemctl disable --now "$unit" >/dev/null 2>&1 || true; rm -f "$f"
    done
    name="${UNIT_PREFIX}brook-abroad"
    make_unit "$name" "$BIN/brook" wsserver -l "[::]:${tun}" -p "$token"
  else
    for f in /etc/systemd/system/${UNIT_PREFIX}brook-iran-*.service; do
      [[ -e "$f" ]] || continue
      unit="$(basename "$f")"; systemctl disable --now "$unit" >/dev/null 2>&1 || true; rm -f "$f"
    done
    systemctl daemon-reload
    local h; h="$(normalize_host "$host")"
    IFS=',' read -r -a arr <<< "$ports"
    for p in "${arr[@]}"; do
      name="${UNIT_PREFIX}brook-iran-${p}"
      make_unit "$name" "$BIN/brook" relayoverbrook --from "[::]:${p}" --to "127.0.0.1:${p}" --server "ws://${h}:${tun}" --password "$token"
    done
    warn 'Brook spins up one relay process per port - test with a single port first.'
  fi
  systemctl daemon-reload
  save_state "$role" brook "$tun" "$ports" "$token" "$host" ws-brook-protocol-encryption reverse
}

# ---------------------------------------------------------------------------
# Ligolo-ng: a TUN-based pivot, not a plain per-port forwarder, so it is
# wired up differently from the other engines:
#   Iran (proxy)   - holds the TUN interface and the kernel route to the
#                    agent's loopback, plus one socat redirector per
#                    requested port bridging the real public port to the
#                    magic 240.0.0.1 route.
#   Abroad (agent) - dials out to the Iran proxy and auto-retries.
# The one-time "select the agent session, start the tunnel, add the kernel
# route" sequence has no non-interactive equivalent in the stable Ligolo-ng
# CLI, so it stays a manual step (clearly spelled out after setup) instead of
# being faked.
# ---------------------------------------------------------------------------
setup_ligolo(){
  local role="$1"
  install_engine ligolo || return 1
  if [[ "$role" == iran ]]; then
    read -r -p 'Proxy control port (e.g. 11601): ' TUN_PORT
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    read -r -p 'Public ports to forward, comma-separated (e.g. 80,443,2053): ' raw
    parse_ports "$raw" || return 1
    ensure_pkg socat || return 1
    make_unit "${UNIT_PREFIX}ligolo-proxy" "$BIN/ligolo-proxy" -selfcert -laddr "[::]:${TUN_PORT}"
    local f unit
    for f in /etc/systemd/system/${UNIT_PREFIX}ligolo-fwd-*.service; do
      [[ -e "$f" ]] || continue
      unit="$(basename "$f")"; systemctl disable --now "$unit" >/dev/null 2>&1 || true; rm -f "$f"
    done
    systemctl daemon-reload
    local p
    IFS=',' read -r -a arr <<< "$PORTS_CSV"
    for p in "${arr[@]}"; do
      make_unit "${UNIT_PREFIX}ligolo-fwd-${p}" "$(command -v socat)" "TCP-LISTEN:${p},fork,reuseaddr,bind=[::]" "TCP:240.0.0.1:${p}"
    done
    save_state iran ligolo "$TUN_PORT" "$PORTS_CSV" '' '' tun-pivot reverse
    ok 'Ligolo-ng proxy and per-port redirectors installed and started.'
    cat <<MSG

${YLW}One-time manual step (Ligolo-ng has no non-interactive route/tunnel API):${RST}
  1) Wait for the abroad agent to connect:
       journalctl -u ${UNIT_PREFIX}ligolo-proxy -f
     Look for a line like "Agent joined. name=...".
  2) Stop the service and attach to the same console interactively:
       systemctl stop ${UNIT_PREFIX}ligolo-proxy
       ${BIN}/ligolo-proxy -selfcert -laddr [::]:${TUN_PORT}
  3) Inside the console:
       session        (pick the connected agent)
       start           (answer Yes to "Start the tunnel?")
  4) Still on Iran, add the route once per proxy start/reconnect:
       ip route add 240.0.0.1/32 dev ligolo
     This lets Iran reach the agent's own 127.0.0.1:<port> through the tunnel.
  5) Put it back into unattended mode:
       systemctl start ${UNIT_PREFIX}ligolo-proxy

Each forwarded port now has its own redirector
(${UNIT_PREFIX}ligolo-fwd-<port>.service) listening publicly on Iran and
bridging to 240.0.0.1:<port>, i.e. to 127.0.0.1:<port> on the abroad agent.
Repeat steps 1-4 after every reboot or agent reconnect - the TUN route and
tunnel session are in-memory state, not something this script can persist.
MSG
  else
    read -r -p 'Remote host (IPv4 / IPv6 / DNS) of the Iran proxy: ' REMOTE_HOST
    validate_remote_host "$REMOTE_HOST" || return 1
    read -r -p 'Proxy control port: ' TUN_PORT
    valid_port "$TUN_PORT" || { err 'Invalid control port.'; return 1; }
    TUN_PORT="$((10#$TUN_PORT))"
    local h; h="$(normalize_host "$REMOTE_HOST")"
    make_unit "${UNIT_PREFIX}ligolo-agent" "$BIN/ligolo-agent" -connect "${h}:${TUN_PORT}" -ignore-cert -retry
    save_state abroad ligolo "$TUN_PORT" '' '' "$REMOTE_HOST" tun-pivot reverse
    ok 'Ligolo-ng agent installed and started; it will keep retrying the connection to Iran.'
  fi
}

setup_advanced_install(){
  local role="$1" engine="$2"
  install_engine "$engine" || return 1
  save_state "$role" "$engine" '' '' '' '' advanced ''
  warn 'The WaterWall binary was installed, but this release does not generate its node-chain config automatically: you still need to choose the carrier (TLS/QUIC/KCP/Reality, ...) and node values yourself.'
  warn 'Official reference: https://radkesvat.github.io/WaterWall-Docs/docs/examples/tunnels/overview'
}

setup_flow(){
  local role="$1" rc=0 transport="" mode=0
  select_engine || return 1
  local modes; modes="$(engine_modes "$ENGINE")"
  case "$modes" in
    both)
      echo
      echo 'Connection direction:'
      echo '  1) Direct  - the abroad client dials in to the Iran listener'
      echo '  2) Reverse - Iran dials out to the abroad listener (Iran still keeps the public ports)'
      read -r -p 'Choice [1]: ' mode; mode="${mode:-1}"
      [[ "$mode" == 1 || "$mode" == 2 ]] || { err 'Invalid choice.'; return 1; }
      ;;
    direct)
      mode=1
      info "${ENGINE} only supports Direct mode: its own protocol requires the side holding the public ports to be the listener."
      ;;
    reverse)
      mode=2
      info "${ENGINE} only supports Reverse mode by design."
      ;;
    special)
      mode=0
      ;;
  esac

  case "$ENGINE" in
    waterwall)
      setup_advanced_install "$role" waterwall || rc=$?
      ;;
    ligolo)
      setup_ligolo "$role" || rc=$?
      ;;
    *)
      ask_flexible "$ENGINE" "$role" "$mode" || return 1
      local p
      IFS=',' read -r -a _pcheck <<< "$PORTS_CSV"
      for p in "${_pcheck[@]}"; do
        [[ "$p" != "$TUN_PORT" ]] || { err 'The control port must not match one of the forwarded ports.'; return 1; }
      done
      case "$ENGINE" in
        backhaul)
          echo 'Backhaul transport: tcp / tcpmux / ws / wss / wsmux / wssmux'
          read -r -p 'Transport [tcpmux]: ' transport; transport="${transport:-tcpmux}"
          [[ "$transport" =~ ^(tcp|tcpmux|ws|wss|wsmux|wssmux)$ ]] || { err 'Invalid Backhaul transport.'; return 1; }
          setup_backhaul "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$transport" || rc=$? ;;
        frp) setup_frp "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" || rc=$? ;;
        rathole) setup_rathole "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" || rc=$? ;;
        chisel) setup_chisel "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$mode" || rc=$? ;;
        wstunnel) setup_wstunnel "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$mode" || rc=$? ;;
        gost) setup_gost "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" "$mode" || rc=$? ;;
        brook) setup_brook "$role" "${REMOTE_HOST:-}" "$TUN_PORT" "$PORTS_CSV" "$TOKEN" || rc=$? ;;
      esac
      ;;
  esac

  if ((rc==0)); then
    echo
    case "$ENGINE" in
      waterwall)
        ok 'Binary installed; no working tunnel was created for this engine yet (see the warning above).'
        return 0
        ;;
      ligolo)
        return 0
        ;;
    esac
    ok "This side's configuration was saved and its service started."
    local mode_label; [[ "$mode" == 1 ]] && mode_label=Direct || mode_label=Reverse
    echo "Engine: $ENGINE | Role: $role | Mode: $mode_label | Control port: $TUN_PORT | Forwarded ports: $PORTS_CSV"
    local dialer ctrl_owner
    dialer="$(dialer_role_for "$ENGINE" "$mode")"
    if [[ "$mode" == 1 ]]; then ctrl_owner=iran; else ctrl_owner=abroad; fi
    echo -e "${YLW}Open in the firewall / datacenter panel:${RST}"
    echo "  - Control port ${TUN_PORT}/tcp on the ${ctrl_owner^^} host"
    echo "  - Forwarded ports ${PORTS_CSV} (tcp) on the IRAN host"
    [[ "$ENGINE" == brook ]] && echo '  - Brook also opens a UDP socket per port; allow UDP too if you need it.'
    if [[ "$role" == "$dialer" ]]; then
      ok 'This side is already configured with the token from the other side.'
    else
      warn 'Now install the OTHER side with the same Engine, Control port, Port list and Mode, using this token:'
      echo "$TOKEN"
    fi
  fi
  return "$rc"
}

status_all(){
  echo -e "${CYN}=== Tunnel service status ===${RST}"
  systemctl list-units --all --type=service --no-legend "${UNIT_PREFIX}*.service" 2>/dev/null || true
  echo
  echo '=== Listening TCP ports ==='
  ss -lntp 2>/dev/null | head -n 80 || true
  echo
  echo '=== Saved state files ==='
  find "$BASE" -maxdepth 2 -name '*.state' -type f -print 2>/dev/null || true
  echo
  local v6only
  v6only="$(sysctl -n net.ipv6.bindv6only 2>/dev/null || echo unknown)"
  echo "net.ipv6.bindv6only=${v6only} (0 usually means a [::] listener also accepts IPv4; see menu option 10)"
}

show_logs(){
  local unit
  read -r -p 'Service name (e.g. itun-frp-iran): ' unit
  [[ "$unit" == ${UNIT_PREFIX}* ]] || { err 'Only this manager'"'"'s own service names are allowed.'; return; }
  journalctl -u "${unit}.service" -n 100 --no-pager || true
}

service_action_all(){
  local action="$1" f unit found=0
  [[ "$action" =~ ^(start|stop|restart)$ ]] || { err 'Invalid action.'; return 1; }
  for f in /etc/systemd/system/${UNIT_PREFIX}*.service; do
    [[ -e "$f" ]] || continue
    found=1
    unit="$(basename "$f")"
    if [[ "$action" == start ]]; then
      systemctl start "$unit" || warn "Failed to start: $unit"
    elif [[ "$action" == stop ]]; then
      systemctl stop "$unit" || warn "Failed to stop: $unit"
    else
      systemctl restart "$unit" || warn "Failed to restart: $unit"
    fi
  done
  ((found==1)) || warn 'No managed services were found.'
  systemctl daemon-reload
  ok "Action '${action}' applied to this manager's services."
}

uninstall_all(){
  echo -e "${RED}This removes every service and file created by ${APP}; same-named binaries installed outside this manager are left untouched.${RST}"
  read -r -p 'Type exactly DELETE to confirm: ' confirm
  [[ "$confirm" == DELETE ]] || { warn 'Cancelled.'; return; }
  local f unit
  for f in /etc/systemd/system/${UNIT_PREFIX}*.service; do
    [[ -e "$f" ]] || continue
    unit="$(basename "$f")"
    systemctl disable --now "$unit" >/dev/null 2>&1 || true
    rm -f "$f"
  done
  systemctl daemon-reload
  local marker binname
  for marker in "$BASE"/.owns-*; do
    [[ -e "$marker" ]] || continue
    binname="${marker##*.owns-}"
    rm -f "$BIN/$binname"
  done
  rm -rf "$BASE" "$LOG_DIR"
  ok 'All services, configs, state files and binaries this manager installed were removed.'
  warn 'Firewall rules and apt packages were intentionally left untouched.'
  [[ -e "/etc/sysctl.d/99-${APP}.conf" ]] && warn "net.ipv6.bindv6only=0 (if you enabled it via menu option 10) was also left in place, since other services on this box may rely on it."
}

firewall_hint(){
  echo
  echo 'Ports that must be open in the firewall and the datacenter panel:'
  echo '  - Tunnel control port: TCP, on whichever side is currently the listener'
  echo '    for the engine/mode you just configured (see the summary above).'
  echo '  - All forwarded ports: TCP, always on the Iran host (Brook also opens a'
  echo '    matching UDP socket per port).'
  echo '  - Backhaul in UDP or QUIC mode additionally needs a UDP rule.'
  echo 'This script does not modify firewall rules automatically.'
}

check_ipv6_dualstack(){
  local v
  v="$(sysctl -n net.ipv6.bindv6only 2>/dev/null || echo unknown)"
  echo "net.ipv6.bindv6only = ${v}"
  if [[ "$v" == "1" ]]; then
    warn 'A listener bound to [::] will NOT also accept IPv4 connections while this is 1.'
    read -r -p 'Set it to 0 now so IPv4 and IPv6 are served together? [y/N]: ' ans
    if [[ "${ans,,}" == y || "${ans,,}" == yes ]]; then
      sysctl -w net.ipv6.bindv6only=0 >/dev/null
      echo 'net.ipv6.bindv6only = 0' > "/etc/sysctl.d/99-${APP}.conf"
      ok "Set to 0 now and persisted in /etc/sysctl.d/99-${APP}.conf."
      warn 'Restart the tunnel services (menu option 9) so they rebind and pick this up.'
    else
      warn 'Left unchanged. Dual-stack [::] listeners may only answer on IPv6 until this is 0.'
    fi
  elif [[ "$v" == "0" ]]; then
    ok 'Already 0 - listeners bound to [::] accept both IPv4 and IPv6.'
  else
    warn 'Could not read this sysctl (not Linux, or IPv6 disabled?).'
  fi
}

benchmark_iperf3(){
  ensure_pkg iperf3 || return
  echo
  echo '  1) Run an iperf3 SERVER here, bound to 127.0.0.1 only'
  echo '     (use this on the abroad box, on the local target port of the'
  echo '      engine you want to test; the public Iran port reaches it'
  echo '      through whichever tunnel is currently forwarding that port)'
  echo '  2) Run an iperf3 CLIENT test against a host:port'
  echo '     (use this from Iran, or from any third machine, pointed at'
  echo '      the Iran public IP and the forwarded port)'
  read -r -p 'Choice: ' c
  case "$c" in
    1)
      read -r -p 'Local port to listen on (match it to the local target port of the engine under test): ' p
      valid_port "$p" || { err 'Invalid port.'; return; }
      info "Starting iperf3 server on 127.0.0.1:${p} (Ctrl+C to stop)."
      iperf3 -s -B 127.0.0.1 -p "$p"
      ;;
    2)
      read -r -p 'Target host (usually the Iran public IP; 127.0.0.1 if testing on the Iran box itself): ' h
      read -r -p 'Target port: ' p
      valid_port "$p" || { err 'Invalid port.'; return; }
      read -r -p 'Test duration in seconds [10]: ' d; d="${d:-10}"
      iperf3 -c "$h" -p "$p" -t "$d"
      ;;
    *) warn 'Invalid choice.' ;;
  esac
}

main_menu(){
  while true; do
    clear 2>/dev/null || true
    echo -e "${CYN}==============================================${RST}"
    echo -e "${CYN}       IRAN TUNNEL MANAGER  |  Ubuntu${RST}"
    echo -e "${CYN}==============================================${RST}"
    echo ' 1) Install/configure the Iran side (public port endpoint)'
    echo ' 2) Install/configure the abroad side (local destination)'
    echo ' 3) Status of all tunnels and ports'
    echo ' 4) View a service'"'"'s logs'
    echo ' 5) Architecture guide, engine comparison and port notes'
    echo ' 6) Uninstall every tunnel and remove its configuration'
    echo ' 7) Start all installed services'
    echo ' 8) Stop all installed services'
    echo ' 9) Restart all services'
    echo '10) Check / fix IPv6 dual-stack (net.ipv6.bindv6only)'
    echo '11) Benchmark a forwarded port with iperf3'
    echo ' 0) Exit'
    read -r -p 'Choice: ' choice
    case "$choice" in
      1) setup_flow iran; firewall_hint; pause;;
      2) setup_flow abroad; firewall_hint; pause;;
      3) status_all; pause;;
      4) show_logs; pause;;
      5)
        cat <<'EOF'
Mapping:
  user -> Iran public IP:P -> tunnel -> abroad:127.0.0.1:P

- Iran side: the tunnel server/client for the chosen engine, plus the public
  listeners on the forwarded ports.
- Abroad side: the tunnel client/agent reaching back towards Iran, with its
  destination at 127.0.0.1:P.
- Never set the tunnel control port equal to one of the forwarded ports.
- For IPv6, type the counterpart's address as plain IPv6 (no brackets); the
  script adds brackets itself wherever the URL/config format needs them.
- Several engines bind to the IPv6 wildcard ([::]) to accept IPv4 and IPv6 on
  the same socket. That needs net.ipv6.bindv6only=0 - check/fix it from the
  main menu (option 10) if dual-stack clients aren't getting through.

Direct vs Reverse, and why some engines only offer one:
  Direct  = the abroad client dials in to the Iran listener.
  Reverse = Iran dials out to the abroad listener, while still holding the
            public ports that end users connect to.
  - Backhaul, FRP and Rathole are Direct-only: in all three, the side that
    opens the public ports is, by the tool's own design, necessarily the
    listener that the other side dials into. There is no flag or role swap
    that lets the public-port side also be the dialer.
  - Chisel, Wstunnel and GOST support both: their forwarding primitive (L:/R:
    for Chisel, -L/-R for Wstunnel, a plain tcp handler vs. an rtcp handler
    for GOST) is independent of which side holds the control-connection
    listening socket, so the dial direction can be flipped while Iran keeps
    the public ports.
  - Brook is Reverse-only: relayoverbrook (which must run on Iran, since it
    opens the public ports) always dials out to the wsserver; there is no
    "brook server listens, relay dials in" combination that keeps this
    encryption/protocol model.
  - Ligolo-ng is Reverse-only: the agent always dials the proxy. It is also
    not a classic per-port forwarder; Iran gets a TUN route into the agent's
    own loopback, and a small socat redirector (installed for you) bridges
    each requested public port to that route. The one-time "pick the agent
    session / start the tunnel / add the kernel route" sequence has to be
    run by hand once per proxy restart or agent reconnect - Ligolo-ng's
    stable CLI has no scriptable equivalent for it yet.
  - WaterWall is install-only here: its node-chain config (carrier choice,
    per-node settings) is too deployment-specific to template safely without
    risking a broken config that looks installed but doesn't forward
    anything.

Notes on the four engines most worth comparing on a slow or filtered link:
  - GOST + MTCP/YAMUX: MTCP is a thin framing layer, so CPU cost is mostly
    the YAMUX multiplexing itself - modest per byte, but every forwarded
    port shares ONE underlying TCP connection. RAM scales with the
    configured frame/window sizes (32 KB frames, 4 MB connection buffer,
    64 KB per-stream buffer in this preset) times the number of concurrent
    streams, not the number of ports. The real weak point for long-lived,
    high-concurrency use is head-of-line blocking: packet loss on any one
    multiplexed stream stalls every other stream sharing that TCP
    connection until it recovers. Raise mux.keepaliveInterval/Timeout if
    idle connections get dropped by strict NAT/firewalls; lower them if a
    flaky mobile link needs faster dead-peer detection.
  - Brook: relayoverbrook adds its own encryption over the WebSocket
    carrier (modest, single-digit-percent CPU cost on modern hardware), but
    this preset runs one relayoverbrook process PER PORT, each with its own
    TCP+WS connection - unlike the multiplexed engines, resource use here
    scales roughly linearly with how many ports you forward, which matters
    more on a small/cheap VPS than the encryption overhead does.
  - Wstunnel, WS vs raw TCP: WS framing adds only a small per-message header
    over TLS, so bulk-transfer overhead versus raw TCP is minor; the real
    cost is a one-time HTTP Upgrade handshake per new connection (not per
    byte). The point of choosing wss here is NOT performance - it is that
    the traffic looks like ordinary HTTPS to naive deep packet inspection,
    which matters far more than the small framing overhead in a filtered
    network. Raw TCP without the WS/TLS wrapper would be marginally
    lighter but far easier to fingerprint, so it is intentionally not the
    default here.
  - Ligolo-ng: works at the IP layer through a userspace (gVisor) network
    stack rather than proxying each TCP connection individually. Upstream
    reports throughput over 100 Mbit/s is achievable, but every connection
    pays for a userspace TCP stack (slower than the kernel's own), and only
    TCP, UDP and ICMP echo are supported. The upside unique to this engine
    is that it is a real IP-level tunnel, not a fixed list of ports - handy
    if you want ad hoc access to more of the abroad box later without
    reconfiguring anything. The downside is the manual one-time console
    step described above.

Testing tips:
  - Only one process can own a given public port at a time. To compare two
    engines on the same port, stop the first one (menu option 8, or
    `systemctl stop <unit>`) before starting the second.
  - Use menu option 11 (iperf3) to measure real throughput through whichever
    engine is currently active on a port, then swap engines and repeat.
EOF
        pause;;
      6) uninstall_all; pause;;
      7) service_action_all start; pause;;
      8) service_action_all stop; pause;;
      9) service_action_all restart; pause;;
      10) check_ipv6_dualstack; pause;;
      11) benchmark_iperf3; pause;;
      0) exit 0;;
      *) warn 'Invalid choice.'; sleep 1;;
    esac
  done
}

require_root
mkdir -p "$BASE" "$LOG_DIR"
require_ubuntu
ensure_tools
main_menu
