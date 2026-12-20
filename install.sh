#!/usr/bin/env bash
# ==============================================================================
#  NexusTunnel — Unified Modern Tunnel & Port-Forwarding Manager (Linux VPS)
#  Supports both Direct (Iran -> Kharej) and Reverse (Kharej -> Iran) topologies
#  with comma-separated TCP/UDP port forwarding across 11 modern cores:
#
#    [Group 1 — Modern Reverse & Direct Tunnels]
#      1) NodePass      (Go   — TCP / QUIC / WS / H2 pool + TLS)
#      2) Nowhere       (Rust — NW3 over TLS 1.3 / QUIC + Morph + SHA-256 Pin)
#      3) Hawse         (Rust — Reverse TCP/UDP over QUIC + Ed25519 Auth)
#      4) GOST v3       (Go   — rtcp/rudp + relay over tls/quic/wss/grpc/kcp/h2/h3)
#
#    [Group 2 — Maximum Raw Speed TCP/UDP Relay]
#      5) Realm         (Rust — Zero-copy splice + MPTCP + TFO + Plain/TLS/WS/WSS)
#      6) Mimic (eBPF)  (C/BPF — Kernel UDP->pseudo-TCP, Kernel >= 6.1 + Realm)
#
#    [Group 3 — Modern Anti-DPI Protocols]
#      7) MASQUE-tunnel (Rust — RFC 9484 CONNECT-IP HTTP/3 QUIC Datagram TUN)
#      8) TrustTunnel   (C++  — Open-source VPN over HTTP/1.1, H2, H3/QUIC)
#      9) ShadowQUIC    (Rust — 0-RTT QUIC + JLS TLS-1.3 Camouflage, no ACME)
#     10) AnyTLS        (Rust — anytls-rs, anti TLS-in-TLS fingerprinting)
#     11) Sudoku        (Go   — Low-entropy ASCII / 4x4 Sudoku + UoT + httpmask)
#
#  Usage:
#    sudo bash nexustunnel.sh              # Interactive menu
#    sudo nexustunnel status               # Show tunnel status
#    sudo nexustunnel info                 # Show saved config & peer keys
#    sudo nexustunnel restart              # Restart tunnel services
#    sudo nexustunnel uninstall [--yes]    # Full one-click uninstall
# ==============================================================================

set -Eeuo pipefail
IFS=$'\n\t'

# ------------------------------------------------------------------------------
# Constants & Paths
# ------------------------------------------------------------------------------
readonly SCRIPT_NAME="nexustunnel"
readonly SCRIPT_VERSION="1.0.0"
readonly INSTALL_DIR="/opt/nexustunnel"
readonly BIN_DIR="${INSTALL_DIR}/bin"
readonly SRC_DIR="${INSTALL_DIR}/src"
readonly CONF_DIR="/etc/nexustunnel"
readonly CFG_DIR="${CONF_DIR}/configs"
readonly CERT_DIR="${CONF_DIR}/certs"
readonly STATE_FILE="${CONF_DIR}/state.env"
readonly FW_FILE="${CONF_DIR}/firewall.rules"
readonly SYSTEMD_DIR="/etc/systemd/system"
readonly SELF_BIN="/usr/local/bin/${SCRIPT_NAME}"
readonly LOCAL_SOCKS_PORT="10808"
readonly LOCAL_REV_PORT="19480"
readonly MASQUE_SUBNET="10.99.0.0/24"
readonly MASQUE_SERVER_IP="10.99.0.1"
readonly MASQUE_CLIENT_IP="10.99.0.2"

# Upstream repositories
readonly REPO_NODEPASS="NodePassProject/nodepass"
readonly REPO_NOWHERE="NodePassProject/Nowhere"
readonly REPO_HAWSE="andriykohut/hawse"
readonly REPO_GOST="go-gost/gost"
readonly REPO_REALM="zhboner/realm"
readonly REPO_MIMIC="hack3ric/mimic"
readonly REPO_MASQUE="ferneast/masque-tunnel"
readonly REPO_TRUSTTUNNEL_SRV="TrustTunnel/TrustTunnel"
readonly REPO_TRUSTTUNNEL_CLI="TrustTunnel/TrustTunnelClient"
readonly REPO_SHADOWQUIC="spongebob888/shadowquic"
readonly REPO_ANYTLS="ssrlive/anytls-rs"
readonly REPO_SUDOKU="SUDOKU-ASCII/sudoku"

# ------------------------------------------------------------------------------
# Colors & Logging
# ------------------------------------------------------------------------------
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_RESET=$'\033[0m'
    C_RED=$'\033[1;31m'
    C_GREEN=$'\033[1;32m'
    C_YELLOW=$'\033[1;33m'
    C_BLUE=$'\033[1;34m'
    C_CYAN=$'\033[1;36m'
    C_MAGENTA=$'\033[1;35m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
else
    C_RESET=""; C_RED=""; C_GREEN=""; C_YELLOW=""
    C_BLUE=""; C_CYAN=""; C_MAGENTA=""; C_BOLD=""; C_DIM=""
fi

TMP_DIR=""
cleanup_tmp() {
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup_tmp EXIT

info()    { printf "%s[INFO]%s %s\n" "${C_CYAN}" "${C_RESET}" "$*"; }
ok()      { printf "%s[OK]%s   %s\n" "${C_GREEN}" "${C_RESET}" "$*"; }
warn()    { printf "%s[WARN]%s %s\n" "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
err()     { printf "%s[ERR]%s  %s\n" "${C_RED}" "${C_RESET}" "$*" >&2; }
die()     { err "$*"; exit 1; }

line_sep() {
    printf "%s--------------------------------------------------------------%s\n" "${C_DIM}" "${C_RESET}"
}

banner() {
    printf "\n%s" "${C_CYAN}"
    cat <<'EOF'
╔══════════════════════════════════════════════════════════════╗
║   NexusTunnel v1.0 — Modern Direct / Reverse Tunnel Suite   ║
╚══════════════════════════════════════════════════════════════╝
EOF
    printf "%s" "${C_RESET}"
}

# ------------------------------------------------------------------------------
# System Checks & Dependencies
# ------------------------------------------------------------------------------
require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "This script must be run as root (e.g., sudo bash $0)"
    fi
}

require_linux() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        die "This script only supports Linux (Ubuntu / Debian / CentOS / Rocky / Alma / etc.)."
    fi
}

detect_arch() {
    local machine
    machine="$(uname -m)"
    case "${machine}" in
        x86_64|amd64)
            ARCH_GO="amd64"
            ARCH_RUST="x86_64"
            ARCH_DEB="amd64"
            ;;
        aarch64|arm64)
            ARCH_GO="arm64"
            ARCH_RUST="aarch64"
            ARCH_DEB="arm64"
            ;;
        *)
            die "Unsupported CPU architecture: ${machine}"
            ;;
    esac
}

ensure_dirs() {
    mkdir -p "${BIN_DIR}" "${SRC_DIR}" "${CFG_DIR}" "${CERT_DIR}"
    chmod 700 "${CONF_DIR}" "${CFG_DIR}" "${CERT_DIR}"
}

install_self_cli() {
    local src
    src="$(readlink -f "$0" 2>/dev/null || true)"
    if [[ -n "${src}" && -f "${src}" && "${src}" != "${SELF_BIN}" ]]; then
        cp -f "${src}" "${SELF_BIN}"
        chmod 755 "${SELF_BIN}"
    fi
}

install_base_deps() {
    local missing=()
    local cmd
    for cmd in curl tar gzip unzip jq openssl python3 ss ip; do
        command -v "${cmd}" >/dev/null 2>&1 || missing+=("${cmd}")
    done
    if [[ "${#missing[@]}" -eq 0 ]]; then
        return 0
    fi
    info "Installing required dependencies: ${missing[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null
        DEBIAN_FRONTEND=noninteractive apt-get install -y \
            curl tar gzip unzip jq openssl python3 iproute2 ca-certificates >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y curl tar gzip unzip jq openssl python3 iproute ca-certificates >/dev/null
    elif command -v yum >/dev/null 2>&1; then
        yum install -y curl tar gzip unzip jq openssl python3 iproute ca-certificates >/dev/null
    else
        die "No supported package manager found. Please install manually: ${missing[*]}"
    fi
    ok "Dependencies installed."
}

ensure_build_deps() {
    info "Checking build toolchain (for compiling from source if no prebuilt binary is available)..."
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y \
            build-essential pkg-config git cmake libssl-dev curl >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y gcc gcc-c++ make pkgconfig git cmake openssl-devel curl >/dev/null
    elif command -v yum >/dev/null 2>&1; then
        yum install -y gcc gcc-c++ make pkgconfig git cmake openssl-devel curl >/dev/null
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        info "Rust/Cargo is not installed; installing rustup..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
        # shellcheck disable=SC1090
        source "${HOME}/.cargo/env"
    fi
    export PATH="${HOME}/.cargo/bin:${PATH}"
}

# ------------------------------------------------------------------------------
# Input Helpers & Validators
# ------------------------------------------------------------------------------
prompt_default() {
    local prompt="$1"
    local default="$2"
    local reply
    if [[ -n "${default}" ]]; then
        read -r -p "${prompt} [${default}]: " reply
        printf "%s" "${reply:-${default}}"
    else
        read -r -p "${prompt}: " reply
        printf "%s" "${reply}"
    fi
}

prompt_choice() {
    local prompt="$1"
    local min="$2"
    local max="$3"
    local default="$4"
    local val
    while true; do
        read -r -p "${prompt} [${default}]: " val
        val="${val:-${default}}"
        if [[ "${val}" =~ ^[0-9]+$ ]] && (( val >= min && val <= max )); then
            printf "%s" "${val}"
            return 0
        fi
        warn "Please enter a number between ${min} and ${max}."
    done
}

is_valid_port() {
    local p="$1"
    [[ "${p}" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 ))
}

is_valid_host() {
    local h="$1"
    [[ -n "${h}" ]] || return 1
    # Allow IPv4, bracketless IPv6, or hostname/domain
    if [[ "${h}" =~ ^[a-zA-Z0-9._:-]+$ ]]; then
        return 0
    fi
    return 1
}

format_host_port() {
    local host="$1"
    local port="$2"
    if [[ "${host}" == *:* && "${host}" != \[*\] ]]; then
        printf "[%s]:%s" "${host}" "${port}"
    else
        printf "%s:%s" "${host}" "${port}"
    fi
}

strip_brackets() {
    local h="$1"
    h="${h#[}"
    h="${h%]}"
    printf "%s" "${h}"
}

# Parses CSV ports & ranges like "80,443,2050-2052,8443" -> space-free CSV "80,443,2050,2051,2052,8443"
parse_ports_csv() {
    local raw="$1"
    python3 - "${raw}" <<'PY'
import sys

raw = sys.argv[1].replace(" ", "")
if not raw:
    sys.exit(1)

seen = set()
out = []
for part in raw.split(","):
    if not part:
        continue
    if "-" in part:
        bounds = part.split("-")
        if len(bounds) != 2 or not all(b.isdigit() for b in bounds):
            sys.stderr.write(f"Invalid range: {part}\n")
            sys.exit(2)
        start, end = int(bounds[0]), int(bounds[1])
        if start < 1 or end > 65535 or start > end or (end - start) > 200:
            sys.stderr.write(f"Range out of bounds (max 200 ports per range): {part}\n")
            sys.exit(3)
        for p in range(start, end + 1):
            if p not in seen:
                seen.add(p)
                out.append(str(p))
    else:
        if not part.isdigit():
            sys.stderr.write(f"Invalid port: {part}\n")
            sys.exit(4)
        p = int(part)
        if p < 1 or p > 65535:
            sys.stderr.write(f"Port out of range (1-65535): {p}\n")
            sys.exit(5)
        if p not in seen:
            seen.add(p)
            out.append(str(p))

if not out:
    sys.exit(6)
print(",".join(out))
PY
}

gen_secret() {
    openssl rand -hex 16
}

gen_alnum_secret() {
    openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24
}

sanitize_sni() {
    local sni="$1"
    if [[ "${sni}" =~ ^[a-zA-Z0-9.-]+$ ]]; then
        return 0
    fi
    return 1
}

sh_quote() {
    python3 -c 'import shlex, sys; print(shlex.quote(sys.argv[1]))' "$1"
}

detect_default_iface() {
    ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' || true
}

detect_primary_ip() {
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true
}

generate_self_signed_cert() {
    local cn="$1"
    local cert_path="${CERT_DIR}/cert.pem"
    local key_path="${CERT_DIR}/key.pem"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "${key_path}" -out "${cert_path}" \
        -days 3650 -nodes -subj "/CN=${cn}" \
        -addext "subjectAltName=DNS:${cn}" >/dev/null 2>&1
    chmod 600 "${key_path}" "${cert_path}"
    ok "Generated self-signed TLS certificate (${cn})."
}

# Safely read state file
load_state() {
    if [[ -f "${STATE_FILE}" ]]; then
        # shellcheck disable=SC1090
        source "${STATE_FILE}"
        return 0
    fi
    return 1
}

save_state_kv() {
    local key="$1"
    local val="$2"
    python3 - "${STATE_FILE}" "${key}" "${val}" <<'PY'
import sys, os
path, key, val = sys.argv[1], sys.argv[2], sys.argv[3]
lines = []
if os.path.exists(path):
    with open(path, "r", encoding="utf-8") as f:
        lines = [l for l in f.read().splitlines() if not l.startswith(f"{key}=")]
escaped = val.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")
lines.append(f'{key}="{escaped}"')
with open(path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
os.chmod(path, 0o600)
PY
}

append_unit_state() {
    local unit="$1"
    local cur=""
    if [[ -f "${STATE_FILE}" ]]; then
        # shellcheck disable=SC1090
        cur="$(source "${STATE_FILE}"; printf "%s" "${UNITS:-}")"
    fi
    if [[ " ${cur} " != *" ${unit} "* ]]; then
        cur="${cur:+${cur} }${unit}"
        save_state_kv "UNITS" "${cur}"
    fi
}

# ------------------------------------------------------------------------------
# Firewall Helper (UFW tracking for clean uninstall)
# ------------------------------------------------------------------------------
fw_open_port() {
    local port="$1"
    local proto="$2" # tcp | udp
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
        if ! ufw status | grep -qw "${port}/${proto}"; then
            ufw allow "${port}/${proto}" comment "nexustunnel" >/dev/null 2>&1 || true
            printf "%s/%s\n" "${port}" "${proto}" >> "${FW_FILE}"
        fi
    fi
}

fw_cleanup() {
    if [[ -f "${FW_FILE}" ]] && command -v ufw >/dev/null 2>&1; then
        while IFS= read -r rule; do
            [[ -n "${rule}" ]] || continue
            ufw delete allow "${rule}" >/dev/null 2>&1 || true
        done < "${FW_FILE}"
        rm -f "${FW_FILE}"
    fi
}

# ------------------------------------------------------------------------------
# GitHub Release Binary Fetcher
# ------------------------------------------------------------------------------

# Anonymous calls to api.github.com are capped at 60 requests/hour per source
# IP. A single install can easily make several such calls, and that budget is
# shared by every visitor behind the same NAT/VPS-provider egress IP, so it is
# exhausted far too easily — this was the main reason binaries failed to
# download. The public release-page HTML has no such limit, so every GitHub
# lookup in this script resolves the latest tag and lists its assets that way
# instead of touching the API.
github_latest_tag() {
    local repo="$1"
    local final_url
    final_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest" 2>/dev/null || true)"
    [[ "${final_url}" == *"/releases/tag/"* ]] || return 1
    printf "%s" "${final_url##*/releases/tag/}"
}

github_list_assets() {
    local repo="$1"
    local tag="$2"
    local out_file="$3"
    curl -fsSL -o "${out_file}" "https://github.com/${repo}/releases/expanded_assets/${tag}" 2>/dev/null \
        && [[ -s "${out_file}" ]]
}

github_pick_asset_url() {
    local repo="$1"
    local prefer_regex="$2"
    local exclude_regex="${3:-dbgsym|sha256|checksums|\.sig$|\.asc$|\.sbom|\.pem$|\.txt$|\.md$|darwin|macos|windows|win32|win64|freebsd|openbsd|android|ios|armv6|armv7|arm32|mips|ppc64|s390x|riscv|386|i686|i386}"
    local tag
    tag="$(github_latest_tag "${repo}")" || return 1
    [[ -n "${tag}" ]] || return 1
    local html_file
    html_file="$(mktemp "${TMP_DIR}/ghrel.XXXXXX.html")"
    if ! github_list_assets "${repo}" "${tag}" "${html_file}"; then
        rm -f "${html_file}"
        return 1
    fi
    python3 - "${html_file}" "${repo}" "${tag}" "${ARCH_GO}" "${ARCH_RUST}" "${prefer_regex}" "${exclude_regex}" <<'PY'
import sys, re

with open(sys.argv[1], "r", encoding="utf-8", errors="ignore") as f:
    html = f.read()
repo, tag, arch_go, arch_rust, prefer_re, exclude_re = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7]

# Asset download links in the release page look like
# /OWNER/REPO/releases/download/TAG/<filename>
pattern = re.escape(f"/{repo}/releases/download/{tag}/") + r"([^\"'<>\s]+)"
names = sorted(set(re.findall(pattern, html)))

arch_tokens = [arch_rust, arch_go]
if arch_go == "amd64":
    arch_tokens += ["x64", "64bit"]
elif arch_go == "arm64":
    arch_tokens += ["armv8"]

candidates = []
for name in names:
    low = name.lower()
    if exclude_re and re.search(exclude_re, low):
        continue
    if "linux" not in low:
        continue
    if not any(t in low for t in arch_tokens):
        continue
    score = 0
    if prefer_re and re.search(prefer_re, low):
        score += 50
    if "musl" in low:
        score += 20
    elif "gnu" in low:
        score += 10
    if low.endswith(".tar.gz") or low.endswith(".tgz"):
        score += 8
    elif low.endswith(".zip"):
        score += 6
    elif not re.search(r"\.(deb|rpm|apk|appimage)$", low):
        score += 5
    # Avoid amd64v3 on generic old CPUs unless nothing else exists
    if "amd64v3" in low or "v3" in low or "avx" in low:
        score -= 15
    url = f"https://github.com/{repo}/releases/download/{tag}/{name}"
    candidates.append((score, name, url))

if not candidates:
    sys.exit(1)
candidates.sort(key=lambda x: (-x[0], len(x[1])))
print(candidates[0][2])
PY
}

install_bin_from_url() {
    local url="$1"
    local target_bins="$2" # comma-separated binary names to extract & install into BIN_DIR
    local fname="${url##*/}"
    local work
    work="$(mktemp -d "${TMP_DIR}/dl.XXXXXX")"
    info "Downloading: ${url}"
    curl -fL --retry 3 --connect-timeout 20 -o "${work}/${fname}" "${url}"

    local extract_dir="${work}/extract"
    mkdir -p "${extract_dir}"
    case "${fname}" in
        *.tar.gz|*.tgz)
            tar -xzf "${work}/${fname}" -C "${extract_dir}"
            ;;
        *.tar.xz)
            tar -xJf "${work}/${fname}" -C "${extract_dir}"
            ;;
        *.zip)
            unzip -qo "${work}/${fname}" -d "${extract_dir}"
            ;;
        *.gz)
            local rawname="${fname%.gz}"
            gzip -dc "${work}/${fname}" > "${extract_dir}/${rawname}"
            chmod +x "${extract_dir}/${rawname}"
            ;;
        *)
            cp "${work}/${fname}" "${extract_dir}/${fname}"
            chmod +x "${extract_dir}/${fname}"
            ;;
    esac

    local found_any=0
    local bname
    IFS=',' read -r -a bin_list <<< "${target_bins}"
    for bname in "${bin_list[@]}"; do
        local match=""
        # 1) Exact basename match
        match="$(find "${extract_dir}" -type f -name "${bname}" | head -n 1 || true)"
        # 2) Fallback: single executable matching prefix/substring
        if [[ -z "${match}" && "${#bin_list[@]}" -eq 1 ]]; then
            match="$(find "${extract_dir}" -type f \( -name "${bname}*" -o -name "*${bname}*" \) | head -n 1 || true)"
        fi
        # 3) Fallback: only one file inside archive
        if [[ -z "${match}" && "${#bin_list[@]}" -eq 1 ]]; then
            local count
            count="$(find "${extract_dir}" -type f | wc -l)"
            if [[ "${count}" -eq 1 ]]; then
                match="$(find "${extract_dir}" -type f | head -n 1)"
            fi
        fi
        if [[ -n "${match}" ]]; then
            cp -f "${match}" "${BIN_DIR}/${bname}"
            chmod 755 "${BIN_DIR}/${bname}"
            found_any=1
            ok "Installed: ${BIN_DIR}/${bname}"
        fi
    done

    if [[ "${found_any}" -eq 0 ]]; then
        err "Expected executable(s) (${target_bins}) not found inside archive!"
        find "${extract_dir}" -maxdepth 3 -type f >&2 || true
        return 1
    fi
}

install_gh_binary() {
    local repo="$1"
    local bin_names="$2"
    local prefer_regex="${3:-}"
    local force="${4:-0}"
    if [[ "${force}" -eq 0 ]]; then
        local all_present=1
        local b
        IFS=',' read -r -a bl <<< "${bin_names}"
        for b in "${bl[@]}"; do
            [[ -x "${BIN_DIR}/${b}" ]] || all_present=0
        done
        if [[ "${all_present}" -eq 1 ]]; then
            ok "Core (${bin_names}) is already installed."
            return 0
        fi
    fi

    local url=""
    url="$(github_pick_asset_url "${repo}" "${prefer_regex}" || true)"
    if [[ -z "${url}" ]]; then
        return 1
    fi
    install_bin_from_url "${url}" "${bin_names}"
}

build_rust_from_github() {
    local repo="$1"
    local bin_name="$2"
    if [[ -x "${BIN_DIR}/${bin_name}" ]]; then
        ok "Core (${bin_name}) is already installed."
        return 0
    fi
    ensure_build_deps
    local clone_dir="${SRC_DIR}/${bin_name}"
    rm -rf "${clone_dir}"
    info "Cloning and building ${repo} from source (this may take several minutes)..."
    git clone --depth 1 "https://github.com/${repo}.git" "${clone_dir}"
    (
        cd "${clone_dir}"
        cargo build --release --locked 2>/dev/null || cargo build --release
    )
    if [[ -x "${clone_dir}/target/release/${bin_name}" ]]; then
        cp -f "${clone_dir}/target/release/${bin_name}" "${BIN_DIR}/${bin_name}"
        chmod 755 "${BIN_DIR}/${bin_name}"
        ok "Built and installed: ${BIN_DIR}/${bin_name}"
    else
        die "Compiled binary target/release/${bin_name} was not found."
    fi
}

# ------------------------------------------------------------------------------
# Core Binary Installers
# ------------------------------------------------------------------------------
ensure_gost() {
    install_gh_binary "${REPO_GOST}" "gost" "gost_.*linux_${ARCH_GO}" || \
        die "Failed to download GOST v3 from GitHub."
}

ensure_realm() {
    install_gh_binary "${REPO_REALM}" "realm" "realm-${ARCH_RUST}-unknown-linux" || \
        die "Failed to download Realm from GitHub."
}

ensure_nodepass() {
    install_gh_binary "${REPO_NODEPASS}" "nodepass" "nodepass_.*linux_${ARCH_GO}" || \
        die "Failed to download NodePass from GitHub."
}

ensure_nowhere() {
    if ! install_gh_binary "${REPO_NOWHERE}" "nowhere" "nowhere.*linux"; then
        warn "No prebuilt binary found for Nowhere; compiling from source..."
        build_rust_from_github "${REPO_NOWHERE}" "nowhere"
    fi
}

ensure_hawse() {
    if ! install_gh_binary "${REPO_HAWSE}" "hawse" "hawse.*linux"; then
        warn "Trying official hawse install script..."
        local install_tmp="${TMP_DIR}/hawse_install.sh"
        curl -fsSL "https://raw.githubusercontent.com/${REPO_HAWSE}/main/install.sh" -o "${install_tmp}"
        local hdir="${TMP_DIR}/hawse_bin"
        mkdir -p "${hdir}"
        if INSTALL_DIR="${hdir}" sh "${install_tmp}" >/dev/null 2>&1 && [[ -x "${hdir}/hawse" ]]; then
            cp -f "${hdir}/hawse" "${BIN_DIR}/hawse"
            chmod 755 "${BIN_DIR}/hawse"
        elif command -v hawse >/dev/null 2>&1; then
            cp -f "$(command -v hawse)" "${BIN_DIR}/hawse"
            chmod 755 "${BIN_DIR}/hawse"
        else
            build_rust_from_github "${REPO_HAWSE}" "hawse"
        fi
    fi
}

ensure_masque() {
    if ! install_gh_binary "${REPO_MASQUE}" "masque-tunnel" "masque-tunnel.*linux"; then
        warn "No prebuilt binary in ${REPO_MASQUE}; compiling with Cargo..."
        build_rust_from_github "${REPO_MASQUE}" "masque-tunnel"
    fi
}

ensure_trusttunnel_server() {
    if [[ -x "${BIN_DIR}/trusttunnel_endpoint" ]]; then
        ok "Core (trusttunnel_endpoint) is already installed."
        return 0
    fi
    if ! install_gh_binary "${REPO_TRUSTTUNNEL_SRV}" "trusttunnel_endpoint" "trusttunnel-v.*linux-${ARCH_RUST}"; then
        warn "Trying official TrustTunnel install script..."
        curl -fsSL "https://raw.githubusercontent.com/${REPO_TRUSTTUNNEL_SRV}/refs/heads/master/scripts/install.sh" \
            | bash -s -- -o "${TMP_DIR}/tt_srv"
        local found
        found="$(find "${TMP_DIR}/tt_srv" -type f -name "trusttunnel_endpoint" | head -n 1 || true)"
        [[ -n "${found}" ]] || die "trusttunnel_endpoint binary was not found."
        cp -f "${found}" "${BIN_DIR}/trusttunnel_endpoint"
        chmod 755 "${BIN_DIR}/trusttunnel_endpoint"
    fi
}

ensure_trusttunnel_client() {
    install_gh_binary "${REPO_TRUSTTUNNEL_CLI}" "trusttunnel_client" "trusttunnel_client-v.*linux-${ARCH_RUST}" || \
        die "Failed to download TrustTunnelClient from GitHub."
}

ensure_shadowquic() {
    if ! install_gh_binary "${REPO_SHADOWQUIC}" "shadowquic" "shadowquic.*linux"; then
        warn "No prebuilt binary found for ShadowQUIC; compiling from source..."
        build_rust_from_github "${REPO_SHADOWQUIC}" "shadowquic"
    fi
}

ensure_anytls() {
    if ! install_gh_binary "${REPO_ANYTLS}" "anytls-server,anytls-client" "anytls.*linux"; then
        warn "No prebuilt binary found for anytls-rs; compiling from source..."
        ensure_build_deps
        local clone_dir="${SRC_DIR}/anytls-rs"
        rm -rf "${clone_dir}"
        git clone --depth 1 "https://github.com/${REPO_ANYTLS}.git" "${clone_dir}"
        (cd "${clone_dir}" && cargo build --release)
        cp -f "${clone_dir}/target/release/anytls-server" "${BIN_DIR}/anytls-server"
        cp -f "${clone_dir}/target/release/anytls-client" "${BIN_DIR}/anytls-client"
        chmod 755 "${BIN_DIR}/anytls-server" "${BIN_DIR}/anytls-client"
    fi
}

ensure_sudoku() {
    install_gh_binary "${REPO_SUDOKU}" "sudoku" "sudoku-linux-${ARCH_GO}" || \
        die "Failed to download Sudoku from GitHub."
}

ensure_mimic() {
    local kver
    kver="$(uname -r)"
    python3 - "${kver}" <<'PY' || die "Mimic (eBPF) requires Linux kernel >= 6.1. Current kernel: ${kver}"
import sys, re
m = re.match(r"(\d+)\.(\d+)", sys.argv[1])
if not m:
    sys.exit(1)
maj, minv = int(m.group(1)), int(m.group(2))
sys.exit(0 if (maj, minv) >= (6, 1) else 1)
PY
    if command -v mimic >/dev/null 2>&1 && modinfo mimic >/dev/null 2>&1; then
        ok "Mimic and its kernel module are already installed."
        return 0
    fi
    if ! command -v apt-get >/dev/null 2>&1; then
        die "Automated Mimic installation supports Debian/Ubuntu (.deb) systems."
    fi

    local codename=""
    if [[ -f /etc/os-release ]]; then
        codename="$(. /etc/os-release; printf "%s" "${VERSION_CODENAME:-}")"
    fi
    case "${codename}" in
        bookworm|trixie|noble) : ;;
        *)
            warn "Mimic's upstream only publishes prebuilt .deb packages for Debian 12 (bookworm), Debian 13 (trixie) and Ubuntu 24.04 (noble)."
            warn "This system reports codename '${codename:-unknown}', so the closest available package will be tried, but it may fail to install or to satisfy its DKMS build dependencies on this distro/kernel."
            ;;
    esac

    local tag
    tag="$(github_latest_tag "${REPO_MIMIC}")" || die "Failed to resolve the latest Mimic release tag from GitHub."
    local html_file
    html_file="$(mktemp "${TMP_DIR}/mimicrel.XXXXXX.html")"
    github_list_assets "${REPO_MIMIC}" "${tag}" "${html_file}" || \
        die "Failed to fetch the Mimic release asset listing from GitHub."

    local deb_dir="${TMP_DIR}/mimic_debs"
    mkdir -p "${deb_dir}"
    local urls
    urls="$(python3 - "${html_file}" "${REPO_MIMIC}" "${tag}" "${ARCH_DEB}" "${codename}" <<'PY'
import sys, re

with open(sys.argv[1], "r", encoding="utf-8", errors="ignore") as f:
    html = f.read()
repo, tag, arch, codename = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5].lower()

pattern = re.escape(f"/{repo}/releases/download/{tag}/") + r"([^\"'<>\s]+)"
names = sorted(set(re.findall(pattern, html)))

def is_candidate(name):
    low = name.lower()
    if not low.endswith(".deb"):
        return False
    if "dbgsym" in low:
        return False
    return (f"_{arch}." in low) or ("_all." in low)

selected = [n for n in names if is_candidate(n)]
if codename:
    matching = [n for n in selected if codename in n.lower()]
    if matching:
        selected = matching

mimic_pkg = [n for n in selected if n.lower().startswith("mimic_")]
dkms_pkg = [n for n in selected if n.lower().startswith("mimic-dkms_")]
base = f"https://github.com/{repo}/releases/download/{tag}/"
if mimic_pkg:
    print(base + mimic_pkg[0])
if dkms_pkg:
    print(base + dkms_pkg[0])
PY
)"
    [[ -n "${urls}" ]] || die "No matching .deb package found for Mimic (${ARCH_DEB})."
    local u
    while IFS= read -r u; do
        [[ -n "${u}" ]] || continue
        info "Downloading: ${u}"
        curl -fL --retry 3 -o "${deb_dir}/${u##*/}" "${u}"
    done <<< "${urls}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y "linux-headers-$(uname -r)" dkms >/dev/null 2>&1 || \
        warn "Could not install linux-headers-$(uname -r); install matching kernel headers if DKMS build fails."
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${deb_dir}"/*.deb
    modprobe mimic || warn "modprobe mimic failed; verify kernel >= 6.1 and Secure Boot is disabled."
    save_state_kv "MIMIC_INSTALLED_BY_US" "1"
    ok "Mimic installed."
}

# ------------------------------------------------------------------------------
# Systemd Service Helpers
# ------------------------------------------------------------------------------
write_unit() {
    local unit_name="$1"
    local description="$2"
    local exec_cmd="$3"
    local unit_file="${SYSTEMD_DIR}/${unit_name}.service"
    cat > "${unit_file}" <<EOF
[Unit]
Description=${description}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
LimitNOFILE=1048576
Restart=always
RestartSec=3s
ExecStart=${exec_cmd}

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "${unit_file}"
    append_unit_state "${unit_name}"
}

enable_and_start_all_units() {
    systemctl daemon-reload
    if ! load_state; then
        return 0
    fi
    local u unit_arr=()
    if [[ -n "${UNITS:-}" ]]; then
        IFS=' ' read -r -a unit_arr <<< "${UNITS}"
    fi
    for u in "${unit_arr[@]}"; do
        [[ -n "${u}" ]] || continue
        systemctl enable "${u}.service" >/dev/null 2>&1 || true
        systemctl restart "${u}.service" || warn "Failed to start ${u}.service"
    done
    if [[ -n "${MIMIC_IFACE:-}" ]]; then
        systemctl enable "mimic@${MIMIC_IFACE}.service" >/dev/null 2>&1 || true
        systemctl restart "mimic@${MIMIC_IFACE}.service" || warn "Failed to start mimic@${MIMIC_IFACE}.service"
    fi
}

# ------------------------------------------------------------------------------
# Bridge Forwarder Generators (Realm & GOST v3 YAML)
# ------------------------------------------------------------------------------
write_realm_forwarder_toml() {
    local target_host="$1"
    local ports_csv="$2"
    local proto="$3" # tcp | udp | both
    local out_file="$4"
    local no_tcp="false"
    local use_udp="false"
    [[ "${proto}" == "udp" ]] && no_tcp="true"
    [[ "${proto}" == "udp" || "${proto}" == "both" ]] && use_udp="true"

    {
        printf '[log]\nlevel = "warn"\noutput = "stdout"\n\n'
        printf '[network]\nno_tcp = %s\nuse_udp = %s\n\n' "${no_tcp}" "${use_udp}"
        local p remote_hp
        remote_hp="$(format_host_port "${target_host}" "PORT_PLACEHOLDER")"
        IFS=',' read -r -a plist <<< "${ports_csv}"
        for p in "${plist[@]}"; do
            printf '[[endpoints]]\nlisten = "0.0.0.0:%s"\nremote = "%s"\n\n' \
                "${p}" "${remote_hp//PORT_PLACEHOLDER/${p}}"
        done
    } > "${out_file}"
    chmod 600 "${out_file}"
}

write_gost_socks_forwarder_yaml() {
    local socks_addr="$1"
    local target_ip="$2"
    local ports_csv="$3"
    local proto="$4" # tcp | udp | both
    local out_file="$5"

    {
        printf 'log:\n  level: info\n\nservices:\n'
        local p target_hp
        IFS=',' read -r -a plist <<< "${ports_csv}"
        for p in "${plist[@]}"; do
            target_hp="$(format_host_port "${target_ip}" "${p}")"
            if [[ "${proto}" == "tcp" || "${proto}" == "both" ]]; then
                cat <<EOF
  - name: tcp-${p}
    addr: ":${p}"
    handler:
      type: tcp
      chain: chain-socks
    listener:
      type: tcp
    forwarder:
      nodes:
        - name: target-${p}
          addr: "${target_hp}"
EOF
            fi
            if [[ "${proto}" == "udp" || "${proto}" == "both" ]]; then
                cat <<EOF
  - name: udp-${p}
    addr: ":${p}"
    handler:
      type: udp
      chain: chain-socks
    listener:
      type: udp
    forwarder:
      nodes:
        - name: target-u-${p}
          addr: "${target_hp}"
EOF
            fi
        done
        cat <<EOF

chains:
  - name: chain-socks
    hops:
      - name: hop-socks
        nodes:
          - name: local-socks
            addr: "${socks_addr}"
            connector:
              type: socks5
            dialer:
              type: tcp
EOF
    } > "${out_file}"
    chmod 600 "${out_file}"
}

write_gost_rev_loopback_server_yaml() {
    local listen_port="$1"
    local user="$2"
    local pass="$3"
    local out_file="$4"
    cat > "${out_file}" <<EOF
log:
  level: info

services:
  - name: rev-relay-loopback
    addr: "127.0.0.1:${listen_port}"
    handler:
      type: relay
      auth:
        username: "${user}"
        password: "${pass}"
      metadata:
        bind: true
    listener:
      type: tcp
EOF
    chmod 600 "${out_file}"
}

write_gost_rev_via_socks_client_yaml() {
    local socks_addr="$1"
    local rev_port="$2"
    local user="$3"
    local pass="$4"
    local target_ip="$5"
    local ports_csv="$6"
    local proto="$7"
    local out_file="$8"

    {
        printf 'log:\n  level: info\n\nservices:\n'
        local p target_hp
        IFS=',' read -r -a plist <<< "${ports_csv}"
        for p in "${plist[@]}"; do
            target_hp="$(format_host_port "${target_ip}" "${p}")"
            if [[ "${proto}" == "tcp" || "${proto}" == "both" ]]; then
                cat <<EOF
  - name: rtcp-${p}
    addr: ":${p}"
    handler:
      type: rtcp
    listener:
      type: rtcp
      chain: chain-rev
    forwarder:
      nodes:
        - name: target-${p}
          addr: "${target_hp}"
EOF
            fi
            if [[ "${proto}" == "udp" || "${proto}" == "both" ]]; then
                cat <<EOF
  - name: rudp-${p}
    addr: ":${p}"
    handler:
      type: rudp
    listener:
      type: rudp
      chain: chain-rev
    forwarder:
      nodes:
        - name: target-u-${p}
          addr: "${target_hp}"
EOF
            fi
        done
        cat <<EOF

chains:
  - name: chain-rev
    hops:
      - name: hop-socks
        nodes:
          - name: local-socks
            addr: "${socks_addr}"
            connector:
              type: socks5
            dialer:
              type: tcp
      - name: hop-relay
        nodes:
          - name: iran-loopback-relay
            addr: "127.0.0.1:${rev_port}"
            connector:
              type: relay
              auth:
                username: "${user}"
                password: "${pass}"
            dialer:
              type: tcp
EOF
    } > "${out_file}"
    chmod 600 "${out_file}"
}

open_forwarded_ports_fw() {
    local ports_csv="$1"
    local proto="$2"
    local p
    IFS=',' read -r -a plist <<< "${ports_csv}"
    for p in "${plist[@]}"; do
        if [[ "${proto}" == "tcp" || "${proto}" == "both" ]]; then
            fw_open_port "${p}" "tcp"
        fi
        if [[ "${proto}" == "udp" || "${proto}" == "both" ]]; then
            fw_open_port "${p}" "udp"
        fi
    done
}

# ------------------------------------------------------------------------------
# Core Setup Implementations
# ------------------------------------------------------------------------------
setup_nodepass() {
    ensure_nodepass
    local np_type np_tls
    printf "\n%sNodePass Pool Transport:%s\n" "${C_BOLD}" "${C_RESET}"
    printf "  0) TCP Pool (fast and reliable)\n"
    printf "  1) QUIC Pool (UDP-based)\n"
    printf "  2) WebSocket Pool (HTTP/CDN-friendly)\n"
    printf "  3) HTTP/2 Pool (stream multiplexing)\n"
    np_type="$(prompt_choice "Select pool type" 0 3 0)"
    printf "  1) TLS Self-Signed (encrypted - recommended)\n"
    printf "  0) Plaintext (no encryption)\n"
    np_tls="$(prompt_choice "Select TLS mode" 0 1 1)"

    local secret
    secret="$(prompt_default "Shared secret / key (Enter = auto-generate)" "$(gen_secret)")"
    save_state_kv "SUB_PROTO" "type=${np_type},tls=${np_tls}"
    save_state_kv "SECRET" "${secret}"

    local idx=0 p tport uri launcher is_server=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_server=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_server=1; fi

    IFS=',' read -r -a plist <<< "${PORTS_CSV}"
    for p in "${plist[@]}"; do
        tport=$(( TUNNEL_PORT + idx ))
        idx=$(( idx + 1 ))
        if [[ "${is_server}" -eq 1 ]]; then
            if [[ "${MODE}" == "reverse" ]]; then
                uri="server://${secret}@0.0.0.0:${tport}/0.0.0.0:${p}?type=${np_type}&mode=1&tls=${np_tls}&log=info"
            else
                uri="server://${secret}@0.0.0.0:${tport}/$(format_host_port "${TARGET_IP}" "${p}")?type=${np_type}&mode=2&tls=${np_tls}&log=info"
            fi
            if [[ "${np_type}" == "1" ]]; then fw_open_port "${tport}" "udp"; else fw_open_port "${tport}" "tcp"; fi
        else
            local peer_hp
            peer_hp="$(format_host_port "${PEER_IP}" "${tport}")"
            if [[ "${MODE}" == "reverse" ]]; then
                uri="client://${secret}@${peer_hp}/$(format_host_port "${TARGET_IP}" "${p}")?type=${np_type}&mode=2&tls=${np_tls}&log=info"
            else
                uri="client://${secret}@${peer_hp}/0.0.0.0:${p}?type=${np_type}&mode=2&tls=${np_tls}&log=info"
            fi
        fi

        local q_uri
        q_uri="$(sh_quote "${uri}")"
        launcher="${CFG_DIR}/run-nodepass-${p}.sh"
        cat > "${launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/nodepass" ${q_uri}
EOF
        chmod 700 "${launcher}"
        write_unit "nexustunnel-nodepass-${p}" "NexusTunnel NodePass (port ${p}, tport ${tport})" "${launcher}"
    done

    if [[ "${ROLE}" == "iran" ]]; then
        open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
    fi
    save_state_kv "NOTES" "Tunnel ports range: ${TUNNEL_PORT}..$(( TUNNEL_PORT + idx - 1 )) (one pooled tunnel per forwarded port)"
}

setup_nowhere() {
    ensure_nowhere
    ensure_gost

    local morph sni secret pin=""
    morph="$(prompt_choice "Enable Morph Masking (1=on, 0=off)" 0 1 1)"
    sni="$(prompt_default "Camouflage SNI (e.g. cloudflare.com)" "cloudflare.com")"
    sanitize_sni "${sni}" || die "Invalid SNI value."

    local is_portal=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_portal=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_portal=1; fi

    if [[ "${is_portal}" -eq 1 ]]; then
        secret="$(prompt_default "Shared key (leave empty to auto-generate with generate-key)" "")"
        if [[ -z "${secret}" ]]; then
            secret="$("${BIN_DIR}/nowhere" generate-key | tr -d '[:space:]')"
        fi
        local out_opt="" q_portal
        [[ "${MODE}" == "reverse" ]] && out_opt="&out=egress"
        q_portal="$(sh_quote "portal://${secret}@*/tcp:${TUNNEL_PORT}/udp:${TUNNEL_PORT}?morph=${morph}&sni=${sni}${out_opt}")"
        local launcher="${CFG_DIR}/run-nowhere-portal.sh"
        cat > "${launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/nowhere" ${q_portal}
EOF
        chmod 700 "${launcher}"
        write_unit "nexustunnel-nowhere-portal" "NexusTunnel Nowhere NW3 Portal" "${launcher}"
        fw_open_port "${TUNNEL_PORT}" "tcp"
        fw_open_port "${TUNNEL_PORT}" "udp"

        systemctl daemon-reload
        systemctl enable --now "nexustunnel-nowhere-portal.service" >/dev/null 2>&1 || true
        sleep 2
        pin="$("${BIN_DIR}/nowhere" fingerprint "nowhere://${secret}@127.0.0.1:${TUNNEL_PORT}" 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -n 1 || true)"

        if [[ "${MODE}" == "reverse" ]]; then
            local q_vec v_launcher="${CFG_DIR}/run-nowhere-vector.sh"
            q_vec="$(sh_quote "vector://${secret}@127.0.0.1:${TUNNEL_PORT}?in=127.0.0.1:${LOCAL_SOCKS_PORT}&morph=${morph}&sni=${sni}${pin:+&pin=${pin}}")"
            cat > "${v_launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/nowhere" ${q_vec}
EOF
            chmod 700 "${v_launcher}"
            write_unit "nexustunnel-nowhere-vector" "NexusTunnel Nowhere Local Vector" "${v_launcher}"
            write_gost_socks_forwarder_yaml "127.0.0.1:${LOCAL_SOCKS_PORT}" "${TARGET_IP}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/gost.yaml"
            write_unit "nexustunnel-gost-bridge" "NexusTunnel GOST Port Forward Bridge" "${BIN_DIR}/gost -C ${CFG_DIR}/gost.yaml"
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
    else
        secret="$(prompt_default "Shared key (copied from Portal server)" "")"
        [[ -n "${secret}" ]] || die "Shared key is required."
        pin="$(prompt_default "SHA-256 certificate pin (64 hex chars from Portal server, empty = no pin)" "")"
        local peer_hp
        peer_hp="$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
        if [[ "${MODE}" == "reverse" ]]; then
            local q_eg e_launcher="${CFG_DIR}/run-nowhere-egress.sh"
            q_eg="$(sh_quote "egress://${secret}@${peer_hp}?morph=${morph}&sni=${sni}${pin:+&pin=${pin}}")"
            cat > "${e_launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/nowhere" ${q_eg}
EOF
            chmod 700 "${e_launcher}"
            write_unit "nexustunnel-nowhere-egress" "NexusTunnel Nowhere NW3 Egress" "${e_launcher}"
        else
            local q_vec v_launcher="${CFG_DIR}/run-nowhere-vector.sh"
            q_vec="$(sh_quote "vector://${secret}@${peer_hp}?in=127.0.0.1:${LOCAL_SOCKS_PORT}&morph=${morph}&sni=${sni}${pin:+&pin=${pin}}")"
            cat > "${v_launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/nowhere" ${q_vec}
EOF
            chmod 700 "${v_launcher}"
            write_unit "nexustunnel-nowhere-vector" "NexusTunnel Nowhere NW3 Vector" "${v_launcher}"
            write_gost_socks_forwarder_yaml "127.0.0.1:${LOCAL_SOCKS_PORT}" "${TARGET_IP}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/gost.yaml"
            write_unit "nexustunnel-gost-bridge" "NexusTunnel GOST Port Forward Bridge" "${BIN_DIR}/gost -C ${CFG_DIR}/gost.yaml"
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
    fi

    save_state_kv "SUB_PROTO" "NW3/morph=${morph}"
    save_state_kv "SECRET" "${secret}"
    save_state_kv "SNI" "${sni}"
    save_state_kv "CERT_PIN" "${pin}"
}

setup_hawse() {
    if [[ "${MODE}" == "direct" ]]; then
        warn "Hawse is natively Reverse-only (foreign/client connects outbound to Iran/server)."
        local sw
        sw="$(prompt_default "Continue in Reverse mode with Hawse? [y/N]" "y")"
        [[ "${sw}" =~ ^[Yy]$ ]] || die "Cancelled. Use GOST, NodePass, or Realm for Direct mode."
        MODE="reverse"
        save_state_kv "MODE" "reverse"
    fi

    ensure_hawse
    local transport
    printf "\nHawse preferred transport:\n  1) quic (default - fast and resilient)\n  2) tcp  (TLS fallback if UDP is blocked)\n"
    if [[ "$(prompt_choice "Select transport" 1 2 1)" == "2" ]]; then
        transport="tcp"
    else
        transport="quic"
    fi
    save_state_kv "SUB_PROTO" "${transport}"

    # 'hawse keygen --out FILE' writes/reuses the private key at FILE and prints
    # its public key (ed25519:...) to stdout — there is no separate FILE.pub.
    # Capturing that stdout (instead of discarding it) is the only way to learn
    # this node's own public key, which the admin must paste on the peer node.
    local key_file="${CFG_DIR}/hawse.key"
    local my_pub=""
    my_pub="$("${BIN_DIR}/hawse" keygen --out "${key_file}" 2>&1 | grep -oE 'ed25519:[A-Za-z0-9_-]+' | tail -n1 || true)"
    chmod 600 "${key_file}" 2>/dev/null || true
    [[ -n "${my_pub}" ]] || warn "Could not read this node's public key from 'hawse keygen' output; run '${BIN_DIR}/hawse keygen --out ${key_file}' manually to see it."

    if [[ "${ROLE}" == "iran" ]]; then
        local client_pub
        client_pub="$(prompt_default "Foreign client public key (e.g. ed25519:xxxx, shown on the kharej node)" "")"
        [[ -n "${client_pub}" ]] || warn "Left empty for now; update it later in ${CFG_DIR}/hawse-server.toml under [clients.kharej]."
        {
            printf 'listen = "0.0.0.0:%s"\n' "${TUNNEL_PORT}"
            printf 'key = "%s"\n\n' "${key_file}"
            printf '[clients.kharej]\n'
            printf 'key = "%s"\n' "${client_pub}"
            printf 'ports = [\n'
            local p
            IFS=',' read -r -a plist <<< "${PORTS_CSV}"
            for p in "${plist[@]}"; do
                if [[ "${PROTO}" == "tcp" || "${PROTO}" == "both" ]]; then
                    printf '    "%s",\n' "${p}"
                fi
                if [[ "${PROTO}" == "udp" || "${PROTO}" == "both" ]]; then
                    printf '    "%s/udp",\n' "${p}"
                fi
            done
            printf ']\n'
        } > "${CFG_DIR}/hawse-server.toml"
        chmod 600 "${CFG_DIR}/hawse-server.toml"
        "${BIN_DIR}/hawse" check --config "${CFG_DIR}/hawse-server.toml" || \
            warn "Note: hawse check reported a warning; run '${BIN_DIR}/hawse server --help' to verify schema."
        write_unit "nexustunnel-hawse" "NexusTunnel Hawse QUIC Reverse Server" "${BIN_DIR}/hawse server --config ${CFG_DIR}/hawse-server.toml"
        # Hawse's server always listens for both the QUIC and the TCP-fallback
        # transport on the same tunnel port regardless of the client's
        # preference, so both must be open here.
        fw_open_port "${TUNNEL_PORT}" "udp"
        fw_open_port "${TUNNEL_PORT}" "tcp"
        open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
    else
        local server_pub
        server_pub="$(prompt_default "Iran server public key (e.g. ed25519:xxxx, shown on the iran node)" "")"
        {
            printf 'server = "%s"\n' "$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
            printf 'server_key = "%s"\n' "${server_pub}"
            printf 'key = "%s"\n\n' "${key_file}"
            printf '[transport]\n'
            printf 'prefer = "%s"\n\n' "${transport}"
            # The destination address for each forwarded port lives in the
            # CLIENT config, under [expose.*] — Hawse's server only knows
            # which ports it may grant to a client, not where they go.
            local p
            IFS=',' read -r -a plist <<< "${PORTS_CSV}"
            for p in "${plist[@]}"; do
                if [[ "${PROTO}" == "tcp" || "${PROTO}" == "both" ]]; then
                    printf '[expose.p%s-tcp]\nlocal = "%s"\nport = "%s"\n\n' \
                        "${p}" "$(format_host_port "${TARGET_IP}" "${p}")" "${p}"
                fi
                if [[ "${PROTO}" == "udp" || "${PROTO}" == "both" ]]; then
                    printf '[expose.p%s-udp]\nlocal = "%s"\nport = "%s/udp"\n\n' \
                        "${p}" "$(format_host_port "${TARGET_IP}" "${p}")" "${p}"
                fi
            done
        } > "${CFG_DIR}/hawse-client.toml"
        chmod 600 "${CFG_DIR}/hawse-client.toml"
        "${BIN_DIR}/hawse" check --config "${CFG_DIR}/hawse-client.toml" || \
            warn "Note: hawse check reported a warning; run '${BIN_DIR}/hawse client --help' to verify schema."
        write_unit "nexustunnel-hawse" "NexusTunnel Hawse QUIC Reverse Client" "${BIN_DIR}/hawse client --config ${CFG_DIR}/hawse-client.toml"
    fi
    save_state_kv "PUBLIC_KEY" "${my_pub:-check ${key_file}}"
}

setup_gost() {
    ensure_gost
    local gproto
    printf "\n%sGOST v3 Transport Layer:%s\n" "${C_BOLD}" "${C_RESET}"
    printf "  1) tls   (recommended, stable and encrypted)\n"
    printf "  2) quic  (UDP-based)\n"
    printf "  3) wss   (WebSocket + TLS)\n"
    printf "  4) grpc  (gRPC + TLS)\n"
    printf "  5) kcp   (suited for high packet-loss links)\n"
    printf "  6) h2    (HTTP/2)\n"
    printf "  7) http3 (HTTP/3)\n"
    case "$(prompt_choice "Select transport" 1 7 1)" in
        1) gproto="tls" ;;
        2) gproto="quic" ;;
        3) gproto="wss" ;;
        4) gproto="grpc" ;;
        5) gproto="kcp" ;;
        6) gproto="h2" ;;
        7) gproto="http3" ;;
    esac

    local user pass
    user="$(prompt_default "Auth username" "nexus")"
    pass="$(prompt_default "Shared password (Enter = auto-generate)" "$(gen_alnum_secret)")"
    save_state_kv "SUB_PROTO" "relay+${gproto}"
    save_state_kv "AUTH_USER" "${user}"
    save_state_kv "SECRET" "${pass}"

    local is_relay_srv=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_relay_srv=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_relay_srv=1; fi

    if [[ "${is_relay_srv}" -eq 1 ]]; then
        cat > "${CFG_DIR}/gost.yaml" <<EOF
log:
  level: info

services:
  - name: relay-server
    addr: ":${TUNNEL_PORT}"
    handler:
      type: relay
      auth:
        username: "${user}"
        password: "${pass}"
      metadata:
        bind: true
    listener:
      type: ${gproto}
EOF
        chmod 600 "${CFG_DIR}/gost.yaml"
        if [[ "${gproto}" == "quic" || "${gproto}" == "kcp" || "${gproto}" == "http3" ]]; then
            fw_open_port "${TUNNEL_PORT}" "udp"
        else
            fw_open_port "${TUNNEL_PORT}" "tcp"
        fi
        if [[ "${MODE}" == "reverse" ]]; then
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
    else
        local peer_hp svc_type
        peer_hp="$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
        [[ "${MODE}" == "reverse" ]] && svc_type="r" || svc_type=""
        {
            printf 'log:\n  level: info\n\nservices:\n'
            local p target_hp
            IFS=',' read -r -a plist <<< "${PORTS_CSV}"
            for p in "${plist[@]}"; do
                target_hp="$(format_host_port "${TARGET_IP}" "${p}")"
                if [[ "${PROTO}" == "tcp" || "${PROTO}" == "both" ]]; then
                    if [[ -n "${svc_type}" ]]; then
                        cat <<EOF
  - name: rtcp-${p}
    addr: ":${p}"
    handler:
      type: rtcp
    listener:
      type: rtcp
      chain: chain-main
    forwarder:
      nodes:
        - name: t-${p}
          addr: "${target_hp}"
EOF
                    else
                        cat <<EOF
  - name: tcp-${p}
    addr: ":${p}"
    handler:
      type: tcp
      chain: chain-main
    listener:
      type: tcp
    forwarder:
      nodes:
        - name: t-${p}
          addr: "${target_hp}"
EOF
                    fi
                fi
                if [[ "${PROTO}" == "udp" || "${PROTO}" == "both" ]]; then
                    if [[ -n "${svc_type}" ]]; then
                        cat <<EOF
  - name: rudp-${p}
    addr: ":${p}"
    handler:
      type: rudp
    listener:
      type: rudp
      chain: chain-main
    forwarder:
      nodes:
        - name: tu-${p}
          addr: "${target_hp}"
EOF
                    else
                        cat <<EOF
  - name: udp-${p}
    addr: ":${p}"
    handler:
      type: udp
      chain: chain-main
    listener:
      type: udp
    forwarder:
      nodes:
        - name: tu-${p}
          addr: "${target_hp}"
EOF
                    fi
                fi
            done
            cat <<EOF

chains:
  - name: chain-main
    hops:
      - name: hop-0
        nodes:
          - name: relay-peer
            addr: "${peer_hp}"
            connector:
              type: relay
              auth:
                username: "${user}"
                password: "${pass}"
            dialer:
              type: ${gproto}
EOF
        } > "${CFG_DIR}/gost.yaml"
        chmod 600 "${CFG_DIR}/gost.yaml"
        if [[ "${MODE}" == "direct" ]]; then
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
    fi

    write_unit "nexustunnel-gost" "NexusTunnel GOST v3 (${MODE} relay+${gproto})" "${BIN_DIR}/gost -C ${CFG_DIR}/gost.yaml"
}

setup_realm() {
    if [[ "${MODE}" == "reverse" ]]; then
        warn "Realm does not have a native reverse control channel. Switching to GOST v3 relay (rtcp/rudp) for Reverse mode."
        local ans
        ans="$(prompt_default "Continue with GOST v3 in Reverse mode? [Y/n]" "y")"
        if [[ "${ans}" =~ ^[Yy]$ ]]; then
            CORE="gost"
            save_state_kv "CORE" "gost"
            setup_gost
            return 0
        fi
        MODE="direct"
        save_state_kv "MODE" "direct"
    fi

    ensure_realm
    local rmode
    printf "\n%sRealm Transport Mode:%s\n" "${C_BOLD}" "${C_RESET}"
    printf "  1) plain (maximum raw speed + zero-copy splice)\n"
    printf "  2) tls   (TLS encryption per port)\n"
    printf "  3) ws    (WebSocket)\n"
    printf "  4) wss   (WebSocket + TLS)\n"
    case "$(prompt_choice "Select mode" 1 4 1)" in
        1) rmode="plain" ;;
        2) rmode="tls" ;;
        3) rmode="ws" ;;
        4) rmode="wss" ;;
    esac
    save_state_kv "SUB_PROTO" "${rmode}"

    local no_tcp="false" use_udp="false"
    [[ "${PROTO}" == "udp" ]] && no_tcp="true"
    [[ "${PROTO}" == "udp" || "${PROTO}" == "both" ]] && use_udp="true"

    if [[ "${rmode}" == "plain" ]]; then
        if [[ "${ROLE}" == "iran" ]]; then
            write_realm_forwarder_toml "${PEER_IP}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/realm.toml"
            write_unit "nexustunnel-realm" "NexusTunnel Realm Relay (plain)" "${BIN_DIR}/realm -c ${CFG_DIR}/realm.toml"
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        else
            ok "In Realm plain Direct mode, the foreign server needs no extra service (just ensure target ports are open)."
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
        return 0
    fi

    local sni
    sni="$(prompt_default "SNI / Hostname (e.g. cloudflare.com)" "cloudflare.com")"
    save_state_kv "SNI" "${sni}"

    local listen_t="" remote_t=""
    case "${rmode}" in
        tls)
            listen_t="tls;servername=${sni}"
            remote_t="tls;sni=${sni};insecure"
            ;;
        ws)
            listen_t="ws;host=${sni};path=/ws"
            remote_t="ws;host=${sni};path=/ws"
            ;;
        wss)
            listen_t="ws;host=${sni};path=/ws;tls;servername=${sni}"
            remote_t="ws;host=${sni};path=/ws;tls;sni=${sni};insecure"
            ;;
    esac

    {
        printf '[log]\nlevel = "warn"\noutput = "stdout"\n\n'
        printf '[network]\nno_tcp = %s\nuse_udp = %s\n\n' "${no_tcp}" "${use_udp}"
        local idx=0 p tport
        IFS=',' read -r -a plist <<< "${PORTS_CSV}"
        for p in "${plist[@]}"; do
            tport=$(( TUNNEL_PORT + idx ))
            idx=$(( idx + 1 ))
            if [[ "${ROLE}" == "kharej" ]]; then
                printf '[[endpoints]]\nlisten = "0.0.0.0:%s"\nremote = "%s"\nlisten_transport = "%s"\n\n' \
                    "${tport}" "$(format_host_port "${TARGET_IP}" "${p}")" "${listen_t}"
                fw_open_port "${tport}" "tcp"
                [[ "${use_udp}" == "true" ]] && fw_open_port "${tport}" "udp"
            else
                printf '[[endpoints]]\nlisten = "0.0.0.0:%s"\nremote = "%s"\nremote_transport = "%s"\n\n' \
                    "${p}" "$(format_host_port "${PEER_IP}" "${tport}")" "${remote_t}"
            fi
        done
    } > "${CFG_DIR}/realm.toml"
    chmod 600 "${CFG_DIR}/realm.toml"
    write_unit "nexustunnel-realm" "NexusTunnel Realm Relay (${rmode})" "${BIN_DIR}/realm -c ${CFG_DIR}/realm.toml"
    [[ "${ROLE}" == "iran" ]] && open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
}

setup_mimic() {
    if [[ "${PROTO}" == "tcp" ]]; then
        warn "Note: Mimic (eBPF) only obfuscates UDP packets into pseudo-TCP. Use 'udp' or 'both' for actual obfuscation."
    fi
    ensure_mimic
    local def_iface iface xdp_mode
    def_iface="$(detect_default_iface)"
    iface="$(prompt_default "Network interface name" "${def_iface:-eth0}")"
    printf "\nXDP mode:\n  1) native (default for VPS / virtio_net)\n  2) skb    (compatible fallback if native drops packets)\n"
    if [[ "$(prompt_choice "Select XDP mode" 1 2 1)" == "2" ]]; then
        xdp_mode="skb"
    else
        xdp_mode="native"
    fi

    local my_ip
    my_ip="$(detect_primary_ip)"
    mkdir -p /etc/mimic
    local mimic_conf="/etc/mimic/${iface}.conf"
    {
        printf '# Generated by NexusTunnel\n'
        printf 'xdp_mode = %s\n\n' "${xdp_mode}"
        local p
        IFS=',' read -r -a plist <<< "${PORTS_CSV}"
        for p in "${plist[@]}"; do
            if [[ "${ROLE}" == "iran" ]]; then
                if [[ "${MODE}" == "direct" ]]; then
                    printf 'filter = remote=%s\n' "$(format_host_port "${PEER_IP}" "${p}")"
                else
                    printf 'filter = local=%s\n' "$(format_host_port "${my_ip:-0.0.0.0}" "${p}")"
                fi
            else
                if [[ "${MODE}" == "direct" ]]; then
                    printf 'filter = local=%s\n' "$(format_host_port "${my_ip:-0.0.0.0}" "${p}")"
                else
                    printf 'filter = remote=%s\n' "$(format_host_port "${PEER_IP}" "${p}")"
                fi
            fi
        done
    } > "${mimic_conf}"
    chmod 644 "${mimic_conf}"
    save_state_kv "MIMIC_IFACE" "${iface}"
    save_state_kv "SUB_PROTO" "eBPF/XDP(${xdp_mode})"

    local with_realm
    with_realm="$(prompt_default "Also install Realm to directly forward these ports? [Y/n]" "y")"
    if [[ "${with_realm}" =~ ^[Yy]$ && "${ROLE}" == "iran" && "${MODE}" == "direct" ]]; then
        ensure_realm
        write_realm_forwarder_toml "${PEER_IP}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/realm.toml"
        write_unit "nexustunnel-realm" "NexusTunnel Realm Forwarder (with Mimic)" "${BIN_DIR}/realm -c ${CFG_DIR}/realm.toml"
        open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
    elif [[ "${ROLE}" == "iran" ]]; then
        open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
    fi
    save_state_kv "NOTES" "Mimic adds 12 bytes to UDP packets -> reduce WireGuard/TUN MTU by 12 (e.g. 1420 -> 1408). Allow matching TCP/UDP ports in external firewall."
}

setup_masque() {
    ensure_masque
    ensure_realm

    local token sni
    token="$(prompt_default "Shared auth token (Enter = auto-generate)" "$(gen_secret)")"
    sni="$(prompt_default "Certificate domain / SNI (e.g. vpn.example.com)" "cloudflare.com")"
    sanitize_sni "${sni}" || die "Invalid SNI value."
    save_state_kv "SECRET" "${token}"
    save_state_kv "SNI" "${sni}"
    save_state_kv "SUB_PROTO" "MASQUE CONNECT-IP (RFC 9484 HTTP/3)"

    local is_srv=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_srv=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_srv=1; fi

    if [[ "${is_srv}" -eq 1 ]]; then
        generate_self_signed_cert "${sni}"
        local q_token launcher="${CFG_DIR}/run-masque.sh"
        q_token="$(sh_quote "${token}")"
        cat > "${launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/masque-tunnel" server \
    --listen "[::]:${TUNNEL_PORT}" \
    --cert "${CERT_DIR}/cert.pem" \
    --key "${CERT_DIR}/key.pem" \
    --auth-token ${q_token} \
    --ip-pool "${MASQUE_SUBNET}"
EOF
        chmod 700 "${launcher}"
        write_unit "nexustunnel-masque" "NexusTunnel MASQUE HTTP/3 Server" "${launcher}"
        fw_open_port "${TUNNEL_PORT}" "udp"

        if [[ "${MODE}" == "reverse" ]]; then
            local client_tun_ip
            client_tun_ip="$(prompt_default "Tunnel IP assigned to the foreign client within ${MASQUE_SUBNET}" "${MASQUE_CLIENT_IP}")"
            write_realm_forwarder_toml "${client_tun_ip}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/realm.toml"
            write_unit "nexustunnel-realm" "NexusTunnel Realm over MASQUE TUN" "${BIN_DIR}/realm -c ${CFG_DIR}/realm.toml"
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
    else
        local peer_hp q_url q_token launcher="${CFG_DIR}/run-masque.sh"
        peer_hp="$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
        q_url="$(sh_quote "https://${peer_hp}")"
        q_token="$(sh_quote "${token}")"
        cat > "${launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/masque-tunnel" client-ip \
    --proxy-url ${q_url} \
    --auth-token ${q_token} \
    --insecure
EOF
        chmod 700 "${launcher}"
        write_unit "nexustunnel-masque" "NexusTunnel MASQUE HTTP/3 Client-IP" "${launcher}"

        if [[ "${MODE}" == "direct" ]]; then
            write_realm_forwarder_toml "${MASQUE_SERVER_IP}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/realm.toml"
            write_unit "nexustunnel-realm" "NexusTunnel Realm over MASQUE TUN" "${BIN_DIR}/realm -c ${CFG_DIR}/realm.toml"
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
    fi
    save_state_kv "NOTES" "TUN subnet ${MASQUE_SUBNET} (no --redirect-gateway so SSH stays safe). Verify assigned TUN IP via 'nexustunnel status'."
}

setup_socks_bridge_for_core() {
    local core_label="$1"
    local default_pass="${2:-}"
    ensure_gost

    if [[ "${MODE}" == "direct" ]]; then
        if [[ "${ROLE}" == "iran" ]]; then
            write_gost_socks_forwarder_yaml "127.0.0.1:${LOCAL_SOCKS_PORT}" "${TARGET_IP}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/gost.yaml"
            write_unit "nexustunnel-gost-bridge" "NexusTunnel GOST Bridge (${core_label} Direct)" "${BIN_DIR}/gost -C ${CFG_DIR}/gost.yaml"
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        fi
    else
        local ruser rpass
        ruser="rev"
        rpass="$(prompt_default "Internal Reverse bridge password (Enter = reuse main secret)" "${default_pass:-$(gen_alnum_secret)}")"
        save_state_kv "REV_BRIDGE_PASS" "${rpass}"
        if [[ "${ROLE}" == "iran" ]]; then
            write_gost_rev_loopback_server_yaml "${LOCAL_REV_PORT}" "${ruser}" "${rpass}" "${CFG_DIR}/gost.yaml"
            write_unit "nexustunnel-gost-bridge" "NexusTunnel GOST Reverse Loopback (${core_label})" "${BIN_DIR}/gost -C ${CFG_DIR}/gost.yaml"
            open_forwarded_ports_fw "${PORTS_CSV}" "${PROTO}"
        else
            write_gost_rev_via_socks_client_yaml "127.0.0.1:${LOCAL_SOCKS_PORT}" "${LOCAL_REV_PORT}" "${ruser}" "${rpass}" "${TARGET_IP}" "${PORTS_CSV}" "${PROTO}" "${CFG_DIR}/gost.yaml"
            write_unit "nexustunnel-gost-bridge" "NexusTunnel GOST Reverse Client (${core_label})" "${BIN_DIR}/gost -C ${CFG_DIR}/gost.yaml"
        fi
    fi
    return 0
}

setup_trusttunnel() {
    warn "TrustTunnel's CLI client is a full system VPN (it can touch routing and DNS), not just a plain SOCKS bridge."
    warn "This script disables its kill switch below so a dropped tunnel cannot lock you out over SSH, but keep a console/recovery access method handy the first time you bring this core up."
    local user pass sni
    user="$(prompt_default "TrustTunnel username" "nexus")"
    pass="$(prompt_default "TrustTunnel shared password (Enter = auto-generate)" "$(gen_alnum_secret)")"
    sni="$(prompt_default "Hostname / SNI" "vpn.example.com")"
    sanitize_sni "${sni}" || die "Invalid hostname."
    save_state_kv "AUTH_USER" "${user}"
    save_state_kv "SECRET" "${pass}"
    save_state_kv "SNI" "${sni}"
    save_state_kv "SUB_PROTO" "HTTPS/H2/H3(QUIC)"

    local is_srv=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_srv=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_srv=1; fi

    if [[ "${is_srv}" -eq 1 ]]; then
        ensure_trusttunnel_server
        generate_self_signed_cert "${sni}"
        local tt_dir="${CFG_DIR}/trusttunnel"
        mkdir -p "${tt_dir}"
        chmod 700 "${tt_dir}"

        cat > "${tt_dir}/vpn.toml" <<EOF
listen_address = "0.0.0.0:${TUNNEL_PORT}"
ipv6_available = true
allow_private_network_connections = true
tls_handshake_timeout_secs = 10
client_listener_timeout_secs = 600
connection_establishment_timeout_secs = 30
tcp_connections_timeout_secs = 604800
udp_connections_timeout_secs = 300
credentials_file = "${tt_dir}/credentials.toml"
rules_file = "${tt_dir}/rules.toml"

[forward_protocol]
direct = {}

[listen_protocols]
[listen_protocols.http1]
upload_buffer_size = 32768

[listen_protocols.http2]
initial_connection_window_size = 8388608
initial_stream_window_size = 131072
max_concurrent_streams = 1000
EOF
        cat > "${tt_dir}/hosts.toml" <<EOF
[[main_hosts]]
hostname = "${sni}"
cert_chain_path = "${CERT_DIR}/cert.pem"
private_key_path = "${CERT_DIR}/key.pem"
EOF
        cat > "${tt_dir}/credentials.toml" <<EOF
[[client]]
username = "${user}"
password = "${pass}"
EOF
        printf '# No custom rules\n' > "${tt_dir}/rules.toml"
        chmod 600 "${tt_dir}"/*.toml

        write_unit "nexustunnel-trusttunnel" "NexusTunnel TrustTunnel Endpoint" \
            "${BIN_DIR}/trusttunnel_endpoint ${tt_dir}/vpn.toml ${tt_dir}/hosts.toml"
        fw_open_port "${TUNNEL_PORT}" "tcp"
        fw_open_port "${TUNNEL_PORT}" "udp"
    else
        ensure_trusttunnel_client
        local tt_dir="${CFG_DIR}/trusttunnel"
        mkdir -p "${tt_dir}"
        chmod 700 "${tt_dir}"
        local peer_hp
        peer_hp="$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
        cat > "${tt_dir}/trusttunnel_client.toml" <<EOF
vpn_mode = "general"
killswitch_enabled = false

[endpoint]
hostname = "${sni}"
addresses = ["${peer_hp}"]
username = "${user}"
password = "${pass}"
skip_verification = true
upstream_protocol = "http2"

[listener.socks]
address = "127.0.0.1:${LOCAL_SOCKS_PORT}"
username = ""
password = ""
EOF
        chmod 600 "${tt_dir}/trusttunnel_client.toml"
        write_unit "nexustunnel-trusttunnel" "NexusTunnel TrustTunnel Client" \
            "${BIN_DIR}/trusttunnel_client --config ${tt_dir}/trusttunnel_client.toml"
    fi

    setup_socks_bridge_for_core "TrustTunnel" "${pass}"
}

setup_shadowquic() {
    ensure_shadowquic
    local user pass sni
    user="$(prompt_default "ShadowQUIC username" "nexus")"
    pass="$(prompt_default "ShadowQUIC shared password (Enter = auto-generate)" "$(gen_alnum_secret)")"
    sni="$(prompt_default "JLS SNI camouflage domain (e.g. cloudflare.com)" "cloudflare.com")"
    sanitize_sni "${sni}" || die "Invalid SNI value."
    save_state_kv "AUTH_USER" "${user}"
    save_state_kv "SECRET" "${pass}"
    save_state_kv "SNI" "${sni}"
    save_state_kv "SUB_PROTO" "QUIC 0-RTT + JLS(${sni})"

    local is_srv=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_srv=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_srv=1; fi

    if [[ "${is_srv}" -eq 1 ]]; then
        cat > "${CFG_DIR}/shadowquic.yaml" <<EOF
inbounds:
  - tag: shadowquic-inbound
    type: shadowquic
    bind-addr: "0.0.0.0:${TUNNEL_PORT}"
    users:
      - username: "${user}"
        password: "${pass}"
    jls-upstream:
      addr: "${sni}:443"
    alpn: ["h3"]
    congestion-control: bbr
    zero-rtt: true
    gso: true

outbounds:
  - tag: direct-outbound
    type: direct
    dns-strategy: prefer-ipv4

log-level: "info"
EOF
        fw_open_port "${TUNNEL_PORT}" "udp"
    else
        local peer_hp
        peer_hp="$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
        cat > "${CFG_DIR}/shadowquic.yaml" <<EOF
inbounds:
  - type: socks
    tag: socks-in
    bind-addr: "127.0.0.1:${LOCAL_SOCKS_PORT}"

outbounds:
  - tag: proxy
    type: shadowquic
    addr: "${peer_hp}"
    username: "${user}"
    password: "${pass}"
    server-name: "${sni}"
    alpn: ["h3"]
    congestion-control: bbr
    zero-rtt: true
    gso: true

log-level: "info"
EOF
    fi
    chmod 600 "${CFG_DIR}/shadowquic.yaml"
    write_unit "nexustunnel-shadowquic" "NexusTunnel ShadowQUIC (JLS)" "${BIN_DIR}/shadowquic -c ${CFG_DIR}/shadowquic.yaml"
    setup_socks_bridge_for_core "ShadowQUIC" "${pass}"
}

setup_anytls() {
    ensure_anytls
    local pass sni
    pass="$(prompt_default "AnyTLS shared password (Enter = auto-generate)" "$(gen_alnum_secret)")"
    sni="$(prompt_default "Camouflage SNI (e.g. cloudflare.com)" "cloudflare.com")"
    sanitize_sni "${sni}" || die "Invalid SNI value."
    save_state_kv "SECRET" "${pass}"
    save_state_kv "SNI" "${sni}"
    save_state_kv "SUB_PROTO" "AnyTLS (anti TLS-in-TLS)"

    local is_srv=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_srv=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_srv=1; fi

    local q_pass q_sni launcher="${CFG_DIR}/run-anytls.sh"
    q_pass="$(sh_quote "${pass}")"
    q_sni="$(sh_quote "${sni}")"
    if [[ "${is_srv}" -eq 1 ]]; then
        cat > "${launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/anytls-server" -l "0.0.0.0:${TUNNEL_PORT}" -p ${q_pass} --sni ${q_sni}
EOF
        fw_open_port "${TUNNEL_PORT}" "tcp"
    else
        local peer_hp q_peer
        peer_hp="$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
        q_peer="$(sh_quote "${peer_hp}")"
        cat > "${launcher}" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/anytls-client" --server ${q_peer} --password ${q_pass} --sni ${q_sni} --insecure -l "socks5://127.0.0.1:${LOCAL_SOCKS_PORT}"
EOF
    fi
    chmod 700 "${launcher}"
    write_unit "nexustunnel-anytls" "NexusTunnel AnyTLS (${MODE})" "${launcher}"
    setup_socks_bridge_for_core "AnyTLS" "${pass}"
}

setup_sudoku() {
    ensure_sudoku
    local ascii_mode hmask_mode key_val
    printf "\n%sSudoku Entropy Profile:%s\n  1) prefer_entropy (low entropy)\n  2) prefer_ascii   (printable ASCII-like)\n" "${C_BOLD}" "${C_RESET}"
    if [[ "$(prompt_choice "Select profile" 1 2 1)" == "2" ]]; then
        ascii_mode="prefer_ascii"
    else
        ascii_mode="prefer_entropy"
    fi
    printf "\nhttpmask mode:\n  1) auto\n  2) ws\n  3) stream\n  4) poll\n"
    case "$(prompt_choice "Select mode" 1 4 1)" in
        1) hmask_mode="auto" ;;
        2) hmask_mode="ws" ;;
        3) hmask_mode="stream" ;;
        4) hmask_mode="poll" ;;
    esac
    save_state_kv "SUB_PROTO" "sudoku/${ascii_mode}/${hmask_mode}"

    local is_srv=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "iran" ]]; then is_srv=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "kharej" ]]; then is_srv=1; fi

    if [[ "${is_srv}" -eq 1 ]]; then
        local keyout="" pub_key="" priv_key=""
        key_val="$(prompt_default "Server Master Public Key (leave empty to run -keygen)" "")"
        if [[ -z "${key_val}" ]]; then
            keyout="$("${BIN_DIR}/sudoku" -keygen 2>&1 || true)"
            printf "\n%s--- Generated Sudoku Keypair (save the Private Key for the peer!) ---%s\n%s\n" \
                "${C_YELLOW}" "${C_RESET}" "${keyout}"
            line_sep
            pub_key="$(printf "%s\n" "${keyout}" | awk -F':' 'tolower($0) ~ /master|public/ {gsub(/^[ \t]+|[ \t]+$/,"",$2); if(length($2)>8){print $2; exit}}')"
            priv_key="$(printf "%s\n" "${keyout}" | awk -F':' 'tolower($0) ~ /available|private/ {gsub(/^[ \t]+|[ \t]+$/,"",$2); if(length($2)>8){print $2; exit}}')"
            key_val="${pub_key}"
            [[ -n "${key_val}" ]] || key_val="$(prompt_default "Paste Master Public Key from output above" "")"
            save_state_kv "CLIENT_PRIVATE_KEY" "${priv_key}"
        fi
        save_state_kv "SECRET" "${key_val}"
        python3 - "${CFG_DIR}/sudoku.json" "${TUNNEL_PORT}" "${key_val}" "${ascii_mode}" "${hmask_mode}" <<'PY'
import sys, json
path, port, key, ascii_mode, hmask_mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
cfg = {
    "mode": "server",
    "local_port": port,
    "fallback_address": "127.0.0.1:80",
    "key": key,
    "aead": "chacha20-poly1305",
    "suspicious_action": "fallback",
    "padding_min": 5,
    "padding_max": 15,
    "ascii": ascii_mode,
    "enable_pure_downlink": True,
    "multiplex": "off",
    "httpmask": {
        "disable": False,
        "mode": hmask_mode
    }
}
with open(path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
PY
        fw_open_port "${TUNNEL_PORT}" "tcp"
    else
        key_val="$(prompt_default "Available Private Key (generated on the server)" "")"
        [[ -n "${key_val}" ]] || die "Private key is required."
        save_state_kv "SECRET" "${key_val}"
        local peer_hp
        peer_hp="$(format_host_port "${PEER_IP}" "${TUNNEL_PORT}")"
        python3 - "${CFG_DIR}/sudoku.json" "${LOCAL_SOCKS_PORT}" "${peer_hp}" "${key_val}" "${ascii_mode}" "${hmask_mode}" <<'PY'
import sys, json
path, lport, addr, key, ascii_mode, hmask_mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
cfg = {
    "mode": "client",
    "local_port": lport,
    "server_address": addr,
    "key": key,
    "aead": "chacha20-poly1305",
    "padding_min": 5,
    "padding_max": 15,
    "ascii": ascii_mode,
    "enable_pure_downlink": True,
    "multiplex": "off",
    "httpmask": {
        "disable": False,
        "mode": hmask_mode
    },
    "rule_urls": ["global"]
}
with open(path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
PY
    fi
    chmod 600 "${CFG_DIR}/sudoku.json"
    write_unit "nexustunnel-sudoku" "NexusTunnel Sudoku (${ascii_mode}/${hmask_mode})" "${BIN_DIR}/sudoku -c ${CFG_DIR}/sudoku.json"
    setup_socks_bridge_for_core "Sudoku" ""
}

# ------------------------------------------------------------------------------
# Install Wizard
# ------------------------------------------------------------------------------
cmd_install() {
    require_root
    require_linux
    detect_arch
    ensure_dirs
    install_base_deps
    install_self_cli

    if [[ -f "${STATE_FILE}" ]]; then
        warn "An existing installation was detected on this server."
        local rep
        rep="$(prompt_default "Remove the previous configuration and start a fresh install? [y/N]" "n")"
        if [[ "${rep}" =~ ^[Yy]$ ]]; then
            do_uninstall_silent "reinstall"
            ensure_dirs
        else
            info "Installation cancelled."
            return 0
        fi
    fi

    TMP_DIR="$(mktemp -d)"

    printf "\n%s[1/4] Select this server's role:%s\n" "${C_BOLD}" "${C_RESET}"
    printf "  1) Iran Server (receives user traffic on forwarded ports)\n"
    printf "  2) Foreign Server / Client (Kharej — destination for services)\n"
    if [[ "$(prompt_choice "Select role" 1 2 1)" == "1" ]]; then
        ROLE="iran"
    else
        ROLE="kharej"
    fi

    printf "\n%s[2/4] Select tunnel direction:%s\n" "${C_BOLD}" "${C_RESET}"
    printf "  1) Reverse (foreign connects outbound to Iran; Iran listens on tunnel port)\n"
    printf "  2) Direct  (Iran connects outbound to foreign; foreign listens on tunnel port)\n"
    if [[ "$(prompt_choice "Select direction" 1 2 1)" == "1" ]]; then
        MODE="reverse"
    else
        MODE="direct"
    fi

    printf "\n%s[3/4] Select tunnel core / protocol:%s\n" "${C_BOLD}" "${C_RESET}"
    printf "  %s— Group 1: Modern Reverse & Direct Tunnels —%s\n" "${C_MAGENTA}" "${C_RESET}"
    printf "   1) NodePass       (Go   — Connection Pool: TCP/QUIC/WS/H2 + TLS)\n"
    printf "   2) Nowhere        (Rust — NW3 over TLS 1.3/QUIC + Morph + Pin)\n"
    printf "   3) Hawse          (Rust — Reverse TCP/UDP over QUIC + Ed25519)\n"
    printf "   4) GOST v3        (Go   — rtcp/rudp + relay over tls/quic/wss/grpc/kcp/h2/h3)\n"
    printf "  %s— Group 2: Maximum Raw Speed TCP/UDP Relay —%s\n" "${C_MAGENTA}" "${C_RESET}"
    printf "   5) Realm          (Rust — Zero-copy splice + MPTCP + Plain/TLS/WS/WSS)\n"
    printf "   6) Mimic (eBPF)   (C/BPF — Kernel UDP->pseudo-TCP, kernel >= 6.1)\n"
    printf "  %s— Group 3: Modern Anti-DPI Protocols —%s\n" "${C_MAGENTA}" "${C_RESET}"
    printf "   7) MASQUE-tunnel  (Rust — RFC 9484 CONNECT-IP HTTP/3 QUIC Datagram)\n"
    printf "   8) TrustTunnel    (C++  — Open-source VPN over H1/H2/H3 QUIC)\n"
    printf "   9) ShadowQUIC     (Rust — 0-RTT QUIC + JLS camouflage, no ACME)\n"
    printf "  10) AnyTLS         (Rust — anti TLS-in-TLS fingerprinting)\n"
    printf "  11) Sudoku         (Go   — low-entropy ASCII/Sudoku + UoT + httpmask)\n"

    case "$(prompt_choice "Select core (1-11)" 1 11 1)" in
        1)  CORE="nodepass" ;;
        2)  CORE="nowhere" ;;
        3)  CORE="hawse" ;;
        4)  CORE="gost" ;;
        5)  CORE="realm" ;;
        6)  CORE="mimic" ;;
        7)  CORE="masque" ;;
        8)  CORE="trusttunnel" ;;
        9)  CORE="shadowquic" ;;
        10) CORE="anytls" ;;
        11) CORE="sudoku" ;;
    esac

    printf "\n%s[4/4] Network & Port Forwarding Settings:%s\n" "${C_BOLD}" "${C_RESET}"
    local need_peer=0
    if [[ "${MODE}" == "reverse" && "${ROLE}" == "kharej" ]]; then need_peer=1; fi
    if [[ "${MODE}" == "direct"  && "${ROLE}" == "iran" ]];   then need_peer=1; fi
    if [[ "${CORE}" == "mimic" ]]; then need_peer=1; fi

    PEER_IP=""
    if [[ "${need_peer}" -eq 1 ]]; then
        local peer_label="Foreign server"
        [[ "${ROLE}" == "kharej" ]] && peer_label="Iran server"
        while true; do
            PEER_IP="$(prompt_default "${peer_label} IP or domain" "")"
            PEER_IP="$(strip_brackets "${PEER_IP}")"
            if is_valid_host "${PEER_IP}"; then break; fi
            warn "Invalid IP address or hostname."
        done
    fi

    local default_tport="8443"
    case "${CORE}" in
        masque|trusttunnel|shadowquic|anytls|sudoku) default_tport="443" ;;
        nodepass) default_tport="10101" ;;
    esac
    while true; do
        TUNNEL_PORT="$(prompt_default "Tunnel port (for peer-to-peer connection)" "${default_tport}")"
        if is_valid_port "${TUNNEL_PORT}"; then break; fi
        warn "Port must be between 1 and 65535."
    done

    local raw_ports
    while true; do
        raw_ports="$(prompt_default "Forwarded ports (comma-separated, e.g. 80,443,2053 or range 2000-2003)" "443,8443")"
        if PORTS_CSV="$(parse_ports_csv "${raw_ports}")"; then
            if [[ ",${PORTS_CSV}," == *",${TUNNEL_PORT},"* && "${CORE}" != "mimic" ]]; then
                warn "Tunnel port (${TUNNEL_PORT}) conflicts with a forwarded port. Please choose a different port."
                continue
            fi
            break
        fi
        warn "Invalid port list format."
    done

    printf "\nProtocol for forwarded ports:\n"
    printf "  1) TCP + UDP (both - recommended)\n"
    printf "  2) TCP only\n"
    printf "  3) UDP only\n"
    case "$(prompt_choice "Select protocol" 1 3 1)" in
        1) PROTO="both" ;;
        2) PROTO="tcp" ;;
        3) PROTO="udp" ;;
    esac

    # The real backend service is always local to the kharej (foreign) node in
    # this script's topology, so this is not something the admin needs to be
    # asked about on every install; it only matters when the service actually
    # listens elsewhere on the kharej side, which can still be edited by hand
    # afterwards in ${STATE_FILE} (TARGET_IP=...) followed by 'nexustunnel restart'.
    TARGET_IP="127.0.0.1"

    # Save base state before core setup
    : > "${STATE_FILE}"
    chmod 600 "${STATE_FILE}"
    save_state_kv "CORE" "${CORE}"
    save_state_kv "ROLE" "${ROLE}"
    save_state_kv "MODE" "${MODE}"
    save_state_kv "PEER_IP" "${PEER_IP}"
    save_state_kv "TUNNEL_PORT" "${TUNNEL_PORT}"
    save_state_kv "PORTS_CSV" "${PORTS_CSV}"
    save_state_kv "PROTO" "${PROTO}"
    save_state_kv "TARGET_IP" "${TARGET_IP}"
    save_state_kv "INSTALLED_AT" "$(date -u '+%Y-%m-%d %H:%M:%S UTC')"

    case "${CORE}" in
        nodepass)    setup_nodepass ;;
        nowhere)     setup_nowhere ;;
        hawse)       setup_hawse ;;
        gost)        setup_gost ;;
        realm)       setup_realm ;;
        mimic)       setup_mimic ;;
        masque)      setup_masque ;;
        trusttunnel) setup_trusttunnel ;;
        shadowquic)  setup_shadowquic ;;
        anytls)      setup_anytls ;;
        sudoku)      setup_sudoku ;;
    esac

    enable_and_start_all_units
    sleep 1
    printf "\n"
    ok "Tunnel setup complete (${CORE} | ${MODE} | ${ROLE})!"
    cmd_info
    printf "\n%sTip:%s Check live status anytime with: %snexustunnel status%s\n" \
        "${C_CYAN}" "${C_RESET}" "${C_BOLD}" "${C_RESET}"
}

# ------------------------------------------------------------------------------
# Info / Status / Restart / Optimize / Uninstall
# ------------------------------------------------------------------------------
cmd_info() {
    require_root
    if ! load_state; then
        warn "No tunnel is currently installed."
        return 0
    fi
    printf "\n"
    line_sep
    printf "%sCurrent Tunnel Configuration (match these values on the peer):%s\n" "${C_BOLD}" "${C_RESET}"
    printf "  Core:               %s%s%s\n" "${C_GREEN}" "${CORE:-}" "${C_RESET}"
    [[ -n "${SUB_PROTO:-}" ]] && printf "  Transport / Layer:  %s\n" "${SUB_PROTO}"
    printf "  Server Role:        %s\n" "${ROLE:-}"
    printf "  Direction Mode:     %s\n" "${MODE:-}"
    [[ -n "${PEER_IP:-}" ]] && printf "  Peer Address:       %s\n" "${PEER_IP}"
    printf "  Tunnel Port:        %s\n" "${TUNNEL_PORT:-}"
    printf "  Forwarded Ports:    %s (%s)\n" "${PORTS_CSV:-}" "${PROTO:-}"
    printf "  Foreign Target IP:  %s\n" "${TARGET_IP:-}"
    [[ -n "${AUTH_USER:-}" ]] && printf "  Username:           %s\n" "${AUTH_USER}"
    [[ -n "${SECRET:-}" ]] && printf "  Key / Token / Pass: %s%s%s\n" "${C_YELLOW}" "${SECRET}" "${C_RESET}"
    [[ -n "${CLIENT_PRIVATE_KEY:-}" ]] && printf "  Client Private Key: %s%s%s\n" "${C_YELLOW}" "${CLIENT_PRIVATE_KEY}" "${C_RESET}"
    [[ -n "${REV_BRIDGE_PASS:-}" ]] && printf "  Rev Bridge Pass:    %s%s%s\n" "${C_YELLOW}" "${REV_BRIDGE_PASS}" "${C_RESET}"
    [[ -n "${SNI:-}" ]] && printf "  SNI / Hostname:     %s\n" "${SNI}"
    [[ -n "${CERT_PIN:-}" ]] && printf "  SHA-256 Pin:        %s%s%s\n" "${C_YELLOW}" "${CERT_PIN}" "${C_RESET}"
    [[ -n "${PUBLIC_KEY:-}" ]] && printf "  Ed25519 Public Key: %s%s%s\n" "${C_YELLOW}" "${PUBLIC_KEY}" "${C_RESET}"
    [[ -n "${MIMIC_IFACE:-}" ]] && printf "  Mimic Interface:    %s\n" "${MIMIC_IFACE}"
    [[ -n "${NOTES:-}" ]] && printf "  Notes:              %s%s%s\n" "${C_CYAN}" "${NOTES}" "${C_RESET}"
    line_sep
}

cmd_status() {
    require_root
    if ! load_state; then
        warn "No tunnel is currently installed on this server."
        return 0
    fi
    cmd_info

    printf "\n%sSystemd Service Status:%s\n" "${C_BOLD}" "${C_RESET}"
    local all_units=() unit_arr=()
    local u
    if [[ -n "${UNITS:-}" ]]; then
        IFS=' ' read -r -a unit_arr <<< "${UNITS}"
    fi
    for u in "${unit_arr[@]}"; do
        [[ -n "${u}" ]] && all_units+=("${u}.service")
    done
    [[ -n "${MIMIC_IFACE:-}" ]] && all_units+=("mimic@${MIMIC_IFACE}.service")

    if [[ "${#all_units[@]}" -eq 0 ]]; then
        info "No systemd services registered (expected on the foreign host in Realm plain Direct mode)."
    else
        for u in "${all_units[@]}"; do
            local st pid mem
            # systemctl is-active prints the real state (active/activating/
            # failed/inactive/...) to stdout regardless of its exit code; it
            # only exits 0 for "active". Capturing the exit code instead of
            # the text (as "|| echo inactive" did) collapsed every other
            # state — including a crashed ("failed") unit — into a generic
            # "inactive", hiding the fact that the tunnel had actually crashed.
            st="$(systemctl is-active "${u}" 2>/dev/null)"
            [[ -n "${st}" ]] || st="unknown"
            pid="$(systemctl show -p MainPID --value "${u}" 2>/dev/null || echo "0")"
            mem="$(systemctl show -p MemoryCurrent --value "${u}" 2>/dev/null || echo "")"
            local color="${C_RED}"
            case "${st}" in
                active) color="${C_GREEN}" ;;
                activating|reloading) color="${C_YELLOW}" ;;
                failed) color="${C_RED}${C_BOLD}" ;;
            esac
            local mem_str=""
            if [[ "${mem}" =~ ^[0-9]+$ && "${mem}" -gt 0 ]]; then
                mem_str=" | RAM: $(( mem / 1024 / 1024 )) MB"
            fi
            printf "  - %-36s %s%s%s (PID: %s%s)\n" "${u}" "${color}" "${st}" "${C_RESET}" "${pid}" "${mem_str}"
            [[ "${st}" == "failed" ]] && warn "    ${u} has crashed — see its log tail below, or run: journalctl -u ${u} -n 50 --no-pager"
        done
    fi

    if [[ "${CORE:-}" == "masque" ]]; then
        printf "\n%sTUN Interface Status:%s\n" "${C_BOLD}" "${C_RESET}"
        ip -4 addr show | grep -A 2 -E 'tun|masque' || warn "MASQUE TUN interface is not up yet."
    fi

    printf "\n%sListening Sockets (Matching Ports):%s\n" "${C_BOLD}" "${C_RESET}"
    local port_re=":(${TUNNEL_PORT:-0}|${LOCAL_SOCKS_PORT}|${LOCAL_REV_PORT}"
    local p
    IFS=',' read -r -a plist <<< "${PORTS_CSV:-}"
    for p in "${plist[@]}"; do
        [[ -n "${p}" ]] && port_re="${port_re}|${p}"
    done
    port_re="${port_re})\b"
    ss -tulnp 2>/dev/null | grep -E "${port_re}" || warn "No listening sockets found on configured ports yet."

    if [[ -n "${PEER_IP:-}" && -n "${TUNNEL_PORT:-}" ]]; then
        printf "\n%sQuick TCP Connectivity Probe (%s:%s):%s\n" "${C_BOLD}" "${PEER_IP}" "${TUNNEL_PORT}" "${C_RESET}"
        if timeout 3 bash -c "</dev/tcp/$(strip_brackets "${PEER_IP}")/${TUNNEL_PORT}" 2>/dev/null; then
            ok "TCP port ${PEER_IP}:${TUNNEL_PORT} is reachable."
        else
            warn "TCP probe to ${PEER_IP}:${TUNNEL_PORT} did not respond (normal if UDP/QUIC-only or blocked by firewall)."
        fi
    fi

    if [[ "${#all_units[@]}" -gt 0 ]]; then
        printf "\n%sRecent Service Logs:%s\n" "${C_BOLD}" "${C_RESET}"
        for u in "${all_units[@]}"; do
            printf "%s--- %s ---%s\n" "${C_DIM}" "${u}" "${C_RESET}"
            journalctl -u "${u}" -n 8 --no-pager 2>/dev/null || true
        done
    fi
}

cmd_restart() {
    require_root
    if ! load_state; then
        warn "No tunnel is currently installed."
        return 0
    fi
    local u unit_arr=()
    if [[ -n "${UNITS:-}" ]]; then
        IFS=' ' read -r -a unit_arr <<< "${UNITS}"
    fi
    for u in "${unit_arr[@]}"; do
        [[ -n "${u}" ]] || continue
        info "Restarting ${u}.service ..."
        systemctl restart "${u}.service" || warn "Failed to restart ${u}.service"
    done
    if [[ -n "${MIMIC_IFACE:-}" ]]; then
        systemctl restart "mimic@${MIMIC_IFACE}.service" || true
    fi
    ok "All tunnel services restarted."
}

cmd_optimize_network() {
    require_root
    info "Applying BBR and TCP/UDP buffer tuning..."
    cat > /etc/sysctl.d/99-nexustunnel.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.netdev_max_backlog = 16384
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-nexustunnel.conf >/dev/null 2>&1 || true
    ok "Network optimization applied (current congestion control: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown))."
}

do_uninstall_silent() {
    local mode="${1:-full}" # full | reinstall
    local mimic_iface="" mimic_by_us="0"
    if [[ -f "${STATE_FILE}" ]]; then
        # shellcheck disable=SC1090
        mimic_iface="$(source "${STATE_FILE}"; printf "%s" "${MIMIC_IFACE:-}")"
        # shellcheck disable=SC1090
        mimic_by_us="$(source "${STATE_FILE}"; printf "%s" "${MIMIC_INSTALLED_BY_US:-0}")"
    fi

    info "Stopping and removing all NexusTunnel services..."
    local svc
    while IFS= read -r svc; do
        [[ -n "${svc}" ]] || continue
        systemctl stop "${svc}" >/dev/null 2>&1 || true
        systemctl disable "${svc}" >/dev/null 2>&1 || true
        rm -f "${SYSTEMD_DIR}/${svc}"
    done < <(find "${SYSTEMD_DIR}" -maxdepth 1 -name 'nexustunnel-*.service' -printf '%f\n' 2>/dev/null || true)

    if [[ -n "${mimic_iface}" ]]; then
        info "Stopping and removing Mimic config on ${mimic_iface}..."
        systemctl stop "mimic@${mimic_iface}.service" >/dev/null 2>&1 || true
        systemctl disable "mimic@${mimic_iface}.service" >/dev/null 2>&1 || true
        rm -f "/etc/mimic/${mimic_iface}.conf"
        if [[ "${mode}" == "full" ]]; then
            modprobe -r mimic >/dev/null 2>&1 || true
            if [[ "${mimic_by_us}" == "1" ]] && command -v apt-get >/dev/null 2>&1; then
                DEBIAN_FRONTEND=noninteractive apt-get purge -y mimic mimic-dkms >/dev/null 2>&1 || true
            fi
        fi
    fi

    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed >/dev/null 2>&1 || true

    info "Removing firewall rules added by NexusTunnel..."
    fw_cleanup

    if [[ "${mode}" == "reinstall" ]]; then
        info "Clearing previous configs (keeping downloaded binaries)..."
        rm -rf "${CONF_DIR}"
        ok "Previous installation cleared. Proceeding with new setup..."
    else
        info "Removing files, binaries, and configs..."
        rm -rf "${INSTALL_DIR}" "${CONF_DIR}"
        rm -f /etc/sysctl.d/99-nexustunnel.conf
        rm -f "${SELF_BIN}"
        ok "Uninstall complete. All NexusTunnel services, binaries, and configs have been removed."
    fi
}

cmd_uninstall() {
    require_root
    local auto_yes="${1:-}"
    if [[ "${auto_yes}" != "--yes" && "${auto_yes}" != "-y" ]]; then
        printf "\n%sWARNING:%s This will permanently remove:\n" "${C_RED}" "${C_RESET}"
        printf "  - All nexustunnel-*.service units (and mimic@iface if installed by this script)\n"
        printf "  - Directories %s and %s\n" "${INSTALL_DIR}" "${CONF_DIR}"
        printf "  - Command %s, sysctl tuning file, and script-added UFW rules\n\n" "${SELF_BIN}"
        local confirm
        read -r -p "Are you sure you want to completely uninstall NexusTunnel? (y to confirm) [y/N]: " confirm
        if [[ ! "${confirm}" =~ ^[Yy]$ ]]; then
            info "Uninstall cancelled."
            return 0
        fi
    fi
    do_uninstall_silent
}

# ------------------------------------------------------------------------------
# Interactive Menu & CLI Dispatch
# ------------------------------------------------------------------------------
main_menu() {
    while true; do
        banner
        if [[ -f "${STATE_FILE}" ]]; then
            # shellcheck disable=SC1090
            local c m r p
            c="$(source "${STATE_FILE}"; printf "%s" "${CORE:-}")"
            m="$(source "${STATE_FILE}"; printf "%s" "${MODE:-}")"
            r="$(source "${STATE_FILE}"; printf "%s" "${ROLE:-}")"
            p="$(source "${STATE_FILE}"; printf "%s" "${PORTS_CSV:-}")"
            printf "  Current: %s%s%s | Mode: %s | Role: %s | Ports: %s\n" \
                "${C_GREEN}" "${c}" "${C_RESET}" "${m}" "${r}" "${p}"
        else
            printf "  Current: %sNo tunnel installed%s\n" "${C_DIM}" "${C_RESET}"
        fi
        line_sep
        printf "  1) Install & Configure Tunnel (core, protocol, direct/reverse, ports)\n"
        printf "  2) Tunnel Status (services, ports, connectivity probe, logs)\n"
        printf "  3) Show Current Tunnel Config & Peer Keys\n"
        printf "  4) Restart Tunnel Services\n"
        printf "  5) Uninstall Tunnel Completely (confirm with y)\n"
        printf "  6) Optimize Network (BBR + larger TCP/UDP buffers)\n"
        printf "  0) Exit\n"
        line_sep
        local choice
        choice="$(prompt_choice "Select option" 0 6 1)"
        case "${choice}" in
            1) cmd_install ;;
            2) cmd_status ;;
            3) cmd_info ;;
            4) cmd_restart ;;
            5) cmd_uninstall ;;
            6) cmd_optimize_network ;;
            0) printf "Bye.\n"; exit 0 ;;
        esac
        read -r -p $'\nPress Enter to return to the menu...' _
    done
}

case "${1:-}" in
    status)    cmd_status ;;
    info)      cmd_info ;;
    restart)   cmd_restart ;;
    uninstall) cmd_uninstall "${2:-}" ;;
    install)   cmd_install ;;
    optimize)  cmd_optimize_network ;;
    version|-v|--version) echo "NexusTunnel v${SCRIPT_VERSION}" ;;
    "")        require_root; require_linux; main_menu ;;
    *)
        echo "Usage: $0 [install|status|info|restart|uninstall [--yes]|optimize|version]"
        exit 1
        ;;
esac
