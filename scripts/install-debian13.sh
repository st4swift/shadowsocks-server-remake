#!/usr/bin/env bash
set -euo pipefail

# One-click installer & in-place upgrader for ss2022-server on Debian 13 (Trixie)
# Supports single-port & multi-port setup, --upgrade (preserves /etc/ss2022/server.json),
# dedicated ss2022 user, IPv4/IPv6 auto-detect, port conflict checks, hardened build
# (PIE + Full RELRO + Stack Canary + FORTIFY_SOURCE=3), BBR + 16 MiB sysctl tuning,
# hardened systemd units, and ufw/nftables rules.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

SS_USER="ss2022"
PORTS_ARG=""
METHOD="2022-blake3-aes-256-gcm"
PUBLIC_HOST=""
APPLY_BBR=1
APPLY_FW=1
FORCE_CFG=0
UPGRADE_ONLY=0
NON_INTERACTIVE=0
UNINSTALL=0
PURGE=0

usage() {
    cat <<EOF
ss2022-server Debian 13 One-Click Installer

Usage:
  sudo bash scripts/install-debian13.sh [options]

Options:
  --ports <p1,p2,...>   Comma-separated ports (e.g. 8388 or 8388,8443,9000)
  --method <cipher>     2022-blake3-aes-256-gcm (default) | 2022-blake3-aes-128-gcm | 2022-blake3-chacha20-poly1305
  --host <ip/domain>    Public IPv4, IPv6, or domain for ss:// URI output
  --upgrade             Rebuild, test, back up old binary, and restart while preserving /etc/ss2022/server.json
  --force               Overwrite existing /etc/ss2022/server.json (backs up old file)
  --no-bbr              Skip sysctl BBR & 16 MiB socket buffer tuning
  --no-firewall         Skip automatic ufw/nftables port rules
  -y, --yes             Non-interactive mode (use defaults if --ports omitted)
  --uninstall           Stop service and remove binary + systemd units
  --purge               With --uninstall, also remove /etc/ss2022 and sysctl config
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ports)        PORTS_ARG="${2:-}"; shift 2 ;;
        --method)       METHOD="${2:-}"; shift 2 ;;
        --host)         PUBLIC_HOST="${2:-}"; shift 2 ;;
        --upgrade)      UPGRADE_ONLY=1; shift ;;
        --force)        FORCE_CFG=1; shift ;;
        --no-bbr)       APPLY_BBR=0; shift ;;
        --no-firewall)  APPLY_FW=0; shift ;;
        -y|--yes)       NON_INTERACTIVE=1; shift ;;
        --uninstall)    UNINSTALL=1; shift ;;
        --purge)        PURGE=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *)              echo "[ERROR] Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Please run as root: sudo bash $0 $*" >&2
    exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
    echo "[1/3] Stopping and disabling ss2022-server service..."
    systemctl stop ss2022-server 2>/dev/null || true
    systemctl disable ss2022-server 2>/dev/null || true
    rm -f /etc/systemd/system/ss2022-server.service /etc/systemd/system/ss2022-server@.service
    systemctl daemon-reload 2>/dev/null || true

    echo "[2/3] Removing binary /usr/local/bin/ss2022-server..."
    rm -f /usr/local/bin/ss2022-server /usr/local/bin/ss2022-server.bak

    if [[ "$PURGE" -eq 1 ]]; then
        echo "[3/3] Purging /etc/ss2022 and /etc/sysctl.d/99-ss2022-bbr.conf..."
        rm -rf /etc/ss2022 /etc/sysctl.d/99-ss2022-bbr.conf
    else
        echo "[3/3] Kept /etc/ss2022/server.json (pass --purge to remove config)."
    fi
    echo "[DONE] ss2022-server uninstalled."
    exit 0
fi

case "$METHOD" in
    2022-blake3-aes-256-gcm|2022-blake3-aes-128-gcm|2022-blake3-chacha20-poly1305) ;;
    *) echo "[ERROR] Unsupported cipher: $METHOD" >&2; exit 1 ;;
esac

CFG_PATH="/etc/ss2022/server.json"
PORTS=()

if [[ "$UPGRADE_ONLY" -eq 1 ]]; then
    if [[ ! -f "$CFG_PATH" ]]; then
        echo "[ERROR] --upgrade requested, but $CFG_PATH does not exist." >&2
        exit 1
    fi
    FORCE_CFG=0
    APPLY_FW=0
    echo "[INFO] Upgrade mode: existing $CFG_PATH will be preserved untouched."
elif [[ -f "$CFG_PATH" && "$FORCE_CFG" -eq 0 && -z "$PORTS_ARG" ]]; then
    echo "[INFO] Existing $CFG_PATH detected; keeping current ports/keys (pass --force to regenerate)."
else
    if [[ -z "$PORTS_ARG" ]]; then
        if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
            PORTS_ARG="8388"
        else
            read -r -p "Enter port(s) to listen on (comma-separated, e.g. 8388 or 8388,8443,9000) [8388]: " PORTS_ARG
            PORTS_ARG="${PORTS_ARG:-8388}"
        fi
    fi

    # Parse, validate, and deduplicate port list
    IFS=',' read -r -a RAW_PORTS <<< "$PORTS_ARG"
    declare -A SEEN_PORTS=()
    for p in "${RAW_PORTS[@]}"; do
        p="$(echo "$p" | tr -d '[:space:]')"
        [[ -z "$p" ]] && continue
        if ! [[ "$p" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
            echo "[ERROR] Invalid port: '$p' (must be 1..65535)" >&2
            exit 1
        fi
        if [[ -n "${SEEN_PORTS[$p]:-}" ]]; then
            echo "[ERROR] Duplicate port specified: '$p'" >&2
            exit 1
        fi
        SEEN_PORTS[$p]=1
        PORTS+=("$p")
        if (( p == 123 )); then
            echo "[INFO] Note: UDP/123 is the standard NTP port and may be rate-limited by some ISPs." >&2
        fi
    done
    if [[ "${#PORTS[@]}" -eq 0 ]]; then
        echo "[ERROR] No valid ports specified." >&2
        exit 1
    fi
fi

echo "=== [1/6] Installing Debian 13 build & runtime dependencies ==="
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    build-essential pkg-config libssl-dev libsodium-dev libjson-c-dev iproute2 curl ca-certificates

# Check for port conflicts before compiling/starting
if command -v ss >/dev/null 2>&1 && [[ "${#PORTS[@]}" -gt 0 ]]; then
    for p in "${PORTS[@]}"; do
        if ss -tulnp | grep -Ev 'ss2022-server' | grep -Eq "[:.]${p}[[:space:]]"; then
            echo "[WARN] Port ${p} is currently in use by another process:" >&2
            ss -tulnp | grep -Ev 'ss2022-server' | grep -E "[:.]${p}[[:space:]]" >&2
            echo "       Stop or reconfigure the conflicting service if ss2022-server fails to bind." >&2
        fi
    done
fi

echo "=== [2/6] Compiling (hardened -O3) & testing ss2022-server ==="
cd "$ROOT_DIR"
make clean && make all
make test
if [[ -x /usr/local/bin/ss2022-server ]]; then
    cp -a /usr/local/bin/ss2022-server /usr/local/bin/ss2022-server.bak
    echo "[INFO] Backed up previous binary to /usr/local/bin/ss2022-server.bak"
fi
make install

echo "=== [3/6] Creating system user '${SS_USER}' & configuring ${CFG_PATH} ==="
if ! id -u "${SS_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SS_USER}"
fi

if [[ -f /proc/net/if_inet6 ]]; then
    HAS_IPV6=true
    LISTEN_ADDR="::"
    echo "[INFO] Kernel IPv6 detected -> dual-stack listen on :: (IPv4 + IPv6)."
else
    HAS_IPV6=false
    LISTEN_ADDR="0.0.0.0"
    echo "[WARN] Kernel IPv6 not enabled -> falling back to IPv4-only listen on 0.0.0.0." >&2
fi

install -d -m 0750 -o root -g "${SS_USER}" /etc/ss2022

if [[ -f "$CFG_PATH" && "$FORCE_CFG" -eq 0 ]]; then
    chown root:"${SS_USER}" "$CFG_PATH"
    chmod 0640 "$CFG_PATH"
    echo "[INFO] Preserved existing $CFG_PATH (root:${SS_USER}, mode 0640)."
else
    if [[ -f "$CFG_PATH" ]]; then
        BACKUP="${CFG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
        cp "$CFG_PATH" "$BACKUP"
        echo "[INFO] Backed up existing config to $BACKUP"
    fi

    if [[ "${#PORTS[@]}" -eq 1 ]]; then
        KEY="$(/usr/local/bin/ss2022-server keygen "$METHOD")"
        cat > "$CFG_PATH" <<EOF
{
  "listen": "${LISTEN_ADDR}",
  "port": ${PORTS[0]},
  "ipv6_only": false,
  "method": "${METHOD}",
  "password": "${KEY}",
  "enable_tcp": true,
  "enable_udp": true,
  "prefer_ipv4": true,
  "ipv4_only": false,
  "block_private": true,
  "tcp_fast_open": true,
  "tcp_timeout": 300,
  "udp_timeout": 300,
  "udp_buf_size": 4194304
}
EOF
    else
        {
            cat <<EOF
{
  "listen": "${LISTEN_ADDR}",
  "ipv6_only": false,
  "method": "${METHOD}",
  "enable_tcp": true,
  "enable_udp": true,
  "prefer_ipv4": true,
  "ipv4_only": false,
  "block_private": true,
  "tcp_fast_open": true,
  "tcp_timeout": 300,
  "udp_timeout": 300,
  "udp_buf_size": 4194304,
  "servers": [
EOF
            total="${#PORTS[@]}"
            for idx in "${!PORTS[@]}"; do
                p="${PORTS[$idx]}"
                k="$(/usr/local/bin/ss2022-server keygen "$METHOD")"
                comma=","
                if (( idx == total - 1 )); then
                    comma=""
                fi
                printf '    { "tag": "ss2022-%s", "port": %s, "password": "%s" }%s\n' "$p" "$p" "$k" "$comma"
            done
            cat <<EOF
  ]
}
EOF
        } > "$CFG_PATH"
    fi
    chown root:"${SS_USER}" "$CFG_PATH"
    chmod 0640 "$CFG_PATH"
    echo "[OK] Wrote $CFG_PATH (${#PORTS[@]} port(s): ${PORTS[*]})"
fi

if [[ "$APPLY_BBR" -eq 1 ]]; then
    echo "=== [4/6] Loading BBR & applying 16 MiB dual-stack sysctl tuning ==="
    modprobe tcp_bbr 2>/dev/null || true
    SYSCTL_DEST="/etc/sysctl.d/99-ss2022-bbr.conf"
    install -m 0644 "$ROOT_DIR/deploy/sysctl-bbr.conf" "$SYSCTL_DEST"
    if [[ "$HAS_IPV6" == "true" ]] && ! grep -q '^net\.ipv6\.bindv6only' "$SYSCTL_DEST"; then
        echo "net.ipv6.bindv6only = 0" >> "$SYSCTL_DEST"
    fi
    sysctl -p "$SYSCTL_DEST" >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1 || true
    if systemctl is-active --quiet tuned 2>/dev/null; then
        echo "[INFO] tuned.service is active; verify it does not override /etc/sysctl.d/99-ss2022-bbr.conf."
    fi
else
    echo "=== [4/6] Skipping BBR sysctl tuning (--no-bbr) ==="
fi

echo "=== [5/6] Installing & starting hardened systemd service ==="
install -m 0644 "$ROOT_DIR/deploy/ss2022-server.service" /etc/systemd/system/ss2022-server.service
install -m 0644 "$ROOT_DIR/deploy/ss2022-server@.service" /etc/systemd/system/ss2022-server@.service
systemctl daemon-reload
systemctl enable ss2022-server
systemctl restart ss2022-server

if [[ "$APPLY_FW" -eq 1 && "${#PORTS[@]}" -gt 0 ]]; then
    echo "=== [6/6] Configuring firewall (TCP + UDP) ==="
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
        for p in "${PORTS[@]}"; do
            ufw allow "${p}/tcp" >/dev/null
            ufw allow "${p}/udp" >/dev/null
        done
        echo "[OK] Opened TCP/UDP ports in ufw: ${PORTS[*]}"
    elif command -v nft >/dev/null 2>&1 && nft list table inet filter >/dev/null 2>&1; then
        for p in "${PORTS[@]}"; do
            nft add rule inet filter input tcp dport "$p" accept 2>/dev/null || true
            nft add rule inet filter input udp dport "$p" accept 2>/dev/null || true
        done
        echo "[OK] Added nftables inet filter rules for TCP/UDP ports: ${PORTS[*]}"
    else
        echo "[INFO] No active ufw/nftables 'inet filter' table detected; make sure your VPS cloud firewall allows TCP+UDP: ${PORTS[*]}"
    fi
else
    echo "=== [6/6] Skipping firewall setup ==="
fi

sleep 1
echo ""
echo "============================================================"
systemctl is-active --quiet ss2022-server && echo "[OK] ss2022-server is RUNNING" || echo "[WARN] ss2022-server is not active; check: journalctl -u ss2022-server -n 30"
echo "Congestion / Qdisc : $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?') / $(sysctl -n net.core.default_qdisc 2>/dev/null || echo '?')"
echo "TCP Fast Open      : $(sysctl -n net.ipv4.tcp_fastopen 2>/dev/null || echo '?') (3 = client+server)"
if command -v timedatectl >/dev/null 2>&1; then
    echo "Clock Synced (NTP) : $(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo '?')"
fi
if command -v readelf >/dev/null 2>&1; then
    HARDEN=""
    readelf -d /usr/local/bin/ss2022-server 2>/dev/null | grep -q BIND_NOW && HARDEN+="Full-RELRO "
    readelf -h /usr/local/bin/ss2022-server 2>/dev/null | grep -q "DYN" && HARDEN+="PIE "
    readelf --dyn-syms /usr/local/bin/ss2022-server 2>/dev/null | grep -q "__stack_chk_fail" && HARDEN+="Canary "
    readelf --dyn-syms /usr/local/bin/ss2022-server 2>/dev/null | grep -q "_chk@" && HARDEN+="FORTIFY"
    echo "Binary Hardening   : ${HARDEN:-unknown}"
fi
echo "============================================================"

if command -v ss >/dev/null 2>&1; then
    echo ""
    echo "Active listening sockets:"
    ss -tulnp | grep ss2022-server || true
fi

# Detect public IPv4 / IPv6 for accurate ss:// URI output (works behind cloud NAT too)
if [[ -n "$PUBLIC_HOST" ]]; then
    echo ""
    echo "Client ss:// URI(s) (${PUBLIC_HOST}):"
    /usr/local/bin/ss2022-server uri -c "$CFG_PATH" -H "$PUBLIC_HOST"
else
    DETECT_V4="$(curl -4 -fsS --max-time 3 https://api.ipify.org 2>/dev/null || ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"
    DETECT_V6="$(curl -6 -fsS --max-time 3 https://api6.ipify.org 2>/dev/null || ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"
    if [[ -n "$DETECT_V4" ]]; then
        echo ""
        echo "Client ss:// URI(s) (IPv4: ${DETECT_V4}):"
        /usr/local/bin/ss2022-server uri -c "$CFG_PATH" -H "$DETECT_V4"
    fi
    if [[ -n "$DETECT_V6" ]]; then
        echo ""
        echo "Client ss:// URI(s) (IPv6: ${DETECT_V6}):"
        /usr/local/bin/ss2022-server uri -c "$CFG_PATH" -H "$DETECT_V6"
    fi
    if [[ -z "$DETECT_V4" && -z "$DETECT_V6" ]]; then
        echo ""
        echo "Run the following with your public IP to print ss:// URIs:"
        echo "  ss2022-server uri -c $CFG_PATH -H YOUR_SERVER_IP"
    fi
fi

echo ""
echo "Useful commands:"
echo "  systemctl status ss2022-server"
echo "  journalctl -u ss2022-server -f"
echo "  ss2022-server uri -c $CFG_PATH -H YOUR_SERVER_IP"
echo "  sudo bash scripts/install-debian13.sh --upgrade"
