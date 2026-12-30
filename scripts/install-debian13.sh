#!/usr/bin/env bash
set -euo pipefail

# One-click installer, VPS optimizer & in-place upgrader for ss2022-server on Debian 13 (Trixie)
#
# What it configures:
#   1. Hardened -O3 build & self-test (PIE + Full RELRO + NX + Stack Canary + FORTIFY_SOURCE=3)
#   2. Dedicated unprivileged 'ss2022' user & /etc/ss2022/server.json (0640, single or multi-port)
#   3. Network stack: BBR + fq + 16 MiB buffers (2 GiB VPS balanced), ephemeral port range 10240-60000,
#      automatic ip_local_reserved_ports, and persistent fq flow_limit=1000 on the egress NIC
#   4. Deep systemd sandbox (drops CAP_NET_BIND_SERVICE automatically when all ports >= 1024)
#   5. Host hardening & hygiene: kernel security sysctl, anti-lockout post-quantum Ed25519 SSH
#      hardening, UFW auto-enable with SSH rate-limit + annotated port rules, journald 100M cap,
#      unattended-upgrades (no auto-reboot, auto-clean unused kernels/deps), and disabling tuned
#   6. Optional persistent upstream DNS (--dns 8.8.8.8,1.1.1.1)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

SS_USER="ss2022"
PORTS_ARG=""
METHOD="2022-blake3-aes-256-gcm"
PUBLIC_HOST=""
DNS_ARG=""
FQ_FLOW_LIMIT=1000
APPLY_BBR=1
APPLY_FW=1
APPLY_VPS_TUNE=1
APPLY_SSH_HARDEN=1
FORCE_CFG=0
UPGRADE_ONLY=0
NON_INTERACTIVE=0
UNINSTALL=0
PURGE=0

usage() {
    cat <<EOF
ss2022-server Debian 13 One-Click Installer & VPS Hardening Script (v1.2.0)

Usage:
  sudo bash scripts/install-debian13.sh [options]

Options:
  --ports <p1,p2,...>     Comma-separated ports (e.g. 60123,60234 or 8388)
  --method <cipher>       2022-blake3-aes-256-gcm (default) | 2022-blake3-aes-128-gcm | 2022-blake3-chacha20-poly1305
  --host <ip/domain>      Public IPv4, IPv6, or domain for ss:// URI output
  --dns <ip1,ip2>         Optional: set & persist upstream DNS (e.g. --dns 8.8.8.8,1.1.1.1)
  --fq-flow-limit <N>     Set fq qdisc flow_limit on egress NIC (default: 1000; 0 to skip)
  --upgrade               Rebuild, test, back up old binary, update unit/sysctl/fq, and restart
                          while preserving /etc/ss2022/server.json (skips SSH/UFW/VPS changes)
  --force                 Overwrite existing /etc/ss2022/server.json (backs up old file)
  --no-bbr                Skip sysctl BBR + 16 MiB buffer tuning and fq flow_limit service
  --no-firewall           Skip automatic UFW / nftables setup
  --no-ssh-harden         Skip SSH post-quantum & Ed25519 hardening
  --no-vps-tune           Skip all host-level VPS tuning (SSH hardening, kernel security sysctl,
                          journald 100M cap, unattended-upgrades, disabling tuned)
  -y, --yes               Non-interactive mode (uses port 8388 if --ports omitted)
  --uninstall             Stop service and remove binary + ss2022 systemd/fq units
  --purge                 With --uninstall, also remove /etc/ss2022 and 99-ss2022-bbr.conf
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ports)          PORTS_ARG="${2:-}"; shift 2 ;;
        --method)         METHOD="${2:-}"; shift 2 ;;
        --host)           PUBLIC_HOST="${2:-}"; shift 2 ;;
        --dns)            DNS_ARG="${2:-}"; shift 2 ;;
        --fq-flow-limit)  FQ_FLOW_LIMIT="${2:-}"; shift 2 ;;
        --upgrade)        UPGRADE_ONLY=1; shift ;;
        --force)          FORCE_CFG=1; shift ;;
        --no-bbr)         APPLY_BBR=0; shift ;;
        --no-firewall)    APPLY_FW=0; shift ;;
        --no-ssh-harden)  APPLY_SSH_HARDEN=0; shift ;;
        --no-vps-tune)    APPLY_VPS_TUNE=0; APPLY_SSH_HARDEN=0; shift ;;
        -y|--yes)         NON_INTERACTIVE=1; shift ;;
        --uninstall)      UNINSTALL=1; shift ;;
        --purge)          PURGE=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                echo "[ERROR] Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Please run as root: sudo bash $0 $*" >&2
    exit 1
fi

if ! [[ "$FQ_FLOW_LIMIT" =~ ^[0-9]+$ ]]; then
    echo "[ERROR] Invalid --fq-flow-limit value: '$FQ_FLOW_LIMIT' (must be a non-negative integer)" >&2
    exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
    echo "[1/3] Stopping and disabling ss2022-server & fq-tuning services..."
    systemctl stop ss2022-server 2>/dev/null || true
    systemctl disable ss2022-server 2>/dev/null || true
    systemctl stop ss2022-fq-tuning.service 2>/dev/null || true
    systemctl disable ss2022-fq-tuning.service 2>/dev/null || true
    rm -f /etc/systemd/system/ss2022-server.service \
          /etc/systemd/system/ss2022-server@.service \
          /etc/systemd/system/ss2022-fq-tuning.service \
          /usr/local/sbin/tune-fq-flow-limit.sh
    systemctl daemon-reload 2>/dev/null || true

    echo "[2/3] Removing binary /usr/local/bin/ss2022-server..."
    rm -f /usr/local/bin/ss2022-server /usr/local/bin/ss2022-server.bak

    if [[ "$PURGE" -eq 1 ]]; then
        echo "[3/3] Purging /etc/ss2022 and /etc/sysctl.d/99-ss2022-bbr.conf..."
        rm -rf /etc/ss2022 /etc/sysctl.d/99-ss2022-bbr.conf
        sysctl --system >/dev/null 2>&1 || true
    else
        echo "[3/3] Kept /etc/ss2022/server.json (pass --purge to remove config)."
    fi
    echo "[INFO] Host security settings (SSH, UFW, journald, unattended-upgrades) were left intact."
    echo "[DONE] ss2022-server uninstalled."
    exit 0
fi

case "$METHOD" in
    2022-blake3-aes-256-gcm|2022-blake3-aes-128-gcm|2022-blake3-chacha20-poly1305) ;;
    *) echo "[ERROR] Unsupported cipher: $METHOD" >&2; exit 1 ;;
esac

# Validate optional --dns entries upfront before making any system changes
DNS_LIST=()
if [[ -n "$DNS_ARG" ]]; then
    IFS=',' read -r -a RAW_DNS <<< "$DNS_ARG"
    for ip in "${RAW_DNS[@]}"; do
        ip="$(echo "$ip" | tr -d '[:space:]')"
        [[ -z "$ip" ]] && continue
        if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || [[ "$ip" =~ ^[0-9a-fA-F:]+$ && "$ip" == *:* ]]; then
            DNS_LIST+=("$ip")
        else
            echo "[ERROR] Invalid DNS IP address: '$ip'" >&2
            exit 1
        fi
    done
    if [[ "${#DNS_LIST[@]}" -eq 0 ]]; then
        echo "[ERROR] --dns specified but no valid IP addresses found." >&2
        exit 1
    fi
fi

CFG_PATH="/etc/ss2022/server.json"
PORTS=()

if [[ "$UPGRADE_ONLY" -eq 1 ]]; then
    if [[ ! -f "$CFG_PATH" ]]; then
        echo "[ERROR] --upgrade requested, but $CFG_PATH does not exist." >&2
        exit 1
    fi
    FORCE_CFG=0
    APPLY_FW=0
    APPLY_VPS_TUNE=0
    APPLY_SSH_HARDEN=0
    echo "[INFO] Upgrade mode: preserving $CFG_PATH and existing host SSH/UFW settings."
elif [[ -f "$CFG_PATH" && "$FORCE_CFG" -eq 0 && -z "$PORTS_ARG" ]]; then
    echo "[INFO] Existing $CFG_PATH detected; keeping current ports/keys (pass --force to regenerate)."
else
    if [[ -z "$PORTS_ARG" ]]; then
        if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
            PORTS_ARG="8388"
        else
            read -r -p "Enter port(s) to listen on (comma-separated, e.g. 60123,60234 or 8388) [8388]: " PORTS_ARG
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

# Extract all configured listening ports from server.json (single-port or servers[], supporting server_port alias)
extract_ports_from_config() {
    local cfg="$1"
    if [[ ! -f "$cfg" ]]; then
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$cfg" <<'PY' 2>/dev/null || true
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
    ports = set()
    def get_port(obj):
        if not isinstance(obj, dict):
            return None
        for key in ("port", "server_port"):
            val = obj.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
        return None
    if isinstance(data.get("servers"), list) and data["servers"]:
        for s in data["servers"]:
            p = get_port(s)
            if p is not None:
                ports.add(p)
    else:
        p = get_port(data)
        if p is not None:
            ports.add(p)
    for p in sorted(p for p in ports if 1 <= p <= 65535):
        print(p)
except Exception:
    pass
PY
    else
        grep -Eo '"(server_)?port"[[:space:]]*:[[:space:]]*[0-9]+' "$cfg" \
            | awk -F: '{gsub(/[^0-9]/, "", $2); if ($2 >= 1 && $2 <= 65535) print $2}' \
            | sort -nu
    fi
}

detect_ssh_ports() {
    local ports=""
    if command -v sshd >/dev/null 2>&1; then
        mkdir -p /run/sshd 2>/dev/null || true
        ports="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' | sort -nu || true)"
    fi
    if [[ -z "$ports" ]]; then
        ports="$(grep -hE '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null \
            | awk '{print $2}' | sort -nu || true)"
    fi
    if [[ -z "$ports" ]]; then
        ports="22"
    fi
    echo "$ports"
}

has_ed25519_authorized_key() {
    local candidate_files=("/root/.ssh/authorized_keys")
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
        local sudo_home
        sudo_home="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
        if [[ -n "$sudo_home" ]]; then
            candidate_files+=("${sudo_home}/.ssh/authorized_keys")
        fi
    fi
    for f in "${candidate_files[@]}"; do
        if [[ -r "$f" ]] && grep -Ev '^[[:space:]]*(#|$)' "$f" | grep -Eq '(^|[[:space:]])ssh-ed25519[[:space:]]+[A-Za-z0-9+/=]+'; then
            return 0
        fi
    done
    return 1
}

echo "=== [1/8] Installing Debian 13 build & runtime dependencies ==="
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

echo "=== [2/8] Compiling (hardened -O3) & testing ss2022-server ==="
cd "$ROOT_DIR"
make clean && make all
make test
if [[ -x /usr/local/bin/ss2022-server ]]; then
    cp -a /usr/local/bin/ss2022-server /usr/local/bin/ss2022-server.bak
    echo "[INFO] Backed up previous binary to /usr/local/bin/ss2022-server.bak"
fi
make install

echo "=== [3/8] Creating system user '${SS_USER}' & configuring ${CFG_PATH} ==="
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

# Determine all active listening ports from the final server.json
EFFECTIVE_PORTS=()
while IFS= read -r p; do
    [[ -n "$p" ]] && EFFECTIVE_PORTS+=("$p")
done < <(extract_ports_from_config "$CFG_PATH")
if [[ "${#EFFECTIVE_PORTS[@]}" -eq 0 && "${#PORTS[@]}" -gt 0 ]]; then
    EFFECTIVE_PORTS=("${PORTS[@]}")
fi

NEED_BIND_CAP=0
RESERVED_PORTS=()
for p in "${EFFECTIVE_PORTS[@]}"; do
    if (( p < 1024 )); then
        NEED_BIND_CAP=1
    else
        RESERVED_PORTS+=("$p")
    fi
done

if [[ "$APPLY_BBR" -eq 1 ]]; then
    echo "=== [4/8] Applying BBR, 16 MiB sysctl, port reservation & fq flow_limit=${FQ_FLOW_LIMIT} ==="
    modprobe tcp_bbr 2>/dev/null || true

    # Avoid duplicate default_qdisc / tcp_congestion_control in cloud-init 99-bbr-network.conf if present
    if [[ -f /etc/sysctl.d/99-bbr-network.conf ]]; then
        if grep -qE '^[[:space:]]*(net\.core\.default_qdisc|net\.ipv4\.tcp_congestion_control)[[:space:]]*=' /etc/sysctl.d/99-bbr-network.conf; then
            sed -i -E 's/^[[:space:]]*(net\.core\.default_qdisc|net\.ipv4\.tcp_congestion_control)[[:space:]]*=.*/# Managed in 99-ss2022-bbr.conf: &/' \
                /etc/sysctl.d/99-bbr-network.conf
            echo "[INFO] Deduplicated qdisc/bbr lines in /etc/sysctl.d/99-bbr-network.conf."
        fi
    fi

    SYSCTL_DEST="/etc/sysctl.d/99-ss2022-bbr.conf"
    install -m 0644 "$ROOT_DIR/deploy/sysctl-bbr.conf" "$SYSCTL_DEST"
    if [[ "${#RESERVED_PORTS[@]}" -gt 0 ]]; then
        RESERVED_CSV="$(IFS=,; echo "${RESERVED_PORTS[*]}")"
        echo "net.ipv4.ip_local_reserved_ports = ${RESERVED_CSV}" >> "$SYSCTL_DEST"
    fi
    if [[ "$HAS_IPV6" == "true" ]] && ! grep -q '^net\.ipv6\.bindv6only' "$SYSCTL_DEST"; then
        echo "net.ipv6.bindv6only = 0" >> "$SYSCTL_DEST"
    fi
    sysctl -p "$SYSCTL_DEST" >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1 || true

    if (( FQ_FLOW_LIMIT > 0 )); then
        install -D -m 0755 "$ROOT_DIR/deploy/tune-fq-flow-limit.sh" /usr/local/sbin/tune-fq-flow-limit.sh
        install -m 0644 "$ROOT_DIR/deploy/ss2022-fq-tuning.service" /etc/systemd/system/ss2022-fq-tuning.service
        sed -i "s|tune-fq-flow-limit.sh auto 1000|tune-fq-flow-limit.sh auto ${FQ_FLOW_LIMIT}|" \
            /etc/systemd/system/ss2022-fq-tuning.service
        # Disable legacy eth0-fq-tuning.service if present to avoid duplicate oneshots
        if systemctl list-unit-files eth0-fq-tuning.service 2>/dev/null | grep -q '^eth0-fq-tuning\.service'; then
            systemctl disable --now eth0-fq-tuning.service >/dev/null 2>&1 || true
        fi
        systemctl daemon-reload
        if systemctl enable --now ss2022-fq-tuning.service >/dev/null 2>&1; then
            echo "[OK] Enabled & applied ss2022-fq-tuning.service (fq flow_limit=${FQ_FLOW_LIMIT})."
        else
            echo "[WARN] ss2022-fq-tuning.service could not modify tc qdisc (container/virtual NIC restriction?)." >&2
        fi
    fi
else
    echo "=== [4/8] Skipping BBR & fq qdisc tuning (--no-bbr) ==="
fi

echo "=== [5/8] Installing & starting deeply sandboxed systemd service ==="
install -m 0644 "$ROOT_DIR/deploy/ss2022-server.service" /etc/systemd/system/ss2022-server.service
install -m 0644 "$ROOT_DIR/deploy/ss2022-server@.service" /etc/systemd/system/ss2022-server@.service

if [[ "$NEED_BIND_CAP" -eq 1 ]]; then
    sed -i 's|^CapabilityBoundingSet=$|AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE|' \
        /etc/systemd/system/ss2022-server.service
    echo "[INFO] Privileged port (<1024) detected -> enabled CAP_NET_BIND_SERVICE on ss2022-server.service."
else
    echo "[OK] All ports >= 1024 -> dropped CAP_NET_BIND_SERVICE (zero capabilities, hardened sandbox)."
fi

systemctl daemon-reload
systemctl enable ss2022-server
if ! systemctl restart ss2022-server || ! systemctl is-active --quiet ss2022-server; then
    echo "[ERROR] ss2022-server failed to start after installation/upgrade." >&2
    if [[ "$UPGRADE_ONLY" -eq 1 && -x /usr/local/bin/ss2022-server.bak ]]; then
        echo "[WARN] Rolling back /usr/local/bin/ss2022-server from /usr/local/bin/ss2022-server.bak..." >&2
        cp -a /usr/local/bin/ss2022-server.bak /usr/local/bin/ss2022-server
        systemctl restart ss2022-server || true
    fi
    journalctl -u ss2022-server -n 20 --no-pager >&2 || true
    exit 1
fi

if [[ "$APPLY_VPS_TUNE" -eq 1 ]]; then
    echo "=== [6/8] Applying VPS kernel hardening, journald cap, auto-upgrades & tuned cleanup ==="
    install -m 0644 "$ROOT_DIR/deploy/sysctl-security-hardening.conf" /etc/sysctl.d/99-security-hardening.conf
    sysctl -p /etc/sysctl.d/99-security-hardening.conf >/dev/null 2>&1 || sysctl --system >/dev/null 2>&1 || true
    echo "[OK] Applied /etc/sysctl.d/99-security-hardening.conf."

    if systemctl list-unit-files tuned.service 2>/dev/null | grep -q '^tuned\.service'; then
        systemctl disable --now tuned.service >/dev/null 2>&1 || true
        echo "[OK] Disabled redundant tuned.service (prevents overriding /etc/sysctl.d/)."
    fi

    install -D -m 0644 "$ROOT_DIR/deploy/journald-size-limit.conf" /etc/systemd/journald.conf.d/99-size-limit.conf
    systemctl restart systemd-journald 2>/dev/null || true
    echo "[OK] Configured systemd-journald disk cap (100M max / 1G keep-free / 1month)."

    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    install -m 0644 "$ROOT_DIR/deploy/unattended-upgrades-local" /etc/apt/apt.conf.d/51unattended-upgrades-local
    systemctl enable unattended-upgrades >/dev/null 2>&1 || true
    echo "[OK] Enabled unattended-upgrades (security patches only, no auto-reboot, auto-clean old kernels/deps)."

    if [[ "$APPLY_SSH_HARDEN" -eq 1 ]] && command -v sshd >/dev/null 2>&1; then
        SSH_DROPIN="/etc/ssh/sshd_config.d/00-hardening.conf"
        SSH_BAK="$(mktemp /tmp/sshd-hardening.bak.XXXXXX)"
        HAD_SSH_DROPIN=0
        if [[ -f "$SSH_DROPIN" ]]; then
            cp -a "$SSH_DROPIN" "$SSH_BAK"
            HAD_SSH_DROPIN=1
        fi
        mkdir -p /etc/ssh/sshd_config.d /run/sshd

        if [[ ! -f /etc/ssh/ssh_host_ed25519_key ]]; then
            ssh-keygen -q -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" || true
        fi

        CUR_ROOT_LOGIN="$(sshd -T 2>/dev/null | awk '$1 == "permitrootlogin" {print $2; exit}' || true)"
        HAS_PQ_KEX=0
        if (command -v ssh >/dev/null 2>&1 && ssh -Q kex 2>/dev/null | grep -q 'mlkem768x25519-sha256') \
            || sshd -T 2>/dev/null | grep -q 'mlkem768x25519-sha256'; then
            HAS_PQ_KEX=1
        fi

        if [[ -f /etc/ssh/ssh_host_ed25519_key && "$HAS_PQ_KEX" -eq 1 ]] && has_ed25519_authorized_key; then
            install -m 0644 "$ROOT_DIR/deploy/sshd-hardening.conf" "$SSH_DROPIN"
            if [[ "$CUR_ROOT_LOGIN" == "no" ]]; then
                sed -i 's/^PermitRootLogin prohibit-password$/PermitRootLogin no/' "$SSH_DROPIN"
            fi
            SSH_MODE="strict (PQ KEX + Ed25519-only + no-password + LoginGraceTime 30)"
        else
            cat > "$SSH_DROPIN" <<'EOF'
# Safe SSH attack-surface reduction (anti-lockout fallback: no ssh-ed25519 key detected
# or OpenSSH lacks mlkem768x25519-sha256). Once your Ed25519 key is in ~/.ssh/authorized_keys,
# install deploy/sshd-hardening.conf for full PQ KEX + Ed25519-only hardening.
PermitEmptyPasswords no
LoginGraceTime 30
MaxAuthTries 3
X11Forwarding no
AllowAgentForwarding no
EOF
            chmod 0644 "$SSH_DROPIN"
            SSH_MODE="safe-fallback (no ssh-ed25519 key in authorized_keys; skipped password/Ed25519 lock)"
            echo "[WARN] Anti-lockout guard: no ssh-ed25519 public key found in authorized_keys (or PQ KEX unavailable)." >&2
            echo "       Applied safe SSH defaults only; add an Ed25519 key then copy deploy/sshd-hardening.conf." >&2
        fi

        if sshd -t 2>/dev/null; then
            systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
            echo "[OK] Applied SSH hardening (${SSH_MODE}) and reloaded sshd."
        else
            echo "[WARN] sshd -t failed after writing ${SSH_DROPIN}; rolling back to preserve SSH access." >&2
            if [[ "$HAD_SSH_DROPIN" -eq 1 ]]; then
                cp -a "$SSH_BAK" "$SSH_DROPIN"
            else
                rm -f "$SSH_DROPIN"
            fi
        fi
        rm -f "$SSH_BAK"
    else
        echo "[INFO] Skipping SSH hardening (--no-ssh-harden or sshd not found)."
    fi
else
    echo "=== [6/8] Skipping VPS host hardening (--no-vps-tune or --upgrade) ==="
fi

if [[ "${#DNS_LIST[@]}" -gt 0 ]]; then
    echo "=== [7/8] Configuring persistent upstream DNS: ${DNS_LIST[*]} ==="
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        mkdir -p /etc/systemd/resolved.conf.d
        printf '[Resolve]\nDNS=%s\n' "${DNS_LIST[*]}" > /etc/systemd/resolved.conf.d/99-ss2022-dns.conf
        systemctl restart systemd-resolved 2>/dev/null || true
        echo "[OK] Persisted DNS in /etc/systemd/resolved.conf.d/99-ss2022-dns.conf."
    else
        if [[ -f /etc/dhcp/dhclient.conf ]]; then
            DNS_DHCP="$(printf '%s, ' "${DNS_LIST[@]}")"
            DNS_DHCP="${DNS_DHCP%, }"
            if grep -q '^[[:space:]]*supersede domain-name-servers' /etc/dhcp/dhclient.conf; then
                sed -i -E "s|^[[:space:]]*supersede domain-name-servers.*|supersede domain-name-servers ${DNS_DHCP};|" \
                    /etc/dhcp/dhclient.conf
            else
                printf '\nsupersede domain-name-servers %s;\n' "$DNS_DHCP" >> /etc/dhcp/dhclient.conf
            fi
            echo "[OK] Persisted supersede domain-name-servers in /etc/dhcp/dhclient.conf."
        fi
        {
            for ip in "${DNS_LIST[@]}"; do
                echo "nameserver ${ip}"
            done
        } > /etc/resolv.conf
        echo "[OK] Updated /etc/resolv.conf."
    fi
else
    echo "=== [7/8] Keeping existing upstream DNS (pass --dns 8.8.8.8,1.1.1.1 to override) ==="
fi

if [[ "$APPLY_FW" -eq 1 && "${#EFFECTIVE_PORTS[@]}" -gt 0 ]]; then
    echo "=== [8/8] Configuring firewall (SSH rate-limit + ss2022 TCP/UDP) ==="
    if ! command -v ufw >/dev/null 2>&1; then
        if ! (command -v nft >/dev/null 2>&1 && nft list table inet filter >/dev/null 2>&1); then
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw
        fi
    fi

    if command -v ufw >/dev/null 2>&1; then
        UFW_WAS_ACTIVE=0
        if ufw status 2>/dev/null | grep -qi "Status: active"; then
            UFW_WAS_ACTIVE=1
        fi
        if [[ "$UFW_WAS_ACTIVE" -eq 0 ]]; then
            ufw default deny incoming >/dev/null
            ufw default allow outgoing >/dev/null
            ufw logging low >/dev/null
        fi
        while IFS= read -r ssh_p; do
            [[ -n "$ssh_p" ]] || continue
            ufw limit "${ssh_p}/tcp" comment 'SSH rate-limit' >/dev/null
        done < <(detect_ssh_ports)
        for p in "${EFFECTIVE_PORTS[@]}"; do
            ufw allow "${p}/tcp" comment "ss2022-${p}" >/dev/null
            ufw allow "${p}/udp" comment "ss2022-${p}" >/dev/null
        done
        if [[ "$UFW_WAS_ACTIVE" -eq 0 ]]; then
            ufw --force enable >/dev/null
        fi
        echo "[OK] UFW active: SSH rate-limited + opened TCP/UDP ports: ${EFFECTIVE_PORTS[*]}"
    elif command -v nft >/dev/null 2>&1 && nft list table inet filter >/dev/null 2>&1; then
        for p in "${EFFECTIVE_PORTS[@]}"; do
            nft add rule inet filter input tcp dport "$p" accept 2>/dev/null || true
            nft add rule inet filter input udp dport "$p" accept 2>/dev/null || true
        done
        echo "[OK] Added nftables inet filter rules for TCP/UDP ports: ${EFFECTIVE_PORTS[*]}"
    else
        echo "[INFO] No UFW/nftables table configured; ensure your cloud firewall allows TCP+UDP: ${EFFECTIVE_PORTS[*]}"
    fi
else
    echo "=== [8/8] Skipping firewall setup ==="
fi

sleep 1
echo ""
echo "============================================================"
systemctl is-active --quiet ss2022-server && echo "[OK] ss2022-server is RUNNING" || echo "[WARN] ss2022-server is not active; check: journalctl -u ss2022-server -n 30"
echo "Congestion / Qdisc : $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?') / $(sysctl -n net.core.default_qdisc 2>/dev/null || echo '?')"
echo "TCP Fast Open      : $(sysctl -n net.ipv4.tcp_fastopen 2>/dev/null || echo '?') (3 = client+server)"
echo "Ephemeral / Reserv : $(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null | tr '\t' '-' || echo '?') / reserved: $(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || echo 'none')"
if command -v tc >/dev/null 2>&1; then
    DEF_DEV="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
    if [[ -n "$DEF_DEV" ]]; then
        FQ_LINE="$(tc qdisc show dev "$DEF_DEV" 2>/dev/null | grep 'qdisc fq ' | head -n 1 | grep -Eo 'flow_limit [0-9]+p' || echo 'default')"
        echo "NIC fq Qdisc (${DEF_DEV}) : ${FQ_LINE}"
    fi
fi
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
if command -v systemd-analyze >/dev/null 2>&1; then
    SEC_SCORE="$(systemd-analyze security ss2022-server.service --no-pager 2>/dev/null | tail -n 1 | sed 's/^→[[:space:]]*//' || true)"
    [[ -n "$SEC_SCORE" ]] && echo "Systemd Sandbox    : ${SEC_SCORE}"
fi
if command -v sshd >/dev/null 2>&1; then
    SSH_SUM="$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"||$1=="logingracetime"||$1=="maxauthtries"{printf "%s=%s ", $1, $2}' || true)"
    [[ -n "$SSH_SUM" ]] && echo "SSH Effective      : ${SSH_SUM}"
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
echo "  systemctl status ss2022-server ss2022-fq-tuning"
echo "  journalctl -u ss2022-server -f"
echo "  ufw status verbose"
echo "  ss2022-server uri -c $CFG_PATH -H YOUR_SERVER_IP"
echo "  sudo bash scripts/install-debian13.sh --upgrade"
