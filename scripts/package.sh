#!/usr/bin/env bash
set -euo pipefail

# Package ss2022-server source tarball (macOS / Linux) or native .deb (Debian 13)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(awk -F'"' '/#define SS2022_SRV_VERSION/{print $2; exit}' include/ss2022_srv.h)"
if [[ -z "$VERSION" ]]; then
    VERSION="1.2.0"
fi

MODE="tarball"
if [[ "${1:-}" == "--deb" ]]; then
    MODE="deb"
elif [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<EOF
Usage:
  $0           Build portable source tarball: dist/ss2022-server-${VERSION}.tar.gz
  $0 --deb     Build native Debian .deb package (run on Debian 13)
EOF
    exit 0
fi

mkdir -p dist

if [[ "$MODE" == "tarball" ]]; then
    PKG_NAME="ss2022-server-${VERSION}"
    STAGE_DIR="$(mktemp -d "/tmp/${PKG_NAME}.XXXXXX")"
    trap 'rm -rf "$STAGE_DIR"' EXIT

    mkdir -p "$STAGE_DIR/$PKG_NAME"
    for item in Makefile include src third_party configs deploy deploy-ss-rust scripts tests README.md README.zh-CN.md; do
        if [[ -e "$item" ]]; then
            cp -R "$item" "$STAGE_DIR/$PKG_NAME/"
        fi
    done

    # Clean any stray macOS metadata, backup, or object files inside staging dir
    find "$STAGE_DIR/$PKG_NAME" \( -name '.DS_Store' -o -name '*.o' -o -name '*.d' -o -name '*.orig' -o -name '*.bak' \) -delete
    chmod +x "$STAGE_DIR/$PKG_NAME/scripts/"*.sh "$STAGE_DIR/$PKG_NAME/deploy/"*.sh

    OUT_TAR="dist/${PKG_NAME}.tar.gz"
    if [[ "$(uname -s)" == "Darwin" ]]; then
        xattr -cr "$STAGE_DIR/$PKG_NAME" 2>/dev/null || true
        COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf "$OUT_TAR" -C "$STAGE_DIR" "$PKG_NAME"
    else
        tar -czf "$OUT_TAR" -C "$STAGE_DIR" "$PKG_NAME"
    fi

    echo "[OK] Source tarball created: $OUT_TAR"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$OUT_TAR"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$OUT_TAR"
    fi

    cat <<EOF

Next steps to deploy on Debian 13:
  1. Upload to your Debian 13 server:
       scp ${OUT_TAR} root@YOUR_SERVER_IP:/tmp/
  2. SSH into Debian 13 and run the one-click installer (includes VPS hardening & fq tuning):
       tar -xzf /tmp/${PKG_NAME}.tar.gz -C /tmp
       cd /tmp/${PKG_NAME}
       sudo bash scripts/install-debian13.sh --ports 60123,60234
EOF
    exit 0
fi

# Native Debian .deb package mode
if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "[ERROR] dpkg-deb not found. Run '$0 --deb' on Debian/Ubuntu." >&2
    exit 1
fi

ARCH="$(dpkg --print-architecture)"
echo "[INFO] Building binary for Debian (${ARCH})..."
make clean && make all && make test

DEB_NAME="ss2022-server_${VERSION}_${ARCH}"
DEB_DIR="$(mktemp -d "/tmp/${DEB_NAME}.XXXXXX")"
trap 'rm -rf "$DEB_DIR"' EXIT

mkdir -p \
    "$DEB_DIR/DEBIAN" \
    "$DEB_DIR/usr/local/bin" \
    "$DEB_DIR/usr/local/sbin" \
    "$DEB_DIR/etc/ss2022" \
    "$DEB_DIR/etc/systemd/system" \
    "$DEB_DIR/etc/sysctl.d" \
    "$DEB_DIR/usr/share/doc/ss2022-server"

install -m 0755 bin/ss2022-server "$DEB_DIR/usr/local/bin/ss2022-server"
install -m 0755 deploy/tune-fq-flow-limit.sh "$DEB_DIR/usr/local/sbin/tune-fq-flow-limit.sh"
install -m 0644 configs/server.example.json "$DEB_DIR/usr/share/doc/ss2022-server/server.example.json"
install -m 0644 configs/server.multiport.example.json "$DEB_DIR/usr/share/doc/ss2022-server/server.multiport.example.json"
install -m 0644 deploy/ss2022-server.service "$DEB_DIR/etc/systemd/system/ss2022-server.service"
install -m 0644 deploy/ss2022-server@.service "$DEB_DIR/etc/systemd/system/ss2022-server@.service"
install -m 0644 deploy/ss2022-fq-tuning.service "$DEB_DIR/etc/systemd/system/ss2022-fq-tuning.service"
install -m 0644 deploy/sysctl-bbr.conf "$DEB_DIR/etc/sysctl.d/99-ss2022-bbr.conf"
install -m 0644 deploy/sysctl-security-hardening.conf "$DEB_DIR/usr/share/doc/ss2022-server/sysctl-security-hardening.conf"
install -m 0644 deploy/sshd-hardening.conf "$DEB_DIR/usr/share/doc/ss2022-server/sshd-hardening.conf"
install -m 0644 deploy/journald-size-limit.conf "$DEB_DIR/usr/share/doc/ss2022-server/journald-size-limit.conf"
install -m 0644 deploy/unattended-upgrades-local "$DEB_DIR/usr/share/doc/ss2022-server/unattended-upgrades-local"
install -m 0644 README.md README.zh-CN.md "$DEB_DIR/usr/share/doc/ss2022-server/"

cat > "$DEB_DIR/DEBIAN/control" <<EOF
Package: ss2022-server
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Depends: libssl3t64 | libssl3, libsodium23, libjson-c5, iproute2
Maintainer: ss2022-server
Description: Native C11 Shadowsocks 2022 (SIP022 + SIP023) dual-stack multi-port server
 High-performance Shadowsocks 2022 server built in C11 with Linux epoll,
 IPv4+IPv6 dual-stack TCP+UDP relay, multi-port support, and BBR tuning.
EOF

cat > "$DEB_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! id -u ss2022 >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin ss2022
fi
install -d -m 0750 -o root -g ss2022 /etc/ss2022
if [ ! -f /etc/ss2022/server.json ]; then
    KEY="$(/usr/local/bin/ss2022-server keygen 2022-blake3-aes-256-gcm)"
    cat > /etc/ss2022/server.json <<JSON
{
  "listen": "::",
  "port": 8388,
  "method": "2022-blake3-aes-256-gcm",
  "password": "${KEY}",
  "enable_tcp": true,
  "enable_udp": true,
  "prefer_ipv4": true,
  "block_private": true,
  "tcp_fast_open": true,
  "tcp_timeout": 300,
  "udp_timeout": 300,
  "udp_buf_size": 4194304
}
JSON
    chown root:ss2022 /etc/ss2022/server.json
    chmod 0640 /etc/ss2022/server.json
fi
modprobe tcp_bbr >/dev/null 2>&1 || true
sysctl --system >/dev/null 2>&1 || true
systemctl daemon-reload >/dev/null 2>&1 || true
echo "ss2022-server installed. Enable with: sudo systemctl enable --now ss2022-server"
EOF
chmod 0755 "$DEB_DIR/DEBIAN/postinst"

cat > "$DEB_DIR/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    systemctl stop ss2022-server >/dev/null 2>&1 || true
    systemctl disable ss2022-server >/dev/null 2>&1 || true
    systemctl stop ss2022-fq-tuning.service >/dev/null 2>&1 || true
    systemctl disable ss2022-fq-tuning.service >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "$DEB_DIR/DEBIAN/prerm"

OUT_DEB="dist/${DEB_NAME}.deb"
dpkg-deb --build "$DEB_DIR" "$OUT_DEB"
echo "[OK] Debian package created: $OUT_DEB"
sha256sum "$OUT_DEB"
