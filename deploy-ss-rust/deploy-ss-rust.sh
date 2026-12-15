#!/usr/bin/env bash
set -euo pipefail

# ======================== 配置区 ========================
SS_PORTS=(123 234)
SS_METHOD="2022-blake3-aes-256-gcm"
SS_PASSWORD="YOURPSWP2kQ8mN1zR4tW6cB3fH0jL9aD2eG5sK8vX1M="
SS_USER="shadowsocks"
IPV6_FIRST=false   # true = 出口解析优先走 IPv6；false = 出口优先 IPv4（流媒体兼容性更好）
CONFIG_DIR="/etc/shadowsocks-rust"
CONFIG_FILE="${CONFIG_DIR}/config.json"
SERVICE_FILE="/etc/systemd/system/shadowsocks-rust.service"
SYSCTL_FILE="/etc/sysctl.d/99-shadowsocks-perf.conf"
# ========================================================

if [[ $EUID -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行此脚本。" >&2
  exit 1
fi

ARCH="$(uname -m)"
if [[ "${ARCH}" != "x86_64" ]]; then
  echo "当前架构为 ${ARCH}，本脚本仅针对 x86_64。" >&2
  exit 1
fi

echo "[1/6] 安装基础依赖..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl tar xz-utils jq iproute2 ca-certificates

echo "[2/6] 检查端口占用情况 (${SS_PORTS[*]})..."
for port in "${SS_PORTS[@]}"; do
  if ss -tulnp | grep -Ev 'ssserver' | grep -Eq "[:.]${port}[[:space:]]"; then
    echo "警告：检测到端口 ${port} 已被其他进程占用：" >&2
    ss -tulnp | grep -Ev 'ssserver' | grep -E "[:.]${port}[[:space:]]" >&2
    echo "若为 chronyd/ntpd 等冲突服务，请先调整或停止后再重启 shadowsocks-rust。" >&2
  fi
done

echo "[3/6] 下载并安装最新版 shadowsocks-rust (x86_64-musl)..."
DOWNLOAD_URL="$(
  curl -fsSL https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest \
    | jq -r '.assets[] | select(.name | test("x86_64-unknown-linux-musl\\.tar\\.xz$")) | .browser_download_url' \
    | head -n 1
)"

if [[ -z "${DOWNLOAD_URL}" ]]; then
  echo "获取最新版下载链接失败，请检查服务器访问 GitHub 的网络连通性。" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

curl -fL --retry 3 "${DOWNLOAD_URL}" -o "${TMP_DIR}/ss-rust.tar.xz"
tar -xJf "${TMP_DIR}/ss-rust.tar.xz" -C "${TMP_DIR}"
install -m 0755 "${TMP_DIR}/ssserver" /usr/local/bin/ssserver
install -m 0755 "${TMP_DIR}/ssservice" /usr/local/bin/ssservice
/usr/local/bin/ssserver --version

echo "[4/6] 创建系统用户并生成 IPv4/IPv6 双栈双端口配置..."
if ! id -u "${SS_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${SS_USER}"
fi

if [[ -f /proc/net/if_inet6 ]]; then
  HAS_IPV6=true
  LISTEN_ADDR="::"
  echo "已检测到内核 IPv6 支持，将启用双栈监听 (:: + ipv6_only=false，同时接收 IPv4 和 IPv6)。"
else
  HAS_IPV6=false
  LISTEN_ADDR="0.0.0.0"
  echo "警告：当前内核未启用 IPv6，自动回退为纯 IPv4 监听 (0.0.0.0)。" >&2
fi

install -d -m 0750 -o root -g "${SS_USER}" "${CONFIG_DIR}"
printf '%s\n' "${SS_PORTS[@]}" | jq -Rn \
  --arg addr "${LISTEN_ADDR}" \
  --arg pwd "${SS_PASSWORD}" \
  --arg method "${SS_METHOD}" \
  --argjson ipv6_first "${IPV6_FIRST}" \
  '{
    servers: [inputs | select(length > 0) | {
      server: $addr,
      server_port: tonumber,
      password: $pwd,
      method: $method,
      timeout: 300
    }],
    mode: "tcp_and_udp",
    fast_open: true,
    no_delay: true,
    keep_alive: 15,
    udp_timeout: 300,
    udp_max_associations: 2048,
    ipv6_only: false,
    ipv6_first: $ipv6_first,
    runtime: {
      mode: "multi_thread"
    }
  }' > "${CONFIG_FILE}"

chown root:"${SS_USER}" "${CONFIG_FILE}"
chmod 0640 "${CONFIG_FILE}"

echo "[5/6] 加载 BBR 并写入双栈网络性能优化参数..."
modprobe tcp_bbr 2>/dev/null || true

cat > "${SYSCTL_FILE}" <<'EOF'
# 拥塞控制与队列调度（高延迟/微丢包 4K 链路核心）
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# Socket 与 TCP/UDP 缓冲区（32MB 上限，兼顾高 BDP 链路与 QUIC/UDP 4K 流）
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 87380 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384

# 低延迟与长连接优化（对 IPv4 和 IPv6 TCP 均生效）
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5

# 高并发连接队列与临时端口范围
net.core.somaxconn = 8192
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.ip_local_port_range = 10240 65535
EOF

if [[ "${HAS_IPV6}" == "true" ]]; then
  echo "net.ipv6.bindv6only = 0" >> "${SYSCTL_FILE}"
fi

sysctl -p "${SYSCTL_FILE}" >/dev/null

echo "[6/6] 配置并启动 systemd 服务..."
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Shadowsocks-Rust Server
Documentation=https://github.com/shadowsocks/shadowsocks-rust
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SS_USER}
Group=${SS_USER}
ExecStart=/usr/local/bin/ssserver -c ${CONFIG_FILE}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
LimitNOFILE=65535
TasksMax=infinity
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable shadowsocks-rust
systemctl restart shadowsocks-rust

echo
echo "=== 部署完成 ==="
echo "拥塞控制 / 队列: $(sysctl -n net.ipv4.tcp_congestion_control) / $(sysctl -n net.core.default_qdisc)"
echo "本机公网 IPv4 : $(curl -4 -fsS --max-time 3 https://api.ipify.org 2>/dev/null || echo '未检测到')"
echo "本机公网 IPv6 : $(curl -6 -fsS --max-time 3 https://api6.ipify.org 2>/dev/null || echo '未检测到')"
echo
echo "监听端口状态:"
ss -tulnp | grep ssserver || true
echo
systemctl --no-pager --full status shadowsocks-rust | head -n 15
echo
echo "提示：请确保本机防火墙（IPv4/IPv6）与云厂商安全组同时放行 TCP + UDP 端口：${SS_PORTS[*]}"
