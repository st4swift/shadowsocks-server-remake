# Debian 13 (x86_64) Shadowsocks-Rust 部署指南

本目录包含面向 **Debian 13 (x86_64)** 的 `shadowsocks-rust` 服务端一键部署脚本 `deploy-ss-rust.sh`，默认配置如下：

- **双端口监听**：`123`、`234`（TCP + UDP）
- **加密方式**：`2022-blake3-aes-256-gcm`（Shadowsocks 2022 / SIP022）
- **双栈网络**：自动检测内核 IPv6 支持，启用 `::` + `ipv6_only=false` 同时接收 IPv4 / IPv6 流量
- **4K 流媒体优化**：开启 TCP BBR + FQ、32MB TCP/UDP 缓冲区、关闭空闲慢启动回落、启用 TCP Fast Open 与 MTU 探测
- **最小权限运行**：以专用系统用户 `shadowsocks` 运行，仅通过 `CAP_NET_BIND_SERVICE` 授予特权端口（< 1024）绑定权限

## 1. 快速部署

将 `deploy-ss-rust.sh` 上传到 Debian 13 服务器后执行：

```bash
chmod +x deploy-ss-rust.sh
sudo bash deploy-ss-rust.sh
```

脚本可重复执行，用于更新到最新版 `shadowsocks-rust` 或在修改顶部配置区后重新生成配置。

## 2. 脚本配置项

编辑 `deploy-ss-rust.sh` 顶部变量区即可自定义：

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `SS_PORTS` | `(123 234)` | 监听端口数组，按需增删 |
| `SS_METHOD` | `2022-blake3-aes-256-gcm` | 加密算法（x86_64 AES-NI 硬件加速） |
| `SS_PASSWORD` | `YOURPSWxP2kQ8mN1zR4tW6cB3fH0jL9aD2eG5sK8vX1M=` | 32 字节 Base64 预共享密钥 |
| `IPV6_FIRST` | `false` | 出口解析是否优先 IPv6（`false` 对流媒体兼容性更好） |

> **安全建议**：公网长期使用前，建议用 `/usr/local/bin/ssservice genkey -m "2022-blake3-aes-256-gcm"` 生成新密钥并同步更新客户端。

## 3. 生成的文件路径

- 二进制程序：`/usr/local/bin/ssserver`、`/usr/local/bin/ssservice`
- 服务端配置：`/etc/shadowsocks-rust/config.json`
- systemd 服务：`/etc/systemd/system/shadowsocks-rust.service`
- 内核网络调优：`/etc/sysctl.d/99-shadowsocks-perf.conf`

## 4. 防火墙放行

请确保 **云厂商安全组** 与 **本机防火墙** 均已放行 `123` 和 `234` 的 TCP + UDP（含 IPv4 与 IPv6）。

若使用 `ufw`：

```bash
sudo ufw allow 123/tcp
sudo ufw allow 123/udp
sudo ufw allow 234/tcp
sudo ufw allow 234/udp
sudo ufw status
```

## 5. 客户端配置示例

```json
{
  "server": "你的服务器IPv4或IPv6地址",
  "server_port": 123,
  "method": "2022-blake3-aes-256-gcm",
  "password": "u9V5Y7xP2kQ8mN1zR4tW6cB3fH0jL9aD2eG5sK8vX1M="
}
```

如需连接第二端口，将 `server_port` 改为 `234` 即可。

## 6. 常用运维命令

```bash
# 查看运行状态
sudo systemctl status shadowsocks-rust

# 查看实时日志
sudo journalctl -u shadowsocks-rust -f

# 检查 123 / 234 端口监听状态（IPv4/IPv6 TCP+UDP）
sudo ss -tulnp | grep ssserver

# 验证 BBR 是否生效
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc

# 修改 /etc/shadowsocks-rust/config.json 后重启生效
sudo systemctl restart shadowsocks-rust
```

## 7. 注意事项

- **123 端口与 NTP 冲突**：Debian 13 默认使用 `systemd-timesyncd`（不监听 123 端口），通常不会冲突；如服务器安装了 `chrony` 或 `ntpd`，脚本第 2 步会检测并提示冲突。
- **时间同步**：Shadowsocks 2022 协议要求服务端与客户端系统时间误差在 **30 秒以内**，请确保两端均开启 NTP 自动对时。

## 8. 卸载清理

```bash
sudo systemctl disable --now shadowsocks-rust
sudo rm -f /etc/systemd/system/shadowsocks-rust.service
sudo rm -f /etc/sysctl.d/99-shadowsocks-perf.conf
sudo rm -rf /etc/shadowsocks-rust /usr/local/bin/ssserver /usr/local/bin/ssservice
sudo userdel shadowsocks 2>/dev/null || true
sudo systemctl daemon-reload
sudo sysctl --system >/dev/null
```
