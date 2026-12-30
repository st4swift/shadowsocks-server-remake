# ss2022-server — 面向 Debian 13 的原生 C11 Shadowsocks 2022 服务端

[English](README.md) | 简体中文

轻量、高性能的原生 C11 **Shadowsocks 2022（SIP022 + SIP023）** 服务端，面向 **Debian 13 (Trixie)** 优化（同时兼容 macOS `kqueue` 以便本地开发和测试）。原生支持 **IPv4 + IPv6 双栈**与 **TCP + UDP 全转发**，针对 **YouTube（4K QUIC/HTTP3）**、**Gemini**、**Antigravity** 和 **Google** 服务做了专项调优，与 `shadowsocks-client-remake` 及所有标准 SIP022/SIP023 客户端完全协议兼容。

## 核心特性

- **完整支持 SIP022 + SIP023 协议**：
  - 支持 `2022-blake3-aes-256-gcm`、`2022-blake3-aes-128-gcm`、`2022-blake3-chacha20-poly1305`
  - 支持单用户 PSK 与多用户 **SIP023 扩展身份头（EIH，`iPSK:uPSK`）**（TCP 与 UDP 均支持，密钥链哈希预计算）
  - 内置纯 C BLAKE3 密钥派生，结合 OpenSSL 3 预 fetch `EVP_CIPHER`（`libcrypto`）与 libsodium 硬件加速 AEAD
- **IPv4 + IPv6 双栈（TCP + UDP）**：
  - 默认监听 `::` 且 `IPV6_V6ONLY=0`，单端口同时接入 IPv4 与 IPv6 客户端
  - 每会话独立双栈（`AF_INET` + `AF_INET6`）Full-Cone NAT UDP 转发，采用 **O(1) 哈希会话表**（最多 2,048 会话，默认超时 `300s`）、**Linux `recvmmsg()` / `sendmmsg()` 32 包批量收发**（256 包单 tick 预算）与 **同 worker 多端口共享批处理缓冲**、**预展开 `EVP_CIPHER_CTX`**、带队列上限（每监听 256）且可安全取消的非阻塞异步 DNS 与 4 MiB 监听 / 2 MiB 出站缓冲区（内核 8 MiB / 4 MiB），流畅承载 **YouTube 4K / Google QUIC（HTTP/3）**
- **针对 YouTube / Gemini / Antigravity / Google 专项优化**：
  - **Linux `SO_REUSEPORT` 多核多线程 Worker**（`-w/--workers`，自动按 CPU 核数 1–8 扩展），配合 `-O3` 与 **全套 ELF 二进制安全加固**（`PIE`、`NX`、`Full RELRO`、`Stack Canary`、`FORTIFY_SOURCE=3`），Linux 端采用 `accept4(..., SOCK_NONBLOCK | SOCK_CLOEXEC)`
  - **4 线程常驻 DNS 工作线程池**（每线程 1 MiB 栈）+ **O(1) 2,048 槽哈希缓存**（正向 300s、NXDOMAIN 负缓存 5s，按 `block_private` 策略隔离过滤）、**Linux 每循环共享 `eventfd` 完成队列**（零单次 `pipe()`/`epoll_ctl()`），默认 **IPv4 优先**（`prefer_ipv4: true`）并自动回退 IPv6
  - **零空转 `epoll` + `signalfd` + `eventfd` 事件循环**：内置 **O(log T) 最小堆定时器**、`eventfd` 跨线程即时唤醒（空闲零轮询）、`SS_EV_NONE` 自动摘除防 `EPOLLHUP`/`EPOLLERR` 空转；macOS 自动切换 `kqueue`
  - **2 MiB 双向 TCP 背压**、客户端零拷贝直接 `recv` 入 `c_rx`、超 512 KiB 突发缓冲排空后自动缩回 128 KiB、64 KiB AEAD 分块、**TCP Fast Open**（`qlen=256`、`listen=4096`）、完整 **TCP 半关闭**（`shutdown(SHUT_WR)`）、`TCP_NODELAY`、`CLOCK_MONOTONIC_COARSE` 及 Linux TCP Keepalive（`15s/10s/3`），保障 **Gemini / Antigravity gRPC 与 HTTP/2 长连接** 稳定不掉线
- **抗主动探测与安全加固**：
  - **跨 worker 共享的 64 分片 TCP Salt 重放过滤器**（每端口 16,384 桶、65s 窗口、探测饱和时 fail-closed 拒绝），防止 `SO_REUSEPORT` 多核间重放绕过
  - 单 worker TCP 并发连接上限（`4096`）、AEAD 96-bit Nonce 与 UDP `server_pkt_id` 耗尽保护、`±30s` 时间戳校验与 2048 包 UDP 滑动窗口防重放（**先校验重放再迁移客户端地址**）
  - **全覆盖 SSRF 防护**（默认 `block_private: true`），阻止访问本机回环、RFC1918、`0.0.0.0/8`、`100.64.0.0/10`（CGNAT）、`192.0.0.0/24`、`198.18.0.0/15`、链路本地、组播/保留地址、IPv6 ULA/组播及 IPv4 映射/NAT64（`64:ff9b::/96`）内网目标，同时拒绝含 `\0` 的畸形域名、严格校验 `1..65535` 端口范围、告警过宽配置权限并及时清零敏感密钥缓冲

- **内置 Debian 13 生产级 VPS 运行环境打磨（`v1.2.0`）**：
  - `scripts/install-debian13.sh` 一键集成全套实战调优：BBR + 16 MiB 缓冲（2 GiB VPS 平衡版）、防碰撞 `ip_local_port_range=10240 60000` + 自动写入 `ip_local_reserved_ports`、出口网卡 `fq flow_limit=1000` 持久化（根治高流量 UDP/QUIC 单流尾丢包）、深度 systemd 沙箱（端口 `≥ 1024` 自动零特权能力，叠加 `PrivateDevices`/`RestrictNamespaces`/`SystemCallFilter=@system-service`/`UMask=0077`）、`--upgrade` 重启失败自动回滚旧二进制、内核安全加固 sysctl（`kptr_restrict`/`yama.ptrace_scope`/`send_redirects=0`/`tcp_rfc1337`）、**防锁死**后量子 Ed25519 SSH 加固、UFW 自动启用 + SSH 限速 + 带注释放行、`journald` 100M 上限、`unattended-upgrades`（不自动重启 + 自动清理旧内核与无用依赖）、停用冗余 `tuned.service`，以及可选 `--dns` 持久化

## v1.2.0 更新与优化

- **安全性与抗滥用**：
  - TCP Salt 重放过滤器升级为每端口 **64 分片、跨 worker 共享**结构，探测窗口饱和时采用 **fail-closed 拒绝**策略，消除 `SO_REUSEPORT` 多线程间的重放盲区。
  - 新增单 worker TCP 并发连接上限（`4096`）、UDP 异步 DNS 待解析队列上限（`256`）、AEAD 96-bit Nonce 与 UDP `server_pkt_id` 耗尽保护；配置读取改用 `fstat()` 校验常规文件并告警过宽权限，PID/日志文件采用 `O_NOFOLLOW | O_CLOEXEC` 打开，敏感密钥与配置缓冲使用后通过 `sodium_memzero()` 清零。
- **稳定性与资源管理**：
  - DNS 缓存改为缓存未过滤的原始候选地址、输出时再按 `block_private` 过滤，避免不同策略端口间互相污染缓存。
  - Linux 事件循环新增 `eventfd` 跨线程即时唤醒（空闲时零 500ms 轮询）、worker 退出时显式释放线程局部 OpenSSL `EVP_CIPHER_CTX`、日志级别改为原子读取，`stop` 子命令增加进程退出校验。
- **性能优化**：
  - Linux `epoll` 定时器由链表扫描重构为 **O(log T) 最小堆**（超时计算 `O(1)`）。
  - Linux 异步 DNS 改用**每循环共享 `eventfd` 完成队列**（省去单次查询 `pipe()`/`epoll_ctl()`）；TCP 接入改用 `accept4(..., SOCK_NONBLOCK | SOCK_CLOEXEC)` 并将 `ss_now_ms()` 移出热路径循环；UDP 维护定时器支持空闲早退，多端口场景下同一 worker 共享一份批处理缓冲（每增加一个端口每个 worker 节省约 4 MiB 内存）。
- **Debian 13 部署与构建**：
  - 进一步加固 `ss2022-server.service` 与模板单元（`PrivateDevices`、`ProtectClock`、`ProtectKernelLogs`、`RestrictNamespaces`、`LockPersonality`、`SystemCallFilter=@system-service`、`UMask=0077`）。
  - `scripts/install-debian13.sh` 支持 `server_port` 别名及 `--upgrade` 重启失败自动回滚；`Makefile` 支持 `PREFIX`/`DESTDIR` 与 macOS 依赖自动探测；`scripts/package.sh` 补充 `iproute2` 依赖与卸载清理。

## Debian 13 (Trixie) 快速上手

### 一键打包与安装（推荐）

在 Mac（或本机）打包干净的源码发布包：

```bash
make package
# 生成 dist/ss2022-server-1.2.0.tar.gz
scp dist/ss2022-server-1.2.0.tar.gz root@你的服务器IP:/tmp/
```

登录 Debian 13 解压并运行一键安装脚本（推荐使用 `60123,60234` 等高位端口，既可避免知名端口限速，又可自动剥离 `CAP_NET_BIND_SERVICE` 特权能力）：

```bash
tar -xzf /tmp/ss2022-server-1.2.0.tar.gz -C /tmp
cd /tmp/ss2022-server-1.2.0
sudo bash scripts/install-debian13.sh --ports 60123,60234

# 可选：同时指定并持久化适合所在机房的最优上游 DNS：
sudo bash scripts/install-debian13.sh --ports 60123,60234 --dns 8.8.8.8,1.1.1.1

# 跳过宿主机 VPS 加固（仅安装 ss2022-server + BBR/fq + 防火墙）：
sudo bash scripts/install-debian13.sh --ports 60123,60234 --no-vps-tune

# 已有服务器原地平滑升级（完整保留 /etc/ss2022/server.json 及现有 SSH/UFW 设置）：
sudo bash scripts/install-debian13.sh --upgrade
```

#### `scripts/install-debian13.sh` 默认一键完成项

| 维度 | 默认自动配置内容 | 跳过 / 自定义参数 |
| :--- | :--- | :--- |
| **编译与服务沙箱** | `-O3` 全套 ELF 加固（`PIE`/`NX`/`Full RELRO`/`Canary`/`FORTIFY_SOURCE=3`）+ `make test`、专用 `ss2022` 系统用户、`0640` 权限、深度 systemd 沙箱（端口全部 `≥ 1024` 自动零特权能力） | `--upgrade`、`--force` |
| **网络与 QUIC 队列** | `tcp_bbr` + `fq`、16 MiB 缓冲、`tcp_fastopen=3`、`ip_local_port_range=10240 60000`、自动 `ip_local_reserved_ports`、持久化 `ss2022-fq-tuning.service`（自动识别主出口网卡并设 `fq flow_limit=1000`） | `--no-bbr`、`--fq-flow-limit <N>` |
| **防火墙（UFW）** | 自动安装并启用 UFW（默认拒绝入站）、自动识别当前 SSH 端口并设 `ufw limit` 防锁死、带注释放行所有 ss2022 TCP+UDP 端口 | `--no-firewall` |
| **SSH 后量子加固** | 写入 `00-hardening.conf`（`mlkem768x25519-sha256,sntrup761x25519-sha512`、`aes256-gcm`、仅 `ssh-ed25519`、禁密码、`LoginGraceTime 30`、`MaxAuthTries 3`）。**内置防锁死保护**：未检测到 `ssh-ed25519` 公钥时自动跳过禁密码/Ed25519 限制；`sshd -t` 校验失败自动回滚 | `--no-ssh-harden`、`--no-vps-tune` |
| **系统安全与运维** | `99-security-hardening.conf`（`kptr_restrict=1`/`yama.ptrace_scope=1`/`send_redirects=0`/`tcp_rfc1337=1`）、`journald` 100M/1 个月限额、`unattended-upgrades`（安全更新、不自动重启、自动清理旧内核与无用依赖）、停用冗余 `tuned.service` | `--no-vps-tune` |
| **上游 DNS** | 默认保持宿主机原有 DNS，适配不同地区/机房 VPS | `--dns 8.8.8.8,1.1.1.1` |

也可以在 Debian 13 上运行 `make deb` 生成原生 `.deb` 安装包（输出 `dist/ss2022-server_<version>_<arch>.deb`）。

### 手动分步编译

### 1. 安装编译依赖

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev libsodium-dev libjson-c-dev
```

### 2. 编译与测试

```bash
make clean && make all
make test
```

> 在常规 Linux 或 macOS 终端中执行 `make test`，将运行核心单元测试（Salt 重放过滤、SIP023 EIH、SSRF 过滤、全部 3 种 AEAD 算法）以及 `::`、`::1`、`127.0.0.1` 的真实回环端到端 TCP + UDP 测试。

### 3. 生成密钥并创建 `server.json`

```bash
./bin/ss2022-server keygen 2022-blake3-aes-256-gcm
```

复制示例配置到 `/etc/ss2022/server.json` 并填入生成的密钥：

```bash
sudo mkdir -p /etc/ss2022
sudo cp configs/server.example.json /etc/ss2022/server.json
sudo nano /etc/ss2022/server.json
```

单用户 `/etc/ss2022/server.json` 示例：

```json
{
  "listen": "::",
  "port": 8388,
  "ipv6_only": false,
  "method": "2022-blake3-aes-256-gcm",
  "password": "替换为_keygen_生成的32字节Base64密钥",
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
```

多端口配置（`/etc/ss2022/server.json`，参考 `configs/server.multiport.example.json`）—— **单进程共享一个 `epoll` 事件循环** 最多同时监听 64 个端口，每个端口可独立设置密钥、加密算法、标签或 SIP023 `users[]`：

```json
{
  "listen": "::",
  "method": "2022-blake3-aes-256-gcm",
  "enable_tcp": true,
  "enable_udp": true,
  "prefer_ipv4": true,
  "block_private": true,
  "tcp_fast_open": true,
  "udp_timeout": 300,
  "servers": [
    { "tag": "la-main",   "port": 8388, "password": "KEY_1_BASE64" },
    { "tag": "la-backup", "port": 8443, "password": "KEY_2_BASE64" },
    { "tag": "la-mobile", "port": 9000, "method": "2022-blake3-chacha20-poly1305", "password": "KEY_3_BASE64" }
  ]
}
```

多用户 SIP023（`iPSK:uPSK`）配置示例：

```json
{
  "listen": "::",
  "port": 8388,
  "method": "2022-blake3-aes-256-gcm",
  "password": "服务端_iPSK_Base64",
  "users": [
    { "name": "alice", "password": "用户alice_uPSK_Base64" },
    { "name": "bob",   "password": "用户bob_uPSK_Base64" }
  ],
  "prefer_ipv4": true,
  "block_private": true
}
```

### 4. 生成客户端 `ss://` 导入链接

```bash
# 自动为配置中的每个端口（及每个 SIP023 用户）逐行输出 ss:// 链接
./bin/ss2022-server uri -c /etc/ss2022/server.json -H 203.0.113.10

# 或使用 VPS 公网 IPv6
./bin/ss2022-server uri -c /etc/ss2022/server.json -H 2605:52c0:2:451::1
```

在 macOS 客户端 `shadowsocks-client-remake` 中直接导入：

```bash
./bin/ss2022 node add "ss://..."
```

## 生产环境部署（systemd + BBR + 防火墙）

### 1. 安装二进制并启用 `systemd` 服务

```bash
sudo make install
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ss2022 2>/dev/null || true
sudo chown -R root:ss2022 /etc/ss2022 && sudo chmod 0750 /etc/ss2022 && sudo chmod 0640 /etc/ss2022/server.json
sudo cp deploy/ss2022-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ss2022-server
sudo systemctl status ss2022-server
```

查看实时日志：

```bash
sudo journalctl -u ss2022-server -f
```

### 2. 开启 TCP BBR、`fq flow_limit`、内核安全加固与 16 MiB 缓冲区

`deploy/sysctl-bbr.conf` 已内置 `fq` + `bbr`、**16 MiB** TCP/UDP 缓冲区上限（`rmem_max`/`wmem_max=16777216`、`rmem_default`/`wmem_default=262144`，专为 2 GiB 内存小鸡平衡避免撞穿 `tcp_mem`；4 GiB+ 内存主机可按需调至 `33554432`）、针对 Gemini/Antigravity gRPC 长连接与多端口高并发的调优（`tcp_fastopen=3`、`tcp_slow_start_after_idle=0`、`tcp_notsent_lowat=16384`、`tcp_window_scaling/timestamps/sack/tw_reuse=1`、`tcp_fin_timeout=15`、`somaxconn=8192`、`netdev_max_backlog=16384`、`tcp_max_syn_backlog=8192`），以及防端口碰撞的临时端口范围（`ip_local_port_range=10240 60000`）。

配合 `deploy/ss2022-fq-tuning.service`（将主出口网卡 `fq` 的 `flow_limit` 从默认 `100p` 提至 `1000p`，消除大流量 QUIC/UDP 突发单流尾丢包）与 `deploy/sysctl-security-hardening.conf`：

```bash
sudo modprobe tcp_bbr 2>/dev/null || true
sudo cp deploy/sysctl-bbr.conf /etc/sysctl.d/99-ss2022-bbr.conf
sudo cp deploy/sysctl-security-hardening.conf /etc/sysctl.d/99-security-hardening.conf
sudo sysctl --system

sudo install -D -m 0755 deploy/tune-fq-flow-limit.sh /usr/local/sbin/tune-fq-flow-limit.sh
sudo cp deploy/ss2022-fq-tuning.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ss2022-fq-tuning.service
```

> **Debian 13 系统检查建议**：确认 NTP 时间同步正常（`timedatectl status` 显示 `System clock synchronized: yes`，SIP022 强制校验 `±30s` 时间戳），可用 `systemd-analyze security ss2022-server.service` 检查深度沙箱评分（端口 `≥ 1024` 零特权能力 + 系统调用/设备/命名空间隔离），并按机房位置配置就近高速 DNS（例如安装时传 `--dns 8.8.8.8,1.1.1.1`）。

### 3. 放行防火墙 TCP 与 UDP 端口

使用 `ufw`（先对 SSH 设限速，再带注释放行 ss2022 端口）：

```bash
sudo ufw limit 22/tcp comment 'SSH rate-limit'
sudo ufw allow 60123/tcp comment 'ss2022-60123'
sudo ufw allow 60123/udp comment 'ss2022-60123'
sudo ufw enable
```

或使用 `nftables`（Debian 13 默认）：

```bash
sudo nft add rule inet filter input tcp dport 60123 accept
sudo nft add rule inet filter input udp dport 60123 accept
```

## 命令行参数说明

```text
ss2022-server <command> [options]
```

| 子命令 | 说明 |
| :--- | :--- |
| `run [-c server.json]` | 前台运行（推荐用于 `systemd` 托管与调试） |
| `start [-c server.json]` | 后台守护进程模式启动（自动写入 PID 文件） |
| `stop [--pid-file path]` | 停止后台守护进程 |
| `status [--pid-file path]` | 查看后台进程运行状态与 PID |
| `keygen [method]` | 为指定算法生成随机 Base64 PSK 密钥 |
| `uri -c server.json [-H host]` | 输出单用户或全部 SIP023 用户的 `ss://` 导入链接 |

### 常用选项

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-c, --config <path>` | — | JSON 配置文件路径 |
| `-b, --listen <ip>` | `::` | 监听地址（`::` 同时监听 IPv4 与 IPv6） |
| `-p, --port <port>` | `8388` | 监听的 TCP 与 UDP 端口 |
| `-m, --method <cipher>` | `2022-blake3-aes-256-gcm` | SIP022 加密算法（`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`） |
| `-k, --password <psk>` | — | Base64 PSK（或 `iPSK:uPSK` 密钥链） |
| `-w, --workers <N>` | `0`（自动） | Linux `SO_REUSEPORT` 工作线程数（`0` = 自动按 CPU 核数 1–8） |
| `--ipv6-only` | `false` | 监听 IPv6 时设置 `IPV6_V6ONLY=1` |
| `--ipv4-only` | `false` | 强制所有出站连接仅使用 IPv4 |
| `--prefer-ipv6` | `false` | 优先使用 IPv6 出站（默认优先 IPv4，更适合 Google/YouTube） |
| `--allow-private` | `false` | 关闭 SSRF 防护（允许访问 `127.0.0.0/8`、内网、`::1`，仅用于本地测试） |
| `--no-tcp` / `--no-udp` | `false` | 单独禁用 TCP 或 UDP 转发 |
| `--pid-file <path>` | `/tmp/ss2022-server.pid` | 守护进程 PID 文件路径 |
| `--log-file <path>` | stderr | 守护进程日志文件路径 |
| `-H, --host <ip/domain>` | — | `uri` 子命令使用的公网 IP 或域名 |
| `-v, --verbose` | `false` | 开启 `DEBUG` 级别日志 |

## 目录结构

```text
shadowsocks-server-remake/
├── Makefile                        # 自动识别 Linux（-O3 + PIE/Full RELRO/Canary/FORTIFY=3 加固）与 macOS 编译
├── include/ss2022_srv.h            # 公共类型、缓冲区、Socket、SSRF 与字节序工具
├── third_party/blake3/             # 纯 C BLAKE3 实现
├── src/
│   ├── main.c                      # CLI、多核 SO_REUSEPORT Worker、守护进程控制、keygen 与 uri
│   ├── common/                     # 日志、动态缓冲区、IPv4/IPv6/SOCKS 地址编解码与 SSRF 过滤
│   ├── config/                     # JSON 配置解析与 SIP022/SIP023 密钥校验
│   ├── crypto/                     # BLAKE3 KDF、OpenSSL/libsodium AEAD、Salt 重放过滤、EIH
│   ├── event/                      # Linux 原生 epoll + signalfd / macOS kqueue 事件循环
│   └── server/                     # IPv4 优先异步 DNS、TCP 转发（支持半关闭）、UDP Full-Cone 转发
├── configs/
│   ├── server.example.json         # 单端口示例配置
│   └── server.multiport.example.json # 多端口（servers[]）示例配置
├── deploy/
│   ├── ss2022-server.service            # 深度沙箱加固的 systemd 单元（端口 >= 1024 零特权能力 + 严格系统调用隔离）
│   ├── ss2022-server@.service           # 沙箱加固的 systemd 多实例模板单元
│   ├── ss2022-fq-tuning.service         # 开机持久化主出口网卡 fq flow_limit=1000 调优服务
│   ├── tune-fq-flow-limit.sh            # 自动识别出口网卡并调优 mq/fq flow_limit 的脚本
│   ├── sysctl-bbr.conf                  # BBR + 16 MiB 缓冲 + 防碰撞临时端口范围 sysctl 配置
│   ├── sysctl-security-hardening.conf   # 轻量内核与 TCP 安全加固（kptr、yama、rfc1337）
│   ├── sshd-hardening.conf              # 后量子 KEX + 纯 Ed25519 + LoginGraceTime 30 SSH 加固模板
│   ├── journald-size-limit.conf         # systemd-journald 100M / 1 个月磁盘限额
│   └── unattended-upgrades-local        # 安全补丁自动更新（不自动重启、自动清理旧内核与无用依赖）
├── deploy-ss-rust/
│   ├── deploy-ss-rust.sh                # Debian 13 shadowsocks-rust 一键部署参考脚本
│   └── README.rust.md                   # Shadowsocks-Rust 部署指南
├── scripts/
│   ├── install-debian13.sh              # Debian 13 一键编译安装、VPS 全套加固调优与 --upgrade 脚本
│   └── package.sh                       # 源码 .tar.gz 与 Debian .deb 打包脚本
└── tests/test_server.c             # 单元测试 + 回环端到端 TCP/UDP/重放防护测试
```

## 备选方案：Shadowsocks-Rust 部署指南

如果希望在 Debian 13 (x86_64) 上部署官方 Rust 版 `shadowsocks-rust` 服务端，可直接参考仓库内附带的 [Debian 13 Shadowsocks-Rust 部署指南（`deploy-ss-rust/README.rust.md`）](deploy-ss-rust/README.rust.md)。
