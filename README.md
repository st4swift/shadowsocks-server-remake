# ss2022-server — Native C11 Shadowsocks 2022 Server for Debian 13

English | [简体中文](README.zh-CN.md)

A lightweight, high-performance, native C11 **Shadowsocks 2022 (SIP022 + SIP023)** server built for **Debian 13 (Trixie)** (with macOS `kqueue` support for local development and testing). Designed for dual-stack **IPv4 + IPv6** **TCP + UDP** proxying, tuned for **YouTube (4K QUIC/HTTP3)**, **Gemini**, **Antigravity**, and **Google** services, and 100% wire-compatible with `shadowsocks-client-remake` and standard SIP022/SIP023 clients.

## Features

- **Full SIP022 + SIP023 Protocol Support**:
  - Ciphers: `2022-blake3-aes-256-gcm`, `2022-blake3-aes-128-gcm`, `2022-blake3-chacha20-poly1305`
  - Single-user PSK and multi-user **SIP023 Extensible Identity Header (EIH)** (`iPSK:uPSK`) for both TCP and UDP (with precomputed PSK hashes)
  - Built-in pure-C BLAKE3 key derivation + OpenSSL 3 pre-fetched `EVP_CIPHER` (`libcrypto`) / libsodium hardware-accelerated AEAD
- **Dual-Stack IPv4 + IPv6 (TCP + UDP)**:
  - Single socket listens on `::` with `IPV6_V6ONLY=0` by default, accepting both IPv4 and IPv6 clients simultaneously
  - Full-Cone NAT per-session dual-stack UDP relay (`AF_INET` + `AF_INET6`) with **O(1) hash session table** (up to 2,048 sessions, `300s` default timeout), **Linux `recvmmsg()` / `sendmmsg()` 32-packet batching** (256-packet tick budget) with **per-worker shared batch buffers** across multi-port listeners, **pre-expanded `EVP_CIPHER_CTX`**, non-blocking async DNS (capped at 256 pending queries per listener) with clean shutdown cancellation, and 4 MiB listen / 2 MiB outbound socket buffers (8 MiB / 4 MiB kernel) for smooth **YouTube 4K / Google QUIC (HTTP/3)**
- **Tuned for YouTube, Gemini, Antigravity & Google**:
  - **Multi-core Linux `SO_REUSEPORT` worker threads** (`-w/--workers`, auto-scaled 1–8 CPU cores) compiled with `-O3` and **full ELF hardening** (`PIE`, `NX`, `Full RELRO`, `Stack Canary`, `FORTIFY_SOURCE=3`), using `accept4(..., SOCK_NONBLOCK | SOCK_CLOEXEC)` on Linux
  - **Bounded 4-thread persistent DNS worker pool** (1 MiB stack each) with **O(1) 2,048-entry hashed cache** (`300s` positive TTL, `5s` NXDOMAIN negative cache, policy-isolated `block_private` filtering), **per-loop `eventfd` completion queue** on Linux (zero per-query `pipe()`/`epoll_ctl()`), and **IPv4-first** outbound resolution (`prefer_ipv4: true`) with automatic IPv6 fallback
  - **Zero-spin `epoll` + `signalfd` + `eventfd` event loop** with **O(log T) min-heap timers**, instant cross-thread `eventfd` wakeup (zero idle polling), automatic `SS_EV_NONE` unregistering (no `EPOLLHUP`/`EPOLLERR` spin), and macOS `kqueue` fallback
  - **2 MiB bidirectional TCP backpressure**, zero-copy client `recv` directly into `c_rx`, automatic shrink-back for drained burst buffers (`>512 KiB` → `128 KiB`), 64 KiB AEAD chunks, **TCP Fast Open** (`qlen=256`, `listen=4096`), proper **TCP half-close** (`shutdown(SHUT_WR)`), `TCP_NODELAY`, `CLOCK_MONOTONIC_COARSE`, and Linux TCP keepalive (`15s/10s/3`) for long-lived **Gemini / Antigravity gRPC & HTTP/2** streams
- **Active-Probe & Abuse Hardening**:
  - **Cross-worker shared 64-shard TCP Salt Replay Filter** (16,384 buckets per listener port, 65s window, fail-closed on probe saturation) rejecting handshake replay probes across `SO_REUSEPORT` workers
  - Per-worker TCP connection cap (`4096`), AEAD 96-bit nonce / UDP `server_pkt_id` exhaustion guards, `±30s` timestamp validation, and 2048-packet UDP sliding-window anti-replay (enforced **before** client address migration to prevent spoofed-replay session hijacking)
  - **Comprehensive SSRF protection** (`block_private: true` by default) blocking loopback, RFC1918, `0.0.0.0/8`, `100.64.0.0/10` (CGNAT), `192.0.0.0/24`, `198.18.0.0/15`, link-local, multicast/reserved, IPv6 ULA/multicast, and IPv4-mapped/NAT64 (`64:ff9b::/96`) private targets, plus NUL-byte domain rejection, strict `1..65535` port validation, world-readable config warnings, and sensitive key zeroization

- **Production Debian 13 VPS Hardening & Tuning Built-In (`v1.2.0`)**:
  - **One-click VPS optimization** in `scripts/install-debian13.sh`: BBR + 16 MiB socket buffers (balanced for 2 GiB VPS), collision-free `ip_local_port_range=10240 60000` + automatic `ip_local_reserved_ports`, persistent NIC `fq flow_limit=1000` (eliminates single-flow QUIC/UDP tail drops), deep systemd sandbox (zero capabilities for ports `≥ 1024`, `PrivateDevices`, `RestrictNamespaces`, `SystemCallFilter=@system-service`, `UMask=0077`), automatic binary rollback if `--upgrade` restart fails, kernel security sysctl (`kptr_restrict`, `yama.ptrace_scope`, `send_redirects=0`, `tcp_rfc1337`), anti-lockout post-quantum Ed25519 SSH hardening, UFW auto-enable with SSH rate-limiting, `journald` 100M cap, `unattended-upgrades` (no auto-reboot + unused kernel/dep cleanup), `tuned.service` cleanup, and optional persistent `--dns`

## What's New in v1.2.0

- **Security & Anti-Abuse**:
  - Upgraded the TCP Salt Replay Filter to a **64-shard cross-worker shared** table per listener port with **fail-closed** protection on probe saturation (eliminating cross-worker replay gaps under `SO_REUSEPORT`).
  - Added per-worker TCP connection caps (`4096`), UDP pending async DNS queue caps (`256`), AEAD 96-bit nonce and UDP `server_pkt_id` exhaustion guards, `fstat()` regular-file + world-readable config permission checks, `O_NOFOLLOW | O_CLOEXEC` for PID and log files, and `sodium_memzero()` scrubbing for transient key/config buffers.
- **Stability & Resource Management**:
  - Isolated `block_private` filtering from shared DNS cache storage so mixed-policy listeners never poison each other's cache.
  - Added Linux `eventfd` wakeup to `ss_loop_stop()` (eliminating idle 500ms polling wakeups), explicit thread-local OpenSSL `EVP_CIPHER_CTX` cleanup on worker exit, atomic log-level checks, and exit verification in the `stop` subcommand.
- **Performance**:
  - Replaced Linux `epoll` timer linked-list scans with an **O(log T) min-heap** (`O(1)` timeout lookup).
  - Replaced per-query async DNS `pipe()` with a **per-loop `eventfd` completion queue** on Linux, switched TCP accepts to `accept4(..., SOCK_NONBLOCK | SOCK_CLOEXEC)`, hoisted `ss_now_ms()` out of hot TCP I/O loops, added idle early-return to UDP maintenance, and shared one UDP `recvmmsg`/`sendmmsg` batch buffer per worker across multi-port listeners (~4 MiB saved per extra port per worker).
- **Debian 13 Deployment & Build**:
  - Hardened both systemd units (`PrivateDevices`, `ProtectClock`, `ProtectKernelLogs`, `RestrictNamespaces`, `LockPersonality`, `SystemCallFilter=@system-service`, `UMask=0077`).
  - Added `server_port` alias recognition and automatic binary rollback on `--upgrade` restart failure in `scripts/install-debian13.sh`, `PREFIX`/`DESTDIR` support in `Makefile`, and `iproute2` + `ss2022-fq-tuning.service` cleanup in `scripts/package.sh`.

## Quick Start on Debian 13 (Trixie)

### One-Click Packaging & Installation (Recommended)

On your Mac (or Linux), package a clean release tarball:

```bash
make package
# Creates dist/ss2022-server-1.2.0.tar.gz
scp dist/ss2022-server-1.2.0.tar.gz root@YOUR_SERVER_IP:/tmp/
```

On Debian 13, unpack and run the one-click installer (high ports such as `60123,60234` are recommended to avoid privileged-port capabilities and well-known port throttling):

```bash
tar -xzf /tmp/ss2022-server-1.2.0.tar.gz -C /tmp
cd /tmp/ss2022-server-1.2.0
sudo bash scripts/install-debian13.sh --ports 60123,60234

# Optional: also pin fastest upstream DNS for your VPS region (persisted across reboots):
sudo bash scripts/install-debian13.sh --ports 60123,60234 --dns 8.8.8.8,1.1.1.1

# Skip host-level VPS tuning (only install ss2022-server + BBR/fq + firewall):
sudo bash scripts/install-debian13.sh --ports 60123,60234 --no-vps-tune

# In-place upgrade on an existing server (preserves /etc/ss2022/server.json, SSH & UFW untouched):
sudo bash scripts/install-debian13.sh --upgrade
```

#### What `scripts/install-debian13.sh` Configures Automatically

| Layer | Configuration Applied by Default | Opt-Out / Override Flag |
| :--- | :--- | :--- |
| **Build & Service** | Hardened `-O3` build (`PIE`/`NX`/`Full RELRO`/`Canary`/`FORTIFY_SOURCE=3`), `make test`, dedicated `ss2022` user, `0640` config, deep systemd sandbox (drops `CAP_NET_BIND_SERVICE` when all ports `≥ 1024`) | `--upgrade`, `--force` |
| **Network & QUIC** | `tcp_bbr` + `fq`, 16 MiB buffers, `tcp_fastopen=3`, `ip_local_port_range=10240 60000`, auto `ip_local_reserved_ports`, persistent `ss2022-fq-tuning.service` (`fq flow_limit=1000` on auto-detected egress NIC) | `--no-bbr`, `--fq-flow-limit <N>` |
| **Firewall (UFW)** | Auto-installs/enables UFW (`deny incoming`), auto-detects SSH port(s) and applies `ufw limit`, opens annotated TCP+UDP ss2022 ports | `--no-firewall` |
| **SSH Hardening** | Installs `00-hardening.conf` (PQ KEX `mlkem768x25519-sha256,sntrup761x25519-sha512`, `aes256-gcm`, `ssh-ed25519`-only, `PasswordAuthentication no`, `LoginGraceTime 30`, `MaxAuthTries 3`). **Anti-lockout guard**: skips password/Ed25519 lock if no `ssh-ed25519` key is found in `authorized_keys`, and auto-rolls back if `sshd -t` fails | `--no-ssh-harden`, `--no-vps-tune` |
| **VPS Hygiene** | `99-security-hardening.conf` (`kptr_restrict=1`, `yama.ptrace_scope=1`, `send_redirects=0`, `tcp_rfc1337=1`), `journald` 100M cap, `unattended-upgrades` (security patches, no auto-reboot, auto-clean old kernels/deps), disables redundant `tuned.service` | `--no-vps-tune` |
| **Upstream DNS** | Left untouched by default to respect regional VPS topology | `--dns 8.8.8.8,1.1.1.1` |

You can also build a native `.deb` package on Debian 13 with `make deb` (outputs `dist/ss2022-server_<version>_<arch>.deb`).

### Manual Step-by-Step Build

### 1. Install Build Dependencies

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev libsodium-dev libjson-c-dev
```

### 2. Compile and Run Tests

```bash
make clean && make all
make test
```

> On a standard Linux or macOS terminal, `make test` runs both unit tests (Salt Replay Filter, SIP023 EIH, SSRF filter, all 3 AEAD ciphers) and live loopback E2E TCP + UDP tests across `::`, `::1`, and `127.0.0.1`.

### 3. Generate a Key and Create `server.json`

```bash
./bin/ss2022-server keygen 2022-blake3-aes-256-gcm
```

Copy `configs/server.example.json` to `/etc/ss2022/server.json` and paste your generated key:

```bash
sudo mkdir -p /etc/ss2022
sudo cp configs/server.example.json /etc/ss2022/server.json
sudo nano /etc/ss2022/server.json
```

Minimal single-user `/etc/ss2022/server.json`:

```json
{
  "listen": "::",
  "port": 8388,
  "ipv6_only": false,
  "method": "2022-blake3-aes-256-gcm",
  "password": "YOUR_BASE64_32BYTE_KEY",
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

Multi-port configuration (`/etc/ss2022/server.json`, see `configs/server.multiport.example.json`) — runs up to 64 ports in a **single process** sharing one `epoll` loop, with per-port password, cipher, tag, or SIP023 `users[]`:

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

Multi-user SIP023 (`iPSK:uPSK`) configuration example:

```json
{
  "listen": "::",
  "port": 8388,
  "method": "2022-blake3-aes-256-gcm",
  "password": "SERVER_IPSK_BASE64",
  "users": [
    { "name": "alice", "password": "ALICE_UPSK_BASE64" },
    { "name": "bob",   "password": "BOB_UPSK_BASE64" }
  ],
  "prefer_ipv4": true,
  "block_private": true
}
```

### 4. Generate Client `ss://` URI

```bash
# Prints one ss:// URI per configured port (and per SIP023 user)
./bin/ss2022-server uri -c /etc/ss2022/server.json -H 203.0.113.10

# Or using your VPS public IPv6
./bin/ss2022-server uri -c /etc/ss2022/server.json -H 2605:52c0:2:451::1
```

Import the printed `ss://...` URI directly into `shadowsocks-client-remake`:

```bash
./bin/ss2022 node add "ss://..."
```

## Production Deployment (systemd + BBR + Firewall)

### 1. Install Binary & Enable `systemd` Service

```bash
sudo make install
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ss2022 2>/dev/null || true
sudo chown -R root:ss2022 /etc/ss2022 && sudo chmod 0750 /etc/ss2022 && sudo chmod 0640 /etc/ss2022/server.json
sudo cp deploy/ss2022-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ss2022-server
sudo systemctl status ss2022-server
```

View live logs:

```bash
sudo journalctl -u ss2022-server -f
```

### 2. Enable TCP BBR, `fq flow_limit`, Kernel Hardening & 16 MiB Buffers

`deploy/sysctl-bbr.conf` enables `fq` + `bbr`, **16 MiB** TCP/UDP socket buffer ceilings (`rmem_max`/`wmem_max=16777216`, `rmem_default`/`wmem_default=262144` — tuned for 2 GiB VPSes so high-BDP bursts do not exhaust default `tcp_mem`; on 4+ GiB RAM hosts you can raise the ceiling to `33554432`), low-latency high-concurrency tuning (`tcp_fastopen=3`, `tcp_slow_start_after_idle=0`, `tcp_notsent_lowat=16384`, `tcp_window_scaling/timestamps/sack/tw_reuse=1`, `tcp_fin_timeout=15`, `somaxconn=8192`, `netdev_max_backlog=16384`, `tcp_max_syn_backlog=8192`), and a collision-free ephemeral port ceiling (`ip_local_port_range=10240 60000`).

Pair it with `deploy/ss2022-fq-tuning.service` (raises `fq flow_limit` from default `100p` to `1000p` on the primary egress NIC so high-throughput QUIC/UDP traffic experiences zero qdisc flow-limit drops) and `deploy/sysctl-security-hardening.conf`:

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

> **Debian 13 OS checklist**: Ensure NTP clock sync is active (`timedatectl status` -> `System clock synchronized: yes`, required by SIP022 `±30s` timestamp checks), verify `systemd-analyze security ss2022-server.service` (strict sandbox with zero capabilities when all ports `≥ 1024`), and use a low-latency DNS resolver for your VPS region (e.g. `--dns 8.8.8.8,1.1.1.1`).

### 3. Open Both TCP and UDP Ports in Firewall

Using `ufw` (rate-limit SSH first, then open your ss2022 ports with comments):

```bash
sudo ufw limit 22/tcp comment 'SSH rate-limit'
sudo ufw allow 60123/tcp comment 'ss2022-60123'
sudo ufw allow 60123/udp comment 'ss2022-60123'
sudo ufw enable
```

Or using `nftables` (Debian 13 default):

```bash
sudo nft add rule inet filter input tcp dport 60123 accept
sudo nft add rule inet filter input udp dport 60123 accept
```

## CLI Reference

```text
ss2022-server <command> [options]
```

| Command | Description |
| :--- | :--- |
| `run [-c server.json]` | Run in foreground (recommended for `systemd` and debugging) |
| `start [-c server.json]` | Start as a background daemon (writes PID file) |
| `stop [--pid-file path]` | Stop the running background daemon |
| `status [--pid-file path]` | Show daemon running state and PID |
| `keygen [method]` | Generate a cryptographically random Base64 PSK for the chosen cipher |
| `uri -c server.json [-H host]` | Output SIP002/SIP022 `ss://` URI(s) for single-user or all SIP023 users |

### Common Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c, --config <path>` | — | Path to JSON config file |
| `-b, --listen <ip>` | `::` | Bind address (`::` listens on both IPv4 & IPv6) |
| `-p, --port <port>` | `8388` | Listening TCP and UDP port |
| `-m, --method <cipher>` | `2022-blake3-aes-256-gcm` | SIP022 cipher (`aes-128-gcm`, `aes-256-gcm`, `chacha20-poly1305`) |
| `-k, --password <psk>` | — | Base64 PSK (or `iPSK:uPSK` chain) |
| `-w, --workers <N>` | `0` (auto) | Worker threads on Linux `SO_REUSEPORT` (`0` = auto CPU cores, capped at 8) |
| `--ipv6-only` | `false` | Set `IPV6_V6ONLY=1` on IPv6 listen socket |
| `--ipv4-only` | `false` | Force all outbound connections to IPv4 only |
| `--prefer-ipv6` | `false` | Prefer IPv6 outbound over IPv4 (default prefers IPv4 for Google/YouTube) |
| `--allow-private` | `false` | Disable SSRF protection (allow outbound to `127.0.0.0/8`, RFC1918, `::1`) |
| `--no-tcp` / `--no-udp` | `false` | Disable TCP or UDP relay individually |
| `--pid-file <path>` | `/tmp/ss2022-server.pid` | PID file path for `start`/`stop`/`status` |
| `--log-file <path>` | stderr | Log file path in daemon mode |
| `-H, --host <ip/domain>` | — | Public host used by `uri` subcommand |
| `-v, --verbose` | `false` | Enable `DEBUG` logging |

## Project Structure

```text
shadowsocks-server-remake/
├── Makefile                        # Linux (Debian 13) hardened (-O3, PIE, Full RELRO, Canary, FORTIFY=3) + macOS build
├── include/ss2022_srv.h            # Shared types, buffers, sockets, SSRF & endian helpers
├── third_party/blake3/             # Pure-C BLAKE3 implementation
├── src/
│   ├── main.c                      # CLI, multi-core SO_REUSEPORT workers, daemon control, keygen, uri
│   ├── common/                     # Logging, dynamic buffers, IPv4/IPv6/SOCKS address & SSRF filter
│   ├── config/                     # JSON config parser & SIP022/SIP023 key validation
│   ├── crypto/                     # BLAKE3 KDF, OpenSSL/libsodium AEAD, Salt Replay Filter, EIH
│   ├── event/                      # Native Linux epoll + signalfd / macOS kqueue event loop
│   └── server/                     # Async IPv4-first DNS, TCP relay (half-close), UDP Full-Cone relay
├── configs/
│   ├── server.example.json         # Single-port example configuration
│   └── server.multiport.example.json # Multi-port (servers[]) example configuration
├── deploy/
│   ├── ss2022-server.service            # Deeply sandboxed systemd unit (zero capabilities for ports >= 1024)
│   ├── ss2022-server@.service           # Sandboxed systemd template unit for per-config instances
│   ├── ss2022-fq-tuning.service         # Oneshot boot unit for persistent NIC fq flow_limit=1000 tuning
│   ├── tune-fq-flow-limit.sh            # Auto-detect egress NIC & tune mq/fq flow_limit for UDP/QUIC
│   ├── sysctl-bbr.conf                  # BBR + 16 MiB buffers + collision-free ephemeral port range
│   ├── sysctl-security-hardening.conf   # Lightweight kernel & TCP hardening (kptr, yama, rfc1337)
│   ├── sshd-hardening.conf              # Post-quantum KEX + Ed25519-only + LoginGraceTime 30 SSH template
│   ├── journald-size-limit.conf         # systemd-journald 100M / 1month disk cap
│   └── unattended-upgrades-local        # Automatic security patches (no auto-reboot, clean old kernels/deps)
├── deploy-ss-rust/
│   ├── deploy-ss-rust.sh                # Reference one-click shadowsocks-rust script for Debian 13
│   └── README.rust.md                   # Shadowsocks-Rust deployment guide (Chinese)
├── scripts/
│   ├── install-debian13.sh              # One-click Debian 13 installer, VPS hardener, fq tuner & --upgrade script
│   └── package.sh                       # Portable .tar.gz and Debian .deb packager
└── tests/test_server.c             # Unit + loopback E2E TCP/UDP/Replay test suite
```

## Alternative: Shadowsocks-Rust Deployment

If you prefer deploying the official Rust implementation (`shadowsocks-rust`) on Debian 13 (x86_64) using the reference script included in this repository, see [Debian 13 Shadowsocks-Rust Deployment Guide (`deploy-ss-rust/README.rust.md`)](deploy-ss-rust/README.rust.md).
