# fileshare

A fast, self-contained C++17 tool (modern **Qt5 Desktop AppImage** + **zero-dependency static CLI**) for verified, resumable file transfers over a local network or a **direct laptop-to-laptop Ethernet cable**—with zero internet access and zero third-party servers.

## Key Features

- **Portable Linux AppImage (`FileShare-x86_64.AppImage`)**: Modern dark-theme Qt5 desktop GUI (drag-and-drop file picker, auto-refreshing peer discovery, Direct Ethernet toggle, progress/speed/ETA, incoming confirmation dialog with 6-digit SAS code) built on Ubuntu 20.04 (`glibc 2.31+`) so it runs across Ubuntu 20.04+, Debian 11+, Fedora, Arch, Mint, and Pop!_OS. Also dispatches CLI commands when invoked with arguments (`send`, `receive`, `discover`, `interfaces`).
- **Zero-Dependency Standalone Linux CLI**: Compiles to a single static executable (`ldd` reports `not a dynamic executable`) with built-in SHA-256, CRC32, HKDF-SHA256, X25519, ChaCha20-Poly1305, and header-only standalone Asio.
- **Resilient LAN & Direct Ethernet Peer Discovery (`--direct`)**:
  - Combines **active unicast LAN probing** (`/proc/net/arp` neighbors + local `/24` sweep) with IPv4 broadcast, IPv4 multicast (`239.255.70.83`), and **IPv6 link-local multicast (`ff02::4653`)** so peers are discovered even when Wi-Fi routers drop broadcast/multicast frames or a host firewall (`ufw`) filters unsolicited UDP.
  - Direct laptop-to-laptop Ethernet mode (`--direct`) uses **IPv6 link-local (`fe80::/64`)** so two Linux machines plugged directly together with a standard Cat5e/Cat6 cable transfer files with **zero DHCP or manual IPv4 configuration**.
- **End-to-End Authenticated Encryption (Default On, ~1% Overhead)**:
  - 1-RTT **X25519** ephemeral key exchange (`RFC 7748`) + **HKDF-SHA256** (`RFC 5869`) directional key derivation + 6-digit SAS verification code.
  - Zero-copy in-place **ChaCha20-Poly1305 AEAD** (`RFC 8439`) encrypts **all** metadata (filename, size, hash) and file chunks with a 128-bit authentication tag per frame—replacing redundant CRC32 so encrypted throughput matches plaintext within ~1% (saturating 1 Gbps Ethernet with zero speed loss).
  - Active downgrade protection rejects unencrypted peers unless both sides explicitly pass `--no-encrypt`.
- **Two-Layer Integrity, Clean Failure Handling & Opt-In Resume**:
  - Per-frame **Poly1305 AEAD** (or CRC32 in `--no-encrypt` mode) + full-file **SHA-256** verification before atomically renaming `<file>.part` → `<file>`.
  - **Clean by default**: automatically deletes incomplete `.part` / `.part.meta` files on any timeout, disconnect, corruption, or cancel. Pass `--resume` (or check the GUI resume box) to retain `.part.meta` checkpoints and resume interrupted transfers from the last verified chunk.
  - Idempotent duplicate-chunk handling and instant skip if the receiver already has an identical verified file.
  - Deterministic non-blocking `poll()` I/O with per-byte idle-timeout reset, Linux `TIOCOUTQ` send-queue drain tracking, `TCP_KEEPALIVE`, `MSG_NOSIGNAL`, and instant `SIGINT`/`SIGTERM`/GUI cancellation.
- **Hardened Wire Protocol (`FSH3` v3)**: Strict bounds checking on filename and chunk lengths (OOM DoS protection) and filename sanitization (path-traversal protection).

## Quick Start

### Desktop AppImage (GUI + CLI in One Portable File)
```bash
chmod +x dist/FileShare-x86_64.AppImage

# Launch the desktop GUI (or double-click in your file manager):
./dist/FileShare-x86_64.AppImage

# Or run CLI commands directly from the same AppImage:
./dist/FileShare-x86_64.AppImage receive ./downloads --direct
./dist/FileShare-x86_64.AppImage send ./dataset.tar --direct
```
*(If a Linux system does not have `libfuse2` installed, run with `--appimage-extract-and-run`.)*

### 1. Direct Laptop-to-Laptop Ethernet Cable (Zero Config)
Plug a standard Cat5e/Cat6 Ethernet cable between both laptops (no router or IPv4 setup required):

```bash
# On receiver laptop:
./fileshare receive ./downloads --direct

# On sender laptop:
./fileshare send ./dataset.tar --direct
```

### 2. Explicit IP (IPv4 or IPv6)
```bash
# Receiver:
./fileshare receive ./downloads --yes

# Sender (IPv4):
./fileshare send ./dataset.tar --to 192.168.1.42

# Sender (IPv6 link-local):
./fileshare send ./dataset.tar --to fe80::1234:5678:9abc:def0%enp3s0
```

### 3. Inspect Interfaces & Discover Peers
```bash
./fileshare interfaces
./fileshare discover --direct
```

## Building from Source (Linux)

### Standalone CLI + Local Qt5 GUI
Requires `g++` (C++17), `cmake` (3.16+), and optionally `qtbase5-dev` for `fileshare-gui`:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# Verify zero shared-library dependencies on the CLI binary:
ldd build/fileshare
# -> not a dynamic executable
```

### Portable Linux AppImage (Recommended — Runs on Most Linux Distros)
Builds inside an Ubuntu 20.04 (`glibc 2.31`) Docker container and outputs `dist/FileShare-x86_64.AppImage` (~24 MiB, bundles Qt5 + plugins + static CLI):

```bash
./packaging/build_appimage.sh --docker
```

Or build natively against the host's glibc without Docker:
```bash
./packaging/build_appimage.sh
```

To build only the CLI without static libc:
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DFILESHARE_FULLY_STATIC=OFF -DFILESHARE_BUILD_GUI=OFF
cmake --build build -j
```

## Testing & Container Validation

### Unit & End-to-End Integration Tests (Localhost, No Root Needed)
```bash
# C++ unit tests (SHA-256 NIST, CRC32, RFC 5869 HKDF, RFC 7748 X25519, RFC 8439 ChaCha20-Poly1305, sanitization)
ctest --test-dir build --output-on-failure

# 19 end-to-end integration & regression tests (encrypted IPv4/IPv6 + SAS, downgrade rejection,
# tampered AEAD rejection, 0-byte file, spaces in filename, idempotent skip, path-traversal,
# oversized-chunk DoS, corrupted CRC32, duplicate chunks, opt-in --resume, stalled-peer timeout,
# throttled slow-link transfer > idle timeout, mid-transfer blackhole & cancel cleanup,
# delayed user accept > timeout, 256-frame stress test, async discovery)
python3 tests/integration_tests.py
```

### Two-Host Direct Ethernet Validation with Docker (`FROM scratch`)
You can validate two completely isolated network stacks (and prove zero OS package dependencies using a `FROM scratch` container image) on a single PC:

```bash
./docker/test_containers.sh
```

This creates an isolated IPv6-enabled Docker bridge network, runs `fileshare receive --direct` in one container and `fileshare send --direct` in another with zero manual IP configuration (discovering over IPv6 link-local multicast `ff02::4653` and transferring over `fe80::/64`), and verifies the resulting 16 MiB file with `sha256sum`.

**Verified Container Result:** 16 MiB transferred encrypted (`X25519 + ChaCha20-Poly1305`) container-to-container over isolated IPv6 link-local in `0.12s` (**138.59 MiB/s** inside Docker Desktop VM), `sha256sum` **PASS**.

> **Firewall Note (Ubuntu / Linux Mint `ufw`):** If a host firewall blocks incoming LAN discovery or transfers, allow the transfer and discovery ports:
> ```bash
> sudo ufw allow 12345/tcp && sudo ufw allow 41234/udp
> ```

### Interactive Two-Laptop GUI Simulator (Single PC, Virtual Ethernet Cable)
To visually test the **GUI AppImage** between two isolated machines on a single Linux PC without a second laptop, run the Linux network-namespace (`ip netns` + `veth`) simulator:

```bash
# Full-speed virtual Ethernet cable (zero IPv4, pure IPv6 link-local fe80::/64):
sudo -E ./tests/sim_two_laptops_gui.sh

# Or throttled with tc (e.g. 40 Mbps) to watch progress bars and test Cancel + Resume:
sudo -E ./tests/sim_two_laptops_gui.sh --rate 40mbit
```

This creates two isolated network stacks (`fs-laptop-rx` ↔ `fs-laptop-tx`) connected only by a virtual `eth0` cable and opens two `FileShare-x86_64.AppImage` windows side-by-side so you can test zero-config Direct Ethernet discovery, confirmation prompts, cancellation, and mid-transfer resume interactively.

## Benchmarks

Measured locally with `python3 benchmarks/run_benchmark.py --size-mb 128` on loopback (`127.0.0.1`) with streaming SHA-256 and disk I/O enabled:

### Encrypted (`X25519 + ChaCha20-Poly1305`) vs Plaintext (`CRC32`) — 128 MiB Loopback

| Mode | Chunk Size | Handshake (ms) | Transfer (s) | Throughput (MiB/s) | Verified |
|------|-----------:|---------------:|-------------:|-------------------:|:--------:|
| Encrypted (AEAD)  |     64 KiB |          2.146 |        0.693 |             184.65 |   PASS   |
| Encrypted (AEAD)  |    256 KiB |          2.209 |        0.691 |             185.21 |   PASS   |
| Encrypted (AEAD)  |    512 KiB |          1.909 |        0.709 |             180.56 |   PASS   |
| Encrypted (AEAD)  |   1024 KiB |          2.048 |        0.757 |             169.19 |   PASS   |
| Encrypted (AEAD)  |   4096 KiB |          2.283 |        0.786 |             162.81 |   PASS   |
| Plaintext (CRC32) |     64 KiB |          0.141 |        0.681 |             187.90 |   PASS   |
| Plaintext (CRC32) |    256 KiB |          0.198 |        0.683 |             187.34 |   PASS   |
| Plaintext (CRC32) |    512 KiB |          0.141 |        0.684 |             187.17 |   PASS   |
| Plaintext (CRC32) |   1024 KiB |          0.184 |        0.718 |             178.40 |   PASS   |
| Plaintext (CRC32) |   4096 KiB |          0.141 |        0.737 |             173.62 |   PASS   |

> At 256 KiB chunks, full AEAD encryption adds only **~2.0 ms** one-time handshake latency and **~1.1%** CPU overhead (`185.21 MiB/s` vs `187.34 MiB/s`)—well above Gigabit Ethernet wire speed (~115 MiB/s), resulting in **zero measurable throughput loss** on LAN or direct Ethernet links.

### Encrypted Mid-Transfer Crash Recovery (50% Completed + 4 KiB Corrupt Tail)
- **Handshake:** `2.525 ms` (X25519 + HKDF-SHA256)
- **Resumed from:** `64.0 MiB` (4 KiB unaligned corrupt tail automatically truncated)
- **Remaining transferred:** `64.0 MiB` in `0.366s` (`174.74 MiB/s`)
- **End-to-end SHA-256 verification:** `PASS`

## Protocol Overview (`FSH3` v3)

1. **`KeyHello` (1-RTT Mutual Exchange)**: Both peers exchange `FSH3` magic, version `3`, encryption flag, and ephemeral 32-byte **X25519** public keys. Directional 32-byte keys (`c2s`, `s2c`) and a 6-digit SAS code are derived via **HKDF-SHA256** bound to the handshake transcript. Downgrade attempts are rejected.
2. **Encrypted AEAD Record Layer**: Every subsequent message is framed as `[len_be32 (AAD)] [ciphertext] [poly1305_tag (16B)]` encrypted in-place with **ChaCha20-Poly1305** using a monotonic 64-bit per-direction counter nonce.
3. **`HelloMeta` → `MetaResponse`**: Encrypted metadata (`file_size`, `chunk_size`, full-file `SHA-256`, sanitized filename); receiver responds `Accept` / `Reject` / `AlreadyComplete` / `ProtocolError` with verified `resume_offset`.
4. **`Chunk` stream → `Fin` → `VerifyResult`**: Sequential `chunk_index` + payload authenticated by Poly1305, duplicate chunks skipped idempotently, periodic `.part.meta` checkpoints written, full-file SHA-256 verified, and `.part` atomically renamed to final path.

## Project Layout

```text
├── CMakeLists.txt             # Static standalone C++17 build + CTest config
├── src/
│   ├── main.cpp               # CLI & interactive entry point
│   ├── gui/                   # Modern dark-theme Qt5 desktop GUI (fileshare-gui)
│   ├── protocol.hpp           # FSH3 v3 wire framing constants & message types
│   ├── transfer.hpp/.cpp      # Non-blocking poll() TCP, X25519+ChaCha20-Poly1305 AEAD, TIOCOUTQ & resume
│   ├── discovery.hpp/.cpp     # Active unicast probe (ARP+/24) + IPv4/IPv6 multicast & broadcast
│   ├── net_ifaces.hpp/.cpp    # Linux interface enumeration & --direct NIC selection
│   ├── crypto.hpp/.cpp        # Zero-dependency SHA-256, CRC32, HKDF, X25519, ChaCha20-Poly1305
│   └── utils.hpp              # Portable big-endian helpers & filename sanitization
├── packaging/
│   ├── build_appimage.sh      # Native & --docker AppImage packager
│   ├── Dockerfile.appimage    # Ubuntu 20.04 (glibc 2.31) portable AppImage builder
│   ├── AppRun                 # Dual GUI / CLI launcher inside AppImage
│   ├── fileshare.desktop      # Freedesktop desktop entry
│   └── fileshare.svg          # Vector application icon
├── tests/
│   ├── unit_tests.cpp         # C++ unit tests (NIST SHA-256 & RFC 5869/7748/8439 crypto vectors)
│   ├── integration_tests.py   # 19 end-to-end protocol, security, throttling & fault-injection tests
│   └── sim_two_laptops_gui.sh # Single-PC 2-laptop virtual Ethernet GUI simulator
├── benchmarks/
│   └── run_benchmark.py       # Loopback chunk-size sweep & crash-recovery benchmark
├── docker/
│   ├── Dockerfile             # FROM scratch standalone verification image
│   └── test_containers.sh     # Two-container IPv6 link-local --direct validation
└── third_party/asio/          # Standalone header-only Asio
```
