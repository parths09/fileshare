#!/usr/bin/env bash
# Simulates TWO completely separate Linux laptops connected directly by an Ethernet cable
# (zero IPv4, zero DHCP — pure IPv6 link-local fe80::/64) and launches two FileShare GUI
# windows side-by-side on your desktop!
#
# Usage:
#   sudo -E ./tests/sim_two_laptops_gui.sh               # Full-speed virtual Ethernet cable
#   sudo -E ./tests/sim_two_laptops_gui.sh --rate 40mbit # Throttled (~5 MiB/s) so you can watch
#                                                        # progress bars and test Cancel + Resume!
set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "Run with sudo -E so your desktop DISPLAY is preserved:"
    echo "  sudo -E $0 $*"
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APPIMAGE="$ROOT_DIR/dist/FileShare-x86_64.AppImage"
if [[ ! -x "$APPIMAGE" ]]; then
    echo "AppImage not found at $APPIMAGE"
    echo "Build it first with: ./packaging/build_appimage.sh --docker"
    exit 1
fi

RATE=""
if [[ "${1:-}" == "--rate" && -n "${2:-}" ]]; then
    RATE="$2"
fi

REAL_USER="${SUDO_USER:-$USER}"
REAL_UID="$(id -u "$REAL_USER")"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"

NS_A="fs-laptop-rx"
NS_B="fs-laptop-tx"

cleanup() {
    echo ""
    echo "Cleaning up virtual Ethernet cable and namespaces..."
    kill "${PID_A:-}" "${PID_B:-}" 2>/dev/null || true
    ip netns del "$NS_A" 2>/dev/null || true
    ip netns del "$NS_B" 2>/dev/null || true
    ip link del veth-fs-a 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Remove stale namespaces from any prior interrupted run
ip netns del "$NS_A" 2>/dev/null || true
ip netns del "$NS_B" 2>/dev/null || true
ip link del veth-fs-a 2>/dev/null || true

echo "[1/3] Creating two isolated laptop namespaces ($NS_A <-> $NS_B)..."
ip netns add "$NS_A"
ip netns add "$NS_B"

# Virtual Ethernet cable (no IPv4, no DHCP — pure IPv6 link-local fe80::/64!)
ip link add veth-fs-a type veth peer name veth-fs-b
ip link set veth-fs-a netns "$NS_A"
ip link set veth-fs-b netns "$NS_B"

ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_A" ip link set veth-fs-a name eth0
ip netns exec "$NS_A" ip link set eth0 up

ip netns exec "$NS_B" ip link set lo up
ip netns exec "$NS_B" ip link set veth-fs-b name eth0
ip netns exec "$NS_B" ip link set eth0 up

if [[ -n "$RATE" ]]; then
    echo "Applying virtual cable speed limit: $RATE (great for testing progress bar & Cancel/Resume)"
    ip netns exec "$NS_B" tc qdisc add dev eth0 root tbf rate "$RATE" burst 256kbit latency 50ms
fi

echo "[2/3] Waiting for IPv6 link-local addresses (DAD)..."
sleep 2
RX_V6="$(ip netns exec "$NS_A" ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1)"
TX_V6="$(ip netns exec "$NS_B" ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1)"
echo "  Receiver Laptop ($NS_A): eth0 = ${RX_V6}%eth0 (IPv4: NONE)"
echo "  Sender   Laptop ($NS_B): eth0 = ${TX_V6}%eth0 (IPv4: NONE)"

ENV_ARGS=(
    "HOME=$REAL_HOME"
    "DISPLAY=${DISPLAY:-:0}"
    "XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$REAL_UID}"
    "QT_QPA_PLATFORM=xcb"
    "APPIMAGE_EXTRACT_AND_RUN=1"
)
if [[ -n "${XAUTHORITY:-}" ]]; then
    ENV_ARGS+=("XAUTHORITY=$XAUTHORITY")
elif [[ -f "$REAL_HOME/.Xauthority" ]]; then
    ENV_ARGS+=("XAUTHORITY=$REAL_HOME/.Xauthority")
fi

echo "[3/3] Launching TWO FileShare GUI windows..."
echo ""
echo "How to test:"
echo "  1. In Window 1 -> switch to 'Receive' tab -> check 'Direct Ethernet Cable Mode' -> click 'Start Listening'"
echo "  2. In Window 2 -> stay on 'Send' tab -> check 'Direct Ethernet Cable Mode' -> click 'Scan Peers'"
echo "     (It will auto-discover Window 1 over fe80::...%eth0 with ZERO IPv4!)"
echo "  3. Drop any file in Window 2 -> click 'Send File' -> click 'Yes' in Window 1!"
echo "  4. Close both windows (or press Ctrl+C here) when done."
echo ""

ip netns exec "$NS_A" sudo -u "$REAL_USER" env "${ENV_ARGS[@]}" "$APPIMAGE" &
PID_A=$!
sleep 0.8
ip netns exec "$NS_B" sudo -u "$REAL_USER" env "${ENV_ARGS[@]}" "$APPIMAGE" &
PID_B=$!

wait "$PID_A" "$PID_B" 2>/dev/null || true
