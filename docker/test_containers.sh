#!/usr/bin/env bash
# Validates fileshare between two isolated containers (zero system libraries via FROM scratch!)
# Tests both IPv4 LAN and IPv6 Link-Local (--direct) peer discovery & transfer.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
NET_NAME="fileshare-test-net"
IMAGE_NAME="fileshare-standalone:test"

if [[ ! -x "$ROOT_DIR/build/fileshare" ]]; then
    echo "Build first: cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j"
    exit 1
fi

cleanup() {
    docker rm -f fs-receiver fs-sender >/dev/null 2>&1 || true
    docker network rm "$NET_NAME" >/dev/null 2>&1 || true
    rm -rf "${TMP_DIR:-}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

TMP_DIR="$(mktemp -d "$ROOT_DIR/.docker-test-tmp.XXXXXX")"
mkdir -p "$TMP_DIR/send" "$TMP_DIR/recv"
dd if=/dev/urandom of="$TMP_DIR/send/sample_16m.bin" bs=1M count=16 status=none
SRC_SHA="$(sha256sum "$TMP_DIR/send/sample_16m.bin" | awk '{print $1}')"

echo "[1/4] Building FROM scratch image (proves zero external runtime dependencies)..."
docker build -f "$ROOT_DIR/docker/Dockerfile" -t "$IMAGE_NAME" "$ROOT_DIR"

echo "[2/4] Creating isolated Docker bridge network with IPv6 enabled..."
docker network create --ipv6 --subnet fd00:f5:1::/64 "$NET_NAME" >/dev/null

echo "[3/4] Starting receiver container in --direct mode (auto-discovery + IPv6 link-local)..."
docker run -d --name fs-receiver --hostname laptop-receiver \
    --network "$NET_NAME" \
    -v "$TMP_DIR/recv:/recv" \
    "$IMAGE_NAME" receive /recv --direct --yes --accept-timeout 20 --json >/dev/null

sleep 2
if ! docker ps -q -f name=fs-receiver | grep -q .; then
    echo "Receiver exited early. Logs:"
    docker logs fs-receiver
    exit 1
fi

echo "[4/4] Running sender container in --direct mode (zero manual IP config)..."
if ! docker run --rm --name fs-sender --hostname laptop-sender \
    --network "$NET_NAME" \
    -v "$TMP_DIR/send:/send:ro" \
    "$IMAGE_NAME" send /send/sample_16m.bin --direct --discover-ms 5000 --json; then
    echo "Sender failed. Receiver logs:"
    docker logs fs-receiver
    exit 1
fi

sleep 0.5
echo "Receiver output:"
docker logs fs-receiver

DST_SHA="$(sha256sum "$TMP_DIR/recv/sample_16m.bin" | awk '{print $1}')"
if [[ "$SRC_SHA" != "$DST_SHA" ]]; then
    echo "FAIL: SHA-256 mismatch ($SRC_SHA != $DST_SHA)"
    exit 1
fi

echo "PASS: Container-to-container --direct transfer verified (SHA-256=$DST_SHA)"
