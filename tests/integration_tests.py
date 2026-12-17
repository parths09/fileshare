#!/usr/bin/env python3
"""End-to-end integration test suite for fileshare v3 (X25519 + ChaCha20-Poly1305)."""

import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "build" / "fileshare"

MAGIC = b"FSH3"
VERSION = 3
FLAG_ENCRYPTED = 0x01

MSG_HELLO_META = 1
MSG_META_RESPONSE = 2
MSG_CHUNK = 3
MSG_FIN = 4
MSG_VERIFY_RESULT = 5

META_ACCEPT = 0
META_REJECT = 1
META_ALREADY_COMPLETE = 2
META_PROTOCOL_ERROR = 3

VERIFY_OK = 0
VERIFY_CHUNK_CRC_ERROR = 3
VERIFY_AUTH_ERROR = 7


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_receiver(save_dir: Path, port: int, extra_args=None):
    cmd = [
        str(BIN),
        "receive",
        str(save_dir),
        "--port",
        str(port),
        "--yes",
        "--no-beacon",
        "--json",
        "--accept-timeout",
        "10",
    ]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_sender(filepath: Path, host: str, port: int, extra_args=None):
    cmd = [
        str(BIN),
        "send",
        str(filepath),
        "--to",
        host,
        "--port",
        str(port),
        "--json",
    ]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Socket closed early")
        buf.extend(chunk)
    return bytes(buf)


def send_plain_frame(sock: socket.socket, payload: bytes):
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_plain_frame(sock: socket.socket) -> bytes:
    flen = struct.unpack("!I", recv_exact(sock, 4))[0]
    return recv_exact(sock, flen)


def handshake_plaintext(sock: socket.socket):
    sock.sendall(MAGIC + struct.pack("!BB", VERSION, 0) + b"\x00" * 32)
    resp = recv_exact(sock, 38)
    assert resp[:4] == MAGIC and resp[4] == VERSION and resp[5] == 0


def build_hello_meta(filename: str, file_size: int, chunk_size: int, digest: bytes) -> bytes:
    fn_bytes = filename.encode("utf-8")
    return (
        struct.pack("!BQI", MSG_HELLO_META, file_size, chunk_size)
        + digest
        + struct.pack("!H", len(fn_bytes))
        + fn_bytes
    )


def test_encrypted_ipv4_transfer(tmp: Path):
    src = tmp / "payload_10m.bin"
    dst_dir = tmp / "recv_v4"
    src.write_bytes(os.urandom(10 * 1024 * 1024))
    expected_hash = sha256_file(src)

    port = pick_free_port()
    rx = start_receiver(dst_dir, port)
    time.sleep(0.15)
    tx = run_sender(src, "127.0.0.1", port)
    rx_out, rx_err = rx.communicate(timeout=15)

    assert tx.returncode == 0, f"Sender failed: {tx.stdout} {tx.stderr}"
    assert rx.returncode == 0, f"Receiver failed: {rx_out} {rx_err}"
    tx_stats = json.loads(tx.stdout)
    rx_stats = json.loads(rx_out)
    assert tx_stats["success"] and rx_stats["success"]
    assert tx_stats["encrypted"] is True and rx_stats["encrypted"] is True
    assert tx_stats["sas"] == rx_stats["sas"] and len(tx_stats["sas"]) == 7
    assert tx_stats["sha256"] == expected_hash
    assert sha256_file(dst_dir / src.name) == expected_hash


def test_encrypted_ipv6_transfer(tmp: Path):
    src = tmp / "payload_v6.bin"
    dst_dir = tmp / "recv_v6"
    src.write_bytes(os.urandom(2 * 1024 * 1024))
    expected_hash = sha256_file(src)

    port = pick_free_port()
    rx = start_receiver(dst_dir, port)
    time.sleep(0.15)
    tx = run_sender(src, "::1", port)
    rx_out, rx_err = rx.communicate(timeout=15)

    assert tx.returncode == 0, f"IPv6 sender failed: {tx.stdout} {tx.stderr}"
    assert rx.returncode == 0, f"IPv6 receiver failed: {rx_out} {rx_err}"
    assert json.loads(tx.stdout)["encrypted"] is True
    assert sha256_file(dst_dir / src.name) == expected_hash


def test_downgrade_attack_rejected(tmp: Path):
    """Plaintext sender attempting to connect to encrypted receiver must be rejected."""
    src = tmp / "secret.bin"
    dst_dir = tmp / "recv_downgrade"
    src.write_bytes(b"top secret")

    port = pick_free_port()
    rx = start_receiver(dst_dir, port)  # encrypted by default
    time.sleep(0.15)
    tx = run_sender(src, "127.0.0.1", port, ["--no-encrypt"])
    rx_out, _ = rx.communicate(timeout=10)

    assert tx.returncode != 0
    assert rx.returncode != 0
    assert not (dst_dir / src.name).exists()


def test_tampered_encrypted_frame_rejected(tmp: Path):
    """Corrupting ciphertext/tag on encrypted channel must fail Poly1305 AEAD auth."""
    dst_dir = tmp / "recv_aead_tamper"
    port = pick_free_port()
    rx = start_receiver(dst_dir, port)
    time.sleep(0.15)

    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        # Send valid-looking X25519 client hello (basepoint = 9 -> valid non-zero point)
        pub = bytes([9]) + b"\x00" * 31
        s.sendall(MAGIC + struct.pack("!BB", VERSION, FLAG_ENCRYPTED) + pub)
        resp = recv_exact(s, 38)
        assert resp[:4] == MAGIC and (resp[5] & FLAG_ENCRYPTED) != 0
        # Send garbage ciphertext + bogus 16-byte Poly1305 tag
        s.sendall(struct.pack("!I", 64) + os.urandom(64 + 16))

    rx_out, _ = rx.communicate(timeout=10)
    assert rx.returncode != 0
    rx_stats = json.loads(rx_out)
    assert "aead" in rx_stats["error"].lower() or "auth" in rx_stats["error"].lower()


def test_zero_byte_file(tmp: Path):
    src = tmp / "empty.txt"
    dst_dir = tmp / "recv_empty"
    src.write_bytes(b"")

    port = pick_free_port()
    rx = start_receiver(dst_dir, port)
    time.sleep(0.15)
    tx = run_sender(src, "127.0.0.1", port)
    rx.communicate(timeout=15)

    assert tx.returncode == 0 and rx.returncode == 0
    out_file = dst_dir / src.name
    assert out_file.exists() and out_file.stat().st_size == 0


def test_filename_with_spaces(tmp: Path):
    src = tmp / "my dataset (final v3).bin"
    dst_dir = tmp / "recv_spaces"
    src.write_bytes(os.urandom(128 * 1024))

    port = pick_free_port()
    rx = start_receiver(dst_dir, port)
    time.sleep(0.15)
    tx = run_sender(src, "127.0.0.1", port)
    rx.communicate(timeout=15)

    assert tx.returncode == 0 and rx.returncode == 0
    assert sha256_file(dst_dir / src.name) == sha256_file(src)


def test_already_complete_skip(tmp: Path):
    src = tmp / "idempotent.bin"
    dst_dir = tmp / "recv_idem"
    dst_dir.mkdir(parents=True, exist_ok=True)
    src.write_bytes(os.urandom(512 * 1024))
    shutil.copy2(src, dst_dir / src.name)

    port = pick_free_port()
    rx = start_receiver(dst_dir, port)
    time.sleep(0.15)
    tx = run_sender(src, "127.0.0.1", port)
    rx_out, _ = rx.communicate(timeout=15)

    assert tx.returncode == 0 and rx.returncode == 0
    assert json.loads(tx.stdout)["already_complete"] is True
    assert json.loads(rx_out)["already_complete"] is True
    assert json.loads(tx.stdout)["bytes_transferred"] == 0


def test_path_traversal_rejected(tmp: Path):
    dst_dir = tmp / "recv_traversal"
    port = pick_free_port()
    rx = start_receiver(dst_dir, port, ["--no-encrypt"])
    time.sleep(0.15)

    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        handshake_plaintext(s)
        send_plain_frame(s, build_hello_meta("../../evil.txt", 10, 65536, b"\x00" * 32))
        resp = recv_plain_frame(s)
        msg_type, status, _ = struct.unpack("!BBQ", resp)
        assert msg_type == MSG_META_RESPONSE
        assert status == META_PROTOCOL_ERROR

    rx.communicate(timeout=10)
    assert rx.returncode != 0
    assert not (tmp / "evil.txt").exists()


def test_oversized_chunk_rejected(tmp: Path):
    dst_dir = tmp / "recv_oversize"
    port = pick_free_port()
    rx = start_receiver(dst_dir, port, ["--no-encrypt"])
    time.sleep(0.15)

    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        handshake_plaintext(s)
        send_plain_frame(s, build_hello_meta("dos.bin", 1024, 65536, hashlib.sha256(b"x" * 1024).digest()))
        resp = recv_plain_frame(s)
        assert resp[1] == META_ACCEPT
        # Send malicious frame length claiming 500 MiB
        s.sendall(struct.pack("!I", 500 * 1024 * 1024))
        vresp = recv_plain_frame(s)
        assert vresp[0] == MSG_VERIFY_RESULT and vresp[1] != VERIFY_OK

    rx.communicate(timeout=10)
    assert rx.returncode != 0
    assert not (dst_dir / "dos.bin").exists()


def test_corrupted_chunk_crc_detected(tmp: Path):
    dst_dir = tmp / "recv_crc"
    data = os.urandom(65536)
    digest = hashlib.sha256(data).digest()
    port = pick_free_port()
    rx = start_receiver(dst_dir, port, ["--no-encrypt"])
    time.sleep(0.15)

    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        handshake_plaintext(s)
        send_plain_frame(s, build_hello_meta("corrupt.bin", len(data), 65536, digest))
        resp = recv_plain_frame(s)
        assert resp[1] == META_ACCEPT

        good_crc = zlib.crc32(data) & 0xFFFFFFFF
        corrupted = bytearray(data)
        corrupted[100] ^= 0xFF
        send_plain_frame(s, struct.pack("!BQII", MSG_CHUNK, 0, len(corrupted), good_crc) + bytes(corrupted))

        vresp = recv_plain_frame(s)
        assert vresp[0] == MSG_VERIFY_RESULT
        assert vresp[1] == VERIFY_CHUNK_CRC_ERROR

    rx.communicate(timeout=10)
    assert rx.returncode != 0
    assert not (dst_dir / "corrupt.bin").exists()


def test_duplicate_chunk_idempotent(tmp: Path):
    dst_dir = tmp / "recv_dup"
    chunk_size = 65536
    c0 = os.urandom(chunk_size)
    c1 = os.urandom(12345)
    full = c0 + c1
    digest = hashlib.sha256(full).digest()

    port = pick_free_port()
    rx = start_receiver(dst_dir, port, ["--no-encrypt"])
    time.sleep(0.15)

    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        handshake_plaintext(s)
        send_plain_frame(s, build_hello_meta("dup.bin", len(full), chunk_size, digest))
        resp = recv_plain_frame(s)
        assert resp[1] == META_ACCEPT

        for idx, payload in [(0, c0), (0, c0), (1, c1)]:
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            send_plain_frame(s, struct.pack("!BQII", MSG_CHUNK, idx, len(payload), crc) + payload)
        send_plain_frame(s, struct.pack("!BQII", MSG_FIN, 2, 0, 0))

        vresp = recv_plain_frame(s)
        assert vresp[0] == MSG_VERIFY_RESULT and vresp[1] == VERIFY_OK

    rx_out, _ = rx.communicate(timeout=10)
    assert rx.returncode == 0
    assert json.loads(rx_out)["duplicate_chunks_skipped"] == 1
    assert sha256_file(dst_dir / "dup.bin") == hashlib.sha256(full).hexdigest()


def test_partial_write_and_resume(tmp: Path):
    src = tmp / "resume_test.bin"
    dst_dir = tmp / "recv_resume"
    dst_dir.mkdir(parents=True, exist_ok=True)
    chunk_size = 64 * 1024
    total_size = 4 * 1024 * 1024
    data = os.urandom(total_size)
    src.write_bytes(data)
    expected_hex = hashlib.sha256(data).hexdigest()

    verified_prefix = 2 * 1024 * 1024
    part_file = dst_dir / (src.name + ".part")
    meta_file = dst_dir / (src.name + ".part.meta")
    part_file.write_bytes(data[:verified_prefix] + b"\xAA" * 1234)
    meta_file.write_text(f"{expected_hex}\n{total_size}\n{chunk_size}\n{verified_prefix}\n")

    port = pick_free_port()
    rx = start_receiver(dst_dir, port)
    time.sleep(0.15)
    tx = run_sender(src, "127.0.0.1", port, ["--chunk-size", "64"])
    rx_out, rx_err = rx.communicate(timeout=15)

    assert tx.returncode == 0, f"Resume sender failed: {tx.stdout} {tx.stderr}"
    assert rx.returncode == 0, f"Resume receiver failed: {rx_out} {rx_err}"
    tx_stats = json.loads(tx.stdout)
    assert tx_stats["encrypted"] is True
    assert tx_stats["resumed"] is True
    assert tx_stats["resumed_offset"] == verified_prefix
    assert tx_stats["bytes_transferred"] == total_size - verified_prefix
    assert sha256_file(dst_dir / src.name) == expected_hex
    assert not part_file.exists() and not meta_file.exists()


def test_stalled_peer_timeout(tmp: Path):
    dst_dir = tmp / "recv_timeout"
    port = pick_free_port()
    rx = start_receiver(dst_dir, port, ["--timeout", "2"])
    time.sleep(0.15)

    t0 = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=5):
        rx_out, _ = rx.communicate(timeout=6)
    elapsed = time.monotonic() - t0

    assert rx.returncode != 0
    assert "timed out" in json.loads(rx_out)["error"].lower()
    assert 1.5 <= elapsed <= 5.0


def test_discovery_never_hangs(tmp: Path):
    t0 = time.monotonic()
    res = subprocess.run(
        [str(BIN), "discover", "--discover-ms", "400", "--udp-port", "41999"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=5,
    )
    elapsed = time.monotonic() - t0
    assert res.returncode == 0
    assert elapsed < 2.0


TESTS = [
    ("Encrypted IPv4 10 MiB transfer + X25519 SAS + SHA-256", test_encrypted_ipv4_transfer),
    ("Encrypted IPv6 (::1) 2 MiB transfer + SHA-256", test_encrypted_ipv6_transfer),
    ("Encryption downgrade attack rejected", test_downgrade_attack_rejected),
    ("Tampered AEAD ciphertext/tag rejected", test_tampered_encrypted_frame_rejected),
    ("Zero-byte file edge case (encrypted)", test_zero_byte_file),
    ("Filename with spaces (encrypted)", test_filename_with_spaces),
    ("Idempotent skip when file already complete", test_already_complete_skip),
    ("Path traversal attack rejection", test_path_traversal_rejected),
    ("Oversized chunk DoS rejection", test_oversized_chunk_rejected),
    ("Corrupted chunk CRC32 detection (--no-encrypt)", test_corrupted_chunk_crc_detected),
    ("Duplicate chunk idempotent handling", test_duplicate_chunk_idempotent),
    ("Partial-write truncation + encrypted mid-transfer resume", test_partial_write_and_resume),
    ("Stalled peer I/O timeout", test_stalled_peer_timeout),
    ("Async UDP discovery timeout (non-blocking)", test_discovery_never_hangs),
]


def main() -> int:
    if not BIN.exists():
        print(f"Binary not found at {BIN}. Build first.", file=sys.stderr)
        return 1

    passed = 0
    with tempfile.TemporaryDirectory(prefix="fileshare_tests_") as td:
        tmp = Path(td)
        for name, fn in TESTS:
            try:
                fn(tmp)
                print(f"[PASS] {name}")
                passed += 1
            except Exception as e:
                print(f"[FAIL] {name}: {e}", file=sys.stderr)
                return 1

    print(f"\nAll {passed}/{len(TESTS)} integration tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
