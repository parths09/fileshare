#!/usr/bin/env python3
"""Reproducible local throughput, encryption overhead & failure-recovery benchmark for fileshare."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "build" / "fileshare"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_once(src: Path, dst_dir: Path, chunk_kib: int, encrypt: bool = True, no_resume: bool = True):
    port = pick_free_port()
    rx_cmd = [
        str(BIN), "receive", str(dst_dir),
        "--port", str(port), "--yes", "--no-beacon", "--json", "--accept-timeout", "10",
    ]
    tx_cmd = [
        str(BIN), "send", str(src),
        "--to", "127.0.0.1", "--port", str(port),
        "--chunk-size", str(chunk_kib), "--json",
    ]
    if no_resume:
        rx_cmd.append("--no-resume")
    else:
        rx_cmd.append("--resume")
    if not encrypt:
        rx_cmd.append("--no-encrypt")
        tx_cmd.append("--no-encrypt")

    rx = subprocess.Popen(rx_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.1)

    tx = subprocess.run(tx_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    rx_out, rx_err = rx.communicate(timeout=60)
    if tx.returncode != 0 or rx.returncode != 0:
        raise RuntimeError(f"Benchmark run failed: tx={tx.stderr} rx={rx_err}")
    return json.loads(tx.stdout), json.loads(rx_out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark fileshare throughput, encryption & recovery")
    parser.add_argument("--size-mb", type=int, default=128, help="Test file size in MiB (default: 128)")
    parser.add_argument("--chunks", type=int, nargs="+", default=[64, 256, 512, 1024, 4096],
                        help="Chunk sizes in KiB to sweep")
    args = parser.parse_args()

    if not BIN.exists():
        print(f"Binary not found at {BIN}. Build first.", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="fileshare_bench_") as td:
        tmp = Path(td)
        src = tmp / f"bench_{args.size_mb}m.bin"
        print(f"Generating {args.size_mb} MiB random benchmark payload...")
        with src.open("wb") as f:
            remaining = args.size_mb * 1024 * 1024
            while remaining > 0:
                block = min(remaining, 4 * 1024 * 1024)
                f.write(os.urandom(block))
                remaining -= block

        print("\n### Encrypted (X25519 + ChaCha20-Poly1305) vs Plaintext (CRC32) — 128 MiB Loopback\n")
        print("| Mode | Chunk Size | Handshake (ms) | Transfer (s) | Throughput (MiB/s) | Verified |")
        print("|------|-----------:|---------------:|-------------:|-------------------:|:--------:|")

        for mode_name, enc in [("Encrypted (AEAD)", True), ("Plaintext (CRC32)", False)]:
            for ck in args.chunks:
                dst_dir = tmp / f"out_{'enc' if enc else 'pln'}_{ck}"
                tx_s, rx_s = run_once(src, dst_dir, ck, encrypt=enc, no_resume=True)
                print(
                    f"| {mode_name:<17} | {ck:>6} KiB "
                    f"| {tx_s['handshake_ms']:>14.3f} "
                    f"| {tx_s['transfer_seconds']:>12.3f} "
                    f"| {tx_s['throughput_mib_s']:>18.2f} "
                    f"| {'PASS' if rx_s['success'] else 'FAIL':^8} |"
                )

        # Failure-recovery benchmark (encrypted!)
        dst_resume = tmp / "out_resume"
        dst_resume.mkdir()
        raw = src.read_bytes()
        expected_hex = hashlib.sha256(raw).hexdigest()
        half = (len(raw) // 2 // (512 * 1024)) * (512 * 1024)
        (dst_resume / (src.name + ".part")).write_bytes(raw[:half] + b"\xFF" * 4096)
        (dst_resume / (src.name + ".part.meta")).write_text(
            f"{expected_hex}\n{len(raw)}\n{512 * 1024}\n{half}\n"
        )

        tx_r, rx_r = run_once(src, dst_resume, 512, encrypt=True, no_resume=False)
        saved_mb = tx_r["resumed_offset"] / (1024 * 1024)
        sent_mb = tx_r["bytes_transferred"] / (1024 * 1024)
        print("\n### Encrypted Mid-Transfer Crash Recovery (50% Completed + 4 KiB Corrupt Tail)\n")
        print(f"- **Handshake:** {tx_r['handshake_ms']:.3f} ms (X25519 + HKDF-SHA256)")
        print(f"- **Resumed from:** {saved_mb:.1f} MiB (truncated 4 KiB corrupt tail)")
        print(f"- **Remaining transferred:** {sent_mb:.1f} MiB in {tx_r['transfer_seconds']:.3f}s "
              f"({tx_r['throughput_mib_s']:.2f} MiB/s)")
        print(f"- **End-to-end SHA-256 verified:** {'PASS' if rx_r['success'] else 'FAIL'}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
