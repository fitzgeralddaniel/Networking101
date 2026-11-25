"""Verify every generated PCAP empirically with Scapy, tshark, and tcpdump."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from scapy.all import ARP, ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6, rdpcap

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from labs.common import MANIFEST_PATH, PCAP_ROOT, sha256_file
from labs.pcap_expectations import EXPECTATIONS

LAYER_MAP = {
    "Ether": Ether,
    "ARP": ARP,
    "IP": IP,
    "IPv6": IPv6,
    "Dot1Q": Dot1Q,
    "TCP": TCP,
    "UDP": UDP,
    "ICMP": ICMP,
}


def count_tshark(pcap_path: Path, display_filter: str, extra_args: list[str] | None = None) -> int:
    cmd = ["tshark", "-r", str(pcap_path)]
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend(["-Y", display_filter, "-T", "fields", "-e", "frame.number"])
    res = subprocess.run(
        cmd,
        check=True,
        capture_output=True,
        text=True,
    )
    return len([ln for ln in res.stdout.splitlines() if ln.strip()])


def count_tcpdump(pcap_path: Path, bpf_filter: str) -> int:
    res = subprocess.run(
        ["tcpdump", "-nr", str(pcap_path), "-q", bpf_filter],
        check=True,
        capture_output=True,
        text=True,
    )
    return len([ln for ln in res.stdout.splitlines() if ln.strip()])


def verify_all() -> list[str]:
    errors: list[str] = []
    if not MANIFEST_PATH.exists():
        return [f"Missing manifest: {MANIFEST_PATH}"]

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    captures = {c["path"]: c for c in manifest.get("captures", [])}

    for rel_path, spec in EXPECTATIONS.items():
        pcap_path = PCAP_ROOT / rel_path
        if not pcap_path.exists():
            errors.append(f"Missing PCAP file: {pcap_path}")
            continue

        if rel_path not in captures:
            errors.append(f"PCAP missing from manifest.json: {rel_path}")
        else:
            actual_hash = sha256_file(pcap_path)
            if captures[rel_path]["sha256"] != actual_hash:
                errors.append(f"SHA-256 mismatch in manifest for {rel_path}")

        pkts = rdpcap(str(pcap_path))
        expected_count = spec["packet_count"]
        if len(pkts) != expected_count:
            errors.append(f"{rel_path}: expected {expected_count} packets, got {len(pkts)}")

        prev_t = -1.0
        seen_layers: set[str] = set()
        for idx, pkt in enumerate(pkts, start=1):
            t = float(pkt.time)
            if t < prev_t:
                errors.append(f"{rel_path}: non-monotonic timestamp at frame {idx}")
            prev_t = t
            for name, cls in LAYER_MAP.items():
                if pkt.haslayer(cls):
                    seen_layers.add(name)

        for req in spec.get("required_layers", []):
            if req not in seen_layers:
                errors.append(f"{rel_path}: missing required Scapy layer {req}")

        # Verify zero tshark IPv4/TCP/UDP checksum errors or malformed packets
        bad_pkts = count_tshark(
            pcap_path,
            "ip.checksum.status == 0 || tcp.checksum.status == 0 || udp.checksum.status == 0 || _ws.malformed",
            extra_args=[
                "-o",
                "ip.check_checksum:TRUE",
                "-o",
                "tcp.check_checksum:TRUE",
                "-o",
                "udp.check_checksum:TRUE",
            ],
        )
        if bad_pkts:
            errors.append(
                f"{rel_path}: {bad_pkts} packets have invalid IPv4/TCP/UDP checksums or malformed PDUs"
            )

        for dfilter, expected in spec.get("tshark_filters", {}).items():
            actual = count_tshark(pcap_path, dfilter)
            if actual != expected:
                errors.append(
                    f"{rel_path}: tshark filter '{dfilter}' expected {expected}, got {actual}"
                )

        for bfilter, expected in spec.get("bpf_filters", {}).items():
            actual = count_tcpdump(pcap_path, bfilter)
            if actual != expected:
                errors.append(
                    f"{rel_path}: tcpdump BPF '{bfilter}' expected {expected}, got {actual}"
                )

    return errors


def main() -> int:
    errors = verify_all()
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"Verified {len(EXPECTATIONS)} PCAP(s) cleanly with scapy, tshark, and tcpdump.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
