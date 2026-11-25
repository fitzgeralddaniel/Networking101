"""Deterministic Scapy helpers, addressing plan, and PCAP writers."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path
from typing import Iterable

from scapy.all import ICMP, IP, TCP, UDP, Ether, IPv6, Packet, Raw, wrpcap

SEED = 42
BASE_EPOCH = 1768478400.0  # 2026-01-15T12:00:00Z
NTP_EPOCH_OFFSET = 2208988800.0  # Seconds between 1900-01-01 (RFC 5905) and 1970-01-01 Unix epoch

REPO_ROOT = Path(__file__).resolve().parent.parent
PCAP_ROOT = REPO_ROOT / "public" / "pcaps"
MANIFEST_PATH = PCAP_ROOT / "manifest.json"
SAMPLE_PACKETS_PATH = REPO_ROOT / "src" / "data" / "sample-packets.json"

# Deterministic RFC 1918 / RFC 5737 / RFC 3849 / locally administered addressing
MACS = {
    "ws1": "02:00:10:00:00:11",       # VLAN 10 Workstation 1 (10.10.10.11)
    "ws2": "02:00:10:00:00:12",       # VLAN 10 Workstation 2 (10.10.10.12)
    "ws3": "02:00:10:00:00:13",       # VLAN 10 Workstation 3 (10.10.10.13)
    "rtr_v10": "02:00:10:00:00:01",   # Gateway VLAN 10 (10.10.10.1)
    "rtr_v20": "02:00:20:00:00:01",   # Gateway VLAN 20 (10.10.20.1)
    "rtr_v99": "02:00:99:00:00:01",   # Gateway VLAN 99 (10.10.99.1)
    "rtr_wan": "00:00:5e:00:53:01",   # Router WAN interface (RFC 7042 doc MAC)
    "srv_web": "02:00:20:00:00:20",   # VLAN 20 Web/App Server (10.10.20.20)
    "srv_dns": "02:00:20:00:00:53",   # VLAN 20 DNS/DHCP/NTP Server (10.10.20.53)
    "admin": "02:00:99:00:00:10",     # VLAN 99 Admin Workstation (10.10.99.10)
    "attacker": "02:00:66:00:00:66",  # Rogue/Attacker host in lab scenarios
    "ext_gw": "00:00:5e:00:53:fe",    # Upstream ISP/External MAC (RFC 7042)
    "broadcast": "ff:ff:ff:ff:ff:ff",
}

IPS = {
    "ws1": "10.10.10.11",
    "ws2": "10.10.10.12",
    "ws3": "10.10.10.13",
    "rogue_lan": "10.10.10.66",
    "gw_v10": "10.10.10.1",
    "gw_v20": "10.10.20.1",
    "gw_v99": "10.10.99.1",
    "srv_web": "10.10.20.20",
    "srv_dns": "10.10.20.53",
    "admin": "10.10.99.10",
    "ext_web": "192.0.2.50",          # RFC 5737 TEST-NET-1
    "ext_c2": "198.51.100.77",        # RFC 5737 TEST-NET-2
    "ext_scan": "203.0.113.45",       # RFC 5737 TEST-NET-3
    "ext_ntp": "192.0.2.123",         # RFC 5737 TEST-NET-1
    "v6_ws1": "2001:db8:10::11",      # RFC 3849
    "v6_srv": "2001:db8:20::20",      # RFC 3849
}


class DeterministicClock:
    """Monotonic, deterministic packet timestamp generator."""

    def __init__(self, start: float = BASE_EPOCH) -> None:
        self.now = float(start)

    def tick(self, delta: float = 0.001) -> float:
        self.now = round(self.now + delta, 6)
        return self.now


def reset_rng(seed: int = SEED) -> random.Random:
    """Reset global and return local deterministic RNG."""
    random.seed(seed)
    return random.Random(seed)


def finalize_packet(pkt: Packet, timestamp: float) -> Packet:
    """Clear outer length/checksum fields so Scapy computes RFC-valid values, and set timestamp."""
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        del ip_layer.len
        del ip_layer.chksum
        # Do not force transport checksum recalculation on non-initial IP fragments (frag > 0)
        is_fragment = bool(ip_layer.frag > 0 or (ip_layer.flags & 0x1))
        if not is_fragment:
            if pkt.haslayer(TCP):
                del pkt[TCP].chksum
            if pkt.haslayer(UDP):
                del pkt[UDP].len
                del pkt[UDP].chksum
            if pkt.haslayer(ICMP):
                del pkt[ICMP].chksum
    elif pkt.haslayer(IPv6):
        del pkt[IPv6].plen
        if pkt.haslayer(TCP):
            del pkt[TCP].chksum
        if pkt.haslayer(UDP):
            del pkt[UDP].len
            del pkt[UDP].chksum

    raw_bytes = bytes(pkt)
    rebuilt = Ether(raw_bytes)
    rebuilt.time = timestamp
    return rebuilt


def finalize_ip_for_fragmentation(ip_pkt: IP) -> bytes:
    """Compute valid inner transport checksum before fragmenting an IP packet."""
    if ip_pkt.haslayer(TCP):
        del ip_pkt[TCP].chksum
    if ip_pkt.haslayer(UDP):
        del ip_pkt[UDP].len
        del ip_pkt[UDP].chksum
    if ip_pkt.haslayer(ICMP):
        del ip_pkt[ICMP].chksum
    del ip_pkt.len
    del ip_pkt.chksum
    return bytes(ip_pkt)


def write_deterministic_pcap(rel_path: str, packets: Iterable[Packet]) -> Path:
    """Write finalized packets to public/pcaps/<rel_path> with standard Ethernet linktype."""
    out_path = PCAP_ROOT / rel_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    pkt_list = list(packets)
    wrpcap(str(out_path), pkt_list, linktype=1)
    return out_path


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_udp_payload(text: str) -> Raw:
    return Raw(load=text.encode("ascii"))


def deterministic_ciphertext(tag: str, length: int = 48) -> bytes:
    """Return deterministic high-entropy opaque bytes (no plaintext leaks inside TLS)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(f"{tag}:{counter}".encode("utf-8")).digest())
        counter += 1
    return bytes(out[:length])
