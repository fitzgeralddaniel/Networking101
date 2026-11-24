"""Declarative per-PCAP verification expectations (Scapy + tshark + tcpdump)."""

from __future__ import annotations

from typing import Any

EXPECTATIONS: dict[str, dict[str, Any]] = {
    "m01-packets/m01-ethernet-framing-mtu.pcap": {
        "packet_count": 11,
        "required_layers": ["Ether", "ARP", "IP", "IPv6", "Dot1Q", "ICMP"],
        "tshark_filters": {
            "arp": 2,
            "ipv6": 2,
            "vlan": 1,
            "ip.flags.mf == 1": 2,
            "ip.frag_offset > 0": 2,
            "ip.id == 0x1a2b": 2,
        },
        "bpf_filters": {
            "arp": 2,
            "ip6": 2,
            "vlan": 1,
            "icmp": 6,
        },
    },
}
