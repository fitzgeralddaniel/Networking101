"""Module 1 generator: Ethernet II framing, EtherTypes, 802.1Q tag, and IPv4 MTU fragmentation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import ARP, ICMP, IP, Dot1Q, Ether, ICMPv6EchoReply, ICMPv6EchoRequest, IPv6, Raw, fragment

from labs.common import (
    IPS,
    MACS,
    DeterministicClock,
    finalize_ip_for_fragmentation,
    finalize_packet,
    reset_rng,
    write_deterministic_pcap,
)

PCAP_REL = "m01-packets/m01-ethernet-framing-mtu.pcap"


def generate() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts = []

    # Frame 1-2: ARP Request (broadcast) and ARP Reply (unicast) -> EtherType 0x0806
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["broadcast"])
            / ARP(op=1, hwsrc=MACS["ws1"], psrc=IPS["ws1"], hwdst="00:00:00:00:00:00", pdst=IPS["gw_v10"]),
            clk.tick(0.002),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / ARP(op=2, hwsrc=MACS["rtr_v10"], psrc=IPS["gw_v10"], hwdst=MACS["ws1"], pdst=IPS["ws1"]),
            clk.tick(0.001),
        )
    )

    # Frame 3-4: Standard unfragmented IPv4 ICMP Echo Request/Reply with DF=1 -> EtherType 0x0800
    payload_small = b"NET101-MTU-TEST-" + b"A" * 40
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
            / IP(src=IPS["ws1"], dst=IPS["srv_web"], id=0x1001, flags="DF", ttl=64)
            / ICMP(type=8, code=0, id=0x0042, seq=1)
            / Raw(load=payload_small),
            clk.tick(0.005),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IP(src=IPS["srv_web"], dst=IPS["ws1"], id=0x2001, flags="DF", ttl=63)
            / ICMP(type=0, code=0, id=0x0042, seq=1)
            / Raw(load=payload_small),
            clk.tick(0.003),
        )
    )

    # Frame 5-6: IPv6 ICMPv6 Echo Request/Reply -> EtherType 0x86DD
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
            / IPv6(src=IPS["v6_ws1"], dst=IPS["v6_srv"], hlim=64)
            / ICMPv6EchoRequest(id=0x0077, seq=1, data=b"IPV6-FRAME-CHECK"),
            clk.tick(0.004),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IPv6(src=IPS["v6_srv"], dst=IPS["v6_ws1"], hlim=63)
            / ICMPv6EchoReply(id=0x0077, seq=1, data=b"IPV6-FRAME-CHECK"),
            clk.tick(0.003),
        )
    )

    # Frame 7: 802.1Q VLAN-tagged Ethernet frame (TPID 0x8100, VID 10 -> inner IPv4 0x0800)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws2"], dst=MACS["rtr_v10"])
            / Dot1Q(vlan=10, prio=0)
            / IP(src=IPS["ws2"], dst=IPS["srv_dns"], id=0x1002, flags="DF", ttl=64)
            / ICMP(type=8, code=0, id=0x0043, seq=1)
            / Raw(load=b"DOT1Q-ENCAP-HEADER-DEMO"),
            clk.tick(0.004),
        )
    )

    # Frame 8-9: Oversized 2000-byte ICMP payload fragmented across 1500-byte Ethernet MTU
    # fragsize=1480 yields Fragment 1 (1480B IP payload: 8B ICMP hdr + 1472B data, MF=1, frag=0)
    # and Fragment 2 (528B IP payload, MF=0, frag=185 since 1480 / 8 = 185)
    big_payload = b"FRAGDEMO-" + bytes((i % 26) + 65 for i in range(1991))
    base_ip = IP(
        finalize_ip_for_fragmentation(
            IP(src=IPS["ws1"], dst=IPS["srv_web"], id=0x1A2B, ttl=64)
            / ICMP(type=8, code=0, id=0x0044, seq=2)
            / Raw(load=big_payload)
        )
    )
    frags = fragment(base_ip, fragsize=1480)
    for idx, frag_ip in enumerate(frags):
        pkts.append(
            finalize_packet(
                Ether(src=MACS["ws1"], dst=MACS["rtr_v10"]) / frag_ip,
                clk.tick(0.001 if idx == 0 else 0.0005),
            )
        )

    # Frame 10-11: Fragmented ICMP Echo Reply returning (ID=0x3C4D)
    reply_ip = IP(
        finalize_ip_for_fragmentation(
            IP(src=IPS["srv_web"], dst=IPS["ws1"], id=0x3C4D, ttl=63)
            / ICMP(type=0, code=0, id=0x0044, seq=2)
            / Raw(load=big_payload)
        )
    )
    for idx, frag_ip in enumerate(fragment(reply_ip, fragsize=1480)):
        pkts.append(
            finalize_packet(
                Ether(src=MACS["rtr_v10"], dst=MACS["ws1"]) / frag_ip,
                clk.tick(0.002 if idx == 0 else 0.0005),
            )
        )

    out_path: Path = write_deterministic_pcap(PCAP_REL, pkts)
    return {
        "module": "01-packets-and-framing",
        "path": PCAP_REL,
        "url": f"/pcaps/{PCAP_REL}",
        "packet_count": len(pkts),
        "description": "Ethernet II framing (ARP, IPv4, IPv6), 802.1Q VLAN tag overhead, and 2000-byte IPv4 MTU fragmentation.",
        "protocols": ["Ethernet II", "802.1Q", "ARP", "IPv4", "IPv6", "ICMP", "ICMPv6"],
        "file": str(out_path),
    }
