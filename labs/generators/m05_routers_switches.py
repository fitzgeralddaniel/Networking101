"""Module 5 generator: 802.1Q VLAN trunks, intra-VLAN switching, inter-VLAN routing (L2 rewrite + TTL decrement), and ACL drop."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import ARP, ICMP, IP, TCP, Dot1Q, Ether, Raw

from labs.common import (
    IPS,
    MACS,
    DeterministicClock,
    finalize_packet,
    reset_rng,
    write_deterministic_pcap,
)

PCAP_REL = "m05-routers-switches/m05-vlan-trunk-intervlan.pcap"


def _routed_tcp_step(
    clk: DeterministicClock,
    pkts: list[Ether],
    src_vlan: int,
    dst_vlan: int,
    src_mac: str,
    rtr_in_mac: str,
    rtr_out_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: str,
    seq: int,
    ack: int,
    ip_id: int,
    payload: bytes = b"",
) -> None:
    """Emit pre-router (TTL=64) and post-router (TTL=63) Dot1Q trunk frames with L2 MAC rewrite."""
    tcp_seg = TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=65535)
    if payload:
        tcp_seg = tcp_seg / Raw(load=payload)

    pre = (
        Ether(src=src_mac, dst=rtr_in_mac)
        / Dot1Q(vlan=src_vlan)
        / IP(src=src_ip, dst=dst_ip, id=ip_id, flags="DF", ttl=64)
        / tcp_seg
    )
    post = (
        Ether(src=rtr_out_mac, dst=dst_mac)
        / Dot1Q(vlan=dst_vlan)
        / IP(src=src_ip, dst=dst_ip, id=ip_id, flags="DF", ttl=63)
        / tcp_seg
    )
    pkts.append(finalize_packet(pre, clk.tick(0.002)))
    pkts.append(finalize_packet(post, clk.tick(0.0005)))


def _routed_tcp_flow(
    clk: DeterministicClock,
    pkts: list[Ether],
    c_vlan: int,
    s_vlan: int,
    c_mac: str,
    rtr_c_mac: str,
    rtr_s_mac: str,
    s_mac: str,
    c_ip: str,
    s_ip: str,
    c_port: int,
    s_port: int,
    c_isn: int,
    s_isn: int,
    exchanges: list[tuple[str, bytes]],
    ip_id_base: int,
) -> None:
    c_seq, s_seq = c_isn, s_isn
    ip_id = ip_id_base

    def c2s(flags: str, payload: bytes = b"") -> None:
        nonlocal ip_id
        ip_id += 1
        ack_num = 0 if flags == "S" else s_seq
        _routed_tcp_step(
            clk, pkts, c_vlan, s_vlan, c_mac, rtr_c_mac, rtr_s_mac, s_mac, c_ip, s_ip, c_port, s_port, flags, c_seq, ack_num, ip_id, payload
        )

    def s2c(flags: str, payload: bytes = b"") -> None:
        nonlocal ip_id
        ip_id += 1
        _routed_tcp_step(
            clk, pkts, s_vlan, c_vlan, s_mac, rtr_s_mac, rtr_c_mac, c_mac, s_ip, c_ip, s_port, c_port, flags, s_seq, c_seq, ip_id, payload
        )

    c2s("S")
    c_seq += 1
    s2c("SA")
    s_seq += 1
    c2s("A")

    for direction, payload in exchanges:
        if direction == "c2s":
            c2s("PA", payload)
            c_seq += len(payload)
            s2c("A")
        else:
            s2c("PA", payload)
            s_seq += len(payload)
            c2s("A")

    c2s("FA")
    c_seq += 1
    s2c("A")
    s2c("FA")
    s_seq += 1
    c2s("A")


def generate() -> list[dict[str, Any]]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    # 1. Intra-VLAN 10 L2 switching contrast: ws1 <-> ws2 (direct MACs, TTL stays 64, same VLAN 10)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["broadcast"])
            / Dot1Q(vlan=10)
            / ARP(op=1, hwsrc=MACS["ws1"], psrc=IPS["ws1"], hwdst="00:00:00:00:00:00", pdst=IPS["ws2"]),
            clk.tick(0.002),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws2"], dst=MACS["ws1"])
            / Dot1Q(vlan=10)
            / ARP(op=2, hwsrc=MACS["ws2"], psrc=IPS["ws2"], hwdst=MACS["ws1"], pdst=IPS["ws1"]),
            clk.tick(0.001),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["ws2"])
            / Dot1Q(vlan=10)
            / IP(src=IPS["ws1"], dst=IPS["ws2"], id=0x6001, flags="DF", ttl=64)
            / ICMP(type=8, code=0, id=0x0501, seq=1)
            / Raw(load=b"INTRA-VLAN10-PING"),
            clk.tick(0.003),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws2"], dst=MACS["ws1"])
            / Dot1Q(vlan=10)
            / IP(src=IPS["ws2"], dst=IPS["ws1"], id=0x6002, flags="DF", ttl=64)
            / ICMP(type=0, code=0, id=0x0501, seq=1)
            / Raw(load=b"INTRA-VLAN10-PING"),
            clk.tick(0.001),
        )
    )

    # 2. Inter-VLAN routed TCP/HTTP flow: ws1 (VLAN 10) <-> srv_web (VLAN 20)
    # Every packet appears twice on the trunk: pre-router (TTL=64) and post-router (TTL=63, L2 MAC rewrite)
    http_req = b"GET /vlan-test HTTP/1.1\r\nHost: srv.v20.local\r\nConnection: close\r\n\r\n"
    http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nVLAN20-OK\n"
    _routed_tcp_flow(
        clk,
        pkts,
        c_vlan=10,
        s_vlan=20,
        c_mac=MACS["ws1"],
        rtr_c_mac=MACS["rtr_v10"],
        rtr_s_mac=MACS["rtr_v20"],
        s_mac=MACS["srv_web"],
        c_ip=IPS["ws1"],
        s_ip=IPS["srv_web"],
        c_port=54010,
        s_port=80,
        c_isn=100000,
        s_isn=500000,
        exchanges=[("c2s", http_req), ("s2c", http_resp)],
        ip_id_base=0x6100,
    )

    # 3. VLAN 99 SSH admin traffic: admin (VLAN 99) <-> srv_web (VLAN 20)
    ssh_banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
    _routed_tcp_flow(
        clk,
        pkts,
        c_vlan=99,
        s_vlan=20,
        c_mac=MACS["admin"],
        rtr_c_mac=MACS["rtr_v99"],
        rtr_s_mac=MACS["rtr_v20"],
        s_mac=MACS["srv_web"],
        c_ip=IPS["admin"],
        s_ip=IPS["srv_web"],
        c_port=55999,
        s_port=22,
        c_isn=200000,
        s_isn=600000,
        exchanges=[("s2c", ssh_banner), ("c2s", ssh_banner)],
        ip_id_base=0x6200,
    )

    # 4. ACL-blocked cross-VLAN management attempt: ws1 (VLAN 10) -> admin (10.10.99.10:22)
    # Dropped at the router ACL: present on VLAN 10, never routed to VLAN 99, no reply.
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
            / Dot1Q(vlan=10)
            / IP(src=IPS["ws1"], dst=IPS["admin"], id=0x6301, flags="DF", ttl=64)
            / TCP(sport=54099, dport=22, flags="S", seq=999000, ack=0, window=65535),
            clk.tick(0.015),
        )
    )

    out_path: Path = write_deterministic_pcap(PCAP_REL, pkts)
    return [
        {
            "module": "05-routers-switches",
            "path": PCAP_REL,
            "url": f"/pcaps/{PCAP_REL}",
            "packet_count": len(pkts),
            "description": "802.1Q trunk carrying VLAN 10/20/99, intra-VLAN switching vs inter-VLAN routing (MAC rewrite + TTL 64->63), and ACL-blocked VLAN 10->99 SSH SYN.",
            "protocols": ["Ethernet II", "802.1Q", "ARP", "IPv4", "ICMP", "TCP", "HTTP", "SSH"],
            "file": str(out_path),
        }
    ]
