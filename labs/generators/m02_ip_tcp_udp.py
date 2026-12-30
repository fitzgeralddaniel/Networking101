"""Module 2 generator: IPv4/TCP/UDP headers, 3-way handshake, RFC 9293 SEQ/ACK math, FIN/RST teardown, and TTL expiry."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw

from labs.common import (
    IPS,
    MACS,
    DeterministicClock,
    finalize_packet,
    reset_rng,
    write_deterministic_pcap,
)

PCAP_HANDSHAKE_REL = "m02-ip-tcp-udp/m02-tcp-handshake-teardown.pcap"
PCAP_UDP_TTL_REL = "m02-ip-tcp-udp/m02-udp-vs-tcp-ttl.pcap"


def _tcp_pkt(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: str,
    seq: int,
    ack: int,
    ip_id: int,
    ttl: int = 64,
    payload: bytes = b"",
) -> Ether:
    tcp_kwargs: dict[str, Any] = {
        "sport": sport,
        "dport": dport,
        "flags": flags,
        "seq": seq,
        "ack": ack,
        "window": 65535,
    }
    if "S" in flags:
        tcp_kwargs["options"] = [("MSS", 1460)]
    pkt = (
        Ether(src=src_mac, dst=dst_mac)
        / IP(src=src_ip, dst=dst_ip, id=ip_id, flags="DF", ttl=ttl)
        / TCP(**tcp_kwargs)
    )
    if payload:
        pkt = pkt / Raw(load=payload)
    return pkt


def _generate_handshake_teardown() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts = []

    c_ip, s_ip = IPS["ws1"], IPS["srv_web"]
    c_mac, gw_mac = MACS["ws1"], MACS["rtr_v10"]
    c_port, s_port = 51000, 80
    c_seq, s_seq = 100000, 500000

    # 3-way handshake
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "S", c_seq, 0, 0x2001, ttl=64),
            clk.tick(0.002),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "SA", s_seq, c_seq + 1, 0x3001, ttl=63),
            clk.tick(0.001),
        )
    )
    c_seq += 1
    s_seq += 1
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "A", c_seq, s_seq, 0x2002, ttl=64),
            clk.tick(0.0005),
        )
    )

    # Explicit 64-byte client PSH+ACK and server ACK
    req_bytes = b"GET /status HTTP/1.1\r\nHost: web.internal\r\nUser-Agent: n101/1\r\n\r\n"
    assert len(req_bytes) == 64, f"Expected 64B client payload, got {len(req_bytes)}"
    pkts.append(
        finalize_packet(
            _tcp_pkt(
                c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "PA", c_seq, s_seq, 0x2003, ttl=64, payload=req_bytes
            ),
            clk.tick(0.002),
        )
    )
    c_seq += len(req_bytes)
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "A", s_seq, c_seq, 0x3002, ttl=63),
            clk.tick(0.001),
        )
    )

    # Explicit 128-byte server PSH+ACK and client ACK
    resp_hdr = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 44\r\nConnection: close\r\n\r\n"
    resp_body = b'{"status":"healthy","service":"web-001"}\r\n  '
    resp_bytes = resp_hdr + resp_body
    assert len(resp_bytes) == 128, f"Expected 128B server payload, got {len(resp_bytes)}"
    pkts.append(
        finalize_packet(
            _tcp_pkt(
                gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "PA", s_seq, c_seq, 0x3003, ttl=63, payload=resp_bytes
            ),
            clk.tick(0.003),
        )
    )
    s_seq += len(resp_bytes)
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "A", c_seq, s_seq, 0x2004, ttl=64),
            clk.tick(0.0005),
        )
    )

    # Graceful 4-way FIN teardown
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "FA", c_seq, s_seq, 0x2005, ttl=64),
            clk.tick(0.002),
        )
    )
    c_seq += 1
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "A", s_seq, c_seq, 0x3004, ttl=63),
            clk.tick(0.001),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "FA", s_seq, c_seq, 0x3005, ttl=63),
            clk.tick(0.001),
        )
    )
    s_seq += 1
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "A", c_seq, s_seq, 0x2006, ttl=64),
            clk.tick(0.0005),
        )
    )

    # Second short flow rejected with RST+ACK on closed port 8443
    rst_port = 51001
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, rst_port, 8443, "S", 200000, 0, 0x2010, ttl=64),
            clk.tick(0.015),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, 8443, rst_port, "RA", 0, 200001, 0x3010, ttl=63),
            clk.tick(0.001),
        )
    )

    out_path: Path = write_deterministic_pcap(PCAP_HANDSHAKE_REL, pkts)
    return {
        "module": "02-ip-tcp-udp",
        "path": PCAP_HANDSHAKE_REL,
        "url": f"/pcaps/{PCAP_HANDSHAKE_REL}",
        "packet_count": len(pkts),
        "description": "TCP 3-way handshake, exact RFC 9293 64B/128B SEQ/ACK data exchange, 4-way FIN teardown, and closed-port RST+ACK.",
        "protocols": ["Ethernet II", "IPv4", "TCP"],
        "file": str(out_path),
    }


def _generate_udp_vs_tcp_ttl() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts = []

    # Connectionless UDP DNS exchange (ws1:52000 -> srv_dns:53 and reply)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
            / IP(src=IPS["ws1"], dst=IPS["srv_dns"], id=0x2101, flags="DF", ttl=64)
            / UDP(sport=52000, dport=53)
            / DNS(id=0x5301, rd=1, qd=DNSQR(qname="metrics.example.internal", qtype="A")),
            clk.tick(0.002),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IP(src=IPS["srv_dns"], dst=IPS["ws1"], id=0x3101, flags="DF", ttl=63)
            / UDP(sport=53, dport=52000)
            / DNS(
                id=0x5301,
                qr=1,
                aa=1,
                rd=1,
                ra=1,
                qd=DNSQR(qname="metrics.example.internal", qtype="A"),
                an=DNSRR(rrname="metrics.example.internal", type="A", ttl=120, rdata=IPS["srv_web"]),
            ),
            clk.tick(0.002),
        )
    )

    # Short TCP flow (ws2:52001 -> srv_web:80) for stateful contrast
    c_ip, s_ip = IPS["ws2"], IPS["srv_web"]
    c_mac, gw_mac = MACS["ws2"], MACS["rtr_v10"]
    c_port, s_port = 52001, 80
    c_seq, s_seq = 300000, 700000

    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "S", c_seq, 0, 0x2201, ttl=64),
            clk.tick(0.005),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "SA", s_seq, c_seq + 1, 0x3201, ttl=63),
            clk.tick(0.001),
        )
    )
    c_seq += 1
    s_seq += 1
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "A", c_seq, s_seq, 0x2202, ttl=64),
            clk.tick(0.001),
        )
    )
    msg = b"HEAD /health HTTP/1.1\r\nHost: srv\r\n\r\n"
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "PA", c_seq, s_seq, 0x2203, ttl=64, payload=msg),
            clk.tick(0.002),
        )
    )
    c_seq += len(msg)
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "A", s_seq, c_seq, 0x3202, ttl=63),
            clk.tick(0.001),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "FA", c_seq, s_seq, 0x2204, ttl=64),
            clk.tick(0.002),
        )
    )
    c_seq += 1
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "A", s_seq, c_seq, 0x3203, ttl=63),
            clk.tick(0.001),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_pkt(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, "FA", s_seq, c_seq, 0x3204, ttl=63),
            clk.tick(0.001),
        )
    )
    s_seq += 1
    pkts.append(
        finalize_packet(
            _tcp_pkt(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, "A", c_seq, s_seq, 0x2205, ttl=64),
            clk.tick(0.001),
        )
    )

    # Low-TTL (ttl=1) UDP probe from ws1 -> ext_web:33434 triggering ICMP Type 11 Code 0 from gw_v10
    probe_pkt = finalize_packet(
        Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
        / IP(src=IPS["ws1"], dst=IPS["ext_web"], id=0x2301, ttl=1)
        / UDP(sport=52002, dport=33434)
        / Raw(load=b"TRACEROUTE-TTL1-PROBE"),
        clk.tick(0.010),
    )
    pkts.append(probe_pkt)

    embedded_ip_udp = bytes(probe_pkt[IP])[:28]
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IP(src=IPS["gw_v10"], dst=IPS["ws1"], id=0x3301, ttl=64)
            / ICMP(type=11, code=0)
            / Raw(load=embedded_ip_udp),
            clk.tick(0.002),
        )
    )

    out_path: Path = write_deterministic_pcap(PCAP_UDP_TTL_REL, pkts)
    return {
        "module": "02-ip-tcp-udp",
        "path": PCAP_UDP_TTL_REL,
        "url": f"/pcaps/{PCAP_UDP_TTL_REL}",
        "packet_count": len(pkts),
        "description": "Connectionless UDP exchange vs stateful TCP flow, plus TTL=1 UDP probe triggering ICMP Time Exceeded (Type 11 Code 0).",
        "protocols": ["Ethernet II", "IPv4", "UDP", "TCP", "ICMP"],
        "file": str(out_path),
    }


def generate() -> list[dict[str, Any]]:
    return [_generate_handshake_teardown(), _generate_udp_vs_tcp_ttl()]
