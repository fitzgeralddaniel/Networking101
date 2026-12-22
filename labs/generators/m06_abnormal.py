"""Module 6 generator: Port scans, ARP spoofing, ICMP/SYN floods, DNS tunneling, cleartext auth, and C2 beaconing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    Raw,
    load_layer,
)

load_layer("tls")
from scapy.layers.tls.all import (  # noqa: E402
    ServerName,
    TLS,
    TLS_Ext_ServerName,
    TLSApplicationData,
    TLSClientHello,
    TLSServerHello,
)

from labs.common import (  # noqa: E402
    BASE_EPOCH,
    IPS,
    MACS,
    DeterministicClock,
    deterministic_ciphertext,
    finalize_packet,
    reset_rng,
    write_deterministic_pcap,
)

PCAP_SCANS_REL = "m06-abnormal/m06-port-scans.pcap"
PCAP_ARP_REL = "m06-abnormal/m06-arp-spoofing.pcap"
PCAP_FLOODS_REL = "m06-abnormal/m06-icmp-syn-floods.pcap"
PCAP_BEACON_REL = "m06-abnormal/m06-dns-tunneling-beaconing.pcap"


def _tcp_seg(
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
    pkt = (
        Ether(src=src_mac, dst=dst_mac)
        / IP(src=src_ip, dst=dst_ip, id=ip_id, flags="DF", ttl=ttl)
        / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=65535)
    )
    if payload:
        pkt = pkt / Raw(load=payload)
    return pkt


def _generate_port_scans() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    srv_ip = IPS["srv_web"]
    srv_mac = MACS["srv_web"]
    rtr_v20 = MACS["rtr_v20"]
    open_ports = {22, 80, 443}
    ip_id = 0x7000

    # 1. TCP SYN half-open scan across 12 ports from ext_scan -> srv_web
    syn_ports = [21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080]
    for idx, dport in enumerate(syn_ports):
        sport = 41000 + idx
        seq = 100000 + idx * 1000
        ip_id += 1
        pkts.append(
            finalize_packet(
                _tcp_seg(rtr_v20, srv_mac, IPS["ext_scan"], srv_ip, sport, dport, "S", seq, 0, ip_id, ttl=54),
                clk.tick(0.005),
            )
        )
        ip_id += 1
        if dport in open_ports:
            pkts.append(
                finalize_packet(
                    _tcp_seg(srv_mac, rtr_v20, srv_ip, IPS["ext_scan"], dport, sport, "SA", 500000 + idx, seq + 1, ip_id, ttl=64),
                    clk.tick(0.001),
                )
            )
            ip_id += 1
            pkts.append(
                finalize_packet(
                    _tcp_seg(rtr_v20, srv_mac, IPS["ext_scan"], srv_ip, sport, dport, "R", seq + 1, 0, ip_id, ttl=54),
                    clk.tick(0.001),
                )
            )
        else:
            pkts.append(
                finalize_packet(
                    _tcp_seg(srv_mac, rtr_v20, srv_ip, IPS["ext_scan"], dport, sport, "RA", 0, seq + 1, ip_id, ttl=64),
                    clk.tick(0.001),
                )
            )

    # 2. TCP FIN scan (flags="F") across 6 ports from rogue_lan -> srv_web
    fin_ports = [21, 22, 23, 80, 443, 3306]
    for idx, dport in enumerate(fin_ports):
        sport = 42000 + idx
        seq = 200000 + idx * 1000
        ip_id += 1
        pkts.append(
            finalize_packet(
                _tcp_seg(rtr_v20, srv_mac, IPS["rogue_lan"], srv_ip, sport, dport, "F", seq, 0, ip_id, ttl=63),
                clk.tick(0.010),
            )
        )
        if dport not in open_ports:
            ip_id += 1
            pkts.append(
                finalize_packet(
                    _tcp_seg(srv_mac, rtr_v20, srv_ip, IPS["rogue_lan"], dport, sport, "RA", 0, seq + 1, ip_id, ttl=64),
                    clk.tick(0.001),
                )
            )

    # 3. TCP Xmas scan (flags="FPU") across 6 ports from ext_scan -> srv_web
    xmas_ports = [21, 22, 25, 80, 443, 8080]
    for idx, dport in enumerate(xmas_ports):
        sport = 43000 + idx
        seq = 300000 + idx * 1000
        ip_id += 1
        pkts.append(
            finalize_packet(
                _tcp_seg(rtr_v20, srv_mac, IPS["ext_scan"], srv_ip, sport, dport, "FPU", seq, 0, ip_id, ttl=54),
                clk.tick(0.010),
            )
        )
        if dport not in open_ports:
            ip_id += 1
            pkts.append(
                finalize_packet(
                    _tcp_seg(srv_mac, rtr_v20, srv_ip, IPS["ext_scan"], dport, sport, "RA", 0, seq + 1, ip_id, ttl=64),
                    clk.tick(0.001),
                )
            )

    # 4. UDP port sweep across 6 closed ports from rogue_lan -> srv_web with ICMP Type 3 Code 3
    udp_ports = [53, 69, 123, 161, 500, 1900]
    for idx, dport in enumerate(udp_ports):
        sport = 44000 + idx
        ip_id += 1
        probe = finalize_packet(
            Ether(src=rtr_v20, dst=srv_mac)
            / IP(src=IPS["rogue_lan"], dst=srv_ip, id=ip_id, flags="DF", ttl=63)
            / UDP(sport=sport, dport=dport),
            clk.tick(0.010),
        )
        pkts.append(probe)
        ip_id += 1
        pkts.append(
            finalize_packet(
                Ether(src=srv_mac, dst=rtr_v20)
                / IP(src=srv_ip, dst=IPS["rogue_lan"], id=ip_id, ttl=64)
                / ICMP(type=3, code=3)
                / Raw(load=bytes(probe[IP])[:28]),
                clk.tick(0.002),
            )
        )

    out_path: Path = write_deterministic_pcap(PCAP_SCANS_REL, pkts)
    return {
        "module": "06-abnormal",
        "path": PCAP_SCANS_REL,
        "url": f"/pcaps/{PCAP_SCANS_REL}",
        "packet_count": len(pkts),
        "description": "TCP SYN half-open (12 ports), FIN (6 ports), Xmas (6 ports), and UDP sweep with ICMP Port Unreachable (6 ports).",
        "protocols": ["Ethernet II", "IPv4", "TCP", "UDP", "ICMP"],
        "file": str(out_path),
    }


def _generate_arp_spoofing() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    # 1. Normal ARP binding (ws1 -> gw_v10)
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

    # 2. Normal traffic from ws1 via legitimate gateway MAC rtr_v10 (02:00:10:00:00:01)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
            / IP(src=IPS["ws1"], dst=IPS["srv_dns"], id=0x7101, flags="DF", ttl=64)
            / UDP(sport=54501, dport=53)
            / DNS(id=0x8101, rd=1, qd=DNSQR(qname="intranet.example.com", qtype="A")),
            clk.tick(0.200),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IP(src=IPS["srv_dns"], dst=IPS["ws1"], id=0x7102, flags="DF", ttl=63)
            / UDP(sport=53, dport=54501)
            / DNS(
                id=0x8101,
                qr=1,
                aa=1,
                rd=1,
                ra=1,
                qd=DNSQR(qname="intranet.example.com", qtype="A"),
                an=DNSRR(rrname="intranet.example.com", type="A", ttl=300, rdata=IPS["ext_web"]),
            ),
            clk.tick(0.003),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["ws1"], MACS["rtr_v10"], IPS["ws1"], IPS["ext_web"], 51501, 80, "S", 100000, 0, 0x7103, ttl=64),
            clk.tick(0.050),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["rtr_v10"], MACS["ws1"], IPS["ext_web"], IPS["ws1"], 80, 51501, "SA", 500000, 100001, 0x7104, ttl=56),
            clk.tick(0.015),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["ws1"], MACS["rtr_v10"], IPS["ws1"], IPS["ext_web"], 51501, 80, "A", 100001, 500001, 0x7105, ttl=64),
            clk.tick(0.001),
        )
    )

    # 3. Spoofed / gratuitous ARP replies from rogue_lan (attacker MAC 02:00:66:00:00:66) claiming gw_v10
    pkts.append(
        finalize_packet(
            Ether(src=MACS["attacker"], dst=MACS["ws1"])
            / ARP(op=2, hwsrc=MACS["attacker"], psrc=IPS["gw_v10"], hwdst=MACS["ws1"], pdst=IPS["ws1"]),
            clk.tick(0.500),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["attacker"], dst=MACS["broadcast"])
            / ARP(op=2, hwsrc=MACS["attacker"], psrc=IPS["gw_v10"], hwdst=MACS["broadcast"], pdst=IPS["gw_v10"]),
            clk.tick(0.250),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["attacker"], dst=MACS["ws1"])
            / ARP(op=2, hwsrc=MACS["attacker"], psrc=IPS["gw_v10"], hwdst=MACS["ws1"], pdst=IPS["ws1"]),
            clk.tick(0.250),
        )
    )

    # 4. Victim ws1 now sends outbound frames to attacker MAC 02:00:66:00:00:66 instead of rtr_v10
    http_get = b"GET /login HTTP/1.1\r\nHost: intranet.example.com\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"
    pkts.append(
        finalize_packet(
            _tcp_seg(
                MACS["ws1"],
                MACS["attacker"],
                IPS["ws1"],
                IPS["ext_web"],
                51501,
                80,
                "PA",
                100001,
                500001,
                0x7106,
                ttl=64,
                payload=http_get,
            ),
            clk.tick(0.300),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["attacker"])
            / IP(src=IPS["ws1"], dst=IPS["ext_web"], id=0x7107, flags="DF", ttl=64)
            / ICMP(type=8, code=0, id=0x0601, seq=1)
            / Raw(load=b"HIJACKED-ICMP"),
            clk.tick(0.200),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["ws1"], MACS["attacker"], IPS["ws1"], IPS["ext_web"], 51502, 443, "S", 200000, 0, 0x7108, ttl=64),
            clk.tick(0.200),
        )
    )

    out_path: Path = write_deterministic_pcap(PCAP_ARP_REL, pkts)
    return {
        "module": "06-abnormal",
        "path": PCAP_ARP_REL,
        "url": f"/pcaps/{PCAP_ARP_REL}",
        "packet_count": len(pkts),
        "description": "Legitimate ARP gateway binding followed by rogue ARP spoofing and victim L2 traffic hijacked to attacker MAC.",
        "protocols": ["Ethernet II", "ARP", "IPv4", "UDP", "DNS", "TCP", "HTTP", "ICMP"],
        "file": str(out_path),
    }


def _generate_icmp_syn_floods() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    srv_ip, srv_mac, rtr_v20 = IPS["srv_web"], MACS["srv_web"], MACS["rtr_v20"]
    ip_id = 0x7200

    # 1. Normal baseline ping + completed TCP flow for contrast
    ip_id += 1
    pkts.append(
        finalize_packet(
            Ether(src=rtr_v20, dst=srv_mac)
            / IP(src=IPS["ws1"], dst=srv_ip, id=ip_id, flags="DF", ttl=63)
            / ICMP(type=8, code=0, id=0x0610, seq=1)
            / Raw(load=b"BASELINE-PING"),
            clk.tick(0.010),
        )
    )
    ip_id += 1
    pkts.append(
        finalize_packet(
            Ether(src=srv_mac, dst=rtr_v20)
            / IP(src=srv_ip, dst=IPS["ws1"], id=ip_id, flags="DF", ttl=64)
            / ICMP(type=0, code=0, id=0x0610, seq=1)
            / Raw(load=b"BASELINE-PING"),
            clk.tick(0.002),
        )
    )

    # Normal completed TCP flow (ws1 -> srv_web:80)
    c_seq, s_seq = 100000, 500000
    for flags, direction, seq, ack, payload in [
        ("S", "c2s", c_seq, 0, b""),
        ("SA", "s2c", s_seq, c_seq + 1, b""),
        ("A", "c2s", c_seq + 1, s_seq + 1, b""),
        ("PA", "c2s", c_seq + 1, s_seq + 1, b"GET / HTTP/1.1\r\nHost: srv\r\n\r\n"),
        ("A", "s2c", s_seq + 1, c_seq + 30, b""),
        ("FA", "c2s", c_seq + 30, s_seq + 1, b""),
        ("FA", "s2c", s_seq + 1, c_seq + 31, b""),
        ("A", "c2s", c_seq + 31, s_seq + 2, b""),
    ]:
        ip_id += 1
        if direction == "c2s":
            pkt = _tcp_seg(rtr_v20, srv_mac, IPS["ws1"], srv_ip, 51600, 80, flags, seq, ack, ip_id, ttl=63, payload=payload)
        else:
            pkt = _tcp_seg(srv_mac, rtr_v20, srv_ip, IPS["ws1"], 80, 51600, flags, seq, ack, ip_id, ttl=64, payload=payload)
        pkts.append(finalize_packet(pkt, clk.tick(0.003)))

    # 2. Deterministic 30-packet ICMP Echo flood (20 normal + 10 oversized 1400B probes) from ext_scan
    for i in range(30):
        ip_id += 1
        size = 1400 if i >= 20 else 64
        payload = f"ICMP-{i:02d}-".encode("ascii") + bytes((i + j) % 26 + 0x61 for j in range(size - 8))
        pkts.append(
            finalize_packet(
                Ether(src=rtr_v20, dst=srv_mac)
                / IP(src=IPS["ext_scan"], dst=srv_ip, id=ip_id, flags="DF", ttl=54)
                / ICMP(type=8, code=0, id=0x0666, seq=i + 1)
                / Raw(load=payload),
                clk.tick(0.002),
            )
        )

    # 3. Deterministic 40-packet TCP SYN flood from spoofed RFC 5737 198.51.100.x sources (zero ACK completions)
    # First 10 SYNs trigger half-open SYN+ACK replies (simulating a 10-slot backlog); remaining 30 are dropped silently.
    for i in range(40):
        ip_id += 1
        spoof_src = f"198.51.100.{10 + i}"
        pkts.append(
            finalize_packet(
                _tcp_seg(rtr_v20, srv_mac, spoof_src, srv_ip, 30000 + i, 80, "S", 900000 + i * 17, 0, ip_id, ttl=50),
                clk.tick(0.001),
            )
        )
        if i < 10:
            ip_id += 1
            pkts.append(
                finalize_packet(
                    _tcp_seg(
                        srv_mac,
                        rtr_v20,
                        srv_ip,
                        spoof_src,
                        80,
                        30000 + i,
                        "SA",
                        800000 + i,
                        900000 + i * 17 + 1,
                        ip_id,
                        ttl=64,
                    ),
                    clk.tick(0.0005),
                )
            )

    out_path: Path = write_deterministic_pcap(PCAP_FLOODS_REL, pkts)
    return {
        "module": "06-abnormal",
        "path": PCAP_FLOODS_REL,
        "url": f"/pcaps/{PCAP_FLOODS_REL}",
        "packet_count": len(pkts),
        "description": "Normal baseline contrasted with 30-packet ICMP Echo flood (incl. 1400B probes) and 40-packet spoofed-source TCP SYN flood with 10 unanswered SYN+ACKs before backlog exhaustion.",
        "protocols": ["Ethernet II", "IPv4", "ICMP", "TCP", "HTTP"],
        "file": str(out_path),
    }


def _short_http_beacon(
    clk: DeterministicClock,
    src_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    uri: str,
    host_hdr: str,
    c_isn: int,
    s_isn: int,
    ip_id_base: int,
    tick_before: float,
) -> list[Ether]:
    """Emit a 6-packet short HTTP beacon (SYN, SYN+ACK, ACK, GET, 200 OK + FIN, FIN+ACK)."""
    pkts: list[Ether] = []
    c_seq, s_seq = c_isn, s_isn
    req = f"GET {uri} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode("ascii")
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nNOOP"

    pkts.append(
        finalize_packet(
            _tcp_seg(src_mac, MACS["rtr_v10"], src_ip, dst_ip, sport, dport, "S", c_seq, 0, ip_id_base, ttl=64),
            clk.tick(tick_before),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["rtr_v10"], src_mac, dst_ip, src_ip, dport, sport, "SA", s_seq, c_seq + 1, ip_id_base + 1, ttl=56),
            clk.tick(0.010),
        )
    )
    c_seq += 1
    s_seq += 1
    pkts.append(
        finalize_packet(
            _tcp_seg(src_mac, MACS["rtr_v10"], src_ip, dst_ip, sport, dport, "A", c_seq, s_seq, ip_id_base + 2, ttl=64),
            clk.tick(0.001),
        )
    )
    pkts.append(
        finalize_packet(
            _tcp_seg(src_mac, MACS["rtr_v10"], src_ip, dst_ip, sport, dport, "PA", c_seq, s_seq, ip_id_base + 3, ttl=64, payload=req),
            clk.tick(0.002),
        )
    )
    c_seq += len(req)
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["rtr_v10"], src_mac, dst_ip, src_ip, dport, sport, "FPA", s_seq, c_seq, ip_id_base + 4, ttl=56, payload=resp),
            clk.tick(0.012),
        )
    )
    s_seq += len(resp) + 1
    pkts.append(
        finalize_packet(
            _tcp_seg(src_mac, MACS["rtr_v10"], src_ip, dst_ip, sport, dport, "FA", c_seq, s_seq, ip_id_base + 5, ttl=64),
            clk.tick(0.002),
        )
    )
    return pkts


def _generate_dns_tunneling_beaconing() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    # 1. Normal DNS queries (4 pkts)
    for idx, (qname, ans) in enumerate([("www.example.com", IPS["ext_web"]), ("api.example.com", IPS["srv_web"])]):
        pkts.append(
            finalize_packet(
                Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
                / IP(src=IPS["ws1"], dst=IPS["srv_dns"], id=0x7300 + idx * 2, flags="DF", ttl=64)
                / UDP(sport=54600 + idx, dport=53)
                / DNS(id=0x8200 + idx, rd=1, qd=DNSQR(qname=qname, qtype="A")),
                clk.tick(0.050),
            )
        )
        pkts.append(
            finalize_packet(
                Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
                / IP(src=IPS["srv_dns"], dst=IPS["ws1"], id=0x7301 + idx * 2, flags="DF", ttl=63)
                / UDP(sport=53, dport=54600 + idx)
                / DNS(
                    id=0x8200 + idx,
                    qr=1,
                    aa=1,
                    rd=1,
                    ra=1,
                    qd=DNSQR(qname=qname, qtype="A"),
                    an=DNSRR(rrname=qname, type="A", ttl=300, rdata=ans),
                ),
                clk.tick(0.003),
            )
        )

    # 2. Normal HTTPS traffic (ws1 -> ext_web:443, 11 pkts)
    ch = bytes(
        TLS(
            msg=[
                TLSClientHello(
                    version=0x0303,
                    gmt_unix_time=int(BASE_EPOCH),
                    random_bytes=b"\x11" * 28,
                    ciphers=[0xC02F],
                    ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=b"www.example.com")])],
                )
            ]
        )
    )
    sh = bytes(
        TLS(
            msg=[
                TLSServerHello(
                    version=0x0303,
                    gmt_unix_time=int(BASE_EPOCH),
                    random_bytes=b"\x22" * 28,
                    cipher=0xC02F,
                )
            ]
        )
    )
    app = bytes(TLS(msg=[TLSApplicationData(data=deterministic_ciphertext("m06-tls-app-www", 41))]))
    c_seq, s_seq = 100000, 500000
    for idx, (d, fl, seq, ack, pay) in enumerate(
        [
            ("c2s", "S", c_seq, 0, b""),
            ("s2c", "SA", s_seq, c_seq + 1, b""),
            ("c2s", "A", c_seq + 1, s_seq + 1, b""),
            ("c2s", "PA", c_seq + 1, s_seq + 1, ch),
            ("s2c", "PA", s_seq + 1, c_seq + 1 + len(ch), sh),
            ("c2s", "PA", c_seq + 1 + len(ch), s_seq + 1 + len(sh), app),
            ("s2c", "A", s_seq + 1 + len(sh), c_seq + 1 + len(ch) + len(app), b""),
            ("c2s", "FA", c_seq + 1 + len(ch) + len(app), s_seq + 1 + len(sh), b""),
            ("s2c", "FA", s_seq + 1 + len(sh), c_seq + 2 + len(ch) + len(app), b""),
            ("c2s", "A", c_seq + 2 + len(ch) + len(app), s_seq + 2 + len(sh), b""),
        ]
    ):
        if d == "c2s":
            pkt = _tcp_seg(MACS["ws1"], MACS["rtr_v10"], IPS["ws1"], IPS["ext_web"], 51700, 443, fl, seq, ack, 0x7320 + idx, ttl=64, payload=pay)
        else:
            pkt = _tcp_seg(MACS["rtr_v10"], MACS["ws1"], IPS["ext_web"], IPS["ws1"], 443, 51700, fl, seq, ack, 0x7320 + idx, ttl=56, payload=pay)
        pkts.append(finalize_packet(pkt, clk.tick(0.010)))

    # 3. 1 cleartext HTTP Basic Auth POST (ws2 -> ext_web:80, 10 pkts)
    auth_req = (
        b"POST /auth/login HTTP/1.1\r\n"
        b"Host: portal.example.net\r\n"
        b"Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=\r\n"
        b"Content-Length: 13\r\n"
        b"Connection: close\r\n\r\n"
        b"user=admin&ok"
    )
    auth_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
    c_seq, s_seq = 200000, 600000
    for idx, (d, fl, seq, ack, pay) in enumerate(
        [
            ("c2s", "S", c_seq, 0, b""),
            ("s2c", "SA", s_seq, c_seq + 1, b""),
            ("c2s", "A", c_seq + 1, s_seq + 1, b""),
            ("c2s", "PA", c_seq + 1, s_seq + 1, auth_req),
            ("s2c", "PA", s_seq + 1, c_seq + 1 + len(auth_req), auth_resp),
            ("c2s", "FA", c_seq + 1 + len(auth_req), s_seq + 1 + len(auth_resp), b""),
            ("s2c", "FA", s_seq + 1 + len(auth_resp), c_seq + 2 + len(auth_req), b""),
            ("c2s", "A", c_seq + 2 + len(auth_req), s_seq + 2 + len(auth_resp), b""),
        ]
    ):
        if d == "c2s":
            pkt = _tcp_seg(MACS["ws2"], MACS["rtr_v10"], IPS["ws2"], IPS["ext_web"], 51800, 80, fl, seq, ack, 0x7340 + idx, ttl=64, payload=pay)
        else:
            pkt = _tcp_seg(MACS["rtr_v10"], MACS["ws2"], IPS["ext_web"], IPS["ws2"], 80, 51800, fl, seq, ack, 0x7340 + idx, ttl=56, payload=pay)
        pkts.append(finalize_packet(pkt, clk.tick(0.015)))

    # 4. 12 high-entropy DNS TXT/A tunneling queries + responses (24 pkts)
    tunnel_labels = [
        "a7f9c2e10b4d88f12c9a",
        "9e4b1f7c3a8d02e65f11",
        "4c8a91d2f0e73b6c5a29",
        "f1e3b7c90d2a48e57c63",
        "6d2a8e4f1c9b73d05e82",
        "c3b5f9a18e7d24c60b94",
        "8a1d4e7f2b9c63a50d17",
        "e5c9a2b47f1d83e60c45",
        "2b7f4c9a1e8d35b60a79",
        "d9e1b4c72a8f63d50e18",
        "7f3a9c2e5b8d14f60c32",
        "1c6e8a4f9d2b73e50a64",
    ]
    for idx, label in enumerate(tunnel_labels):
        qtype = "TXT" if idx < 8 else "A"
        qname = f"{label}.d{idx + 1}.tunnel.example.net"
        sport = 55000 + idx
        txid = 0x8300 + idx
        pkts.append(
            finalize_packet(
                Ether(src=MACS["ws3"], dst=MACS["rtr_v10"])
                / IP(src=IPS["ws3"], dst=IPS["srv_dns"], id=0x7400 + idx * 2, flags="DF", ttl=64)
                / UDP(sport=sport, dport=53)
                / DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype=qtype)),
                clk.tick(0.150),
            )
        )
        rdata: Any = f"MZWGCZ33ORSXG5A{idx:02d}==".encode("ascii") if qtype == "TXT" else "198.51.100.77"
        pkts.append(
            finalize_packet(
                Ether(src=MACS["rtr_v10"], dst=MACS["ws3"])
                / IP(src=IPS["srv_dns"], dst=IPS["ws3"], id=0x7401 + idx * 2, flags="DF", ttl=63)
                / UDP(sport=53, dport=sport)
                / DNS(
                    id=txid,
                    qr=1,
                    rd=1,
                    ra=1,
                    qd=DNSQR(qname=qname, qtype=qtype),
                    an=DNSRR(rrname=qname, type=qtype, ttl=60, rdata=rdata),
                ),
                clk.tick(0.005),
            )
        )

    # 5. 8 periodic HTTP C2 beacons from ws3 -> ext_c2:8080 every exact 5.0s
    # Align GET packet interval to exact 5.000000s by controlling per-beacon elapsed sum = 5.0s
    beacon_start = round(clk.now + 2.0, 6)
    for i in range(8):
        target_t = round(beacon_start + i * 5.0, 6)
        delta = round(target_t - clk.now, 6)
        pkts.extend(
            _short_http_beacon(
                clk,
                MACS["ws3"],
                IPS["ws3"],
                IPS["ext_c2"],
                56000 + i,
                8080,
                "/beacon?id=ws3",
                "198.51.100.77:8080",
                300000 + i * 1000,
                700000 + i * 1000,
                0x7500 + i * 10,
                tick_before=delta,
            )
        )

    # 6. 4 jittered stretch beacons (~7.1s-8.4s) from rogue_lan -> ext_c2:8443
    jitter_deltas = [7.2, 8.1, 7.4, 8.3]
    for i, j_dt in enumerate(jitter_deltas):
        target_t = round(clk.now + j_dt, 6)
        pkts.extend(
            _short_http_beacon(
                clk,
                MACS["attacker"],
                IPS["rogue_lan"],
                IPS["ext_c2"],
                57100 + i,
                8443,
                "/poll?node=rogue",
                "198.51.100.77:8443",
                400000 + i * 1000,
                800000 + i * 1000,
                0x7600 + i * 10,
                tick_before=round(target_t - clk.now, 6),
            )
        )

    out_path: Path = write_deterministic_pcap(PCAP_BEACON_REL, pkts)
    return {
        "module": "06-abnormal",
        "path": PCAP_BEACON_REL,
        "url": f"/pcaps/{PCAP_BEACON_REL}",
        "packet_count": len(pkts),
        "description": "High-entropy DNS tunneling (12 TXT/A queries), cleartext HTTP Basic Auth, 8 exact-5.0s C2 beacons, and 4 jittered C2 beacons.",
        "protocols": ["Ethernet II", "IPv4", "UDP", "TCP", "DNS", "TLS", "HTTP"],
        "file": str(out_path),
    }


def generate() -> list[dict[str, Any]]:
    return [
        _generate_port_scans(),
        _generate_arp_spoofing(),
        _generate_icmp_syn_floods(),
        _generate_dns_tunneling_beaconing(),
    ]
