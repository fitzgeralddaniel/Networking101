"""Module 7 generator: Capstone mixed incident triage capture and post-remediation verification capture."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    IP,
    TCP,
    UDP,
    Ether,
    NTPHeader,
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
    NTP_EPOCH_OFFSET,
    DeterministicClock,
    deterministic_ciphertext,
    finalize_packet,
    reset_rng,
    write_deterministic_pcap,
)

PCAP_TRIAGE_REL = "m07-remediation/m07-incident-triage-mixed.pcap"
PCAP_VERIFY_REL = "m07-remediation/m07-post-remediation-verify.pcap"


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


def _tcp_flow(
    clk: DeterministicClock,
    c_mac: str,
    gw_mac: str,
    c_ip: str,
    s_ip: str,
    c_port: int,
    s_port: int,
    c_isn: int,
    s_isn: int,
    exchanges: list[tuple[str, bytes]],
    ip_id_base: int,
    c_ttl: int = 64,
    s_ttl: int = 63,
) -> list[Ether]:
    pkts: list[Ether] = []
    c_seq, s_seq = c_isn, s_isn
    ip_id = ip_id_base

    def make(direction: str, flags: str, seq: int, ack: int, payload: bytes = b"") -> Ether:
        nonlocal ip_id
        ip_id += 1
        if direction == "c2s":
            return _tcp_seg(c_mac, gw_mac, c_ip, s_ip, c_port, s_port, flags, seq, ack, ip_id, c_ttl, payload)
        return _tcp_seg(gw_mac, c_mac, s_ip, c_ip, s_port, c_port, flags, seq, ack, ip_id, s_ttl, payload)

    pkts.append(finalize_packet(make("c2s", "S", c_seq, 0), clk.tick(0.002)))
    pkts.append(finalize_packet(make("s2c", "SA", s_seq, c_seq + 1), clk.tick(0.002)))
    c_seq += 1
    s_seq += 1
    pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.001)))

    for direction, payload in exchanges:
        if direction == "c2s":
            pkts.append(finalize_packet(make("c2s", "PA", c_seq, s_seq, payload), clk.tick(0.003)))
            c_seq += len(payload)
            pkts.append(finalize_packet(make("s2c", "A", s_seq, c_seq), clk.tick(0.002)))
        else:
            pkts.append(finalize_packet(make("s2c", "PA", s_seq, c_seq, payload), clk.tick(0.003)))
            s_seq += len(payload)
            pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.001)))

    pkts.append(finalize_packet(make("c2s", "FA", c_seq, s_seq), clk.tick(0.002)))
    c_seq += 1
    pkts.append(finalize_packet(make("s2c", "A", s_seq, c_seq), clk.tick(0.001)))
    pkts.append(finalize_packet(make("s2c", "FA", s_seq, c_seq), clk.tick(0.001)))
    s_seq += 1
    pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.001)))
    return pkts


def _dns_pair(
    clk: DeterministicClock,
    c_mac: str,
    c_ip: str,
    sport: int,
    txid: int,
    qname: str,
    qtype: str,
    rdata: Any,
    ip_id_base: int,
) -> list[Ether]:
    q = finalize_packet(
        Ether(src=c_mac, dst=MACS["rtr_v10"])
        / IP(src=c_ip, dst=IPS["srv_dns"], id=ip_id_base, flags="DF", ttl=64)
        / UDP(sport=sport, dport=53)
        / DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype=qtype)),
        clk.tick(0.010),
    )
    r = finalize_packet(
        Ether(src=MACS["rtr_v10"], dst=c_mac)
        / IP(src=IPS["srv_dns"], dst=c_ip, id=ip_id_base + 1, flags="DF", ttl=63)
        / UDP(sport=53, dport=sport)
        / DNS(
            id=txid,
            qr=1,
            aa=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname=qname, qtype=qtype),
            an=DNSRR(rrname=qname, type=qtype, ttl=120, rdata=rdata),
        ),
        clk.tick(0.003),
    )
    return [q, r]


def _tls_exchanges(sni: str) -> list[tuple[str, bytes]]:
    ch = bytes(
        TLS(
            msg=[
                TLSClientHello(
                    version=0x0303,
                    gmt_unix_time=int(BASE_EPOCH),
                    random_bytes=b"\x11" * 28,
                    ciphers=[0xC02F],
                    ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=sni.encode("ascii"))])],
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
    app_len = len(f"GET / HTTP/1.1\r\nHost: {sni}\r\n\r\n".encode("ascii"))
    app = bytes(TLS(msg=[TLSApplicationData(data=deterministic_ciphertext(f"m07-tls-app-{sni}", app_len))]))
    return [("c2s", ch), ("s2c", sh), ("c2s", app)]


def _ntp_pair(clk: DeterministicClock, ip_id_base: int) -> list[Ether]:
    t_req = clk.tick(0.100)
    t_req_era = t_req + NTP_EPOCH_OFFSET
    req = finalize_packet(
        Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
        / IP(src=IPS["ws1"], dst=IPS["srv_dns"], id=ip_id_base, flags="DF", ttl=64)
        / UDP(sport=53123, dport=123)
        / NTPHeader(version=4, mode=3, stratum=0, ref=0, orig=0, recv=0, sent=t_req_era),
        t_req,
    )
    t_resp = clk.tick(0.003)
    t_resp_era = t_resp + NTP_EPOCH_OFFSET
    resp = finalize_packet(
        Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
        / IP(src=IPS["srv_dns"], dst=IPS["ws1"], id=ip_id_base + 1, flags="DF", ttl=63)
        / UDP(sport=123, dport=53123)
        / NTPHeader(
            version=4,
            mode=4,
            stratum=2,
            id=IPS["ext_ntp"],
            ref=t_req_era - 1.0,
            orig=t_req_era,
            recv=t_req_era + 0.001,
            sent=t_resp_era,
        ),
        t_resp,
    )
    return [req, resp]


def _generate_triage_mixed() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    open_ports = {22, 80, 443}
    exfil_labels = [
        "d4f1a9c2e8b703a19e2c",
        "7a3e9c1b5d8f24a60e71",
        "c8b2e4f9a1d735c60b83",
        "9f1d3a7c5e2b84f60a19",
        "3e7b5c9a1d4f82e60c35",
    ]

    def add_exfil_pair(idx: int) -> None:
        label = exfil_labels[idx]
        qname = f"{label}.s{idx + 1}.exfil.example.net"
        pkts.extend(
            _dns_pair(
                clk,
                MACS["ws3"],
                IPS["ws3"],
                55300 + idx,
                0x9500 + idx,
                qname,
                "TXT",
                f"ACK-{idx + 1}-OK".encode("ascii"),
                0x8400 + idx * 2,
            )
        )

    def add_beacon(i: int, target_rel: float) -> None:
        target_t = round(t0 + target_rel, 6)
        c_seq, s_seq = 910000 + i * 1000, 950000 + i * 1000
        sport = 56300 + i
        req = b"GET /checkin?host=ws3 HTTP/1.1\r\nHost: 198.51.100.77:8080\r\nConnection: close\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nWAIT"
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["ws3"], MACS["rtr_v10"], IPS["ws3"], IPS["ext_c2"], sport, 8080, "S", c_seq, 0, 0x8500 + i * 10, ttl=64),
                clk.tick(round(target_t - clk.now, 6)),
            )
        )
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["rtr_v10"], MACS["ws3"], IPS["ext_c2"], IPS["ws3"], 8080, sport, "SA", s_seq, c_seq + 1, 0x8501 + i * 10, ttl=56),
                clk.tick(0.010),
            )
        )
        c_seq += 1
        s_seq += 1
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["ws3"], MACS["rtr_v10"], IPS["ws3"], IPS["ext_c2"], sport, 8080, "A", c_seq, s_seq, 0x8502 + i * 10, ttl=64),
                clk.tick(0.001),
            )
        )
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["ws3"], MACS["rtr_v10"], IPS["ws3"], IPS["ext_c2"], sport, 8080, "PA", c_seq, s_seq, 0x8503 + i * 10, ttl=64, payload=req),
                clk.tick(0.002),
            )
        )
        c_seq += len(req)
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["rtr_v10"], MACS["ws3"], IPS["ext_c2"], IPS["ws3"], 8080, sport, "FPA", s_seq, c_seq, 0x8504 + i * 10, ttl=56, payload=resp),
                clk.tick(0.012),
            )
        )
        s_seq += len(resp) + 1
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["ws3"], MACS["rtr_v10"], IPS["ws3"], IPS["ext_c2"], sport, 8080, "FA", c_seq, s_seq, 0x8505 + i * 10, ttl=64),
                clk.tick(0.002),
            )
        )

    # 1. Frames 1-2: Legitimate ARP (ws1 -> gw_v10)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["broadcast"])
            / ARP(op=1, hwsrc=MACS["ws1"], psrc=IPS["ws1"], hwdst="00:00:00:00:00:00", pdst=IPS["gw_v10"]),
            clk.tick(0.002),
        )
    )
    t0 = float(pkts[0].time)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / ARP(op=2, hwsrc=MACS["rtr_v10"], psrc=IPS["gw_v10"], hwdst=MACS["ws1"], pdst=IPS["ws1"]),
            clk.tick(0.001),
        )
    )

    def advance_to(target_rel: float) -> None:
        delta = round(t0 + target_rel - clk.now, 6)
        if delta > 0:
            clk.tick(delta)

    # 2. Frames 3-4: ws1 DNS A (portal.example.com)
    advance_to(0.090)
    pkts.extend(_dns_pair(clk, MACS["ws1"], IPS["ws1"], 54101, 0x9001, "portal.example.com", "A", IPS["srv_web"], 0x8001))

    # 3. Frames 5-15: ws1 HTTP GET /status (GET is Frame 8)
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws1"],
            MACS["rtr_v10"],
            IPS["ws1"],
            IPS["srv_web"],
            51100,
            80,
            100000,
            500000,
            [
                ("c2s", b"GET /status HTTP/1.1\r\nHost: portal.example.com\r\nConnection: close\r\n\r\n"),
                ("s2c", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"),
            ],
            ip_id_base=0x8010,
        )
    )

    # 4. Frames 16-19: Threat (c) ws3 DNS TXT exfil #1-2
    advance_to(1.190)
    add_exfil_pair(0)
    add_exfil_pair(1)

    # 5. Frames 20-25: Threat (c) ws3 HTTP C2 Beacon #1 (SYN at +2.000s, GET Frame 23 at +2.013s)
    add_beacon(0, 2.000)

    # 6. Frames 26-32: Threat (b) ext_scan (203.0.113.45) Xmas scan on [21, 25, 80, 8080]
    advance_to(3.090)
    for idx, dport in enumerate([21, 25, 80, 8080]):
        sport = 47000 + idx
        seq = 800000 + idx * 100
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["rtr_v20"], MACS["srv_web"], IPS["ext_scan"], IPS["srv_web"], sport, dport, "FPU", seq, 0, 0x8300 + idx * 2, ttl=54),
                clk.tick(0.010),
            )
        )
        if dport not in open_ports:
            pkts.append(
                finalize_packet(
                    _tcp_seg(MACS["srv_web"], MACS["rtr_v20"], IPS["srv_web"], IPS["ext_scan"], dport, sport, "RA", 0, seq + 1, 0x8301 + idx * 2, ttl=64),
                    clk.tick(0.001),
                )
            )

    # 7. Frames 33-34: ws2 DNS A (app.example.com)
    advance_to(4.190)
    pkts.extend(_dns_pair(clk, MACS["ws2"], IPS["ws2"], 54201, 0x9002, "app.example.com", "A", IPS["srv_web"], 0x8030))

    # 8. Frames 35-47: ws2 HTTPS/TLSv1.2 (SNI=app.example.com)
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws2"],
            MACS["rtr_v10"],
            IPS["ws2"],
            IPS["srv_web"],
            51243,
            443,
            200000,
            600000,
            _tls_exchanges("app.example.com"),
            ip_id_base=0x8040,
        )
    )

    # 9. Frames 48-64: Threat (a) rogue_lan (10.10.10.66) internal SYN scan
    advance_to(5.392)
    scan_ports = [21, 22, 23, 80, 443, 3306, 8080]
    for idx, dport in enumerate(scan_ports):
        sport = 46000 + idx
        seq = 600000 + idx * 100
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["attacker"], MACS["rtr_v10"], IPS["rogue_lan"], IPS["srv_web"], sport, dport, "S", seq, 0, 0x8200 + idx * 4, ttl=64),
                clk.tick(0.008),
            )
        )
        if dport in open_ports:
            pkts.append(
                finalize_packet(
                    _tcp_seg(MACS["rtr_v10"], MACS["attacker"], IPS["srv_web"], IPS["rogue_lan"], dport, sport, "SA", 700000 + idx, seq + 1, 0x8201 + idx * 4, ttl=63),
                    clk.tick(0.001),
                )
            )
            pkts.append(
                finalize_packet(
                    _tcp_seg(MACS["attacker"], MACS["rtr_v10"], IPS["rogue_lan"], IPS["srv_web"], sport, dport, "R", seq + 1, 0, 0x8202 + idx * 4, ttl=64),
                    clk.tick(0.001),
                )
            )
        else:
            pkts.append(
                finalize_packet(
                    _tcp_seg(MACS["rtr_v10"], MACS["attacker"], IPS["srv_web"], IPS["rogue_lan"], dport, sport, "RA", 0, seq + 1, 0x8201 + idx * 4, ttl=63),
                    clk.tick(0.001),
                )
            )

    # 10. Frames 65-68: Threat (c) ws3 DNS TXT exfil #3-4
    advance_to(6.090)
    add_exfil_pair(2)
    add_exfil_pair(3)

    # 11. Frames 69-74: Threat (c) ws3 HTTP C2 Beacon #2 (SYN at +7.000s, GET Frame 72 at +7.013s)
    add_beacon(1, 7.000)

    # 12. Frames 75-76: ws1 NTPv4 sync (srv_dns:123)
    advance_to(8.200)
    pkts.extend(_ntp_pair(clk, 0x8060))

    # 13. Frames 77-86: Threat (b) ext_scan (203.0.113.45) SYN scan on [22, 23, 443, 3389]
    advance_to(9.190)
    for idx, dport in enumerate([22, 23, 443, 3389]):
        sport = 47100 + idx
        seq = 850000 + idx * 100
        pkts.append(
            finalize_packet(
                _tcp_seg(MACS["rtr_v20"], MACS["srv_web"], IPS["ext_scan"], IPS["srv_web"], sport, dport, "S", seq, 0, 0x8320 + idx * 4, ttl=54),
                clk.tick(0.010),
            )
        )
        if dport in open_ports:
            pkts.append(
                finalize_packet(
                    _tcp_seg(MACS["srv_web"], MACS["rtr_v20"], IPS["srv_web"], IPS["ext_scan"], dport, sport, "SA", 900000 + idx, seq + 1, 0x8321 + idx * 4, ttl=64),
                    clk.tick(0.001),
                )
            )
            pkts.append(
                finalize_packet(
                    _tcp_seg(MACS["rtr_v20"], MACS["srv_web"], IPS["ext_scan"], IPS["srv_web"], sport, dport, "R", seq + 1, 0, 0x8322 + idx * 4, ttl=54),
                    clk.tick(0.001),
                )
            )
        else:
            pkts.append(
                finalize_packet(
                    _tcp_seg(MACS["srv_web"], MACS["rtr_v20"], IPS["srv_web"], IPS["ext_scan"], dport, sport, "RA", 0, seq + 1, 0x8321 + idx * 4, ttl=64),
                    clk.tick(0.001),
                )
            )

    # 14. Frames 87-97: Legitimate Admin SSH (admin -> srv_web:22)
    advance_to(10.398)
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["admin"],
            MACS["rtr_v99"],
            IPS["admin"],
            IPS["srv_web"],
            55022,
            22,
            300000,
            700000,
            [("s2c", b"SSH-2.0-OpenSSH_9.6p1\r\n"), ("c2s", b"SSH-2.0-OpenSSH_9.6p1\r\n")],
            ip_id_base=0x8070,
        )
    )

    # 15. Frames 98-99: Threat (c) ws3 DNS TXT exfil #5
    advance_to(11.290)
    add_exfil_pair(4)

    # 16. Frames 100-105: Threat (c) ws3 HTTP C2 Beacon #3 (SYN at +12.000s, GET Frame 103 at +12.013s)
    add_beacon(2, 12.000)

    # 17. Frames 106-107: Threat (a) rogue_lan ARP spoofing (after all normal VLAN 10 traffic finishes)
    advance_to(12.600)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["attacker"], dst=MACS["ws1"])
            / ARP(op=2, hwsrc=MACS["attacker"], psrc=IPS["gw_v10"], hwdst=MACS["ws1"], pdst=IPS["ws1"]),
            clk.now,
        )
    )
    advance_to(12.700)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["attacker"], dst=MACS["broadcast"])
            / ARP(op=2, hwsrc=MACS["attacker"], psrc=IPS["gw_v10"], hwdst=MACS["broadcast"], pdst=IPS["gw_v10"]),
            clk.now,
        )
    )

    # 18. Frames 108-109: Threat (a) Hijacked ws1 outbound TCP SYNs to attacker MAC
    advance_to(12.850)
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["ws1"], MACS["attacker"], IPS["ws1"], IPS["ext_web"], 51199, 443, "S", 400000, 0, 0x8101, ttl=64),
            clk.now,
        )
    )
    advance_to(12.900)
    pkts.append(
        finalize_packet(
            _tcp_seg(MACS["ws1"], MACS["attacker"], IPS["ws1"], IPS["ext_web"], 51200, 80, "S", 401000, 0, 0x8102, ttl=64),
            clk.now,
        )
    )

    out_path: Path = write_deterministic_pcap(PCAP_TRIAGE_REL, pkts)
    return {
        "module": "07-remediation",
        "path": PCAP_TRIAGE_REL,
        "url": f"/pcaps/{PCAP_TRIAGE_REL}",
        "packet_count": len(pkts),
        "description": "Capstone incident triage interleaving healthy VLAN 10/20/99 baseline chronologically with ARP spoofing, internal/external scans, DNS exfiltration, and HTTP C2 beacons.",
        "protocols": ["Ethernet II", "ARP", "IPv4", "UDP", "TCP", "DNS", "HTTP", "TLS", "NTP", "SSH"],
        "file": str(out_path),
    }


def _generate_post_remediation_verify() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    # 1. Clean gratuitous ARP restoration (gw_v10 -> 02:00:10:00:00:01) + ws1 verification
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["broadcast"])
            / ARP(op=2, hwsrc=MACS["rtr_v10"], psrc=IPS["gw_v10"], hwdst=MACS["broadcast"], pdst=IPS["gw_v10"]),
            clk.tick(0.002),
        )
    )

    # 2. Normal ws1 DNS + HTTP (srv_web:80)
    pkts.extend(_dns_pair(clk, MACS["ws1"], IPS["ws1"], 54701, 0x9901, "portal.example.com", "A", IPS["srv_web"], 0x9001))
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws1"],
            MACS["rtr_v10"],
            IPS["ws1"],
            IPS["srv_web"],
            51900,
            80,
            100000,
            500000,
            [
                ("c2s", b"GET /health HTTP/1.1\r\nHost: portal.example.com\r\nConnection: close\r\n\r\n"),
                ("s2c", b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nHEALTHY"),
            ],
            ip_id_base=0x9010,
        )
    )

    # 3. Normal ws2 DNS + HTTPS/TLS (srv_web:443)
    pkts.extend(_dns_pair(clk, MACS["ws2"], IPS["ws2"], 54702, 0x9902, "app.example.com", "A", IPS["srv_web"], 0x9030))
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws2"],
            MACS["rtr_v10"],
            IPS["ws2"],
            IPS["srv_web"],
            51943,
            443,
            200000,
            600000,
            _tls_exchanges("app.example.com"),
            ip_id_base=0x9040,
        )
    )

    # 4. Normal ws1 NTP sync (srv_dns:123)
    pkts.extend(_ntp_pair(clk, 0x9060))

    # 5. Normal admin SSH verification (admin -> srv_web:22, clean 8-pkt session)
    c_seq, s_seq = 300000, 700000
    ssh_banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
    for idx, (d, fl, seq, ack, pay) in enumerate(
        [
            ("c2s", "S", c_seq, 0, b""),
            ("s2c", "SA", s_seq, c_seq + 1, b""),
            ("c2s", "A", c_seq + 1, s_seq + 1, b""),
            ("s2c", "PA", s_seq + 1, c_seq + 1, ssh_banner),
            ("c2s", "PA", c_seq + 1, s_seq + 1 + len(ssh_banner), ssh_banner),
            ("c2s", "FA", c_seq + 1 + len(ssh_banner), s_seq + 1 + len(ssh_banner), b""),
            ("s2c", "FA", s_seq + 1 + len(ssh_banner), c_seq + 2 + len(ssh_banner), b""),
            ("c2s", "A", c_seq + 2 + len(ssh_banner), s_seq + 2 + len(ssh_banner), b""),
        ]
    ):
        if d == "c2s":
            pkt = _tcp_seg(MACS["admin"], MACS["rtr_v99"], IPS["admin"], IPS["srv_web"], 55922, 22, fl, seq, ack, 0x9070 + idx, ttl=64, payload=pay)
        else:
            pkt = _tcp_seg(MACS["rtr_v99"], MACS["admin"], IPS["srv_web"], IPS["admin"], 22, 55922, fl, seq, ack, 0x9070 + idx, ttl=63, payload=pay)
        pkts.append(finalize_packet(pkt, clk.tick(0.005)))

    out_path: Path = write_deterministic_pcap(PCAP_VERIFY_REL, pkts)
    return {
        "module": "07-remediation",
        "path": PCAP_VERIFY_REL,
        "url": f"/pcaps/{PCAP_VERIFY_REL}",
        "packet_count": len(pkts),
        "description": "Post-remediation verification capture: clean ARP restoration, zero rogue/scan/C2/exfil hosts, healthy DNS/HTTP/TLS/NTP/SSH.",
        "protocols": ["Ethernet II", "ARP", "IPv4", "UDP", "TCP", "DNS", "HTTP", "TLS", "NTP", "SSH"],
        "file": str(out_path),
    }


def generate() -> list[dict[str, Any]]:
    return [_generate_triage_mixed(), _generate_post_remediation_verify()]
