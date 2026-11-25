"""Module 4 generator: Normal healthy LAN baseline capture (~52s, ~72 packets)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import (
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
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

PCAP_REL = "m04-baseline/m04-baseline-normal-lan.pcap"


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
    s_ttl: int = 63,
) -> list[Ether]:
    pkts: list[Ether] = []
    c_seq, s_seq = c_isn, s_isn
    ip_id = ip_id_base

    def make(direction: str, flags: str, seq: int, ack: int, payload: bytes = b"") -> Ether:
        nonlocal ip_id
        ip_id += 1
        if direction == "c2s":
            src_m, dst_m, src_i, dst_i, sp, dp, ttl = c_mac, gw_mac, c_ip, s_ip, c_port, s_port, 64
        else:
            src_m, dst_m, src_i, dst_i, sp, dp, ttl = gw_mac, c_mac, s_ip, c_ip, s_port, c_port, s_ttl
        pkt = (
            Ether(src=src_m, dst=dst_m)
            / IP(src=src_i, dst=dst_i, id=ip_id, flags="DF", ttl=ttl)
            / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=65535)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        return pkt

    pkts.append(finalize_packet(make("c2s", "S", c_seq, 0), clk.tick(0.002)))
    pkts.append(finalize_packet(make("s2c", "SA", s_seq, c_seq + 1), clk.tick(0.004)))
    c_seq += 1
    s_seq += 1
    pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.001)))

    for direction, payload in exchanges:
        if direction == "c2s":
            pkts.append(finalize_packet(make("c2s", "PA", c_seq, s_seq, payload), clk.tick(0.003)))
            c_seq += len(payload)
            pkts.append(finalize_packet(make("s2c", "A", s_seq, c_seq), clk.tick(0.002)))
        else:
            pkts.append(finalize_packet(make("s2c", "PA", s_seq, c_seq, payload), clk.tick(0.004)))
            s_seq += len(payload)
            pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.001)))

    pkts.append(finalize_packet(make("c2s", "FA", c_seq, s_seq), clk.tick(0.002)))
    c_seq += 1
    pkts.append(finalize_packet(make("s2c", "A", s_seq, c_seq), clk.tick(0.002)))
    pkts.append(finalize_packet(make("s2c", "FA", s_seq, c_seq), clk.tick(0.002)))
    s_seq += 1
    pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.001)))
    return pkts


def _dns_exchange(
    clk: DeterministicClock,
    c_mac: str,
    c_ip: str,
    sport: int,
    txid: int,
    qname: str,
    ip_id_base: int,
    answer_ip: str | None = None,
    rcode: int = 0,
) -> list[Ether]:
    q = finalize_packet(
        Ether(src=c_mac, dst=MACS["rtr_v10"])
        / IP(src=c_ip, dst=IPS["srv_dns"], id=ip_id_base, flags="DF", ttl=64)
        / UDP(sport=sport, dport=53)
        / DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype="A")),
        clk.tick(0.005),
    )
    resp = DNS(id=txid, qr=1, aa=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=qname, qtype="A"))
    if answer_ip is not None:
        resp.an = DNSRR(rrname=qname, type="A", ttl=300, rdata=answer_ip)
    r = finalize_packet(
        Ether(src=MACS["rtr_v10"], dst=c_mac)
        / IP(src=IPS["srv_dns"], dst=c_ip, id=ip_id_base + 1, flags="DF", ttl=63)
        / UDP(sport=53, dport=sport)
        / resp,
        clk.tick(0.003),
    )
    return [q, r]


def _tls_exchange(sni: str) -> list[tuple[str, bytes]]:
    ch = bytes(
        TLS(
            msg=[
                TLSClientHello(
                    version=0x0303,
                    gmt_unix_time=int(BASE_EPOCH),
                    random_bytes=b"\x11" * 28,
                    ciphers=[0xC02F, 0xC030],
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
    app_len = len(f"GET /api/v1/status HTTP/1.1\r\nHost: {sni}\r\n\r\n".encode("ascii"))
    app = bytes(TLS(msg=[TLSApplicationData(data=deterministic_ciphertext(f"m04-tls-app-{sni}", app_len))]))
    return [("c2s", ch), ("s2c", sh), ("c2s", app)]


def _ntp_pair(
    clk: DeterministicClock,
    c_mac: str,
    c_ip: str,
    s_ip: str,
    sport: int,
    ip_id_base: int,
    tick_req: float,
    tick_resp: float,
    s_ttl: int = 63,
    stratum: int = 2,
) -> list[Ether]:
    t_req = clk.tick(tick_req)
    t_req_era = t_req + NTP_EPOCH_OFFSET
    req = finalize_packet(
        Ether(src=c_mac, dst=MACS["rtr_v10"])
        / IP(src=c_ip, dst=s_ip, id=ip_id_base, flags="DF", ttl=64)
        / UDP(sport=sport, dport=123)
        / NTPHeader(version=4, mode=3, stratum=0, ref=0, orig=0, recv=0, sent=t_req_era),
        t_req,
    )
    t_resp = clk.tick(tick_resp)
    t_resp_era = t_resp + NTP_EPOCH_OFFSET
    ref_kwargs = {"ref_id": "GPS"} if stratum == 1 else {"id": IPS["ext_ntp"]}
    resp = finalize_packet(
        Ether(src=MACS["rtr_v10"], dst=c_mac)
        / IP(src=s_ip, dst=c_ip, id=ip_id_base + 1, flags="DF", ttl=s_ttl)
        / UDP(sport=123, dport=sport)
        / NTPHeader(
            version=4,
            mode=4,
            stratum=stratum,
            ref=t_req_era - 1.0,
            orig=t_req_era,
            recv=t_req_era + tick_resp / 2.0,
            sent=t_resp_era,
            **ref_kwargs,
        ),
        t_resp,
    )
    return [req, resp]


def generate() -> list[dict[str, Any]]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    # t ~ 0.0s: Initial ARP refresh (ws1 -> gw_v10) + NTP sync (ws1 -> srv_dns)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["broadcast"])
            / ARP(op=1, hwsrc=MACS["ws1"], psrc=IPS["ws1"], hwdst="00:00:00:00:00:00", pdst=IPS["gw_v10"]),
            clk.tick(0.001),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / ARP(op=2, hwsrc=MACS["rtr_v10"], psrc=IPS["gw_v10"], hwdst=MACS["ws1"], pdst=IPS["ws1"]),
            clk.tick(0.002),
        )
    )
    pkts.extend(_ntp_pair(clk, MACS["ws1"], IPS["ws1"], IPS["srv_dns"], 54123, 0x5001, 0.250, 0.004))

    # t ~ 3.5s: ws1 DNS query + normal HTTP session to srv_web
    clk.tick(3.200)
    pkts.extend(_dns_exchange(clk, MACS["ws1"], IPS["ws1"], 54101, 0x7001, "portal.example.com", 0x5010, IPS["srv_web"]))
    http_req = b"GET /dashboard HTTP/1.1\r\nHost: portal.example.com\r\nConnection: close\r\n\r\n"
    http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"ok\":true}\r\n  "
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws1"],
            MACS["rtr_v10"],
            IPS["ws1"],
            IPS["srv_web"],
            51100,
            80,
            110000,
            510000,
            [("c2s", http_req), ("s2c", http_resp)],
            ip_id_base=0x5100,
        )
    )

    # t ~ 11.0s: ws2 normal NXDOMAIN typo + corrected DNS query + HTTPS session to ext_web
    clk.tick(7.500)
    pkts.extend(_dns_exchange(clk, MACS["ws2"], IPS["ws2"], 54201, 0x7002, "cdm.example.net", 0x5020, None, rcode=3))
    clk.tick(1.100)
    pkts.extend(_dns_exchange(clk, MACS["ws2"], IPS["ws2"], 54202, 0x7003, "cdn.example.net", 0x5022, IPS["ext_web"]))
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws2"],
            MACS["rtr_v10"],
            IPS["ws2"],
            IPS["ext_web"],
            51243,
            443,
            210000,
            610000,
            _tls_exchange("cdn.example.net"),
            ip_id_base=0x5200,
            s_ttl=56,
        )
    )

    # t ~ 19.5s: ws2 unicast DHCP lease renewal (RFC 2131 RENEWING)
    clk.tick(8.300)
    chaddr_ws2 = bytes.fromhex(MACS["ws2"].replace(":", ""))
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws2"], dst=MACS["rtr_v10"])
            / IP(src=IPS["ws2"], dst=IPS["srv_dns"], id=0x5030, flags="DF", ttl=64)
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, xid=0x44880002, ciaddr=IPS["ws2"], chaddr=chaddr_ws2)
            / DHCP(options=[("message-type", "request"), ("param_req_list", [1, 3, 6, 15]), "end"]),
            clk.tick(0.005),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws2"])
            / IP(src=IPS["srv_dns"], dst=IPS["ws2"], id=0x5031, flags="DF", ttl=63)
            / UDP(sport=67, dport=68)
            / BOOTP(op=2, xid=0x44880002, ciaddr=IPS["ws2"], yiaddr=IPS["ws2"], siaddr=IPS["srv_dns"], chaddr=chaddr_ws2)
            / DHCP(
                options=[
                    ("message-type", "ack"),
                    ("server_id", IPS["srv_dns"]),
                    ("lease_time", 86400),
                    ("subnet_mask", "255.255.255.0"),
                    ("router", IPS["gw_v10"]),
                    ("name_server", IPS["srv_dns"]),
                    "end",
                ]
            ),
            clk.tick(0.004),
        )
    )

    # t ~ 26.0s: Periodic ARP refresh (ws2 -> gw_v10) + NTP sync (ws2 -> ext_ntp)
    clk.tick(6.500)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws2"], dst=MACS["rtr_v10"])
            / ARP(op=1, hwsrc=MACS["ws2"], psrc=IPS["ws2"], hwdst=MACS["rtr_v10"], pdst=IPS["gw_v10"]),
            clk.tick(0.002),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws2"])
            / ARP(op=2, hwsrc=MACS["rtr_v10"], psrc=IPS["gw_v10"], hwdst=MACS["ws2"], pdst=IPS["ws2"]),
            clk.tick(0.002),
        )
    )
    pkts.extend(_ntp_pair(clk, MACS["ws2"], IPS["ws2"], IPS["ext_ntp"], 54223, 0x5040, 0.400, 0.018, s_ttl=56, stratum=1))

    # t ~ 34.0s: ws3 DNS lookup + HTTPS session to srv_web
    clk.tick(7.500)
    pkts.extend(_dns_exchange(clk, MACS["ws3"], IPS["ws3"], 54301, 0x7004, "docs.example.com", 0x5050, IPS["srv_web"]))
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws3"],
            MACS["rtr_v10"],
            IPS["ws3"],
            IPS["srv_web"],
            51343,
            443,
            310000,
            710000,
            _tls_exchange("docs.example.com"),
            ip_id_base=0x5300,
        )
    )

    # t ~ 43.0s: Legitimate SSH admin session from admin (VLAN 99) to srv_web + ICMP health check
    clk.tick(9.000)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["admin"], dst=MACS["rtr_v99"])
            / IP(src=IPS["admin"], dst=IPS["srv_web"], id=0x5060, flags="DF", ttl=64)
            / ICMP(type=8, code=0, id=0x0401, seq=1)
            / Raw(load=b"HEALTH-CHECK-01"),
            clk.tick(0.002),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v99"], dst=MACS["admin"])
            / IP(src=IPS["srv_web"], dst=IPS["admin"], id=0x5061, flags="DF", ttl=63)
            / ICMP(type=0, code=0, id=0x0401, seq=1)
            / Raw(load=b"HEALTH-CHECK-01"),
            clk.tick(0.002),
        )
    )
    ssh_banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["admin"],
            MACS["rtr_v99"],
            IPS["admin"],
            IPS["srv_web"],
            55122,
            22,
            410000,
            810000,
            [("s2c", ssh_banner), ("c2s", ssh_banner)],
            ip_id_base=0x5400,
        )
    )

    # t ~ 51.5s: Periodic DNS + NTP refresh from ws3
    clk.tick(8.500)
    pkts.extend(_dns_exchange(clk, MACS["ws3"], IPS["ws3"], 54302, 0x7005, "time.example.com", 0x5070, IPS["ext_ntp"]))
    pkts.extend(_ntp_pair(clk, MACS["ws3"], IPS["ws3"], IPS["srv_dns"], 54323, 0x5072, 0.100, 0.003))

    out_path: Path = write_deterministic_pcap(PCAP_REL, pkts)
    return [
        {
            "module": "04-baseline",
            "path": PCAP_REL,
            "url": f"/pcaps/{PCAP_REL}",
            "packet_count": len(pkts),
            "description": "Healthy ~52s enterprise LAN baseline across ARP, DHCP renewal, DNS, HTTP/TLS, NTP, ICMP, and admin SSH.",
            "protocols": ["Ethernet II", "ARP", "IPv4", "UDP", "TCP", "DHCP", "DNS", "HTTP", "TLS", "SSH", "NTP", "ICMP"],
            "file": str(out_path),
        }
    ]
