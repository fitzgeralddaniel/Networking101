"""Module 3 generator: Core network & application protocols (ARP, DHCP DORA, DNS, ICMP, HTTP, TLS, SSH, NTP)."""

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

PCAP_CORE_REL = "m03-protocols/m03-arp-dhcp-dns-icmp.pcap"
PCAP_APP_REL = "m03-protocols/m03-http-tls-ssh-ntp.pcap"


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
    """Build a complete RFC-valid TCP flow (3-way handshake, ordered PSH+ACKs, 4-way FIN)."""
    pkts: list[Ether] = []
    c_seq, s_seq = c_isn, s_isn
    ip_id = ip_id_base

    def make(direction: str, flags: str, seq: int, ack: int, payload: bytes = b"") -> Ether:
        nonlocal ip_id
        ip_id += 1
        if direction == "c2s":
            src_m, dst_m, src_i, dst_i, sp, dp, ttl = c_mac, gw_mac, c_ip, s_ip, c_port, s_port, c_ttl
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
    pkts.append(finalize_packet(make("s2c", "SA", s_seq, c_seq + 1), clk.tick(0.001)))
    c_seq += 1
    s_seq += 1
    pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.0005)))

    for direction, payload in exchanges:
        if direction == "c2s":
            pkts.append(finalize_packet(make("c2s", "PA", c_seq, s_seq, payload), clk.tick(0.002)))
            c_seq += len(payload)
            pkts.append(finalize_packet(make("s2c", "A", s_seq, c_seq), clk.tick(0.001)))
        else:
            pkts.append(finalize_packet(make("s2c", "PA", s_seq, c_seq, payload), clk.tick(0.002)))
            s_seq += len(payload)
            pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.001)))

    pkts.append(finalize_packet(make("c2s", "FA", c_seq, s_seq), clk.tick(0.002)))
    c_seq += 1
    pkts.append(finalize_packet(make("s2c", "A", s_seq, c_seq), clk.tick(0.001)))
    pkts.append(finalize_packet(make("s2c", "FA", s_seq, c_seq), clk.tick(0.001)))
    s_seq += 1
    pkts.append(finalize_packet(make("c2s", "A", c_seq, s_seq), clk.tick(0.0005)))
    return pkts


def _generate_core_protocols() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts = []

    # 1. Complete 4-packet DHCP DORA over UDP 68 <-> 67 (VLAN 10 relay agent RFC 2131 / RFC 1542)
    chaddr = bytes.fromhex(MACS["ws1"].replace(":", ""))
    xid = 0x3A7B1101
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["broadcast"])
            / IP(src="0.0.0.0", dst="255.255.255.255", id=0x3101, ttl=64)
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, xid=xid, chaddr=chaddr)
            / DHCP(options=[("message-type", "discover"), ("param_req_list", [1, 3, 6, 15]), "end"]),
            clk.tick(0.005),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["broadcast"])
            / IP(src=IPS["gw_v10"], dst="255.255.255.255", id=0x3102, ttl=64)
            / UDP(sport=67, dport=68)
            / BOOTP(
                op=2,
                xid=xid,
                yiaddr=IPS["ws1"],
                siaddr=IPS["srv_dns"],
                giaddr=IPS["gw_v10"],
                chaddr=chaddr,
            )
            / DHCP(
                options=[
                    ("message-type", "offer"),
                    ("server_id", IPS["srv_dns"]),
                    ("lease_time", 86400),
                    ("subnet_mask", "255.255.255.0"),
                    ("router", IPS["gw_v10"]),
                    ("name_server", IPS["srv_dns"]),
                    "end",
                ]
            ),
            clk.tick(0.003),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["broadcast"])
            / IP(src="0.0.0.0", dst="255.255.255.255", id=0x3103, ttl=64)
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, xid=xid, chaddr=chaddr)
            / DHCP(
                options=[
                    ("message-type", "request"),
                    ("requested_addr", IPS["ws1"]),
                    ("server_id", IPS["srv_dns"]),
                    "end",
                ]
            ),
            clk.tick(0.002),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["broadcast"])
            / IP(src=IPS["gw_v10"], dst="255.255.255.255", id=0x3104, ttl=64)
            / UDP(sport=67, dport=68)
            / BOOTP(
                op=2,
                xid=xid,
                yiaddr=IPS["ws1"],
                siaddr=IPS["srv_dns"],
                giaddr=IPS["gw_v10"],
                chaddr=chaddr,
            )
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
            clk.tick(0.002),
        )
    )

    # 2. ARP Request + Reply (ws1 resolving gw_v10 after leasing 10.10.10.11/24)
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

    # 3. DNS UDP/53 queries & responses: A, AAAA, and NXDOMAIN
    dns_cases = [
        (0x4101, 54011, "app.example.com", "A", 0, IPS["srv_web"]),
        (0x4102, 54012, "app.example.com", "AAAA", 0, IPS["v6_srv"]),
        (0x4103, 54013, "missing.example.com", "A", 3, None),
    ]
    for idx, (txid, sport, qname, qtype, rcode, rdata) in enumerate(dns_cases):
        pkts.append(
            finalize_packet(
                Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
                / IP(src=IPS["ws1"], dst=IPS["srv_dns"], id=0x3200 + idx * 2, flags="DF", ttl=64)
                / UDP(sport=sport, dport=53)
                / DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype=qtype)),
                clk.tick(0.004),
            )
        )
        dns_resp = DNS(
            id=txid,
            qr=1,
            aa=1,
            rd=1,
            ra=1,
            rcode=rcode,
            qd=DNSQR(qname=qname, qtype=qtype),
        )
        if rdata is not None:
            dns_resp.an = DNSRR(rrname=qname, type=qtype, ttl=300, rdata=rdata)
        pkts.append(
            finalize_packet(
                Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
                / IP(src=IPS["srv_dns"], dst=IPS["ws1"], id=0x3300 + idx * 2, flags="DF", ttl=63)
                / UDP(sport=53, dport=sport)
                / dns_resp,
                clk.tick(0.002),
            )
        )

    # 4. ICMP Echo Request/Reply + ICMP Destination Unreachable (Type 3 Code 1)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
            / IP(src=IPS["ws1"], dst=IPS["srv_web"], id=0x3401, flags="DF", ttl=64)
            / ICMP(type=8, code=0, id=0x0301, seq=1)
            / Raw(load=b"NET101-ICMP-PING"),
            clk.tick(0.005),
        )
    )
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IP(src=IPS["srv_web"], dst=IPS["ws1"], id=0x3501, flags="DF", ttl=63)
            / ICMP(type=0, code=0, id=0x0301, seq=1)
            / Raw(load=b"NET101-ICMP-PING"),
            clk.tick(0.002),
        )
    )

    unreach_probe = finalize_packet(
        Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
        / IP(src=IPS["ws1"], dst="10.10.20.99", id=0x3402, flags="DF", ttl=64)
        / ICMP(type=8, code=0, id=0x0302, seq=1)
        / Raw(load=b"NET101-UNREACH-PROBE"),
        clk.tick(0.005),
    )
    pkts.append(unreach_probe)
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IP(src=IPS["gw_v10"], dst=IPS["ws1"], id=0x3502, ttl=64)
            / ICMP(type=3, code=1)
            / Raw(load=bytes(unreach_probe[IP])[:28]),
            clk.tick(0.002),
        )
    )

    out_path: Path = write_deterministic_pcap(PCAP_CORE_REL, pkts)
    return {
        "module": "03-protocols",
        "path": PCAP_CORE_REL,
        "url": f"/pcaps/{PCAP_CORE_REL}",
        "packet_count": len(pkts),
        "description": "4-packet DHCP DORA lease, ARP gateway resolution, DNS A/AAAA/NXDOMAIN queries, and ICMP Echo + Host Unreachable (Type 3 Code 1).",
        "protocols": ["Ethernet II", "ARP", "IPv4", "UDP", "DHCP", "DNS", "ICMP"],
        "file": str(out_path),
    }


def _generate_app_protocols() -> dict[str, Any]:
    reset_rng()
    clk = DeterministicClock()
    pkts: list[Ether] = []

    # 1. HTTP/1.1 GET /index.html + 200 OK on TCP 80
    http_req = b"GET /index.html HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Networking101/1.0\r\nConnection: close\r\n\r\n"
    http_body = b"<html><body>Networking101</body></html>"
    http_resp = (
        f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(http_body)}\r\nConnection: close\r\n\r\n".encode(
            "ascii"
        )
        + http_body
    )
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws1"],
            MACS["rtr_v10"],
            IPS["ws1"],
            IPS["srv_web"],
            51080,
            80,
            100000,
            500000,
            [("c2s", http_req), ("s2c", http_resp)],
            ip_id_base=0x4000,
        )
    )

    # 2. HTTPS TCP 443 with real TLS ClientHello + ServerHello + Application Data
    tls_ch = bytes(
        TLS(
            msg=[
                TLSClientHello(
                    version=0x0303,
                    gmt_unix_time=int(BASE_EPOCH),
                    random_bytes=b"\x11" * 28,
                    ciphers=[0xC02F, 0xC030],
                    ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=b"app.example.com")])],
                )
            ]
        )
    )
    tls_sh = bytes(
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
    tls_app = bytes(TLS(msg=[TLSApplicationData(data=deterministic_ciphertext("m03-tls-app-client", 47))]))
    pkts.extend(
        _tcp_flow(
            clk,
            MACS["ws1"],
            MACS["rtr_v10"],
            IPS["ws1"],
            IPS["srv_web"],
            51443,
            443,
            200000,
            600000,
            [("c2s", tls_ch), ("s2c", tls_sh), ("c2s", tls_app)],
            ip_id_base=0x4100,
        )
    )

    # 3. SSHv2 TCP 22 handshake + banner exchange (admin -> srv_web)
    ssh_banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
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
            [("s2c", ssh_banner), ("c2s", ssh_banner)],
            ip_id_base=0x4200,
        )
    )

    # 4. NTPv4 UDP 123 client request + server response (mode 3 -> mode 4, RFC 5905 1900 epoch)
    t_ntp = clk.tick(0.010)
    t_ntp_era = t_ntp + NTP_EPOCH_OFFSET
    pkts.append(
        finalize_packet(
            Ether(src=MACS["ws1"], dst=MACS["rtr_v10"])
            / IP(src=IPS["ws1"], dst=IPS["srv_dns"], id=0x4301, flags="DF", ttl=64)
            / UDP(sport=53123, dport=123)
            / NTPHeader(version=4, mode=3, stratum=0, ref=0, orig=0, recv=0, sent=t_ntp_era),
            t_ntp,
        )
    )
    t_ntp_r = clk.tick(0.002)
    t_ntp_r_era = t_ntp_r + NTP_EPOCH_OFFSET
    pkts.append(
        finalize_packet(
            Ether(src=MACS["rtr_v10"], dst=MACS["ws1"])
            / IP(src=IPS["srv_dns"], dst=IPS["ws1"], id=0x4302, flags="DF", ttl=63)
            / UDP(sport=123, dport=53123)
            / NTPHeader(
                version=4,
                mode=4,
                stratum=2,
                id=IPS["ext_ntp"],
                ref=t_ntp_era - 1.0,
                orig=t_ntp_era,
                recv=t_ntp_era + 0.001,
                sent=t_ntp_r_era,
            ),
            t_ntp_r,
        )
    )

    out_path: Path = write_deterministic_pcap(PCAP_APP_REL, pkts)
    return {
        "module": "03-protocols",
        "path": PCAP_APP_REL,
        "url": f"/pcaps/{PCAP_APP_REL}",
        "packet_count": len(pkts),
        "description": "HTTP/1.1 GET/200 OK, TLS ClientHello/ServerHello/ApplicationData, SSHv2 OpenSSH banner exchange, and NTPv4 client/server sync.",
        "protocols": ["Ethernet II", "IPv4", "TCP", "UDP", "HTTP", "TLS", "SSH", "NTP"],
        "file": str(out_path),
    }


def generate() -> list[dict[str, Any]]:
    return [_generate_core_protocols(), _generate_app_protocols()]
