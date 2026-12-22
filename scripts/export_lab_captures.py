"""Export all 13 pre-built PCAP captures into public/pcaps/preview/*.json + src/data/lab-captures-index.json."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "public" / "pcaps" / "manifest.json"
PCAP_ROOT = REPO_ROOT / "public" / "pcaps"
PREVIEW_DIR = PCAP_ROOT / "preview"
INDEX_PATH = REPO_ROOT / "src" / "data" / "lab-captures-index.json"

FIELDS = [
    "frame.number",
    "frame.time_relative",
    "frame.len",
    "_ws.col.Protocol",
    "eth.src",
    "eth.dst",
    "eth.type",
    "vlan.id",
    "vlan.etype",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.ttl",
    "ip.id",
    "ip.flags.df",
    "ip.flags.mf",
    "ip.frag_offset",
    "ip.len",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.hlim",
    "ipv6.plen",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.seq",
    "tcp.ack",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.fin",
    "tcp.flags.reset",
    "tcp.flags.push",
    "tcp.flags.urg",
    "tcp.flags.str",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "icmp.type",
    "icmp.code",
    "icmpv6.type",
    "icmpv6.code",
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.hw_mac",
    "arp.dst.proto_ipv4",
    "arp.duplicate-address-detected",
    "arp.duplicate-address-frame",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.rcode",
    "dns.flags.response",
    "dhcp.option.dhcp",
    "http.request.method",
    "http.request.uri",
    "http.response.code",
    "http.authorization",
    "tls.handshake.type",
    "tls.handshake.ciphersuite",
    "tls.handshake.extensions_server_name",
    "ssh.protocol",
    "ntp.flags.mode",
    "ntp.stratum",
    "ntp.refid",
    "_ws.col.Info",
]


def to_bool(val: str) -> bool:
    return val.strip().lower() in ("1", "true")


def to_int(val: str) -> int | None:
    v = val.strip()
    if not v:
        return None
    try:
        return int(v, 0) if v.startswith("0x") else int(v)
    except ValueError:
        return None


def classify_color(proto: str, tcp_flags: dict | None, icmp_type: int | None, dns_rcode: int | None) -> str:
    p = proto.upper()
    if tcp_flags and tcp_flags.get("rst"):
        return "error"
    if icmp_type in (3, 11) or (dns_rcode is not None and dns_rcode != 0):
        return "error"
    if "ARP" in p:
        return "arp"
    if "DNS" in p:
        return "dns"
    if "HTTP" in p:
        return "http"
    if "TLS" in p or "SSH" in p:
        return "tls"
    if "ICMP" in p:
        return "icmp"
    if "DHCP" in p or "BOOTP" in p or "NTP" in p or "UDP" in p:
        return "udp"
    if "TCP" in p:
        return "tcp"
    return "other"


def make_plain_english(pkt: dict) -> str:
    proto = pkt["protocol"]
    src = pkt["src"]
    dst = pkt["dst"]
    if pkt["arpOpcode"] == 1:
        return f"Device {pkt['arpSrcIp'] or src} is broadcasting on the local network: 'Who has IP {pkt['arpDstIp']}?'"
    if pkt["arpOpcode"] == 2:
        return f"Device {pkt['arpSrcIp']} is replying: 'IP {pkt['arpSrcIp']} belongs to my MAC address ({pkt['ethSrc']}).'"
    if pkt["dnsQuery"]:
        if pkt["dnsIsResponse"]:
            status = "found an answer" if pkt["dnsRcode"] == 0 else f"returned error code {pkt['dnsRcode']}"
            return f"DNS server {src} {status} for '{pkt['dnsQuery']}'."
        return f"{src} is asking DNS server {dst} for the address of '{pkt['dnsQuery']}'."
    if pkt["httpMethod"]:
        return f"{src} sent an HTTP {pkt['httpMethod']} request for '{pkt['httpUri'] or '/'}' to {dst}."
    if pkt["httpCode"] is not None:
        return f"Web server {src} replied with HTTP status {pkt['httpCode']} to {dst}."
    if pkt["tlsHandshakeType"] is not None:
        return f"Encrypted TLS handshake step between {src} and {dst} (setting up HTTPS padlock)."
    if "DHCP" in proto.upper() or pkt["dhcpType"] is not None:
        return f"DHCP automatic IP configuration message between {src} and {dst}: {pkt['info']}"
    if pkt["icmpType"] == 8:
        return f"{src} sent a Ping (ICMP Echo Request) to test if {dst} is reachable."
    if pkt["icmpType"] == 0:
        return f"{src} answered the Ping (ICMP Echo Reply) back to {dst}."
    if pkt["icmpType"] == 3:
        return f"Router or host {src} reported Destination Unreachable back to {dst} (cannot deliver packet)."
    if pkt["icmpType"] == 11:
        return f"Router {src} dropped a packet because its hop limit (TTL) hit zero—used by traceroute."
    if pkt["tcpFlags"]:
        f = pkt["tcpFlags"]
        if f["syn"] and not f["ack"]:
            return f"{src} is asking to start a TCP connection (SYN) to {dst} port {pkt['dstPort']}."
        if f["syn"] and f["ack"]:
            return f"{src} accepted the connection request (SYN+ACK) back to {dst}."
        if f["rst"]:
            return f"{src} abruptly closed or refused the connection (TCP Reset / RST) to {dst}."
        if f["fin"] and f["urg"] and f["psh"]:
            return f"TCP segment with FIN, PSH, and URG flags set from {src} to {dst} port {pkt['dstPort']}."
        if f["fin"] and not f["ack"]:
            return f"TCP segment with only the FIN flag set from {src} to {dst} port {pkt['dstPort']}."
        if f["fin"]:
            return f"{src} is politely closing its side of the TCP connection (FIN) with {dst}."
        if f["psh"]:
            return f"{src} sent application data over TCP to {dst} port {pkt['dstPort']}."
        if f["ack"]:
            return f"{src} acknowledged (ACK) received TCP bytes from {dst}."
    return f"{proto} packet from {src} to {dst}: {pkt['info']}"


def build_layers(row: dict, pkt: dict) -> list[dict]:
    layers: list[dict] = [
        {
            "name": f"Frame {pkt['frame']}",
            "summary": f"{pkt['length']} bytes captured at {pkt['time']}s",
            "fields": [
                {"label": "Frame Number", "value": str(pkt["frame"])},
                {"label": "Captured Length", "value": f"{pkt['length']} bytes"},
                {"label": "Arrival Time (rel)", "value": f"{pkt['time']} s"},
            ],
        },
        {
            "name": "Ethernet II (Layer 2 Frame)",
            "summary": f"Src MAC {row['eth.src']} -> Dst MAC {row['eth.dst']}",
            "fields": [
                {"label": "Destination MAC", "value": row["eth.dst"]},
                {"label": "Source MAC", "value": row["eth.src"]},
                {"label": "EtherType", "value": row["eth.type"] or "-"},
            ],
        },
    ]

    if pkt["vlanId"] is not None:
        layers.append(
            {
                "name": "802.1Q Virtual LAN Tag",
                "summary": f"VLAN ID {pkt['vlanId']}",
                "fields": [
                    {"label": "VLAN ID (VID)", "value": str(pkt["vlanId"])},
                    {"label": "Inner EtherType", "value": row["vlan.etype"] or "-"},
                ],
            }
        )

    if row["arp.opcode"]:
        op = "Request (1)" if pkt["arpOpcode"] == 1 else "Reply (2)" if pkt["arpOpcode"] == 2 else row["arp.opcode"]
        layers.append(
            {
                "name": "Address Resolution Protocol (ARP)",
                "summary": f"ARP {op}: {row['arp.src.proto_ipv4']} -> {row['arp.dst.proto_ipv4']}",
                "fields": [
                    {"label": "Operation", "value": op},
                    {"label": "Sender MAC", "value": row["arp.src.hw_mac"] or "-"},
                    {"label": "Sender IP", "value": row["arp.src.proto_ipv4"] or "-"},
                    {"label": "Target MAC", "value": row["arp.dst.hw_mac"] or "-"},
                    {"label": "Target IP", "value": row["arp.dst.proto_ipv4"] or "-"},
                ],
            }
        )

    if row["ip.src"]:
        flags = []
        if pkt["ipFlagsDf"]:
            flags.append("DF (Don't Fragment)")
        if pkt["ipFlagsMf"]:
            flags.append("MF (More Fragments)")
        layers.append(
            {
                "name": "Internet Protocol Version 4 (IPv4 — Layer 3)",
                "summary": f"{row['ip.src']} -> {row['ip.dst']} (TTL {pkt['ttl']})",
                "fields": [
                    {"label": "Source IP", "value": row["ip.src"]},
                    {"label": "Destination IP", "value": row["ip.dst"]},
                    {"label": "Time to Live (TTL)", "value": str(pkt["ttl"]) if pkt["ttl"] is not None else "-"},
                    {"label": "Identification", "value": row["ip.id"] or "-"},
                    {"label": "Flags", "value": ", ".join(flags) if flags else "None"},
                    {"label": "Fragment Offset", "value": f"{pkt['ipFragOffset']} (x8 = {(pkt['ipFragOffset'] or 0) * 8} B)"},
                    {"label": "IP Total Length", "value": f"{row['ip.len']} bytes" if row["ip.len"] else "-"},
                ],
            }
        )
    elif row["ipv6.src"]:
        layers.append(
            {
                "name": "Internet Protocol Version 6 (IPv6 — Layer 3)",
                "summary": f"{row['ipv6.src']} -> {row['ipv6.dst']} (Hop Limit {row['ipv6.hlim']})",
                "fields": [
                    {"label": "Source IPv6", "value": row["ipv6.src"]},
                    {"label": "Destination IPv6", "value": row["ipv6.dst"]},
                    {"label": "Hop Limit", "value": row["ipv6.hlim"] or "-"},
                    {"label": "Payload Length", "value": f"{row['ipv6.plen']} bytes" if row["ipv6.plen"] else "-"},
                ],
            }
        )

    if pkt["transport"] == "TCP" and row["tcp.srcport"]:
        active_flags = [k.upper() for k, v in (pkt["tcpFlags"] or {}).items() if v]
        layers.append(
            {
                "name": "Transmission Control Protocol (TCP — Layer 4)",
                "summary": f"Port {pkt['srcPort']} -> {pkt['dstPort']} [{', '.join(active_flags) or 'NONE'}]",
                "fields": [
                    {"label": "Source Port", "value": str(pkt["srcPort"])},
                    {"label": "Destination Port", "value": str(pkt["dstPort"])},
                    {"label": "Flags", "value": ", ".join(active_flags) or "None"},
                    {"label": "Sequence Number (rel)", "value": row["tcp.seq"] or "-"},
                    {"label": "Acknowledgment (rel)", "value": row["tcp.ack"] or "-"},
                ],
            }
        )
    elif pkt["transport"] == "UDP" and row["udp.srcport"]:
        layers.append(
            {
                "name": "User Datagram Protocol (UDP — Layer 4)",
                "summary": f"Port {pkt['srcPort']} -> {pkt['dstPort']} (Len {row['udp.length']})",
                "fields": [
                    {"label": "Source Port", "value": str(pkt["srcPort"])},
                    {"label": "Destination Port", "value": str(pkt["dstPort"])},
                    {"label": "Length", "value": f"{row['udp.length']} bytes" if row["udp.length"] else "-"},
                ],
            }
        )

    if row["icmp.type"]:
        layers.append(
            {
                "name": "Internet Control Message Protocol (ICMP)",
                "summary": f"Type {row['icmp.type']}, Code {row['icmp.code']}",
                "fields": [
                    {"label": "Type", "value": row["icmp.type"]},
                    {"label": "Code", "value": row["icmp.code"] or "0"},
                ],
            }
        )
        if pkt.get("quotedTransport"):
            layers.append(
                {
                    "name": "Quoted Triggering Packet (Embedded Inside ICMP Error)",
                    "summary": f"{pkt['quotedTransport']} {pkt['quotedSrcPort']} -> {pkt['quotedDstPort']}",
                    "fields": [
                        {"label": "Quoted Protocol", "value": pkt["quotedTransport"]},
                        {"label": "Quoted Source Port", "value": str(pkt["quotedSrcPort"]) if pkt["quotedSrcPort"] is not None else "-"},
                        {"label": "Quoted Destination Port", "value": str(pkt["quotedDstPort"]) if pkt["quotedDstPort"] is not None else "-"},
                    ],
                }
            )
    elif row["icmpv6.type"]:
        layers.append(
            {
                "name": "ICMPv6",
                "summary": f"Type {row['icmpv6.type']}, Code {row['icmpv6.code']}",
                "fields": [
                    {"label": "Type", "value": row["icmpv6.type"]},
                    {"label": "Code", "value": row["icmpv6.code"] or "0"},
                ],
            }
        )

    app_fields: list[dict] = []
    if pkt["dnsQuery"]:
        app_fields.append({"label": "Query Name", "value": pkt["dnsQuery"]})
        if row["dns.qry.type"]:
            app_fields.append({"label": "Record Type", "value": row["dns.qry.type"]})
        if pkt["dnsIsResponse"]:
            app_fields.append({"label": "Response Code", "value": str(pkt["dnsRcode"] if pkt["dnsRcode"] is not None else 0)})
    if pkt["httpMethod"]:
        app_fields.append({"label": "HTTP Method", "value": pkt["httpMethod"]})
        app_fields.append({"label": "Request URI", "value": pkt["httpUri"] or "/"})
    if pkt["httpCode"] is not None:
        app_fields.append({"label": "HTTP Status", "value": str(pkt["httpCode"])})
    if pkt["httpAuth"]:
        app_fields.append({"label": "Authorization Header", "value": pkt["httpAuth"]})
    if pkt["tlsSni"]:
        app_fields.append({"label": "Server Name (SNI)", "value": pkt["tlsSni"]})
    if row["tls.handshake.ciphersuite"]:
        app_fields.append({"label": "Cipher Suite", "value": row["tls.handshake.ciphersuite"]})
    if row["ssh.protocol"]:
        app_fields.append({"label": "SSH Banner", "value": row["ssh.protocol"]})
    if row["ntp.flags.mode"]:
        app_fields.append({"label": "NTP Mode", "value": row["ntp.flags.mode"]})
    if row["ntp.stratum"]:
        app_fields.append({"label": "NTP Stratum", "value": row["ntp.stratum"]})
    if row["ntp.refid"]:
        app_fields.append({"label": "NTP Reference ID", "value": row["ntp.refid"]})
    if app_fields:
        layers.append(
            {
                "name": f"Application Layer ({pkt['protocol']})",
                "summary": pkt["info"],
                "fields": app_fields,
            }
        )

    return layers


def extract_capture(pcap_path: Path, cap_meta: dict) -> dict:
    # tshark 4.2.2 heuristically misdissects m06 HTTP polling on TCP/8443 as IRC.
    cmd = [
        "tshark",
        "--disable-protocol",
        "irc",
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
    ]
    for f in FIELDS:
        cmd.extend(["-e", f])
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)

    packets: list[dict] = []
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        while len(cols) < len(FIELDS):
            cols.append("")
        row = dict(zip(FIELDS, cols))
        num = int(row["frame.number"])
        proto = row["_ws.col.Protocol"] or "UNKNOWN"
        src_ip = row["ip.src"] or row["ipv6.src"] or row["arp.src.proto_ipv4"] or row["eth.src"]
        dst_ip = row["ip.dst"] or row["ipv6.dst"] or row["arp.dst.proto_ipv4"] or row["eth.dst"]

        outer_proto = to_int(row["ip.proto"])
        is_icmp_error = outer_proto == 1 or (bool(row["icmp.type"]) and outer_proto not in (6, 17))
        raw_transport = "TCP" if row["tcp.srcport"] else ("UDP" if row["udp.srcport"] else None)

        if is_icmp_error:
            transport = None
            src_port = None
            dst_port = None
            tcp_flags = None
            quoted_transport = raw_transport
            quoted_src_port = to_int(row["udp.srcport"]) or to_int(row["tcp.srcport"])
            quoted_dst_port = to_int(row["udp.dstport"]) or to_int(row["tcp.dstport"])
        else:
            transport = raw_transport
            src_port = to_int(row["tcp.srcport"]) or to_int(row["udp.srcport"])
            dst_port = to_int(row["tcp.dstport"]) or to_int(row["udp.dstport"])
            quoted_transport = None
            quoted_src_port = None
            quoted_dst_port = None
            tcp_flags = (
                {
                    "syn": to_bool(row["tcp.flags.syn"]),
                    "ack": to_bool(row["tcp.flags.ack"]),
                    "fin": to_bool(row["tcp.flags.fin"]),
                    "rst": to_bool(row["tcp.flags.reset"]),
                    "psh": to_bool(row["tcp.flags.push"]),
                    "urg": to_bool(row["tcp.flags.urg"]),
                }
                if row["tcp.srcport"]
                else None
            )

        ip_ttl = to_int(row["ip.ttl"])
        hlim = to_int(row["ipv6.hlim"])
        icmp_type = to_int(row["icmp.type"])
        dns_rcode = to_int(row["dns.flags.rcode"])

        pkt = {
            "frame": num,
            "time": round(float(row["frame.time_relative"] or 0.0), 4),
            "src": src_ip,
            "dst": dst_ip,
            "protocol": proto,
            "length": int(row["frame.len"] or 0),
            "info": row["_ws.col.Info"],
            "colorGroup": classify_color(proto, tcp_flags, icmp_type, dns_rcode),
            "ethSrc": row["eth.src"],
            "ethDst": row["eth.dst"],
            "ethType": row["eth.type"] or None,
            "vlanId": to_int(row["vlan.id"]),
            "ipSrc": row["ip.src"] or row["ipv6.src"] or None,
            "ipDst": row["ip.dst"] or row["ipv6.dst"] or None,
            "isIpv6": bool(row["ipv6.src"]),
            "ttl": ip_ttl if ip_ttl is not None else hlim,
            "ipId": row["ip.id"].lower() if row["ip.id"] else None,
            "ipFlagsDf": to_bool(row["ip.flags.df"]) if row["ip.src"] else None,
            "ipFlagsMf": to_bool(row["ip.flags.mf"]) if row["ip.src"] else None,
            "ipFragOffset": to_int(row["ip.frag_offset"]),
            "transport": transport,
            "srcPort": src_port,
            "dstPort": dst_port,
            "quotedTransport": quoted_transport,
            "quotedSrcPort": quoted_src_port,
            "quotedDstPort": quoted_dst_port,
            "tcpFlags": tcp_flags,
            "icmpType": icmp_type,
            "icmpCode": to_int(row["icmp.code"]),
            "arpOpcode": to_int(row["arp.opcode"]),
            "arpSrcIp": row["arp.src.proto_ipv4"] or None,
            "arpDstIp": row["arp.dst.proto_ipv4"] or None,
            "arpDuplicate": bool(
                row["arp.duplicate-address-detected"].strip()
                or row["arp.duplicate-address-frame"].strip()
            ),
            "dnsQuery": row["dns.qry.name"] or None,
            "dnsQtype": to_int(row["dns.qry.type"]),
            "dnsRcode": dns_rcode,
            "dnsIsResponse": to_bool(row["dns.flags.response"]) if row["dns.flags.response"].strip() else None,
            "dhcpType": to_int(row["dhcp.option.dhcp"]),
            "httpMethod": row["http.request.method"] or None,
            "httpUri": row["http.request.uri"] or None,
            "httpCode": to_int(row["http.response.code"]),
            "httpAuth": row["http.authorization"] or None,
            "tlsHandshakeType": to_int(row["tls.handshake.type"]),
            "tlsSni": row["tls.handshake.extensions_server_name"] or None,
        }
        pkt["plainEnglish"] = make_plain_english(pkt)
        pkt["layers"] = build_layers(row, pkt)
        packets.append(pkt)

    cap_id = Path(cap_meta["path"]).stem
    return {
        "id": cap_id,
        "filename": Path(cap_meta["path"]).name,
        "url": cap_meta["url"],
        "description": cap_meta["description"],
        "packetCount": len(packets),
        "packets": packets,
    }


def main() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)
    INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
    index_meta = {}
    total_kb = 0.0
    for cap in manifest["captures"]:
        pcap_path = PCAP_ROOT / cap["path"]
        exported = extract_capture(pcap_path, cap)
        cap_id = exported["id"]
        preview_file = PREVIEW_DIR / f"{cap_id}.json"
        preview_file.write_text(json.dumps(exported, separators=(",", ":")), encoding="utf-8")
        total_kb += preview_file.stat().st_size / 1024
        index_meta[cap_id] = {
            "id": cap_id,
            "filename": exported["filename"],
            "url": exported["url"],
            "previewUrl": f"/pcaps/preview/{cap_id}.json",
            "description": exported["description"],
            "packetCount": exported["packetCount"],
        }
    INDEX_PATH.write_text(json.dumps({"captures": index_meta}, indent=2) + "\n", encoding="utf-8")
    print(f"Exported {len(index_meta)} capture previews to {PREVIEW_DIR.relative_to(REPO_ROOT)} ({total_kb:.1f} KB total)")


if __name__ == "__main__":
    main()
