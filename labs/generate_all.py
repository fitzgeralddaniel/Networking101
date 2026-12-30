"""Generate all deterministic PCAPs, manifest.json, and FilterSandbox sample-packets.json."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from labs.common import MANIFEST_PATH, PCAP_ROOT, SAMPLE_PACKETS_PATH, sha256_file
from labs.generators import (
    m01_framing,
    m02_ip_tcp_udp,
    m03_protocols,
    m04_baseline,
    m05_routers_switches,
    m06_abnormal,
    m07_remediation,
)

GENERATORS: list[Callable[[], dict | list[dict]]] = [
    m01_framing.generate,
    m02_ip_tcp_udp.generate,
    m03_protocols.generate,
    m04_baseline.generate,
    m05_routers_switches.generate,
    m06_abnormal.generate,
    m07_remediation.generate,
]


def extract_tshark_packets(pcap_path: Path, dataset_id: str, limit: int = 500) -> list[dict]:
    """Extract normalized packet summaries via tshark for the browser FilterSandbox."""
    fields = [
        "frame.number",
        "frame.time_relative",
        "frame.len",
        "_ws.col.Protocol",
        "eth.src",
        "eth.dst",
        "eth.type",
        "vlan.id",
        "ip.src",
        "ip.dst",
        "ip.proto",
        "ip.ttl",
        "tcp.srcport",
        "tcp.dstport",
        "tcp.flags.syn",
        "tcp.flags.ack",
        "tcp.flags.fin",
        "tcp.flags.reset",
        "tcp.flags.push",
        "tcp.flags.urg",
        "udp.srcport",
        "udp.dstport",
        "icmp.type",
        "icmp.code",
        "arp.opcode",
        "arp.src.proto_ipv4",
        "arp.dst.proto_ipv4",
        "arp.duplicate-address-detected",
        "arp.duplicate-address-frame",
        "dns.qry.name",
        "dns.qry.type",
        "dns.flags.rcode",
        "dns.flags.response",
        "http.request.method",
        "http.request.uri",
        "http.authorization",
        "tls.handshake.type",
        "tls.handshake.extensions_server_name",
        "_ws.col.Info",
    ]
    cmd = [
        "tshark",
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
    ]
    for field in fields:
        cmd.extend(["-e", field])

    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    records: list[dict] = []
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        while len(cols) < len(fields):
            cols.append("")
        row = dict(zip(fields, cols))
        num = int(row["frame.number"])
        if num > limit:
            break

        def to_bool(val: str) -> bool:
            return val.strip().lower() in ("1", "true")

        def to_int(val: str) -> int | None:
            v = val.strip()
            if not v:
                return None
            return int(v, 0) if v.startswith("0x") else int(v)

        src_port = to_int(row["tcp.srcport"]) or to_int(row["udp.srcport"])
        dst_port = to_int(row["tcp.dstport"]) or to_int(row["udp.dstport"])

        records.append(
            {
                "dataset": dataset_id,
                "frame": num,
                "time": round(float(row["frame.time_relative"] or 0.0), 6),
                "length": int(row["frame.len"] or 0),
                "protocol": row["_ws.col.Protocol"] or "UNKNOWN",
                "ethSrc": row["eth.src"],
                "ethDst": row["eth.dst"],
                "ethType": row["eth.type"],
                "vlanId": to_int(row["vlan.id"]),
                "ipSrc": row["ip.src"] or None,
                "ipDst": row["ip.dst"] or None,
                "ipProto": to_int(row["ip.proto"]),
                "ttl": to_int(row["ip.ttl"]),
                "srcPort": src_port,
                "dstPort": dst_port,
                "transport": "TCP" if row["tcp.srcport"] else ("UDP" if row["udp.srcport"] else None),
                "tcpFlags": {
                    "syn": to_bool(row["tcp.flags.syn"]),
                    "ack": to_bool(row["tcp.flags.ack"]),
                    "fin": to_bool(row["tcp.flags.fin"]),
                    "rst": to_bool(row["tcp.flags.reset"]),
                    "psh": to_bool(row["tcp.flags.push"]),
                    "urg": to_bool(row["tcp.flags.urg"]),
                }
                if row["tcp.srcport"]
                else None,
                "icmpType": to_int(row["icmp.type"]),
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
                "dnsRcode": to_int(row["dns.flags.rcode"]),
                "dnsIsResponse": to_bool(row["dns.flags.response"])
                if row["dns.flags.response"].strip()
                else None,
                "httpMethod": row["http.request.method"] or None,
                "httpUri": row["http.request.uri"] or None,
                "httpAuth": row["http.authorization"] or None,
                "tlsHandshakeType": to_int(row["tls.handshake.type"]),
                "tlsSni": row["tls.handshake.extensions_server_name"] or None,
                "info": row["_ws.col.Info"],
            }
        )
    return records


def main() -> None:
    PCAP_ROOT.mkdir(parents=True, exist_ok=True)
    SAMPLE_PACKETS_PATH.parent.mkdir(parents=True, exist_ok=True)

    captures = []
    for gen in GENERATORS:
        result = gen()
        items = result if isinstance(result, list) else [result]
        for meta in items:
            file_path = Path(meta.pop("file"))
            meta["sha256"] = sha256_file(file_path)
            meta["bytes"] = file_path.stat().st_size
            captures.append(meta)

    manifest = {
        "generated_by": "labs/generate_all.py",
        "capture_count": len(captures),
        "captures": captures,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Export curated datasets for FilterSandbox (fallback to m01 smoke data until m04/m06/m07 exist)
    dataset_sources = [
        ("baseline", "m04-baseline/m04-baseline-normal-lan.pcap"),
        ("port-scans", "m06-abnormal/m06-port-scans.pcap"),
        ("dns-beacon", "m06-abnormal/m06-dns-tunneling-beaconing.pcap"),
        ("triage", "m07-remediation/m07-incident-triage-mixed.pcap"),
    ]
    datasets: dict[str, dict] = {}
    for ds_id, rel in dataset_sources:
        p = PCAP_ROOT / rel
        if p.exists():
            datasets[ds_id] = {
                "pcap": rel,
                "packets": extract_tshark_packets(p, ds_id),
            }

    if not datasets:
        smoke_p = PCAP_ROOT / "m01-packets/m01-ethernet-framing-mtu.pcap"
        if smoke_p.exists():
            datasets["smoke-m01"] = {
                "pcap": "m01-packets/m01-ethernet-framing-mtu.pcap",
                "packets": extract_tshark_packets(smoke_p, "smoke-m01"),
            }

    SAMPLE_PACKETS_PATH.write_text(
        json.dumps({"datasets": datasets}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
