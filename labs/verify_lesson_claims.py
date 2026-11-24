"""Anti-hallucination verifier: executes every cited filter, count, and frame claim in labs/assertions/*.json."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from labs.common import PCAP_ROOT

ASSERTIONS_DIR = REPO_ROOT / "labs" / "assertions"


def run_tshark_claim(pcap_path: Path, assertion: dict) -> str | None:
    cmd = ["tshark", "-r", str(pcap_path), "-Y", assertion["filter"], "-T", "fields", "-E", "separator=|"]
    fields = assertion.get("fields", ["frame.number"])
    for f in fields:
        cmd.extend(["-e", f])
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    lines = [ln for ln in res.stdout.splitlines() if ln.strip()]

    if "expected_count" in assertion and len(lines) != assertion["expected_count"]:
        return (
            f"{assertion['id']}: tshark '{assertion['filter']}' expected {assertion['expected_count']}, "
            f"got {len(lines)}"
        )

    if "expected_rows" in assertion:
        for expected_row in assertion["expected_rows"]:
            if expected_row not in lines:
                return f"{assertion['id']}: missing expected row '{expected_row}' in {lines}"

    return None


def run_tcpdump_claim(pcap_path: Path, assertion: dict) -> str | None:
    res = subprocess.run(
        ["tcpdump", "-nr", str(pcap_path), "-q", assertion["filter"]],
        check=True,
        capture_output=True,
        text=True,
    )
    lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
    if "expected_count" in assertion and len(lines) != assertion["expected_count"]:
        return (
            f"{assertion['id']}: tcpdump '{assertion['filter']}' expected {assertion['expected_count']}, "
            f"got {len(lines)}"
        )
    return None


def verify_all_claims() -> tuple[int, list[str]]:
    errors: list[str] = []
    total = 0
    for json_path in sorted(ASSERTIONS_DIR.glob("m*.json")):
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        for assertion in payload.get("assertions", []):
            total += 1
            pcap_path = PCAP_ROOT / assertion["pcap"]
            if not pcap_path.exists():
                errors.append(f"{assertion['id']}: missing PCAP {pcap_path}")
                continue
            tool = assertion.get("tool", "tshark")
            if tool == "tshark":
                err = run_tshark_claim(pcap_path, assertion)
            elif tool == "tcpdump":
                err = run_tcpdump_claim(pcap_path, assertion)
            else:
                err = f"{assertion['id']}: unsupported tool '{tool}'"
            if err:
                errors.append(err)
    return total, errors


def main() -> int:
    total, errors = verify_all_claims()
    if errors:
        for err in errors:
            print(f"CLAIM ERROR: {err}", file=sys.stderr)
        return 1
    print(f"Verified {total} lesson/instructor claim assertion(s) cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
