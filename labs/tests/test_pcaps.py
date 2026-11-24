"""Pytest suite verifying PCAP expectations, lesson claims, and SHA-256 determinism."""

from __future__ import annotations

import json

from labs import generate_all, verify_lesson_claims, verify_pcaps
from labs.common import MANIFEST_PATH


def test_verify_all_pcaps() -> None:
    errors = verify_pcaps.verify_all()
    assert errors == [], "\n".join(errors)


def test_verify_all_lesson_claims() -> None:
    total, errors = verify_lesson_claims.verify_all_claims()
    assert total >= 1
    assert errors == [], "\n".join(errors)


def test_deterministic_regeneration() -> None:
    generate_all.main()
    first = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    first_hashes = {c["path"]: c["sha256"] for c in first["captures"]}

    generate_all.main()
    second = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    second_hashes = {c["path"]: c["sha256"] for c in second["captures"]}

    assert first_hashes == second_hashes
