#!/usr/bin/env python3
"""Standalone ODR proof verifier. No server, no network, standard library only.

Usage:
    python3 verify.py proof.json
    python3 verify.py proof.json document.pdf
"""
from __future__ import annotations

import hashlib
import json
import sys


def anchor_hash(prev: str, record_id: str, document_hash: str, anchored_at: str) -> str:
    payload = f"{prev}:{record_id}:{document_hash}:{anchored_at}".encode()
    return hashlib.sha256(payload).hexdigest()


def verify(proof: dict, file_bytes: bytes | None = None) -> tuple[bool, str]:
    try:
        record = proof["record"]
        anchor = proof["anchor"]
    except (KeyError, TypeError):
        return False, "proof JSON is missing 'record' or 'anchor'"
    if not isinstance(record, dict) or not isinstance(anchor, dict):
        return False, "proof JSON is missing 'record' or 'anchor'"
    document_hash = record.get("document_hash", "")
    if anchor.get("record_id") != record.get("record_id"):
        return False, "anchor record_id does not match the record"
    if anchor.get("document_hash") != document_hash:
        return False, "anchor document_hash does not match the record"
    expect = anchor_hash(
        anchor.get("prev", ""),
        anchor.get("record_id", ""),
        anchor.get("document_hash", ""),
        anchor.get("anchored_at", ""),
    )
    if anchor.get("anchor_hash") != expect:
        return False, "anchor hash does not match its content (tampered)"
    if file_bytes is not None and hashlib.sha256(file_bytes).hexdigest() != document_hash:
        return False, "file hash does not match the record"
    suffix = " and file matches" if file_bytes is not None else ""
    return True, f"proof ok{suffix} ({document_hash[:16]}...)"


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as proof_file:
            proof = json.load(proof_file)
        data = None
        if len(sys.argv) == 3:
            with open(sys.argv[2], "rb") as document_file:
                data = document_file.read()
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL could not read input: {exc}", file=sys.stderr)
        return 2
    ok, message = verify(proof, data)
    print(("OK " if ok else "FAIL ") + message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
