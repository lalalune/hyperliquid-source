#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA = json.loads((Path(__file__).parent / "records.json").read_text())


def read(va, n):
    # Target virtual addresses map 0x1000 above file offsets in this artifact.
    return TARGET.read_bytes()[int(va, 16) - 0x1000 : int(va, 16) - 0x1000 + n].hex()


EXPECTED_FAMILIES = [{'id': 'c338', 'fde': '0xf1a2a0', 'start': '0x4d4c670', 'end': '0x4d4c6d9', 'call': '0x4d4c6cb', 'call_bytes': 'e8c05bb4ff', 'terminal': '0x4d4c6d0', 'terminal_bytes': '4889d8', 'ret': '0x4d4c6d8', 'ret_bytes': 'c3'}, {'id': 'c339', 'fde': '0xf1a2c0', 'start': '0x4d4c6e0', 'end': '0x4d4c749', 'call': '0x4d4c73b', 'call_bytes': 'e8505bb4ff', 'terminal': '0x4d4c740', 'terminal_bytes': '4889d8', 'ret': '0x4d4c748', 'ret_bytes': 'c3'}, {'id': 'c340', 'fde': '0xf1a2e0', 'start': '0x4d4c750', 'end': '0x4d4c7b9', 'call': '0x4d4c7ab', 'call_bytes': 'e8e05ab4ff', 'terminal': '0x4d4c7b0', 'terminal_bytes': '4889d8', 'ret': '0x4d4c7b8', 'ret_bytes': 'c3'}, {'id': 'c341', 'fde': '0xf1a300', 'start': '0x4d4c7c0', 'end': '0x4d4c829', 'call': '0x4d4c81b', 'call_bytes': 'e8705ab4ff', 'terminal': '0x4d4c820', 'terminal_bytes': '4889d8', 'ret': '0x4d4c828', 'ret_bytes': 'c3'}]
def families_mismatch(families):
    return None if families == EXPECTED_FAMILIES else "records.json families"

actual = hashlib.sha256(TARGET.read_bytes()).hexdigest()
assert actual == SHA
assert DATA["sha256"] == SHA and len(DATA["families"]) == 4
assert families_mismatch(DATA["families"]) is None, "records.json families differ"
for family in DATA["families"]:
    assert int(family["start"], 16) < int(family["end"], 16)
    for key in ("call", "terminal", "ret"):
        assert read(family[key], len(family[key + "_bytes"]) // 2) == family[key + "_bytes"]

print(json.dumps({"target_sha256": actual, "families_verified": 4, "captured_code_executed_or_emulated": False}, sort_keys=True))
