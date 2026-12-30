#!/usr/bin/env python3
"""Verify retained #115 BufWriter-drop evidence without rebuilding."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import byte_progress
import packet_files
import record

CANONICAL_WINDOW_ID = "node115-fp-abci-root-leaf-drop-41d4490"
ALTERNATE_WINDOW_ID = "node115-fp-abci-bufwriter-drop-41d4490-extent-mismatch"
CANONICAL_SOURCE_SHA256 = "f6f4172bd521646959ece660457462415c11271643b702cacc84edc48aeef991"
PACKET_EVIDENCE_SHA256 = {
    "research/work-items/RE-009-node115-abci-bufwriter-drop/bodies.bin":
        "0dd057296a19719396e54c9b90a64a7078f66e2824610337cb230ad9d2d6a618",
    "research/work-items/RE-009-node115-abci-bufwriter-drop/records.json":
        "cdff9ac0f286016f21faf0867855b385e6903d69b8f357ea75f4f42a261d68cd",
}


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def audit():
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    blob = (HERE / "bodies.bin").read_bytes()
    target, native, native_rows, native_error = record.native_analysis()
    candidate_row = data["candidate"]
    control = data["control"]
    candidate = blob[:candidate_row["source_length"]]
    control_body = blob[control["source_offset"]:control["source_offset"] + control["source_length"]]
    assert len(native) == 348
    assert len(candidate) == 340
    assert len(control_body) == control["source_length"] > 348
    assert hashlib.sha256(native).hexdigest() == data["target"]["body_sha256"]
    assert hashlib.sha256(candidate).hexdigest() == candidate_row["source_body_sha256"]
    assert hashlib.sha256(control_body).hexdigest() == control["source_body_sha256"]
    assert candidate_row["repeat_body_sha256"] == candidate_row["source_body_sha256"]
    assert candidate != native and control_body != native
    assert record.disassembly(native, record.START) == native_rows == data["native"]["disassembly"]
    candidate_rows = record.disassembly(candidate, candidate_row["symbol"]["address"])
    assert candidate_rows == candidate_row["disassembly"]
    assert native_error["mnemonic"] == "call"
    assert record.direct_branch(native_error) == record.ERROR_DROP
    candidate_error = candidate_row["error_destructor"]["instruction"]
    assert candidate_error["mnemonic"] == "jmp"
    assert any(row["offset"] == candidate_error["offset"] and
               row["bytes"] == candidate_error["bytes"] and
               row["mnemonic"] == "jmp" for row in candidate_rows)
    assert any("drop_in_place" in name and "error5Error" in name
               for name in candidate_row["error_destructor"]["symbols"])
    mutated = bytearray(candidate)
    mutated[0x0E] ^= 1
    assert bytes(mutated) != candidate
    assert mutated[0x0E:0x12] != native[0x0E:0x12]

    registry = byte_progress.load_registry(ROOT)
    windows = registry["windows"]
    matches = [w for w in windows if w["start"] == record.START and w["end"] == record.END]
    assert len(matches) == 1
    window = packet_files.packet_row(matches[0], "RE-009-i3923-abci-root-leaf-drop")
    assert window["id"] == CANONICAL_WINDOW_ID
    assert window["target_body_sha256"] == data["target"]["body_sha256"]
    assert window.get("comparison_mode", "aligned") == "aligned"
    assert window["source"]["length"] == len(native)
    assert window["source"]["body_sha256"] == CANONICAL_SOURCE_SHA256
    assert "relocations" in window
    assert window["evidence"] == "research/work-items/RE-009-i3923-abci-root-leaf-drop/compiled.json"
    alternate_matches = [w for w in windows if w["id"] == ALTERNATE_WINDOW_ID]
    assert not alternate_matches
    assert data["comparison_mode"] == "extent-mismatch"
    assert data["identity_credit"] is False
    for relative_path, expected_digest in PACKET_EVIDENCE_SHA256.items():
        assert registry["evidence_sha256"][relative_path] == expected_digest
        assert hashlib.sha256((ROOT / relative_path).read_bytes()).hexdigest() == expected_digest
    result = {
        "target_bytes": len(native),
        "candidate_bytes": len(candidate),
        "control_bytes": len(control_body),
        "comparison_mode": data["comparison_mode"],
        "target_error_destructor": native_error["mnemonic"],
        "candidate_error_destructor": candidate_error["mnemonic"],
        "identity_credit": data["identity_credit"],
        "canonical_window_id": window["id"],
        "alternate_window_registered": bool(alternate_matches),
    }
    print(json.dumps(result, sort_keys=True))
    return result


if __name__ == "__main__":
    audit()
