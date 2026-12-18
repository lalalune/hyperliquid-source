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
import record

WINDOW_ID = "node115-fp-abci-bufwriter-drop-41d4490-extent-mismatch"


def audit():
    data = json.loads((HERE / "records.json").read_text())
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

    windows = byte_progress.load_registry(ROOT)["windows"]
    matches = [w for w in windows if w["id"] == WINDOW_ID]
    assert len(matches) == 1
    window = matches[0]
    assert window["comparison_mode"] == "extent-mismatch"
    assert window["start"] == record.START and window["end"] == record.END
    assert window["target_body_sha256"] == data["target"]["body_sha256"]
    assert window["source"]["length"] == len(candidate)
    assert window["source"]["offset"] == 0
    assert window["source"]["body_sha256"] == candidate_row["source_body_sha256"]
    assert "relocations" not in window
    assert window["evidence"] == "research/work-items/RE-009-node115-abci-bufwriter-drop/records.json"
    assert data["identity_credit"] is False
    result = {
        "target_bytes": len(native),
        "candidate_bytes": len(candidate),
        "control_bytes": len(control_body),
        "comparison_mode": window["comparison_mode"],
        "target_error_destructor": native_error["mnemonic"],
        "candidate_error_destructor": candidate_error["mnemonic"],
        "identity_credit": data["identity_credit"],
    }
    print(json.dumps(result, sort_keys=True))
    return result


if __name__ == "__main__":
    audit()
