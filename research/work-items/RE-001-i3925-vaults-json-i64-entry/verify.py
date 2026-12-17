#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-json-i64-entry (node 115, issue 3925).

serde_json SerializeMap::serialize_entry<str, i64> (compact formatter, Vec<u8> writer) at 0x159c8b0. Its bytes
equal (under relocation masking) the u64 instantiation of the sibling packet RE-001-i3925-vaults-json-u64-entry;
the two are told apart by the value call: here it reaches the 474-B i64 writer 0x1599120, which is masked-equal
to the rebuilt Serializer::serialize_i64. This script runs the sibling verify.py with this packet constants.
Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild / --write: as in the sibling.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-json-u64-entry/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vaults_json_u64_entry_verify", SIBLING)
U = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(U)

U.HERE = HERE
U.REL = "research/work-items/RE-001-i3925-vaults-json-i64-entry"
U.ID_PREFIX = "node115-i3925-vaults-json-i64-entry-"
U.BIN_NAME = "hl_node115_vaults_json_i64_entry"
U.CLAIMED = [0x159C8B0]
U.UNCLAIMED = [0x159B710, 0x2EBF720]
U.UNCLAIMED_NOTE = ("masked-equal body whose value call reaches the 434-B u64 writer, not a body equal to the rebuilt "
                    "474-B i64 writer; claimed by RE-001-i3925-vaults-json-u64-entry")
U.VAULTS_CALLERS = {}

if __name__ == "__main__":
    U.main()
