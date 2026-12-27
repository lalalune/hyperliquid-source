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

EXPECTED_OFFLINE_LOG_EXACT = ['Packet RE-001-i3925-vaults-json-i64-entry, offline log. Target artifacts/node/115/hl-node sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'overlaps.py is the box helper that lists overlapping node115 windows across research/byte-windows shards.', '', '$ python3 -B research/work-items/RE-001-i3925-vaults-json-i64-entry/verify.py --rebuild --callers', 'rebuilt _ZN10serde_core3ser12SerializeMap15serialize_entry17h78f15742bac0cad9E 396 B, relocations 9', "masked occurrences in .text: ['0x159b710', '0x159c8b0', '0x2ebf720']", "unclaimed masked occurrence 0x159b710 callee mismatches: [('0x1599300', 'FDE', 434, 'B vs rebuilt', 474, 'B')]", "unclaimed masked occurrence 0x2ebf720 callee mismatches: [('0x2eac1f0', 'FDE', 434, 'B vs rebuilt', 474, 'B')]", "0x159c8b0 396 B relocs 9 rodata literals equal 1 raw_equal False relocation_bytes 36 negative {'bit_flips_rejected': 360, 'bit_flip_sites': 360, 'reloc_shifts_rejected': 9, 'truncation_rejected': 1}", "  callees masked-equal to rebuilt bodies: [('ts17h991a62ec975d5ce0E.llvm.11702624264792293840', '0x159cbe0', 552), ('6417he049e7b2f60ff0bfE.llvm.11702624264792293840', '0x1599120', 474), ('serve21do_reserve_and_handle17h5ef878f269199600E', '0x14cac50', 142)]", "  rel32 sites into 0x159c8b0 ['0x1545f4e'] vaults caller windows []", 'rebuild reproduces committed body, relocations and callee checks', 'VERIFIED research/work-items/RE-001-i3925-vaults-json-i64-entry: 1 FDEs relocation-qualified, 396 B, 36 relocation bytes, 0 non-relocation differences', '', '$ python3 -B research/work-items/RE-001-i3925-vaults-json-i64-entry/register.py', '1 unclaimed of 1 records: 0 added, 1 replaced', '', '$ overlaps.py   (empty = none)', '', '$ head of the 474-B value callee 0x1599120 (capstone)', '0x1599120 push r15', '0x1599122 push r14', '0x1599124 push r12', '0x1599126 push rbx', '0x1599127 sub rsp, 0x28', '0x159912b mov rbx, rdi', '0x159912e mov rcx, rsi', '0x1599131 neg rcx', '0x1599134 cmovs rcx, rsi']


def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


if __name__ == "__main__":
    if offline_log_exact_mismatch(open(HERE / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    U.main()
