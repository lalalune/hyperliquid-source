"""Authenticate the selected node #115 instructions offline. Run from the repository root."""
import hashlib
import json
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0, "tools")
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3.12 -B research/work-items/RE-001-node115-oracle-timestamp-difference/verify.py', '161 selected native instructions matched in 2 indexed ranges', '400 Gregorian carry bytes and the oracle call relocation matched', '', '$ python3.12 -B research/work-items/RE-001-node115-oracle-timestamp-difference/check_reference.py', '17940 signed differences matched chrono 0.4.45', '', '$ cargo test --offline --locked --manifest-path src/node115-oracle-entry-lifecycle/Cargo.toml', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.00s', '     Running unittests lib.rs ([temporary-directory]/hl-opportunities-100.wBTmF6/cargo-focused/debug/deps/node115_oracle_entry_lifecycle-979ffe33f6d65b1c)', '', 'running 6 tests', 'test tests::nonzero_first_marker_stays_and_latest_changes ... ok', 'test tests::full_ring_stops_before_growth_without_change ... ok', 'test tests::occupied_arbitrary_threshold_is_preserved ... ok', 'test tests::only_low_dword_gates_first_record ... ok', 'test tests::preexisting_other_variant_exercises_actual_row_moves ... ok', 'test tests::wrapped_two_key_insert_remove_and_head_choices ... ok', '', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/timing.rs ([temporary-directory]/hl-opportunities-100.wBTmF6/cargo-focused/debug/deps/timing-60cf53b82db56463)', '', 'running 2 tests', 'test normalized_pair_and_native_zero_day_edge ... ok', 'test stored_entry_obeys_strict_elapsed_threshold_across_year_end ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_oracle_entry_lifecycle', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ cargo test --offline --locked --release --manifest-path src/node115-oracle-entry-lifecycle/Cargo.toml', '   Compiling node115-oracle-entry-lifecycle v0.1.0 ([checkout]/src/node115-oracle-entry-lifecycle)', '    Finished `release` profile [optimized] target(s) in 0.72s', '     Running unittests lib.rs ([temporary-directory]/hl-opportunities-100.wBTmF6/cargo-focused/release/deps/node115_oracle_entry_lifecycle-1805246ce1a1b9b8)', '', 'running 6 tests', 'test tests::full_ring_stops_before_growth_without_change ... ok', 'test tests::nonzero_first_marker_stays_and_latest_changes ... ok', 'test tests::occupied_arbitrary_threshold_is_preserved ... ok', 'test tests::only_low_dword_gates_first_record ... ok', 'test tests::preexisting_other_variant_exercises_actual_row_moves ... ok', 'test tests::wrapped_two_key_insert_remove_and_head_choices ... ok', '', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/timing.rs ([temporary-directory]/hl-opportunities-100.wBTmF6/cargo-focused/release/deps/timing-b712382f6f4bea57)', '', 'running 2 tests', 'test normalized_pair_and_native_zero_day_edge ... ok', 'test stored_entry_obeys_strict_elapsed_threshold_across_year_end ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_oracle_entry_lifecycle', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_LOG_EXACT else 'offline-log.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_log_exact_mismatch((_packet / 'offline-log.txt').read_text().splitlines()):
        raise SystemExit('offline-log.txt exact mismatch')
_exact_packet_check()

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
indexed = {(r["start"], r["fde"]) for r in header}
extents = {(r["start"], r["end"]) for r in records if (r["start"], r["fde"]) in indexed}
md = Cs(CS_ARCH_X86, CS_MODE_64)
actual = {}
bounds = [(0x162a290, 0x162a42b), (0x366f900, 0x366fbe4)]
for lo, hi in bounds:
    assert (lo, hi) in extents
    for i in md.disasm(read_va(data, lo, hi-lo), lo):
        actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text())
def matches(values):
    return all(values.get(k) == v for k, v in expected.items())
assert matches(actual)
for key in tuple(expected)[::max(1,len(expected)//6)]:
    assert not matches({**actual,key:"nop.invalid-control"})
print(f"{len(expected)} selected native instructions matched in {len(bounds)} indexed ranges")

import struct
rela = next(s for s in sections if s["name"] == ".rela.dyn")
rows = struct.iter_unpack("<QQq",data[rela["offset"]:rela["offset"]+rela["size"]])
slot = 0x366fb47 + 6 + 0x2e71473
assert slot == 0x64e0fc0
assert [(kind,target) for va,kind,target in rows if va == slot] == [(8,0x162a290)]
table = 0x162a2e7 - 0x11be63d
assert table == 0x46bcaa
leaps = 0
for year, actual in enumerate(read_va(data,table,400)):
    assert actual == leaps
    leaps += year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
assert leaps == 97
assert struct.unpack("<d",read_va(data,0x458d50,8))[0] == 1e9
assert struct.unpack("<d",read_va(data,0x459010,8))[0] == float("inf")
print("400 Gregorian carry bytes and the oracle call relocation matched")
