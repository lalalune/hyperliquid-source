#!/usr/bin/env python3
"""Verification for this packet.

Run from the repo root:
    python3 research/work-items/RE-001-emulated-clock-options-115/verify.py

Checks: artifact digest vs provenance/artifacts.json, MANIFEST.sha256,
excerpt regeneration, FDEs, raw-binary spot bytes, lea/E8 censuses,
Emulated vtable slots, manager typeinfos, semantic-only records,
model tests. Exits non-zero on any failure.
"""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import census as C
import export_excerpts as E

DIGEST = C.DIGEST

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, ok, detail))
    if not ok:
        print(f"FAIL: {name} {detail}")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


EXPECTED_FRAMES_EXACT = ['function\tfde_start\tfde_end', 'static option-map initializer\t0x6029d10\t0x602a25d', '.init_array jump stub\t0x602e4c0\t0x602e4c9', 'time_elapse_only_sleep getter\t0x6025e50\t0x6025ea5', 'mock_sleep getter\t0x6026100\t0x6026155', 'time_elapse_only_sleep setter\t0x6026ba0\t0x6026c4b', 'mock_sleep setter\t0x6026ad0\t0x6026b77', 'time_elapse setter manager\t0x6025820\t0x602584d', 'time_elapse getter manager\t0x6025850\t0x602587d', 'mock_sleep setter manager\t0x6025880\t0x60258ad', 'mock_sleep getter manager\t0x60258b0\t0x60258dd', 'SleepForMicroseconds (slot 23)\t0x6025b40\t0x6025b7f', 'GetCurrentTime (slot 24)\t0x6025eb0\t0x6025feb', 'bool parser\t0x61d1480\t0x61d1504']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'target': {'artifact': 'work/hl-node-115.bin', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'node': 115}, 'work_item': 'RE-001-emulated-clock-options-115', 'task': 'RE-001', 'question': 'What do the two option maps the EmulatedSystemClock ctor registers (0x6505960, 0x6505920) hold, which accessors do their records bind, and what do the two flags at +0x48/+0x49 do to SleepForMicroseconds and GetCurrentTime?', 'correction_to_prior': "RE-001-systemclock-installers-115 (merged PR #3948) records that the third fields of the ctor's two RegisterOptions records (0x6505960/0x6505920) are '.bss (runtime-initialized); their contents are not recoverable statically'. That is superseded here: the static initializer 0x6029d10 populates both maps at load time (via the .init_array jump stub 0x602e4c0), and its inserts are pinned below. Nothing else in #3948 is re-pinned: the ctor, its callers, the factory, the dtors and the wrapper ctor are cited, not repeated.", 'initializer': {'addr': '0x6029d10', 'fde': '0x6029d10..0x602a25d', 'invocation': 'installed in .init_array via a RELATIVE reloc addend 0x602e4c0; the 9-byte stub 0x602e4c0 (endbr64; jmp 0x6029d10) tail-jumps into the initializer, so it runs at load time. No direct E8 caller exists anywhere.', 'helpers': {'key_builder': '0x60261f0 (builds the key string)', 'record_init': '0x5e32920 (builds the OptionTypeInfo record)', 'record_op': '0x5d400f0 (record transform before insert)', 'insert': '0x5d405b0 (map insert helper)'}}, 'maps': [{'map': '0x6505960', 'group': 'first RegisterOptions record of the EmulatedSystemClock ctor 0x6029390 (call 0x6029454; name "", base this; pinned by merged #3948)', 'key': 'time_elapse_only_sleep', 'key_literal': '0x4476c8', 'key_lea_sites': ['0x6029d11'], 'insert_site': '0x6029e6b', 'lea_sites': ['0x602942b', '0x6029e50'], 'getter': '0x6025e50', 'setter': '0x6026ba0', 'getter_manager': '0x6025850', 'setter_manager': '0x6025820', 'record_table': {'base': '-0x230(%rbp)', 'slots': [{'offset': '+0x00', 'value': '0 (null function object)'}, {'offset': '+0x10', 'value': '(manager 0x6025820, fn 0x6026ba0) setter pair'}, {'offset': '+0x20', 'value': '0 (null function object)'}, {'offset': '+0x30', 'value': '(manager 0x6025850, fn 0x6025e50) getter pair'}, {'offset': '+0x40', 'value': '0 (null function object)'}]}}, {'map': '0x6505920', 'group': 'second RegisterOptions record of the EmulatedSystemClock ctor 0x6029390 (call 0x6029494; name "", base this; pinned by merged #3948)', 'key': 'mock_sleep', 'key_literal': '0x4331d7', 'key_lea_sites': ['0x6029f0b'], 'insert_site': '0x6029fff', 'lea_sites': ['0x6029471', '0x6029fe0'], 'getter': '0x6026100', 'setter': '0x6026ad0', 'getter_manager': '0x60258b0', 'setter_manager': '0x6025880', 'record_table': {'base': '-0x230(%rbp)', 'slots': [{'offset': '+0x00', 'value': '0 (null function object)'}, {'offset': '+0x10', 'value': '(manager 0x6025880, fn 0x6026ad0) setter pair'}, {'offset': '+0x20', 'value': '0 (null function object)'}, {'offset': '+0x30', 'value': '(manager 0x60258b0, fn 0x6026100) getter pair'}, {'offset': '+0x40', 'value': '0 (null function object)'}]}}], 'third_insert_lead': {'map': '0x65058e0', 'key': 'supports_direct_io', 'key_literal': '0x44657e', 'key_lea_sites': ['0x602a093'], 'insert_site': '0x602a19a', 'lea_sites': ['0x6028b16', '0x602a17b'], 'note': 'Same initializer, third insert; its record is built zeroed (no 0x5e32920 call in that block) and its group belongs to another host (0x6028a60, RegisterOptions site 0x6028b3a, still unanalysed). Recorded as a lead only.'}, 'accessors': [{'option': 'time_elapse_only_sleep', 'getter': '0x6025e50', 'getter_fde': '0x6025e50..0x6025ea5', 'getter_role': 'reads the flag byte at object+0x48 and writes "true" (literal 0x43f883) or "false" (literal 0x430e89) into the out string; returns kOk Status', 'setter': '0x6026ba0', 'setter_fde': '0x6026ba0..0x6026c4b', 'setter_role': 'parses the input with the bool parser 0x61d1480, then writes the parsed value into BOTH object+0x48 and object+0x49 (xchg into +0x48, mov into +0x49); returns kOk Status'}, {'option': 'mock_sleep', 'getter': '0x6026100', 'getter_fde': '0x6026100..0x6026155', 'getter_role': 'reads the flag byte at object+0x49 and writes "true" or "false" into the out string; returns kOk Status', 'setter': '0x6026ad0', 'setter_fde': '0x6026ad0..0x6026b77', 'setter_role': 'parses the input with the bool parser 0x61d1480, then writes the parsed value into object+0x49 only; returns kOk Status'}], 'managers': {'shape': 'one 0x2d-byte template: op 0 stores the lambda typeinfo into *rdi, op 1 stores rsi into *rdi, any other op returns 0', 'instances': [{'addr': '0x6025820', 'role': 'time_elapse setter manager', 'typeinfo': '0x64d1300', 'typeinfo_name': '*N7rocksdb12_GLOBAL__N_1L21time_elapse_type_infoMUlRKNS_13ConfigOptionsERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESC_PvE_E'}, {'addr': '0x6025850', 'role': 'time_elapse getter manager', 'typeinfo': '0x64d1310', 'typeinfo_name': '*N7rocksdb12_GLOBAL__N_1L21time_elapse_type_infoMUlRKNS_13ConfigOptionsERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPKvPSA_E_E'}, {'addr': '0x6025880', 'role': 'mock_sleep setter manager', 'typeinfo': '0x64d1320', 'typeinfo_name': '*N7rocksdb12_GLOBAL__N_1L20mock_sleep_type_infoMUlRKNS_13ConfigOptionsERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESC_PvE_E'}, {'addr': '0x60258b0', 'role': 'mock_sleep getter manager', 'typeinfo': '0x64d1330', 'typeinfo_name': '*N7rocksdb12_GLOBAL__N_1L20mock_sleep_type_infoMUlRKNS_13ConfigOptionsERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPKvPSA_E_E'}]}, 'bool_parser': {'addr': '0x61d1480', 'fde': '0x61d1480..0x61d1504', 'accepted': {'true': ['"true" (len 4)', '"1" (len 1)'], 'false': ['"false" (len 5)', '"0" (len 1)']}, 'rejected': 'any other spelling jumps to the shared throw block at 0x61d1437 (allocates 0x10 bytes, throws via 0x63f1960 / 0x63f1200)', 'callers': ['0x6026b14', '0x6026be4', '0x6082f3f', '0x60830bb', '0x608315a', '0x60bf3bd']}, 'methods': [{'name': 'SleepForMicroseconds', 'vtable_slot': 23, 'addr': '0x6025b40', 'fde': '0x6025b40..0x6025b7f', 'contract': "atomically increments the sleep-call counter at object+0x38; if mock_sleep (+0x49) or time_elapse_only_sleep (+0x48) is set, advances the emulated-time offset at object+0x40 (microseconds) by the requested duration; if mock_sleep is clear, also performs the real sleep by delegating to the wrapped clock's slot 23; if neither flag is set, delegates to the wrapped clock's slot 23 with no offset advance"}, {'name': 'GetCurrentTime', 'vtable_slot': 24, 'addr': '0x6025eb0', 'fde': '0x6025eb0..0x6025feb', 'contract': "if time_elapse_only_sleep (+0x48) is set, writes the stored emulated time at object+0x30 into the out slot and returns kOk; otherwise delegates to the wrapped clock's slot 24 with the same out slots. Then, when the Status is kOk, BOTH paths add the +0x40 offset converted from microseconds to whole seconds (signed division by 1,000,000 via the magic-multiply idiom at 0x6025f92..0x6025fae, magic 0x431bde82d7b634db); the add is skipped on an error Status (jne 0x6025f03). The ctor seeds +0x30 from the wrapped clock's slot 24 (pinned by merged #3948)"}], 'object_layout': {'0x20': 'shared_ptr<SystemClock> wrapped clock object pointer', '0x28': 'shared_ptr<SystemClock> control block pointer', '0x30': 'stored emulated time (GetCurrentTime value, seeded by the ctor)', '0x38': 'sleep-call counter (u32, atomically incremented by SleepForMicroseconds)', '0x40': 'emulated-time offset in microseconds (added by NowMicros/NowNanos; advanced by SleepForMicroseconds)', '0x48': 'time_elapse_only_sleep flag byte (bool)', '0x49': 'mock_sleep flag byte (bool)'}, 'cited_not_pinned': {'ctor_0x6029390': 'EmulatedSystemClock ctor (merged #3948)', 'dtors_0x6029110_0x6029620': 'EmulatedSystemClock D2/D0 (merged #3948)', 'now_micros_0x60259e0': 'NowMicros contract (RE-001-delegate-vtable-115): wrapped slot 0x98 plus the +0x40 offset when +0x48 is clear', 'now_nanos_0x60259a0': 'NowNanos (vendor census RE-002): wrapped slot 0xa0 plus +0x40 * 1000', 'wrapper_vtable_slots': 'SystemClockWrapper 26 slots (merged #3902); the shared Configurable slots 2..18 are the same methods', 'slot_names': 'slot 19 NowMicros, slot 20 NowNanos, slot 23 SleepForMicroseconds, slot 24 GetCurrentTime (vendor census RE-002-node115-rocksdb-clock-emulated-vtable)'}, 'open_unknowns': ['Final OptionTypeInfo record offsets: the record-init helper 0x5e32920 and transform 0x5d400f0 place the getter/setter pairs into the record; the table slots are pinned, the final record offsets are not.', 'Why the time_elapse_only_sleep setter writes mock_sleep too: recorded as observed behavior; the upstream intent (whether time-elapse mode implies mocked sleep) is not pinned.', "The third insert's zeroed record: what 0x5d400f0 fills into the 'supports_direct_io' record, and which host registers the 0x65058e0 group (host 0x6028a60, site 0x6028b3a).", "The 0x4fb647d0 fallback constant's unit (seconds since epoch would read 2012-05-14; the value is recorded verbatim).", 'Slots 21/22 (0x6025a30/0x6025a10) and slot 25 (0x5fcc3a0) bodies: cited by address only.']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_CALLERS_EXACT = ['site\ttarget\tenclosing_fde\tnote', '0x5e3b3bf\t0x5e32920\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5e3b661\t0x5e32920\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5e3ee80\t0x5e32920\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x6029dfb\t0x5e32920\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '0x6029fb4\t0x5e32920\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '0x61fbad7\t0x5e32920\t0x61fb9e0..0x61fbfdf\telsewhere (cited only)', '0x61fbbd9\t0x5e32920\t0x61fb9e0..0x61fbfdf\telsewhere (cited only)', '0x61fbccf\t0x5e32920\t0x61fb9e0..0x61fbfdf\telsewhere (cited only)', '0x5d41739\t0x5d405b0\t0x5d411e0..0x5d41f9a\telsewhere (cited only)', '0x5d41d05\t0x5d405b0\t0x5d411e0..0x5d41f9a\telsewhere (cited only)', '0x5e3b43a\t0x5d405b0\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5e3be93\t0x5d405b0\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5e3ca23\t0x5d405b0\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5e3e648\t0x5d405b0\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5e3ed20\t0x5d405b0\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5e3f4e6\t0x5d405b0\t0x5e3ab90..0x5e3fe9b\telsewhere (cited only)', '0x5fd1be9\t0x5d405b0\t0x5fd19a0..0x5fd1c56\telsewhere (cited only)', '0x5fe0b4a\t0x5d405b0\t0x5fe0760..0x5fe0fbc\telsewhere (cited only)', '0x5fe0d4b\t0x5d405b0\t0x5fe0760..0x5fe0fbc\telsewhere (cited only)', '0x5fe0ed1\t0x5d405b0\t0x5fe0760..0x5fe0fbc\telsewhere (cited only)', '0x5feb9cd\t0x5d405b0\t0x5feb760..0x5feba2e\telsewhere (cited only)', '0x5fef1e6\t0x5d405b0\t0x5fef080..0x5fef25f\telsewhere (cited only)', '0x5ff7e23\t0x5d405b0\t0x5ff7c90..0x5ff8256\telsewhere (cited only)', '0x5ff7fc4\t0x5d405b0\t0x5ff7c90..0x5ff8256\telsewhere (cited only)', '0x5ff814c\t0x5d405b0\t0x5ff7c90..0x5ff8256\telsewhere (cited only)', '0x6029e6b\t0x5d405b0\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '0x6029fff\t0x5d405b0\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '0x602a19a\t0x5d405b0\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '0x605e664\t0x5d405b0\t0x605e340..0x605e7fc\telsewhere (cited only)', '0x606152c\t0x5d405b0\t0x6061000..0x6061732\telsewhere (cited only)', '0x6062dc4\t0x5d405b0\t0x6062a80..0x6062f5c\telsewhere (cited only)', '0x6066976\t0x5d405b0\t0x60667e0..0x60669ed\telsewhere (cited only)', '0x60688cf\t0x5d405b0\t0x6068740..0x6068946\telsewhere (cited only)', '0x6074f93\t0x5d405b0\t0x6073060..0x6075ae2\telsewhere (cited only)', '0x608a584\t0x5d405b0\t0x6089b50..0x6091e5c\telsewhere (cited only)', '0x608aa76\t0x5d405b0\t0x6089b50..0x6091e5c\telsewhere (cited only)', '0x608b23d\t0x5d405b0\t0x6089b50..0x6091e5c\telsewhere (cited only)', '0x608ec56\t0x5d405b0\t0x6089b50..0x6091e5c\telsewhere (cited only)', '0x6090e68\t0x5d405b0\t0x6089b50..0x6091e5c\telsewhere (cited only)', '0x60938df\t0x5d405b0\t0x6093780..0x6093958\telsewhere (cited only)', '0x60aba7e\t0x5d405b0\t0x60aa2b0..0x60b1d78\telsewhere (cited only)', '0x60b096c\t0x5d405b0\t0x60aa2b0..0x60b1d78\telsewhere (cited only)', '0x60df139\t0x5d405b0\t0x60dec10..0x60e1e20\telsewhere (cited only)', '0x60e1369\t0x5d405b0\t0x60dec10..0x60e1e20\telsewhere (cited only)', '0x615c7ec\t0x5d405b0\t0x615c2c0..0x615c9f2\telsewhere (cited only)', '0x61945a6\t0x5d405b0\t0x6193d80..0x61948ad\telsewhere (cited only)', '0x61f7251\t0x5d405b0\t0x61f70f0..0x61f72ca\telsewhere (cited only)', '0x61f79e1\t0x5d405b0\t0x61f7880..0x61f7a5a\telsewhere (cited only)', '0x61fbd1e\t0x5d405b0\t0x61fb9e0..0x61fbfdf\telsewhere (cited only)', '0x62070c2\t0x5d405b0\t0x6206ef0..0x620769f\telsewhere (cited only)', '0x620726b\t0x5d405b0\t0x6206ef0..0x620769f\telsewhere (cited only)', '0x620740b\t0x5d405b0\t0x6206ef0..0x620769f\telsewhere (cited only)', '0x6207575\t0x5d405b0\t0x6206ef0..0x620769f\telsewhere (cited only)', '0x6029d59\t0x60261f0\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '0x6029f15\t0x60261f0\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '0x602a09d\t0x60261f0\t0x6029d10..0x602a25d\tin initializer 0x6029d10', '-\t0x6025e50\t-\tno direct E8 callers binary-wide', '-\t0x6026100\t-\tno direct E8 callers binary-wide', '-\t0x6026ba0\t-\tno direct E8 callers binary-wide', '-\t0x6026ad0\t-\tno direct E8 callers binary-wide', '-\t0x6025820\t-\tno direct E8 callers binary-wide', '-\t0x6025850\t-\tno direct E8 callers binary-wide', '-\t0x6025880\t-\tno direct E8 callers binary-wide', '-\t0x60258b0\t-\tno direct E8 callers binary-wide', '-\t0x6025b40\t-\tno direct E8 callers binary-wide', '-\t0x6025eb0\t-\tno direct E8 callers binary-wide', '-\t0x6029d10\t-\tno direct E8 callers binary-wide']

def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

EXPECTED_LITERALS_EXACT = ['address\tbytes\tmeaning', '0x4476c8\ttime_elapse_only_sleep\toption key for map 0x6505960', '0x4331d7\tmock_sleep\toption key for map 0x6505920', '0x44657e\tsupports_direct_io\toption key for map 0x65058e0 (lead)', '0x430e89\tfalse\tbool getter literal (shared)', '0x43f883\ttrue\tbool getter literal (shared)']

def literals_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_LITERALS_EXACT else 'literals.tsv'

EXPECTED_MAPS_EXACT = ['map\tkey\tkey_literal\tinsert_site\tkey_lea_site\tgetter\tsetter\tgetter_manager\tsetter_manager', '0x6505960\ttime_elapse_only_sleep\t0x4476c8\t0x6029e6b\t0x6029d11\t0x6025e50\t0x6026ba0\t0x6025850\t0x6025820', '0x6505920\tmock_sleep\t0x4331d7\t0x6029fff\t0x6029f0b\t0x6026100\t0x6026ad0\t0x60258b0\t0x6025880', '0x65058e0\tsupports_direct_io\t0x44657e\t0x602a19a\t0x602a093\t-\t-\t-\t-']

def maps_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MAPS_EXACT else 'maps.tsv'

def main() -> None:
    _exact_dir = Path(__file__).resolve().parent
    if frames_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if callers_exact_mismatch(open(_exact_dir / 'callers.tsv').read().splitlines()):
        raise AssertionError('callers.tsv exact mismatch')
    if literals_exact_mismatch(open(_exact_dir / 'literals.tsv').read().splitlines()):
        raise AssertionError('literals.tsv exact mismatch')
    if maps_exact_mismatch(open(_exact_dir / 'maps.tsv').read().splitlines()):
        raise AssertionError('maps.tsv exact mismatch')
    data = BIN.read_bytes()
    secs = C.sections(data)
    relocs = C.rela_dyn(data)

    # 1. artifact digest
    check("artifact digest", sha256_file(BIN) == DIGEST, DIGEST[:16])

    # 2. MANIFEST.sha256
    manifest = (HERE / "MANIFEST.sha256").read_text().splitlines()
    ok = True
    for line in manifest:
        digest, name = line.split(None, 1)
        if sha256_file(HERE / name) != digest:
            ok = False
            print(f"FAIL: manifest mismatch {name}")
    check("manifest", ok, f"{len(manifest)} files")

    # 3. excerpt regeneration
    ok = True
    for start, end in E.EXCERPTS:
        want = E.disassemble(start, end)
        got = (HERE / f"fn-{start:x}.txt").read_text()
        if want != got:
            ok = False
            print(f"FAIL: excerpt fn-{start:x}.txt differs")
    check("excerpts regenerate", ok, f"{len(E.EXCERPTS)} files")

    # 4. FDEs
    from fde_extents import eh_frame_records
    _, frames = eh_frame_records(data)
    fdes = {(f["start"], f["end"]) for f in frames}
    ok = all((s, e) in fdes for s, e in C.PINNED_FDES)
    check("FDEs", ok, f"{len(C.PINNED_FDES)} pinned")

    # 5. raw-binary spot bytes
    def va_bytes(va, n):
        return C.read_va(data, secs, va, n)

    def e8_target(site):
        rel = struct.unpack_from("<i", va_bytes(site, 5), 1)[0]
        return site + 5 + rel

    def lea_target(site):
        rel = struct.unpack_from("<i", va_bytes(site, 7), 3)[0]
        return site + 7 + rel

    spot = [
        ("insert E8 0x6029e6b -> 0x5d405b0",
         e8_target(0x6029E6B) == 0x5D405B0),
        ("insert E8 0x6029fff -> 0x5d405b0",
         e8_target(0x6029FFF) == 0x5D405B0),
        ("insert E8 0x602a19a -> 0x5d405b0",
         e8_target(0x602A19A) == 0x5D405B0),
        ("key literal time_elapse_only_sleep",
         va_bytes(0x4476C8, 22) == b"time_elapse_only_sleep"),
        ("key literal mock_sleep",
         va_bytes(0x4331D7, 10) == b"mock_sleep"),
        ("key literal supports_direct_io",
         va_bytes(0x44657E, 18) == b"supports_direct_io"),
        ("init stub bytes + E9 -> initializer",
         va_bytes(0x602E4C0, 4) == bytes.fromhex("f30f1efa")
         and struct.unpack_from("<i", va_bytes(0x602E4C4, 5), 1)[0]
         + 0x602E4C9 == 0x6029D10),
        ("manager 0x6025820 op-0 lea -> typeinfo 0x64d1300",
         lea_target(0x6025840) == 0x64D1300),
        ("manager 0x6025850 op-0 lea -> typeinfo 0x64d1310",
         lea_target(0x6025870) == 0x64D1310),
        ("manager 0x6025880 op-0 lea -> typeinfo 0x64d1320",
         lea_target(0x60258A0) == 0x64D1320),
        ("manager 0x60258b0 op-0 lea -> typeinfo 0x64d1330",
         lea_target(0x60258D0) == 0x64D1330),
        ("bool parser 'true' immediate",
         va_bytes(0x61D14E5, 4) == b"true"),
        ("bool parser 'fals' immediate",
         va_bytes(0x61D14C7, 4) == b"fals"),
        ("bool parser 'e' immediate",
         va_bytes(0x61D14D1, 4) == bytes.fromhex("80780465")),
        ("bool parser '1' immediate",
         va_bytes(0x61D14A3, 2) == bytes.fromhex("3c31")),
        ("bool parser '0' immediate",
         va_bytes(0x61D14F8, 2) == bytes.fromhex("3c30")),
        ("getter 0x6025e50 reads +0x48",
         va_bytes(0x6025E65, 4) == bytes.fromhex("0fb64048")),
        ("getter 0x6026100 reads +0x49",
         va_bytes(0x6026115, 4) == bytes.fromhex("0fb65049")),
        ("setter 0x6026ba0 xchg into +0x48",
         va_bytes(0x6026BEB, 3) == bytes.fromhex("865548")),
        ("setter 0x6026ba0 mov into +0x49",
         va_bytes(0x6026BF2, 3) == bytes.fromhex("884549")),
        ("setter 0x6026ad0 mov into +0x49",
         va_bytes(0x6026B1D, 4) == bytes.fromhex("41884549")),
        ("sleep counter lock-add +0x38",
         va_bytes(0x6025B44, 5) == bytes.fromhex("f083473801")),
        ("sleep offset lock-add +0x40",
         va_bytes(0x6025B73, 5) == bytes.fromhex("f048014740")),
        ("sleep tests +0x49",
         va_bytes(0x6025B49, 4) == bytes.fromhex("807f4900")),
        ("get-current-time tests +0x48",
         va_bytes(0x6025EE9, 4) == bytes.fromhex("0fb64648")),
        ("get-current-time reads +0x30",
         va_bytes(0x6025EF1, 4) == bytes.fromhex("488b4630")),
        ("get-current-time magic divide by 1e6",
         va_bytes(0x6025F92, 10)
         == bytes.fromhex("48b8db34b6d782de1b43")),
        ("get-current-time offset read +0x40",
         va_bytes(0x6025F9C, 4) == bytes.fromhex("488b4d40")),
        ("get-current-time offset add to out slot",
         va_bytes(0x6025FAE, 4) == bytes.fromhex("49011424")),
        ("get-current-time skips add on error Status",
         va_bytes(0x6025F8C, 6) == bytes.fromhex("0f8571ffffff")),
    ]
    for name, ok in spot:
        check(name, ok)

    # 6. lea censuses
    leas = C.scan_lea_refs(data, list(C.EXPECTED_LEA_FULL)
                           + list(C.EXPECTED_LEA_IN_PACKET))
    for tgt, want in C.EXPECTED_LEA_FULL.items():
        check(f"lea census {tgt:#x}", leas[tgt] == want, str(leas[tgt]))
    for tgt, want in C.EXPECTED_LEA_IN_PACKET.items():
        check(f"lea in-packet {tgt:#x}",
              all(s in leas[tgt] for s in want), str(leas[tgt]))

    # 7. E8 censuses
    for tgt in C.EXPECTED_E8_NONE:
        got = C.scan_e8_callers(data, tgt)
        check(f"E8 none {tgt:#x}", got == [], str(got))
    for tgt, want in C.EXPECTED_E8_CALLERS.items():
        got = C.scan_e8_callers(data, tgt)
        check(f"E8 callers {tgt:#x}", got == want, str(got))
    for tgt, want in C.EXPECTED_E8_IN_PACKET.items():
        got = C.scan_e8_callers(data, tgt)
        check(f"E8 in-packet {tgt:#x}",
              all(s in got for s in want), str(got))

    # 8. E9 stub + .init_array rela
    jumps = C.scan_e9_jumps(data, C.INITIALIZER)
    check("E9 stub -> initializer", jumps == [C.INIT_STUB_JMP], str(jumps))
    init_rela = [a for (o, (_, _, a)) in
                 ((k, v) for k, v in relocs.items())
                 if 0x63F36C8 <= o < 0x63F36C8 + 0x540]
    check(".init_array installs stub", C.INIT_STUB in init_rela)

    # 9. vtable slots + manager typeinfos
    for slot, want in C.EXPECTED_VTABLE_SLOTS.items():
        got = C.vtable_slot(data, secs, relocs, C.EMULATED_VTABLE, slot)
        check(f"vtable slot {slot}", got == want, f"{got:#x}")
    for mgr, (ti, want_name) in C.MANAGER_TYPEINFOS.items():
        got = C.typeinfo_name(data, secs, relocs, ti)
        check(f"manager {mgr:#x} typeinfo", got == want_name)

    # 10. semantic-only records, full digest
    rec = json.loads((HERE / "records.json").read_text())
    blob = json.dumps(rec)
    check("records bound to full node #115 digest",
          rec.get("target", {}).get("sha256", "") == DIGEST)
    check("records have no mnemonic list",
          "mnemonic" not in blob and "opcode" not in blob)

    # 11. model tests
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q",
         str(ROOT / "tests" / "test_emulated_clock_options_115.py")],
        capture_output=True, text=True)
    check("model tests", r.returncode == 0,
          (r.stdout.strip().splitlines() or [""])[-1])

    failed = [c for c in CHECKS if not c[1]]
    print(f"{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
