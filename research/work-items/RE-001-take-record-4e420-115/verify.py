"""Checker for the RE-001-take-record-4e420-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-take-record-4e420-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the relocation record against a fresh readelf -r
run; census consistency (0 direct calls, 0 tail jumps, the
four .rela.dyn addend file offsets, 4 internal calls of the
first group plus the remaining internal calls, 1 landing-pad
stub, 0 internal indirect calls, 0 internal direct tail
jumps, the four RELATIVE slots, callers.tsv with no rows,
pointer_slots.tsv matching the records); the semantic
records; and the model tests. Prints ALL CHECKS PASSED on
success, else raises.
"""

import ast
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x5D4E420, 0x5D4E59C),
    ("helper.txt", 0x5D49B10, 0x5D49B79),
]

EXPECTED_CALLS = []
EXPECTED_TAIL_JUMPS = []
EXPECTED_QWORDS = ["0x1049f8", "0x109000", "0x109e70", "0x10afe0"]
EXPECTED_SLOTS = ["0x64c9788", "0x64cb500", "0x64cb9e0", "0x64cbfe0"]
EXPECTED_INTERNAL_CALLS = ["0x5d4e44e", "0x5d4e47c", "0x5d4e4ba",
                           "0x5d4e4c9", "0x5d4e4e8", "0x5d4e4f5",
                           "0x5d4e4fd", "0x5d4e563", "0x5d4e56e",
                           "0x5d4e581", "0x5d4e58b"]
EXPECTED_INTERNAL_TAIL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_LANDING_PAD_STUBS = ["0x5d4e597"]
EXPECTED_POINTER_SLOTS = {
    "0x64c9788": ("0x5e46100", "0x5d4a770", "0x5d4e420", "0x5d548a0", "0x5d48da0"),
    "0x64cb500": ("0x5e46100", "0x5d4a770", "0x5d4e420", "0x5d548a0", "0x5d48da0"),
    "0x64cb9e0": ("0x5e46100", "0x5d4a770", "0x5d4e420", "0x5d548a0", "0x5d48da0"),
    "0x64cbfe0": ("0x5e46100", "0x5d4a770", "0x5d4e420", "0x5d548a0", "0x5d48da0"),
}
EXPECTED_RELA_OFFSETS = {
    "0x64c9788": "0x1049e8",
    "0x64cb500": "0x108ff0",
    "0x64cb9e0": "0x109e60",
    "0x64cbfe0": "0x10afd0",
}

SPOT_BYTES = {
    0x5D4E44E: "e8ede53100",
    0x5D4E47C: "e89f524600",
    0x5D4E563: "e808114800",
    0x5D4E4FD: "e8ee6d3800",
    0x5D49B10: "4839f7",
}

LINE_RE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t(.*))?$")


def fail(message):
    raise AssertionError(message)


def check_digest():
    actual = hashlib.sha256(BINARY.read_bytes()).hexdigest()
    if actual != DIGEST:
        fail("digest mismatch: %s" % actual)
    provenance = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    entries = [f for f in provenance["files"]
               if f["path"] == "artifacts/node/115/hl-node"]
    if not entries or entries[0]["sha256"] != DIGEST:
        fail("provenance entry mismatch")


def check_manifest():
    lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    if not lines:
        fail("empty manifest")
    seen = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        seen.add(name)
        actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if actual != digest:
            fail("manifest mismatch for %s" % name)
    expected = {"README.md", "records.json", "main.txt", "helper.txt",
                "frames.txt", "relocations.txt", "callers.tsv",
                "pointer_slots.tsv",
                "export_excerpts.py", "census.py", "verify.py"}
    if seen != expected:
        fail("manifest file set mismatch: %s" % sorted(seen))


def parse_excerpt(text):
    """Return [(address, bytes)] with split lines accumulated."""
    instructions = []
    for line in text.splitlines():
        match = LINE_RE.match(line)
        if not match:
            continue
        address = int(match.group(1), 16)
        raw = bytes.fromhex(match.group(2).strip())
        mnemonic = (match.group(3) or "").strip()
        if not mnemonic and instructions and address == instructions[-1][0] + len(instructions[-1][1]):
            instructions[-1] = (instructions[-1][0], instructions[-1][1] + raw)
        else:
            instructions.append((address, raw))
    return instructions


def check_excerpts():
    data = BINARY.read_bytes()
    for name, start, stop in WINDOWS:
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        stored = (PACKET / name).read_text()
        if text != stored:
            fail("excerpt mismatch for %s" % name)
        instructions = parse_excerpt(stored)
        if not instructions or instructions[0][0] != start:
            fail("excerpt %s does not start at %#x" % (name, start))
        for address, raw in instructions:
            if data[address - 0x1000:address - 0x1000 + len(raw)] != raw:
                fail("raw byte mismatch at %#x in %s" % (address, name))
        if instructions[-1][0] + len(instructions[-1][1]) != stop:
            fail("excerpt %s does not end at %#x" % (name, stop))


def check_spots():
    data = BINARY.read_bytes()
    for address, hex_bytes in SPOT_BYTES.items():
        raw = bytes.fromhex(hex_bytes)
        if data[address - 0x1000:address - 0x1000 + len(raw)] != raw:
            fail("spot raw byte mismatch at %#x" % address)
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % address,
             "--stop-address=%#x" % (address + 0x10),
             "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        instructions = parse_excerpt(text)
        if not instructions or instructions[0][1] != raw:
            fail("spot objdump byte mismatch at %#x" % address)


def check_frames():
    text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        match = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if not match:
            fail("frames.txt line without pc range: %s" % line)
        if ("pc=" + match.group(1) + ".." + match.group(2)) not in text:
            fail("frame range missing: %s" % match.group(0))


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    fresh = [line for line in text.splitlines()
             if "5d4e420" in line and "RELATIVE" in line]
    stored = (PACKET / "relocations.txt").read_text().splitlines()
    if fresh != stored:
        fail("relocations.txt mismatch: %s vs %s" % (stored, fresh))
    if len(stored) != 4:
        fail("relocations.txt must hold 4 lines, got %d" % len(stored))


def census_value(out, label):
    match = re.search(label + r": (\[.*\])", out)
    if not match:
        fail("census label missing: %s" % label)
    return ast.literal_eval(match.group(1))


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if census_value(out, r"routine 0x5d4e420: direct calls") != EXPECTED_CALLS:
        fail("census calls mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4e420: tail jumps") != EXPECTED_TAIL_JUMPS:
        fail("census jumps mismatch: %s" % out)
    if sorted(census_value(out, r"routine 0x5d4e420: stored qwords \(file offsets\)")) != sorted(EXPECTED_QWORDS):
        fail("census stored qwords mismatch: %s" % out)
    if sorted(census_value(out, r"routine 0x5d4e420: RELATIVE slots")) != sorted(EXPECTED_SLOTS):
        fail("census RELATIVE slots mismatch: %s" % out)
    if sorted(census_value(out, r"routine 0x5d4e420: internal direct calls")) != sorted(EXPECTED_INTERNAL_CALLS):
        fail("census internal calls mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4e420: internal indirect calls") != EXPECTED_INTERNAL_INDIRECT_CALLS:
        fail("census internal indirect calls mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4e420: internal direct tail jumps") != EXPECTED_INTERNAL_TAIL_JUMPS:
        fail("census internal tail jumps mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4e420: landing-pad-stub tail jumps") != EXPECTED_LANDING_PAD_STUBS:
        fail("census landing-pad stubs mismatch: %s" % out)
    callers = (PACKET / "callers.tsv").read_text().splitlines()
    if len(callers) != 1:
        fail("callers.tsv must hold only its header, got %d lines" % len(callers))
    rows = (PACKET / "pointer_slots.tsv").read_text().splitlines()[1:]
    if len(rows) != 4:
        fail("pointer_slots.tsv must hold 4 rows, got %d" % len(rows))
    for row in rows:
        fields = row.split("\t")
        slot = fields[0]
        if tuple(fields[1:6]) != EXPECTED_POINTER_SLOTS[slot]:
            fail("pointer slot neighbours mismatch for %s" % slot)
        if fields[6] != EXPECTED_RELA_OFFSETS[slot]:
            fail("rela entry offset mismatch for %s" % slot)
        if fields[7] not in EXPECTED_QWORDS:
            fail("stored qword offset mismatch for %s" % slot)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["routine"]["address"] != "0x5d4e420":
        fail("records routine address mismatch")
    if records["census"]["relative_slots"] != EXPECTED_SLOTS:
        fail("records census slots mismatch")
    if records["task_id"] != "RE-001":
        fail("records task id mismatch")
    text = json.dumps(records)
    if "endbr64" in text or "mov " in text:
        fail("records.json must not carry per-instruction detail")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_take_record_4e420_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "ALL MODEL TESTS PASSED" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_FRAMES_EXACT = ['00348984 0000000000000010 00348988 FDE cie=00000000 pc=0000000005d49b10..0000000005d49b79', '007327ec 000000000000003c 000025c0 FDE cie=00730230 pc=0000000005d4e420..0000000005d4e59c']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'arguments': {'rdi': 'out record; zeroed on entry, then filled by the take or the report path, and returned', 'rsi': 'source object; its +0x650 slot is taken or reported on, its +0x658 field address is the acquire/release argument'}, 'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'bounded_question': "What does the 380-byte routine at 0x5d4e420 do with its out record and source object, and what happens to the source's +0x650 slot on each path?", 'census': {'conclusion': 'the routine is reached only through pointers (the four RELATIVE slots), never by a direct call or tail jump in the executable segment', 'direct_calls_to_routine': [], 'rela_entry_file_offsets': ['0x1049e8', '0x108ff0', '0x109e60', '0x10afd0'], 'relative_slot_neighbours': {'minus_16': '0x5e46100', 'minus_8': '0x5d4a770', 'note': 'all four slots sit at the same position in four parallel pointer tables: identical neighbours, read as RELATIVE addends', 'plus_16': '0x5d48da0', 'plus_8': '0x5d548a0', 'slot': '0x5d4e420'}, 'relative_slots': ['0x64c9788', '0x64cb500', '0x64cb9e0', '0x64cbfe0'], 'stored_qword_addend_file_offsets': ['0x1049f8', '0x109000', '0x109e70', '0x10afe0'], 'tail_jumps_to_routine': []}, 'model': 'tools/take_record_4e420_115.py', 'model_tests': 'tests/test_take_record_4e420_115.py', 'move_assign_helper': {'address': '0x5d49b10', 'fde_range': ['0x5d49b10', '0x5d49b79'], 'semantics': "if dest is src, return at once; otherwise copy the six bytes (value plus flags) zeroing the source bytes, transfer the +0x08 pointer zeroing the source's, and delete the destination's old +0x08 pointer with delete[] when non-null"}, 'node': 115, 'not_claimed': ['what the fill callee 0x61b3720, destroy callee 0x61b18d0, acquire callee 0x606ca40, release callee 0x60d52f0 or report callee 0x61cf670 compute; only their argument lists and call order are pinned', 'what the report callee writes into the temp record; the out record on the report path holds exactly that record after the helper runs', 'what the source object, the slot object, or the out record denote beyond the field offsets above', 'behaviour on dangling or null pointers other than the pinned slot-null branch (the model raises on null inputs, stated openly)', "the landing-pad cleanup semantics beyond the stub's two transfers", 'caller semantics beyond the pointer-table census: no direct call site exists to describe'], 'out_record_layout': {'+0x00': '32-bit value', '+0x04': '16-bit flags field', '+0x08': 'pointer field'}, 'own_transfers': {'bytes_after_fde_range': 'none claimed; the FDE range ends at 0x5d4e59c', 'internal_direct_calls': ['0x5d4e44e', '0x5d4e47c', '0x5d4e4ba', '0x5d4e4c9', '0x5d4e4e8', '0x5d4e4f5', '0x5d4e4fd', '0x5d4e563', '0x5d4e56e', '0x5d4e581', '0x5d4e58b'], 'internal_direct_tail_jumps': [], 'internal_indirect_calls': [], 'landing_pad_stub_note': "the stub at 0x5d4e590..0x5d4e59b moves the incoming value to rbp and jumps to the cleanup block at 0x5d4e3ea, which belongs to the neighbouring routine's range; cleanup semantics are not claimed", 'landing_pad_stub_tail_jumps': ['0x5d4e597']}, 'phases_in_order': [{'acquire_argument': 'source +0x658 field address', 'acquire_call_site': '0x5d4e44e', 'acquire_callee': '0x606ca40', 'name': 'acquire', 'phase': 1}, {'name': 'out init', 'note': 'a pre-filled out pointer is dropped here with no delete call', 'phase': 2, 'writes': [{'field': 'out +0x00', 'value': 0, 'width_bytes': 4}, {'field': 'out +0x04', 'value': 0, 'width_bytes': 2}, {'field': 'out +0x08', 'value': 0, 'width_bytes': 8}]}, {'branch': 'source +0x650 pointer null or non-null', 'name': 'slot test', 'phase': 3}, {'delete_size': 56, 'destroy_call_site': '0x5d4e4e8', 'destroy_callee': '0x61b18d0', 'fill_call_site': '0x5d4e47c', 'fill_callee': '0x61b3720', 'name': 'take path', 'note': 'both delete[] checks on this path are dead: the out init zeroed the old pointer and the manual move zeroed the temp pointer slot before each check', 'phase': 4, 'slot_clear': 'source +0x650 set to 0 after re-read', 'temp_after_move': 'fully zeroed'}, {'message': 'No trace file to close', 'message_length': 22, 'message_pointer': '0x43c424', 'move_assign_call_site': '0x5d4e56e', 'move_assign_callee': '0x5d49b10', 'name': 'report path', 'note': 'the temp-pointer delete[] check after the helper is dead: the helper zeroed the temp pointer; source +0x650 is untouched and no destroy or delete runs', 'path_pointer_note': 'the byte at 0x4376fd is NUL; the path string begins at 0x4376fe', 'path_pointer_stored': '0x4376fd', 'path_string': '/home/ubuntu/hl/code_Mainnet/z_vendor/futures-channel/src/oneshot.rs', 'phase': 4, 'report_arguments': ['stack temp record', 5, 0, 'stack block', 'stack block + 0x10', 0], 'report_call_site': '0x5d4e563', 'report_callee': '0x61cf670'}, {'name': 'release and return', 'phase': 5, 'release_argument': 'source +0x658 field address', 'release_call_site': '0x5d4e4fd', 'release_callee': '0x60d52f0', 'returns': 'the out record pointer'}], 'routine': {'address': '0x5d4e420', 'fde_range': ['0x5d4e420', '0x5d4e59c'], 'name': 'take-record', 'size_bytes': 380}, 'task_id': 'RE-001'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

def main():
    _exact_packet_check()
    check_digest()
    check_manifest()
    check_excerpts()
    check_spots()
    check_frames()
    check_relocations()
    check_census()
    check_records()
    check_model_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
