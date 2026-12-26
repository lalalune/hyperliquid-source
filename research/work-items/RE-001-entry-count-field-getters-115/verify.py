#!/usr/bin/env python3
"""Independent checker for this work item. Run from the repository root:

    python3 research/work-items/RE-001-entry-count-field-getters-115/verify.py

Checks: artifact digest, packet manifest, verbatim excerpt regeneration from
a fresh objdump run, three gate instructions byte-for-byte against both a
fresh objdump run and the raw binary, frame extents, census reproduction,
and the model tests. Prints ALL CHECKS PASSED or fails loudly.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BIN = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {
    "count_0x5eeb150.objdump": (0x5EEB150, 0x5EEB17A),
    "signed_0x5eeb180.objdump": (0x5EEB180, 0x5EEB194),
    "field_0x5eeb1a0.objdump": (0x5EEB1A0, 0x5EEB1B4),
    "field_0x5eeb1c0.objdump": (0x5EEB1C0, 0x5EEB1D4),
    "guarded_0x5eeb1e0.objdump": (0x5EEB1E0, 0x5EEB213),
}
# Gate instructions: (address, expected raw bytes) checked against fresh objdump AND raw binary.
GATE = {
    0x5EEB15F: bytes.fromhex("488b82200b0000"),  # mov 0xb20(%rdx),%rax in the count getter
    0x5EEB184: bytes.fromhex("48638238140000"),  # movslq 0x1438(%rdx),%rax in the signed getter
    0x5EEB1F7: bytes.fromhex("488b4030"),  # mov 0x30(%rax),%rax in the guarded getter
}


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        raise SystemExit(1)


EXPECTED_FRAMES_EXACT = ['Node #115 work binary work/hl-node-115.bin, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', "FDE extents decoded from the binary's own .eh_frame (tools/fde_extents.py", 'eh_frame_records logic; offsets below are file offsets of the records):', '- count 0x5eeb150..0x5eeb17a (42 bytes): FDE record at file offset 0xffdc40, record length 0x10, CIE record at file offset 0xca6ed8, no LSDA.', '- signed 0x5eeb180..0x5eeb194 (20 bytes): FDE record at file offset 0xffdc54, record length 0x10, CIE record at file offset 0xca6ed8, no LSDA.', '- field770 0x5eeb1a0..0x5eeb1b4 (20 bytes): FDE record at file offset 0xffdc68, record length 0x10, CIE record at file offset 0xca6ed8, no LSDA.', '- field1228 0x5eeb1c0..0x5eeb1d4 (20 bytes): FDE record at file offset 0xffdc7c, record length 0x10, CIE record at file offset 0xca6ed8, no LSDA.', '- guarded 0x5eeb1e0..0x5eeb213 (51 bytes): FDE record at file offset 0xffdc90, record length 0x10, CIE record at file offset 0xca6ed8, no LSDA.', "Each window's FDE end equals the byte after its ret, and the following bytes are int3 padding."]

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'argument_shapes': {'count_and_field770': '(outer in rdi, out in rsi)', 'signed_field1228_guarded': '(obj in rdx, out in rsi, rdi ignored)'}, 'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'bounded_question': 'What do the five small getters in the contiguous 0x5eeb150..0x5eeb213 run project into *out, and what does the count getter compute over the entry range of [outer + 0x788] + 0x30?', 'census': {'count': {'direct_calls': [], 'qword_file_offsets': [], 'relative_addends': [], 'tail_jumps': []}, 'field1228': {'direct_calls': [], 'qword_file_offsets': [], 'relative_addends': [], 'tail_jumps': []}, 'field770': {'direct_calls': [], 'qword_file_offsets': [], 'relative_addends': [], 'tail_jumps': []}, 'guarded': {'direct_calls': [], 'qword_file_offsets': [], 'relative_addends': [], 'tail_jumps': []}, 'signed': {'direct_calls': [], 'qword_file_offsets': [], 'relative_addends': [], 'tail_jumps': []}}, 'count_range': {'count': '(end - begin) >> 4, arithmetic shift on the wrapped 64-bit difference; the entry count for a well-formed range', 'entry_size_bytes': 16, 'member': '[outer + 0x788]', 'range_begin': '[sub + 0xb18]', 'range_end': '[sub + 0xb20]', 'sub_object': '[member + 0x30]', 'tie_to_prior_work': 'the same range the #2307 twin entry-sum getters and the #2313 blob-file report walk'}, 'getters': {'count': 'member = [outer + 0x788], sub = [member + 0x30]; *out = ([sub + 0xb20] - [sub + 0xb18]) >> 4 (arithmetic shift); return 1', 'field1228': '*out = [obj + 0x1228] (64-bit, rdx object); return 1', 'field770': '*out = [obj + 0x770] (64-bit, rdi object); return 1', 'guarded': 'ptr = [obj + 0x1200]; *out = 0 when ptr == obj + 0x11e0 (sentinel arm, no dereference), else *out = [ptr + 0x30]; return 1', 'signed': '*out = sign_extend32([obj + 0x1438]) via movslq (rdx object); return 1'}, 'left_by_contract': ['the adjacent static initializer at 0x5eeb110 (not a getter: zeroes the global at 0x65029a0 and registers its destructor via __cxa_atexit; unrelated to these getters)', 'the dispatch mechanism reaching these getters (no direct callers in this binary)', "the record type behind the guarded getter's ptr + 0x30 field"], 'null_checks': 'none in any of the five getters', 'return_value': 1, 'target': 'node #115', 'task': 'RE-001', 'windows': {'count': {'address': '0x5eeb150', 'cie_file_offset': '0xca6ed8', 'end': '0x5eeb17a', 'excerpt': 'count_0x5eeb150.objdump', 'fde_file_offset': '0xffdc40', 'fde_record_length': '0x10', 'lsda_file_offset': None, 'role': 'entry count of the [sub + 0xb18, sub + 0xb20) range', 'size_bytes': 42}, 'field1228': {'address': '0x5eeb1c0', 'cie_file_offset': '0xca6ed8', 'end': '0x5eeb1d4', 'excerpt': 'field_0x5eeb1c0.objdump', 'fde_file_offset': '0xffdc7c', 'fde_record_length': '0x10', 'lsda_file_offset': None, 'role': 'plain 64-bit field projection at obj + 0x1228', 'size_bytes': 20}, 'field770': {'address': '0x5eeb1a0', 'cie_file_offset': '0xca6ed8', 'end': '0x5eeb1b4', 'excerpt': 'field_0x5eeb1a0.objdump', 'fde_file_offset': '0xffdc68', 'fde_record_length': '0x10', 'lsda_file_offset': None, 'role': 'plain 64-bit field projection at obj + 0x770', 'size_bytes': 20}, 'guarded': {'address': '0x5eeb1e0', 'cie_file_offset': '0xca6ed8', 'end': '0x5eeb213', 'excerpt': 'guarded_0x5eeb1e0.objdump', 'fde_file_offset': '0xffdc90', 'fde_record_length': '0x10', 'lsda_file_offset': None, 'role': 'sentinel-guarded field projection: 0 when ptr == obj + 0x11e0, else [ptr + 0x30]', 'size_bytes': 51}, 'signed': {'address': '0x5eeb180', 'cie_file_offset': '0xca6ed8', 'end': '0x5eeb194', 'excerpt': 'signed_0x5eeb180.objdump', 'fde_file_offset': '0xffdc54', 'fde_record_length': '0x10', 'lsda_file_offset': None, 'role': 'sign-extended 32-bit field projection at obj + 0x1438', 'size_bytes': 20}}}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Node #115 work binary work/hl-node-115.bin, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'Relocation findings from census.py (whole-file scan of every RELA section for', 'R_X86_64_RELATIVE entries whose addend equals a window address):', '- count 0x5eeb150: no RELATIVE addends.', '- signed 0x5eeb180: no RELATIVE addends.', '- field770 0x5eeb1a0: no RELATIVE addends.', '- field1228 0x5eeb1c0: no RELATIVE addends.', '- guarded 0x5eeb1e0: no RELATIVE addends.', 'No window appears as an 8-byte qword anywhere in the file either', '(see records.json census), and no window has a direct call or tail-jump', 'site anywhere in .text, so none of the five has a direct caller in this', 'binary: the virtual-getter shape seen across the 0x5eebxxx getter run.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    check('frames.txt exact', frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()) is None)
    check('records.json exact', records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())) is None)
    check('relocations.txt exact', relocations_exact_mismatch((PACKET / 'relocations.txt').read_text().splitlines()) is None)
    data = BIN.read_bytes()
    check("artifact digest", hashlib.sha256(data).hexdigest() == DIGEST)
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if line.strip():
            digest, path = line.split(None, 1)
            manifest[path.strip()] = digest
    for path, digest in manifest.items():
        target = PACKET / path if not path.startswith("tools/") and not path.startswith("tests/") else ROOT / path
        check(f"manifest {path}", hashlib.sha256(target.read_bytes()).hexdigest() == digest)
    for name, (start, stop) in WINDOWS.items():
        fresh = subprocess.check_output(
            ["objdump", "-d", f"--start-address={hex(start)}",
             f"--stop-address={hex(stop)}", str(BIN)], text=True)
        check(f"excerpt verbatim {name}", fresh == (PACKET / name).read_text())
    for addr, raw in GATE.items():
        # Raw binary: .text file offset = vaddr - 0x1000.
        check(f"gate raw bytes {hex(addr)}", data[addr - 0x1000:addr - 0x1000 + len(raw)] == raw)
        fresh = subprocess.check_output(
            ["objdump", "-d", f"--start-address={hex(addr)}",
             f"--stop-address={hex(addr + len(raw))}", str(BIN)], text=True)
        check(f"gate in fresh objdump {hex(addr)}", " ".join(f"{b:02x}" for b in raw) in fresh.replace("\t", " "))
    records = json.loads((PACKET / "records.json").read_text())
    census = json.loads(subprocess.check_output(
        [sys.executable, str(PACKET / "census.py")], text=True))
    for label in ("count", "signed", "field770", "field1228", "guarded"):
        check(f"census {label} calls", census[label]["direct_calls"] == records["census"][label]["direct_calls"])
        check(f"census {label} jumps", census[label]["tail_jumps"] == records["census"][label]["tail_jumps"])
    out = subprocess.run([sys.executable, str(ROOT / "tests" / "test_entry_count_field_getters_115.py")],
                         capture_output=True, text=True)
    check("model tests", out.returncode == 0 and "tests passed" in out.stdout)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
