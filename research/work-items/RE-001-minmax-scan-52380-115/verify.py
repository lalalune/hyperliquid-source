#!/usr/bin/env python3
"""Packet checker for RE-001-minmax-scan-52380-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpts + frames.txt regenerate byte-for-byte via export_excerpts.py
  4. every excerpt line's bytes match the raw binary
     (file offset = virtual address - 0x1000 in the executable LOAD segment)
  5. every frames.txt FDE line is present in fresh readelf output
  6. census: executable-LOAD E8/E9 scan gives exactly the recorded sites
     for the routine; relocation addends are exactly the
     relocations.txt records (none here)
  7. records.json is semantic-only (no per-instruction list)
  8. model spot checks plus every test_* function in
     tests/test_minmax_scan_52380_115.py

Run from the repository root: python3 <packet>/verify.py
Prints ALL CHECKS PASSED or exits non-zero naming the failed check.
"""
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path.cwd()
PACKET = ROOT / "research/work-items/RE-001-minmax-scan-52380-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
EXCERPTS = {
    "main.txt": (0x5D52380, 0x5D525D0),
}
EXPECTED_SITES = {
    0x5D52380: [(0x5D6A436, "call"), (0x5D6A8DD, "call"),
                (0x5E63E12, "call")],
}
EXPECTED_RELOCS = {
    0x5D52380: [],
}


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


EXPECTED_RECORDS_EXACT = {'artifact': {'binary': 'work/hl-node-115.bin', 'provenance': 'provenance/artifacts.json', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'assumptions': ['the holder pointer in rsi is readable and writable for at least 0x1798 bytes; behaviour on a shorter holder is not pinned', "the flag bytes are written by other threads; this packet pins the routine's own control flow, not the timing of those writes", 'the lock-shaped callees 0x606ca40 and 0x60d52f0 behave as lock and unlock of the H+0x700 slot; their internals are not pinned here', 'the chain walk assumes a finite chain; cyclic input loops forever in the binary as in the model'], 'bounded_question': 'What does the routine at 0x5d52380 do to the holder it takes in rsi and the record it takes in rdi, and where is that routine used?', 'callers': {'direct_calls': 3, 'sites': [{'caller_fde': '0x5d69a00..0x5d6a6d9', 'kind': 'call', 'site': '0x5d6a436'}, {'caller_fde': '0x5d6a740..0x5d6ad0c', 'kind': 'call', 'site': '0x5d6a8dd'}, {'caller_fde': '0x5e62c50..0x5e65462', 'kind': 'call', 'site': '0x5e63e12'}], 'stored_references': 0, 'tail_jumps': 0, 'unique_caller_fdes': 3}, 'chain_walk': {'base': 'H+0x1748', 'head': '[H+0x1790]', 'no_visited_set': 'a cyclic chain would loop forever in the binary; the model reproduces the walk step for step', 'node_fields': {'down_link': '+0x18', 'kind': 'byte at +0x20', 'next_link': '+0x10', 'payload': '+0x28'}, 'rules': ['descend via +0x18 while kind <= 2', 'on kind > 2, step via +0x10 and resume', 'on null +0x18, back up to the node last stepped from via +0x10', 'end at a node that is not the sentinel with kind <= 3, building the temp with 0x5f22020(rsp, H+0x1748, 3, node+0x28)', 'throw out_of_range when backing up to the sentinel, when the end node kind > 3, or when the head is null'], 'sentinel': 'H+0x1788'}, 'emit': {'callee': '0x5f3c510', 'empty_case': '(0, 0)', 'first_argument': 'H+0x18c8', 'nonempty_case': '(mn, mx)'}, 'failure_paths': {'landing_pads': '0x5d525b8 and 0x5d525c4 save the exception in rbx and jump to shared cleanup at 0x5d52332 and 0x5d52352 (outside this FDE, not pinned)', 'out_of_range': 'via the __throw_out_of_range PLT entry at 0x5d525ae, reached through the canary-checked path at 0x5d52597', 'stack_canary': 'mismatch reaches the stack-failure handler at 0x5d525b3'}, 'list_scan': {'accumulators': {'mn': 'running minimum, starts at -1', 'mx': 'running maximum, starts at 0'}, 'empty_condition': 'first node is the list sentinel or the final running minimum is UINT64_MAX', 'first_node': '[sentinel+0x938]', 'next': '[node+0x938] until back to the sentinel', 'per_node': {'flag': 'byte at +0x3d; nonzero skips the node', 'value': 'unsigned max of qwords at +0x658 and +0x660; zero values skipped'}, 'sentinel': '[[H+0x68]+0x40]+0x110'}, 'lock': {'lock_call': '0x606ca40 on H+0x700', 'note': 'call-shape only; internals not pinned', 'unlock_call': '0x60d52f0 on H+0x700'}, 'main_routine': {'address': '0x5d52380', 'arguments': {'rdi': 'the record', 'rsi': 'the holder'}, 'fde_range': ['0x5d52380', '0x5d525d0'], 'returns': 'the record pointer (r12 on return)', 'size_bytes': 592}, 'model': 'tools/minmax_scan_52380_115.py', 'model_tests': 'tests/test_minmax_scan_52380_115.py', 'node': 115, 'not_claimed': ["the holder's source-level name or its owning class", 'what the emit callee 0x5f3c510 does inside H+0x18c8', 'what the temp builders 0x5f20a00 / 0x5f22020 and the assign callee 0x5d49b10 do beyond their call shapes and arguments', 'why the quotient is computed but not consumed in this routine', "the source-level meanings of the list nodes' +0x658 / +0x660 pair, the flag byte at +0x3d, and the chain nodes' kind byte"], 'quotient': {'constant': '0x28f5c28f5c28f5c3', 'consumed': False, 'consumed_note': 'no later step in the routine reads r8', 'formula': '((mn + 99) >> 2, multiply by constant, >> 64, >> 2)', 'ordinary_values': {'1': 1, '100': 1, '101': 2, '12345': 124}, 'wrap_corner': '2^64-99 <= mn <= 2^64-2 wraps mn+99 to 97 or less, quotient 0 and the chain walk is skipped'}, 'record_zeroing': {'dword_at_0': 0, 'qword_at_8': 0, 'unwritten': 'bytes +0x06..+0x07 are not written and not pinned', 'word_at_4': 0}, 'tail': {'assign': '0x5d49b10(record, rsp)', 'default_builder': '0x5f20a00(rsp, H+0x1748, 3)', 'found_builder': '0x5f22020(rsp, H+0x1748, 3, node+0x28)', 'return': 'single normal return at 0x5d52567 via the epilogue at 0x5d5254a', 'temp_free': 'delete[] on [rsp+0x08] when non-null'}, 'task': 'RE-001'}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['offset\ttype\taddend']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_CALLERS_EXACT = ['target\tsite\tkind\tcaller_fde', '0x5d52380\t0x5d6a436\tcall\t0x5d69a00..0x5d6a6d9', '0x5d52380\t0x5d6a8dd\tcall\t0x5d6a740..0x5d6ad0c', '0x5d52380\t0x5e63e12\tcall\t0x5e62c50..0x5e65462']

def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

def main():
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch((PACKET / 'relocations.txt').read_text().splitlines()):
        fail('relocations.txt exact mismatch')
    if callers_exact_mismatch((PACKET / 'callers.tsv').read_text().splitlines()):
        fail('callers.tsv exact mismatch')
    data = BIN.read_bytes()
    # 1. digest + provenance binding
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.loads((ROOT / "provenance/artifacts.json").read_text())
    digests = [f["sha256"] for f in prov["files"]]
    if DIGEST not in digests:
        fail("digest not present in provenance/artifacts.json")
    # 2. manifest
    manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    seen = {}
    for line in manifest:
        digest, name = line.split("  ")
        seen[name] = digest
    actual = {p.name for p in PACKET.iterdir() if p.name != "MANIFEST.sha256"}
    if set(seen) != actual:
        fail(f"manifest file set mismatch: {sorted(set(seen) ^ actual)}")
    for name, digest in seen.items():
        if hashlib.sha256((PACKET / name).read_bytes()).hexdigest() != digest:
            fail(f"manifest hash mismatch for {name}")
    # 3. excerpt + frames regeneration byte-for-byte
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(PACKET / "export_excerpts.py"), tmp],
                       check=True, cwd=ROOT, capture_output=True)
        for name in list(EXCERPTS) + ["frames.txt"]:
            if (Path(tmp) / name).read_bytes() != (PACKET / name).read_bytes():
                fail(f"regenerated {name} differs from packet copy")
    # 4. every excerpt line byte-for-byte vs raw binary, including
    # objdump continuation lines
    line_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\t")
    cont_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*$")
    total = 0
    for name, (start, end) in EXCERPTS.items():
        prev_va = prev_len = None
        for line in (PACKET / name).read_text().splitlines():
            m = line_re.match(line)
            if m:
                va = int(m.group(1), 16)
            else:
                m = cont_re.match(line)
                if not m:
                    continue
                va = int(m.group(1), 16)
                if prev_va is None or va != prev_len + prev_va:
                    fail(f"{name}: continuation line at 0x{va:x} "
                         f"does not follow previous bytes")
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            if not (start <= va < end):
                fail(f"{name}: line address 0x{va:x} outside range")
            if data[va - 0x1000: va - 0x1000 + len(raw)] != raw:
                fail(f"{name}: bytes mismatch at 0x{va:x}")
            prev_va, prev_len = va, len(raw)
            total += 1
    print(f"excerpt lines verified byte-for-byte: {total}")
    # 5. FDE lines present in fresh readelf output
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line not in frames:
            fail(f"FDE line missing from readelf output: {line}")
    # 6. census + relocations (fast E8/E9 position scan, objdump-confirmed)
    for target, expected in EXPECTED_SITES.items():
        cands = []
        for off, base, size in EXEC:
            seg = data[off:off + size]
            for op in (0xE8, 0xE9):
                i = seg.find(bytes([op]))
                while i != -1:
                    if i + 5 <= len(seg):
                        rel = struct.unpack_from("<i", seg, i + 1)[0]
                        if base + i + 5 + rel == target:
                            cands.append((base + i, op))
                    i = seg.find(bytes([op]), i + 1)
        confirmed = []
        for va, op in cands:
            out = subprocess.run(
                ["objdump", "-d", f"--start-address={va:#x}",
                 f"--stop-address={va + 6:#x}", str(BIN)],
                capture_output=True, text=True).stdout
            for line in out.splitlines():
                if (f"{va:x}:" in line and f"{target:x}" in line
                        and ("call" in line or "jmp" in line)):
                    confirmed.append((va, "call" if op == 0xE8 else "jmp"))
        if confirmed != expected:
            fail(f"census mismatch for {target:#x}: {confirmed} != {expected}")
        print(f"census for {target:#x}: {len(confirmed)} sites, as recorded")
    relocs = subprocess.run(["readelf", "-r", str(BIN)],
                            capture_output=True, text=True).stdout
    for target, expected in EXPECTED_RELOCS.items():
        hits = []
        for ln in relocs.splitlines():
            f = ln.split()
            if len(f) >= 4 and f[-1] == f"{target:x}":
                try:
                    hits.append((int(f[0], 16), int(f[-1], 16)))
                except ValueError:
                    pass
        if hits != expected:
            fail(f"relocation mismatch for {target:#x}: {hits} != {expected}")
        print(f"relocations for {target:#x}: {len(hits)}, as recorded")
    # 7. records.json is semantic-only
    records = json.loads((PACKET / "records.json").read_text())
    blob = json.dumps(records)
    for banned in ("mnemonic", "instruction", "opcode"):
        if banned in blob:
            fail(f"records.json contains banned token: {banned}")
    if records["main_routine"]["address"] != "0x5d52380":
        fail("records.json routine address mismatch")
    if records["callers"]["direct_calls"] != 3:
        fail("records.json caller count mismatch")
    # 8. model spot checks + every test_* function
    spec = importlib.util.spec_from_file_location(
        "minmax_model", ROOT / "tools/minmax_scan_52380_115.py")
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    assert model.quotient(1) == 1
    assert model.quotient(12345) == 124
    assert model.scan_list(
        {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
         "n1": {"next": "root", "a": 10, "b": 3, "flag": 0}}, "root") == (10, 10)
    assert model.walk_chain(
        {"h": {"kind": 3, "nxt": None, "down": None}}, "h", "s") == ("found", "h")
    spec = importlib.util.spec_from_file_location(
        "minmax_tests", ROOT / "tests/test_minmax_scan_52380_115.py")
    tests = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tests)
    names = [n for n in dir(tests) if n.startswith("test_")]
    for name in names:
        getattr(tests, name)()
    print(f"model tests passed: {len(names)}")
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
