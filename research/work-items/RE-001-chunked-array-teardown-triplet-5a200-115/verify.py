#!/usr/bin/env python3
"""Packet checker for RE-001-chunked-array-teardown-triplet-5a200-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpts + caller site windows + frames.txt regenerate
     byte-for-byte via export_excerpts.py
  4. every main_*.txt line's bytes match the raw binary
     (file offset = virtual address - 0x1000 in the executable LOAD segment)
  5. every frames.txt FDE line is present in fresh readelf output, and
     every site window holds its call to one of the routines
  6. census: executable-LOAD E8/E9 scan gives exactly the recorded sites
     for each routine; no RELATIVE relocation targets any routine;
     no stored qwords
  7. records.json is semantic-only (no per-instruction token list)
  8. model spot checks plus every test_* function in
     tests/test_chunked_array_teardown_triplet_5a200_115.py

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
PACKET = ROOT / "research/work-items/RE-001-chunked-array-teardown-triplet-5a200-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
EXCERPTS = {
    "main_5a200.txt": (0x5D5A200, 0x5D5A265),
    "main_5a270.txt": (0x5D5A270, 0x5D5A2D5),
    "main_5a2e0.txt": (0x5D5A2E0, 0x5D5A345),
}
EXPECTED_SITES = {
    0x5D5A200: [(0x5d84b8b, "call"), (0x5d87f13, "call"),
                (0x5d8865b, "call"), (0x6135281, "call"),
                (0x6135602, "call"), (0x6135f08, "call")],
    0x5D5A270: [(0x5d84b7f, "call"), (0x5d87f07, "call"),
                (0x5d8864f, "call")],
    0x5D5A2E0: [(0x5d84b73, "call"), (0x5d87efb, "call"),
                (0x5d88643, "call")],
}


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


EXPECTED_RECORDS_EXACT = {'task_id': 'RE-001', 'node': 115, 'artifact_digest': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'artifact_path': 'artifacts/node/115/hl-node', 'local_binary': 'work/hl-node-115.bin', 'claim': "Three chunked array teardown routines that free fixed-size chunk blocks from holder slots and then free the holder's inner object, called in a fixed sequence by shared owners.", 'routines': [{'address': '0x5d5a200', 'fde': '0x5d5a200..0x5d5a265', 'size_bytes': 101, 'chunk_size': 512, 'chunk_size_hex': '0x200', 'slot_cursor_field': 'holder+0x28', 'slot_bound_field': 'holder+0x48', 'loop_bound': 'cursor below [holder+0x48] + 8, unsigned, step 8', 'inner_field': 'holder+0x00', 'inner_count_field': 'holder+0x08', 'inner_free_size': '[holder+0x08] * 8', 'delete_plt': '0x63f0d80', 'registers_saved': ['r12', 'rbp', 'rbx'], 'stack_reserve': 0, 'canary': False, 'holder_freed': False, 'relation': 'instruction-identical to 0x5d5a2e0 modulo addresses and call displacements'}, {'address': '0x5d5a270', 'fde': '0x5d5a270..0x5d5a2d5', 'size_bytes': 101, 'chunk_size': 504, 'chunk_size_hex': '0x1f8', 'slot_cursor_field': 'holder+0x28', 'slot_bound_field': 'holder+0x48', 'loop_bound': 'cursor below [holder+0x48] + 8, unsigned, step 8', 'inner_field': 'holder+0x00', 'inner_count_field': 'holder+0x08', 'inner_free_size': '[holder+0x08] * 8', 'delete_plt': '0x63f0d80', 'registers_saved': ['r12', 'rbp', 'rbx'], 'stack_reserve': 0, 'canary': False, 'holder_freed': False, 'relation': 'differs from the other two only in chunk size 0x1f8 instead of 0x200'}, {'address': '0x5d5a2e0', 'fde': '0x5d5a2e0..0x5d5a345', 'size_bytes': 101, 'chunk_size': 512, 'chunk_size_hex': '0x200', 'slot_cursor_field': 'holder+0x28', 'slot_bound_field': 'holder+0x48', 'loop_bound': 'cursor below [holder+0x48] + 8, unsigned, step 8', 'inner_field': 'holder+0x00', 'inner_count_field': 'holder+0x08', 'inner_free_size': '[holder+0x08] * 8', 'delete_plt': '0x63f0d80', 'registers_saved': ['r12', 'rbp', 'rbx'], 'stack_reserve': 0, 'canary': False, 'holder_freed': False, 'relation': 'instruction-identical to 0x5d5a200 modulo addresses and call displacements'}], 'owner_sequence': {'description': 'Each shared owner calls the three routines in the fixed order 0x5d5a2e0, 0x5d5a270, 0x5d5a200, with rdi from three distinct rbx-relative holders.', 'sites': [{'owner_fde': '0x5d8479c..0x5d85475', 'calls': ['0x5d84b73', '0x5d84b7f', '0x5d84b8b'], 'holders': ['rbx+0xb20', 'rbx+0xad0', 'rbx+0xa68']}, {'owner_fde': '0x5d878f0..0x5d887b0', 'calls': ['0x5d87efb', '0x5d87f07', '0x5d87f13'], 'holders': ['rbx+0xb20', 'rbx+0xad0', 'rbx+0xa68']}, {'owner_fde': '0x5d878f0..0x5d887b0', 'calls': ['0x5d88643', '0x5d8864f', '0x5d8865b'], 'holders': ['rbx+0xb20', 'rbx+0xad0', 'rbx+0xa68']}]}, 'consumers': {'0x5d5a200': {'direct_calls': 6, 'tail_jumps': 0, 'caller_fdes': 4, 'stored_qwords': 0, 'relative_relocations': 0}, '0x5d5a270': {'direct_calls': 3, 'tail_jumps': 0, 'caller_fdes': 2, 'stored_qwords': 0, 'relative_relocations': 0}, '0x5d5a2e0': {'direct_calls': 3, 'tail_jumps': 0, 'caller_fdes': 2, 'stored_qwords': 0, 'relative_relocations': 0}, 'total_direct_calls': 12, 'reached_by': 'code only, never by data'}, 'shared_gates': {'null_inner': 'returns plainly with nothing freed, even though the chunk slots live on the holder', 'null_slot_pointer_test': 'none; every visited slot pointer is passed to the sized delete unconditionally', 'cursor_advance': 'before the delete call, so frees follow slot order', 'loop_skipped_exit': 'tail-jump inner free runs whenever the inner object is non-null, whether the loop ran or was skipped'}, 'unknowns': ['What the holder+0x08 count counts at the source level; only the byte size [holder+0x08] * 8 is pinned.', 'Why two instruction-identical routines exist for distinct holders; recorded as distinct routines with distinct caller sets, not merged.', 'The source-level type of the holders and of the chunk blocks; only sizes and offsets are pinned.', 'What any caller does with a holder before or after the call.']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['none', 'No R_X86_64_RELATIVE relocation in work/hl-node-115.bin targets 0x5d5a200, 0x5d5a270 or 0x5d5a2e0 (full readelf -r scan, re-run inside verify.py and census.py), and a full-file 8-byte scan finds 0 stored qwords equal to any of the three addresses.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_CALLERS_EXACT = ['site\troutine\tcaller_fde\trdi_source\tnote', '0x5d84b73\t0x5d5a2e0\t0x5d8479c..0x5d85475\tlea 0xb20(%rbx)\towner sequence, first', '0x5d84b7f\t0x5d5a270\t0x5d8479c..0x5d85475\tlea 0xad0(%rbx)\towner sequence, second', '0x5d84b8b\t0x5d5a200\t0x5d8479c..0x5d85475\tlea 0xa68(%rbx)\towner sequence, third', '0x5d87efb\t0x5d5a2e0\t0x5d878f0..0x5d887b0\tlea 0xb20(%rbx)\towner sequence, first', '0x5d87f07\t0x5d5a270\t0x5d878f0..0x5d887b0\tlea 0xad0(%rbx)\towner sequence, second', '0x5d87f13\t0x5d5a200\t0x5d878f0..0x5d887b0\tlea 0xa68(%rbx)\towner sequence, third', '0x5d88643\t0x5d5a2e0\t0x5d878f0..0x5d887b0\tlea 0xb20(%rbx)\towner sequence, first', '0x5d8864f\t0x5d5a270\t0x5d878f0..0x5d887b0\tlea 0xad0(%rbx)\towner sequence, second', '0x5d8865b\t0x5d5a200\t0x5d878f0..0x5d887b0\tlea 0xa68(%rbx)\towner sequence, third', '0x6135281\t0x5d5a200\t0x6135242..0x61356f3\tlea 0x1a8(%rbx)\tstandalone caller, not part of the owner sequence', '0x6135602\t0x5d5a200\t0x6135242..0x61356f3\tlea 0x78(%rbx)\tstandalone caller, not part of the owner sequence', '0x6135f08\t0x5d5a200\t0x6135f04..0x613602d\tlea 0x78(%rbx)\tstandalone caller, not part of the owner sequence']

def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    if callers_exact_mismatch(open(_exact_dir / 'callers.tsv').read().splitlines()):
        raise AssertionError('callers.tsv exact mismatch')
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
    # 3. excerpt + site windows + frames regeneration byte-for-byte
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(PACKET / "export_excerpts.py"), tmp],
                       check=True, cwd=ROOT, capture_output=True)
        for name in list(EXCERPTS) + ["caller_sites.txt", "frames.txt"]:
            if (Path(tmp) / name).read_bytes() != (PACKET / name).read_bytes():
                fail(f"regenerated {name} differs from packet copy")
    # 4. every main_*.txt line byte-for-byte vs raw binary, including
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
                if prev_va is not None and va != prev_va + prev_len:
                    fail(f"{name}: line at 0x{va:x} does not follow previous")
                raw = bytes.fromhex(m.group(2).replace(" ", ""))
                if not (start <= va < end):
                    fail(f"{name}: line address 0x{va:x} outside range")
                if data[va - 0x1000: va - 0x1000 + len(raw)] != raw:
                    fail(f"{name}: bytes mismatch at 0x{va:x}")
                prev_va, prev_len = va, len(raw)
                total += 1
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
    # 5. FDE lines present in fresh readelf output; every site window
    # holds its call to a routine; callers.tsv lists the same sites
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line not in frames:
            fail(f"FDE line missing from readelf output: {line}")
    site_text = (PACKET / "caller_sites.txt").read_text()
    for target, sites in EXPECTED_SITES.items():
        for va, _kind in sites:
            if f"{va:x}:" not in site_text or f"{target:x}" not in site_text:
                fail(f"caller_sites.txt missing window for 0x{va:x}")
    tsv = (PACKET / "callers.tsv").read_text()
    for sites in EXPECTED_SITES.values():
        for va, _kind in sites:
            if f"{va:#x}" not in tsv:
                fail(f"callers.tsv missing site 0x{va:x}")
    # 6. census + relocations + stored qwords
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
        if data.count(struct.pack("<Q", target)) != 0:
            fail("stored qword references found")
    relocs = subprocess.run(["readelf", "-r", str(BIN)],
                            capture_output=True, text=True).stdout
    for ln in relocs.splitlines():
        f = ln.split()
        if len(f) >= 3 and f[2] == "R_X86_64_RELATIVE":
            try:
                if int(f[-1], 16) in EXPECTED_SITES:
                    fail("RELATIVE relocation targets a routine")
            except ValueError:
                pass
    # 7. records.json is semantic-only
    records_text = (PACKET / "records.json").read_text()
    for banned in ("mnemonic", "instructions"):
        if banned in records_text:
            fail(f"records.json contains banned token: {banned}")
    records = json.loads(records_text)
    if records["artifact_digest"] != DIGEST:
        fail("records.json digest mismatch")
    if records["consumers"]["total_direct_calls"] != 12:
        fail("records.json consumer count mismatch")
    if records["consumers"]["0x5d5a200"]["direct_calls"] != 6:
        fail("records.json 5a200 consumer count mismatch")
    # 8. model spot checks + test functions
    spec = importlib.util.spec_from_file_location(
        "chunked_array_teardown_triplet_5a200_115",
        ROOT / "tools/chunked_array_teardown_triplet_5a200_115.py")
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    ops = model.chunked_array_teardown(
        {"inner_count": 2, "slots": ["a", "b"]}, 0x200)
    if ops != [("free_chunk", 0x200), ("free_chunk", 0x200),
               ("free_inner", 16)]:
        fail(f"model spot check failed: {ops}")
    if model.chunked_array_teardown(None, 0x1F8) != []:
        fail("model spot check failed at null inner")
    if model.chunked_array_teardown(
            {"inner_count": 0, "slots": []}, 0x1F8) != [("free_inner", 0)]:
        fail("model spot check failed at empty range")
    if model.visited_slot_count(0, 0) != 1:
        fail("model spot check failed at inclusive bound")
    spec_t = importlib.util.spec_from_file_location(
        "test_chunked_array_teardown_triplet_5a200_115",
        ROOT / "tests/test_chunked_array_teardown_triplet_5a200_115.py")
    tests = importlib.util.module_from_spec(spec_t)
    spec_t.loader.exec_module(tests)
    passed = 0
    for name in dir(tests):
        if name.startswith("test_"):
            getattr(tests, name)()
            passed += 1
    print(f"model tests passed: {passed}")
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
