#!/usr/bin/env python3
"""Packet checker for RE-001-composite-teardown-5a350-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpts + call-site windows + frames.txt regenerate
     byte-for-byte via export_excerpts.py
  4. every main.txt line's bytes match the raw binary
     (file offset = virtual address - 0x1000 in the executable LOAD segment)
  5. every frames.txt FDE line is present in fresh readelf output, and
     every site window holds its call to the routine
  6. census: executable-LOAD E8/E9 scan gives exactly the recorded sites
     for the routine; no RELATIVE relocation targets the routine;
     no stored qwords
  7. records.json is semantic-only (no per-instruction token list)
  8. model spot checks plus every test_* function in
     tests/test_composite_teardown_5a350_115.py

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
PACKET = ROOT / "research/work-items/RE-001-composite-teardown-5a350-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
EXCERPTS = {
    "main.txt": (0x5D5A350, 0x5D5A6AA),
}
SITE_FILES = {
    0x5D84A13: "site-5d84a13.txt",
    0x5D87D02: "site-5d87d02.txt",
    0x5D8844A: "site-5d8844a.txt",
}
EXPECTED_SITES = {
    0x5D5A350: [(0x5d84a13, "call"), (0x5d87d02, "call"),
                (0x5d8844a, "call")],
}


EXPECTED_CALLERS_EXACT = ['site\tkind\tcaller_fde', '0x5d84a13\tcall\t0x5d8479c..0x5d85475', '0x5d87d02\tcall\t0x5d878f0..0x5d887b0', '0x5d8844a\tcall\t0x5d878f0..0x5d887b0']


def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

EXPECTED_RECORDS_EXACT = {'assumptions': ["Record ranges are 0x40-strided, as the routine's address arithmetic requires; a range whose length is not a multiple of 0x40 would walk past its end.", 'Chunk pointers stored in the pointer array are non-null; the routine loads each chunk pointer and reads its records with no null check.', 'The end slot at holder +0x48 holds the address of the last chunk pointer: phase 1 stops before it and phase 4 includes it, so both loops land exactly on the array.', 'The deque reading of the holder layout is an inference from the field offsets and the phase structure, not a symbol in the binary.'], 'callees': [{'role': 'sized delete for list nodes, record buffers, chunk blocks and the pointer-array tail', 'target': '0x63f0d80'}, {'role': 'memset for the record buffer phase', 'target': '0x63f0a90'}], 'chunk_shape': {'records_per_chunk': 8, 'size_bytes': 512}, 'consumers': {'direct_calls': 3, 'reached_only_by_code': True, 'relative_relocations': 0, 'sites': [{'argument': 'rdi = lea 0x1278(%rbx)', 'caller_fde': '0x5d8479c..0x5d85475', 'kind': 'call', 'site': '0x5d84a13'}, {'argument': 'rdi = lea 0x1278(%rbx)', 'caller_fde': '0x5d878f0..0x5d887b0', 'kind': 'call', 'site': '0x5d87d02'}, {'argument': 'rdi = lea 0x1278(%rbx)', 'caller_fde': '0x5d878f0..0x5d887b0', 'kind': 'call', 'site': '0x5d8844a'}], 'stored_qwords': 0, 'tail_jumps': 0}, 'deque_inference': "The holder layout matches a std::deque: chunk-pointer map at +0x00 with its slot count at +0x08, a start iterator (current +0x10, first +0x18, last +0x20, chunk pointer +0x28) and a finish iterator (current +0x30, first +0x38, last +0x40, chunk pointer +0x48), with 0x200-byte buffers holding eight 0x40-byte records. The value type's name is not in the binary.", 'holder_layout': {'finish_cur_30': "finish iterator's current pointer: end of the single-chunk combined range and of the last chunk's live range", 'finish_first_38': "finish iterator's first pointer: start of the last chunk's live range", 'finish_node_48': "finish iterator's chunk pointer: address of the last chunk pointer in the array", 'map_00': 'pointer to the chunk-pointer array; null takes the plain return in phase 4', 'map_count_08': 'slot count of the chunk-pointer array; the tail-delete size is count times 8', 'start_cur_10': "start iterator's current pointer: start of the first chunk's live range and of the single-chunk combined range", 'start_last_20': "start iterator's last pointer: end of the first chunk's live range", 'start_node_28': "start iterator's chunk pointer: address of the first chunk pointer in the array", 'unread_18': 'holder +0x18 is never read here; role not claimed', 'unread_40': 'holder +0x40 is never read here; role not claimed'}, 'neighbour_relation': 'At two of the three call sites the routine is called just after the string-list teardown 0x5d5a720 pinned in #2740 and the chunked copy 0x5d5a6b0 (the #2735 triplet shape, not re-pinned here); at the third site the chunked copy call precedes it. All three sites pass the same member (lea 0x1278(%rbx)) of the owning object. This packet pins a different routine: a chunked-container teardown, not a string list or a copy.', 'phases_in_order': [{'action': 'For each chunk pointer in [holder+0x28 + 8, holder+0x48), tear down the eight 0x40-byte records of the pointed-to 0x200-byte chunk in order; runs only when holder+0x28 + 8 < holder+0x48', 'phase': 1}, {'action': "Tear down the first chunk's live records in [holder+0x10, holder+0x20), stepping 0x40; runs only when holder+0x28 != holder+0x48", 'phase': 2}, {'action': "Tear down the last chunk's live records in [holder+0x38, holder+0x30), stepping 0x40, when holder+0x28 != holder+0x48; when holder+0x28 == holder+0x48, phases 1 and 2 are skipped and this phase instead walks records from holder+0x10 while not equal to holder+0x30, stepping 0x40", 'phase': 3}, {'action': 'If holder+0x00 is null, return plainly; otherwise free every 0x200-byte chunk pointed to by [holder+0x28, holder+0x48 + 8) with a sized delete of exactly 0x200, then tail-jump to a sized delete of (holder+0x00, holder+0x08 * 8)', 'phase': 4}], 'record_shape': {'buffer_begin': '+0x08', 'buffer_phase_always_runs': True, 'count': '+0x10', 'inline_storage': 'record + 0x38', 'list_head': '+0x18', 'node_next': '+0x00', 'node_size_bytes': 24, 'size_bytes': 64, 'unread_field': '+0x00', 'zeroed_fields': ['+0x20', '+0x18']}, 'record_teardown': "Drain the 0x18-byte plain-node list at +0x18 (next pointer at node +0x00 loaded before each sized delete of exactly 0x18 via PLT 0x63f0d80); memset the buffer at +0x08 to zero over count * 8 bytes (count at +0x10) via PLT 0x63f0a90; zero +0x20 and +0x18; then free the buffer with a sized delete of (begin, count * 8) unless begin equals the record's own inline storage at record + 0x38.", 'routine': {'address': '0x5d5a350', 'binary': 'work/hl-node-115.bin', 'binary_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'fde': '0x5d5a350..0x5d5a6aa', 'prologue': 'pushes r15, r14, r13, r12, rbp and rbx, reserves 0x38 bytes of stack, no canary check', 'provenance': 'provenance/artifacts.json', 'returns': 'void', 'size_bytes': 858}, 'unknowns': ['Roles of holder fields +0x18 and +0x40, which the routine never reads, are not claimed.', "The value type's name is not in the binary; the deque reading is an inference from layout and phase structure.", 'The owning functions behind caller FDEs 0x5d8479c..0x5d85475 and 0x5d878f0..0x5d887b0 are recorded as unknown, not pinned.', 'Record bytes at +0x00 are never read here, so no role is claimed for them.']}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def main():
    if callers_exact_mismatch((PACKET / 'callers.tsv').read_text().splitlines()):
        fail('callers.tsv exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')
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
        for name in (list(EXCERPTS) + list(SITE_FILES.values())
                     + ["frames.txt"]):
            if (Path(tmp) / name).read_bytes() != (PACKET / name).read_bytes():
                fail(f"regenerated {name} differs from packet copy")
    # 4. every main.txt line byte-for-byte vs raw binary, including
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
    print(f"excerpt lines verified byte-for-byte: {total}")
    # 5. FDE lines present in fresh readelf output; every site window
    # holds its call to the routine; callers.tsv lists the same sites
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line not in frames:
            fail(f"FDE line missing from readelf output: {line}")
    for target, sites in EXPECTED_SITES.items():
        for va, _kind in sites:
            site_text = (PACKET / SITE_FILES[va]).read_text()
            if f"{va:x}:" not in site_text or f"{target:x}" not in site_text:
                fail(f"{SITE_FILES[va]} missing window for 0x{va:x}")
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
                    fail("RELATIVE relocation targets the routine")
            except ValueError:
                pass
    # 7. records.json is semantic-only
    records_text = (PACKET / "records.json").read_text()
    for banned in ("mnemonic", "instructions"):
        if banned in records_text:
            fail(f"records.json contains banned token: {banned}")
    records = json.loads(records_text)
    if records["routine"]["binary_sha256"] != DIGEST:
        fail("records.json digest mismatch")
    if records["consumers"]["direct_calls"] != 3:
        fail("records.json consumer count mismatch")
    if len(records["consumers"]["sites"]) != 3:
        fail("records.json site list mismatch")
    # 8. model spot checks + test functions
    sys.path.insert(0, str(ROOT))
    from tools.composite_teardown_5a350_115 import (
        PLT_DELETE, Holder, Record, destruct)
    empty_chunk = [Record() for _ in range(8)]
    empty = destruct(Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB000,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB000, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000], chunks={0x9000: list(empty_chunk)},
        records={}))
    if empty != [("free_chunk", PLT_DELETE, 0x9000, 0x200),
                 ("free_chunk_array_tail", PLT_DELETE, 0x8000, 8)]:
        fail("model spot check failed: empty container")
    single = destruct(Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB040, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000], chunks={0x9000: list(empty_chunk)},
        records={0xB000: Record(nodes=["n"], buf_begin=0xC000,
                                buf_count=1)}))
    if [t[0] for t in single] != ["free_node", "memset", "zero", "zero",
                                  "free_buffer", "free_chunk",
                                  "free_chunk_array_tail"]:
        fail("model spot check failed: single-chunk combined range")
    if single[0] != ("free_node", PLT_DELETE, 0x18, "n"):
        fail("model spot check failed: node order")
    null_map = destruct(Holder(
        chunk_ptr=None, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB040, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000], chunks={0x9000: list(empty_chunk)},
        records={0xB000: Record()}))
    if null_map[-1] != ("return",):
        fail("model spot check failed: null map pointer")
    if any(t[0] == "free_chunk" for t in null_map):
        fail("model spot check failed: null map freed a chunk")
    spec_t = importlib.util.spec_from_file_location(
        "test_composite_teardown_5a350_115",
        ROOT / "tests/test_composite_teardown_5a350_115.py")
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
