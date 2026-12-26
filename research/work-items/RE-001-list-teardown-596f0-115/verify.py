#!/usr/bin/env python3
"""Packet checker for RE-001-list-teardown-596f0-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpts + caller site windows + frames.txt regenerate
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
     tests/test_list_teardown_596f0_115.py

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
PACKET = ROOT / "research/work-items/RE-001-list-teardown-596f0-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
EXCERPTS = {
    "main.txt": (0x5D596F0, 0x5D59777),
}
EXPECTED_SITES = {
    0x5D596F0: [(0x5d84879, "call"), (0x5d8496c, "call"),
                (0x5d88258, "call")],
}


EXPECTED_CALLERS_EXACT = ['site\tkind\tcaller_fde', '0x5d84879\tcall\t0x5d8479c..0x5d85475', '0x5d8496c\tcall\t0x5d8479c..0x5d85475', '0x5d88258\tcall\t0x5d878f0..0x5d887b0']


def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

EXPECTED_RECORDS_EXACT = {'artifact_digest': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'artifact_provenance': 'provenance/artifacts.json entry artifacts/node/115/hl-node', 'assumptions': ['Field labels (holder offsets, node size, next offset) describe observed pointer arithmetic only, not confirmed source-level types.', 'Sized-delete sizes are the second argument observed at each PLT call site.', 'The begin == holder+0x30 comparison is recorded as an observed branch condition; calling that address inline storage is an inference, not a pinned fact.', 'The list is treated as a well-formed null-terminated chain; a cyclic or corrupt chain is not modelled.'], 'behavior': 'List teardown followed by a buffer clear: drain the linked list at holder+0x10 (nodes are 0x18 bytes, next pointer at +0x00, next loaded before each sized delete of 0x18 through the _ZdlPvm PLT at 0x63f0d80), then memset the buffer at holder+0x00 with size [holder+0x08] * 8, zero holder+0x10 and holder+0x18, and return plainly when the reloaded begin equals holder+0x30, otherwise tail-jump to the sized-delete PLT freeing (begin, [holder+0x08] * 8). Writes nothing else to the holder, never frees the holder itself, never clears holder+0x00 or holder+0x08, performs no canary check.', 'buffer_phase': {'begin': '+0x00', 'clear_size': '[holder+0x08] * 8', 'count': '+0x08', 'exit_condition': 'reloaded begin == holder+0x30 returns plainly, otherwise tail-jump sized delete', 'free_size': '[holder+0x08] * 8', 'memset': '(begin, 0, [holder+0x08] * 8) via the memset PLT at 0x63f0a90', 'zeroed_slots': ['+0x10', '+0x18']}, 'consumers': {'caller_fdes': 2, 'direct_calls': 3, 'note': 'Reached only by code, never by data. See callers.tsv for the site list.', 'relocations': 0, 'stored_qwords': 0, 'tail_jumps': 0}, 'frame': {'end': '0x5d59777', 'exits': [{'condition': 'reloaded begin equals holder+0x30', 'kind': 'return', 'target': None}, {'condition': 'reloaded begin differs from holder+0x30', 'kind': 'tail_jump', 'target': 'sized-delete PLT 0x63f0d80'}], 'pushes': ['rbp', 'rbx'], 'size_bytes': 135, 'stack_reserve': 8, 'start': '0x5d596f0'}, 'holder': {'begin': '+0x00', 'buffer_count': '+0x08', 'inline_candidate': '+0x30', 'list_head': '+0x10', 'zeroed_slot': '+0x18'}, 'list_phase': {'delete_size': '0x18', 'head': '+0x10', 'next_loaded': 'before each delete call', 'next_offset': '+0x00', 'node_size': '0x18'}, 'task_id': 'RE-001'}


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
        for name in list(EXCERPTS) + ["caller_sites.txt", "frames.txt"]:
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
                total += 1
    print(f"excerpt lines verified byte-for-byte: {total}")
    # 5. FDE lines present in fresh readelf output; every site window
    # holds its call to the routine
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line not in frames:
            fail(f"FDE line missing from readelf output: {line}")
    site_text = (PACKET / "caller_sites.txt").read_text()
    for va, _kind in EXPECTED_SITES[0x5D596F0]:
        if f"{va:x}:" not in site_text or "5d596f0" not in site_text:
            fail(f"caller_sites.txt missing window for 0x{va:x}")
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
                if int(f[-1], 16) == 0x5D596F0:
                    fail("RELATIVE relocation targets the routine")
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
    if records["consumers"]["direct_calls"] != 3:
        fail("records.json consumer count mismatch")
    # 8. model spot checks + test functions
    spec = importlib.util.spec_from_file_location(
        "list_teardown_596f0_115",
        ROOT / "tools/list_teardown_596f0_115.py")
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    ops = model.list_teardown(
        {"nodes": 2, "count": 3, "buffer_inline": False})
    if ops[:2] != [("free_node", 0x18), ("free_node", 0x18)]:
        fail(f"model spot check failed at list phase: {ops}")
    if ops[2] != ("memset_buffer", 24):
        fail(f"model spot check failed at memset: {ops}")
    if ops[-1] != ("free_buffer", 24):
        fail(f"model spot check failed at exit: {ops[-1]}")
    inline = model.list_teardown(
        {"nodes": 1, "count": 2, "buffer_inline": True})
    if any(op[0] == "free_buffer" for op in inline):
        fail(f"model spot check failed at inline exit: {inline}")
    spec_t = importlib.util.spec_from_file_location(
        "test_list_teardown_596f0_115",
        ROOT / "tests/test_list_teardown_596f0_115.py")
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
