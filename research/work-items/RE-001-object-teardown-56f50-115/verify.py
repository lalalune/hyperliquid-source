#!/usr/bin/env python3
"""Packet checker for RE-001-object-teardown-56f50-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpts + caller site windows + frames.txt regenerate
     byte-for-byte via export_excerpts.py
  4. every main.txt line's bytes match the raw binary
     (file offset = virtual address - 0x1000 in the executable LOAD segment)
  5. every frames.txt FDE line is present in fresh readelf output, and
     every caller_sites.txt window holds a call to the routine
  6. census: executable-LOAD E8/E9 scan gives exactly the recorded sites
     for the routine; relocation addends are exactly the
     relocations.txt records (none here); no stored qwords
  7. records.json is semantic-only (no per-instruction mnemonic list)
  8. model spot checks plus every test_* function in
     tests/test_object_teardown_56f50_115.py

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
PACKET = ROOT / "research/work-items/RE-001-object-teardown-56f50-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
EXCERPTS = {
    "main.txt": (0x5D56F50, 0x5D573E1),
}
EXPECTED_SITES = {
    0x5D56F50: [(0x5d5d1ca, "call"), (0x5d5d690, "call"),
                (0x5d5fe8d, "call"), (0x5d5ffab, "call"),
                (0x5d68cf5, "call"), (0x5d68ff1, "call"),
                (0x5d6ad47, "call"), (0x5d6b203, "call"),
                (0x5defda6, "call"), (0x5df0073, "call"),
                (0x5df3666, "call"), (0x5df3952, "call"),
                (0x5df650f, "call"), (0x5df67e1, "call"),
                (0x5e45b9b, "call"), (0x5e46e6a, "call"),
                (0x5e56f39, "call"), (0x5e570a7, "call"),
                (0x5e57149, "call"), (0x5e57209, "call"),
                (0x5e84693, "call"), (0x5e84823, "call"),
                (0x5e84a1d, "call"), (0x5e84a6a, "call"),
                (0x5e84cf3, "call"), (0x5e84cfd, "call"),
                (0x5edb89d, "call"), (0x5edc311, "call")],
}
EXPECTED_RELOCS = {
    0x5D56F50: [],
}


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


EXPECTED_RECORDS_EXACT = {'artifact_digest': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'artifact_provenance': 'provenance/artifacts.json entry artifacts/node/115/hl-node', 'assumptions': ['Field labels (+0x198 buffer, record array, string vectors) describe observed pointer arithmetic only, not confirmed source-level types.', 'Sized-delete sizes are the second argument observed at each PLT call site.'], 'behavior': "object member teardown: destroys the object's members in a fixed order, never frees the object itself, never reads a vtable slot, performs no canary check", 'consumers': {'caller_fdes': 26, 'direct_calls': 28, 'note': 'Reached only by code, never by data. See callers.tsv for the site list.', 'relocations': 0, 'stored_qwords': 0, 'tail_jumps': 0}, 'frame': {'exits': [{'condition': 'object +0x08 buffer begin non-null', 'kind': 'tail_jump', 'target': 'sized-delete PLT 0x63f0d80'}, {'condition': 'object +0x08 buffer begin null', 'kind': 'plain_return'}], 'pushes': ['r15', 'r14', 'r13', 'r12', 'rbp', 'rbx'], 'stack_reserve': 8}, 'observations': ['No direct or PLT call other than 0x5f3c850, 0x5d8d820, 0x5d35c30, 0x5d350c0 and the sized-delete PLT 0x63f0d80.', 'No indirect dispatch: no vtable slot is read anywhere in the routine.', 'Distinct from the neighbouring 0x5d573f0 member-tree teardown (covered by #2719): that routine unrolls a 9-level tree walk with self-recursion over 0x58-byte nodes; this routine walks a flat record array plus four independent member vectors and has no recursion.'], 'phases': [{'action': 'when non-null, call 0x5f3c850 with the pointer (call-shape only), then sized delete 0x10', 'field': '+0x1f0', 'order': 1}, {'action': 'zeroed when nonzero (flag clear, not a free)', 'field': '+0x148', 'order': 2}, {'action': 'reset-capable buffer: end +0x1a0 set to begin when different, then free (begin, +0x1a8 - begin) when begin non-null', 'field': '+0x198 buffer', 'order': 3}, {'action': 'loop over records with stride 0x218 (see record_fields)', 'field': '+0x130/+0x138 record array', 'order': 4}, {'action': 'free (begin, +0x140 - begin) when begin non-null; no end reset', 'field': '+0x130 buffer', 'order': 5}, {'action': 'zeroed when nonzero (flag clear, not a free)', 'field': '+0xc8', 'order': 6}, {'action': 'reset-capable buffer: end +0x120 set to begin when different, then free (begin, +0x128 - begin) when begin non-null', 'field': '+0x118 buffer', 'order': 7}, {'action': 'call 0x5d35c30 with object+0xb0 (call-shape only)', 'field': '+0xb0', 'order': 8}, {'action': 'free (begin, +0xa8 - begin) when begin non-null; no end reset', 'field': '+0x98 buffer', 'order': 9}, {'action': 'free (begin, +0x90 - begin) when begin non-null; no end reset', 'field': '+0x80 buffer', 'order': 10}, {'action': 'stride 0x28; per element dispose the +0x08 string (short-form address element +0x18); then free the buffer (begin, +0x78 - begin) when begin non-null', 'field': '+0x68/+0x70 string vector', 'order': 11}, {'action': 'free (begin, +0x60 - begin) when begin non-null; no end reset', 'field': '+0x50 buffer', 'order': 12}, {'action': 'stride 0x40; per element call 0x5d350c0 with the +0x38 pointer when non-null (call-shape only), then dispose the +0x08 string (short-form address element +0x18); then free the buffer (begin, +0x48 - begin) when begin non-null', 'field': '+0x38/+0x40 element loop', 'order': 13}, {'action': 'stride 0x40; per element dispose the +0x20 string (short-form address element +0x30) then the +0x00 string (short-form address element +0x10); then the buffer exit (free via tail jump, or plain return when null)', 'field': '+0x08/+0x10 element loop', 'order': 14}], 'record_fields': {'per_record': [{'action': 'when non-null, call 0x5d8d820 with the pointer (call-shape only), then sized delete 0x290', 'field': '+0x210'}, {'action': 'reverse walk: index count-1 down to 0, stride 0x30, dispose each string (short-form address element +0x10); count stored back each step, ending at 0; the array buffer itself is NOT freed by this routine', 'field': '+0x68 count + +0x1f0 string array'}, {'action': 'forward dispose pass, stride 0x30, same string rule; end +0x200 reset to begin when the vector is non-empty; buffer freed (begin, +0x208 - begin) when begin non-null', 'field': '+0x1f8/+0x200 string vector'}, {'action': 'a second loop over the same +0x1f8 range is present but unreachable: its entry test compares the reloaded begin against the same begin value, so it always jumps to the buffer free', 'field': 'dead_second_loop'}, {'action': 'zeroed when nonzero (flag clear, not a free)', 'field': '+0x00'}, {'action': 'reset-capable buffer: end +0x58 set to begin when different, then free (begin, +0x60 - begin) when begin non-null; the record pointer is advanced to the next record before this free', 'field': '+0x50 buffer'}], 'stride': '0x218'}, 'routine': '0x5d56f50', 'routine_range': '0x5d56f50..0x5d573e1', 'routine_size_bytes': 1169, 'string_rule': {'heap_form': 'sized delete (pointer, capacity + 1), capacity at string + 0x10', 'short_form': 'data pointer equals string address + 0x10; frees nothing'}, 'target': 'node #115', 'task_id': 'RE-001', 'unknowns': ['The semantic roles of the 0x5f3c850, 0x5d8d820, 0x5d35c30 and 0x5d350c0 callees are not pinned; they are recorded as call-shape only.', "The +0x1f0 string array's buffer ownership is not pinned: its strings are disposed here but its buffer is not freed here."]}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['none']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_CALLERS_EXACT = ['site\tkind\tcaller_fde_start\tcaller_fde_end', '0x5d5d1ca\tcall\t0x5d5d18a\t0x5d5d2c1', '0x5d5d690\tcall\t0x5d5d2d0\t0x5d5e1e0', '0x5d5fe8d\tcall\t0x5d5fe8a\t0x5d5feb2', '0x5d5ffab\tcall\t0x5d5fec0\t0x5d6008a', '0x5d68cf5\tcall\t0x5d68cea\t0x5d68dba', '0x5d68ff1\tcall\t0x5d68dc0\t0x5d6980a', '0x5d6ad47\tcall\t0x5d6ad0c\t0x5d6ad8a', '0x5d6b203\tcall\t0x5d6ad90\t0x5d6b4d5', '0x5defda6\tcall\t0x5defd82\t0x5defdfc', '0x5df0073\tcall\t0x5defe00\t0x5df03d6', '0x5df3666\tcall\t0x5df365a\t0x5df36d8', '0x5df3952\tcall\t0x5df36e0\t0x5df3b74', '0x5df650f\tcall\t0x5df64b6\t0x5df6530', '0x5df67e1\tcall\t0x5df6530\t0x5df6d1d', '0x5e45b9b\tcall\t0x5e45b64\t0x5e46100', '0x5e46e6a\tcall\t0x5e46100\t0x5e4968b', '0x5e56f39\tcall\t0x5e56f2e\t0x5e56f5e', '0x5e570a7\tcall\t0x5e56f60\t0x5e57146', '0x5e57149\tcall\t0x5e57146\t0x5e5716e', '0x5e57209\tcall\t0x5e57170\t0x5e57283', '0x5e84693\tcall\t0x5e8467a\t0x5e846c7', '0x5e84823\tcall\t0x5e846d0\t0x5e84a0d', '0x5e84a1d\tcall\t0x5e84a0e\t0x5e84a76', '0x5e84a6a\tcall\t0x5e84a0e\t0x5e84a76', '0x5e84cf3\tcall\t0x5e84a80\t0x5e8503f', '0x5e84cfd\tcall\t0x5e84a80\t0x5e8503f', '0x5edb89d\tcall\t0x5edb856\t0x5edbab9', '0x5edc311\tcall\t0x5edbac0\t0x5edc3b3']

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
    for va, _kind in EXPECTED_SITES[0x5D56F50]:
        if f"{va:x}:" not in site_text or "5d56f50" not in site_text:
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
    # 7. records.json is semantic-only
    records_text = (PACKET / "records.json").read_text()
    for banned in ("mnemonic", "instructions"):
        if banned in records_text:
            fail(f"records.json contains banned token: {banned}")
    records = json.loads(records_text)
    if records["artifact_digest"] != DIGEST:
        fail("records.json digest mismatch")
    if records["consumers"]["direct_calls"] != 28:
        fail("records.json consumer count mismatch")
    # 8. model spot checks + test functions
    spec = importlib.util.spec_from_file_location(
        "object_teardown_56f50_115",
        ROOT / "tools/object_teardown_56f50_115.py")
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    obj = {
        "ptr_1f0": "p", "flag_148": True,
        "buf_198": {"begin": True, "end_differs": True, "size": 0x40},
        "records": [{
            "elem_210": "e",
            "count_strings": [("a", None), ("b", 0x10)],
            "strvec": [("s", None)],
            "strvec_buf": {"begin": True, "size": 0x30},
            "flag_00": True,
            "buf_50": {"begin": True, "end_differs": False, "size": 0x20},
        }],
        "record_array": {"begin": True, "size": 0x218},
        "flag_c8": True,
        "buf_118": {"begin": True, "end_differs": True, "size": 0x10},
        "buf_98": {"begin": True, "size": 0x18},
        "buf_80": {"begin": True, "size": 0x18},
        "strvec_68": [("h", 0x08)],
        "buf_68": {"begin": True, "size": 0x28},
        "buf_50": {"begin": True, "size": 0x10},
        "elems_38": [("m", ("t", None))],
        "buf_38": {"begin": True, "size": 0x40},
        "elems_08": [(("u", None), ("v", 0x04))],
        "buf_08": {"begin": True, "size": 0x40},
    }
    ops = model.teardown(obj)
    kinds = [op[0] for op in ops]
    if kinds[0] != "member_call" or kinds[1] != "free":
        fail(f"model spot check failed at entry: {ops[:3]}")
    if ("member_call", "obj+0xb0", 0x5D35C30) not in ops:
        fail("model spot check failed: missing 0x5d35c30 member call")
    if ops[-1][0] != "tail_free_buffer":
        fail(f"model spot check failed at exit: {ops[-1]}")
    spec_t = importlib.util.spec_from_file_location(
        "test_object_teardown_56f50_115",
        ROOT / "tests/test_object_teardown_56f50_115.py")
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
