#!/usr/bin/env python3
"""Packet checker for RE-001-three-buffer-teardown-55870-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpt + frames.txt regenerate byte-for-byte via export_excerpts.py
  4. every excerpt instruction line's bytes match the raw binary
     (file offset = virtual address - 0x1000 in the executable LOAD segment)
  5. every frames.txt FDE line is present in fresh readelf output
  6. census: executable-LOAD E8/E9 scan gives exactly the recorded sites;
     relocation addends for the routine are exactly the relocations.txt
     records (none)
  7. records.json is semantic-only (no per-instruction mnemonic list)
  8. model spot checks plus every test_* function in
     tests/test_three_buffer_teardown_55870_115.py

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
PACKET = ROOT / "research/work-items/RE-001-three-buffer-teardown-55870-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
EXCERPTS = {
    "main.txt": (0x5D55870, 0x5D558E2),
}
EXPECTED_SITES = {
    0x5D55870: [(0x5D699F7, "call"), (0x5D72E90, "call"),
                (0x5D95297, "call"), (0x5DA867E, "call"),
                (0x5DD9B3C, "call"), (0x5DE7ED7, "call"),
                (0x5DECB2C, "call"), (0x5DED0BD, "call"),
                (0x5E663C4, "call"), (0x5E82CAA, "call"),
                (0x5E8A849, "call"), (0x5F94E35, "call"),
                (0x5F95221, "call"), (0x5F9523A, "call"),
                (0x5F95259, "call"), (0x5F95860, "call"),
                (0x5F987E3, "call"), (0x5F98CA1, "call"),
                (0x5F98D0F, "call"), (0x5F9FB39, "call"),
                (0x5FA4F35, "call"), (0x6087F2F, "call"),
                (0x6087FA2, "call"), (0x6087FC3, "call"),
                (0x60EB1F5, "call")],
}
EXPECTED_RELOCS = {
    0x5D55870: [],
}


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


EXPECTED_FRAMES_EXACT = ['00349a80 000000000000001c 00349a84 FDE cie=00000000 pc=0000000005d55870..0000000005d558e2', '00734188 0000000000000020 00003f5c FDE cie=00730230 pc=0000000005d69926..0000000005d699fe', '00734780 0000000000000020 00004554 FDE cie=00730230 pc=0000000005d72e50..0000000005d72ecf', '00735d58 0000000000000020 00005b2c FDE cie=00730230 pc=0000000005d9518e..0000000005d954aa', '00736938 0000000000000020 0000670c FDE cie=00730230 pc=0000000005da8658..0000000005da886d', '0073924c 000000000000004c 00009020 FDE cie=00730230 pc=0000000005dd9340..0000000005dd9b67', '007399e4 0000000000000020 000097b8 FDE cie=00730230 pc=0000000005de7ed0..0000000005de7f04', '00739da4 0000000000000040 00009b78 FDE cie=00730230 pc=0000000005decc70..0000000005dedffa', '00739de8 0000000000000020 00009bbc FDE cie=00730230 pc=0000000005deca70..0000000005decc65', '0073e900 0000000000000024 0000e6d4 FDE cie=00730230 pc=0000000005e6634e..0000000005e6669c', '0073f614 0000000000000020 0000f3e8 FDE cie=00730230 pc=0000000005e82b24..0000000005e82cb4', '0073fe58 0000000000000020 0000fc2c FDE cie=00730230 pc=0000000005e8a7ae..0000000005e8a882', '0074a7bc 0000000000000020 0001a590 FDE cie=00730230 pc=0000000005f94e1e..0000000005f94e93', '0074a824 0000000000000020 0001a5f8 FDE cie=00730230 pc=0000000005f9521e..0000000005f95276', '0074a848 000000000000004c 0001a61c FDE cie=00730230 pc=0000000005f95b80..0000000005f98c8d', '0074a898 0000000000000020 0001a66c FDE cie=00730230 pc=0000000005f957aa..0000000005f95b7e', '0074a8fc 0000000000000020 0001a6d0 FDE cie=00730230 pc=0000000005f98c8e..0000000005f98dcb', '0074acf4 0000000000000020 0001aac8 FDE cie=00730230 pc=0000000005f9fb36..0000000005f9fba4', '0074b29c 0000000000000020 0001b070 FDE cie=00730230 pc=0000000005fa4ede..0000000005fa4f80', '0075ce80 0000000000000050 0002cc54 FDE cie=00730230 pc=0000000006086e00..000000000608818d', '00761d48 0000000000000038 00031b1c FDE cie=00730230 pc=00000000060e8ab0..00000000060eb83d']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'callers': {'direct_call_sites': 25, 'distinct_caller_fdes': 20, 'multi_call_callers': [{'caller_fde': '0x5f9521e..0x5f95276', 'sites': 3}, {'caller_fde': '0x6086e00..0x608818d', 'sites': 3}, {'caller_fde': '0x5f98c8e..0x5f98dcb', 'sites': 2}], 'reachability': 'reached only by code, never by data', 'stored_references': 'none: 0 RELATIVE relocations for 0x5d55870, 0 stored qwords', 'tail_jump_sites': 0}, 'observations': ['The routine writes nothing back to the object: no field is cleared and no size is reset.', 'An empty but non-null buffer (end == begin) still reaches the sized delete, with size 0.', 'The three buffers are freed in the fixed order A, B, C regardless of their addresses or sizes.', "The +0x48 release is a tail jump, so the helper's return is the routine's return; the three buffer frees are direct calls.", 'The release helper 0x5d350c0 is pinned by call shape only here; its internal release contract (64-bit count at +0x08, destroy at zero) is established in the RE-001 derived-destructor packet for the same helper address.'], 'phases': [{'begin_field': '+0x1e0', 'buffer': 'A', 'end_field': '+0x1f0', 'order': 1, 'rule': 'if begin is null, skip; otherwise sized delete (begin, end - begin) via _ZdlPvm@plt'}, {'begin_field': '+0x1c8', 'buffer': 'B', 'end_field': '+0x1d8', 'order': 2, 'rule': 'if begin is null, skip; otherwise sized delete (begin, end - begin) via _ZdlPvm@plt'}, {'begin_field': '+0xc0', 'buffer': 'C', 'end_field': '+0xd0', 'order': 3, 'rule': 'if begin is null, skip; otherwise sized delete (begin, end - begin) via _ZdlPvm@plt'}, {'field': '+0x48', 'order': 4, 'rule': 'if the pointer is null, return; otherwise tail-jump to the shared release helper 0x5d350c0 with the pointer'}], 'routine': {'address': '0x5d55870', 'arguments': ['rdi: object pointer'], 'fde': '0x5d55870..0x5d558e2', 'frame': 'pushes rbx only; no stack canary, no landing pads', 'returns': 'nothing', 'size_bytes': 114}, 'target': 'node #115', 'task': 'RE-001', 'unknowns': ['What the three buffers contain; only their begin/end pairs are pinned, not their element types.', 'The class name owning the +0x48 / +0xc0 / +0x1c8 / +0x1e0 layout.', 'Why three callers (0x5f9521e, 0x6086e00, 0x5f98c8e) invoke the routine more than once; their bodies beyond the call sites are not pinned.']}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = []

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    if frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch((PACKET / 'relocations.txt').read_text().splitlines()):
        fail('relocations.txt exact mismatch')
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
    # 4. every excerpt instruction line byte-for-byte vs raw binary
    line_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\t")
    total = 0
    for name, (start, end) in EXCERPTS.items():
        for line in (PACKET / name).read_text().splitlines():
            m = line_re.match(line)
            if not m:
                continue
            va = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            if not (start <= va < end):
                fail(f"{name}: line address 0x{va:x} outside range")
            if data[va - 0x1000: va - 0x1000 + len(raw)] != raw:
                fail(f"{name}: bytes mismatch at 0x{va:x}")
            total += 1
    print(f"excerpt instruction lines verified byte-for-byte: {total}")
    # 5. FDE lines present in fresh readelf output
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line not in frames:
            fail(f"FDE line missing from readelf output: {line}")
    # 6. census
    found = {t: [] for t in EXPECTED_SITES}
    for off, base, size in EXEC:
        seg = data[off:off + size]
        for i in range(len(seg) - 5):
            op = seg[i]
            if op in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", seg, i + 1)[0]
                tgt = base + i + 5 + rel
                if tgt in found:
                    found[tgt].append((base + i, op))
    for target, sites in EXPECTED_SITES.items():
        confirmed = []
        for va, op in found[target]:
            out = subprocess.run(
                ["objdump", "-d", f"--start-address={va:#x}",
                 f"--stop-address={va + 6:#x}", str(BIN)],
                capture_output=True, text=True).stdout
            for line in out.splitlines():
                if (f"{va:x}:" in line and f"{target:x}" in line
                        and ((op == 0xE8 and "call" in line)
                             or (op == 0xE9 and "jmp" in line))):
                    confirmed.append((va, "call" if op == 0xE8 else "jmp"))
        if confirmed != sites:
            fail(f"census mismatch for 0x{target:x}: {confirmed}")
    relocs = subprocess.run(["readelf", "-r", str(BIN)],
                            capture_output=True, text=True).stdout
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        if line not in relocs:
            fail(f"relocation line missing from readelf output: {line}")
    stored = {t: [] for t in EXPECTED_RELOCS}
    for line in relocs.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "R_X86_64_RELATIVE":
            try:
                addend = int(parts[-1], 16)
            except ValueError:
                continue
            if addend in stored:
                stored[addend].append(int(parts[0], 16))
    if stored != EXPECTED_RELOCS:
        fail(f"relocation census mismatch: {stored}")
    # 7. records.json semantic-only
    records = json.loads((PACKET / "records.json").read_text())
    blob = json.dumps(records)
    for banned in ('"instructions"', '"mnemonic"', '"operands"'):
        if banned in blob:
            fail(f"records.json contains banned key {banned}")
    # 8. model spot checks + full test module
    spec = importlib.util.spec_from_file_location(
        "tb_model", ROOT / "tools/three_buffer_teardown_55870_115.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.teardown((10, 30), (None, 0), (50, 50), 0x48) == [
        ("sized_delete", "A", 10, 20),
        ("sized_delete", "C", 50, 0),
        ("release", 0x48),
    ], "spot check failed"
    tspec = importlib.util.spec_from_file_location(
        "tb_tests", ROOT / "tests/test_three_buffer_teardown_55870_115.py")
    tmod = importlib.util.module_from_spec(tspec)
    tspec.loader.exec_module(tmod)
    tests = [getattr(tmod, n) for n in dir(tmod) if n.startswith("test_")]
    for fn in tests:
        fn()
    print(f"model tests passed: {len(tests)}")
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
