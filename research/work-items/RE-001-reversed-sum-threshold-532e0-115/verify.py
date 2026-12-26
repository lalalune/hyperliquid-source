#!/usr/bin/env python3
"""Verify the RE-001 flag-gated range reverse and sum threshold
0x5d532e0 packet.

Checks, in order:
 1. Target binary digest matches provenance/artifacts.json.
 2. MANIFEST.sha256 entries match the packet files.
 3. main.txt regenerates byte-for-byte from a fresh objdump run.
 4. Every excerpt instruction's bytes match the raw binary at
    the file offset (virtual address minus 0x1000).
 5. The routine and caller FDE ranges are present in readelf output.
 6. The census is reproduced: exactly 1 direct call and 0 tail
    jumps with the exact site list from callers.tsv.
 7. No stored qword / relocation for the routine address.
 8. records.json holds semantic records only (no per-instruction
    mnemonic list).
 9. The global pair slots sit in a BSS tail of their LOAD segment
    (file-backed bytes end before them, memsz covers them).
10. Model spot checks (reverse, flag clearing, sum, threshold,
    null-pair path, consumer branch).
"""
import importlib.util
import json
import re
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parents[2]
BIN = ROOT / "work/hl-node-115.bin"
MAIN_START, MAIN_END = 0x5D532E0, 0x5D5346F
GLOBAL_BEGIN, GLOBAL_END = 0x6500780, 0x6500788


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


EXPECTED_MANIFEST_FILES = ['README.md', 'records.json', 'main.txt', 'frames.txt', 'relocations.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'verify.py']


def manifest_mismatch(names):
    names = list(names)
    ok = len(names) == len(set(names)) and set(names) == set(EXPECTED_MANIFEST_FILES)
    return None if ok else 'MANIFEST.sha256'

EXPECTED_RECORDS = {'algorithm': {'count': 'the compare uses the element count (end - begin) >> 4, not the byte length', 'flag_set': 'a nonzero flag byte at holder + 0x10 reverses the range in place (16-byte element swaps front-to-back until the cursors cross) and the flag byte is cleared to zero before the sum runs; empty and single-element ranges reverse to themselves but the flag is still cleared', 'null_pair': 'a null range pointer substitutes the global pair at 0x6500780 (begin) and 0x6500788 (end) and ignores the flag byte entirely; those slots sit in a BSS tail, so they start as zero, which is the empty-range false answer', 'reverse_dead_block': 'the post-sum reversal block (loop at 0x5d533b8, flag cleared at 0x5d533dd) is statically unreachable: every path reaching the sum has either cleared the flag already (entry-flag path) or has a null range pointer (globals path), so its flag test always takes the compare branch; it is recorded as an observation, not as semantics', 'small_path': 'ranges of at most two elements take the scalar tail path; longer ranges take a SIMD pair loop plus a one- or two-element tail; both paths sum exactly the second qwords of all elements', 'sum': 'the decision sums only the second qword (offset +0x08) of each 16-byte element, with 64-bit wrapping arithmetic', 'threshold': 'a sum of at most 0x7fff answers false immediately; otherwise the sum is shifted right by 8 and the answer is (sum >> 8) >= element count'}, 'census': {'main': {'direct_calls': 1, 'distinct_caller_fdes': 1, 'relative_relocations': 0, 'stored_qwords': 0, 'tail_jumps': 0}}, 'consumers': {'call_site': 'single call at 0x5d61e1d in FDE 0x5d60fa0..0x5d623e0; the caller passes its own register rdi (ignored by the routine) and the holder pointer in rsi (a stack slot at rbp-0x250 in the caller, whose first field points at the range)', 'false_branch': 'a zero result falls through to the range-walk append path at 0x5d61e2a', 'true_branch': 'a nonzero result jumps to the 0x60-byte allocation path at 0x5d61f51'}, 'global_pair': {'begin_slot': '0x6500780', 'end_slot': '0x6500788', 'notes': 'BSS slots: file-backed bytes of their LOAD segment end before them and memsz covers them, so they start as zero; other code reads them (0x5d62286) and writes a 16-byte pair to them (0x5d83fab), but the producer is not pinned here', 'routine_reads': 'read at 0x5d53440 (begin) and 0x5d53447 (end) only on the null-pair path'}, 'holder_layout': {'flag': 'flag byte at holder + 0x10; nonzero means the range is stored reversed', 'plus_08': "the holder's +0x08 qword is never read by the routine; not pinned", 'range_pointer': 'holder + 0x00 points at a {begin, end} pair for the 16-byte-element range'}, 'internal_transfers': {'main': ['no calls: the routine is a leaf; all control flow is internal jumps']}, 'routines': [{'address': '0x5d532e0', 'fde': '0x5d532e0..0x5d5346f', 'inputs': 'rsi = holder pointer (rdi ignored)', 'name': 'flag-gated range reverse and second-field sum threshold', 'outputs': "al = 1 when the reversed range's scaled second-field sum reaches the element count, else 0", 'size_bytes': 399}], 'target': {'artifact': 'artifacts/node/115/hl-node', 'node': 115, 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'upstream_main': '8fd8db68'}, 'task': 'RE-001', 'unknowns': ["What the elements' first qwords mean; the routine never reads them, so the packet does not pin the value side of the range.", "What the holder's +0x08 qword holds; the routine never reads it.", "Which code owns the holder and the global pair, and what fills them; the packet pins only the routine's reads and the single consumer's branch.", "The caller's body beyond the branch at 0x5d61e22; its 0x60-byte allocation path and range-walk append path are named as branch targets only.", 'Whether the post-sum reversal block was reachable under an older build or a different caller; in this binary it is statically unreachable, as recorded above.']}


def records_mismatch(records):
    return None if records == EXPECTED_RECORDS else 'records.json'


# 1. Target digest.
artifacts = json.loads((ROOT / "provenance/artifacts.json").read_text())
want = next(f["sha256"] for f in artifacts["files"]
            if f["path"] == "artifacts/node/115/hl-node")
if sha256(BIN.read_bytes()).hexdigest() != want:
    fail("binary digest mismatch")

# 2. Manifest.
_manifest_names = [line.split("  ", 1)[1] for line in (HERE / "MANIFEST.sha256").read_text().splitlines() if line.strip()]
if manifest_mismatch(_manifest_names):
    fail("MANIFEST.sha256 file set mismatch")
for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
    digest, name = line.split("  ", 1)
    if sha256((HERE / name).read_bytes()).hexdigest() != digest:
        fail(f"manifest mismatch for {name}")

# 3. Excerpt regeneration (header normalized to the bare binary name,
# matching export_excerpts.py, so the check is not machine-specific).
fresh = subprocess.run(
    ["objdump", "-d", f"--start-address={hex(MAIN_START)}",
     f"--stop-address={hex(MAIN_END)}", str(BIN)],
    capture_output=True, text=True, check=True).stdout
fresh = fresh.replace(str(BIN), BIN.name)
if fresh != (HERE / "main.txt").read_text():
    fail("main.txt does not regenerate byte-for-byte")

# 4. Instruction bytes vs raw binary.
data = BIN.read_bytes()
checked = 0
for line in (HERE / "main.txt").read_text().splitlines():
    m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t|$)", line)
    if not m:
        continue
    va = int(m.group(1), 16)
    raw = bytes(int(b, 16) for b in m.group(2).split())
    if data[va - 0x1000:va - 0x1000 + len(raw)] != raw:
        fail(f"byte mismatch at {hex(va)} in main.txt")
    checked += 1
if checked < 30:
    fail(f"too few instructions checked in main.txt: {checked}")
print(f"instruction bytes checked in main.txt: {checked}")

# 5. FDE ranges.
frames = subprocess.run(
    ["readelf", "--debug-dump=frames-interp", str(BIN)],
    capture_output=True, text=True, check=True).stdout
if "pc=0000000005d532e0..0000000005d5346f" not in frames:
    fail("routine FDE not found")
if "pc=0000000005d60fa0..0000000005d623e0" not in frames:
    fail("caller FDE not found")

# 6. Census reproduction.
census = subprocess.run(
    [sys.executable, str(HERE / "census.py"), "--sites"],
    capture_output=True, text=True, check=True).stdout
counts = json.loads(census)["main"]
if (counts["direct_calls"], counts["tail_jumps"]) != (1, 0):
    fail(f"census counts changed: {counts}")
sites = set()
_site_rows = 0
for line in (HERE / "callers.tsv").read_text().splitlines()[1:]:
    site, kind, _, _ = line.split("\t")
    sites.add((int(site, 16), kind))
    _site_rows += 1
if _site_rows != len(sites):
    fail("callers.tsv has duplicate rows")
fresh_sites = {(int(va, 16), kind) for va, kind in counts["sites"]}
if sites != fresh_sites:
    fail("callers.tsv site list changed")

# 7. No stored qword / relocation for the routine address.
if struct.pack("<Q", MAIN_START) in data:
    fail("stored qword found for the routine address")
relocs = subprocess.run(
    ["readelf", "--relocs", str(BIN)],
    capture_output=True, text=True, check=True).stdout
if "5d532e0" in relocs:
    fail("relocation found for the routine address")

# 8. Semantic records only.
records = json.loads((HERE / "records.json").read_text())
if records_mismatch(records):
    fail("records.json mismatch")
blob = json.dumps(records)
if "mnemonic" in blob or "instructions" in blob:
    fail("records.json carries instruction-level detail")
for key in ("target", "routines", "census", "consumers", "algorithm"):
    if key not in records:
        fail(f"records.json missing {key}")

# 9. Global pair slots in a BSS tail.
loads = subprocess.run(
    ["readelf", "-l", "-W", str(BIN)],
    capture_output=True, text=True, check=True).stdout
bss_ok = False
for line in loads.splitlines():
    parts = line.split()
    if len(parts) >= 6 and parts[0] == "LOAD":
        vaddr = int(parts[2], 16)
        filesz = int(parts[4], 16)
        memsz = int(parts[5], 16)
        if vaddr <= GLOBAL_BEGIN < vaddr + memsz \
                and GLOBAL_BEGIN >= vaddr + filesz \
                and vaddr <= GLOBAL_END < vaddr + memsz \
                and GLOBAL_END >= vaddr + filesz:
            bss_ok = True
if not bss_ok:
    fail("global pair slots are not in a BSS tail")

# 10. Model spot checks.
spec = importlib.util.spec_from_file_location(
    "reversed_sum_threshold_532e0_115",
    ROOT / "tools/reversed_sum_threshold_532e0_115.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
H = mod.Holder


def el(first, second):
    return (first, second)


elems, flag, result = mod.check(H([el(1, 0x8000), el(2, 7)], flag=1))
assert elems == [el(2, 7), el(1, 0x8000)] and flag == 0 and result, \
    "flag-set reverse + threshold"
elems, flag, result = mod.check(H([el(1, 100)], flag=0))
assert elems == [el(1, 100)] and flag == 0 and not result, \
    "small sum under threshold"
_, flag, result = mod.check(H(None, flag=1), global_pair=[])
assert flag == 1 and not result, "null pair ignores flag, empty global"
assert mod.evaluate_range([el(0, 0x7FFF)]) is False
assert mod.evaluate_range([el(0, 0x8000)]) is True
assert mod.evaluate_range([el(0, 1)] * 19) is False
assert mod.consumer_branch(True) == "allocate"
assert mod.consumer_branch(False) == "walk"
print("ALL CHECKS PASSED")
