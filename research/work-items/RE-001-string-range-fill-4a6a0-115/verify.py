#!/usr/bin/env python3
"""Verify the RE-001 string range-fill 0x5d4a6a0 evidence packet.

Checks, in order:
 1. Target binary digest matches provenance/artifacts.json.
 2. MANIFEST.sha256 entries match the packet files.
 3. main.txt regenerates byte-for-byte from a fresh objdump run.
 4. Every excerpt instruction's bytes match the raw binary at
    the file offset (virtual address minus 0x1000).
 5. The routine FDE range is present in readelf output.
 6. The census is reproduced: exactly 79 direct calls, 0 tail
    jumps, with the exact site list from callers.tsv.
 7. No stored qword / relocation for the routine address.
 8. records.json holds semantic records only.
 9. Model spot checks (range fill end to end).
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
MAIN_START, MAIN_END = 0x5D4A6A0, 0x5D4A743


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


EXPECTED_MANIFEST_FILES = ['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'frames.txt', 'main.txt', 'records.json', 'relocations.txt', 'verify.py']


def manifest_mismatch(names):
    names = list(names)
    ok = len(names) == len(set(names)) and set(names) == set(EXPECTED_MANIFEST_FILES)
    return None if ok else 'MANIFEST.sha256'

EXPECTED_RECORDS = {'algorithm': {'common_tail': 'length stored to +0x08, NUL byte stored at buffer + length, canary checked, destination returned', 'heap_threshold': 16, 'length_computation': 'rdx - rsi at 0x5d4a6a2, stored to the stack slot', 'long_path': 'length >= 16: _M_create PLT call at 0x5d4a715 with the length as the capacity variable and old capacity 0; returned pointer stored to +0x00, updated capacity stored to +0x10; memcpy at 0x5d4a729; previous +0x00 pointer replaced with no free call', 'short_path': 'length <= 15: copy into the buffer named by +0x00; length 1 takes the single-byte copy at 0x5d4a6d7, other lengths take memcpy at 0x5d4a729, empty copies nothing; capacity untouched; no allocation or free', 'sso_threshold': 15}, 'census': {'method': 'executable-LOAD-segment exhaustive E8/E9 scan with objdump confirmation, reproduced by census.py and re-run inside verify.py', 'reached_by': 'code only, never by data', 'relative_relocations': 0, 'stored_qwords': 0}, 'consumers': {'caller_fde_starts': ['0x5d4aca0', '0x5d4d050', '0x5d4de20', '0x5d4e6a0', '0x5d52e60', '0x5d57770', '0x5d598b0', '0x5d655b0', '0x5d65960', '0x5d665e0', '0x5d6c7a0', '0x5d6ca80', '0x5d713f0', '0x5d77260', '0x5d78340', '0x5d7b620', '0x5d7d740', '0x5d7fc80', '0x5d80440', '0x5d85480'], 'caller_pattern': "callers set the destination's +0x00 pointer to the object's own inline buffer (destination + 0x10) before calling, i.e. fresh small-string objects; each caller fills several string fields of one fresh object from source ranges", 'direct_calls': 79, 'distinct_caller_fdes': 20, 'tail_jumps': 0}, 'internal_transfers': {'direct_internal_calls': 0, 'indirect_calls': 0, 'plt_calls': ['_M_create (0x63f0e10, long path only)', 'memcpy (0x63f0a60)', '__stack_chk_fail (0x63f0d70, canary path only)']}, 'object_layout': {'plus_0x00': 'data pointer (read as the writable buffer; replaced on the long path)', 'plus_0x08': 'size in bytes (set to the range length on every path)', 'plus_0x10': 'capacity (set only on the long path, to the _M_create result; untouched on the short path)'}, 'routine': {'address': '0x5d4a6a0', 'arguments': {'rdi': 'destination string object', 'rdx': 'range end (exclusive); length is rdx - rsi', 'rsi': 'range begin'}, 'range': '0x5d4a6a0..0x5d4a743', 'returns': 'destination object pointer (rdi)', 'size_bytes': 163}, 'target': {'artifact': 'artifacts/node/115/hl-node', 'local_copy': 'work/hl-node-115.bin', 'node': 115, 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'task': 'RE-001', 'unknowns': ["The exact capacity _M_create chooses on the long path is not pinned by this routine's excerpt; only that it is at least the length.", 'The libstdc++ name of this routine (a string range-fill step) is inference from its shape and its callers, not a pinned symbol; the pinned facts are the disassembly behavior and the call sites.', 'Whether any caller reuses a non-fresh destination on the short path is not established by the census; the short path assumes a buffer of at least length + 1 bytes at +0x00, as the observed fresh-object callers provide.']}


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
if checked < 40:
    fail(f"too few instructions checked in main.txt: {checked}")
print(f"instruction bytes checked in main.txt: {checked}")

# 5. FDE range.
frames = subprocess.run(
    ["readelf", "--debug-dump=frames-interp", str(BIN)],
    capture_output=True, text=True).stdout
if "pc=0000000005d4a6a0..0000000005d4a743" not in frames:
    fail("main FDE not found")

# 6. Census reproduction.
census = subprocess.run(
    [sys.executable, str(HERE / "census.py"), "--sites"],
    capture_output=True, text=True, check=True).stdout
counts = json.loads(census)["main"]
if (counts["direct_calls"], counts["tail_jumps"]) != (79, 0):
    fail(f"census counts changed: {counts}")
sites = set()
for line in (HERE / "callers.tsv").read_text().splitlines()[1:]:
    site, kind, _, _ = line.split("\t")
    sites.add((int(site, 16), kind))
fresh_sites = {(int(va, 16), kind) for va, kind in counts["sites"]}
if len(sites) != 79 or sites != fresh_sites:
    fail("callers.tsv site list changed")

# 7. No stored pointers / relocations.
if struct.pack("<Q", MAIN_START) in data:
    fail("stored qword for 0x5d4a6a0 found")
relocs = subprocess.run(
    ["readelf", "-rW", str(BIN)], capture_output=True, text=True).stdout
if "5d4a6a0" in relocs:
    fail("relocation names the routine address")

# 8. Semantic records only.
records = json.loads((HERE / "records.json").read_text())
if records_mismatch(records):
    fail("records.json mismatch")
if "mnemonics" in records or "instructions" in records:
    fail("records.json carries a per-instruction list")
for key in ("task", "target", "routine", "object_layout",
            "algorithm", "consumers", "internal_transfers",
            "census", "unknowns"):
    if key not in records:
        fail(f"records.json missing {key}")

# 9. Model spot checks.
spec = importlib.util.spec_from_file_location(
    "string_range_fill_4a6a0_115",
    ROOT / "tools/string_range_fill_4a6a0_115.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
dest = mod.fresh_string()
mod.string_range_fill(dest, b"hello")
assert dest.data == b"hello" and dest.size == 5 and dest.inline
dest = mod.fresh_string()
mod.string_range_fill(dest, b"x" * 20)
assert dest.data == b"x" * 20 and not dest.inline
assert dest.capacity >= 20 and dest.terminator == 0
dest = mod.fresh_string()
mod.string_range_fill(dest, b"")
assert dest.data == b"" and dest.size == 0 and dest.terminator == 0

print("ALL CHECKS PASSED")
