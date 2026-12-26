#!/usr/bin/env python3
"""Self-check for RE-001-instrumented-acquire-6ca40-115.

Checks, all against the real binary (no synthetic packets):
 1. work/hl-node-115.bin SHA-256 equals provenance/artifacts.json.
 2. MANIFEST.sha256 matches every packet file.
 3. main.txt regenerates byte-for-byte from a fresh objdump run.
 4. Every excerpt instruction's bytes match the raw binary at
    file offset (vaddr - 0x1000) in the executable LOAD segment.
 5. The routine FDE 0x606ca40..0x606cc6a is in the unwind data.
 6. census.py reproduces 244 direct calls + 8 tail jumps and the
    exact site list in callers.tsv.
 7. No stored qword and no RELATIVE relocation names 0x606ca40.
 8. records.json is semantic records only (no per-instruction
    mnemonic list).
 9. Three model spot checks end to end.
Exit nonzero on the first failure; print ALL CHECKS PASSED on success.
"""
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parents[2]
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x606CA40, 0x606CC6A


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# 1. Binary digest + provenance binding.
if sha256(BIN) != DIGEST:
    fail("binary digest mismatch")
prov = json.loads((ROOT / "provenance/artifacts.json").read_text())
entry = [e for e in prov.get("files", [])
         if isinstance(e, dict)
         and e.get("path") == "artifacts/node/115/hl-node"]
if not entry or entry[0].get("sha256") != DIGEST:
    fail("provenance digest mismatch")

# 2. Manifest.
manifest = (HERE / "MANIFEST.sha256").read_text().splitlines()
for line in manifest:
    digest, name = line.split("  ", 1)
    if sha256(HERE / name) != digest:
        fail(f"manifest mismatch for {name}")

# 3. Excerpt regeneration.
fresh = subprocess.run(
    ["objdump", "-d", "--start-address=0x606ca40",
     "--stop-address=0x606cc6a", str(BIN)],
    capture_output=True, text=True, check=True).stdout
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
        fail(f"byte mismatch at {hex(va)}")
    checked += 1
if checked < 50:
    fail(f"too few instructions checked: {checked}")
print(f"instruction bytes checked: {checked}")

# 5. FDE range.
frames = subprocess.run(
    ["readelf", "--debug-dump=frames-interp", str(BIN)],
    capture_output=True, text=True).stdout
if f"pc=000000000606ca40..000000000606cc6a" not in frames:
    fail("routine FDE not found")

# 6. Census reproduction.
census = subprocess.run(
    [sys.executable, str(HERE / "census.py"), "--sites"],
    capture_output=True, text=True, check=True).stdout
counts = json.loads(census)
if (counts["direct_calls"], counts["tail_jumps"]) != (244, 8):
    fail(f"census counts changed: {counts}")
sites = set()
for line in (HERE / "callers.tsv").read_text().splitlines()[1:]:
    site, kind, _, _ = line.split("\t")
    sites.add((int(site, 16), kind))
fresh_sites = {(int(va, 16), kind) for va, kind in counts["sites"]}
if len(sites) != 252 or sites != fresh_sites:
    fail("callers.tsv site list changed")

# 7. No stored pointers / relocations.
if struct.pack("<Q", START) in data:
    fail("stored qword for 0x606ca40 found")
relocs = subprocess.run(
    ["readelf", "-rW", str(BIN)], capture_output=True, text=True).stdout
if "606ca40" in relocs:
    fail("relocation names 0x606ca40")

# 8. Semantic records only.
records = json.loads((HERE / "records.json").read_text())
if "mnemonics" in records or "instructions" in records:
    fail("records.json carries a per-instruction list")
for key in ("task", "target", "routine", "gates", "record_layout",
            "transfers", "census", "unknowns"):
    if key not in records:
        fail(f"records.json missing {key}")

# 9. Model spot checks.
spec = importlib.util.spec_from_file_location(
    "instrumented_acquire_6ca40_115",
    ROOT / "tools/instrumented_acquire_6ca40_115.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
timer = iter((100, 160))
hooks = {"tls_byte": 5, "global_nonzero": True, "counter": [0],
         "prologue": lambda: None, "tls_getter": lambda: None,
         "begin": lambda r: None, "now": lambda: next(timer),
         "lock": lambda: None,
         "observe": lambda c, t, e: None}
out = mod.acquire({"ctx": {"byte": 5}, "flag_nonzero": True,
                   "type_code": 0x34}, hooks)
if out["events"] != ["prologue", "tls_getter", "begin", "now",
                     "lock", "now", "observe"] or out["counter"] != 60:
    fail("fast timer model spot check failed")
hooks2 = {"tls_byte": 4, "global_nonzero": False, "counter": [0],
          "prologue": lambda: None, "tls_getter": lambda: None,
          "begin": lambda r: None, "now": lambda: 0,
          "lock": lambda: None, "observe": lambda c, t, e: None}
out2 = mod.acquire({"ctx": None, "flag_nonzero": False,
                    "type_code": 0x34}, hooks2)
if out2["events"] != ["prologue", "lock"]:
    fail("fallback lock-only model spot check failed")
print("ALL CHECKS PASSED")

EXPECTED_FRAMES_EXACT = ['routine FDE: pc=0x606ca40..0x606cc6a (554 bytes, from readelf --debug-dump=frames-interp)', 'stub FDE (lock stub 0x606ca00, covered by PR #2588): pc=0x606ca00..0x606ca09', 'distinct caller FDE ranges: 164', 'caller FDE: pc=0x5d488e0..0x5d4895c', 'caller FDE: pc=0x5d48a20..0x5d48b6c', 'caller FDE: pc=0x5d48c00..0x5d48caa', 'caller FDE: pc=0x5d48ce0..0x5d48d9d', 'caller FDE: pc=0x5d48f20..0x5d48f62', 'caller FDE: pc=0x5d48f90..0x5d4900c', 'caller FDE: pc=0x5d49bb0..0x5d49d2c', 'caller FDE: pc=0x5d4a770..0x5d4a82d', 'caller FDE: pc=0x5d4a940..0x5d4ab28', 'caller FDE: pc=0x5d4dc00..0x5d4dd50', 'caller FDE: pc=0x5d4e420..0x5d4e59c', 'caller FDE: pc=0x5d4fde0..0x5d50030', 'caller FDE: pc=0x5d50a70..0x5d50dc5', 'caller FDE: pc=0x5d51ab0..0x5d51c15', 'caller FDE: pc=0x5d52380..0x5d525d0', 'caller FDE: pc=0x5d52660..0x5d52765', 'caller FDE: pc=0x5d52c80..0x5d52ce8', 'caller FDE: pc=0x5d52e60..0x5d532ca', 'caller FDE: pc=0x5d54630..0x5d54877', 'caller FDE: pc=0x5d553c0..0x5d554e4', 'caller FDE: pc=0x5d55520..0x5d55644', 'caller FDE: pc=0x5d55670..0x5d55816', 'caller FDE: pc=0x5d58720..0x5d58809', 'caller FDE: pc=0x5d5b730..0x5d5b7eb', 'caller FDE: pc=0x5d5b7f0..0x5d5bbe1', 'caller FDE: pc=0x5d5d2d0..0x5d5e1e0', 'caller FDE: pc=0x5d5fec0..0x5d6008a', 'caller FDE: pc=0x5d603b0..0x5d60525', 'caller FDE: pc=0x5d60fa0..0x5d623e0', 'caller FDE: pc=0x5d62c30..0x5d63091', 'caller FDE: pc=0x5d630a0..0x5d635d9', 'caller FDE: pc=0x5d63a80..0x5d63bb5', 'caller FDE: pc=0x5d63c00..0x5d63e17', 'caller FDE: pc=0x5d63ed0..0x5d64099', 'caller FDE: pc=0x5d64d00..0x5d64d72', 'caller FDE: pc=0x5d665e0..0x5d66e22', 'caller FDE: pc=0x5d67e00..0x5d681d4', 'caller FDE: pc=0x5d68cea..0x5d68dba', 'caller FDE: pc=0x5d68dc0..0x5d6980a', 'caller FDE: pc=0x5d69a00..0x5d6a6d9', 'caller FDE: pc=0x5d6a740..0x5d6ad0c', 'caller FDE: pc=0x5d6ad90..0x5d6b4d5', 'caller FDE: pc=0x5d6b530..0x5d6b7d4', 'caller FDE: pc=0x5d6bdf0..0x5d6c395', 'caller FDE: pc=0x5d6c4a0..0x5d6c600', 'caller FDE: pc=0x5d6da20..0x5d6ee3c', 'caller FDE: pc=0x5d6ef60..0x5d6faa0', 'caller FDE: pc=0x5d713f0..0x5d71eea', 'caller FDE: pc=0x5d71fe0..0x5d72e50', 'caller FDE: pc=0x5d72ed0..0x5d73e60', 'caller FDE: pc=0x5d74aa0..0x5d764c8', 'caller FDE: pc=0x5d76e60..0x5d76f3f', 'caller FDE: pc=0x5d77770..0x5d7833f', 'caller FDE: pc=0x5d78b40..0x5d7a806', 'caller FDE: pc=0x5d7dede..0x5d7dfba', 'caller FDE: pc=0x5d7dfc0..0x5d7e627', 'caller FDE: pc=0x5d7f3b0..0x5d7fb40', 'caller FDE: pc=0x5d82240..0x5d83d9a', 'caller FDE: pc=0x5d878f0..0x5d887b0', 'caller FDE: pc=0x5d88840..0x5d89173', 'caller FDE: pc=0x5d891b0..0x5d89564', 'caller FDE: pc=0x5d914f0..0x5d916d9', 'caller FDE: pc=0x5d92e40..0x5d93703', 'caller FDE: pc=0x5d93900..0x5d9456b', 'caller FDE: pc=0x5dcdee0..0x5dce2ae', 'caller FDE: pc=0x5dce2b0..0x5dce331', 'caller FDE: pc=0x5dce4c0..0x5dcecdf', 'caller FDE: pc=0x5dcf1e0..0x5dcff17', 'caller FDE: pc=0x5dd0dd0..0x5dd3521', 'caller FDE: pc=0x5dd3c30..0x5dd3cd0', 'caller FDE: pc=0x5dd3cd0..0x5dd3d03', 'caller FDE: pc=0x5dd5770..0x5dd57c0', 'caller FDE: pc=0x5dd57e0..0x5dd5a42', 'caller FDE: pc=0x5dd5a80..0x5dd5ef9', 'caller FDE: pc=0x5dd60d0..0x5dd618d', 'caller FDE: pc=0x5dd6910..0x5dd69b6', 'caller FDE: pc=0x5dd6c40..0x5dd743a', 'caller FDE: pc=0x5dda130..0x5dda3b0', 'caller FDE: pc=0x5ddc2a0..0x5ddce31', 'caller FDE: pc=0x5ddd080..0x5ddd673', 'caller FDE: pc=0x5ddf430..0x5de0afe', 'caller FDE: pc=0x5de1000..0x5de251d', 'caller FDE: pc=0x5de3340..0x5de404e', 'caller FDE: pc=0x5de44c0..0x5de7ed0', 'caller FDE: pc=0x5deb5a0..0x5deb8ea', 'caller FDE: pc=0x5deb9c0..0x5debc68', 'caller FDE: pc=0x5decc70..0x5dedffa', 'caller FDE: pc=0x5defe00..0x5df03d6', 'caller FDE: pc=0x5df04e0..0x5df0e0e', 'caller FDE: pc=0x5df0f40..0x5df1e22', 'caller FDE: pc=0x5df2380..0x5df3659', 'caller FDE: pc=0x5df36e0..0x5df3b74', 'caller FDE: pc=0x5df3dd0..0x5df64b6', 'caller FDE: pc=0x5df6530..0x5df6d1d', 'caller FDE: pc=0x5dfcea0..0x5dfcfb6', 'caller FDE: pc=0x5dfcfc0..0x5dfd043', 'caller FDE: pc=0x5dfd050..0x5dfd095', 'caller FDE: pc=0x5e03db0..0x5e053e9', 'caller FDE: pc=0x5e0fab8..0x5e0fb87', 'caller FDE: pc=0x5e0fb90..0x5e10910', 'caller FDE: pc=0x5e20da0..0x5e2126d', 'caller FDE: pc=0x5e45820..0x5e45b64', 'caller FDE: pc=0x5e46100..0x5e4968b', 'caller FDE: pc=0x5e4b620..0x5e4b751', 'caller FDE: pc=0x5e4ee50..0x5e505b2', 'caller FDE: pc=0x5e54860..0x5e56f2e', 'caller FDE: pc=0x5e56f60..0x5e57146', 'caller FDE: pc=0x5e57170..0x5e57283', 'caller FDE: pc=0x5e5a1e0..0x5e5a3bf', 'caller FDE: pc=0x5e5a3c0..0x5e5a4ac', 'caller FDE: pc=0x5e5a8c0..0x5e5aa63', 'caller FDE: pc=0x5e61ad0..0x5e62509', 'caller FDE: pc=0x5e62c50..0x5e65462', 'caller FDE: pc=0x5e666a0..0x5e68ceb', 'caller FDE: pc=0x5e704c0..0x5e7151e', 'caller FDE: pc=0x5e724b0..0x5e7309f', 'caller FDE: pc=0x5e788d0..0x5e79bd3', 'caller FDE: pc=0x5e7ca80..0x5e7d919', 'caller FDE: pc=0x5e80ea0..0x5e81ec0', 'caller FDE: pc=0x5e84a80..0x5e8503f', 'caller FDE: pc=0x5e86260..0x5e862dd', 'caller FDE: pc=0x5e862e0..0x5e86341', 'caller FDE: pc=0x5e86b40..0x5e86bf4', 'caller FDE: pc=0x5e86c00..0x5e86c49', 'caller FDE: pc=0x5e86e80..0x5e87019', 'caller FDE: pc=0x5e87160..0x5e87935', 'caller FDE: pc=0x5e87950..0x5e87a33', 'caller FDE: pc=0x5e87e10..0x5e87fe9', 'caller FDE: pc=0x5e89c90..0x5e8a4a9', 'caller FDE: pc=0x5e8a4e0..0x5e8a7ae', 'caller FDE: pc=0x5e8a890..0x5e8c518', 'caller FDE: pc=0x5e8e4a0..0x5e8ee70', 'caller FDE: pc=0x5e8ef90..0x5e904bd', 'caller FDE: pc=0x5e90500..0x5e908bd', 'caller FDE: pc=0x5e909d0..0x5e91cd2', 'caller FDE: pc=0x5e91ed0..0x5e9406a', 'caller FDE: pc=0x5eab340..0x5eab927', 'caller FDE: pc=0x5eac5a0..0x5eac760', 'caller FDE: pc=0x5eac7a0..0x5eac968', 'caller FDE: pc=0x5eacad0..0x5eacb27', 'caller FDE: pc=0x5eacb30..0x5eacb9c', 'caller FDE: pc=0x5eb03d0..0x5eb05a4', 'caller FDE: pc=0x5eb0950..0x5eb0bf8', 'caller FDE: pc=0x5ed01f0..0x5ed2238', 'caller FDE: pc=0x5ed2440..0x5ed5cbb', 'caller FDE: pc=0x5edbac0..0x5edc3b3', 'caller FDE: pc=0x5f206a0..0x5f2089b', 'caller FDE: pc=0x5f20a00..0x5f20d33', 'caller FDE: pc=0x5f20f70..0x5f21402', 'caller FDE: pc=0x5f216e0..0x5f21f51', 'caller FDE: pc=0x5f22020..0x5f22f77', 'caller FDE: pc=0x5f95b80..0x5f98c8d', 'caller FDE: pc=0x5fcbf90..0x5fcc001', 'caller FDE: pc=0x602efa0..0x602eff4', 'caller FDE: pc=0x602f170..0x602f52b', 'caller FDE: pc=0x6030260..0x60312ca', 'caller FDE: pc=0x6032b10..0x60335ce', 'caller FDE: pc=0x6033a40..0x60343ac', 'caller FDE: pc=0x61bbe10..0x61bbed3', 'caller FDE: pc=0x61bbee0..0x61bbf77', 'caller FDE: pc=0x61bbfc0..0x61bc101', 'caller FDE: pc=0x61bcde0..0x61bcee4', 'caller FDE: pc=0x61bcef0..0x61bcf73', 'caller FDE: pc=0x61bcfc0..0x61bd073']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'census': {'direct_calls': 244, 'distinct_caller_fdes': 164, 'note': 'reached only by code, never by data; full site list in callers.tsv, reproduced by census.py', 'relative_relocations': 0, 'stored_qwords': 0, 'tail_jumps': 8}, 'gates': [{'name': 'gate_flag', 'rule': 'flag = (object+0x30 != 0) AND (object+0x28 != null)'}, {'name': 'fast_path', 'rule': 'fast = gate_flag AND (byte at context+0x20 > 4, unsigned)'}, {'name': 'tls_flag', 'rule': 'tls_flag = (byte at thread-pointer - 0x10b0 > 4, unsigned); read on both paths'}, {'name': 'fallback_zeroing', 'rule': 'on the fallback path the context pointer and the gate flag are zeroed, so the observe step can never run there'}, {'name': 'global_gate', 'rule': 'the qword at 0x64ed2b0 is tested on both paths; only when nonzero is the TLS perf-level accessor (PLT _ZTHN7rocksdb10perf_levelE) called, and its return value is unused'}], 'object_layout': {'plus_0x28': 'context pointer (r12); null means ungated', 'plus_0x30': 'nonzero flag; gate needs this AND a non-null context', 'plus_0x38': 'type code (r15d); 0x34 selects the virtual-timer path'}, 'order': ['prologue call 0x606dd10 (no new argument registers set up; return value unused)', 'global gate: TLS perf-level accessor call iff the qword at 0x64ed2b0 is nonzero', 'begin call 0x5fe2680 with the stack record, iff fast path OR tls_flag', 'if the type code is 0x34 and the begin call ran: first virtual slot 0xa0 call on the TLS first-qword object, then the lock, then (only when the first result is nonzero) a second slot 0xa0 call; elapsed = second - first', 'if tls_flag and a nonzero first timer result: add the elapsed value to the TLS counter', 'if fast path and a nonzero first timer result: virtual slot 0xb0 call on the context object with (context, type code, elapsed)', 'otherwise (type code != 0x34, or no begin call): lock through the stub at 0x606ca00 and return'], 'record_layout': {'address': 'rsp+0x10, passed by address to callee 0x5fe2680', 'plus_0x00': 'flag byte: the tls_flag result', 'plus_0x01': 'zero byte', 'plus_0x04': 'type code (int, the object+0x38 value)', 'plus_0x08': 'filled after the begin call with the TLS first qword', 'plus_0x10': 'zeroed after the begin call; in the timer path overwritten with the first timer result', 'plus_0x18': 'counter address (thread-pointer - 0x350 + 0x1b8)', 'plus_0x20': 'context pointer (zero on the fallback path)'}, 'related': {'lock_stub': '0x606ca00 tail-jumps to the pthread lock wrapper 0x60d5230; mapped end to end in PR #2588, not re-claimed here', 'release_counterpart': 'the matching release path calls the unlock wrapper 0x60d52f0 (PR #2588)'}, 'routine': {'arguments': ['rdi: object pointer'], 'end': '0x606cc6a', 'fde': 'pc=0x606ca40..0x606cc6a', 'returns': 'void (no return value is set)', 'size_bytes': 554, 'start': '0x606ca40'}, 'target': 'node #115', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'task': 'RE-001', 'transfers': {'cleanup_block': 'landing pad 0x606cc5e jumps to 0x606ca0a: if the record+0x10 slot is nonzero, dispose the record through 0x606c94c, then the stack-canary check, then _Unwind_Resume; never a normal-flow exit', 'internal_direct_calls': ['0x606dd10 (prologue, both paths)', 'PLT _ZTHN7rocksdb10perf_levelE (TLS accessor, both paths, global-gated)', '0x5fe2680 (begin, fast path or tls_flag)', '0x606ca00 stub (the lock; two sites: normal path and timer path)', '0x606c94c (record disposal, cleanup block only)', 'PLT _Unwind_Resume (cleanup block only)', 'PLT __stack_chk_fail (canary failure only)'], 'internal_indirect_calls': ['vtable slot 0xa0 on the TLS first-qword object (timer, twice in the timer path)', 'vtable slot 0xb0 on the context object (observe, fast timer path only)']}, 'unknowns': ['what callees 0x606dd10 and 0x5fe2680 compute internally; only their call sites, order and (for 0x5fe2680) argument are pinned', 'what the TLS structure at thread-pointer - 0x10b0 and the counter at thread-pointer - 0x350 + 0x1b8 denote beyond their offsets', 'what the virtual slot 0xa0 timer and slot 0xb0 observe callees compute; only their argument lists and order are pinned', 'behaviour on dangling (non-null but invalid) pointers; the model raises on a null object, stated openly']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['No R_X86_64_RELATIVE relocation and no stored qword names 0x606ca40 in node #115 (verified by readelf -rW and by a raw 8-byte little-endian scan of the whole binary; see verify.py step 7). The routine is reached only by code: 244 direct calls and 8 tail jumps in callers.tsv.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
    if relocations_exact_mismatch((_packet / 'relocations.txt').read_text().splitlines()):
        raise SystemExit('relocations.txt exact mismatch')

_exact_packet_check()
