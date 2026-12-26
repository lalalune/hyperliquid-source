#!/usr/bin/env python3
"""Verification for the RE-001 selector-inversion wrapper packet.

Run from the clone root:
  python3 research/work-items/RE-001-selector-inversion-wrapper-115/verify.py

Checks, all against the real binary work/hl-node-115.bin:
  1. SHA-256 digest and its provenance/artifacts.json binding.
  2. MANIFEST.sha256 over every other packet file.
  3. Excerpt regeneration byte-for-byte from a fresh objdump run.
  4. Gate and extra instructions byte-for-byte vs fresh objdump and vs
     the raw binary bytes at file offset (displayed address - 0x1000).
  5. FDE ranges for the windows, re-parsed from .eh_frame.
  6. Census site lists, recomputed by census.py, against records.json.
  7. The model tests (tests/test_selector_inversion_wrapper_115.py) exit 0.

Prints ALL CHECKS PASSED on success, else raises.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = os.path.join(ROOT, "work", "hl-node-115.bin")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {
    "wrapper": (0x5EBD130, 0x5EBD1B8, "wrapper.txt"),
    "selector": (0x5F6C2A0, 0x5F6C2F3, "selector.txt"),
}
GATE = {
    "wrapper": [0x5EBD148, 0x5EBD151, 0x5EBD161, 0x5EBD196, 0x5EBD19B],
    "selector": [0x5F6C2AA, 0x5F6C2AF, 0x5F6C2E4, 0x5F6C2C7],
}
EXTRA = {
    "wrapper": [0x5EBD14D, 0x5EBD182, 0x5EBD18A],
    "selector": [0x5F6C2B2, 0x5F6C2D7, 0x5F6C2F0],
}
EH_OFF, EH_SIZE = 0xCA6ED8, 0x77137C
ADDR_RE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")


EXPECTED_FRAMES_EXACT = ['FDE records for the selector-inversion wrapper windows (from .eh_frame, CIE at the', '.eh_frame start, file offset 0xca6ed8, augmentation "zR"; FDE', 'initial_location uses pcrel sdata4, range uses sdata4):', '', "wrapper 0x5ebd130..0x5ebd1b8 (136 bytes):  FDE file offset 0xffccac, total 28 bytes, length field 0x18, no LSDA field; the FDE range covers the stack-canary failure call at 0x5ebd1b3, which is part of the function's epilogue handling", 'selector 0x5f6c2a0..0x5f6c2f3 (83 bytes):  FDE file offset 0x1004db0, total 20 bytes, length field 0x10, no LSDA field']


def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'arguments': {'index': 'edx, 32-bit index; the zero test is on edx, and the value is forwarded to the selector as esi', 'obj': 'rdi, outer object pointer; only its +0x40 field is read, and only on the nonzero-index path', 'source': 'rsi, record-source pointer; its +0x20, +0x28, +0x40 and +0x48 fields are read, and only on the nonzero-index path'}, 'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'binary': 'work/hl-node-115.bin', 'callees_not_modelled': {'selector_0x5f6c2a0': "called once on the nonzero-index path with (selector object, esi = index, rdx = record 1 pointer, rcx = record 2 pointer); its return is inverted by this wrapper. The selector's own semantics are pinned by the RE-001 later-group predicate item and are NOT re-claimed here; the model takes selector results as an oracle input. The selector tail-jumps to the 964-byte dispatch 0x5f6a820, whose own semantics are NOT pinned by this item."}, 'census': {'selector': {'direct_calls': ['0x5df1739', '0x5df186a', '0x5ebd196', '0x5f6d67e'], 'note': "this wrapper's site is 0x5ebd196; the later-group predicate 0x5f6d600's site is 0x5f6d67e; the other two sites are inside one large function and are recorded as sites only", 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': []}, 'wrapper': {'direct_calls': ['0x5ebd203', '0x5ec9076', '0x5ec9394'], 'note': 'three direct call sites, recorded as sites only; the wrapper is never tail-jumped to and never referenced through a function-pointer slot', 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': []}}, 'object_layout': {'link': "the qword at [outer+0x40]+0x30; the selector's object pointer is this value plus 0x40 (64-bit wrapping)", 'outer_plus_0x40': 'outer+0x40, qword pointer to a struct whose +0x30 field holds the link value', 'record_1': 'stack record built from the source: (source+0x20, source+0x28 - 8 wrapping)', 'record_2': 'stack record built from the source: (source+0x40, source+0x48 - 8 wrapping)'}, 'return_value': "1 when the index is 0; otherwise the selector's result with its low bit flipped (xor $0x1), which for the selector's 0/1 contract is exactly NOT", 'semantics': {'nonzero_index_path': "read outer+0x40, then the qword at that struct's +0x30; the selector object is that qword plus 0x40 (64-bit wrapping). Build record 1 as (source+0x20, source+0x28 - 8 wrapping) and record 2 as (source+0x40, source+0x48 - 8 wrapping) on the stack, call the selector 0x5f6c2a0 with (rdi = selector object, esi = index, rdx = record 1 pointer, rcx = record 2 pointer), and return the selector's result xor 1.", 'zero_index_path': 'the return register is preset to 1 and the index test (test edx,edx at 0x5ebd14d) jumps straight to the epilogue, so an index of 0 returns 1 without reading any object or source field and without calling the selector.'}, 'task': 'RE-001', 'unknowns': ["The dispatch callee 0x5f6a820's semantics (what makes the selector return nonzero for an index) are not modelled here; the model treats selector results as oracle inputs.", 'Whether the selector or dispatch mutates the object is not pinned; the model treats all inputs as stable across one call.', "The three wrapper call sites' caller functions are recorded as sites only; what each caller passes as the record source and index is not pinned by this item."], 'windows': {'selector': {'cie_augmentation': 'zR', 'end': '0x5f6c2f3', 'fde_file_offset': '0x1004db0', 'fde_length_field': '0x10', 'identity': 'index selector: returns 0 when signed32(obj+0x14) <= index, otherwise picks the inline or heap slot and tail-jumps to dispatch 0x5f6a820', 'lsda': None, 'start': '0x5f6c2a0'}, 'wrapper': {'cie_augmentation': 'zR', 'end': '0x5ebd1b8', 'fde_file_offset': '0xffccac', 'fde_length_field': '0x18', 'identity': 'selector-inversion wrapper: zero-index fast path returning 1, otherwise one selector call whose result is inverted', 'lsda': None, 'start': '0x5ebd130'}}}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocations for the selector-inversion wrapper windows (from .rela.dyn and .rela.plt):', '', 'wrapper 0x5ebd130: no R_X86_64_RELATIVE record carries it as addend;', '  no whole-file stored qword equals it', 'selector 0x5f6c2a0: no R_X86_64_RELATIVE record carries it as addend;', '  no whole-file stored qword equals it', '', 'The wrapper is reached only through its three direct calls (sites', '0x5ebd203, 0x5ec9076, 0x5ec9394); it is never tail-jumped to and never', 'referenced through a function-pointer slot. The wrapper itself makes', 'exactly one direct call, to the index selector 0x5f6c2a0 at site', '0x5ebd196, plus a PLT call to the stack check; it makes no tail jumps.']


def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'


def fail(msg):
    raise SystemExit("CHECK FAILED: " + msg)


def check_digest():
    data = open(BIN, "rb").read()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.load(open(os.path.join(ROOT, "provenance", "artifacts.json")))
    bound = any(f.get("sha256") == DIGEST for f in prov["files"])
    if not bound:
        fail("digest not bound in provenance/artifacts.json")
    print("ok: digest + provenance")


def check_manifest():
    manifest = os.path.join(HERE, "MANIFEST.sha256")
    for line in open(manifest):
        want, name = line.split(None, 1)
        name = name.strip()
        path = os.path.join(HERE, name)
        got = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if got != want:
            fail("manifest mismatch: " + name)
    print("ok: manifest")


def objdump(start, stop):
    proc = subprocess.run(
        ["objdump", "-d", "--start-address=%#x" % start,
         "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT)
    return proc.stdout


def check_excerpts():
    for name, (start, stop, fname) in WINDOWS.items():
        kept = open(os.path.join(HERE, "excerpts", fname)).read()
        fresh = objdump(start, stop)
        if fresh != kept:
            fail("excerpt regeneration mismatch: " + fname)
    print("ok: excerpts regenerate byte-for-byte")


def parse_bytes(text):
    """Displayed address -> instruction byte string from objdump text."""
    out, cur = {}, None
    for line in text.splitlines():
        m = ADDR_RE.match(line)
        if m:
            cur = int(m.group(1), 16)
            rest = m.group(2)
            parts = rest.split("\t")
            hexpart = parts[0].strip()
            if re.fullmatch(r"[0-9a-f ]+", hexpart):
                out[cur] = bytes.fromhex(hexpart.replace(" ", ""))
            else:
                out[cur] = b""
        elif cur is not None and line.strip():
            mm = re.match(r"^\s*[0-9a-f]+:\t([0-9a-f ]+)$", line)
            if mm:
                out[cur] += bytes.fromhex(mm.group(1).replace(" ", ""))
    return out


def check_instructions():
    data = open(BIN, "rb").read()
    by_window = {}
    for name, (start, stop, _) in WINDOWS.items():
        by_window[name] = parse_bytes(objdump(start, stop))
    total = 0
    for name in WINDOWS:
        for addr in GATE[name] + EXTRA[name]:
            got = by_window[name].get(addr)
            if not got:
                fail("gate instruction not parsed: %#x" % addr)
            raw = data[addr - 0x1000:addr - 0x1000 + len(got)]
            if raw != got:
                fail("instruction bytes mismatch vs raw binary: %#x" % addr)
            total += 1
    print("ok: %d gate + extra instructions byte-for-byte" % total)


def check_frames():
    data = open(BIN, "rb").read()
    found = {}
    off, end = EH_OFF, EH_OFF + EH_SIZE
    while off + 4 <= end:
        ln = struct.unpack_from("<I", data, off)[0]
        if ln == 0:
            break
        total = 4 + ln
        cid = struct.unpack_from("<I", data, off + 4)[0]
        if cid != 0:
            init4, rng4 = struct.unpack_from("<ii", data, off + 8)
            found[(off + 8 + init4) & 0xFFFFFFFFFFFFFFFF] = rng4
        off += total
    records = json.load(open(os.path.join(HERE, "records.json")))
    for name, (start, stop, _) in WINDOWS.items():
        want_start = records["windows"][name]["start"]
        if int(want_start, 16) != start:
            fail("records start mismatch: " + name)
        if found.get(start) != stop - start:
            fail("FDE range mismatch: " + name)
    print("ok: FDE ranges")


def check_census():
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "census.py"), BIN],
        capture_output=True, text=True, check=True, cwd=ROOT)
    records = json.load(open(os.path.join(HERE, "records.json")))
    got = {}
    for line in proc.stdout.splitlines():
        m = re.match(r"(\w+) 0x[0-9a-f]+: (.*)$", line)
        if not m:
            continue
        for field, val in re.findall(r"(\w+)=(\[[^\]]*\])", m.group(2)):
            got[(m.group(1), field)] = json.loads(val.replace("'", '"'))
    for name in ("wrapper", "selector"):
        rec = records["census"][name]
        for field in ("direct_calls", "tail_jumps", "qword_file_offsets",
                      "relative_reloc_offsets"):
            want = rec[field]
            have = got.get((name, field), [])
            if field in ("direct_calls", "tail_jumps"):
                want = sorted(int(x, 16) for x in want)
                have = sorted(int(x, 16) if isinstance(x, str) else x
                              for x in have)
            if want != have:
                fail("census mismatch: %s %s: %r != %r"
                     % (name, field, want, have))
    print("ok: census")


def check_tests():
    proc = subprocess.run(
        [sys.executable, "tests/test_selector_inversion_wrapper_115.py"],
        capture_output=True, text=True, cwd=ROOT)
    if proc.returncode != 0:
        fail("model tests failed:\n" + proc.stdout + proc.stderr)
    print("ok: model tests")


def main():
    if frames_exact_mismatch(open(os.path.join(HERE, 'frames.txt')).read().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(os.path.join(HERE, 'records.json')))):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch(open(os.path.join(HERE, 'relocations.txt')).read().splitlines()):
        fail('relocations.txt exact mismatch')
    check_digest()
    check_manifest()
    check_excerpts()
    check_instructions()
    check_frames()
    check_census()
    check_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
