#!/usr/bin/env python3
"""Verification for the RE-001 selector dispatch packet.

Run from the clone root:
  python3 research/work-items/RE-001-selector-dispatch-6a820-115/verify.py

Checks, all against the real binary work/hl-node-115.bin:
  1. SHA-256 digest and its provenance/artifacts.json binding.
  2. MANIFEST.sha256 over every other packet file.
  3. Excerpt regeneration byte-for-byte from a fresh objdump run.
  4. Gate and extra instructions byte-for-byte vs fresh objdump and vs
     the raw binary bytes at file offset (displayed address - 0x1000).
  5. FDE ranges for the windows, re-parsed from .eh_frame.
  6. Census site lists, recomputed by census.py, against records.json.
  7. The model tests (tests/test_selector_dispatch_6a820_115.py) exit 0.
  8. The Unicorn differential (differential.py), when the unicorn
     package is available; otherwise the step reports itself not run.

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
    "dispatch": (0x5F6A820, 0x5F6ABAC, "dispatch.txt"),
    "builder": (0x5EAA060, 0x5EAA10B, "builder.txt"),
    "find": (0x5F69D00, 0x5F69D31, "find.txt"),
    "thunk": (0x5D48410, 0x5D48428, "thunk.txt"),
}
GATE = {
    "dispatch": [0x5F6A84F, 0x5F6A858, 0x5F6A8B6, 0x5F6A8D4, 0x5F6A982,
                 0x5F6A9A4, 0x5F6A9B1, 0x5F6A9B9, 0x5F6A9FB, 0x5F6AA1A,
                 0x5F6AA1D, 0x5F6AA7C, 0x5F6AAFA, 0x5F6AB29, 0x5F6AB54,
                 0x5F6AB76, 0x5F6AB94],
    "builder": [0x5EAA066, 0x5EAA09F, 0x5EAA0CC, 0x5EAA101],
    "find": [0x5F69D1C, 0x5F69D26, 0x5F69D2A],
    "thunk": [0x5D48414, 0x5D48426],
}
EXTRA = {
    "dispatch": [0x5F6A83B, 0x5F6A83F, 0x5F6A8F8, 0x5F6A920, 0x5F6AA30,
                 0x5F6AA8C, 0x5F6ABA0],
    "builder": [0x5EAA079, 0x5EAA0A4],
    "find": [0x5F69D05, 0x5F69D21],
    "thunk": [0x5D48418, 0x5D4841B],
}
EH_OFF, EH_SIZE = 0xCA6ED8, 0x77137C
ADDR_RE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")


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
    for name in WINDOWS:
        rec = records["census"][name]
        for field in ("direct_calls", "tail_jumps", "qword_file_offsets",
                      "relative_reloc_offsets"):
            want = sorted(int(x, 16) for x in rec[field])
            have = sorted(int(x, 16) for x in got.get((name, field), []))
            if want != have:
                fail("census mismatch: %s %s: %r != %r"
                     % (name, field, want, have))
    print("ok: census")


def check_tests():
    proc = subprocess.run(
        [sys.executable, "tests/test_selector_dispatch_6a820_115.py"],
        capture_output=True, text=True, cwd=ROOT)
    if proc.returncode != 0:
        fail("model tests failed:\n" + proc.stdout + proc.stderr)
    print("ok: model tests")


def check_differential():
    try:
        import unicorn  # noqa: F401
    except Exception:
        print("note: unicorn package unavailable; differential not run")
        return
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "differential.py")],
        capture_output=True, text=True, cwd=ROOT)
    if proc.returncode != 0:
        fail("differential failed:\n" + proc.stdout + proc.stderr)
    line = proc.stdout.strip().splitlines()[-1]
    print("ok: differential (%s)" % line)


EXPECTED_RELOCATIONS_TXT_EXACT = ['Relocations for the selector dispatch windows (from .rela.dyn and', '.rela.plt):', '', 'dispatch 0x5f6a820: no R_X86_64_RELATIVE record carries it as addend;', '  no whole-file stored qword equals it', '', "The dispatch is reached only through the index selector 0x5f6c2a0's", 'tail jump at 0x5f6c2d7 (inside the selector window', '0x5f6c2a0..0x5f6c2f3 pinned by the RE-001 later-group predicate item);', 'it has no direct call site, no function-pointer slot and no other', 'tail-jump site.', '', 'thunk 0x5d48410 (the fast-route guard value): one whole-file stored', '  qword at file offset 0x15c5f8 (a comparator vtable slot in a data', '  section), and one R_X86_64_RELATIVE record whose offset is', '  0x64ecfb0 with addend 0x5d48410 -- the relocated global the find', "  arm's guard comparison loads (the file bytes at 0x64ecfb0 are zero;", '  the loader fills the slot from the addend). It is never called or', '  jumped to directly.', '', 'builder 0x5eaa060 and find 0x5f69d00: no R_X86_64_RELATIVE record', '  carries either as addend; no whole-file stored qword equals either.', '  The builder has 59 direct call sites file-wide and the find has 3', '  (all listed in records.json); neither is tail-jumped to.']

def relocations_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_TXT_EXACT else 'relocations.txt'

EXPECTED_FRAMES_TXT_EXACT = ['FDE records for the selector dispatch windows (from .eh_frame; the', 'builder, find and thunk FDEs use the CIE at the .eh_frame start, file', 'offset 0xca6ed8, augmentation "zR"; the dispatch FDE uses the CIE at', 'file offset 0x13d7108, augmentation "zPLR", so it carries an LSDA', 'pointer; FDE initial_location uses pcrel sdata4, range uses sdata4):', '', 'dispatch 0x5f6a820..0x5f6abac (908 bytes):  FDE file offset 0x13efb74,', '  total 80 bytes, length field 0x4c, LSDA at 0x416e43 (in', '  .gcc_except_table); the 4 bytes at 0x5f6abac..0x5f6abb0 are int3', '  padding to the next FDE at 0x5f6abb0, not instructions', 'builder 0x5eaa060..0x5eaa10b (171 bytes):  FDE file offset 0xffbf88,', '  total 52 bytes, length field 0x30, no LSDA field', 'find 0x5f69d00..0x5f69d31 (49 bytes):  FDE file offset 0x1004a3c,', '  total 28 bytes, length field 0x18, no LSDA field', 'thunk 0x5d48410..0x5d48428 (24 bytes):  FDE file offset 0xfef140,', '  total 20 bytes, length field 0x10, no LSDA field', '', 'LSDA for the dispatch (header: landing-pad base omitted, type table', 'omitted, call-site encoding uleb128, table length 17 bytes):', '', "  [0x5f6a8d4, +3)    no landing pad, action 0 -- the scan arm's first", '                    fast-route compare call; no string is alive', "  [0x5f6a982, +0x27) landing pad 0x5f6aba0, action 0 -- the find arm's", '                    builder and find calls, with the built std::string', '                    alive; the pad moves the exception pointer to rbx', '                    and jumps to the shared cleanup tail at 0x5f6a7f7', "                    (the preceding function's FDE), which disposes the", '                    string at [rsp+8], re-checks the stack canary and', '                    calls _Unwind_Resume', '  [0x5f6aa1a, +0x17c) no landing pad, action 0 -- all remaining compare', '                    calls; the string is already disposed on the find', '                    arm and never built on the scan arms']

def frames_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_TXT_EXACT else 'frames.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if relocations_txt_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    if frames_txt_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    check_digest()
    check_manifest()
    check_excerpts()
    check_instructions()
    check_frames()
    check_census()
    check_tests()
    check_differential()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
