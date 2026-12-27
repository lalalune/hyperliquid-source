"""Checker for the RE-001-record-reset-51d80-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-record-reset-51d80-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 4
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends, 4 internal calls, 2 internal direct tail jumps,
0 internal indirect calls, 0 internal indirect tail jumps) and
the callers.tsv caller function against the smallest enclosing
FDE range from a fresh frame dump; the semantic records; and the
model tests. Prints ALL CHECKS PASSED on success, else raises.
"""

import ast
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x5D51D80, 0x5D51E6E),
]

EXPECTED_CALLS = {
    0x5D51D80: ["0x5e626e4", "0x5e628f0", "0x5e69a0b", "0x5e6a932"],
}

EXPECTED_JUMPS = {0x5D51D80: []}

EXPECTED_INTERNAL_CALLS = ["0x5d51dd9", "0x5d51dfe", "0x5d51e1a", "0x5d51e5d"]
EXPECTED_INTERNAL_JUMPS = ["0x5d51e58", "0x5d51e69"]
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D51D80: "f30f1efa",
    0x5D51D9C: "803e00",
    0x5D51DE9: "488db560030000",
}

LINE_RE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t(.*))?$")


def fail(message):
    raise AssertionError(message)


def check_digest():
    actual = hashlib.sha256(BINARY.read_bytes()).hexdigest()
    if actual != DIGEST:
        fail("digest mismatch: %s" % actual)
    provenance = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    entries = [f for f in provenance["files"]
               if f["path"] == "artifacts/node/115/hl-node"]
    if not entries or entries[0]["sha256"] != DIGEST:
        fail("provenance entry mismatch")


def check_manifest():
    lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    if not lines:
        fail("empty manifest")
    seen = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        seen.add(name)
        actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if actual != digest:
            fail("manifest mismatch for %s" % name)
    expected = {"README.md", "records.json", "main.txt",
                "frames.txt", "relocations.txt", "callers.tsv",
                "export_excerpts.py", "census.py", "verify.py"}
    if seen != expected:
        fail("manifest file set mismatch: %s" % sorted(seen))


def parse_excerpt(text):
    """Return [(address, bytes)] with split lines accumulated."""
    instructions = []
    for line in text.splitlines():
        match = LINE_RE.match(line)
        if not match:
            continue
        address = int(match.group(1), 16)
        raw = bytes.fromhex(match.group(2).strip())
        mnemonic = (match.group(3) or "").strip()
        if not mnemonic and instructions and address == instructions[-1][0] + len(instructions[-1][1]):
            instructions[-1] = (instructions[-1][0], instructions[-1][1] + raw)
        else:
            instructions.append((address, raw))
    return instructions


def check_excerpts():
    data = BINARY.read_bytes()
    for name, start, stop in WINDOWS:
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        stored = (PACKET / name).read_text()
        if text != stored:
            fail("excerpt mismatch for %s" % name)
        instructions = parse_excerpt(stored)
        if not instructions or instructions[0][0] != start:
            fail("excerpt %s does not start at %#x" % (name, start))
        for address, raw in instructions:
            if data[address - 0x1000:address - 0x1000 + len(raw)] != raw:
                fail("raw byte mismatch at %#x in %s" % (address, name))
        if instructions[-1][0] + len(instructions[-1][1]) != stop:
            fail("excerpt %s does not end at %#x" % (name, stop))


def check_spots():
    data = BINARY.read_bytes()
    for address, hex_bytes in SPOT_BYTES.items():
        raw = bytes.fromhex(hex_bytes)
        if data[address - 0x1000:address - 0x1000 + len(raw)] != raw:
            fail("spot raw byte mismatch at %#x" % address)
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % address,
             "--stop-address=%#x" % (address + 0x10),
             "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        instructions = parse_excerpt(text)
        if not instructions or instructions[0][0] != address:
            fail("spot objdump missing %#x" % address)
        if instructions[0][1] != raw:
            fail("spot objdump byte mismatch at %#x" % address)


def check_frames():
    text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        match = re.search(r"pc=([0-9a-f]+\.\.[0-9a-f]+)", line)
        if not match:
            fail("frames.txt line without pc range: %s" % line)
        if ("pc=" + match.group(1)) not in text:
            fail("frame range missing: %s" % match.group(1))


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D51D80,):
        for line in text.splitlines():
            if ("%x" % target) in line and "RELATIVE" in line:
                fail("unexpected RELATIVE line for %#x: %s" % (target, line))
    if (PACKET / "relocations.txt").read_text() != "":
        fail("relocations.txt is not empty")


def frame_ranges():
    text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    ranges = []
    for match in re.finditer(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", text):
        ranges.append((int(match.group(1), 16), int(match.group(2), 16)))
    return ranges


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    rows = (PACKET / "callers.tsv").read_text().splitlines()[1:]
    tsv_calls = {}
    tsv_jumps = {}
    tsv_callers = {}
    for row in rows:
        site, target, caller, kind = row.split("\t")[0:4]
        tsv_callers[site] = caller
        if kind == "call":
            tsv_calls.setdefault(target, []).append(site)
        elif kind == "tail jump":
            tsv_jumps.setdefault(target, []).append(site)
        else:
            fail("unknown callers.tsv kind: %s" % kind)
    for target, want_calls in EXPECTED_CALLS.items():
        match = re.search(
            r"routine %#x: direct calls: (\[.*\])" % target, out)
        if not match:
            fail("census output has no direct-calls list for %#x" % target)
        calls = ast.literal_eval(match.group(1))
        if sorted(calls) != sorted(want_calls):
            fail("census calls mismatch for %#x: %s vs %s"
                 % (target, calls, want_calls))
        if sorted(calls) != sorted(tsv_calls.get("%#x" % target, [])):
            fail("callers.tsv calls do not match census for %#x" % target)
        want_jumps = EXPECTED_JUMPS[target]
        match = re.search(
            r"routine %#x: tail jumps: (\[.*\])" % target, out)
        if not match:
            fail("census jumps mismatch for %#x" % target)
        jumps = ast.literal_eval(match.group(1))
        if sorted(jumps) != sorted(want_jumps):
            fail("census jumps mismatch for %#x: %s vs %s"
                 % (target, jumps, want_jumps))
        if sorted(jumps) != sorted(tsv_jumps.get("%#x" % target, [])):
            fail("callers.tsv jumps do not match census for %#x" % target)
        for label, want in (
                ("internal calls", EXPECTED_INTERNAL_CALLS),
                ("internal tail jumps", EXPECTED_INTERNAL_JUMPS),
                ("internal indirect calls", EXPECTED_INTERNAL_INDIRECT_CALLS),
                ("internal indirect tail jumps", EXPECTED_INTERNAL_INDIRECT_JUMPS)):
            match = re.search(
                r"routine %#x: %s: (\[.*\])" % (target, label), out)
            if not match or sorted(ast.literal_eval(match.group(1))) != sorted(want):
                fail("census %s mismatch" % label)
    for target in EXPECTED_CALLS:
        for want in ("routine %#x: stored qwords: []" % target,
                     "routine %#x: RELATIVE addends: 0" % target):
            if want not in out:
                fail("census mismatch, missing %r" % want)
    ranges = frame_ranges()
    for site, caller in tsv_callers.items():
        value = int(site, 16)
        cands = [(a, b) for a, b in ranges if a <= value < b]
        if not cands:
            fail("no enclosing FDE for site %s" % site)
        a, b = min(cands, key=lambda ab: ab[1] - ab[0])
        if caller != "%#x..%#x" % (a, b):
            fail("caller mismatch for %s: %s vs %#x..%#x"
                 % (site, caller, a, b))


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["routine"]["address"] != "0x5d51d80":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d51d80..0x5d51e6e":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 238:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 4:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 2:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["reset"]["writes"] != ["record +0x00 dword zero",
                                     "record +0x04 word zero",
                                     "record +0x08 qword zero"]:
        fail("records reset writes mismatch")
    if len(records["gates"]) != 3:
        fail("records read count mismatch")
    if records["census"]["direct_call_count"] != 4:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 4:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_record_reset_51d80_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 conditional record reset 0x5d51d80', '', '## Bounded question', '', 'What does routine `0x5d51d80` (FDE `0x5d51d80..0x5d51e6e`,', '238 bytes) do to a record, and under what conditions does it', 'act at all?', '', '## Answer, pinned to the target', '', 'The routine takes two arguments -- an object pointer in `rdi`', 'and a record pointer in `rsi` -- and proceeds only when BOTH', 'gates pass:', '', '1. The byte at record `+0x00` is non-zero. When it is zero the', '   routine returns at once and the object flag is never read.', '2. The byte at object `+0x333` is zero. When it is non-zero the', '   routine returns at once, with no build, emit, disposal or', '   reset.', '', 'On the proceed path, end to end, in order:', '', '1. **Build.** Call `0x61cfed0` with the stack temp slot and the', '   record. The callee is opaque here; what is pinned is that it', '   fills a 32-byte string-shaped temp at `rsp` (pointer at', '   `+0x00`, capacity-or-inline-buffer at `+0x10`).', '2. **Emit.** Call `0x5fcf060` with five arguments, in order:', '   `2`, the object field at `+0x360` (by address, not by', '   value), the format string `"[%s:755] Ignoring error %s"` at', '   `0x446402`, the file string `"db/db_impl/db_impl.cc"` at', "   `0x4451b9`, and the temp string's pointer. The callee is", '   opaque; only the argument list and order are pinned.', '3. **Temp disposal**, by the std::string SSO rule: if the temp', "   pointer differs from the temp's own `+0x10` slot address", '   (heap form), delete it with size capacity `+ 1`, capacity', '   read from the `+0x10` slot; inline form frees nothing. The', '   temp size field at `+0x08` is never read by this routine.', '4. **Record reset**: save the pointer at record `+0x08`, then', '   write zero to record `+0x00` (4 bytes), `+0x04` (2 bytes)', '   and `+0x08` (8 bytes).', '5. **Conditional delete[]**: if the saved `+0x08` pointer was', '   non-null, delete[] it -- the binary reaches delete[] through', '   a tail jump to `0x63f0dc0`, identical in observable effect.', '   A null saved pointer returns with no delete.', '', "The routine's own control transfers are exactly four direct", 'calls (build, emit, operator delete for the temp, and the', 'stack-canary failure call), two direct tail jumps out (to', 'delete[] and to the cleanup block), and no indirect transfer', 'of any kind. Its landing-pad entry at `0x5d51e62` lies inside', 'the FDE range and jumps to the cleanup block at', '`0x5d51d54..0x5d51d7f`, just before the routine (after one', '`int3` byte at `0x5d51d53`); that block disposes the temp', 'string and resumes unwinding. It is recorded, not modelled as', 'a normal return.', '', '## Consumers (site-only)', '', 'The census finds exactly four direct call sites, no tail', 'jumps:', '', '- `0x5e626e4`, inside caller `0x5e62530..0x5e62954`.', '- `0x5e628f0`, inside the same caller.', '- `0x5e69a0b`, inside caller `0x5e68fd0..0x5e6b82a`.', '- `0x5e6a932`, inside the same caller.', '', 'Only the sites and FDE ranges are claimed; caller argument', 'setup is not pinned here.', '', '## NOT claimed', '', 'What the build or emit callees do with their arguments, what', 'the object or record denote, what the `+0x360` field denotes', 'beyond being passed by address, caller semantics beyond sites', 'and FDE ranges, or behaviour on dangling pointers or a null', 'object/record pointer (the routine reads record `+0x00`', 'unconditionally, so the model raises on a null pointer, stated', 'openly). The neighbouring routines are not part of this claim.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x5d51d80 --stop-address=0x5d51e6e work/hl-node-115.bin`.', '  Instruction-level detail lives only in this excerpt text, not', '  in `records.json`, which carries semantic records only.', '  Mnemonics in the excerpt (including `endbr64` at the routine', '  entry and at the landing-pad entry) are genuine instructions', '  present in the target binary, not placeholders; `verify.py`', '  checks every excerpt instruction byte-for-byte against the', '  raw binary and against a fresh objdump run.', '- `frames.txt`: the routine FDE line and the two caller FDE', '  lines, from `readelf --debug-dump=frames`.', '- `callers.tsv`: all four call sites with their caller FDE', '  ranges, reproduced by `census.py`.', '- `relocations.txt`: empty -- no RELATIVE relocation mentions', '  the routine address.', '- `records.json`: semantic records only (gates, build/emit', '  argument lists, disposal rule, reset order, census counts).', "- `verify.py`, `export_excerpts.py`, `census.py`: the packet's", '  own runnable checkers, committed in the packet.', '', '## Reproduce', '', 'From the repository root, with GNU objdump/readelf (Binutils', '2.42) and Python 3.12.3:', '', '- `python3 research/work-items/RE-001-record-reset-51d80-115/export_excerpts.py`', '- `python3 research/work-items/RE-001-record-reset-51d80-115/census.py`', '- `python3 research/work-items/RE-001-record-reset-51d80-115/verify.py`', '- `python3 tests/test_record_reset_51d80_115.py`', '', 'Repository-wide gates (`make verify`, `make test`,', '`make catalogue-check`) are not claimed here: the baseline on', 'this machine is affected by missing LFS material and by the', 'absence of cargo/rustc, and this packet changes no', "repository-wide behaviour. Only this packet's checker and the", 'new model tests are claimed green.', '', '## Concrete next step', '', 'What the two callers do with the object before and after', 'calling this routine, and what the build callee at `0x61cfed0`', 'writes into the temp from the record, are the open follow-ups;', 'neither is claimed here.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    check_digest()
    check_manifest()
    check_excerpts()
    check_spots()
    check_frames()
    check_relocations()
    check_census()
    check_records()
    check_model_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
