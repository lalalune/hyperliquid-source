"""Checker for the RE-001-stats-emit-52020-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-stats-emit-52020-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 1
direct call, 0 tail jumps, no stored qwords, no RELATIVE
addends, 3 internal calls, 1 internal direct tail jump,
1 internal indirect call, 0 internal indirect tail jumps) and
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
    ("main.txt", 0x5D52020, 0x5D520C1),
]

EXPECTED_CALLS = {
    0x5D52020: ["0x5d7e339"],
}

EXPECTED_JUMPS = {0x5D52020: []}

EXPECTED_INTERNAL_CALLS = ["0x5d52078", "0x5d52094", "0x5d520b0"]
EXPECTED_INTERNAL_JUMPS = ["0x5d520bc"]
EXPECTED_INTERNAL_INDIRECT_CALLS = ["0x5d52052"]
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D52020: "f30f1efa",
    0x5D5202A: "488bb748050000",
    0x5D52052: "ff90e8000000",
    0x5D52078: "e8e3cf2700",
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
    for target in (0x5D52020,):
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
    if records["routine"]["address"] != "0x5d52020":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d52020..0x5d520c1":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 161:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 3:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 1:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 1:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["gate"]["field"] != "object +0x548":
        fail("records gate field mismatch")
    if records["emit"]["level"] != 1:
        fail("records emit level mismatch")
    if records["emit"]["format"] != "[%s:774] STATISTICS:\n %s":
        fail("records emit format mismatch")
    if records["emit"]["file"] != "db/db_impl/db_impl.cc":
        fail("records emit file mismatch")
    if records["emit"]["sink"] != "object +0x360 by address":
        fail("records emit sink mismatch")
    if records["produce"]["vtable_slot"] != "0xe8":
        fail("records produce slot mismatch")
    if records["census"]["direct_call_count"] != 1:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 3:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_stats_emit_52020_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 statistics emit 0x5d52020', '', '## Bounded question', '', 'What does routine `0x5d52020` (FDE `0x5d52020..0x5d520c1`,', '161 bytes) do with the object field at `+0x548`, and what does', 'it emit when that field is present?', '', '## Answer, pinned to the target', '', 'The routine takes one argument -- an object pointer in `rdi` --', 'and returns void. End to end, in order:', '', '1. **Gate.** Read the pointer at object `+0x548`. When it is', '   null the routine returns at once: no produce call, no emit', '   call, no disposal, nothing else read.', '2. **Produce.** When the `+0x548` pointer is non-null, call the', '   virtual method at vtable slot `0xe8` (the 29th pointer) of', '   that object, with the stack temp slot at `rsp` as the hidden', '   string-result slot and the `+0x548` pointer itself as the', '   object argument (the System V C++ by-value-return shape:', '   result slot in `rdi`, object in `rsi`). The callee is opaque', '   here; what is pinned is that it fills a 32-byte string-shaped', '   temp at `rsp` (pointer at `+0x00`, capacity-or-inline-buffer', '   at `+0x10`).', '3. **Emit.** Call `0x5fcf060` with five arguments, in order:', '   `1`, the object field at `+0x360` (by address, not by', '   value), the format string `"[%s:774] STATISTICS:\\n %s"` at', '   `0x4350a5`, the file string `"db/db_impl/db_impl.cc"` at', "   `0x4451b9`, and the temp string's pointer. The callee is", '   opaque; only the argument list and order are pinned. The', '   argument shape matches the emit call of the neighbouring', '   record-reset routine (level, sink by address, format, file,', '   value), with level `1` here instead of `2`.', '4. **Temp disposal**, by the std::string SSO rule: if the temp', "   pointer differs from the temp's own `+0x10` slot address", '   (heap form), delete it with size capacity `+ 1`, capacity', '   read from the `+0x10` slot; inline form frees nothing. The', '   temp size field at `+0x08` is never read by this routine.', '', "The routine's own control transfers are exactly three direct", 'calls (emit, operator delete for the temp, and the', 'stack-canary failure call), one direct tail jump out (to the', 'cleanup block), and one indirect call (the virtual produce', 'call); it has no indirect tail jump. Its landing-pad entry at', '`0x5d520b5` lies inside the FDE range, saves the incoming', 'value in `rbx`, and jumps to the cleanup block at', '`0x5d51fec..0x5d52011`, just before the routine (after `int3`', 'padding at `0x5d52011..0x5d52020`); that block disposes the', 'temp string and resumes unwinding. It is recorded, not', 'modelled as a normal return. Bytes after the FDE range', '(`0x5d520c1..0x5d520d0`) are `int3` padding, not a', 'landing-pad block.', '', '## Consumers (site-only)', '', 'The census finds exactly one direct call site, no tail jumps:', '', '- `0x5d7e339`, inside caller `0x5d7dfc0..0x5d7e627`.', '', 'Only the site and FDE range are claimed; caller argument', 'setup is not pinned here.', '', '## NOT claimed', '', 'What the virtual produce callee computes, what the `+0x548`', 'object or the `+0x360` sink denote, how the emit callee', 'combines its arguments internally, caller semantics beyond the', 'site and FDE range, or behaviour on dangling pointers or a', 'null object pointer (the routine reads `+0x548`', 'unconditionally, so the model raises on a null object, stated', 'openly). The neighbouring routines are not part of this claim.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x5d52020 --stop-address=0x5d520c1 work/hl-node-115.bin`.', '  Instruction-level detail lives only in this excerpt text, not', '  in `records.json`, which carries semantic records only.', '  Mnemonics in the excerpt (including `endbr64` at the routine', '  entry and at the landing-pad entry) are genuine instructions', '  present in the target binary, not placeholders; `verify.py`', '  checks every excerpt instruction byte-for-byte against the', '  raw binary and against a fresh objdump run.', '- `frames.txt`: the routine FDE line, the cleanup-block FDE', '  line, and the caller FDE line, from', '  `readelf --debug-dump=frames`.', '- `callers.tsv`: the one call site with its caller FDE range,', '  reproduced by `census.py`.', '- `relocations.txt`: empty -- no RELATIVE relocation mentions', '  the routine address.', '- `records.json`: semantic records only (gate, produce', '  argument list, emit argument list, disposal rule, census', '  counts).', "- `verify.py`, `export_excerpts.py`, `census.py`: the packet's", '  own runnable checkers, committed in the packet.', '', '## Reproduce', '', 'From the repository root, with GNU objdump/readelf (Binutils', '2.42) and Python 3.12.3:', '', '- `python3 research/work-items/RE-001-stats-emit-52020-115/export_excerpts.py`', '- `python3 research/work-items/RE-001-stats-emit-52020-115/census.py`', '- `python3 research/work-items/RE-001-stats-emit-52020-115/verify.py`', '- `python3 tests/test_stats_emit_52020_115.py`', '', 'Repository-wide gates (`make verify`, `make test`,', '`make catalogue-check`) are not claimed here: the baseline on', 'this machine is affected by missing LFS material and by the', 'absence of cargo/rustc, and this packet changes no', "repository-wide behaviour. Only this packet's checker and the", 'model tests are claimed.', '', '## Next step', '', 'The single caller at `0x5d7e339` and the virtual produce', 'callee behind slot `0xe8` are the natural follow-ups: what', 'string the slot produces, and what the caller does around', 'this emit.']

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
