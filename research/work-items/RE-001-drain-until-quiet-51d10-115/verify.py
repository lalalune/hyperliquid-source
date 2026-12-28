"""Checker for the RE-001-drain-until-quiet-51d10-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-drain-until-quiet-51d10-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 2
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends, 1 internal call, 0 internal direct tail jumps,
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
    ("main.txt", 0x5D51D10, 0x5D51D53),
]

EXPECTED_CALLS = {
    0x5D51D10: ["0x5d5b8d5", "0x5d68e05"],
}

EXPECTED_JUMPS = {0x5D51D10: []}

EXPECTED_INTERNAL_CALLS = ["0x5d51d33"]
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D51D10: "f30f1efa",
    0x5D51D15: "488daf100a0000",
    0x5D51D33: "e878af3100",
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
    for target in (0x5D51D10,):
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
    if records["routine"]["address"] != "0x5d51d10":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d51d10..0x5d51d53":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 67:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 1:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 0:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["writes"] != []:
        fail("records writes must be empty")
    if len(records["reads"]) != 2:
        fail("records read count mismatch")
    if records["census"]["direct_call_count"] != 2:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 1:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_drain_until_quiet_51d10_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 drain-until-quiet 0x5d51d10', '', '## Bounded question', '', 'What does routine `0x5d51d10` (FDE `0x5d51d10..0x5d51d53`, 67 bytes)', 'do to an object before it returns, and when exactly does it stop', 'calling the worker at `0x606ccb0`?', '', '## Answer, pinned to the target', '', 'The routine takes one argument -- an object pointer in `rdi` --', 'writes nothing itself, and returns the original object pointer.', 'Between entry and return it runs one loop, end to end: it keeps', "calling the worker at `0x606ccb0` with the object's field at", "`+0xa10` (the field's address, taken with `lea`) until the", 'object is quiet, where quiet means BOTH pending indicators are', 'zero:', '', '- the qword at object `+0x1430`, and', '- the dword at object `+0x143c`.', '', 'The check order, per iteration, is what makes the behaviour', 'observable:', '', '1. Read the `+0x1430` qword first. If it is non-zero, call the', '   worker immediately and start a new iteration -- the dword at', '   `+0x143c` is NOT read on this iteration.', '2. Only when the qword reads zero, read the `+0x143c` dword. If', '   it is non-zero, call the worker and start a new iteration.', '3. Only when one iteration reads a zero qword and then a zero', '   dword does the routine return, with no further call.', '', 'The loop has no iteration bound in the binary: a worker that', 'never clears both fields never returns. That unboundedness is', 'stated openly, not smoothed over -- the model takes the worker', 'as a caller-supplied callable and pins only the loop contract.', '', 'Fields read, and nothing else:', '', '| offset | width | role |', '| ------ | ----- | ---- |', "| `+0xa10` | address only | worker argument; the field's contents are not read by this routine |", '| `+0x1430` | 8 bytes | pending qword; read first on every iteration |', '| `+0x143c` | 4 bytes | pending dword; read only when the qword is zero |', '', "The routine's own control transfers are exactly one direct call", '(to the worker), three direct jumps that all land inside itself', '(the entry jump to the loop head and the two jumps back to the', 'worker-call block), and no tail jump out. It has no landing-pad', 'block inside its FDE range; the bytes after the range', '(`0x5d51d53..0x5d51d80`) are int3 padding followed by a separate', "routine's landing-pad block, not part of this routine.", '', '## Consumers (site-only)', '', 'The census finds exactly two direct call sites, no tail jumps:', '', '- `0x5d5b8d5`, inside caller `0x5d5b7f0..0x5d5bbe1`. Only the', '  site and FDE range are claimed.', '- `0x5d68e05`, inside caller `0x5d68dc0..0x5d6980a`. Same: only', '  the site and FDE range are claimed.', '', '## NOT claimed', '', 'What the worker at `0x606ccb0` does, what the two pending fields', 'denote, what the `+0xa10` field denotes, what the callers do', 'before or after calling this routine, or behaviour on dangling', 'pointers or a null object pointer (the routine reads `+0x1430`', 'through the pointer unconditionally, so the model raises on a', 'null object, stated openly). The neighbouring routines, including', 'the `0x5d51d80` routine that starts after the padding, are not', 'part of this claim.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x5d51d10 --stop-address=0x5d51d53 work/hl-node-115.bin`.', '  Instruction-level detail lives only in that excerpt text, never as', '  a per-instruction list in records.json. The opening `endbr64`', '  (bytes `f3 0f 1e fa`) is a genuine instruction present in the', '  target binary, not a placeholder.', '- `records.json`: semantic records only (loop contract, branches,', '  reads, census).', '- `frames.txt`: FDE lines for the routine and its two caller', '  functions. `callers.tsv`: the two direct call sites with their', '  smallest enclosing caller FDE ranges. `relocations.txt` is empty:', '  no relocation record mentions this routine.', '- Census method: the external call census uses the exhaustive', '  executable-segment E8/E9 scan with objdump confirmation per', '  candidate; both sites were confirmed as real calls to', "  `0x5d51d10` by direct dumps. The routine's own control", '  transfers are classified from one linear disassembly of the', '  whole routine range (true instruction starts only).', '- `verify.py` re-checks the digest, the manifest, excerpt', '  regeneration byte-for-byte against a fresh objdump run, every', '  excerpt instruction byte-for-byte against the raw binary, the FDE', '  ranges, the empty relocation set, the census, the records, and', '  the model tests. `census.py` reproduces the census;', '  `export_excerpts.py` regenerates `main.txt`.', '- Model: `tools/drain_until_quiet_51d10_115.py`, tested by', '  `tests/test_drain_until_quiet_51d10_115.py`.', '', '## Reproduce', '', 'Working directory: the repository root. Tools, all from this run:', '', '- GNU objdump (GNU Binutils for Ubuntu) 2.42, invoked as', '  `objdump -d --start-address=0x5d51d10 --stop-address=0x5d51d53 work/hl-node-115.bin`', '- GNU readelf (GNU Binutils for Ubuntu) 2.42, invoked as', '  `readelf --debug-dump=frames work/hl-node-115.bin` and', '  `readelf -r work/hl-node-115.bin`', '- Python 3.12.3 for `census.py`, `verify.py`,', '  `export_excerpts.py`, and the model tests', '- Input: `work/hl-node-115.bin`, SHA-256 as above; no execution of', '  the target binary, no network, no side effects beyond writing', '  the packet files listed in MANIFEST.sha256.', '', '## Verification scope and next step', '', "This packet's own checker (`verify.py`) and the model tests are", 'run before submission and must print ALL CHECKS PASSED and the', 'model check count. Repository-wide gates (`make verify`,', '`make test`, `make catalogue-check`) are not claimed here: they', 'cover the whole tree, and their baseline on this VM is affected', 'by missing LFS material and the absence of cargo/rustc, which', 'are pre-existing environment limits, not results of this change.', 'The next question is: what does the worker at `0x606ccb0` do to', 'the object on each call -- which of the two pending fields it', 'clears, and in what order -- and what do the two caller', 'functions do around this drain?']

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
