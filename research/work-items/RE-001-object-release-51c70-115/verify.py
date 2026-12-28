"""Checker for the RE-001-object-release-51c70-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-object-release-51c70-115/verify.py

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
addends, 1 internal direct call, 0 internal direct tail jumps,
2 internal indirect calls, 1 internal indirect tail jump) and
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
    ("main.txt", 0x5D51C70, 0x5D51D05),
]

EXPECTED_CALLS = {
    0x5D51C70: ["0x5d84b1f"],
}

EXPECTED_JUMPS = {0x5D51C70: []}

EXPECTED_INTERNAL_CALLS = ["0x5d51ccc"]
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = ["0x5d51c87", "0x5d51caf"]
EXPECTED_INTERNAL_INDIRECT_JUMPS = ["0x5d51ce5"]

SPOT_BYTES = {
    0x5D51C70: "f30f1efa",
    0x5D51CA0: "488b3b",
    0x5D51CE5: "ffe0",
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
    for target in (0x5D51C70,):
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
    if records["routine"]["address"] != "0x5d51c70":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d51c70..0x5d51d05":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 149:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 1:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 0:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 2:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 1:
        fail("records internal indirect tail jump count mismatch")
    if records["writes"] != []:
        fail("records writes must be empty")
    if len(records["reads"]) != 5:
        fail("records read count mismatch")
    if records["census"]["direct_call_count"] != 1:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 1:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_object_release_51c70_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 composite object release 0x5d51c70', '', '## Bounded question', '', 'What does routine `0x5d51c70` (FDE `0x5d51c70..0x5d51d05`, 149 bytes)', 'release when it is called on an object, in what order, and what does', 'it leave alone?', '', '## Answer, pinned to the target', '', 'The routine releases one composite object, pointed to by `rdi`, in', 'four phases. It reads exactly five object fields and writes none of', 'them, and it never frees the object itself:', '', '| offset | width | role |', '| ------ | ----- | ---- |', '| `+0x00` | 8 bytes | head member pointer, released last |', '| `+0x08` | 8 bytes | vector begin pointer |', '| `+0x10` | 8 bytes | vector end pointer |', '| `+0x18` | 8 bytes | vector capacity-end pointer |', '| `+0x20` | 8 bytes | single member pointer, released first |', '', 'The sequence, in order:', '', '1. If the pointer at `+0x20` is non-null, release it: the routine', "   loads that member's first qword (its vtable pointer) and calls", '   the function pointer at vtable offset `+0x8` with the member', '   pointer as its argument. A null member is skipped.', '2. Walk the vector from `+0x08` (begin) to `+0x10` (end), one', '   8-byte element at a time, in order. Each non-null element is', '   released the same way (vtable slot `+0x8`, element pointer as', '   argument); null slots are skipped, not released.', '3. If the begin pointer at `+0x08` is non-null, delete the vector', '   buffer with operator `delete` (entry point `0x63f0d80`), with', '   size equal to the capacity end at `+0x18` minus begin, in', '   bytes. If begin is null, no delete happens, even when the loop', '   above was empty; if begin is non-null but the vector is empty,', '   the delete still runs with the capacity size.', '4. If the pointer at `+0x00` is non-null, release it the same way', '   -- but via an indirect tail jump to vtable slot `+0x8`, so', "   that release returns directly to this routine's caller. If it", '   is null, the routine simply returns.', '', 'The bytes after the FDE range (`0x5d51d05..0x5d51d10`) are int3', 'padding, not a landing-pad block, and the next FDE is a separate', 'routine.', '', '## Consumers (site-only)', '', 'The census finds exactly one direct call site, `0x5d84b1f`, inside', 'the caller function `0x5d8479c..0x5d85475`. At that site the', "argument is the caller's object field at base `+0xd08`", '(`lea 0xd08(%rbx), %rdi` immediately before the call). Caller', 'semantics beyond the site and FDE range are not claimed.', '', '## NOT claimed', '', 'What the object, its head, its single member, or its vector', 'elements denote; what the slot `+0x8` release functions do', 'internally (the binary pins only that they are invoked, with the', "member pointer as argument, in this order); the object's size", 'beyond the five fields read; caller semantics beyond the site and', 'FDE range; behaviour on dangling pointers, a vector whose end is', 'before its begin, or a capacity end before begin (the model raises', "on malformed inputs, stated openly); the release functions'", 'internals beyond the slot called.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x5d51c70 --stop-address=0x5d51d05 work/hl-node-115.bin`.', '  Instruction-level detail lives only in that excerpt text, never as', '  a per-instruction list in records.json. The opening `endbr64`', '  (bytes `f3 0f 1e fa`) is a genuine instruction present in the', '  target binary, not a placeholder.', '- `records.json`: semantic records only (reads, order, census).', '- `frames.txt`: FDE lines for the routine and its single caller', '  function. `callers.tsv`: the one direct call site with its', '  smallest enclosing caller FDE range. `relocations.txt` is empty:', '  no relocation record mentions this routine.', "- Census method note: the routine's own control transfers are", '  classified from one linear disassembly of the whole routine', '  range (true instruction starts only). A raw byte scan of the', '  range misreports the `0xe9` operand byte of the jne at', '  `0x5d51cb5` as a tail jump at `0x5d51cb6`; that site is not a', '  real instruction and is not counted. The external call census', '  still uses the exhaustive executable-segment E8/E9 scan with', '  objdump confirmation per candidate, and its one site', '  (`0x5d84b1f`) was confirmed as a real `call 0x5d51c70`', '  instruction by a direct dump.', '- `verify.py` re-checks the digest, the manifest, excerpt', '  regeneration byte-for-byte against a fresh objdump run, every', '  excerpt instruction byte-for-byte against the raw binary, the FDE', '  ranges, the empty relocation set, the census, the records, and', '  the model tests. `census.py` reproduces the census;', '  `export_excerpts.py` regenerates `main.txt`.', '- Model: `tools/object_release_51c70_115.py`, tested by', '  `tests/test_object_release_51c70_115.py`.', '', '## Reproduce', '', 'Working directory: the repository root. Tools, all from this run:', '', '- GNU objdump (GNU Binutils for Ubuntu) 2.42, invoked as', '  `objdump -d --start-address=0x5d51c70 --stop-address=0x5d51d05 work/hl-node-115.bin`', '- GNU readelf (GNU Binutils for Ubuntu) 2.42, invoked as', '  `readelf --debug-dump=frames work/hl-node-115.bin` and', '  `readelf -r work/hl-node-115.bin`', '- Python 3.12.3 for `census.py`, `verify.py`,', '  `export_excerpts.py`, and the model tests', '- Input: `work/hl-node-115.bin`, SHA-256 as above; no execution of', '  the target binary, no network, no side effects beyond writing', '  the packet files listed in MANIFEST.sha256.', '', '## Verification scope and next step', '', "This packet's own checker (`verify.py`) and the model tests are", 'run before submission and must print ALL CHECKS PASSED and the', 'model check count. Repository-wide gates (`make verify`,', '`make test`, `make catalogue-check`) are not claimed here: they', 'cover the whole tree, and their baseline on this VM is affected', 'by missing LFS material and the absence of cargo/rustc, which', 'are pre-existing environment limits, not results of this change.', 'The next question is: what object owns the `+0xd08` field passed', 'at the single call site `0x5d84b1f`, and what do its `+0x00` and', '`+0x20` members denote in that caller?']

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
