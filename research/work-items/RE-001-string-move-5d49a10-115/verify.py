"""Checker for the RE-001-string-move-5d49a10-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-string-move-5d49a10-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges against a fresh frame dump;
the empty relocation set against a fresh relocation dump;
census consistency (callers.tsv against a fresh whole-file
scan: routine 11 calls, 0 tail jumps, no stored qwords, no
RELATIVE addends) and each callers.tsv caller function
against the smallest enclosing FDE range from a fresh frame
dump; the semantic records; and the model tests.
Prints ALL CHECKS PASSED on success, else raises.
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
    ("main.txt", 0x5D49A10, 0x5D49AE8),
]

EXPECTED_CALLS = {
    0x5D49A10: ["0x5d4f178", "0x5d4f7d7", "0x5d4f8ac", "0x5d63d98",
                "0x5d69ded", "0x5d755bb", "0x5d755d0", "0x5d759a3",
                "0x5d7aae1", "0x5d7c854", "0x5d7cd3b"],
}

EXPECTED_JUMPS = {0x5D49A10: []}

SPOT_BYTES = {
    0x5D49A38: "48897500",
    0x5D49AA0: "e8bb6f6a00",
    0x5D49AC8: "0fb606",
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
                "frames.txt", "relocations.txt",
                "callers.tsv", "export_excerpts.py",
                "census.py", "verify.py"}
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
            # Executable LOAD segment: file offset = vaddr - 0x1000.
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
    for want in ("pc=0000000005d49a10..0000000005d49ae8",
                 "pc=0000000005d4ed40..0000000005d4f3fd",
                 "pc=0000000005d4f400..0000000005d4f96e",
                 "pc=0000000005d63c00..0000000005d63e17",
                 "pc=0000000005d69a00..0000000005d6a6d9",
                 "pc=0000000005d74aa0..0000000005d764c8",
                 "pc=0000000005d7a810..0000000005d7ae0c",
                 "pc=0000000005d7b620..0000000005d7d442"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D49A10,):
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
    if records["routine"]["address"] != "0x5d49a10":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d49a10..0x5d49ae8":
        fail("records routine FDE mismatch")
    if records["census"]["direct_call_count"] != 11:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["layout"]["max_inline_size"] != 15:
        fail("records inline size mismatch")


def check_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_string_move_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT)
    if "0 failed" not in out.stdout:
        fail("model tests did not pass: %s" % out.stdout)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 string move helper 0x5d49a10', '', 'Task ID: RE-001. Bounded question: what does the 216-byte helper at', '0x5d49a10 do when it is given a destination string object and a', 'source string object?', '', '## Layout', '', 'A string object is three fields: a pointer at +0x00, a size at', '+0x08, and a capacity-or-inline slot at +0x10. The object is', 'inline (short-string optimization) exactly when its pointer', 'equals its own +0x10 address; otherwise the pointer names a', 'heap buffer whose usable length is capacity + 1 (the extra', 'byte holds the NUL). The helper takes the destination in rdi', 'and the source in rsi and returns nothing meaningful.', '', '## Semantics (traced branch by branch from main.txt)', '', '* Heap source (source pointer != source +0x10 address): the', "  destination takes over the source's heap buffer, size, and", '  capacity. The source is left empty, and how it is left', '  empty depends on the destination it displaced:', '  * destination was heap-allocated: the source takes the', "    destination's old heap buffer and its capacity; that", '    buffer keeps its bytes except byte 0, which is set to', '    NUL; the source size becomes 0.', '  * destination was inline, or its pointer was null: the', '    source becomes an empty inline string -- its pointer', '    becomes its own +0x10 address, its size becomes 0, and', '    byte 0 of its inline buffer is set to NUL. The', "    destination's old inline bytes are simply abandoned;", '    nothing is freed for them, because inline storage needs', '    no free.', '* Inline source (source pointer == source +0x10 address):', '  the destination keeps its own buffer and capacity, and', "  the source's bytes are copied into it. An empty source", '  writes only the NUL; a one-byte source takes the', '  single-byte fast path (one load, one store) with the', '  same effect; longer sources go through memcpy. The', '  destination size becomes the source size, a NUL is', '  written just past the copied bytes, and the source is', '  left empty: size 0, byte 0 of its inline buffer NUL,', '  pointer and capacity unchanged. The copy always fits a', '  live destination: an inline source holds at most 15', '  bytes, and every live destination buffer holds at', '  least 16.', '* Self move (destination is the source object): the', '  string is emptied -- size 0 and byte 0 NUL, pointer and', '  capacity unchanged -- except that a null pointer', '  becomes the inline buffer address first. This is what', '  the code does on every self path (heap and inline', '  alike); it is recorded, not smoothed over.', '', 'The only library call in the routine is memcpy on the', 'inline-source copy path (plus the stack-canary failure', 'path, which never returns). Nothing is allocated or', 'freed by this routine itself: heap buffers only change', 'owners.', '', '## Evidence', '', '* `main.txt`: the whole routine 0x5d49a10..0x5d49ae8,', '  verbatim as objdump emits it, regenerated by', '  `export_excerpts.py` with:', '  `objdump -d --start-address=0x5d49a10 --stop-address=0x5d49ae8 work/hl-node-115.bin`', "* `frames.txt`: the routine's FDE line plus the FDE", '  lines of every caller function in `callers.tsv`.', '* `relocations.txt`: intentionally empty -- no', '  R_X86_64_RELATIVE record mentions 0x5d49a10.', '* `callers.tsv`: all 11 direct call sites with their', '  enclosing FDE ranges (caller semantics are NOT', "  claimed; the sites are recorded so the helper's", '  consumers can be found). The routine has no tail', '  jumps and no stored qwords anywhere in the binary.', '* `records.json`: semantic records only -- routine', '  identity, layout, branch rules, caller domains, and', '  census counts. Instruction-level detail lives only', '  in the verbatim excerpt text; the JSON carries no', '  per-instruction list.', '* `verify.py`: re-checks the artifact digest, the', '  manifest, excerpt regeneration byte-for-byte from a', '  fresh objdump run, every excerpt instruction', '  byte-for-byte against the raw binary, the FDE', '  ranges, the empty relocation set, the census', '  (callers.tsv against a fresh whole-file scan), the', '  records, and the model tests. It also spot-checks', '  three instructions byte-for-byte against a fresh', '  objdump run and the raw binary.', '* `tools/string_move_115.py` + `tests/test_string_move_115.py`:', '  the executable model and its 44 checks, covering', '  buffer exchange, inline copies (empty, one-byte,', '  15-byte), self-move emptying, the null-pointer', '  destination case, and the unchecked-path guards.', '', '## Artifact binding', '', 'All addresses are bound to the node #115 work binary', '`work/hl-node-115.bin`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,', 'matching the `artifacts/node/115/hl-node` entry in', '`provenance/artifacts.json`.', '', '## Not claimed', '', 'What the strings denote, the semantics of the eleven', 'caller functions beyond their addresses and FDE', 'ranges, behavior on cyclic or dangling buffers, and', "anything about the neighbouring routines (0x5d49a10's", 'callers include the large map routines at 0x5d4ed40', 'and 0x5d4f400, whose wider behavior is not mapped', 'here). The model raises on a null destination', 'pointer on the copy path and on a destination buffer', 'too small for the copy; the binary dereferences', 'unchecked there, but no live string hits either path.']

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
    check_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
