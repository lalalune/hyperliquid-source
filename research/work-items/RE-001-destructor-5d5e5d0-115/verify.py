"""Checker for the RE-001-destructor-5d5e5d0-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-destructor-5d5e5d0-115/verify.py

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
scan: destructor 12 calls, 0 tail jumps, no stored qwords, no
RELATIVE addends) and each callers.tsv caller function against
the smallest enclosing FDE range from a fresh frame dump;
the semantic records; and the model tests.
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
    ("main.txt", 0x5D5E5D0, 0x5D5E852),
]

EXPECTED_CALLS = {
    0x5D5E5D0: ["0x5d802e7", "0x5ec4fc7", "0x5ec5a53", "0x5ec5a8d",
                "0x5ec5b9b", "0x5ec6c6d", "0x5ee7337", "0x5ee736e",
                "0x5ee738c", "0x5ee73fb", "0x5ee7478", "0x5ee8830"],
}

EXPECTED_JUMPS = {0x5D5E5D0: []}

SPOT_BYTES = {
    0x5D5E648: "e883e9feff",
    0x5D5E654: "e877e9feff",
    0x5D5E846: "e935256900",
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
    for want in ("pc=0000000005d5e5d0..0000000005d5e852",
                 "pc=0000000005d4cfd0..0000000005d4d041"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D5E5D0,):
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
    for want in ("routine 0x5d5e5d0: stored qwords: []",
                 "routine 0x5d5e5d0: RELATIVE addends: 0"):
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
    if records["routine"]["address"] != "0x5d5e5d0":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d5e5d0..0x5d5e852":
        fail("records routine FDE mismatch")
    if records["census"]["direct_call_count"] != 12:
        fail("records census call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["field_order"]["trees"] != ["0x318", "0x2e8"]:
        fail("records tree order mismatch")
    if records["field_order"]["strings_before_trees"] != ["0x3b8", "0x398", "0x368"]:
        fail("records leading string order mismatch")
    if len(records["field_order"]["strings_after_trees"]) != 15:
        fail("records trailing string field count mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_destructor_5d5e5d0_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: map node #115 object destructor 0x5d5e5d0', '', '## Bounded question', '', 'Open PR #2409 mapped the 0x60-byte tree teardown at `0x5d4cfd0`', 'and recorded its call sites, and open PR #2415 mapped a', 'different object destructor (`0x5d50170`) that inlines the', 'per-node teardown loop — but neither pinned this destructor.', 'What does the routine at `0x5d5e5d0` (FDE', '`0x5d5e5d0..0x5d5e852`, 642 bytes) destroy end to end? It', 'destroys a whole object: three string fields, two tree lists', 'through the teardown, then fifteen more string fields.', '', '## Answer, stated literally', '', 'The routine takes one object pointer in `rdi` and returns void.', 'It writes nothing itself and never deletes the object itself.', 'Every effect is an operator delete (PLT `0x63f0d80`) or a call', 'to the `0x5d4cfd0` teardown, whose own semantics are pinned by', 'open PR #2409 and are referenced here, not re-claimed.', '', '### Order of destruction', '', '1. Three string fields, in this order: +0x3b8, +0x398, +0x368.', '2. The tree list at obj+0x318, by calling the teardown', '   (site `0x5d5e648`).', '3. The tree list at obj+0x2e8, by calling the teardown', '   (site `0x5d5e654`). A null list head is passed to the', '   teardown unchanged, which frees nothing for it (per #2409).', '4. Fifteen string fields, in descending offset order:', '   +0x2b8, +0x298, +0x278, +0x258, +0x238, +0x218, +0x1f8,', '   +0x1d8, +0x1b8, +0x198, +0x178, +0x158, +0x40, +0x20, +0x00.', '', '### String fields', '', 'Each field is a std::string-shaped triple: pointer at +X,', 'size at +X+0x08, capacity-or-inline at +X+0x10. The field is', 'inline exactly when its stored pointer equals the address of', 'its own capacity/inline slot (+X+0x10); in that case nothing', 'is freed. Otherwise the heap buffer is freed as', '`delete(ptr, capacity + 1)`. The last field (+0x00) reaches', 'the delete PLT by a tail jump (`0x5d5e846`); the effect is', "identical to the other fields' calls.", '', '### Tree lists (0x60-byte nodes, per #2409)', '', 'Node layout: tag dword at +0x00 (never read by the teardown),', 'link at +0x08 (never read by the teardown), next sibling at', '+0x10, child-list head at +0x18, string A at +0x20 (pointer', '+0x20, size +0x28, capacity-or-inline +0x30), string B at', '+0x40 (pointer +0x40, size +0x48, capacity-or-inline +0x50).', "The teardown's own destroy order (child subtree, string B,", 'string A, node delete 0x60, then the +0x10 successor) is', "#2409's claim, referenced here; this packet only pins that", 'this routine hands it the +0x318 and +0x2e8 list heads, in', 'that order, between the two string groups.', '', '### Call sites of this routine (census)', '', "Whole-file census, reproduced by the packet's census.py and", 're-run inside verify.py: the destructor has exactly 12 direct', 'calls, 0 tail jumps, 0 stored qwords, and 0 R_X86_64_RELATIVE', 'addends. All 12 sites are recorded by address and enclosing', 'FDE range in callers.tsv only; no caller semantics are', 'claimed for any of them. The first call site (`0x5d802e7`)', 'sits in `0x5d7fc80..0x5d8043e`, the same consumer function', '#2409 excerpted for the tree copy — again recorded as a', 'site only.', '', '## NOT claimed', '', '- What the object, its trees, its nodes, or its strings', '  denote.', '- Caller semantics beyond the recorded site addresses.', "- The teardown callee's own semantics (open PR #2409).", '- Behavior on cyclic or dangling trees: the model raises,', "  while the binary dereferences unchecked. The binary's", '  string-size fields are never read by the deletes (only the', '  capacity fields are, for the +1 sizes).', '', '## Evidence and environment', '', 'All extracted from the digest-verified node #115 work binary', '(SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,', '`work/hl-node-115.bin`, bound to', '`provenance/artifacts.json`). The packet holds the semantic', 'records.json only — no per-instruction mnemonic list;', 'instruction-level detail lives only in the whole-function', 'verbatim excerpt main.txt, exactly as objdump emitted it', '(mnemonics such as `endbr64` are genuine instructions', 'present in the target binary, not placeholders). The packet', 'additionally carries its own runnable verify.py, census.py,', 'and export_excerpts.py. Environment limits, stated honestly:', 'this VM has no cargo/rustc, no git-lfs, and no Ghidra/Java;', 'everything here was derived from objdump/readelf output on', 'the materialized #115 binary plus the Python model and its', 'tests, which verify.py re-runs.']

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
