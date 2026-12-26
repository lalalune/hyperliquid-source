"""Checker for the RE-001-tree-teardown-48str-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-tree-teardown-48str-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges against a fresh frame dump;
the empty relocation set against a fresh relocation dump;
census consistency (callers.tsv against a fresh scan: teardown
3 calls, 0 tail jumps, no stored qwords, no RELATIVE addends)
and each callers.tsv caller function against the smallest
enclosing FDE range from a fresh frame dump; the semantic
records; and the model tests.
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
    ("main.txt", 0x5D4D890, 0x5D4DBED),
    ("pads.txt", 0x5D4DBED, 0x5D4DC00),
]

EXPECTED_CALLS = {
    0x5D4D890: ["0x5d4d934", "0x5d65dc4", "0x5d66265"],
}

EXPECTED_JUMPS = {0x5D4D890: []}

SPOT_BYTES = {
    0x5D4D934: "e857ffffff",
    0x5D65DC4: "e8c77afeff",
    0x5D4D9A0: "be48000000",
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
    expected = {"README.md", "records.json", "main.txt", "pads.txt",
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
    for want in ("pc=0000000005d4d890..0000000005d4dbed",
                 "pc=0000000005d65d7a..0000000005d65e04",
                 "pc=0000000005d65e10..0000000005d6650b",
                 "pc=00000000060d52f0..00000000060d5385"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D4D890,):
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
    if records["routine"]["address"] != "0x5d4d890":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d4d890..0x5d4dbed":
        fail("records routine FDE mismatch")
    if records["census"]["direct_call_count"] != 3:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["node"]["size_bytes"] != 72:
        fail("records node size mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_tree_teardown_48str_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_FRAMES_EXACT = ['00349110 0000000000000048 00349114 FDE cie=00000000 pc=0000000005d4d890..0000000005d4dbed', '00733d2c 0000000000000050 00003b00 FDE cie=00730230 pc=0000000005d65e10..0000000005d6650b', '00733d80 0000000000000020 00003b54 FDE cie=00730230 pc=0000000005d65d7a..0000000005d65e04', '007607f0 000000000000002c 000305c4 FDE cie=00730230 pc=00000000060d52f0..00000000060d5385']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'census': {'direct_call_callers': ['0x5d4d890..0x5d4dbed', '0x5d65d7a..0x5d65e04', '0x5d65e10..0x5d6650b'], 'direct_call_count': 3, 'direct_call_sites': ['0x5d4d934', '0x5d65dc4', '0x5d66265'], 'relative_addend_count': 0, 'stored_qword_count': 0, 'tail_jump_count': 0}, 'landing_pad': {'address_range': '0x5d4dbee..0x5d4dbfa', 'semantics': 'the block immediately following the routine FDE range calls the 0x60d52f0 wrapper (a pthread_mutex_unlock wrapper, FDE 0x60d52f0..0x60d5385) with r15, then _Unwind_Resume with rbx; it runs only on the unwind path, never on the normal path, and the identity of any lock it releases is not claimed'}, 'node': {'fields': {'child': "+0x18, first child or 0; the child's whole chain is destroyed before the node itself", 'next': "+0x10, next sibling or 0; loaded before the node's own deletes", 'string_capacity_inline_slot': "+0x38, capacity value for a heap string, and the inline slot address itself: the string is inline exactly when its pointer equals this slot's address", 'string_pointer': '+0x28, string pointer', 'untouched': '+0x00, +0x08, +0x20 and the string size slot +0x30 are never read or written by this routine'}, 'size_bytes': 72}, 'not_claimed': ['what the trees, nodes, or strings denote', 'caller semantics beyond the site addresses and the caller FDE ranges', 'the identity of any lock released by the landing-pad block, or any lock held on the normal path (the normal path acquires none)', 'behavior on cyclic or dangling structures, where the binary loops or dereferences unchecked; the model raises instead'], 'order': ['null head returns immediately and destroys nothing', "for each node in the +0x10 chain, in order: destroy the node's whole +0x18 child chain first (the first eight child-chain levels are unrolled inline; deeper levels go through the self-recursion at 0x5d4d934, which takes the deep node's +0x18 child-chain head)", "then dispose the node's string: nothing for an inline string, delete(pointer, capacity + 1) for a heap string", 'then delete the node itself with size 0x48', 'then advance to the +0x10 successor loaded before the deletes', 'net order is post-order: children before parent, siblings in chain order, each node exactly once on a well-formed tree'], 'recursion': {'rule': "the self-recursion at 0x5d4d934 destroys the sibling chain starting at the argument node, so at the deepest unrolled level it destroys the deep node's child chain before that node itself is deleted", 'site': '0x5d4d934'}, 'routine': {'address': '0x5d4d890', 'arguments': ['head node pointer in rdi'], 'fde': '0x5d4d890..0x5d4dbed', 'name': 'teardown of a chain of 0x48-byte single-string tree nodes', 'returns': 'void', 'size_bytes': 861}, 'string_dispose': {'heap': "delete(pointer, capacity + 1), where capacity is read from the node's +0x38 slot", 'inline': "no delete; inline exactly when the +0x28 pointer equals the node's own +0x38 slot address", 'size_never_read': 'the string size slot +0x30 is never read'}, 'task': 'RE-001'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def main():
    if frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')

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
