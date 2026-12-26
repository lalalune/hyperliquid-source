"""Checker for the RE-001-tree-assign-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-tree-assign-115/verify.py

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
scan: rebuilder 3 calls, assign 4 calls, 0 tail jumps, no
stored qwords, no RELATIVE addends for either) and each
callers.tsv caller function against the smallest enclosing
FDE range from a fresh frame dump; the semantic records;
and the model tests.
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
    ("rebuilder.txt", 0x5D4E6A0, 0x5D4EA62),
    ("assign.txt", 0x5D4EA90, 0x5D4EC32),
]

EXPECTED_CALLS = {
    0x5D4E6A0: ["0x5d4e768", "0x5d4e851", "0x5d4eb1e"],
    0x5D4EA90: ["0x5d56a7f", "0x5d56a93", "0x5d80c27", "0x5d80c3b"],
}

EXPECTED_JUMPS = {0x5D4E6A0: [], 0x5D4EA90: []}

SPOT_BYTES = {
    0x5D4E6C9: "48894208",
    0x5D4E9A8: "488b5010",
    0x5D4EB89: "488b6b10",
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
    expected = {"README.md", "records.json", "rebuilder.txt",
                "assign.txt", "frames.txt", "relocations.txt",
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
    for want in ("pc=0000000005d4e6a0..0000000005d4ea62",
                 "pc=0000000005d4ea90..0000000005d4ec32",
                 "pc=0000000005d4cfd0..0000000005d4d041",
                 "pc=0000000005d56320..0000000005d56f45",
                 "pc=0000000005d80440..0000000005d81813"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D4E6A0, 0x5D4EA90):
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
    if records["rebuilder"]["address"] != "0x5d4e6a0":
        fail("records rebuilder address mismatch")
    if records["rebuilder"]["fde"] != "0x5d4e6a0..0x5d4ea62":
        fail("records rebuilder FDE mismatch")
    if records["assign"]["address"] != "0x5d4ea90":
        fail("records assign address mismatch")
    if records["assign"]["fde"] != "0x5d4ea90..0x5d4ec32":
        fail("records assign FDE mismatch")
    if records["census"]["rebuilder_direct_call_count"] != 3:
        fail("records rebuilder call count mismatch")
    if records["census"]["assign_direct_call_count"] != 4:
        fail("records assign call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["pool"]["pair"][0] != "pool[0] is the old root":
        fail("records pool pair mismatch")
    if records["orphan"]["example"] == "":
        fail("records orphan example missing")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_tree_assign_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_FRAMES_EXACT = ['00349084 0000000000000028 00349088 FDE cie=00000000 pc=0000000005d4cfd0..0000000005d4d041', '0073284c 000000000000004c 00002620 FDE cie=00730230 pc=0000000005d4e6a0..0000000005d4ea62', '007328c0 0000000000000034 00002694 FDE cie=00730230 pc=0000000005d4ea90..0000000005d4ec32', '00733000 0000000000000050 00002dd4 FDE cie=00730230 pc=0000000005d56320..0000000005d56f45', '00735018 000000000000004c 00004dec FDE cie=00730230 pc=0000000005d80440..0000000005d81813']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact_path': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'assign': {'address': '0x5d4ea90', 'argument': 'destination container in rdi, source container in rsi', 'fde': '0x5d4ea90..0x5d4ec32', 'rebuilder_call_site': '0x5d4eb1e', 'returns': 'void', 'self_assign': 'no effect', 'size_bytes': 426}, 'census': {'assign_direct_call_count': 4, 'assign_direct_call_sites': ['0x5d56a7f', '0x5d56a93', '0x5d80c27', '0x5d80c3b'], 'rebuilder_direct_call_count': 3, 'rebuilder_direct_call_sites': ['0x5d4e768', '0x5d4e851', '0x5d4eb1e'], 'relative_addend_count': 0, 'stored_qword_count': 0, 'tail_jump_count': 0}, 'container': {'count_offset': '0x28', 'header_offset': '0x08', 'root_offset': '0x10', 'slot18_rule': "last node of the root's +0x10 walk", 'slot20_rule': "last node of the root's +0x18 walk"}, 'leftover': {'advance': "+0x10 successor loaded before the node's own deletes", 'order': ['teardown of +0x18 child subtree', 'dispose string B', 'dispose string A', 'delete node with size 0x60'], 'start': 'pool[0]'}, 'node': {'child_offset': '0x18', 'link_offset': '0x08', 'next_offset': '0x10', 'size': '0x60', 'string_a_capacity_slot': '0x30', 'string_a_pointer': '0x20', 'string_b_capacity_slot': '0x50', 'string_b_pointer': '0x40'}, 'orphan': {'example': 'old root with three children: the pool entry is the middle child, the third child is orphaned', 'mechanism': "a simple-case pop clears the new pool head's +0x10 link and a splice-case pop clears the spliced node's +0x18 link; a node reachable only through a cleared link is neither reused nor destroyed"}, 'pool': {'entry_rule': "old +0x20 node's +0x10 successor when it exists, else the old +0x20 node itself", 'pair': ['pool[0] is the old root', 'pool[1] is the take head'], 'pop': {'empty': 'pool[1] is 0, allocate instead', 'nxt_null': 'pool[1] becomes nxt (0) and pool[0] is cleared', 'simple': "nxt's +0x10 is cleared", 'splice': "nxt's +0x18 is cleared, pool[1] walks from nxt's next down its +0x18 chain to the deepest node, then to that node's +0x10 successor when one exists", 'taken': 'head in every case'}}, 'rebuilder': {'address': '0x5d4e6a0', 'arguments': 'source node in rdi, link in rsi, pool in rdx', 'fde': '0x5d4e6a0..0x5d4ea62', 'returns': 'new root node', 'size_bytes': 962}, 'string_rule': {'builder_inline_max': 15, 'heap_delete': 'delete(ptr, capacity + 1)', 'inline_when': 'stored pointer equals the address of its own capacity/inline slot (+X+0x10)', 'rebuild_order': 'string A first, then string B', 'reuse_dispose_order': 'string B first, then string A', 'size_field_read': False}, 'task': 'RE-001', 'teardown_callee': {'address': '0x5d4cfd0', 'fde': '0x5d4cfd0..0x5d4d041', 'reference': 'open PR #2409 pins the teardown semantics; referenced, not re-claimed'}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

def main():
    _exact_packet_check()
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
