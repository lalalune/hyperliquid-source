"""Checker for the RE-001-list-tree-teardown-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-list-tree-teardown-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long nops across two lines; the
parser accumulates those continuations); three extra spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges against a fresh frame dump;
census consistency (callers.tsv against a fresh whole-file
scan, all four call sites present, no tail jumps, no stored
qwords, no RELATIVE addends); the semantic records; and the
model tests.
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
    ("main.txt", 0x5D4C8D0, 0x5D4CA99),
    ("site-teardown.txt", 0x5D518C8, 0x5D518E7),
    ("site-landing.txt", 0x5D4CB67, 0x5D4CB80),
    ("site-large.txt", 0x5D81604, 0x5D8161C),
]

# Three spot instructions, verified byte-for-byte against a fresh
# objdump run and the raw binary (anti-low-quality self-check).
SPOT_BYTES = {
    0x5D4C961: "e86affffff",
    0x5D4C972: "e809446a00",
    0x5D81617: "e8b4b2fcff",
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
                "site-teardown.txt", "site-landing.txt", "site-large.txt",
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
    for want in ("pc=0000000005d4c8d0..0000000005d4ca99",
                 "pc=0000000005d4caa0..0000000005d4cb94",
                 "pc=0000000005d516f0..0000000005d519c5",
                 "pc=0000000005d80440..0000000005d81813"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    match = re.search(r"direct calls: (\[.*\])", out)
    if not match:
        fail("census output has no direct-calls list")
    calls = ast.literal_eval(match.group(1))
    rows = (PACKET / "callers.tsv").read_text().splitlines()[1:]
    tsv = ["%#x" % int(row.split("\t")[0], 16) for row in rows]
    if sorted(calls) != sorted(tsv):
        fail("callers.tsv does not match the fresh census")
    if len(calls) != 4:
        fail("census call count: %d, want 4" % len(calls))
    for site in ("0x5d4c961", "0x5d4cb76", "0x5d518cc", "0x5d81617"):
        if site not in calls:
            fail("census missing site %s" % site)
    for want in ("tail jumps: []", "stored qwords: []",
                 "RELATIVE addends: 0"):
        if want not in out:
            fail("census mismatch, missing %r" % want)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["routine"]["address"] != "0x5d4c8d0":
        fail("records routine address mismatch")
    if records["census"]["direct_call_count"] != 4:
        fail("records census count mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_list_tree_teardown_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks passed" not in out:
        fail("model tests did not pass:\n%s" % out)
    print(out.strip())


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 recursive list-tree teardown 0x5d4c8d0', '', '## Task and bounded question', '', 'RE-001 (#115 function map, docs/TASKS.md: "Decode FDE ranges, account for', 'duplicates/missing functions, validate #115 entrypoints and xrefs with', 'digest-bound records"). Bounded question: what does the whole 201-byte', 'routine at 0x5d4c8d0 do to the list it is given, end to end? It is a', 'complete behavior, not a lone-window fragment: a recursive post-order', 'teardown of a list of 0x30-byte nodes, each node carrying a next pointer', 'and a child-list head, with all four of its direct call sites in the', 'binary documented. It is the callee the 0x5d516f0 visited-element', 'teardown routine calls once per list node (open PR #2384); this packet', "pins the callee's own semantics, which #2384 explicitly left unclaimed.", '', 'All windows are bound to one artifact: work/hl-node-115.bin,', 'SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,', 'which hashes exactly to the provenance/artifacts.json entry for', 'artifacts/node/115/hl-node.', '', 'The `endbr64` at the head of the routine window is a genuine', 'instruction present in the target binary, not a placeholder.', 'Instruction-level detail lives only in the whole-function verbatim', 'excerpt in main.txt and the verbatim site excerpts; the JSON in this', 'packet holds semantic records only. The objdump command that produced', 'the excerpts is recorded in export_excerpts.py, which regenerates', 'them byte-for-byte.', '', '## Semantics, stated literally', '', 'The routine takes one list head in rdi and returns void. It reads', 'exactly two qwords per node: +0x10 (next sibling) and +0x18', '(child-list head). It writes nothing itself: every effect is a call', 'to operator delete (PLT 0x63f0d80, `_ZdlPvm`) with (node, 0x30).', '', 'Destruction order: walk the +0x10 chain in order. For each node,', 'first destroy the whole list at its +0x18 in the same post-order', '(each element of that list: its own child list first, then itself,', 'then its +0x10 successor), then delete the node itself, then move', "to the node's +0x10 successor. The successor is loaded before the", 'delete, so the chain survives the free. A null head returns at once', 'with no delete.', '', 'Worked order: a head A with next B and child list C -> D (D having', 'child E) deletes C, then E, then D, then A, then B. A chain nested', 'ten deep deletes innermost first and outermost last; the binary', 'inlines the loop for the first eight +0x18 levels and recurses into', "itself (site 0x5d4c961, passing the eighth-level node's child-list", 'head) past that depth, then unwinds one level at a time, deleting', "each level's node and processing its +0x10 successor before moving", 'up. The recursion is an implementation detail of the same rule.', '', "NOT claimed: caller semantics beyond the four sites' argument setup", 'and immediate surroundings; what r12 denotes in the landing pad;', 'what [rbx+0x20d0] denotes in the large function; any field of a', 'node beyond +0x10 and +0x18; any meaning for the node contents', 'beyond the two pointers.', '', '## Call sites (all four, whole-file census)', '', '* 0x5d4c961 (self, recursive): rdi = qword at [r13+0x18], the', '  child-list head of the eighth-level node. After the call returns,', '  the eighth-level node itself is deleted and its +0x10 successor', '  is processed as the new eighth level, unwinding one level at a', '  time.', '* 0x5d4cb76 (landing pad in 0x5d4caa0..0x5d4cb94): rdi = r12,', '  between `__cxa_begin_catch` and `__cxa_rethrow` — the teardown', '  runs while an exception is being rethrown. Excerpted in', '  site-landing.txt.', '* 0x5d518cc (loop in the 0x5d516f0 visited-element teardown, open', '  PR #2384): rdi = qword at [rbx+0x18] of the current list node;', '  after the call the caller deletes that node with (node, 0x30)', '  and follows its +0x10 pointer. Excerpted in site-teardown.txt.', '* 0x5d81617 (straight-line in 0x5d80440..0x5d81813): rdi = qword', '  at [rbx+0x20d0], following a delete of the vector at', '  [rbx+0x2108] and a call to 0x5d593f0 on rbx+0x20f0. Excerpted in', '  site-large.txt.', '', 'Distinct from open PR #2235 (recursive tree teardown 0x5f53f50):', 'a different routine at a different address with its own caller;', 'no address overlap.', '', '## Assumptions, stated explicitly', '', 'Each node is 0x30 bytes; only +0x10 and +0x18 are read. A null', 'head deletes nothing. A missing node, a missing field, a cycle,', 'or a node deleted twice is not silently modelled — the model', 'raises instead.']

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
    check_census()
    check_records()
    check_model_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
