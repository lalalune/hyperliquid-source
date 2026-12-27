"""Checker for the RE-001-count-range-destroy-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-count-range-destroy-115/verify.py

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
scan: counted-range destroy 9 calls, 0 tail jumps, no stored
qwords, no RELATIVE addends) and each callers.tsv caller
function against the smallest enclosing FDE range from a
fresh frame dump; the semantic records; and the model tests.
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
    ("main.txt", 0x5D5E860, 0x5D5EF7A),
]

EXPECTED_CALLS = {
    0x5D5E860: ["0x5d5f39a", "0x5d5f5a0", "0x5d5f7df", "0x5d5fa05",
                "0x5d77736", "0x5d77efb", "0x5d81689", "0x5d81db9",
                "0x5d81fb1"],
}

EXPECTED_JUMPS = {0x5D5E860: []}

SPOT_BYTES = {
    0x5D5E888: "4883e801",
    0x5D5E91F: "e8ace6feff",
    0x5D5EF39: "4d89b424981f0000",
}

FRAME_RANGES = (
    "pc=0000000005d5e860..0000000005d5ef7a",
    "pc=0000000005d4cfd0..0000000005d4d041",
    "pc=0000000005d5ef80..0000000005d5f414",
    "pc=0000000005d5f420..0000000005d5f5fb",
    "pc=0000000005d5f600..0000000005d5f83d",
    "pc=0000000005d5f840..0000000005d5fc1e",
    "pc=0000000005d7761c..0000000005d77761",
    "pc=0000000005d77770..0000000005d7833f",
    "pc=0000000005d80440..0000000005d81813",
    "pc=0000000005d81820..0000000005d8205c",
)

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
    frames = (PACKET / "frames.txt").read_text()
    for want in FRAME_RANGES:
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in frames:
            fail("frames.txt missing: %s" % want)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D5E860,):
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
    for want in ("routine 0x5d5e860: stored qwords: []",
                 "routine 0x5d5e860: RELATIVE addends: 0"):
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
    if records["routine"]["address"] != "0x5d5e860":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d5e860..0x5d5ef7a":
        fail("records routine FDE mismatch")
    if records["routine"]["element_stride"] != "0x3f0":
        fail("records element stride mismatch")
    if records["routine"]["size_bytes"] != 1818:
        fail("records routine size mismatch")
    if records["census"]["direct_call_count"] != 9:
        fail("records census call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["element_field_order"]["trees"] != ["0x318", "0x2e8"]:
        fail("records tree order mismatch")
    if records["element_field_order"]["strings_before_trees"] != ["0x3b8", "0x398", "0x368"]:
        fail("records leading string order mismatch")
    if len(records["element_field_order"]["strings_after_trees"]) != 15:
        fail("records trailing string field count mismatch")
    if records["phases"]["range_destroy"]["tail"]["site"] != "0x5d5ef39":
        fail("records tail site mismatch")
    if records["phases"]["counted_drain"]["base"] != "qword at obj+0x1f88":
        fail("records counted base mismatch")
    if records["tree_walk"]["teardown_sites"] != ["0x5d5e91f", "0x5d5e988",
                                                   "0x5d5ec79", "0x5d5ece0"]:
        fail("records teardown sites mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_count_range_destroy_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: map node #115 counted-array drain and range destroy 0x5d5e860', '', '## Bounded question', '', 'Open PR #2421 mapped the single-object destructor at `0x5d5e5d0`', 'and open PR #2423 mapped the vector destructor at `0x5d5e220`,', 'but neither pinned this routine. What does the routine at', '`0x5d5e860` (FDE `0x5d5e860..0x5d5ef7a`, 1818 bytes) destroy end', 'to end? It destroys two collections of the same `0x3f0`-byte', 'elements that live on one object: first a counted array, drained', 'in reverse, then a begin/end range, destroyed forward.', '', '## Answer, stated literally', '', 'The routine takes one object pointer in `rdi` and returns void.', 'It writes nothing except the two fields noted below, never frees', "either collection's storage, and never deletes the object itself.", '', '### Phase A: counted drain, in reverse', '', 'The count is the qword at obj+0x00 and the base is the qword at', 'obj+0x1f88. While the count is nonzero, the routine decrements', 'the stored count first, then destroys the element at base +', '(count - 1) * `0x3f0`. The stride computation in the bytes is', '(count - 1) * 64, minus (count - 1), times 16, which is', '(count - 1) * `0x3f0`. So element count-1 is destroyed first and', 'element 0 last, and the stored count ends at 0. A zero count', 'skips this phase entirely.', '', '### Phase B: range destroy, forward', '', 'The begin pointer is the qword at obj+0x1f90 and the end pointer', 'is the qword at obj+0x1f98, both read once at phase entry. If', 'begin == end nothing is destroyed and the routine returns.', 'Otherwise each element from begin, advancing by `0x3f0`, is', 'destroyed until the cursor equals end, and then begin is stored', 'into obj+0x1f98, so the range is left empty (end = begin). The', 'range storage itself is never deleted.', '', '### Per-element destruction (both phases)', '', 'Each element is destroyed with exactly the field sequence open', 'PR #2421 pins for one object (same offsets, same order); the', 'sequence is reproduced here because it is literally this', "routine's loop body in both phases, not re-claimed as a separate", 'result:', '', '1. Three string fields, in this order: +0x3b8, +0x398, +0x368.', '2. The tree list at element+0x318, walked inline, then the tree', '   list at element+0x2e8, walked the same way: per node, the', '   child list at node+0x18 is handed to the `0x5d4cfd0`', '   teardown (sites `0x5d5e91f` and `0x5d5e988` in phase A,', '   `0x5d5ec79` and `0x5d5ece0` in phase B), then string B is', '   disposed, string A is disposed, the node is deleted with size', '   `0x60`, and the walk advances to the +0x10 successor loaded', "   before the node's own deletes. A null list head destroys", '   nothing.', '3. Fifteen string fields in descending offset order: +0x2b8,', '   +0x298, +0x278, +0x258, +0x238, +0x218, +0x1f8, +0x1d8, +0x1b8,', '   +0x198, +0x178, +0x158, +0x40, +0x20, +0x00.', '', 'A string field is a pointer/size/capacity-or-inline triple:', 'pointer at +X, size at +X+0x08, capacity-or-inline at +X+0x10.', 'It is inline exactly when its stored pointer equals the address', 'of its own capacity/inline slot; a heap string is freed as', "delete(ptr, capacity + 1). For the element's +0x00 field the", 'inline case rejoins the phase-A loop-head count test through a', 'separate tail block (`0x5d5ef50`) while the heap case deletes', 'then rejoins it directly; both paths are the same loop test.', "The teardown's own destroy order is pinned by open PR #2409 and", 'referenced here, not re-claimed.', '', '### Census and consumers', '', 'Whole-binary census, reproduced by `census.py` and re-run inside', '`verify.py`: this routine has exactly 9 direct calls, 0 tail', 'jumps, 0 stored qwords, 0 RELATIVE addends. The 9 sites, with', 'their caller FDE ranges, are recorded in `callers.tsv` only; no', 'caller semantics are claimed. The same eight caller functions', "call open PR #2423's vector destructor at adjacent sites, which", 'is expected for sibling cleanup calls and is not an overlap:', 'this routine is disjoint from #2423 (`0x5d5e220..0x5d5e5c1`)', 'and from #2421 (`0x5d5e5d0..0x5d5e852`), and unlike #2423 it', 'frees no storage.', '', '### Not claimed', '', 'What the object, its counted collection, its range collection,', 'the elements, trees, nodes, or strings denote; caller semantics', 'beyond the recorded site addresses and caller FDE ranges;', 'behavior on a null counted base with a nonzero count, on a null', 'range begin with a nonzero range, or on cyclic or dangling trees', '(the model raises on these instead, where the binary would', 'dereference unchecked or loop).', '', '### Evidence notes', '', 'All claims are bound to the node #115 work binary', '(`work/hl-node-115.bin`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,', 'matching `provenance/artifacts.json`). Instruction-level detail', 'lives only in the verbatim whole-function excerpt `main.txt`,', 'regenerated by `export_excerpts.py` with:', '', '    objdump -d --start-address=0x5d5e860 --stop-address=0x5d5ef7a work/hl-node-115.bin', '', 'Mnemonics in that excerpt, such as `endbr64`, are genuine', 'instructions present in the target binary, not placeholders.', '`records.json` carries semantic records only, and `verify.py`', 'additionally carries its own runnable checks in this packet.', 'Verification: `verify.py` reports ALL CHECKS PASSED (digest,', 'provenance, manifest, excerpt regeneration byte-for-byte from a', 'fresh objdump run, every excerpt instruction byte-for-byte', 'against the raw binary, FDE ranges, census including the', 'per-site caller-function check against the smallest enclosing', 'FDE, records, model tests); 3 extra spot instructions were', 'verified byte-for-byte against a fresh objdump run and the raw', "binary beyond `verify.py`'s own 3 spots; 21 model checks pass."]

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
