"""Checker for the RE-001-keyed-lookup-finalize-52660-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-keyed-lookup-finalize-52660-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the relocation record against a fresh readelf -r
run; census consistency (wrapper: 1 direct call, 1 tail
jump, 1 internal call; lookup: 1 direct call, 0 tail jumps,
4 internal calls, 1 landing-pad-stub tail jump; neither
routine has stored qwords or RELATIVE addends; callers.tsv
with its 3 rows); the semantic records; and the model tests.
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
    ("wrapper.txt", 0x606C680, 0x606C6A5),
    ("lookup.txt", 0x5D52660, 0x5D52765),
]

EXPECTED_WRAPPER_CALLS = ["0x5d4cd33"]
EXPECTED_WRAPPER_TAIL_JUMPS = ["0x606c6d6"]
EXPECTED_WRAPPER_INTERNAL_CALLS = ["0x606c69b"]
EXPECTED_WRAPPER_INTERNAL_TAIL_JUMPS = []
EXPECTED_LOOKUP_CALLS = ["0x606c69b"]
EXPECTED_LOOKUP_TAIL_JUMPS = []
EXPECTED_LOOKUP_INTERNAL_CALLS = ["0x5d526b8", "0x5d52729",
                                  "0x5d52742", "0x5d5274f"]
EXPECTED_LOOKUP_INTERNAL_TAIL_JUMPS = ["0x5d52760"]
EXPECTED_CALLERS = [
    ("0x5d4cd33", "0x606c680", "0x5d4cc80..0x5d4ce6a", "call"),
    ("0x606c6d6", "0x606c680", "0x606c6b0..0x606c6db", "jmp"),
    ("0x606c69b", "0x5d52660", "0x606c680..0x606c6a5", "call"),
]

SPOT_BYTES = {
    0x606C69B: "e8c05fceff",
    0x5D526B8: "e883a33100",
    0x606C6D6: "e9a5ffffff",
    0x5D52760: "e9e7feffff",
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
    expected = {"README.md", "records.json", "wrapper.txt", "lookup.txt",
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
        if not instructions or instructions[0][1] != raw:
            fail("spot objdump byte mismatch at %#x" % address)


def check_frames():
    text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    lines = (PACKET / "frames.txt").read_text().splitlines()
    if len(lines) != 4:
        fail("frames.txt must hold 4 lines, got %d" % len(lines))
    for line in lines:
        match = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if not match:
            fail("frames.txt line without pc range: %s" % line)
        if ("pc=" + match.group(1) + ".." + match.group(2)) not in text:
            fail("frame range missing: %s" % match.group(0))


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    fresh = [line for line in text.splitlines()
             if ("606c680" in line or "5d52660" in line)
             and "RELATIVE" in line]
    stored = (PACKET / "relocations.txt").read_text().splitlines()
    if fresh != stored:
        fail("relocations.txt mismatch: %s vs %s" % (stored, fresh))
    if stored:
        fail("relocations.txt must be empty, got %d lines" % len(stored))


def census_value(out, routine, label):
    match = re.search(
        r"routine %s: %s: (\[.*\])" % (routine, label), out)
    if not match:
        fail("census %s missing for %s" % (label, routine))
    return ast.literal_eval(match.group(1))


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    checks = [
        ("0x606c680", "direct calls", EXPECTED_WRAPPER_CALLS),
        ("0x606c680", "tail jumps", EXPECTED_WRAPPER_TAIL_JUMPS),
        ("0x606c680", "internal calls", EXPECTED_WRAPPER_INTERNAL_CALLS),
        ("0x606c680", "internal tail jumps",
         EXPECTED_WRAPPER_INTERNAL_TAIL_JUMPS),
        ("0x606c680", "internal indirect calls", []),
        ("0x606c680", "internal indirect tail jumps", []),
        ("0x606c680", "stored qwords \\(file offsets\\)", []),
        ("0x606c680", "RELATIVE slots", []),
        ("0x5d52660", "direct calls", EXPECTED_LOOKUP_CALLS),
        ("0x5d52660", "tail jumps", EXPECTED_LOOKUP_TAIL_JUMPS),
        ("0x5d52660", "internal calls", EXPECTED_LOOKUP_INTERNAL_CALLS),
        ("0x5d52660", "internal tail jumps",
         EXPECTED_LOOKUP_INTERNAL_TAIL_JUMPS),
        ("0x5d52660", "internal indirect calls", []),
        ("0x5d52660", "internal indirect tail jumps", []),
        ("0x5d52660", "stored qwords \\(file offsets\\)", []),
        ("0x5d52660", "RELATIVE slots", []),
    ]
    for routine, label, want in checks:
        got = census_value(out, routine, label)
        if sorted(got) != sorted(want):
            fail("census %s mismatch for %s: %s" % (label, routine, got))
    rows = (PACKET / "callers.tsv").read_text().splitlines()[1:]
    if len(rows) != 3:
        fail("callers.tsv must hold 3 rows, got %d" % len(rows))
    for row in rows:
        parts = tuple(row.split("\t"))
        if parts not in EXPECTED_CALLERS:
            fail("callers.tsv row mismatch: %s" % row)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["wrapper"]["address"] != "0x606c680":
        fail("records wrapper address mismatch")
    if records["wrapper"]["fde"] != "0x606c680..0x606c6a5":
        fail("records wrapper FDE mismatch")
    if records["wrapper"]["size_bytes"] != 37:
        fail("records wrapper size mismatch")
    if records["lookup"]["address"] != "0x5d52660":
        fail("records lookup address mismatch")
    if records["lookup"]["fde"] != "0x5d52660..0x5d52765":
        fail("records lookup FDE mismatch")
    if records["lookup"]["size_bytes"] != 261:
        fail("records lookup size mismatch")
    if records["census"]["direct_calls"] != {
            "0x5d52660": ["0x606c69b"],
            "0x606c680": ["0x5d4cd33"]}:
        fail("records census calls mismatch")
    if records["census"]["tail_jumps"] != {
            "0x5d52660": [],
            "0x606c680": ["0x606c6d6"]}:
        fail("records census jumps mismatch")
    if records["census"]["relative_addends"] != 0:
        fail("records RELATIVE count mismatch")
    if len(records["phases"]) != 5:
        fail("records phase count mismatch")
    if records["phases"][0]["name"] != "null-out early return":
        fail("records first phase mismatch")
    if len(records["consumers"]) != 2:
        fail("records consumer count mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_keyed_lookup_finalize_52660_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: map node #115 keyed lookup finalize 0x5d52660', '', 'Bounded question: after the slot replace routine builds a', 'flag-zero node, what does its wrapper callee 0x606c680 do', 'with the node, and what does the lookup routine 0x5d52660', "it calls decide from the key object's tree?", '', '## Answer, end to end', '', 'Two whole routines, one behavior: finalize a freshly built', 'node from a keyed range lookup. The wrapper 0x606c680', '(37 bytes, FDE 0x606c680..0x606c6a5) takes a node in rdi', 'and two values in rsi and rdx, which it passes through', 'unchanged. It reads the key pointer at node +0x68. If the', 'key is null, it writes 0 to node +0x60 and returns 0,', 'calling nothing. Otherwise it calls the lookup 0x5d52660', 'at 0x606c69b with (key, value1, value2, &node +0x08,', "&node +0x20), stores the lookup's return byte at", 'node +0x60, and returns that byte in rax. The wrapper', 'itself has no stack canary, no indirect transfers, and', 'no landing pad; bytes at 0x606c6a5..0x606c6b0 are int3', 'padding, not part of the routine.', '', 'The lookup 0x5d52660 (261 bytes, FDE', '0x5d52660..0x5d52765) takes a key object in rdi, a search', 'value value1 in rsi, an upper bound value2 in rdx, an', 'out pointer out1 in rcx, and an out pointer out2 in r8.', 'It runs, in order:', '', '1. Null-out early return: if out1 or out2 is null, it', '   returns 0 at once. Neither the auxiliary callee nor', '   the release callee runs, and nothing is written.', '2. Auxiliary call: otherwise it calls 0x606ca40 at', '   0x5d526b8 with (key +0x988, value1, value2, out1,', '   out2). What that callee does with those arguments is', '   not pinned here; only its argument list and its', '   position before the walk are.', '3. Tree walk, lower-bound shape: it starts at the root', '   pointer in key +0xcb0, with the header address', '   key +0xca8 as the not-found sentinel. At each node', '   it reads the left child (+0x10), the right child', '   (+0x18), and the compared field (+0x20). If the field', '   is unsigned-below value1 it goes to the right child;', '   otherwise it records the node as the candidate and', '   goes to the left child. A null child ends the walk', '   with the last candidate, or with the sentinel when', '   no candidate was recorded. An empty tree (a null', '   root) ends the walk at once. All comparisons are', '   unsigned (jb/jae in the binary).', '4. Range failure: if the candidate is the sentinel, or', "   the candidate's field is unsigned-greater-or-equal", '   to value2, it calls 0x60d52f0 at 0x5d52726 with', '   (key +0x988) and returns 0. The walk itself writes', '   nothing on this path.', "5. Range match: if the candidate's field is", "   unsigned-below value2, it writes the candidate's", '   field to *out1 at 0x5d52738, calls 0x5d4e140 at', '   0x5d52742 with (out2, candidate + 0x28), calls', '   0x60d52f0 at 0x5d5274f with (key +0x988), and', '   returns 1.', '', 'So the accepted range is value1 <= matched field <', 'value2, with the matched field being the smallest tree', 'field that is >= value1. On success the node ends with', '+0x08 = the matched field, +0x20 filled through the', 'payload callee, and +0x60 = 1. On failure the node', 'keeps whatever +0x08 and +0x20 it had (the walk writes', 'neither), and +0x60 = 0. The lookup has no stack', 'canary. Its landing-pad entry at 0x5d52759 (endbr64)', 'jumps at 0x5d52760 to the shared cleanup block at', '0x5d5264c in the preceding routine, which calls', '0x60d52f0 and then _Unwind_Resume; that stub is not a', 'normal-flow exit and its cleanup ownership is not', 'claimed. Bytes at 0x5d52765..0x5d52770 are int3', 'padding; the next routine starts at 0x5d52770.', '', '## Consumers: one direct call, one tail jump', '', 'The census (reproduced by census.py, re-run inside', 'verify.py) finds the wrapper has exactly 1 direct call', 'and 1 tail jump, and the lookup exactly 1 direct call', 'and 0 tail jumps; neither routine has a stored qword', 'or a RELATIVE addend in the file.', '', '- Direct call at 0x5d4cd33 in the slot replace routine', '  (FDE 0x5d4cc80..0x5d4ce6a): the flag-zero path calls', '  the wrapper after storing the key at node +0x68 and', '  1 at node +0x60, so the wrapper overwrites +0x60', '  with the lookup result. In that context value1 is', "  the slot replace routine's rdx value and value2 its", '  rcx value. This also answers the open question left', "  by the slot replace packet: the flag-zero path's", '  +0x08 slot IS written by this finalize path, but', "  only on a range match, through the lookup's *out1", '  write — not unconditionally.', '- Tail jump at 0x606c6d6 in the routine at', '  0x606c6b0..0x606c6db: that caller reads node +0x18,', '  calls 0x606c190 with the node, then tail-jumps to', '  the wrapper with (node, 0x606c190(node) + 1,', "  node +0x18). The helper's own semantics are not", '  pinned; only the argument derivation at the site is.', "- The lookup's only caller is the wrapper itself, at", '  0x606c69b.', '', '## Evidence format', '', 'Instruction-level detail lives only in the raw', 'disassembly excerpts (wrapper.txt, lookup.txt), kept', 'verbatim and whole-function; the JSON in this packet', 'holds semantic records only, never a per-instruction', 'mnemonic list. Mnemonics such as `endbr64` that appear', 'in the excerpts are genuine instructions present in', 'the target binary, not placeholders: verify.py checks', 'every excerpt instruction byte-for-byte against the', 'raw binary, and the spot checks below re-verify', 'individual instructions against a fresh objdump run.', '', 'Tool versions: GNU objdump/readelf, Binutils 2.42;', 'Python 3.12.3. Reproduce from the repository root:', '', '    python3 research/work-items/RE-001-keyed-lookup-finalize-52660-115/export_excerpts.py', '    python3 research/work-items/RE-001-keyed-lookup-finalize-52660-115/census.py', '    python3 research/work-items/RE-001-keyed-lookup-finalize-52660-115/verify.py', '    python3 tests/test_keyed_lookup_finalize_52660_115.py', '', 'Spot instructions verified byte-for-byte against a', 'fresh objdump run and the raw binary (beyond the', 'spots verify.py checks itself): 0x606c688', '(mov 0x68(%rdi),%rdi), 0x5d526e8', '(cmp %rbx,0x20(%rdx)), 0x5d52738', '(mov %rax,(%r15)).', '', '## Not claimed', '', 'What the key object, the node, or the two values', 'denote; what the auxiliary callee 0x606ca40, the', 'release callee 0x60d52f0, the payload callee', "0x5d4e140, or the tail-jump consumer's helper", '0x606c190 do beyond their argument lists and call', 'order; whether 0x606ca40 writes through out1 or out2;', 'what the auxiliary structure at key +0x988 is; the', 'landing-pad cleanup semantics beyond the two visible', 'calls at 0x5d5264c; the purpose of the tail-jump', 'consumer routine beyond its site and argument', 'derivation; behaviour on dangling pointers, cyclic', 'trees, or a null node/key (the model raises on a null', 'node or key, and assumes a finite tree); the class or', 'type owning the tree (no RTTI/typeinfo parsed).', 'Repository-wide gates are not claimed here: the', 'baseline `make verify` / `make test` /', '`make catalogue-check` state is affected by missing', 'LFS material and by the absence of cargo/rustc on', "this machine, so only this packet's checker and its", 'model tests are claimed green.', '', '## Next step', '', 'The flag-nonzero insert callee 0x606ef50 (FDE', '0x606ef50..0x606f91f, 2511 bytes) is the remaining', 'half of the slot replace pair: it builds far more', 'than a flag byte, including a formatted string and a', 'call to 0x606eb60. Mapping it the same way would', 'close the slot replace story on both flag paths.', '', '## Model update', '', '- `lookup_52660()` in `tools/keyed_lookup_finalize_52660_115.py` matches `0x5d526b8..0x5d526bd` (`lookup.txt`): `key.root` (`0xcb0(%r13)`) is reloaded inside `try:` after `aux_lookup` (`0x606ca40`) returns rather than walking a pre-call snapshot.']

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
    check_frames()
    check_relocations()
    check_excerpts()
    check_spots()
    check_census()
    check_records()
    check_model_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
