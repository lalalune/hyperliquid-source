"""Checker for the RE-001-chain-reset-dispatch-4dc00-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-chain-reset-dispatch-4dc00-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE range in frames.txt against a fresh
frame dump; the relocation record against a fresh readelf -r
run; census consistency (0 direct calls, 0 tail jumps, the
four .rela.dyn addend file offsets, 4 internal calls of the
first group plus the remaining internal calls, 1 landing-pad
stub, 1 internal indirect call, 1 internal direct tail jump,
the four RELATIVE slots, callers.tsv with no rows,
pointer_slots.tsv matching the records); the semantic
records; and the model tests. Prints ALL CHECKS PASSED on
success, else raises.
"""

import ast
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x5D4DC00, 0x5D4DD50),
]

EXPECTED_CALLS = []
EXPECTED_TAIL_JUMPS = []
EXPECTED_QWORDS = ["0x104308", "0x108910", "0x109780", "0x10a8f0"]
EXPECTED_SLOTS = ["0x64c9538", "0x64cb2b0", "0x64cb790", "0x64cbd90"]
EXPECTED_INTERNAL_CALLS = ["0x5d4dc23", "0x5d4dc38", "0x5d4dc56",
                           "0x5d4dc70", "0x5d4dc7d", "0x5d4dce0",
                           "0x5d4dcf5", "0x5d4dcff"]
EXPECTED_INTERNAL_TAIL_JUMPS = ["0x5d4dd36"]
EXPECTED_INTERNAL_INDIRECT_CALLS = ["0x5d4dcb3"]
EXPECTED_LANDING_PAD_STUBS = ["0x5d4dd4b"]
EXPECTED_POINTER_SLOTS = {
    "0x64c9538": ("0x5d63c00", "0x5d2fb80", "0x5d4dc00", "0x5d2ed80", "0x5d63e20"),
    "0x64cb2b0": ("0x5d63c00", "0x5d2fb80", "0x5d4dc00", "0x5d2ed80", "0x5d63e20"),
    "0x64cb790": ("0x5d63c00", "0x5d2fb80", "0x5d4dc00", "0x5d2ed80", "0x5d63e20"),
    "0x64cbd90": ("0x5d63c00", "0x5d2fb80", "0x5d4dc00", "0x5d2ed80", "0x5d63e20"),
}
EXPECTED_RELA_OFFSETS = {
    "0x64c9538": "0x1042f8",
    "0x64cb2b0": "0x108900",
    "0x64cb790": "0x109770",
    "0x64cbd90": "0x10a8e0",
}

SPOT_BYTES = {
    0x5D4DC23: "e8680b1a00",
    0x5D4DCB3: "ff5030",
    0x5D4DCE0: "e85bed3100",
    0x5D4DD36: "e9250d1a00",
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
                "pointer_slots.tsv",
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
    for line in (PACKET / "frames.txt").read_text().splitlines():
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
             if "5d4dc00" in line and "RELATIVE" in line]
    stored = (PACKET / "relocations.txt").read_text().splitlines()
    if fresh != stored:
        fail("relocations.txt mismatch: %s vs %s" % (stored, fresh))
    if len(stored) != 4:
        fail("relocations.txt must hold 4 lines, got %d" % len(stored))


def census_value(out, label):
    match = re.search(label + r": (\[.*\])", out)
    if not match:
        fail("census label missing: %s" % label)
    return ast.literal_eval(match.group(1))


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if census_value(out, r"routine 0x5d4dc00: direct calls") != EXPECTED_CALLS:
        fail("census calls mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4dc00: tail jumps") != EXPECTED_TAIL_JUMPS:
        fail("census jumps mismatch: %s" % out)
    if sorted(census_value(out, r"routine 0x5d4dc00: stored qwords \(file offsets\)")) != sorted(EXPECTED_QWORDS):
        fail("census stored qwords mismatch: %s" % out)
    if sorted(census_value(out, r"routine 0x5d4dc00: RELATIVE slots")) != sorted(EXPECTED_SLOTS):
        fail("census RELATIVE slots mismatch: %s" % out)
    if sorted(census_value(out, r"routine 0x5d4dc00: internal direct calls")) != sorted(EXPECTED_INTERNAL_CALLS):
        fail("census internal calls mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4dc00: internal indirect calls") != EXPECTED_INTERNAL_INDIRECT_CALLS:
        fail("census internal indirect calls mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4dc00: internal direct tail jumps") != EXPECTED_INTERNAL_TAIL_JUMPS:
        fail("census internal tail jumps mismatch: %s" % out)
    if census_value(out, r"routine 0x5d4dc00: landing-pad-stub tail jumps") != EXPECTED_LANDING_PAD_STUBS:
        fail("census landing-pad stubs mismatch: %s" % out)
    callers = (PACKET / "callers.tsv").read_text().splitlines()
    if len(callers) != 1:
        fail("callers.tsv must hold only its header, got %d lines" % len(callers))
    rows = (PACKET / "pointer_slots.tsv").read_text().splitlines()[1:]
    if len(rows) != 4:
        fail("pointer_slots.tsv must hold 4 rows, got %d" % len(rows))
    for row in rows:
        fields = row.split("\t")
        slot = fields[0]
        if tuple(fields[1:6]) != EXPECTED_POINTER_SLOTS[slot]:
            fail("pointer slot neighbours mismatch for %s" % slot)
        if fields[6] != EXPECTED_RELA_OFFSETS[slot]:
            fail("rela entry offset mismatch for %s" % slot)
        if fields[7] not in EXPECTED_QWORDS:
            fail("stored qword offset mismatch for %s" % slot)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["routine"]["address"] != "0x5d4dc00":
        fail("records routine address mismatch")
    if records["census"]["relative_slots"] != EXPECTED_SLOTS:
        fail("records census slots mismatch")
    if records["task_id"] != "RE-001":
        fail("records task id mismatch")
    text = json.dumps(records)
    if "endbr64" in text or "mov " in text:
        fail("records.json must not carry per-instruction detail")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_chain_reset_dispatch_4dc00_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "ALL MODEL TESTS PASSED" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: map node #115 chain reset and dispatch 0x5d4dc00', '', 'Bounded question: what does the 336-byte routine at 0x5d4dc00 do', 'with its four arguments — which chain does it tear down, how does', "it reset the fourth argument's struct, and when does it dispatch", "through the second argument's vtable and the 0x5eeea60 callee?", '', '## Answer, end to end', '', 'The routine takes four arguments: a first object in rdi, a second', 'object in rsi, a third value in rdx, and a fourth struct in rcx.', 'In instruction order:', '', '1. Lookup: the third value is passed to the lookup callee', '   0x5eee790 at 0x5d4dc23. Its return value is kept in r12 and', '   tested for null only after steps 2–4, so the teardown, the', '   reset and the virtual call below happen even on the', '   zero-return paths.', '2. Chain teardown: the chain head is read from the fourth struct', '   at +0x10. While the current node is non-null, in order:', '   (a) the value at node +0x18 is passed to the 0x5d4cfd0', '   callee at 0x5d4dc38; (b) the string at node +0x40 is disposed', '   by the SSO rule — its pointer field is compared against the', "   address of the node's own +0x50 field, so an inline string", '   frees nothing, while a heap string is deleted with', '   (pointer, capacity + 1), capacity read from +0x50, at', '   0x5d4dc56; (c) the same rule disposes the string at node', '   +0x20 (capacity at +0x30) at 0x5d4dc70; (d) the node itself', '   is deleted with size 0x60 (96) at 0x5d4dc7d. The next pointer', '   (node +0x10) is read at 0x5d4dc45 after the dispose call and', "   before either delete. Both capacity increments use 64-bit LEA. Neither string's", '   size field (+0x48, +0x28) is ever read.', '3. Struct reset: the fourth struct is reset with four writes —', "   +0x10 = 0, +0x18 = the address of the struct's own +0x08", "   field, +0x20 = that same address, +0x28 = 0. The struct's", '   +0x08 field itself and its +0x00 field are never written.', "4. Virtual produce: the second object's vtable slot 0x30 is", '   called at 0x5d4dcb3 with the second object as argument. Its', '   return value is kept in rbx; its +0x8d8 field supplies the', '   first dispatch argument.', '5. Gates: the routine returns 0 (at 0x5d4dd40) when the lookup', "   result is null, or when the lookup result's +0x28 qword is", '   zero. The first byte of the lookup result is then tested.', '6. Dispatch: the dispatch callee 0x5eeea60 is always called', '   with (produce result +0x8d8, lookup result, third value,', "   fourth struct). When the lookup result's first byte is zero,", '   the path is acquire → dispatch → release: the acquire callee', '   0x606ca40 is called at 0x5d4dce0 with (saved first object', '   + 0x700), then the dispatch at 0x5d4dcf5, then the release', '   callee 0x60d52f0 at 0x5d4dcff with the same +0x700', '   argument. The 64-bit addition at 0x5d4dcd6 wraps. The moves at', '   0x5d4dcfd and 0x5d4dd08 save and restore only the low 32 bits of', '   the return register. When the first byte is nonzero the routine', '   tail-jumps to dispatch at 0x5d4dd36 without either conversion.', '', 'The earlier model left the chain reachable through `head` after', 'writing zero to `field10`. Both represent the slot loaded at', '0x5d4dc28 and cleared at 0x5d4dc94. A second call on the reset struct', 'must see an empty list. The new tests check this even when lookup', 'returns null and exercise a dispose callback that updates the link.', 'Rejecting a missing or malformed first object before lookup is an', 'input convention of the Python model. The native code saves RDI', 'without a null test. The wide dispatch result is a register-width', 'control using an injected callee, with no inferred application type.', '', "The routine's own transfers are exactly 8 direct calls (lookup,", 'dispose, three operator deletes, acquire, dispatch, release),', '1 indirect call (vtable slot 0x30), 1 direct tail jump (the', 'flag-nonzero dispatch), and 1 landing-pad-stub tail jump: the', 'stub at 0x5d4dd44..0x5d4dd4f moves the incoming value to rbx', 'and jumps to the shared cleanup block at 0x5d4dbee, which calls', "0x60d52f0 and then _Unwind_Resume. The cleanup block's semantics", 'are not claimed here; it is not a normal-flow exit.', '', '## References', '', 'The routine is reached only through pointers: the executable', 'segment contains no direct call and no tail jump to 0x5d4dc00', '(exhaustive E8/E9 scan, reproduced by census.py). Four', 'R_X86_64_RELATIVE slots in .data.rel.ro hold the address —', '0x64c9538, 0x64cb2b0, 0x64cb790, 0x64cbd90 — all four at the', 'same position in four parallel pointer tables, with identical', 'neighbour addends (0x5d63c00, 0x5d2fb80 before; 0x5d2ed80,', '0x5d63e20 after), read from the .rela.dyn entries. The raw', 'qword scan finds only the four addend fields in .rela.dyn', '(file offsets 0x104308, 0x108910, 0x109780, 0x10a8f0), because', 'in this RELA binary the addend lives in the relocation entry,', 'not in the file bytes at the slot.', '', '## Evidence', '', '- Target: node #115, work/hl-node-115.bin, SHA-256', '  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,', '  bound to provenance/artifacts.json entry', '  artifacts/node/115/hl-node.', '- main.txt: the whole routine 0x5d4dc00..0x5d4dd50, verbatim', '  objdump output, regenerated by export_excerpts.py with:', '  objdump -d --start-address=0x5d4dc00 --stop-address=0x5d4dd50 work/hl-node-115.bin', '  Mnemonics such as `endbr64` are genuine instructions present', '  in the target binary, not placeholders. Instruction-level', '  detail lives only in this excerpt; records.json carries', '  semantic records, not a per-instruction list.', "- frames.txt: the routine's FDE line", '  (pc=0x5d4dc00..0x5d4dd50). There are no direct call sites,', '  so callers.tsv has no rows.', '- relocations.txt: the four RELATIVE lines from readelf -r.', '- pointer_slots.tsv: the four slots with their neighbour', '  addends and .rela.dyn entry offsets.', '- verify.py: digest, provenance, manifest, excerpt', '  regeneration byte-for-byte, every excerpt instruction', '  byte-for-byte against the raw binary, FDE range, relocation', '  record, census, pointer slots, semantic records, and the', '  model tests. Run it from the repository root.', '- census.py: reproduces the reference census above.', '', '## Not claimed', '', 'What the callees 0x5eee790, 0x5d4cfd0, 0x606ca40, 0x5eeea60', 'and 0x60d52f0 compute — only their argument lists and call', "order are pinned. What the second object's vtable slot 0x30", 'callee computes — only its argument list is pinned. What the', 'four arguments, the chain nodes, or the fourth struct denote', 'beyond the field offsets above. Behaviour on dangling or null', 'pointers other than the two pinned gates (the model raises on', 'null inputs, stated openly). Caller semantics beyond the', 'pointer-table census: no direct call site exists to describe.']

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
