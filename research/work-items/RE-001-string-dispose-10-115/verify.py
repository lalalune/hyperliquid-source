"""Checker for the RE-001-string-dispose-10-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-string-dispose-10-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges against a fresh frame dump;
the empty relocation set against a fresh relocation dump;
census consistency (callers.tsv against a fresh scan: 13
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends, 9 internal delete calls, 1 internal delete tail
jump) and each callers.tsv caller function against the
smallest enclosing FDE range from a fresh frame dump; the
semantic records; and the model tests.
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
    ("main.txt", 0x5D507D0, 0x5D50922),
]

EXPECTED_CALLS = {
    0x5D507D0: ["0x5d7757a", "0x5d77589", "0x5da081f", "0x5f7267e",
                "0x5f8331e", "0x5f83356", "0x5f833a2", "0x5f83418",
                "0x5f8d58c", "0x5f8da53", "0x5f8db6b", "0x61e29bc",
                "0x61e29d9"],
}

EXPECTED_JUMPS = {0x5D507D0: []}

EXPECTED_INTERNAL_CALLS = ["0x5d507f6", "0x5d50819", "0x5d5083c",
                           "0x5d5085f", "0x5d50882", "0x5d508a5",
                           "0x5d508c8", "0x5d508e2", "0x5d508fc"]
EXPECTED_INTERNAL_JUMPS = ["0x5d50916"]

SPOT_BYTES = {
    0x5D507D0: "f30f1efa",
    0x5D50841: "488bbb30010000",
    0x5D50901: "488b3b",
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
    for want in ("pc=0000000005d507d0..0000000005d50922",
                 "pc=0000000005d77260..0000000005d7761c",
                 "pc=0000000005da0802..0000000005da08bd",
                 "pc=0000000005f72340..0000000005f72735",
                 "pc=0000000005f81610..0000000005f83371",
                 "pc=0000000005f83372..0000000005f83422",
                 "pc=0000000005f8cc00..0000000005f8d5d4",
                 "pc=0000000005f8d9ee..0000000005f8dc9c",
                 "pc=00000000061e282a..00000000061e2ac9"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D507D0,):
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
        match = re.search(
            r"routine %#x: internal delete calls: (\[.*\])" % target, out)
        if not match or ast.literal_eval(match.group(1)) != EXPECTED_INTERNAL_CALLS:
            fail("internal delete calls mismatch")
        match = re.search(
            r"routine %#x: internal delete tail jumps: (\[.*\])" % target, out)
        if not match or ast.literal_eval(match.group(1)) != EXPECTED_INTERNAL_JUMPS:
            fail("internal delete tail jumps mismatch")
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
    if records["routine"]["address"] != "0x5d507d0":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d507d0..0x5d50922":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 338:
        fail("records routine size mismatch")
    if records["fields"]["count"] != 10:
        fail("records field count mismatch")
    if records["fields"]["order"] != ["0x190", "0x170", "0x150",
                                     "0x130", "0xd0", "0xb0", "0x80",
                                     "0x60", "0x20", "0x00"]:
        fail("records field order mismatch")
    if records["dispose_rule"]["delete_size"] != "capacity + 1":
        fail("records delete size mismatch")
    if records["census"]["direct_call_count"] != 13:
        fail("records call count mismatch")
    if records["census"]["internal_delete_calls"] != 9:
        fail("records internal delete call count mismatch")
    if records["census"]["internal_delete_tail_jump"] != 1:
        fail("records internal delete tail jump mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_string_dispose_10_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 ten-string record disposal 0x5d507d0', '', '## Bounded question', '', 'What does routine `0x5d507d0` (FDE `0x5d507d0..0x5d50922`, 338 bytes)', "dispose, in what order, and under what condition is each field's", 'buffer freed rather than left alone?', '', '## Answer, pinned to the target', '', 'The routine disposes the ten string fields of one record. It walks', 'them in exactly this order (base offsets from the record pointer):', '', '    0x190, 0x170, 0x150, 0x130, 0xd0, 0xb0, 0x80, 0x60, 0x20, 0x00', '', 'Each field is one 32-byte string: pointer at field `+0x00`, size at', '`+0x08` (never read by this routine), capacity-or-inline-buffer at', '`+0x10`. For each field, in order:', '', '1. Load the pointer at field `+0x00`.', "2. Compare it with the address of the field's own `+0x10` slot.", '3. Equal (the pointer is the inline buffer, SSO) → free nothing,', '   move to the next field.', '4. Different (a heap string) → free the buffer with', '   delete(pointer, capacity + 1), where the capacity is read from', "   the field's `+0x10` slot.", '', 'The first nine fields are freed with a direct call to the delete', 'entry point (`0x63f0d80`, the `_ZdlPvm` PLT); the last field', '(`+0x00`) is freed by a tail jump to the same entry point. The', 'observable effect is identical: the buffer is freed with size', 'capacity + 1 either way.', '', 'The routine frees only those ten fields. It does NOT free the', 'record itself, does not write to any record slot (the pointer and', 'capacity slots are left exactly as they were), and does not read or', 'touch any other field of the record — including the `+0x08` size', 'slots of the ten strings and every byte outside the ten fields.', 'The bytes after the FDE range (`0x5d50922..0x5d50930`) are int3', 'padding to the next function, not a landing-pad block: this routine', 'has no landing-pad block inside or after its range.', '', '## Consumers (site-only)', '', 'The census finds 13 direct call sites, all recorded with their', 'enclosing caller FDE range in callers.tsv. Caller semantics beyond', 'sites and FDE ranges are not claimed.', '', '## NOT claimed', '', 'What the record and its strings denote; the meaning of the fields', 'between the ten strings that this routine never touches; caller', 'semantics beyond sites and FDE ranges; behaviour for dangling', 'pointers or inconsistent capacity values (the model records the', 'freed size as data and does not dereference anything).', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x5d507d0 --stop-address=0x5d50922 work/hl-node-115.bin`.', '  Instruction-level detail lives only in that excerpt text, never as', '  a per-instruction list in records.json. The opening `endbr64`', '  (bytes `f3 0f 1e fa`) is a genuine instruction present in the', '  target binary, not a placeholder.', '- `records.json`: semantic records only (field walk order, dispose', '  rule, census).', '- `frames.txt`: FDE lines for the routine and the caller functions.', '  `callers.tsv`: all 13 direct call sites with their smallest', '  enclosing caller FDE range. `relocations.txt` is empty: no', '  relocation record mentions this routine.', '- `verify.py` re-checks the digest, the manifest, excerpt', '  regeneration byte-for-byte against a fresh objdump run, every', '  excerpt instruction byte-for-byte against the raw binary, the FDE', '  ranges, the empty relocation set, the census, the records, and the', '  model tests. `census.py` reproduces the census; `export_excerpts.py`', '  regenerates `main.txt`.', '- Model: `tools/string_dispose_10_115.py`, tested by', '  `tests/test_string_dispose_10_115.py`.']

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
