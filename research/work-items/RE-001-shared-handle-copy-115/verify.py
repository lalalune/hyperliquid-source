"""Checker for the RE-001-shared-handle-copy-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-shared-handle-copy-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges against a fresh frame dump;
the empty routine relocation set and the imported flag slot;
census consistency (callers.tsv against a fresh scan: 27
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends) and each callers.tsv caller function against the
smallest enclosing FDE range from a fresh frame dump; the
semantic records; and the model tests.
Prints ALL CHECKS PASSED on success, else raises.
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
    ("main.txt", 0x5D50400, 0x5D50462),
]

EXPECTED_CALLS = {
    0x5D50400: ["0x5d66a14", "0x5d729fe", "0x5d72b09", "0x5d85967",
                "0x5e5af10", "0x5e5af36", "0x5e5c835", "0x5e5e381",
                "0x5e5e57e", "0x5e5e66c", "0x5e5ebae", "0x5e6991e",
                "0x5e6994f", "0x5e6cd8e", "0x5e6ce38", "0x5ebdb75",
                "0x5ec0b22", "0x5ec0d13", "0x5ec7583", "0x5ec775c",
                "0x5ec7a83", "0x5f75c60", "0x5f75eca", "0x5f75efc",
                "0x5f95e63", "0x5f9a692", "0x5f9a6c4"],
}

EXPECTED_JUMPS = {0x5D50400: []}

SPOT_BYTES = {
    0x5D50400: "f30f1efa",
    0x5D50410: "807a6800",
    0x5D5041D: "488b5008",
    0x5D50426: "488b0d63ce7900",
    0x5D5042D: "803900",
    0x5D50432: "83420801",
    0x5D50458: "488b5708",
    0x5D50440: "f083420801",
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
    for want in ("pc=0000000005d50400..0000000005d50462",
                 "pc=0000000005d665e0..0000000005d66e22",
                 "pc=0000000005d71fe0..0000000005d72e50"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-rW", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    displacement, = struct.unpack("<i", bytes.fromhex(SPOT_BYTES[0x5D50426])[3:])
    slot = 0x5D5042D + displacement
    entries = [line.split() for line in text.splitlines()
               if line.lstrip().startswith(f"{slot:016x} ")]
    if len(entries) != 1 or entries[0][2:] != [
            "R_X86_64_GLOB_DAT", "0000000000000000",
            "__libc_single_threaded@GLIBC_2.32", "+", "0"]:
        fail("shared handle flag relocation")
    print("flag GOT slot %#x: %s" % (slot, entries[0][4]))
    for target in (0x5D50400,):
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
    if records["routine"]["address"] != "0x5d50400":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d50400..0x5d50462":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 98:
        fail("records routine size mismatch")
    if records["holder"]["slot_b_offset"] != 32:
        fail("records slot B offset mismatch")
    if records["holder"]["selector_pointer_offset"] != 16:
        fail("records selector offset mismatch")
    if records["selection"]["selector_flag_offset"] != 104:
        fail("records flag offset mismatch")
    if records["reference_count"]["increment"] != 1:
        fail("records increment mismatch")
    refs = records["reference_count"]
    if (refs["global_flag_got_slot"] != "0x64ed290"
            or refs["global_flag_symbol"] != "__libc_single_threaded@GLIBC_2.32"
            or refs["global_flag_runtime_byte"] is not None):
        fail("records global flag binding mismatch")
    if records["census"]["direct_call_count"] != 27:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_shared_handle_copy_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_FRAMES_TXT_EXACT = ['00349334 0000000000000010 00349338 FDE cie=00000000 pc=0000000005d50400..0000000005d50462', '00733da4 0000000000000050 00003b78 FDE cie=00730230 pc=0000000005d665e0..0000000005d66e22', '007346d0 000000000000004c 000044a4 FDE cie=00730230 pc=0000000005d71fe0..0000000005d72e50']

def frames_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_TXT_EXACT else 'frames.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if frames_txt_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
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
