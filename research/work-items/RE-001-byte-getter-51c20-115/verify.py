"""Checker for the RE-001-byte-getter-51c20-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-byte-getter-51c20-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 3
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends, 0 internal calls, 0 internal direct tail jumps,
0 internal indirect calls, 0 internal indirect tail jumps) and
the callers.tsv caller function against the smallest enclosing
FDE range from a fresh frame dump; the semantic records; and the
model tests. Prints ALL CHECKS PASSED on success, else raises.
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
    ("main.txt", 0x5D51C20, 0x5D51C64),
]

EXPECTED_CALLS = {
    0x5D51C20: ["0x5de3490", "0x5de553e", "0x5e674a2"],
}

EXPECTED_JUMPS = {0x5D51C20: []}

EXPECTED_INTERNAL_CALLS = []
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D51C20: "f30f1efa",
    0x5D51C29: "488b86c8010000",
    0x5D51C5C: "0fb68653010000",
}

LINE_RE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t(.*))?$")



EXPECTED_FRAMES = ['00349544 0000000000000010 00349548 FDE cie=00000000 pc=0000000005d51c20..0000000005d51c64', '007398dc 000000000000003c 000096b0 FDE cie=00730230 pc=0000000005de3340..0000000005de404e', '00739940 0000000000000044 00009714 FDE cie=00730230 pc=0000000005de44c0..0000000005de7ed0', '0073e8bc 0000000000000040 0000e690 FDE cie=00730230 pc=0000000005e666a0..0000000005e68ceb']


def frames_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES else 'frames.txt'

EXPECTED_RECORDS = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'branches': [{'condition': 'flag byte at (rdi) is not exactly 1', 'reads': ['flag byte'], 'result': 'vector rule: first vector byte when begin != end, else the default byte at +0x153; the selector at +0x100 is never read'}, {'condition': 'flag byte is 1 and the signed selector at +0x100 is >= 0', 'reads': ['flag byte', 'selector dword'], 'result': 'literal byte 0; the vector and the default byte are never read'}, {'condition': 'flag byte is 1 and the signed selector at +0x100 is negative', 'reads': ['flag byte', 'selector dword', 'vector begin/end'], 'result': 'vector rule: first vector byte when begin != end, else the default byte at +0x153'}], 'census': {'direct_call_count': 3, 'internal_calls': 0, 'internal_indirect_calls': 0, 'internal_indirect_tail_jumps': 0, 'internal_tail_jumps': 0, 'relative_addends': 0, 'stored_qwords': 0, 'tail_jump_count': 0}, 'consumers': [{'caller_fde': '0x5de3340..0x5de404e', 'note': 'argument registers are set earlier in the caller; only the site and FDE range are claimed', 'site': '0x5de3490'}, {'caller_fde': '0x5de44c0..0x5de7ed0', 'note': 'argument registers are set earlier in the caller; only the site and FDE range are claimed', 'site': '0x5de553e'}, {'caller_fde': '0x5e666a0..0x5e68ceb', 'note': 'rdi is the caller field at base +0x5a8 (lea 0x5a8(%rbx), %rdi) and rsi is a caller stack temporary (lea -0x10f0(%rbp), %rax; mov %rax, %rsi); caller semantics beyond the site and FDE range are not claimed', 'site': '0x5e674a2'}], 'neighbour_note': 'the bytes after the FDE range (0x5d51c64..0x5d51c70) are int3 padding, not a landing-pad block; the next FDE (0x5d51c70..0x5d51d05) is a separate routine, not part of this one', 'never_read_or_written': ['any object offset other than +0x100, +0x153, +0x1c8, +0x1d0', 'vector bytes past the first byte', 'any size field (the routine compares begin against end pointers only, never a length)', 'the flag holder beyond its first byte', 'the routine writes nothing and makes no calls, so it has no landing-pad block'], 'node': 115, 'reads': [{'offset': '0x00', 'role': 'flag byte at the rdi pointer; only the value 1 takes the selector path, every other value takes the vector rule', 'width': 1}, {'offset': '0x100', 'role': 'signed 32-bit selector; read only when the flag byte is exactly 1; >= 0 returns literal 0', 'width': 4}, {'offset': '0x153', 'role': 'default byte; returned only when the vector is empty (begin == end)', 'width': 1}, {'offset': '0x1c8', 'role': 'vector begin pointer; its first byte is returned when begin != end', 'width': 8}, {'offset': '0x1d0', 'role': 'vector end pointer; compared against begin only', 'width': 8}], 'routine': {'address': '0x5d51c20', 'arguments': ['rdi: flag-holder pointer (first byte only)', 'rsi: object pointer'], 'fde': '0x5d51c20..0x5d51c64', 'internal_calls': 0, 'internal_indirect_calls': 0, 'internal_indirect_tail_jumps': 0, 'internal_tail_jumps': 0, 'return': 'one byte in al (zero-extended to eax on the return paths that load a byte; literal 0 on the selector path)', 'size_bytes': 68, 'tail_jumps': 0}, 'task': 'RE-001', 'writes': []}


def records_mismatch(records):
    return None if records == EXPECTED_RECORDS else 'records.json'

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
    if frames_mismatch((PACKET / "frames.txt").read_text().splitlines()):
        fail("frames.txt mismatch")
    text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        match = re.search(r"pc=([0-9a-f]+\.\.[0-9a-f]+)", line)
        if not match:
            fail("frames.txt line without pc range: %s" % line)
        if ("pc=" + match.group(1)) not in text:
            fail("frame range missing: %s" % match.group(1))


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for target in (0x5D51C20,):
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
        for label, want in (
                ("internal calls", EXPECTED_INTERNAL_CALLS),
                ("internal tail jumps", EXPECTED_INTERNAL_JUMPS),
                ("internal indirect calls", EXPECTED_INTERNAL_INDIRECT_CALLS),
                ("internal indirect tail jumps", EXPECTED_INTERNAL_INDIRECT_JUMPS)):
            match = re.search(
                r"routine %#x: %s: (\[.*\])" % (target, label), out)
            if not match or sorted(ast.literal_eval(match.group(1))) != sorted(want):
                fail("census %s mismatch" % label)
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
    if records_mismatch(records):
        fail("records.json mismatch")
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["routine"]["address"] != "0x5d51c20":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d51c20..0x5d51c64":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 68:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 0:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 0:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["writes"] != []:
        fail("records writes must be empty")
    if len(records["reads"]) != 5:
        fail("records read count mismatch")
    if records["census"]["direct_call_count"] != 3:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 0:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_byte_getter_51c20_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


def main():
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
