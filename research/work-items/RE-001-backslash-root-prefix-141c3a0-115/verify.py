"""Checker for the RE-001-backslash-root-prefix-141c3a0-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-backslash-root-prefix-141c3a0-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run; every
excerpt instruction byte-for-byte against the raw binary; spot
instructions byte-for-byte against a fresh objdump run and the
raw binary; the FDE ranges in frames.txt against a fresh frame
dump; the empty relocation set against a fresh relocation dump;
census consistency (callers.tsv against a fresh scan: 2 direct
calls, 0 tail jumps, no stored qwords, no RELATIVE addends, 0
internal transfers of any kind) and the callers.tsv caller
function against the smallest enclosing FDE range; the semantic
records; the model tests; and the independent byte-level oracle
(interp_141c3a0 executed over the ELF-resident routine bytes vs the
model on every enumerated buffer, plus the four corruption controls
and the stored oracle_results.txt). Prints ALL CHECKS PASSED on
success, else raises.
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
    ("main.txt", 0x141C3A0, 0x141C3D3),
]

TARGET = 0x141C3A0

EXPECTED_CALLS = {TARGET: ["0x141c422", "0x141c449"]}
EXPECTED_JUMPS = {TARGET: []}
EXPECTED_INTERNAL_CALLS = []
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x141C3A0: "4885f6",
    0x141C3A7: "803f5c",
    0x141C3C9: "66817f013a5c",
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
                "export_excerpts.py", "census.py", "verify.py",
                "interp_141c3a0.py", "oracle_compare.py", "oracle_results.txt"}
    if seen != expected:
        fail("manifest file set mismatch: %s" % sorted(seen))


def parse_excerpt(text):
    instructions = []
    for line in text.splitlines():
        match = LINE_RE.match(line)
        if not match:
            continue
        address = int(match.group(1), 16)
        raw = bytes.fromhex(match.group(2).strip())
        mnemonic = (match.group(3) or "").strip()
        if (not mnemonic and instructions
                and address == instructions[-1][0] + len(instructions[-1][1])):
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
    for line in text.splitlines():
        if ("%x" % TARGET) in line and "RELATIVE" in line:
            fail("unexpected RELATIVE line for %#x: %s" % (TARGET, line))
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
    tsv_calls, tsv_jumps, tsv_callers = {}, {}, {}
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
        match = re.search(
            r"routine %#x: tail jumps: (\[.*\])" % target, out)
        if not match:
            fail("census jumps mismatch for %#x" % target)
        jumps = ast.literal_eval(match.group(1))
        if sorted(jumps) != sorted(EXPECTED_JUMPS[target]):
            fail("census jumps mismatch for %#x" % target)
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
    for want in ("routine %#x: stored qwords: []" % TARGET,
                 "routine %#x: RELATIVE addends: 0" % TARGET):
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
    if records["routine"]["address"] != "0x141c3a0":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x141c3a0..0x141c3d3":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 51:
        fail("records routine size mismatch")
    for key in ("internal_calls", "internal_tail_jumps",
                "internal_indirect_calls", "internal_indirect_tail_jumps"):
        if records["routine"][key] != 0:
            fail("records routine %s mismatch" % key)
    if records["writes"] != []:
        fail("records writes must be empty")
    if len(records["reads"]) != 4:
        fail("records read count mismatch")
    if records["census"]["direct_call_count"] != 2:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 0:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_backslash_root_prefix_141c3a0_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


def check_oracle():
    """Confront the hand model with the independent byte-level interpreter.

    Rebuilds the routine from the ELF, runs interp_141c3a0 vs the model
    over every buffer the comparison enumerates, requires a 100% match
    with no out-of-bounds read and no index-4+ read, requires each of
    the four corruption patches to diverge, and requires the stored
    oracle_results.txt to equal a freshly rendered (deterministic)
    report byte-for-byte.
    """
    sys.path.insert(0, str(PACKET))
    import oracle_compare  # noqa: E402  (imports interp + model internally)

    text, summary, controls = oracle_compare.build_report(str(BINARY))
    oracle_compare.assert_healthy(summary, controls)
    stored = (PACKET / "oracle_results.txt").read_text()
    if text != stored:
        fail("oracle_results.txt does not match a fresh render")


EXPECTED_README_MD_SHA256 = '58a4abe62eb5fec5518f8ea690b64b1bcd17f16abf2a105fc6c9f80bcf151528'

def readme_md_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_README_MD_SHA256 else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md', 'rb').read()):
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
    check_oracle()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
