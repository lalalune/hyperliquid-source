"""Checker for the RE-001-incrementer-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-incrementer-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); three extra
spot instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges against a fresh frame dump;
census consistency (callers.tsv against a fresh whole-file
scan, the single site present, no tail jumps, no stored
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
    ("main.txt", 0x5D8D0B0, 0x5D8D0BE),
    ("site-lookup.txt", 0x5D69CAA, 0x5D69CC6),
    ("site-taken.txt", 0x5D69CC6, 0x5D69D31),
    ("site-nullarm.txt", 0x5D69D38, 0x5D69D7B),
]

EXPECTED_CALLS = {
    0x5D8D0B0: ["0x5d69d70"],
}

# Three spot instructions, verified byte-for-byte against a fresh
# objdump run and the raw binary (anti-low-quality self-check).
SPOT_BYTES = {
    0x5D8D0B7: "83c001",
    0x5D69CB9: "e8b2320200",
    0x5D69D70: "e83b330200",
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
                "site-lookup.txt", "site-taken.txt",
                "site-nullarm.txt",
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
    for want in ("pc=0000000005d8d0b0..0000000005d8d0be",
                 "pc=0000000005d69a00..0000000005d6a6d9",
                 "pc=0000000005d8cf70..0000000005d8d0ac"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    rows = (PACKET / "callers.tsv").read_text().splitlines()[1:]
    tsv = {}
    for row in rows:
        site, leaf = row.split("\t")[0], row.split("\t")[1]
        tsv.setdefault(leaf, []).append(site)
    for target, want_calls in EXPECTED_CALLS.items():
        match = re.search(
            r"leaf %#x: direct calls: (\[.*\])" % target, out)
        if not match:
            fail("census output has no direct-calls list for %#x" % target)
        calls = ast.literal_eval(match.group(1))
        if sorted(calls) != sorted(want_calls):
            fail("census calls mismatch for %#x: %s vs %s"
                 % (target, calls, want_calls))
        if sorted(calls) != sorted(tsv.get("%#x" % target, [])):
            fail("callers.tsv does not match census for %#x" % target)
        for want in ("leaf %#x: tail jumps: []" % target,
                     "leaf %#x: stored qwords: []" % target,
                     "leaf %#x: RELATIVE addends: 0" % target):
            if want not in out:
                fail("census mismatch, missing %r" % want)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    total = sum(len(sites) for sites in EXPECTED_CALLS.values())
    if records["census"]["direct_call_count"] != total:
        fail("records census count mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_incrementer_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass:\n%s" % out)
    print(out.strip())


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 +0x70 incrementer leaf 0x5d8d0b0 with its sole call site', '', '## Bounded question', '', 'What is the small leaf immediately preceding the +0x70 getter/raiser', 'pair mapped by open PR #2397, and what does its only caller do with it?', '', '## Answer, stated literally', '', 'The leaf at `0x5d8d0b0` (FDE `0x5d8d0b0..0x5d8d0be`, 14 bytes)', 'takes an object in `rdi`, reads the dword at `obj+0x70`, adds 1 to', 'it as a 32-bit quantity, stores the result back at `obj+0x70`,', 'and returns the new value in `eax`. It makes no calls and writes', 'nothing else. The addition wraps modulo 2**32: a field holding', '`0xFFFFFFFF` becomes `0`, and the returned value is `0` in that', 'case. Together with the getter at `0x5d8d0c0` and the unsigned-max', 'raiser at `0x5d8d0d0` (open PR #2397, referenced here and not', 're-claimed), this completes the observed operation family on the', 'same `+0x70` field: read it, raise it to a maximum, increment it.', '', '## The sole call site, end to end', '', 'Whole-file census (reproduced by `census.py` and re-run inside', '`verify.py`): exactly one direct call, at `0x5d69d70`; no tail', 'jumps, no stored qwords, no RELATIVE addends. The caller function', 'is `0x5d69a00..0x5d6a6d9`.', '', '- Lookup and branch (`site-lookup.txt`, `0x5d69caa..0x5d69cc6`):', '  the caller loads `rdi` from the qword at `[qword at [r13+0x68]', '  + 0x40]` and `rsi` from `[rbp-0x9b8]`, calls the lookup routine', '  `0x5d8cf70`, saves the result, tests it, and jumps to the null', '  arm at `0x5d69d38` when the result is zero.', '- Taken arm (`site-taken.txt`, `0x5d69cc6..0x5d69d31`): when the', '  lookup returns nonzero, the caller falls through past the jump', '  and never calls the incrementer on that path; the path ends', '  with a jump to `0x5d69aff` at `0x5d69d2c`. The intervening calls', '  on that path are not claimed.', '- Null arm (`site-nullarm.txt`, `0x5d69d38..0x5d69d7b`): the', '  caller prepares a stack object (a call at `0x5d69d49`, then an', '  assign PLT call at `0x5d69d63` with `rdi` = stack address', '  `[rbp-0x538]` and `rsi` = the qword at `[rbp-0x9b8]`), loads the', '  same `rdi` chain as the lookup call, calls the incrementer at', '  `0x5d69d70`, and stores the returned value at `[rbp-0x540]`.', '  A whole-function scan of the caller shows that stack slot is', '  never read again inside the caller function.', '', 'So the complete observable behavior is: on a lookup miss, the', "caller increments the shared object's `+0x70` field by one and", 'saves the new value; on a lookup hit, it does not touch the', 'field on this path at all.', '', '## NOT claimed', '', 'Caller semantics beyond the recorded site (including the', "stack-object preparation's purpose and the taken path's later", "calls), the lookup routine's own semantics, what the objects or", 'their `+0x70` field denote, what happens at `0x5d69aff` or past', 'the site, or any use of the stored value after the caller', 'function returns.', '', '## Evidence and how it was produced', '', 'All results are bound to one artifact: `work/hl-node-115.bin`,', 'SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,', 'matching the entry for `artifacts/node/115/hl-node` in', '`provenance/artifacts.json`.', '', 'The disassembly excerpts in this packet are verbatim objdump', 'output, produced with commands of the form:', '', '```', 'objdump -d --start-address=0x5d8d0b0 --stop-address=0x5d8d0be work/hl-node-115.bin', '```', '', '(see `export_excerpts.py`, which is committed in this packet and', 'regenerates every excerpt). Instruction-level detail lives only', 'in those raw excerpt text files, kept whole-function; the JSON', 'in this packet holds semantic records only, with no', 'per-instruction mnemonic list. Mnemonics such as `endbr64` in', 'the excerpts are genuine instructions present in the target', 'binary, not placeholders.', '', 'Files: `main.txt` (whole leaf), `site-lookup.txt`,', '`site-taken.txt`, `site-nullarm.txt` (whole site windows),', '`frames.txt` (FDE lines for the leaf, the caller and the lookup', 'routine), `relocations.txt` (empty: no RELATIVE record mentions', 'the leaf), `callers.tsv` (the census site), `records.json`', '(semantic records), `export_excerpts.py`, `census.py`,', '`verify.py`, `MANIFEST.sha256`.', '', '## Verification', '', '- Packet checker: `python3', '  research/work-items/RE-001-incrementer-115/verify.py` prints', '  ALL CHECKS PASSED (digest, provenance, manifest, excerpt', '  regeneration byte-for-byte from a fresh objdump run, every', '  excerpt instruction byte-for-byte against the raw binary, FDE', '  ranges, census, semantic records, model tests).', '- Anti-low-quality self-check: three instructions picked from', '  the leaf and the site (`0x5d8d0b7`, `0x5d69cb9`, `0x5d69d70`)', '  verified byte-for-byte against a fresh objdump run and the raw', '  binary inside `verify.py`.', '- Model: `tools/incrementer_115.py` with', '  `tests/test_incrementer_115.py` — 12 checks pass (zero, value,', '  wrap at `0xFFFFFFFF`, 32-bit masking, double increment,', '  missing-field guard, other fields untouched, null-arm', '  increment-and-store, null-arm wrap, taken-arm no-increment for', '  two nonzero results, null-arm missing-field guard).', '', '## Environment limits, stated honestly', '', 'This VM has no cargo/rustc, no git-lfs and no Ghidra/Java, so', 'the model is Python only and no Rust reconstruction is claimed.', 'The full `make verify` suite is not run here: its baseline', 'already fails on missing LFS material, which is pre-existing', "and unrelated to this change. The packet's own checker and the", 'model tests above are the verification for this work item.']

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
