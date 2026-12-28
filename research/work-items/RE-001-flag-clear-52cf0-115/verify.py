"""Checker for the RE-001-flag-clear-52cf0-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-flag-clear-52cf0-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 4
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends, 1 internal call, 1 internal direct tail jump,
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
    ("main.txt", 0x5D52CF0, 0x5D52D6C),
    ("acquire.txt", 0x60D5390, 0x60D5395),
    ("broadcast.txt", 0x60D57C0, 0x60D5855),
]

EXPECTED_CALLS = {
    0x5D52CF0: ["0x5d7f8f6", "0x5ddd633", "0x5e90366", "0x5e939c0"],
}

EXPECTED_JUMPS = {0x5D52CF0: []}

EXPECTED_INTERNAL_CALLS = ["0x5d52d07"]
EXPECTED_INTERNAL_JUMPS = ["0x5d52d67"]
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D52CF0: "f30f1efa",
    0x5D52D07: "e884263800",
    0x5D52D3A: "c6401000",
    0x5D52D67: "e9542a3800",
    0x60D5390: "f30f1efa",
    0x60D57DA: "e831c03100",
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
                "acquire.txt", "broadcast.txt", "frames.txt",
                "relocations.txt", "callers.tsv", "export_excerpts.py",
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
    for target in (0x5D52CF0,):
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
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["routine"]["address"] != "0x5d52cf0":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d52cf0..0x5d52d6c":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 124:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 1:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 1:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["acquire"]["callee"] != "0x60d5390":
        fail("records acquire callee mismatch")
    if records["broadcast"]["callee"] != "0x60d57c0":
        fail("records broadcast callee mismatch")
    if records["scan"]["chunk_size_bytes"] != 512:
        fail("records chunk size mismatch")
    if records["entry_size_bytes"] != 32:
        fail("records entry size mismatch")
    if records["fields"]["cursor"] != "owner +0xb30":
        fail("records cursor field mismatch")
    if records["fields"]["map_slot"] != "owner +0xb48 (the current chunk's slot; the next chunk is taken from the following slot, +8 at a time)":
        fail("records map slot mismatch")
    if records["census"]["direct_call_count"] != 4:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 1:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_flag_clear_52cf0_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 threshold flag clear 0x5d52cf0', '', '## Bounded question', '', 'What does routine `0x5d52cf0` (FDE `0x5d52cf0..0x5d52d6c`,', '124 bytes) do with its owner argument and threshold, and what', 'does it broadcast on when it finishes?', '', '## Answer, pinned to the target', '', 'The routine takes two arguments -- an owner pointer in `rdi`', 'and a threshold in `rsi` -- and returns through a tail jump,', 'not a `ret`. End to end, in order:', '', '1. **Acquire.** Call `0x60d5390` with owner `+0x9c8`. That', '   callee is a no-op stub: its whole body is `endbr64; ret`', '   (FDE `0x60d5390..0x60d5395`), so the call returns at once', '   and changes nothing observable. It is pinned, not assumed:', '   the stub is shipped verbatim as `acquire.txt`.', "2. **Scan.** Walk the owner's entry sequence, which is chunked", '   in 0x200-byte blocks of 0x20-byte entries. The walk state is', '   read from the owner: cursor at `+0xb30`, current chunk end', '   at `+0xb40`, end cursor at `+0xb50`, and the current', "   chunk's map slot at `+0xb48` (the next chunk is taken from", '   the following slot, +8 at a time). For each entry, in order:', '   - if the cursor equals the end cursor, stop;', "   - if the entry's first qword (its key) is unsigned-greater", '     than the threshold, stop at once -- later entries, in this', '     and later chunks, are untouched. (AT&T `cmp (%rax),%rbx`', '     at `0x5d52d35` computes rbx minus the key, so the `jb` at', '     `0x5d52d38` exits exactly when the threshold is', '     unsigned-less than the key; a key equal to the threshold', '     is cleared, not stopped on. An earlier revision of this', "     packet had the direction inverted; slopbot's limited", '     review of the PR caught it and this revision corrects', '     the model, the tests, and the records to match the bytes);', '   - otherwise write 0 to the byte at entry `+0x10` and advance', '     the cursor by 0x20;', '   - when the cursor reaches the current chunk end, take the', '     next chunk base from the next map slot, set the chunk end', '     to base + 0x200, and stop if that base equals the end', "     cursor, else continue with the new chunk's first entry.", '   The field at `+0xb38` (between cursor and chunk end) is', '   never read, and no entry byte other than `+0x10` is written.', '   No owner field is written anywhere in the routine.', '3. **Broadcast.** Tail-jump to `0x60d57c0` with owner `+0xb70`.', "   That callee's first action is `pthread_cond_broadcast` on", '   its argument (call at `0x60d57da`), so the `+0xb70` member', "   is broadcast on; the callee's internal error path (fprintf", '   + abort on an unexpected broadcast result) is callee-internal', '   and is recorded, not modelled. The whole callee is shipped', '   verbatim as `broadcast.txt`.', '', "The routine's own control transfers are exactly one direct call", '(the acquire stub at `0x5d52d07`), one direct tail jump out', '(the broadcast jump at `0x5d52d67`), and no indirect transfer', 'of any kind. It has no landing-pad block; the four bytes after', 'the FDE range (`0x5d52d6c..0x5d52d70`) are `int3` padding', 'before the next FDE at `0x5d52d70`.', '', '## Consumers (site-only)', '', 'The census finds exactly four direct call sites, no tail jumps:', '', '- `0x5d7f8f6`, inside caller `0x5d7f3b0..0x5d7fb40`, which', '  moves its `r12` into `rsi` and its `rbp` into `rdi` before', '  the call;', '- `0x5ddd633`, inside caller `0x5ddd080..0x5ddd673`, which', '  moves its `r12` into `rdi` before the call (its `rsi` setup', '  lies outside the excerpt window and is not pinned);', '- `0x5e90366`, inside caller `0x5e8ef90..0x5e904bd`, which', '  moves a caller stack value at `-0x678(%rbp)` into `rdi`', '  before the call (its `rsi` setup is not pinned);', '- `0x5e939c0`, inside caller `0x5e91ed0..0x5e9406a`, which', '  moves its `r14` into `rdi` before the call (its `rsi` setup', '  is not pinned).', '', 'Only the sites, FDE ranges, and the pinned moves above are', 'claimed; wider caller semantics are not.', '', '## NOT claimed', '', 'What the owner, the entries, the keys, or the `+0x10` flag byte', 'denote; the order the entries are stored in beyond the', 'above-threshold stop rule; what the acquire stub or the', 'broadcast callee do beyond the pinned body and first action', 'noted above; caller semantics beyond the sites, FDE ranges,', 'and pinned moves; or behaviour on dangling pointers, a null', 'owner (the model raises, stated openly), or a map slot list', 'that runs out at a chunk end (the binary reads the next slot', 'unchecked; the model raises instead, stated openly). The', 'deque-shaped reading of the fields (cursor / chunk end / end', 'cursor / map slot) is an inference from the walk shape,', 'recorded as such in `records.json`; the model implements the', 'literal transition rules, not the inferred container type.', 'The neighbouring routines are not part of this claim.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `export_excerpts.py` from a fresh objdump run. The', '  mnemonics in it (including `endbr64`) are genuine', '  instructions present in the target binary, not', '  placeholders; `verify.py` checks every excerpt instruction', '  byte-for-byte against the raw binary.', '- `acquire.txt`: the no-op acquire stub, verbatim, from the', '  same generator.', '- `broadcast.txt`: the tail-jump target, verbatim, from the', '  same generator; its broadcast call is at `0x60d57da`.', '- `frames.txt`: the routine, acquire-stub, broadcast, and', '  caller FDE lines from a fresh readelf frame dump.', '- `callers.tsv`: the four direct call sites from the census.', '- `relocations.txt`: empty -- no RELATIVE relocation record', '  mentions this routine.', '- `census.py`: reproduces the census (executable-LOAD-segment', '  exhaustive E8/E9 scan with objdump confirmation of each', "  candidate, plus the routine's own transfers from one linear", '  disassembly).', '- `verify.py`: the runnable checker behind ALL CHECKS PASSED', '  (digest, provenance, manifest, excerpt regeneration', '  byte-for-byte, every excerpt instruction byte-for-byte,', '  FDE ranges, census, records, model tests).', '', '## Reproduce', '', 'Tool versions: GNU objdump/readelf (Binutils 2.42),', 'Python 3.12.3. From the repository root:', '', '    python3 research/work-items/RE-001-flag-clear-52cf0-115/export_excerpts.py', '    python3 research/work-items/RE-001-flag-clear-52cf0-115/census.py', '    python3 research/work-items/RE-001-flag-clear-52cf0-115/verify.py', '    python3 tests/test_flag_clear_52cf0_115.py', '', 'Repository-wide gates (`make verify`, `make test`,', '`make catalogue-check`) are not claimed here: the baseline', 'is affected by missing LFS material and by this VM having no', "cargo/rustc, so only the packet's own checker and the model", "tests are claimed green. The next step is the four callers'", 'wider behaviour around this routine, and what the `+0x10`', 'flag byte gates downstream.']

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
