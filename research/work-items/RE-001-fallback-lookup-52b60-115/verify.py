"""Checker for the RE-001-fallback-lookup-52b60-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-fallback-lookup-52b60-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 6
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends, 1 internal call, 0 internal tail jumps, 0 internal
indirect calls/tail jumps) and the callers.tsv caller function
against the smallest enclosing FDE range from a fresh frame
dump; the semantic records; and the model tests. Prints
ALL CHECKS PASSED on success, else raises.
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
    ("main.txt", 0x5D52B60, 0x5D52BA9),
]

EXPECTED_CALLS = {
    0x5D52B60: ["0x5de34a6", "0x5de52e0", "0x5df2fc5",
                "0x5df2fe8", "0x5df4ca4", "0x5df4cc3"],
}

EXPECTED_JUMPS = {0x5D52B60: []}

EXPECTED_INTERNAL_CALLS = ["0x5d52b76"]
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D52B60: "f30f1efa",
    0x5D52B76: "e8b5a20300",
    0x5D52B90: "488b85100d0000",
    0x5D52BA0: "488b85080d0000",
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
    for target in (0x5D52B60,):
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
    if records["routine"]["address"] != "0x5d52b60":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d52b60..0x5d52ba9":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 73:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 1:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 0:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["callee"]["address"] != "0x5d8ce30":
        fail("records callee address mismatch")
    if records["census"]["direct_call_count"] != 6:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 1:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_fallback_lookup_52b60_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 three-stage fallback lookup 0x5d52b60', '', '## Bounded question', '', 'What does routine `0x5d52b60` (FDE `0x5d52b60..0x5d52ba9`,', '73 bytes) return for an object, a query value, and an index,', 'and in what order does it try its sources?', '', '## Answer, pinned to the target', '', 'The routine takes three arguments -- an object pointer in', '`rdi`, a query value in `rsi`, and an index in `rdx` -- and', 'returns one pointer, resolved in order:', '', '1. **Callee.** Call `0x5d8ce30` (FDE `0x5d8ce30..0x5d8ce53`)', '   with the original `rsi` as the first argument and the', '   original `rdx` as the second. A non-null result is returned', '   at once; nothing else is read. The callee is opaque here;', '   only its argument list and order are pinned.', '2. **Array.** Read the pointer array at object `+0xd10` and', '   take entry `[index]` (8-byte stride, so the index counts', '   pointers, not bytes). A non-null entry is returned. The', '   index used here is the value saved in `rbx` before the', '   callee call, so it is the same index the callee received,', '   even though the callee may clobber `rdx`.', '3. **Default.** Return the pointer at object `+0xd08`,', '   whatever it is -- including null when the default slot', '   itself is null.', '', 'The routine writes nothing and makes no other call. The', 'three returns share one epilogue (`0x5d52b80..0x5d52b86`):', 'the array-miss path jumps there after loading the default,', 'and the callee-hit and array-hit paths branch there directly.', "The routine's one internal jump (`0x5d52ba7` to `0x5d52b80`)", 'lands inside the routine, so it is not a tail jump out.', 'There is no landing-pad entry inside the FDE range and no', 'exception cleanup block for this routine.', '', '## Consumers (site-only)', '', 'The census finds exactly six direct call sites, no tail', 'jumps:', '', '- `0x5de34a6`, inside caller `0x5de3340..0x5de404e`.', '- `0x5de52e0`, inside caller `0x5de44c0..0x5de7ed0`.', '- `0x5df2fc5` and `0x5df2fe8`, inside caller', '  `0x5df2380..0x5df3659`.', '- `0x5df4ca4` and `0x5df4cc3`, inside caller', '  `0x5df3dd0..0x5df64b6`.', '', 'Only the sites and FDE ranges are claimed; caller argument', 'setup is not pinned here.', '', '## NOT claimed', '', 'What the callee at `0x5d8ce30` computes from (query, index),', 'what the object, the `+0xd10` array, or the `+0xd08` default', 'slot denote, caller semantics beyond the site and FDE range,', 'or behaviour on dangling pointers, a null object pointer', '(the routine reads `+0xd10`/`+0xd08` on the miss paths, so', 'the model raises on a null object, stated openly), or an', 'out-of-range index (the binary reads past the array', 'unchecked; the model raises instead, stated openly).', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x5d52b60 --stop-address=0x5d52ba9 work/hl-node-115.bin`.', '  Instruction-level detail lives only in this excerpt text, not', '  in `records.json`, which carries semantic records only.', '  Mnemonics in the excerpt (including `endbr64` at the routine', '  entry) are genuine instructions present in the target binary,', '  not placeholders; `verify.py` checks every excerpt', '  instruction byte-for-byte against the raw binary and against', '  a fresh objdump run.', '- `frames.txt`: the routine FDE line, the callee FDE line,', '  and the caller FDE lines, from', '  `readelf --debug-dump=frames`.', '- `callers.tsv`: the six call sites with their caller FDE', '  ranges, reproduced by `census.py`.', '- `relocations.txt`: empty -- no RELATIVE relocation mentions', '  the routine address.', '- `records.json`: semantic records only (stages, callee', '  argument list, field offsets, census counts).', "- `verify.py`, `export_excerpts.py`, `census.py`: the packet's", '  own runnable checkers, committed in the packet.', '', '## Reproduce', '', 'From the repository root, with GNU objdump/readelf (Binutils', '2.42) and Python 3.12.3:', '', '- `python3 research/work-items/RE-001-fallback-lookup-52b60-115/export_excerpts.py`', '- `python3 research/work-items/RE-001-fallback-lookup-52b60-115/census.py`', '- `python3 research/work-items/RE-001-fallback-lookup-52b60-115/verify.py`', '- `python3 tests/test_fallback_lookup_52b60_115.py`', '', 'Repository-wide gates (`make verify`, `make test`,', '`make catalogue-check`) are not claimed here: the baseline on', 'this machine is affected by missing LFS material and by the', 'absence of cargo/rustc, and this packet changes no', "repository-wide behaviour. Only this packet's checker and the", 'model tests are claimed.', '', '## Next step', '', 'What the six callers pass as (query, index) and what the', 'callee at `0x5d8ce30` (35 bytes) computes from them; the', 'neighbouring `0x5d52c80` lock-and-pop routine is a separate', 'candidate, not part of this claim.']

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
