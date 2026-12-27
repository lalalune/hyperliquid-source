"""Checker for the RE-001-chain-walk-51ea0-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-chain-walk-51ea0-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 1
direct call, 0 tail jumps, no stored qwords, no RELATIVE
addends, 4 internal calls, 1 internal direct tail jump,
3 internal indirect calls, 0 internal indirect tail jumps) and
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
    ("main.txt", 0x5D51EA0, 0x5D51FEB),
    ("cleanup.txt", 0x5D51E6E, 0x5D51E93),
]

EXPECTED_CALLS = {
    0x5D51EA0: ["0x5e631de"],
}

EXPECTED_JUMPS = {0x5D51EA0: []}

EXPECTED_INTERNAL_CALLS = ["0x5d51ee4", "0x5d51eef", "0x5d51f7d",
                           "0x5d51fda"]
EXPECTED_INTERNAL_JUMPS = ["0x5d51fe6"]
EXPECTED_INTERNAL_INDIRECT_CALLS = ["0x5d51f60", "0x5d51fc6",
                                    "0x5d51fd6"]
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D51EA0: "f30f1efa",
    0x5D51EDA: "488dbb30030000",
    0x5D51F60: "ff9018010000",
    0x5D51F7D: "e8feed6900",
    0x5D51E6E: "4c89e7",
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
                "cleanup.txt", "frames.txt", "relocations.txt",
                "callers.tsv", "export_excerpts.py", "census.py",
                "verify.py"}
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
    for target in (0x5D51EA0,):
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
    if records["routine"]["address"] != "0x5d51ea0":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d51ea0..0x5d51feb":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 427:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 4:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 1:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 3:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["gate"]["fields"] != ["object +0x418", "object +0x420"]:
        fail("records gate fields mismatch")
    if records["setup"][0]["callee"] != "0x60a1500":
        fail("records setup1 callee mismatch")
    if records["setup"][1]["callee"] != "0x603d410":
        fail("records setup2 callee mismatch")
    if records["walk"]["vtable_slot"] != "0x118":
        fail("records walk slot mismatch")
    if records["walk"]["sentinel_address"] != "0x64ed1b8":
        fail("records sentinel address mismatch")
    if records["walk"]["max_nodes"] != 5:
        fail("records max nodes mismatch")
    if records["census"]["direct_call_count"] != 1:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 4:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_chain_walk_51ea0_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 guarded chain walk 0x5d51ea0', '', '## Bounded question', '', 'What does routine `0x5d51ea0` (FDE `0x5d51ea0..0x5d51feb`,', '427 bytes) do with its destination and source arguments, and', 'which virtual method does it end up calling?', '', '## Answer, pinned to the target', '', 'The routine takes two arguments -- a destination pointer in', '`rdi` and a source object pointer in `rsi` -- and returns the', 'destination pointer. End to end, in order:', '', '1. **Gate.** Read the qwords at source `+0x418` and `+0x420`.', '   When BOTH are zero, the destination is zeroed and the', '   routine returns at once: bytes 0-5 (a dword at `+0x00` and a', '   word at `+0x04`) and bytes 8-15 (a qword at `+0x08`) are', '   written zero; bytes 6-7 are never written. No setup call,', '   no walk, no virtual call, no temp disposal happens on this', '   path, and the stack temp at `rsp` is never read.', '2. **Setup** (only when the gate passes, i.e. either field is', '   non-zero). Call `0x60a1500` with (source `+0x330`, source),', '   then call `0x603d410` with (the stack temp slot at `rsp`,', "   the first call's result). Both callees are opaque here;", '   what is pinned is the argument lists and order. The second', '   call fills a 32-byte string-shaped temp at `rsp` (pointer', '   at `+0x00`, capacity-or-inline-buffer at `+0x10`).', '3. **Chain walk.** Start from the node at source `+0x318` and', "   follow each node's `+0x48` link. Each node's vtable slot", "   at `+0x118` is compared with the previous node's slot,", '   where the first node is compared with the sentinel qword', '   at `0x64ed1b8` (loaded rip-relative at `0x5d51f05`). The', "   first node whose slot differs from its predecessor's is", '   called through that slot with (destination, node, temp', '   slot). If the first four nodes all carry the same slot,', '   the fifth node is called through its slot unconditionally.', '   At most five nodes are visited; the walk has no other exit.', '4. **Temp disposal**, by the std::string SSO rule: if the temp', "   pointer differs from the temp's own `+0x10` slot address", '   (heap form), delete it with size capacity `+ 1`, capacity', '   read from the `+0x10` slot; inline form frees nothing. The', '   temp size field at `+0x08` is never read by this routine.', '', "The routine's own control transfers are exactly four direct", 'calls (the two setup calls, the temp operator delete, and the', 'stack-canary failure call), one direct tail jump out (the', "landing pad's jump to the cleanup block), and three indirect", 'calls (the three virtual slot call sites at `0x5d51f60`,', '`0x5d51fc6` and `0x5d51fd6`); it has no indirect tail jump.', 'Its landing-pad entry at `0x5d51fdf` lies inside the FDE', 'range, saves the incoming value in `rbx`, and jumps to the', 'cleanup block at `0x5d51e6e..0x5d51e93`, which disposes the', 'temp string (std::string `_M_dispose` on the temp slot) and', 'resumes unwinding. It is recorded, not modelled as a normal', 'return. The single byte after the FDE range (`0x5d51feb`) is', '`int3` padding before the next FDE at `0x5d51fec`; the `int3`', 'padding at `0x5d51e93..0x5d51ea0` follows the cleanup block.', '', '## Consumers (site-only)', '', 'The census finds exactly one direct call site, no tail jumps:', '', '- `0x5e631de`, inside caller `0x5e62c50..0x5e65462`, which', '  moves its `rbx` into `rdi` and a caller stack value into', '  `rsi` before the call.', '', 'Only the site and FDE range are claimed; caller argument', 'setup beyond those two moves is not pinned here.', '', '## NOT claimed', '', 'What the setup callees compute, what the source fields, the', 'nodes, the vtable slot, or the sentinel denote, caller', 'semantics beyond the site and FDE range, or behaviour on', 'dangling pointers or a null source, head node, or chain link', '(the routine reads them unconditionally, so the model raises', 'on nulls, stated openly). The neighbouring routines are not', 'part of this claim.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `export_excerpts.py` from a fresh objdump run. The', '  mnemonics in it (including `endbr64`) are genuine', '  instructions present in the target binary, not', '  placeholders; `verify.py` checks every excerpt instruction', '  byte-for-byte against the raw binary.', '- `cleanup.txt`: the landing-pad cleanup block, verbatim,', '  from the same generator.', '- `frames.txt`: the routine, cleanup-block, and caller FDE', '  lines from a fresh readelf frame dump.', '- `callers.tsv`: the one direct call site from the census.', '- `relocations.txt`: empty -- no RELATIVE relocation record', '  mentions this routine.', '- `census.py`: reproduces the census (executable-LOAD-segment', '  exhaustive E8/E9 scan with objdump confirmation of each', "  candidate, plus the routine's own transfers from one linear", '  disassembly).', '- `verify.py`: the runnable checker behind ALL CHECKS PASSED', '  (digest, provenance, manifest, excerpt regeneration', '  byte-for-byte, every excerpt instruction byte-for-byte,', '  FDE ranges, census, records, model tests).', '', '## Reproduce', '', 'Tool versions: GNU objdump/readelf (Binutils 2.42),', 'Python 3.12.3. From the repository root:', '', '    python3 research/work-items/RE-001-chain-walk-51ea0-115/export_excerpts.py', '    python3 research/work-items/RE-001-chain-walk-51ea0-115/census.py', '    python3 research/work-items/RE-001-chain-walk-51ea0-115/verify.py', '    python3 tests/test_chain_walk_51ea0_115.py', '', 'Repository-wide gates (`make verify`, `make test`,', '`make catalogue-check`) are not claimed here: the baseline', 'is affected by missing LFS material and by the absence of', 'cargo/rustc on this VM, which predates this change.', '', '## Concrete next step', '', 'Decompose the single caller `0x5e62c50..0x5e65462` around', 'the call site (what its `rbx` denotes, what follows the', 'call), and decompose the setup callees `0x60a1500` and', '`0x603d410` that fill the temp the virtual call receives.', '', '## Model update', '', '- `dispose_temp()` in `tools/chain_walk_51ea0_115.py` matches `0x5d51f74..0x5d51f7d` (`main.txt`: `mov 0x10(%rsp),%rax; lea 0x1(%rax),%rsi; call _ZdlPvm@plt`): heap-temp disposal wraps `capacity + 1` to 64 bits (`((capacity & MASK64) + 1) & MASK64`), passing `0` when `capacity == 0xffffffffffffffff`.']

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
