"""Checker for the RE-001-refcount-increment-12a00-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-refcount-increment-12a00-115/verify.py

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
model tests. The Unicorn differential (differential.py) is a
separate check that needs the unicorn package. Prints ALL
CHECKS PASSED on success, else raises.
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
    ("main.txt", 0x5F12A00, 0x5F12A09),
]

EXPECTED_CALLS = {
    0x5F12A00: ["0x5d8bcb8", "0x5d95ad5", "0x5f13fd6"],
}

EXPECTED_JUMPS = {0x5F12A00: []}

EXPECTED_INTERNAL_CALLS = []
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5F12A00: "f30f1efa",
    0x5F12A04: "83474001",
    0x5F12A08: "c3",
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
                "differential.py"}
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
    for target in (0x5F12A00,):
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
    if records["routine"]["address"] != "0x5f12a00":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5f12a00..0x5f12a09":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 9:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 0:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 0:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if len(records["writes"]) != 1 or records["writes"][0]["offset"] != "0x40":
        fail("records writes must be the single +0x40 dword")
    if len(records["reads"]) != 1 or records["reads"][0]["offset"] != "0x40":
        fail("records reads must be the single +0x40 dword")
    if records["census"]["direct_call_count"] != 3:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 0:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_refcount_increment_12a00_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 refcount increment 0x5f12a00', '', '## Bounded question', '', 'The merged drain-driver packet (RE-001-drain-driver-115) mapped', 'the copy-on-write prepare at 0x5f13f90 end to end, but left two', 'of its helpers by contract only: "The field-by-field contents', 'moved by 0x5f12840 and established by 0x5f12a00 are unknown; both', 'are by contract only." What does the callee at 0x5f12a00 --', 'called by the prepare on the fresh object immediately before the', 'tail jump into the release -- actually do to that object, and', 'who else calls it?', '', '## Answer, pinned to the target', '', 'The routine (FDE `0x5f12a00..0x5f12a09`, 9 bytes, CIE 0, no', 'LSDA) is three instructions:', '', '```', 'endbr64', 'addl $0x1, 0x40(%rdi)', 'ret', '```', '', 'It takes one argument, an object pointer in `rdi`, and its', 'entire observable effect is a single read-modify-write: the', 'unsigned 32-bit dword at object `+0x40` is incremented by one,', 'wrapping modulo 2^32. In particular:', '', '- It establishes no field contents. In the prepare sequence the', '  only state change this call makes to the fresh object is the', '  `+0x40` increment; whatever the move helper 0x5f12840 copied', '  into the other fields is neither read nor modified here.', '- The increment is a plain `addl` with no `lock` prefix, so the', '  read-modify-write is not atomic, and it neither saturates nor', '  traps: a count of 0xffffffff wraps to 0.', '- It reads and writes exactly one field, and nothing else:', '', '| offset | width | role |', '| ------ | ----- | ---- |', '| `+0x40` | 4 bytes | unsigned reference count; read and stored back incremented by one |', '', '- It makes no calls, takes no branch, has no tail jump and no', '  landing pad, pushes nothing on the stack, has no stack', '  canary and no rip-relative reference. It writes no register:', '  only the flags are set, by the `addl`, per its result; `rax`', '  and every other register are preserved, and all three census', '  callers treat the routine as returning void.', '', 'The `+0x40` dword is the shared reference count of the inner', 'object: the merged drain-driver packet pinned the matching', 'release at 0x5f13ea0, whose first step decrements the same dword', 'and runs its destroy path only when the result reaches zero,', "and the prepare's sole-owner fast path returns exactly when the", "old object's count is 1. So 0x5f12a00 is the retain primitive of", 'that pair -- the increment half, shared by every caller that', 'takes a new reference -- and this packet closes the drain-driver', "packet's by-contract use of it. The move helper 0x5f12840", 'remains by contract only; it is a separate, larger item and is', 'not claimed here.', '', '## Consumers (site-only)', '', 'The census finds exactly three direct call sites, no tail', 'jumps, no stored qwords and no RELATIVE addends:', '', '- `0x5f13fd6`, inside the copy-on-write prepare', '  `0x5f13f90..0x5f13ff5` (mapped by RE-001-drain-driver-115).', '  `rdi` is the fresh 0x50-byte object; the call runs after', '  `[outer + 0x08]` has been stored with the new pointer and', '  immediately before the tail jump into the release 0x5f13ea0', '  on the old object.', '- `0x5d8bcb8`, inside caller `0x5d8bc90..0x5d8bcd2`. The', '  argument setup is visible immediately before the call: `rdi`', "  is reloaded from the caller object's `+0x10` field", '  (`mov 0x10(%rdi), %rdi` at 0x5d8bcb0). Caller semantics', '  beyond the site, the FDE range and that load are not', '  claimed.', '- `0x5d95ad5`, inside caller `0x5d954b0..0x5d96890`. Only the', '  site and FDE range are claimed; the argument setup is', '  earlier in this large caller and was not read.', '', '## NOT claimed', '', 'What the reference count counts (what ownership means to the', 'callers); what the move helper 0x5f12840 copies into the fresh', 'object before this call runs in the prepare; what any caller', 'does after the increment; behaviour on a null object pointer', '(the `addl` dereferences `rdi + 0x40` unconditionally, so a null', 'pointer faults at address 0x40 -- stated openly, and the model', 'does not accept a count read from a null object); behaviour', 'under concurrent access (the increment is not atomic, and', 'whether callers serialise it is a caller question); the meaning', 'of the neighbouring routines at 0x5f12a10 and 0x5f12a20 (two', 'small getters) or of the larger window at 0x5f12a30.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x5f12a00 --stop-address=0x5f12a09 work/hl-node-115.bin`.', '  Instruction-level detail lives only in that excerpt text,', '  never as a per-instruction list in records.json. The opening', '  `endbr64` (bytes `f3 0f 1e fa`) is a genuine instruction', '  present in the target binary, not a placeholder. The bytes', '  after the FDE range (0x5f12a09..0x5f12a10) are int3 padding,', '  not a landing-pad block.', '- `records.json`: semantic records only (the single', '  unconditional effect, the read/write field, the census, the', '  consumers, the closed unknown).', '- `frames.txt`: FDE lines for the routine and its three caller', '  functions. `callers.tsv`: the three direct call sites with', '  their smallest enclosing caller FDE ranges.', '  `relocations.txt` is empty: no relocation record mentions', '  this routine.', '- Census method: the external call census uses the exhaustive', '  executable-segment E8/E9 scan with objdump confirmation per', '  candidate; all three sites were confirmed as real', "  `call 0x5f12a00` instructions by direct dumps. The routine's", '  own control transfers are classified from one linear', '  disassembly of the whole routine range (true instruction', '  starts only): there are none.', '- `verify.py` re-checks the digest, the manifest, excerpt', '  regeneration byte-for-byte against a fresh objdump run, every', '  excerpt instruction byte-for-byte against the raw binary, the', '  FDE ranges, the empty relocation set, the census, the', '  records, and the model tests. `census.py` reproduces the', '  census; `export_excerpts.py` regenerates `main.txt`.', '- Model: `tools/refcount_increment_12a00_115.py`, tested by', '  `tests/test_refcount_increment_12a00_115.py` (19 checks,', '  including both wrap boundaries).', '- Differential: `differential.py` runs the real 9 bytes under', '  Unicorn against the model on 704 cases (structured boundary', '  counts plus randomised object images and register fills),', '  comparing the whole 4 KiB object page byte for byte and every', '  general-purpose register the routine must preserve: 0', '  mismatches.', '', '## Reproduce', '', 'Working directory: the repository root. Tools, all from this', 'run:', '', '- GNU objdump (GNU Binutils for Ubuntu) 2.42, invoked as', '  `objdump -d --start-address=0x5f12a00 --stop-address=0x5f12a09 work/hl-node-115.bin`', '- GNU readelf (GNU Binutils for Ubuntu) 2.42, invoked as', '  `readelf --debug-dump=frames work/hl-node-115.bin` and', '  `readelf -r work/hl-node-115.bin`', '- Python 3.12.3 for `census.py`, `verify.py`,', '  `export_excerpts.py`, and the model tests; the Unicorn', '  differential additionally needs the `unicorn` package', '  (2.1.4 used here).', '- Input: `work/hl-node-115.bin`, SHA-256 as above; no', '  execution of the target binary (the differential emulates', '  the 9 routine bytes only), no network, no side effects', '  beyond writing the packet files listed in MANIFEST.sha256.', '', '## Verification scope and next step', '', "This packet's own checker (`verify.py`), the model tests and", 'the Unicorn differential are run before submission and must', 'print ALL CHECKS PASSED, the model check count and', 'DIFFERENTIAL PASSED. Repository-wide gates (`make verify`,', '`make test`, `make catalogue-check`) are run and reported', 'separately with the change; their full-tree baseline on this', 'VM is affected by submodule state and the absence of', 'cargo/rustc, which are pre-existing environment limits, not', 'results of this change. The next question is the remaining', 'by-contract helper of the same prepare: what the move helper', '0x5f12840 copies, field by field, from the old inner object', '(and its `outer + 0x18` argument) into the fresh one.']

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
