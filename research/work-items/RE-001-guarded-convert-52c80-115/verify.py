"""Checker for the RE-001-guarded-convert-52c80-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-guarded-convert-52c80-115/verify.py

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
addends, 3 internal calls, 1 internal tail jump, 0 internal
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
    ("main.txt", 0x5D52C80, 0x5D52CE8),
    ("predicate.txt", 0x5F03B40, 0x5F03B50),
    ("cleanup.txt", 0x5D52C70, 0x5D52C80),
]

EXPECTED_CALLS = {
    0x5D52C80: ["0x5e63c38"],
}

EXPECTED_JUMPS = {0x5D52C80: []}

EXPECTED_INTERNAL_CALLS = ["0x5d52c97", "0x5d52cb7", "0x5d52cc1"]
EXPECTED_INTERNAL_JUMPS = ["0x5d52ce3"]
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x5D52C80: "f30f1efa",
    0x5D52C85: "488dafc8090000",
    0x5D52C97: "e8a49d3100",
    0x5D52CB7: "e8840e1b00",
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
                "predicate.txt", "cleanup.txt",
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
             "work/hl-node-115.bin"], capture_output=True, text=True,
            check=True, cwd=ROOT).stdout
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
    for target in (0x5D52C80,):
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
    if records["routine"]["address"] != "0x5d52c80":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d52c80..0x5d52ce8":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 104:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 3:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 1:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if records["mutex_member_offset"] != "0x9c8":
        fail("records mutex offset mismatch")
    if records["selection"]["slot_offsets"]["first"] != "0xb50":
        fail("records selection first offset mismatch")
    if records["selection"]["slot_offsets"]["compare"] != "0xb58":
        fail("records selection compare offset mismatch")
    if records["selection"]["slot_offsets"]["end"] != "0xb68":
        fail("records selection end offset mismatch")
    if records["converter"]["address"] != "0x5f03b40":
        fail("records converter address mismatch")
    if records["consumer"]["site"] != "0x5e63c38":
        fail("records consumer site mismatch")
    if records["census"]["direct_call_count"] != 1:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_guarded_convert_52c80_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 guarded element conversion 0x5d52c80', '', '## Bounded question', '', 'What does routine `0x5d52c80` (FDE `0x5d52c80..0x5d52ce8`,', '104 bytes) compute for one owner object, and how is its result', 'consumed by its one caller? The routine sits next to the', 'fallback lookup (`0x5d52b60`, mapped in an earlier packet) and', 'was listed as the next candidate after it: the lock-and-pop', 'routine at `0x5d52c80`.', '', '## Answer, pinned to the target', '', 'The routine takes one argument -- an owner object pointer in', '`rdi` -- and returns one 32-bit value. In order:', '', '1. **Acquire.** Call `0x606ca40` with the member at owner', '   `+0x9c8` (`lea 0x9c8(%rdi),%rbp` at `0x5d52c85`, then', '   `mov %rbp,%rdi` at `0x5d52c90`, call at `0x5d52c97`).', '   The acquire callee is opaque here: only its argument and', '   its pairing with the release call below are pinned, not', '   its internals.', '2. **Select an element pointer P.** Load A = qword at owner', '   `+0xb50` and compare it with the qword at owner `+0xb58`:', '   - A != [owner `+0xb58`]: P = qword at (A `- 0x18`)', '     (`mov -0x18(%rax),%rdi` at `0x5d52cb3`).', '   - A == [owner `+0xb58`]: load E = qword at owner `+0xb68`,', '     then P = qword at ([E `- 8`] `+ 0x200 - 0x18`)', '     (`mov -0x8(%rdx),%rax` at `0x5d52cd0`,', '     `add $0x200,%rax` at `0x5d52cd4`, back to `0x5d52cb3`).', '3. **Convert.** Call `0x5f03b40` with P (call at `0x5d52cb7`).', '   That callee is only 16 bytes and is pinned end to end', '   (excerpt `predicate.txt`): it loads Q = qword at P, compares', '   the qword at Q `+0x58` with zero, and returns Q with its low', '   byte replaced by 1 when that qword is zero, else 0. The', '   upper bytes of the returned `eax` are NOT cleared: `sete`', "   writes only `%al`, so the caller receives Q's low 32 bits", '   with the low byte replaced by the predicate bit.', '4. **Release and return.** Call `0x60d52f0` with the same', '   `+0x9c8` member (`mov %rbp,%rdi` at `0x5d52cbc`, call at', "   `0x5d52cc1`), then return the converter's `eax` unchanged", '   (`mov %eax,%ebx` at `0x5d52cbf`, `mov %ebx,%eax` at', '   `0x5d52cca`). The release callee calls', '   `pthread_mutex_unlock@plt`, which is the evidence that the', '   `+0x9c8` member is a mutex-shaped object.', '', '**Exception path.** The landing-pad entry at `0x5d52cdc`', '(inside the routine FDE range) saves the exception object in', '`rbx` and jumps to the cleanup block at `0x5d52c70`', '(excerpt `cleanup.txt`), which releases the same `+0x9c8`', 'member and then calls `_Unwind_Resume`. So the guard is', 'released on the exception path too, never held across it.', '', '**What is not a pop.** The routine stores nothing to the', 'owner object or to any element slot -- every write it', 'performs is to its own stack frame -- so no removal or', 'mutation of an element is claimed. The earlier working label', '"lock-and-pop" is not carried into the claim: the pinned', 'behavior is acquire, select, convert, release, return.', '', '**Trailing bytes.** There are no trailing bytes inside the', 'FDE range after the landing-pad jump', '(`0x5d52ce3..0x5d52ce8`); the next routine starts at', '`0x5d52ce8`. The `nop` at `0x5d52ccf` is alignment padding', 'between the normal return and the second selection branch,', 'inside the routine.', '', '## Consumer (site + argument setup, pinned)', '', 'The census finds exactly one direct call site, no tail jumps:', '`0x5e63c38`, inside the caller `0x5e62c50..0x5e65462`. The', "caller's excerpt (not shipped; only the site, the caller FDE", 'range, and this setup are claimed) moves its `r15` into `rdi`', '(`0x5e63c35`) before the call, and tests the returned low', 'byte at once (`test %al,%al` at `0x5e63c3d`,', "`jne 0x5e63cf3`). So the caller's branch depends only on the", "returned low byte -- which is exactly the converter's", 'predicate bit -- and the upper returned bytes are ignored', "there. The caller's other behaviour is not pinned here.", '', '## NOT claimed', '', 'What the owner object, the `+0x9c8` member, the slots at', '`+0xb50`/`+0xb58`/`+0xb68`, or the elements denote; what the', 'acquire callee (`0x606ca40`) does internally; what the', "converter callee's target object or its `+0x58` field mean", 'beyond the zero test; any removal or mutation of an element;', 'caller semantics beyond the site, the caller FDE range, the', 'argument setup, and the low-byte test above; or behaviour on', 'dangling pointers, a null owner (the routine reads its slots', 'unconditionally, so the model raises on a null owner, stated', 'openly), or an out-of-range selection (the binary', 'dereferences unchecked; the model raises instead, stated', 'openly).', '', '## Evidence packet', '', '- `main.txt`: the whole routine, verbatim, exactly as', '  objdump emitted it. Instruction-level detail lives only in', '  these excerpt text files, not in `records.json`.', '- `predicate.txt`: the whole 16-byte converter callee,', '  verbatim.', '- `cleanup.txt`: the exception cleanup block, verbatim.', '- `frames.txt`: the FDE lines for the routine, the cleanup', '  block, the converter, the acquire and release callees, and', '  the caller.', '- `callers.tsv`: the one call site.', '- `records.json`: semantic records only -- branch', '  site/target pairs, selection rules, converter steps,', '  exception-path steps, consumer setup. No per-instruction', '  mnemonic list: mnemonics such as `endbr64` appear only in', '  the verbatim excerpts, where they are genuine instructions', '  present in the target binary, not placeholders.', '- `verify.py` + `census.py` + `export_excerpts.py`: the', '  verification code is committed in the packet, so the', '  checker behind "ALL CHECKS PASSED" is visible in the diff', '  instead of only claimed here.', '', '## Reproduce', '', 'From the repository root, with the digest-verified node #115', 'binary at `work/hl-node-115.bin` (SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,', 'per `provenance/artifacts.json`):', '', '```', 'objdump -d --start-address=0x5d52c80 --stop-address=0x5d52ce8 work/hl-node-115.bin', 'objdump -d --start-address=0x5f03b40 --stop-address=0x5f03b50 work/hl-node-115.bin', 'objdump -d --start-address=0x5d52c70 --stop-address=0x5d52c80 work/hl-node-115.bin', 'python3 research/work-items/RE-001-guarded-convert-52c80-115/verify.py', 'python3 tests/test_guarded_convert_52c80_115.py', '```', '', 'Tool versions: GNU objdump/readelf (Binutils 2.42),', 'Python 3.12.3. Repository-wide gates (`make verify`, `make', 'test`, `make catalogue-check`) are not claimed here: the', 'baseline is affected by missing LFS material and by the', 'absence of cargo/rustc on this machine, as recorded in', 'earlier packets; the packet checker and the model tests are', 'the verification run for this change.', '', '## Concrete next step', '', 'Decompose the caller `0x5e62c50..0x5e65462` around the', 'guarded-convert call: what object its `r15` denotes, and', 'what the `jne 0x5e63cf3` arm does when the predicate bit is', 'set. The acquire callee `0x606ca40` (FDE', '`0x606ca40..0x606cc6a`) is a second decomposition candidate.', '', '## RE-001 follow-up for #3906 — guard lifetime', '', 'The FDE at 0x13d9bd4 points to the exception table at 0x4083d2.', 'Its two ULEB call-site entries are (0x17, 5, 0, 0) and', '(0x37, 5, 0x5c, 0). The acquire call at 0x5d52c97 has no local', 'landing pad. Only the conversion call at 0x5d52cb7 routes to', '0x5d52cdc. Selection loads the three owner fields in order +0xb50,', '+0xb68, +0xb58 even when the first and last differ. The load', 'at 0x5d52cb3 lies outside both call-site ranges.', '', 'The cold FDE at 0x13d9c04 points to 0x4083de. Its sole entry', '(0x0b, 5, 0, 0) covers the resume call at 0x5d52c7b. The normal', 'and exceptional paths both use the original member address in RBP.', '', 'The [model tests](../../../tests/test_guarded_convert_52c80_115.py)', 'check both FDE references, raw exception tables and instructions', 'against the authenticated #115 artifact. The original #8323 change', 'also logged release for an unmapped selection. A missing Python', 'input stops the trace at the missing read. There is no evidence that', 'an invalid native memory access would trigger C++ cleanup. The', '16-byte converter contains no call or explicit throw. Injecting an', 'exception at the call boundary tests the landing-pad contract only.']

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
