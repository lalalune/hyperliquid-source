"""Checker for the RE-001-pow10-divisibility-gate-da30-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-pow10-divisibility-gate-da30-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the empty relocation set against a fresh relocation
dump; census consistency (callers.tsv against a fresh scan: 5
direct calls, 0 tail jumps, no stored qwords, no RELATIVE
addends, 0 internal calls, 0 internal direct tail jumps,
2 internal indirect calls, 0 internal indirect tail jumps) and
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
    ("main.txt", 0x593DA30, 0x593DB22),
]

EXPECTED_CALLS = {
    0x593DA30: ["0x517b04f", "0x517c13f", "0x57c9cd2",
                "0x57ca5d4", "0x57caac4"],
}

EXPECTED_JUMPS = {0x593DA30: []}

EXPECTED_INTERNAL_CALLS = []
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = ["0x593db06", "0x593db1c"]
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x593DA30: "50",
    0x593DA66: "66b96a00",
    0x593DA6A: "83e808",
    0x593DAD8: "66b9a201",
    0x593DAF3: "4d69c000e1f505",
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
    for target in (0x593DA30,):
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
    if records["routine"]["address"] != "0x593da30":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x593da30..0x593db22":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 242:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 0:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 0:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 2:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 0:
        fail("records internal indirect tail jump count mismatch")
    if len(records["writes"]) != 2:
        fail("records write count mismatch")
    if len(records["reads"]) != 6:
        fail("records read count mismatch")
    if records["divisor_table"] != {"0": 100000000, "1": 10000000,
                                    "2": 1000000, "3": 100000,
                                    "4": 10000, "5": 1000, "6": 100,
                                    "7": 10, "8": 1}:
        fail("records divisor table mismatch")
    if records["census"]["direct_call_count"] != 5:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_indirect_calls"] != 2:
        fail("records census internal indirect calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_pow10_divisibility_gate_da30_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_FRAMES_EXACT = ['00310a68 0000000000000020 00310a6c FDE cie=00000000 pc=000000000593da30..000000000593db22', '002b1c2c 000000000000004c 002b1c30 FDE cie=00000000 pc=000000000517af50..000000000517b75d', '002b1c7c 000000000000004c 002b1c80 FDE cie=00000000 pc=000000000517c040..000000000517c84d', '002ebf08 000000000000004c 002ebf0c FDE cie=00000000 pc=00000000057c9c70..00000000057c9f5d', '002ebf58 0000000000000048 002ebf5c FDE cie=00000000 pc=00000000057ca550..00000000057caa3a', '002ebfa4 0000000000000048 002ebfa8 FDE cie=00000000 pc=00000000057caa40..00000000057caf2a']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'branches': [{'condition': 'index (rdx) >= count at ctx +0x10', 'reads': ['count at ctx +0x10'], 'result': 'noreturn exit: call through slot 0x64df620 (RELATIVE-resolved to 0x1680cbf) with rdi = index, rsi = count, rdx = 0x6476678 (a static whose contents are not interpreted); nothing is written and the routine does not return'}, {'condition': 'element E >= bound at ctx +0x28', 'reads': ['count', 'array base', 'element', 'bound'], 'result': 'noreturn exit: call through slot 0x64df830 (RELATIVE-resolved to 0x1680c10) with rdi = 0x64768d8 (a static whose contents are not interpreted); the routine sets no other argument register on this path; nothing is written and the routine does not return'}, {'condition': 'class byte T at record E offset 0x48 is >= 9', 'reads': ['count', 'array base', 'element', 'bound', 'record base', 'class byte'], 'result': 'write tag word 0x6a at (rdi); the payload qword at (rdi)+8 is not written; return rdi in rax'}, {'condition': 'T in 0..8 and value mod 10^(8-T) == 0', 'reads': ['count', 'array base', 'element', 'bound', 'record base', 'class byte'], 'result': 'write tag word 0x1a2 at (rdi) and the quotient value / 10^(8-T) at (rdi)+8; return rdi in rax'}, {'condition': 'T in 0..8 and value mod 10^(8-T) != 0', 'reads': ['count', 'array base', 'element', 'bound', 'record base', 'class byte'], 'result': 'write tag word 0x6a at (rdi); the payload qword at (rdi)+8 is not written; return rdi in rax'}], 'census': {'direct_call_count': 5, 'internal_calls': 0, 'internal_indirect_calls': 2, 'internal_indirect_tail_jumps': 0, 'internal_tail_jumps': 0, 'relative_addends': 0, 'stored_qwords': 0, 'tail_jump_count': 0}, 'consumers': [{'caller_fde': '0x517af50..0x517b75d', 'note': "the caller first calls 0x593d7e0 with the same out slot, index and context, checks that stage's tag word at rsp+0x30 against 0x1a2 and copies its payload from rsp+0x38 to rsp+0x20, and only then calls this routine with rdi = rsp+0x30 (the same out slot), rsi = r15, rdx = rbp (the same index) and rcx = r13+0x90 (the same context); only the site, the FDE range and this argument setup are claimed", 'site': '0x517b04f'}, {'caller_fde': '0x517c040..0x517c84d', 'note': 'the same two-stage pattern as site 0x517b04f: a prior 0x593d7e0 call gated on tag 0x1a2 at rsp+0x30 with payload copied from rsp+0x38 to rsp+0x20, then this routine with rdi = rsp+0x30, rsi = r15, rdx = rbp, rcx = r13+0x90; only the site, the FDE range and this argument setup are claimed', 'site': '0x517c13f'}, {'caller_fde': '0x57c9c70..0x57c9f5d', 'note': 'rdi is a caller stack temporary (lea 0x10(%rsp), %rdi) and rcx is r8+0x10 (lea 0x10(%r8), %rbp; mov %rbp, %rcx); rsi and rdx are set earlier in the caller and rdx is spilled to rsp+0x8 just before the call; only the site, the FDE range and this argument setup are claimed', 'site': '0x57c9cd2'}, {'caller_fde': '0x57ca550..0x57caa3a', 'note': "rdi is a caller stack temporary (lea 0x20(%rsp), %rdi), rsi is the u64 field at the caller's input +0x40, rdx is the u64 field at the caller's input +0x38, and rcx is rbx+0x90; only the site, the FDE range and this argument setup are claimed", 'site': '0x57ca5d4'}, {'caller_fde': '0x57caa40..0x57caf2a', 'note': "the same argument setup as site 0x57ca5d4: rdi = rsp+0x20, rsi = the u64 field at the caller's input +0x40, rdx = the u64 field at the caller's input +0x38, rcx = rbx+0x90; only the site, the FDE range and this argument setup are claimed", 'site': '0x57caac4'}], 'divisor_table': {'0': 100000000, '1': 10000000, '2': 1000000, '3': 100000, '4': 10000, '5': 1000, '6': 100, '7': 10, '8': 1}, 'exits': [{'condition': 'index >= count', 'resolved_target': '0x1680cbf', 'set_registers': 'rdi = index, rsi = count, rdx = 0x6476678 (static, contents not interpreted)', 'slot': '0x64df620'}, {'condition': 'element >= bound', 'resolved_target': '0x1680c10', 'set_registers': 'rdi = 0x64768d8 (static, contents not interpreted); no other argument register is set by this path', 'slot': '0x64df830'}], 'never_read_or_written': ["any element-array lane bytes besides the u64 at lane start (the 32-byte stride's other 24 bytes are never read)", "any record byte besides +0x48 (the 0x158-byte record's other bytes are never read)", 'the out slot bytes +0x02..+0x08 and every byte past +0x10', 'the payload qword at out+8 on the 0x6a paths', 'anything at all on the two noreturn exit paths: both checks fire before any write'], 'node': 115, 'reads': [{'offset': 'ctx+0x10', 'role': 'entry count; the index is compared against it first (unsigned), before any other read', 'width': 8}, {'offset': 'ctx+0x08', 'role': 'element array base pointer', 'width': 8}, {'offset': 'array+index*32', 'role': 'the element E; only this one u64 lane of the 32-byte stride is read', 'width': 8}, {'offset': 'ctx+0x28', 'role': 'bound; E must be strictly below it', 'width': 8}, {'offset': 'ctx+0x20', 'role': 'record table base pointer', 'width': 8}, {'offset': 'record+E*0x158+0x48', 'role': 'class byte T; selects the divisor 10^(8-T) for T in 0..8 and the immediate 0x6a path for T >= 9', 'width': 1}], 'routine': {'address': '0x593da30', 'arguments': ['rdi: out pointer (tag word at +0, payload qword at +8)', 'rsi: value (unsigned 64-bit)', 'rdx: index (unsigned 64-bit)', 'rcx: context pointer (+0x08 array base, +0x10 count, +0x20 record base, +0x28 bound)'], 'fde': '0x593da30..0x593db22', 'internal_calls': 0, 'internal_indirect_calls': 2, 'internal_indirect_tail_jumps': 0, 'internal_tail_jumps': 0, 'return': 'the out pointer rdi in rax on both return paths; no return on the two check exits', 'size_bytes': 242, 'tail_jumps': 0}, 'task': 'RE-001', 'writes': [{'offset': '0x00', 'role': 'tag word: 0x1a2 when the value is exactly divisible by 10^(8-T), 0x6a otherwise (including T >= 9)', 'width': 2}, {'offset': '0x08', 'role': 'quotient value / 10^(8-T); written only on the divisible path, after the quotient is computed and before the tag word', 'width': 8}]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def main():
    if frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')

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
