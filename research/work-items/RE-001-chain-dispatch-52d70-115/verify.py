"""Checker for the RE-001-chain-dispatch-52d70-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-chain-dispatch-52d70-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); spot
instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges in frames.txt against a fresh
frame dump; the relocation record in relocations.txt against a
fresh relocation dump; census consistency (callers.tsv against
a fresh scan: 6 direct calls, 0 tail jumps, no stored qwords,
no RELATIVE addends for the routine address, 1 internal call,
0 internal direct tail jumps, 0 internal indirect calls,
2 internal indirect tail jumps) and the callers.tsv caller
function against the smallest enclosing FDE range from a fresh
frame dump; the semantic records; and the model tests. Prints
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
    ("main.txt", 0x5D52D70, 0x5D52E21),
    ("acquire.txt", 0x60D5390, 0x60D5395),
    ("sentinel.txt", 0x5D4B320, 0x5D4B3E2),
    ("rsi_target.txt", 0x5DD6060, 0x5DD6097),
]

EXPECTED_CALLS = {
    0x5D52D70: ["0x5d5ff71", "0x5d60480", "0x5d7501f",
                "0x5d915f1", "0x5e5625b", "0x5edc11d"],
}

EXPECTED_JUMPS = {0x5D52D70: []}

EXPECTED_INTERNAL_CALLS = ["0x5d52d7f"]
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = ["0x5d52e02", "0x5d52e1e"]

SPOT_BYTES = {
    0x5D52D70: "f30f1efa",
    0x5D52D7F: "e80c263800",
    0x5D52D9C: "483b05eda77900",
    0x5D52E02: "ffe0",
    0x5D52E1E: "41ffe2",
    0x60D5390: "f30f1efa",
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
                "acquire.txt", "sentinel.txt", "rsi_target.txt",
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
    stored = (PACKET / "relocations.txt").read_text().strip()
    if "64ed590" not in stored or "RELATIVE" not in stored \
            or "5d4b320" not in stored:
        fail("relocations.txt does not hold the 0x64ed590 record")
    if stored not in text:
        fail("relocation record missing from fresh dump")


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
    if records["routine"]["address"] != "0x5d52d70":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x5d52d70..0x5d52e21":
        fail("records routine FDE mismatch")
    if records["routine"]["size_bytes"] != 177:
        fail("records routine size mismatch")
    if records["routine"]["internal_calls"] != 1:
        fail("records internal call count mismatch")
    if records["routine"]["internal_tail_jumps"] != 0:
        fail("records internal tail jump count mismatch")
    if records["routine"]["internal_indirect_calls"] != 0:
        fail("records internal indirect call count mismatch")
    if records["routine"]["internal_indirect_tail_jumps"] != 2:
        fail("records internal indirect tail jump count mismatch")
    if records["acquire"]["callee"] != "0x60d5390":
        fail("records acquire callee mismatch")
    if records["global"]["relocated_value"] != "0x5d4b320":
        fail("records global value mismatch")
    if records["dispatch"]["arguments"] != [
            "rdi = node", "rsi = 0x5dd6060", "rdx = owner",
            "rcx = 2", "r8 = 0", "r9 = 0"]:
        fail("records dispatch arguments mismatch")
    if records["fields"]["head_node"] != "owner +0x318":
        fail("records head field mismatch")
    if records["census"]["direct_call_count"] != 6:
        fail("records call count mismatch")
    if records["census"]["tail_jump_count"] != 0:
        fail("records census jump count mismatch")
    if records["census"]["internal_calls"] != 1:
        fail("records census internal calls mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_chain_dispatch_52d70_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass: %s" % out)


EXPECTED_FRAMES_EXACT = ['00348d78 0000000000000010 00348d7c FDE cie=00000000 pc=0000000005d4b320..0000000005d4b3e2', '00349740 000000000000001c 00349744 FDE cie=00000000 pc=0000000005d52d70..0000000005d52e21', '0034c164 0000000000000040 0034c168 FDE cie=00000000 pc=0000000005d914f0..0000000005d916d9', '0034e890 0000000000000018 0034e894 FDE cie=00000000 pc=0000000005dd6060..0000000005dd6097', '0036ca7c 0000000000000010 0036ca80 FDE cie=00000000 pc=00000000060d5390..00000000060d5395', '00733598 0000000000000034 0000336c FDE cie=00730230 pc=0000000005d5fec0..0000000005d6008a', '00733634 0000000000000050 00003408 FDE cie=00730230 pc=0000000005d603b0..0000000005d60525', '007349a0 0000000000000054 00004774 FDE cie=00730230 pc=0000000005d74aa0..0000000005d764c8', '0073ddbc 0000000000000054 0000db90 FDE cie=00730230 pc=0000000005e54860..0000000005e56f2e', '00743174 000000000000004c 00012f48 FDE cie=00730230 pc=0000000005edbac0..0000000005edc3b3']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'acquire': {'arguments': ['owner +0x700'], 'callee': '0x60d5390', 'fde': '0x60d5390..0x60d5395', 'opaque': False, 'rule': 'the callee body is endbr64; ret only, so the call returns at once and changes nothing observable'}, 'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'callers': [{'caller_fde': '0x5d5fec0..0x5d6008a', 'setup': 'rdi setup outside the excerpt window, not pinned', 'site': '0x5d5ff71'}, {'caller_fde': '0x5d603b0..0x5d60525', 'setup': 'caller rbx into rdi', 'site': '0x5d60480'}, {'caller_fde': '0x5d74aa0..0x5d764c8', 'setup': 'caller stack value at 0x8(%rsp) into rdi', 'site': '0x5d7501f'}, {'caller_fde': '0x5d914f0..0x5d916d9', 'setup': 'caller r14 into rdi', 'site': '0x5d915f1'}, {'caller_fde': '0x5e54860..0x5e56f2e', 'setup': 'caller rbx into rdi', 'site': '0x5e5625b'}, {'caller_fde': '0x5edbac0..0x5edc3b3', 'setup': 'caller rbp into rdi', 'site': '0x5edc11d'}], 'census': {'direct_call_count': 6, 'direct_calls': ['0x5d5ff71', '0x5d60480', '0x5d7501f', '0x5d915f1', '0x5e5625b', '0x5edc11d'], 'internal_calls': 1, 'internal_indirect_calls': 0, 'internal_indirect_tail_jumps': 2, 'internal_tail_jumps': 0, 'relative_addends': 0, 'stored_qwords': [], 'tail_jump_count': 0}, 'chain': {'comparison': 'AT&T cmp + jne fires exactly on inequality in each pair', 'node_count': 5, 'rule': 'compare each handler against the previous one, starting from the relocated global 0x5d4b320; dispatch the first handler that differs, with its node; if the first four handlers all match their predecessors, dispatch H4 with node N4 unconditionally', 'steps': ['H0 != 0x5d4b320 -> dispatch H0 with N0', 'H1 != H0 -> dispatch H1 with N1', 'H2 != H1 -> dispatch H2 with N2', 'H3 != H2 -> dispatch H3 with N3', 'else dispatch H4 with N4 unconditionally']}, 'counter': {'field': 'owner +0x1444', 'rule': 'dword incremented by 1, before the head read'}, 'dispatch': {'arguments': ['rdi = node', 'rsi = 0x5dd6060', 'rdx = owner', 'rcx = 2', 'r8 = 0', 'r9 = 0'], 'rsi_target_fde': '0x5dd6060..0x5dd6097', 'rsi_target_note': 'executable code; its body is not modelled, only its address', 'sites': ['0x5d52e02 (jmp *%rax)', '0x5d52e1e (jmp *%r10)'], 'tail_jump_note': "the handler returns directly to this routine's caller"}, 'fields': {'dispatch_rsi': '0x5dd6060', 'global': '0x64ed590', 'handler_slot': '*(node) +0x170', 'head_node': 'owner +0x318', 'link': 'node +0x48'}, 'global': {'address': '0x64ed590', 'file_bytes': '0 (pre-relocation image)', 'relocated_value': '0x5d4b320', 'relocation': 'R_X86_64_RELATIVE with addend 0x5d4b320', 'sentinel_fde': '0x5d4b320..0x5d4b3e2', 'sentinel_note': 'the sentinel routine starts by walking the same +0x48 chain and comparing against the same global; its wider behavior is not modelled'}, 'not_claimed': ['what the owner, the nodes, or the handlers denote', 'what any dispatched handler does', 'what the routines at 0x5d4b320 and 0x5dd6060 do beyond the pinned first instructions and addresses', 'caller semantics beyond the sites, FDE ranges, and pinned moves', 'behaviour on dangling pointers, a null owner or node (the model raises), a chain that ends before a dispatch (the model raises), or a resolved handler of 0 (the binary would tail-jump to address 0; the model raises instead)', 'a runtime write to the global at 0x64ed590 after load (only its relocated value is pinned)'], 'routine': {'address': '0x5d52d70', 'arguments': ['owner pointer in rdi'], 'fde': '0x5d52d70..0x5d52e21', 'internal_calls': 1, 'internal_indirect_calls': 0, 'internal_indirect_tail_jumps': 2, 'internal_tail_jumps': 0, 'returns': 'nothing (returns through an indirect tail jump to the resolved handler)', 'size_bytes': 177}, 'task': 'RE-001', 'trailing_bytes': 'the byte at 0x5d52e21 is int3; the block from 0x5d52e22 is a separate FDE (0x5d52e22..0x5d52e56), not part of this routine'}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_CALLERS_EXACT = ['site\ttarget\tcaller\tkind\tsetup', '0x5d5ff71\t0x5d52d70\t0x5d5fec0..0x5d6008a\tcall\trdi setup outside the excerpt window, not pinned', '0x5d60480\t0x5d52d70\t0x5d603b0..0x5d60525\tcall\tcaller rbx into rdi', '0x5d7501f\t0x5d52d70\t0x5d74aa0..0x5d764c8\tcall\tcaller stack value at 0x8(%rsp) into rdi', '0x5d915f1\t0x5d52d70\t0x5d914f0..0x5d916d9\tcall\tcaller r14 into rdi', '0x5e5625b\t0x5d52d70\t0x5e54860..0x5e56f2e\tcall\tcaller rbx into rdi', '0x5edc11d\t0x5d52d70\t0x5edbac0..0x5edc3b3\tcall\tcaller rbp into rdi']

def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

def main():
    if frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')
    if callers_exact_mismatch((PACKET / 'callers.tsv').read_text().splitlines()):
        fail('callers.tsv exact mismatch')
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
