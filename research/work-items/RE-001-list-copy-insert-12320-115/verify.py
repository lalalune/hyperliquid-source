"""Checker for the RE-001-list-copy-insert-12320-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-list-copy-insert-12320-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
every excerpt instruction byte-for-byte against the raw
binary (objdump splits a few long instructions across two
lines; the parser accumulates those continuations); three extra
spot instructions byte-for-byte against a fresh objdump run and
the raw binary; the FDE ranges against a fresh frame dump;
census consistency (callers.tsv against a fresh whole-file
scan, both call sites present, no tail jumps, no stored
qwords, no RELATIVE addends); the semantic records; the model
tests; and the Unicorn differential, when the running python
has unicorn available (it is skipped, with a printed note,
otherwise).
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
    ("main.txt", 0x5F12320, 0x5F12413),
    ("cleanup.txt", 0x5F122E0, 0x5F12318),
    ("site.txt", 0x5F12840, 0x5F129A6),
]

# Three spot instructions, verified byte-for-byte against a fresh
# objdump run and the raw binary (anti-low-quality self-check):
# the operator-new call in the copy loop and both call sites.
SPOT_BYTES = {
    0x5F12375: "e856ea4d00",
    0x5F128B5: "e866faffff",
    0x5F12924: "e8f7f9ffff",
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
                "cleanup.txt", "site.txt",
                "frames.txt", "relocations.txt",
                "callers.tsv", "export_excerpts.py",
                "census.py", "differential.py", "verify.py"}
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
    for want in ("pc=0000000005f12320..0000000005f12413",
                 "pc=0000000005f122e0..0000000005f12318",
                 "pc=0000000005f12840..0000000005f129a6"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    match = re.search(r"direct calls: (\[.*\])", out)
    if not match:
        fail("census output has no direct-calls list")
    calls = ast.literal_eval(match.group(1))
    rows = (PACKET / "callers.tsv").read_text().splitlines()[1:]
    tsv = ["%#x" % int(row.split("\t")[0], 16) for row in rows]
    if sorted(calls) != sorted(tsv):
        fail("callers.tsv does not match the fresh census")
    if len(calls) != 2:
        fail("census call count: %d, want 2" % len(calls))
    for site in ("0x5f128b5", "0x5f12924"):
        if site not in calls:
            fail("census missing site %s" % site)
    for want in ("tail jumps: []", "stored qwords: []",
                 "RELATIVE addends: 0"):
        if want not in out:
            fail("census mismatch, missing %r" % want)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["routine"]["address"] != "0x5f12320":
        fail("records routine address mismatch")
    if records["census"]["direct_call_count"] != 2:
        fail("records census count mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_list_copy_insert_12320_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks pass" not in out:
        fail("model tests did not pass:\n%s" % out)
    print(out.strip())


def check_differential():
    probe = subprocess.run(
        [sys.executable, "-c", "import unicorn"],
        capture_output=True, text=True)
    if probe.returncode != 0:
        print("differential skipped: unicorn not available to "
              "this python (run differential.py with a "
              "unicorn-equipped python)")
        return
    out = subprocess.run(
        [sys.executable, str(PACKET / "differential.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "DIFFERENTIAL PASSED" not in out:
        fail("differential did not pass:\n%s" % out)
    print(out.strip())


EXPECTED_FRAMES_EXACT = ['00745d20 0000000000000044 00015af4 FDE cie=00730230 pc=0000000005f12320..0000000005f12413', '00745d68 0000000000000020 00015b3c FDE cie=00730230 pc=0000000005f122e0..0000000005f12318', '00745d8c 000000000000003c 00015b60 FDE cie=00730230 pc=0000000005f12840..0000000005f129a6']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'assumptions': ["A list node is 0x18 bytes: next link at +0x00, prev link at +0x08, payload qword at +0x10. The body reads the source chain only through +0x00 and +0x10; it never reads a source node's +0x08.", 'The source range must be a well-formed forward chain that reaches the end node (rdx..rcx by +0x00 links). A chain that never reaches it is not a handled case: the native body keeps allocating until it faults, so the model raises instead of looping forever. No such input is claimed as a valid case.', "_M_hook and _M_transfer are library primitives outside the FDE; in the model tests and in the Unicorn differential they are answered with the libstdc++ semantics stated in README.md, on both sides alike. The differential tests this body's own instructions, not the primitives' bytes.", "Exception behaviour is modelled from the FDE's LSDA: exactly one call-site entry, for the operator-new call in the copy loop, landing on the pad at 0x5f12407, which jumps into the shared cleanup block at 0x5f122e0. No other PLT call in the body has a landing pad."], 'callees': [{'contract': 'operator new with size 0x18, once per copied source node, in source order; the only call in the body with a landing pad', 'target': '0x63f0dd0 (PLT _Znwm)'}, {'contract': 'link each fresh copy into the on-stack temp list before the temp header, so copies accumulate in source order at the temp tail', 'target': '0x63f1090 (PLT _ZNSt8__detail15_List_node_base7_M_hookEPS0_)'}, {'contract': 'splice the whole finished temp chain before the position node in one call: _M_transfer(position, temp first, temp header)', 'target': '0x63f13c0 (PLT _ZNSt8__detail15_List_node_base11_M_transferEPS0_S1_)'}, {'contract': 'sized operator delete (node, 0x18) for every node still linked in the temp list after the transfer (the drain loop), and for every temp node on the exception path (the shared cleanup block)', 'target': '0x63f0d80 (PLT _ZdlPvm)'}, {'contract': 'resume the original exception after the cleanup block has raw-deleted the temp chain', 'target': '0x63f0a50 (PLT _Unwind_Resume)'}, {'contract': 'stack-canary failure exit only; not reached on any modelled path', 'target': '0x63f0d70 (PLT __stack_chk_fail)'}], 'census': {'direct_call_count': 2, 'direct_call_sites_file': 'callers.tsv', 'note': "Both direct calls are inside the copy-on-write move helper 0x5f12840..0x5f129a6 (open PR #3391's routine), at 0x5f128b5 and 0x5f12924; there are no tail jumps, no stored qwords, and no RELATIVE addends.", 'relative_addends': 0, 'stored_qwords': 0, 'tail_jumps': 0}, 'distinct_from': ["Open PR #3391 (RE-001-cow-move-helper-12840-115): pins the caller 0x5f12840 and cites this routine by contract only -- its differential intercepts the two call sites and answers them with a contract function. This packet pins the body itself. The contract's observable claims are all confirmed; two mechanism details are corrected (see README.md).", 'RE-002 vendor census (research/byte-windows.json, id node115-vendor-5f12320): identifies the FDE as a librocksdb-sys 0.11.0+8.1.1 build copy of std::list<rocksdb::MemTable*>::insert (.isra.0) -- identification only, no behaviour pinned.', 'RE-001-drain-driver-115 (merged): its README states the 0x5f12840/0x5f12320 list-move area was judged too tangled to pin honestly in earlier cycles and claims only call sites there. This packet pins the 0x5f12320 body; the windows and claims do not overlap.', 'Sweep on 2026-11-06: no open PR title among all 783 open hyperliquid-source PRs mentions 0x5f12320, and a body search for 5f12320 returns no open PR.'], 'fields': [{'kind': 'next link', 'offset': '+0x00', 'rule': "the body follows it to walk the source range; in a copy it is written only by the _M_hook/_M_transfer primitives, never by the body's own stores"}, {'kind': 'previous link', 'offset': '+0x08', 'rule': 'never read from a source node; in a copy it is written only by the _M_hook/_M_transfer primitives'}, {'kind': 'payload qword', 'offset': '+0x10', 'rule': "the body's only own store to a fresh copy: copied verbatim from the source node at the same offset, before the _M_hook call"}, {'kind': 'destination size', 'offset': 'dest +0x10', 'rule': 'grows by the copied count in a single add placed after the _M_transfer call returns; untouched on the empty-range path and on the exception path'}], 'node': 115, 'not_claimed': ["Caller semantics beyond the two call sites' argument setups, non-empty guards, and the fact that neither site reads rax after the call.", 'What the payload qwords denote. The vendor census identifies the list element type as rocksdb::MemTable*; no claim here depends on it.', "Any behaviour when the source chain does not reach the end node, and the contents of a fresh copy's +0x00/+0x08 fields before _M_hook writes them.", 'Which try region the landing pad guards beyond the single LSDA call-site entry for the operator-new call.'], 'routine': {'address': '0x5f12320', 'allocation_size': '0x18', 'fde': '0x5f12320..0x5f12413', 'returns': 'nothing its callers use: neither of the two call sites reads rax after the call', 'takes': 'destination list object in rdi (header node at +0x00/+0x08, size qword at +0x10), insertion position node in rsi, first source node in rdx, source end node (exclusive) in rcx; the source range is the forward +0x00 chain [rdx, rcx)'}, 'sites': [{'address': '0x5f128b5', 'caller_fde': '0x5f12840..0x5f129a6', 'guard': 'called only when the source first list is non-empty (first node != its header)', 'rcx': "the source object's first-list header", 'rdi': 'the destination object; the list object is its first list at +0x00', 'rdx': "the source first list's first node", 'rsi': "rdi: the destination first list's header (tail position)"}, {'address': '0x5f12924', 'caller_fde': '0x5f12840..0x5f129a6', 'guard': 'called only when the surviving source range is non-empty', 'rcx': "the source object + 0x18: the source second list's header", 'rdi': 'the destination object + 0x18: the destination second list as its own list object', 'rdx': "the first surviving source node of the source object's second list, after the caller's lockstep adjustment walk", 'rsi': 'the same +0x18 header (tail position)'}], 'task': 'RE-001'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocation scan for RE-001-list-copy-insert-12320-115.', '', 'Method (reproduced by census.py in this packet):', '  * Whole-file scan for an 8-byte little-endian qword equal to', '    the routine address (0x5f12320).', '  * Parse `readelf -r` output for RELATIVE records mentioning', '    the routine address.', '', 'Result for the digest-verified node #115 work binary:', '  * routine 0x5f12320: 0 stored qwords, 0 RELATIVE addends.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if frames_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    check_digest()
    check_manifest()
    check_excerpts()
    check_spots()
    check_frames()
    check_census()
    check_records()
    check_model_tests()
    check_differential()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
