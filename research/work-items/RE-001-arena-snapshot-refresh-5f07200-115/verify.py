"""Packet checker for RE-001-arena-snapshot-refresh-5f07200-115.

Run from the repository root:
    python3 research/work-items/RE-001-arena-snapshot-refresh-5f07200-115/verify.py

Checks, all against the digest-verified work binary:
1. binary SHA-256 matches provenance/artifacts.json;
2. MANIFEST.sha256 entries match the packet files;
3. the excerpt regenerates byte-identically;
4. sampled instructions match a fresh objdump run and the raw binary
   (the samples cover every instruction of the window, including 3
   self-check instructions picked for this packet);
5. frames.txt rows match a fresh objdump frames dump;
6. the caller census reproduces records.json;
7. the model test file passes under plain python3.
Prints ALL CHECKS PASSED or the first failure.
"""

import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

EXCERPTS = [
    ("main-5f07200.objdump.txt", "0x5f07200", "0x5f0722f"),
]

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x5F07200: "f30f1efa",  # endbr64
    0x5F07204: "488b8730090000",  # mov 0x930(%rdi),%rax: remaining source
    0x5F0720B: "48898758090000",  # mov %rax,0x958(%rdi): snapshot remaining
    0x5F07212: "488b8740090000",  # mov 0x940(%rdi),%rax: field source
    0x5F07219: "48898760090000",  # mov %rax,0x960(%rdi): snapshot field
    0x5F07220: "488b8718090000",  # mov 0x918(%rdi),%rax: counter source
    0x5F07227: "48898768090000",  # mov %rax,0x968(%rdi): snapshot counter
    0x5F0722E: "c3",  # ret
    # self-check instructions (anti-low-quality gate) are the three
    # source loads above: 0x5f07204, 0x5f07212 and 0x5f07220 — the
    # window is small enough that every instruction is sampled.
}


EXPECTED_FRAMES_EXACT = ['003587e8 0000000000000010 003587ec FDE cie=00000000 pc=0000000005f07200..0000000005f0722f', '  DW_CFA_nop', '  DW_CFA_nop', '  DW_CFA_nop']


def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'callers': {'0x5f11b70': 'shard-allocation window 0x5f117a0, direct refill path: called with (this) after the direct AllocateAligned, before the global and shard lock bytes are cleared', '0x5f12083': 'allocation window 0x5f11c40, direct path: called with (this) after the carved pointer is stored, before the global lock byte at this + 0x950 is cleared'}, 'census': {'main': {'direct_calls': ['0x5f11b70', '0x5f12083'], 'qword_hits_file_offsets': [], 'relative_slots': [], 'tail_jumps': []}}, 'census_notes': {'confirmation': "every census site was confirmed as a real call instruction in objdump output disassembled from its containing FDE start; site 0x5f11b70 is additionally a sampled instruction in the shard-allocate packet's checker", 'no_indirect_reference': 'no whole-file qword hit and no R_X86_64_RELATIVE addend resolves to the window; it is reached only through the two direct calls'}, 'copies': [{'destination': 'this + 0x958', 'order': 1, 'role': 'snapshot remaining <- member remaining', 'source': 'this + 0x930'}, {'destination': 'this + 0x960', 'order': 2, 'role': 'snapshot field <- member field', 'source': 'this + 0x940'}, {'destination': 'this + 0x968', 'order': 3, 'role': 'snapshot counter <- member counter', 'source': 'this + 0x918'}], 'entry_behavior': {'arguments': ['rdi = outer object'], 'reads': 'only the three source qwords at this + 0x930, this + 0x940 and this + 0x918; no other argument register, stack slot, GOT slot or global is read', 'returns': 'no value (rax is used as the copy scratch and holds the member counter on exit; neither caller reads it)', 'writes': 'only the three destination qwords; no calls, no branches, no lock or flag changes'}, 'fields': {'member_counter_0x918': 'member field at this + 0x918, snapshot source for this + 0x968', 'member_field_0x940': 'member field at this + 0x940, snapshot source for this + 0x960; its meaning beyond the snapshot role is not established', 'member_remaining_0x930': 'member field at this + 0x930, snapshot source for this + 0x958', 'snap_counter_0x968': 'snapshot field at this + 0x968', 'snap_field_0x960': 'snapshot field at this + 0x960', 'snap_remaining_0x958': "snapshot field at this + 0x958, compared against the size in the caller windows' refill gates"}, 'provenance_path': 'artifacts/node/115/hl-node', 'task': 'RE-001', 'unknowns': ['the meaning of member field + 0x940 beyond its snapshot role (inherited from the caller packets)', 'why the direct paths refresh the snapshot after the carve rather than before it; the ordering is observed at both call sites, its rationale is not in the binary', 'whether any window outside the two mapped callers reads the snapshot triple; no reader census was run in this packet'], 'vendor_identity': {'body_sha256': '6cca37a52facfd5919d3bf9092310bb3d0a50138cf0cee1dbe5784ab8f433c04', 'byte_windows_id': 'node115-vendor-5f07200', 'label': 'librocksdb-sys 0.11.0+8.1.1: _ZN7rocksdb15ConcurrentArena5FixupEv', 'note': "the RE-002 vendor census registers this exact FDE interval as a published-crate rebuild byte match; it pins identity and byte equality only. The field-copy semantics are this packet's observation, and both caller packets leave the internals unmodelled."}, 'windows': {'main': {'cie_offset': '0x0', 'end': '0x5f0722f', 'fde_length': '0x10', 'fde_offset': '0x3587e8', 'landing_pads': [], 'lsda': 'none: the FDE carries no augmentation data (frames block is the header plus three DW_CFA_nop rows), so the window has no landing pads and no call-site table', 'size_bytes': 47, 'start': '0x5f07200'}}}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocation / PLT notes for the RE-001 arena snapshot refresh window (node #115).', '', 'Window 0x5f07200:', '- No PLT calls, no GOT reads, no rip-relative operands and no', '  .rodata references in-window. The body is seven instructions:', '  endbr64, three load/store qword pairs through rdi-relative', '  offsets, and ret. It reads no global state.', '- No whole-file qword hit and no R_X86_64_RELATIVE addend resolves', '  to the window (see census.py): it is not a vtable slot, not a', '  callback and not stored anywhere as data.', '', 'Call sites (both direct e8 calls, both with rdi = the outer object):', '- 0x5f11b70 in the shard-allocation window 0x5f117a0 (direct refill', '  path, after the direct AllocateAligned 0x605d7b0 call and before', '  the global and shard lock bytes are cleared).', '- 0x5f12083 in the allocation window 0x5f11c40 (direct path, after', '  the carved pointer is stored to this + 0x920 and before the', '  global lock byte at this + 0x950 is cleared).']


def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


def main():
    if frames_exact_mismatch(open(os.path.join(HERE, 'frames.txt')).read().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(os.path.join(HERE, 'records.json')))):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch(open(os.path.join(HERE, 'relocations.txt')).read().splitlines()):
        fail('relocations.txt exact mismatch')
    data = open(os.path.join(ROOT, BIN), "rb").read()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.load(open(os.path.join(ROOT, "provenance/artifacts.json")))
    paths = [f for f in prov["files"] if f["path"] == "artifacts/node/115/hl-node"]
    if not paths or paths[0]["sha256"] != DIGEST:
        fail("provenance digest mismatch")
    records = json.load(open(os.path.join(HERE, "records.json")))
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    # MANIFEST
    manifest = {}
    for line in open(os.path.join(HERE, "MANIFEST.sha256")):
        parts = line.split()
        if len(parts) == 2:
            manifest[parts[1]] = parts[0]
    for name, want in manifest.items():
        got = hashlib.sha256(open(os.path.join(HERE, name), "rb").read()).hexdigest()
        if got != want:
            fail("manifest mismatch for %s" % name)
    # Excerpt regeneration
    fresh = {}
    for name, start, stop in EXCERPTS:
        out = subprocess.run(
            ["objdump", "-d",
             "--start-address=" + start, "--stop-address=" + stop, BIN],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
        fresh[name] = out
        saved = open(os.path.join(HERE, name)).read()
        if out != saved:
            fail("excerpt does not regenerate: %s" % name)
    # Sampled instructions byte-for-byte vs fresh objdump and raw binary
    out = "".join(fresh.values())
    for va, want in SAMPLES.items():
        m = re.search(r"^\s*%x:\t([0-9a-f ]+)\t" % va, out, re.M)
        if not m:
            fail("sample %s missing from fresh objdump" % hex(va))
        if m.group(1).replace(" ", "") != want:
            fail("sample %s objdump mismatch" % hex(va))
        off = va - 0x1000  # .text file offset = VA - 0x1000
        if data[off:off + len(bytes.fromhex(want))].hex() != want:
            fail("sample %s raw binary mismatch" % hex(va))
    # Frames rows vs fresh objdump frames dump
    frames = subprocess.run(
        ["objdump", "--dwarf=frames", BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    saved = [ln for ln in open(os.path.join(HERE, "frames.txt")).read().splitlines() if ln]
    for row in saved:
        if row not in frames:
            fail("frames row missing from fresh objdump: %s" % row)
    # Census reproduces records.json
    census = subprocess.run(
        [sys.executable, os.path.join(HERE, "census.py"), BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    blocks = {}
    current = None
    for line in census.splitlines():
        m = re.match(r"target (0x[0-9a-f]+)", line)
        if m:
            current = m.group(1)
            blocks[current] = {}
            continue
        m = re.match(r"  direct calls: (.*)", line)
        if m and current:
            blocks[current]["direct_calls"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  tail jumps: (.*)", line)
        if m and current:
            blocks[current]["tail_jumps"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  qword hits \(file offsets\): (.*)", line)
        if m and current:
            blocks[current]["qword_hits_file_offsets"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  RELATIVE slots: (.*)", line)
        if m and current:
            blocks[current]["relative_slots"] = [] if m.group(1) == "(none)" else m.group(1).split()
    cen = records["census"]["main"]
    got = blocks.get("0x5f07200")
    if got is None or any(got[k] != cen[k] for k in
                           ("direct_calls", "tail_jumps",
                            "qword_hits_file_offsets", "relative_slots")):
        fail("census mismatch for main: %r" % census)
    # Model tests pass
    tests = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tests",
                                      "test_arena_snapshot_refresh_5f07200_115.py")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    if "failed" in tests and "0 failed" not in tests:
        fail("model tests failed:\n%s" % tests)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
