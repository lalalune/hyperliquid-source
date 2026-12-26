"""Packet checker for RE-001-arena-allocate-605d930-115.

Run from the repository root:
    python3 research/work-items/RE-001-arena-allocate-605d930-115/verify.py

Checks, all against the digest-verified work binary:
1. binary SHA-256 matches provenance/artifacts.json;
2. MANIFEST.sha256 entries match the packet files;
3. the excerpt regenerates byte-identically;
4. sampled instructions match a fresh objdump run and the raw binary
   (including 3 self-check instructions picked for this packet);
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
    ("main-605d930.objdump.txt", "0x605d930", "0x605d967"),
]

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x605D930: "f30f1efa",  # endbr64
    0x605D934: "488b87d0080000",  # mov 0x8d0(%rdi),%rax: remaining field
    0x605D93B: "4839f0",  # cmp %rsi,%rax: unsigned size test
    0x605D93E: "7220",  # jb slow arm
    0x605D940: "488b97c0080000",  # mov 0x8c0(%rdi),%rdx: end field
    0x605D947: "4829f0",  # sub %rsi,%rax
    0x605D94A: "488987d0080000",  # mov %rax,0x8d0(%rdi): remaining -= size
    0x605D951: "4829f2",  # sub %rsi,%rdx
    0x605D954: "488997c0080000",  # mov %rdx,0x8c0(%rdi): end -= size
    0x605D95B: "4889d0",  # mov %rdx,%rax: return the new end
    0x605D95E: "c3",  # ret
    # self-check instructions (anti-low-quality gate)
    0x605D95F: "90",  # nop: alignment before the slow arm
    0x605D960: "31d2",  # xor %edx,%edx: third argument forced to 0
    0x605D962: "e959fdffff",  # jmp slow window 0x605d6c0 (tail jump)
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_FRAMES_EXACT = ['003676f4 0000000000000010 003676f8 FDE cie=00000000 pc=000000000605d930..000000000605d967', '  DW_CFA_nop', '  DW_CFA_nop', '  DW_CFA_nop']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'callees_by_contract': {'0x605d6c0': "slow window, mapped by the arena packet; tail-jumped with (this, size, 0) when the remaining field is short; its return value becomes this window's return value and neither field is written on that path"}, 'census': {'main': {'direct_calls': [], 'qword_hits_file_offsets': ['0x11a760'], 'relative_slots': ['0x64d1fc8'], 'tail_jumps': []}}, 'census_notes': {'confirmation': 'every census figure was produced by the per-byte .text scan method of the neighbouring packets and reproduced by census.py; the RELATIVE entry was additionally decoded directly from .rela.dyn (entry at file offset 0x11a750: offset 0x64d1fc8, type 8, addend 0x605d930)', 'qword_hit': 'file offset 0x11a760 is the addend field of the RELATIVE entry for slot 0x64d1fc8, not a separate reference', 'reach': 'the window is reached only through its vtable slot (third virtual of the member class); no direct call site and no tail jump anywhere in .text targets it'}, 'component': 'node #115 arena allocate, third virtual of the member arena class (whole function end to end)', 'fast_path': {'condition': 'remaining field (this + 0x8d0) >= size, unsigned 64-bit compare (jb not taken)', 'effect': 'remaining -= size; end (this + 0x8c0) -= size; return the post-decrement end field; the cursor field at this + 0x8c8 is neither read nor written, and no other memory is touched', 'range': "the returned range is [new end, new end + size): the carve comes off the end of the current block, the exact complement of the main window's upward cursor bump", 'zero_size': 'size 0 always takes the fast path (0 >= 0 included): both fields are rewritten with their own values and the end field is returned'}, 'fields': {'cursor_0x8c8': 'bump cursor of the main window (arena packet); never read or written by this window', 'end_0x8c0': "qword at this + 0x8c0; decremented by the size on the fast path and returned; the arena packet records the slow window's install writing it as block start plus hint when consume is set, block start plus remaining otherwise", 'remaining_0x8d0': "qword at this + 0x8d0; the fast path's only guard and, with the end field, one of its two writes"}, 'member_vtable_0x64d1fb8': {'note': 'the window is the third virtual of the member class whose destroy is 0x605cc30, mapped by the destructor-pair packet; the arena packet counts the main window 0x605d7b0 as the fourth virtual (slot 0x64d1fd0)', 'slots': {'0x64d1fb8': '0x605cc30 (member destroy)', '0x64d1fc0': '0x605cf80', '0x64d1fc8': '0x605d930 (this window)', '0x64d1fd0': '0x605d7b0 (AllocateAligned, main window)', '0x64d1fd8': '0x605cc20'}, 'typeinfo_slot': '0x64d1fb0 (RELATIVE addend 0x64d1f90), as recorded by the arena packet'}, 'provenance_path': 'artifacts/node/115/hl-node', 'slow_path': {'condition': 'remaining field < size (unsigned jb taken to 0x605d960)', 'effect': "xor edx, edx; tail jump to the slow window 0x605d6c0 with rdi and rsi unchanged, so the call contract is (this, size, 0) and the slow window's result is returned verbatim; this window writes nothing on this path"}, 'task': 'RE-001', 'unknowns': ['which callers dispatch through slot 0x64d1fc8 at runtime: the census finds no direct site, and no in-tree code was traced loading this slot for an indirect call in this packet', 'how the end field and the cursor field are kept from meeting: this window shrinks the end/remaining pair while the main window advances the cursor against the same remaining field, and the invariant that keeps the two carves disjoint is not established by this window alone', 'the identity of the second virtual 0x605cf80 and the fifth slot target 0x605cc20 of the member vtable', "the source-level name of this virtual beyond the vendor census attribution (Arena::Allocate): the name is the RE-002 vendor census's, cited here, not re-derived"], 'windows': {'main': {'cie_offset': '0', 'end': '0x605d967', 'fde_length': '0x14', 'fde_offset': '0x3676f4', 'landing_pads': [], 'lsda': None, 'lsda_augmentation': 'none: the FDE carries no augmentation data (augmentation length byte 0) and only DW_CFA_nop instructions', 'size_bytes': 55, 'start': '0x605d930'}}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocation / PLT notes for the RE-001 arena allocate window (node #115).', '', 'Window 0x605d930:', '- No PLT call, no GOT read and no .rodata reference in-window.', "  The window's only external transfer is the tail jump at", '  0x605d962 to the internal slow window 0x605d6c0 (the arena', "  packet's slow window), taken with rdx forced to 0 at", '  0x605d960.', '- No relocation points into the window body itself.', '', 'Vtable / RELATIVE notes:', '- The window is reached only through the member class vtable', '  0x64d1fb8 (see the destructor-pair packet): it is the third', '  virtual, held by slot 0x64d1fc8. The slot itself is zero in', '  the file and resolves only through its RELATIVE entry in', '  .rela.dyn (entry at file offset 0x11a750: offset 0x64d1fc8,', "  type 8 = R_X86_64_RELATIVE, addend 0x605d930). The census's", '  single whole-file qword hit (file offset 0x11a760) is that', "  entry's addend field, not a separate reference.", '- Neighbouring slots of the same table, from the same RELATIVE', '  scan: 0x64d1fb8 -> 0x605cc30 (member destroy), 0x64d1fc0 ->', '  0x605cf80, 0x64d1fd0 -> 0x605d7b0 (AllocateAligned, the arena', "  packet's main window, counted there as the fourth virtual),", '  0x64d1fd8 -> 0x605cc20. The typeinfo slot sits at 0x64d1fb0', '  (RELATIVE addend 0x64d1f90), as recorded by the arena packet.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
    if relocations_exact_mismatch((_packet / 'relocations.txt').read_text().splitlines()):
        raise SystemExit('relocations.txt exact mismatch')

def main():
    _exact_packet_check()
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
    got = blocks.get("0x605d930")
    if got is None or any(got[k] != cen[k] for k in
                           ("direct_calls", "tail_jumps",
                            "qword_hits_file_offsets", "relative_slots")):
        fail("census mismatch for main: %r" % census)
    # Model tests pass
    tests = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tests",
                                      "test_arena_allocate_605d930_115.py")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    if "failed" in tests and "0 failed" not in tests:
        fail("model tests failed:\n%s" % tests)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
