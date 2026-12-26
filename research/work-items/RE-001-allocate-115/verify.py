"""Packet checker for RE-001-allocate-115.

Run from the repository root:
    python3 research/work-items/RE-001-allocate-115/verify.py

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
    ("main-5f11c40.objdump.txt", "0x5f11c40", "0x5f12162"),
]

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x5F11C40: "f30f1efa",  # endbr64
    0x5F11C7D: "48c1e802",  # shr $0x2,%rax: entry gate
    0x5F11CCF: "48f7d0",  # not %rax: shard-index mask
    0x5F11D35: "f0410fb037",  # lock cmpxchg %sil,(%r15): shard lock
    0x5F11E39: "e882b81400",  # call slow 0x605d6c0 (global path)
    0x5F11F0E: "e89db81400",  # call AllocateAligned 0x605d7b0 (grow path)
    0x5F11F56: "41f6c407",  # test $0x7,%r12b: alignment split
    # self-check instructions (anti-low-quality gate)
    0x5F11FC0: "49034630",  # add 0x30(%r14),%rax: tail carve
    0x5F12083: "e87851ffff",  # call post-direct 0x5f07200
    0x5F1211B: "bf23000000",  # mov $0x23,%edi: fallback throw code
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_FRAMES_EXACT = ['00745ccc 0000000000000050 00015aa0 FDE cie=00730230 pc=0000000005f11c40..0000000005f12162', '  Augmentation data:     70 80 02 ff', '  DW_CFA_advance_loc: 6 to 0000000005f11c46', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_offset: r15 (r15) at cfa-16', '  DW_CFA_advance_loc: 2 to 0000000005f11c48', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_offset: r14 (r14) at cfa-24', '  DW_CFA_advance_loc: 2 to 0000000005f11c4a', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_offset: r13 (r13) at cfa-32', '  DW_CFA_advance_loc: 2 to 0000000005f11c4c', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_offset: r12 (r12) at cfa-40', '  DW_CFA_advance_loc: 4 to 0000000005f11c50', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_offset: r6 (rbp) at cfa-48', '  DW_CFA_advance_loc: 8 to 0000000005f11c58', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_offset: r3 (rbx) at cfa-56', '  DW_CFA_advance_loc: 7 to 0000000005f11c5f', '  DW_CFA_def_cfa_offset: 144', '  DW_CFA_advance_loc2: 419 to 0000000005f11e02', '  DW_CFA_remember_state', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_advance_loc: 1 to 0000000005f11e03', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 1 to 0000000005f11e04', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 2 to 0000000005f11e06', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 0000000005f11e08', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 0000000005f11e0a', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 0000000005f11e0c', '  DW_CFA_def_cfa_offset: 8', '  DW_CFA_advance_loc: 4 to 0000000005f11e10', '  DW_CFA_restore_state', '  DW_CFA_nop', '  DW_CFA_nop', '  DW_CFA_nop']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'bump_behavior': {'aligned': 'size multiple of 8: result = old cursor; cursor += size; remaining -= size', 'condition': 'entry remaining >= size', 'shared_with_grow': 'the grow path reuses this bump with the grow size as the available amount, so a grow smaller than the size wraps the remaining literally', 'unaligned': 'size not a multiple of 8: result = cursor + (remaining - size); cursor untouched; remaining -= size'}, 'callees_by_contract': {'0x5f07200': 'post-direct callee, called with (this) after the direct top carve or the slow call in refill; internals not modelled', '0x5f0b5e0': 'guard release, called with a stack lock slot in cleanup; internals not modelled', '0x605d6c0': 'slow allocator, mapped by the arena packet; called with (member at this + 0x60, size, 0) on the global short path and the direct-refill short path', '0x605d7b0': 'AllocateAligned, mapped by the arena packet; called with (member at this + 0x60, grow, 0, 0) on the grow path', '0x605e170': 'shard refresh, called with (this) when a shard lock byte is set; internals not modelled'}, 'census': {'main': {'direct_calls': [], 'qword_hits_file_offsets': ['0x10bef8'], 'relative_slots': ['0x64cc5e8'], 'tail_jumps': []}}, 'census_notes': {'confirmation': 'every census site was confirmed by the per-byte .text scan method of the neighbouring packets; the RELATIVE entry was additionally decoded directly', 'qword_hit': 'file offset 0x10bef8 is the addend field of the RELATIVE entry at file offset 0x10bee8 for slot 0x64cc5e8 (type 8, addend 0x5f11c40), not a separate reference', 'vtable': 'the window is the third virtual of the outer class vtable 0x64cc5d8 (slots 0x5f10180, 0x5f10d00, 0x5f11c40, 0x5f117a0, 0x5f04da0); it is reached only through that slot, hence no direct call or tail-jump site'}, 'cleanup_behavior': {'cleanup': 'the global lock byte is cleared on one pad route; the guard-release callee 0x5f0b5e0 (by contract) is called on the shard-lock slot and/or the global-lock slot per the held flags; then unwinding resumes', 'landing_pads': ['0x5f1213f', '0x5f12148', '0x5f12151']}, 'entry_behavior': {'arguments': ['rdi = outer object', 'rsi = size (raw, no rounding, no quantum)'], 'route': 'TLS-shard path only when (field + 0x40) >> 2 >= size; otherwise the global-lock path'}, 'fallback_behavior': {'attempt': 'otherwise try the global lock: success takes the global-lock path body, a lost race retries the shard selection', 'condition': 'cpuid zero and shard-0 remaining zero', 'flag_set': 'global-lock flag already set: throw system_error code 0x23 (35); unreachable from this entry, since the flag is zero on this route', 'null_lock': 'global-lock slot null: throw system_error code 1'}, 'fields': {'field40_0x40': 'qword at this + 0x40; entry gate uses (field >> 2), grow size uses the raw field', 'gate_pair_0x888_0x8a8': 'member fields at this + 0x888 and + 0x8a8; equality selects the direct refill path', 'gate_pair_0x8d8_0x8f8': 'member fields at this + 0x8d8 and + 0x8f8; equality is the second direct-refill gate', 'global_lock_0x950': 'lock byte at this + 0x950, spun on with PAUSE and sched_yield after 100 pauses', 'member_940_0x940': 'member field at this + 0x940, snapshot source for this + 0x960', 'member_arena_0x60': 'member arena object at this + 0x60, the AllocateAligned/slow receiver', 'member_counter_0x918': 'member field at this + 0x918, snapshot source for this + 0x968', 'member_current_cursor_0x920': 'current-block cursor at this + 0x920; top-carved (decreases by the size)', 'member_current_remaining_0x930': 'current-block remaining at this + 0x930, snapshot source for this + 0x958', 'shard_array_0x48': 'pointer at this + 0x48; shard entries are 64-byte structs from this base', 'shard_cursor_offset': '0x30 within each 64-byte shard entry', 'shard_lock_offset': '0x28 within each 64-byte shard entry', 'shard_remaining_offset': '0x38 within each 64-byte shard entry', 'shard_shift_0x50': 'byte at this + 0x50; shard index masks the cpuid to its low (shift & 63) bits', 'snap_940_0x960': 'snapshot field at this + 0x960', 'snap_counter_0x968': 'snapshot field at this + 0x968', 'snap_remaining_0x958': 'snapshot field at this + 0x958, compared against the size in refill', 'tls_cpuid_slot': 'fs:0 - 0x408; holds the cpuid value used for shard selection', 'tls_gate_got_0x64ed7e8': 'GOT slot; nonzero gates the TLS getter call 0x63f13b0'}, 'global_behavior': {'carve': 'top carve: result = cursor - size; cursor -= size; remaining -= size; snapshots refreshed (this + 0x958 <- this + 0x930, this + 0x960 <- this + 0x940, this + 0x968 <- this + 0x918); global lock byte cleared', 'lock': 'spin on byte at this + 0x950: PAUSE loop, sched_yield once the pause counter passes 100, LOCK CMPXCHG of 1', 'slow': 'remaining short: slow callee 0x605d6c0(member at this + 0x60, size, 0), then the same snapshot refresh and lock clear; the slow result is returned'}, 'grow_size_note': "literal rule from the mov/shr/cmp/cmovb shape, shared with the sibling window 0x5f117a0: the cmovb only replaces F with S while S < 2 * F, so the third arm keeps F. The sibling packet's summary states 2 * F for that arm; the excerpt bytes in both packets show F.", 'provenance_path': 'artifacts/node/115/hl-node', 'refill_behavior': {'direct_condition': 'snapshot remaining (this + 0x958) >= size AND member gate pair (this + 0x888) == (this + 0x8a8) AND second gate pair (this + 0x8d8) == (this + 0x8f8)', 'direct_effect': 'current remaining (this + 0x930) >= size: top carve exactly like the global path, then callee 0x5f07200(this) (by contract); global lock byte cleared, shard lock byte cleared, carved pointer returned with the shard cursor/remaining untouched', 'direct_slow': 'current remaining short: slow callee 0x605d6c0(member, size, 0), then callee 0x5f07200(this), both locks cleared, slow result returned', 'grow_effect': 'fresh block = AllocateAligned(member, g, 0, 0) via 0x605d7b0, stored as the shard cursor; the three snapshot fields are refreshed from the member fields; the global lock is cleared; the bump then runs from the fresh block with the grow size as the available amount', 'grow_size': 'F = field + 0x40, S = snapshot remaining: g = F when S < F >> 1, g = S when F >> 1 <= S < 2 * F, g = F when S >= 2 * F', 'lock': 'global lock at this + 0x950 acquired with the same PAUSE/yield/CMPXCHG spin'}, 'task': 'RE-001', 'tls_behavior': {'cpuid': 'TLS slot fs:0 - 0x408; the TLS getter 0x63f13b0 runs first only when GOT slot 0x64ed7e8 is nonzero', 'cpuid_zero': 'when the cpuid value is zero, shard-0 remaining (array + 0x38) is checked: zero takes the fallback path, nonzero continues with shard 0', 'index': 'index = cpuid & ((1 << (shift & 63)) - 1), or 0 when shift & 63 == 0; entry = array + index * 64', 'locked_shard': 'a shard whose lock byte is set is refreshed by callee 0x605e170(this) (by contract); its return becomes the shard entry, then the entry lock is spun on', 'lost_race': 'a failed LOCK CMPXCHG on an entry lock re-runs the refresh callee 0x605e170'}, 'unknowns': ['internals of callees 0x605e170, 0x5f07200 and 0x5f0b5e0', 'the meaning of field + 0x40 beyond its gate/grow roles, and of member fields + 0x940, + 0x888, + 0x8a8, + 0x8d8, + 0x8f8', 'why the direct refill path leaves the shard cursor/remaining untouched', 'the exact semantics of the GOT slot 0x64ed7e8 gate on the TLS getter', 'the LSDA call-site table for the three landing pads'], 'windows': {'main': {'cie_offset': '0x730230', 'end': '0x5f12162', 'fde_length': '0x50', 'fde_offset': '0x745ccc', 'landing_pads': ['0x5f1213f', '0x5f12148', '0x5f12151'], 'lsda_augmentation': '70 80 02 ff', 'lsda_call_site_table': 'not decoded in this packet', 'size_bytes': 1314, 'start': '0x5f11c40'}}}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocation / PLT notes for the RE-001 outer allocation window (node #115).', '', 'Window 0x5f11c40:', '- One rip-relative GOT read in-window: cmpq $0 against GOT slot', '  0x64ed7e8 at 0x5f11c8a gates the TLS getter call below.', '- PLT calls: sched_yield 0x63f0b20 (spin-loop yield sites 0x5f11e15,', '  0x5f11e55, 0x5f11f90), TLS getter 0x63f13b0', '  (_ZTHN7rocksdb15ConcurrentArena9tls_cpuidE, site 0x5f11c94),', '  __throw_system_error 0x63f0f90 (code 0x23 at 0x5f12120, code 1 at', '  0x5f1213a), __stack_chk_fail 0x63f0d70, _Unwind_Resume 0x63f0a50.', '- Internal calls: slow allocator 0x605d6c0 (sites 0x5f11e39 global', '  path, 0x5f120c6 direct-refill short path), AllocateAligned', '  0x605d7b0 (site 0x5f11f0e grow path), shard refresh 0x605e170', '  (site 0x5f11cf7), post-direct 0x5f07200 (site 0x5f12083),', '  guard release 0x5f0b5e0 (cleanup sites 0x5f120e0 and 0x5f120f1).', '- No .rodata string reference in-window; the window reads no other', '  GOT slot.', '', 'Vtable / RELATIVE notes:', '- The window is reached through the outer class vtable (see the', '  destructor-pair packet: vtable 0x64cc5d8 holds 0x5f10180,', '  0x5f10d00, 0x5f11c40, 0x5f117a0, 0x5f04da0). The slots themselves', '  are zero in the file and resolve only through their RELATIVE', "  entries; see census.py output and records.json for this window's", '  slot and any qword hit.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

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
    got = blocks.get("0x5f11c40")
    if got is None or any(got[k] != cen[k] for k in
                           ("direct_calls", "tail_jumps",
                            "qword_hits_file_offsets", "relative_slots")):
        fail("census mismatch for main: %r" % census)
    # Model tests pass
    tests = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tests",
                                      "test_allocate_115.py")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    if "failed" in tests and "0 failed" not in tests:
        fail("model tests failed:\n%s" % tests)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
