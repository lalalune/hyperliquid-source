#!/usr/bin/env python3
"""Verification for the RE-001 pipeline group-pass packet.

Run from the clone root:
  python3 research/work-items/RE-001-pipeline-group-pass-115/verify.py

Checks, all against the real binary work/hl-node-115.bin:
  1. SHA-256 digest and its provenance/artifacts.json binding.
  2. MANIFEST.sha256 over every other packet file.
  3. Excerpt regeneration byte-for-byte from a fresh objdump run.
  4. Gate and extra instructions byte-for-byte vs fresh objdump and vs
     the raw binary bytes at file offset (displayed address - 0x1000).
  5. FDE ranges for the windows, re-parsed from .eh_frame.
  6. Census site lists, recomputed by census.py, against records.json.
  7. The model tests (tests/test_pipeline_group_pass_115.py) exit 0.

Prints ALL CHECKS PASSED on success, else raises.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = os.path.join(ROOT, "work", "hl-node-115.bin")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {
    "step": (0x5F801F0, 0x5F8037D, "step.txt"),
}
GATE = {
    "step": [0x5F801FB, 0x5F80210, 0x5F8029A, 0x5F80330, 0x5F80365],
}
EXTRA = {
    "step": [0x5F80226, 0x5F802A8, 0x5F80280],
}
EH_OFF, EH_SIZE = 0xCA6ED8, 0x77137C
ADDR_RE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")


def fail(msg):
    raise SystemExit("CHECK FAILED: " + msg)


def check_digest():
    data = open(BIN, "rb").read()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.load(open(os.path.join(ROOT, "provenance", "artifacts.json")))
    bound = any(f.get("sha256") == DIGEST for f in prov["files"])
    if not bound:
        fail("digest not bound in provenance/artifacts.json")
    print("ok: digest + provenance")


def check_manifest():
    manifest = os.path.join(HERE, "MANIFEST.sha256")
    for line in open(manifest):
        want, name = line.split(None, 1)
        name = name.strip()
        path = os.path.join(HERE, name)
        got = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if got != want:
            fail("manifest mismatch: " + name)
    print("ok: manifest")


def objdump(start, stop):
    proc = subprocess.run(
        ["objdump", "-d", "--start-address=%#x" % start,
         "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT)
    return proc.stdout


def check_excerpts():
    for name, (start, stop, fname) in WINDOWS.items():
        kept = open(os.path.join(HERE, "excerpts", fname)).read()
        fresh = objdump(start, stop)
        if fresh != kept:
            fail("excerpt regeneration mismatch: " + fname)
    print("ok: excerpts regenerate byte-for-byte")


def parse_bytes(text):
    """Displayed address -> instruction byte string from objdump text."""
    out, cur = {}, None
    for line in text.splitlines():
        m = ADDR_RE.match(line)
        if m:
            cur = int(m.group(1), 16)
            rest = m.group(2)
            parts = rest.split("\t")
            hexpart = parts[0].strip()
            if re.fullmatch(r"[0-9a-f ]+", hexpart):
                out[cur] = bytes.fromhex(hexpart.replace(" ", ""))
            else:
                out[cur] = b""
        elif cur is not None and line.strip():
            mm = re.match(r"^\s*[0-9a-f]+:\t([0-9a-f ]+)$", line)
            if mm:
                out[cur] += bytes.fromhex(mm.group(1).replace(" ", ""))
    return out


def check_instructions():
    data = open(BIN, "rb").read()
    by_window = {}
    for name, (start, stop, _) in WINDOWS.items():
        by_window[name] = parse_bytes(objdump(start, stop))
    total = 0
    for name in WINDOWS:
        for addr in GATE[name] + EXTRA[name]:
            got = by_window[name].get(addr)
            if not got:
                fail("gate instruction not parsed: %#x" % addr)
            raw = data[addr - 0x1000:addr - 0x1000 + len(got)]
            if raw != got:
                fail("instruction bytes mismatch vs raw binary: %#x" % addr)
            total += 1
    print("ok: %d gate + extra instructions byte-for-byte" % total)


def check_frames():
    data = open(BIN, "rb").read()
    found = {}
    off, end = EH_OFF, EH_OFF + EH_SIZE
    while off + 4 <= end:
        ln = struct.unpack_from("<I", data, off)[0]
        if ln == 0:
            break
        total = 4 + ln
        cid = struct.unpack_from("<I", data, off + 4)[0]
        if cid != 0:
            init4, rng4 = struct.unpack_from("<ii", data, off + 8)
            found[(off + 8 + init4) & 0xFFFFFFFFFFFFFFFF] = rng4
        off += total
    records = json.load(open(os.path.join(HERE, "records.json")))
    for name, (start, stop, _) in WINDOWS.items():
        want_start = records["windows"][name]["start"]
        if int(want_start, 16) != start:
            fail("records start mismatch: " + name)
        if found.get(start) != stop - start:
            fail("FDE range mismatch: " + name)
    print("ok: FDE ranges")


def check_census():
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "census.py"), BIN],
        capture_output=True, text=True, check=True, cwd=ROOT)
    records = json.load(open(os.path.join(HERE, "records.json")))
    got = {}
    for line in proc.stdout.splitlines():
        m = re.match(r"(\w+) 0x[0-9a-f]+: (.*)$", line)
        if not m:
            continue
        for field, val in re.findall(r"(\w+)=(\[[^\]]*\])", m.group(2)):
            got[(m.group(1), field)] = json.loads(val.replace("'", '"'))
    for name in ("step", "pergroup", "growhelper"):
        rec = records["census"][name]
        for field in ("direct_calls", "tail_jumps", "qword_file_offsets",
                      "relative_reloc_offsets"):
            want = rec[field]
            have = got.get((name, field), [])
            if field in ("direct_calls", "tail_jumps"):
                want = sorted(int(x, 16) for x in want)
                have = sorted(int(x, 16) if isinstance(x, str) else x
                              for x in have)
            if want != have:
                fail("census mismatch: %s %s: %r != %r"
                     % (name, field, want, have))
    print("ok: census")


def check_tests():
    proc = subprocess.run(
        [sys.executable, "tests/test_pipeline_group_pass_115.py"],
        capture_output=True, text=True, cwd=ROOT)
    if proc.returncode != 0:
        fail("model tests failed:\n" + proc.stdout + proc.stderr)
    print("ok: model tests")


EXPECTED_FRAMES_EXACT = ['FDE record for the pipeline group-pass window (from .eh_frame, CIE at the', '.eh_frame start, file offset 0xca6ed8, augmentation "zR"; FDE', 'initial_location uses pcrel sdata4, range uses sdata4):', '', 'step 0x5f801f0..0x5f8037d (397 bytes):  FDE file offset 0x1005cfc, total 48 bytes, length field 0x2c, no LSDA field']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'arguments': {'rdi': "object pointer; the step reads no other argument register (it sets rsi/rdx from the object's own count field)"}, 'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'binary': 'work/hl-node-115.bin', 'callees_not_modelled': {'growhelper_0x5da8490': 'called as (obj+0xc0, needed_heap_slots - existing_heap_slots) on the heap-grow arm only; whether it zeroes the new heap slots is NOT claimed -- the model records new heap slots as unpinned (None)', 'pergroup_0x5f6a630': 'called once per group with (record, group_entry, obj+0x1a0); its own semantics are not pinned by this item'}, 'census': {'growhelper': {'direct_calls': ['0x5da9bad', '0x5f80365'], 'note': "this step's site is 0x5f80365; the other site is outside this item and is recorded as a site only", 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': []}, 'pergroup': {'direct_calls': ['0x5da98b8', '0x5f8029a'], 'note': "this step's site is 0x5f8029a; the other site is outside this item and is recorded as a site only", 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': []}, 'step': {'direct_calls': ['0x5f8850b'], 'note': 'the single caller is the pipeline prologue 0x5f884b0 (pinned by the earlier pipeline-trim item), which calls this step as 0x5f801f0(obj)', 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': []}}, 'invariants_pinned': {'final_cursor': 'for a non-negative count, the cursor ends at min(count, 8)', 'heap_length': 'after the step, the heap holds max(count-8, 0) slots when count > 8 and zero slots when count <= 8 (unsigned branch)', 'inline_zeroing': 'only slots from the old cursor upward are zeroed; slots below the old cursor keep their previous content'}, 'object_layout': {'callee_context': "obj+0x1a0, passed by address as the callee's third argument", 'count': 'obj+0x14, signed 32-bit group count', 'fill_cursor': 'obj+0x30, qword inline-record fill cursor', 'groups': 'obj+0xa98, 24-byte group entries (entry i at +0xa98 + i*24)', 'heap_records_begin': 'obj+0xc0, begin pointer of the overflow-record vector', 'heap_records_end': 'obj+0xc8, end pointer of the overflow-record vector', 'inline_records': 'obj+0xb8, eight 16-byte slots (slot i at +0xb8 + i*16)'}, 'steps': {'count_over_8_unsigned': 'heap vector resized to exactly count-8 slots: truncated when longer (end set to begin + (count-8)*16), extended by helper 0x5da8490 when shorter, unchanged when equal; then inline slots zero-filled from the old cursor up to slot 7 and the cursor set to 8', 'count_up_to_8_unsigned': 'heap vector truncated to zero slots (end set to begin when they differ); inline slots zero-filled from the old cursor up to count-1 when the cursor is below count; cursor set to count when it is above count; cursor unchanged when equal', 'count_zero_or_negative_signed': 'no group call is made (the signed count test at 0x5f80330 fails); the cursor still settles as in the count_up_to_8 arm for count 0', 'group_loop': 'when count is positive (signed test), index runs 0..count-1: slot index <= 7 is the inline slot, index >= 8 is heap slot index-8; callee 0x5f6a630 called as (record, group_entry, obj+0x1a0); after each call the loop returns when count <= index+1 (signed compare)'}, 'task': 'RE-001', 'unknowns': ["The per-group callee 0x5f6a630's semantics (what it writes into each record) are not modelled here.", 'Whether the grow helper 0x5da8490 zeroes newly added heap slots is not pinned; new heap slots are unpinned in the model.', 'A negative count takes the unsigned >8 branch natively (wrapped size); the model guards it out as out of contract for a group count.'], 'windows': {'step': {'cie_augmentation': 'zR', 'fde_file_offset': '0x1005cfc', 'fde_length_field': '0x2c', 'identity': 'pipeline step: prepare one 16-byte record per group, then call the per-group callee 0x5f6a630 once per group in index order', 'lsda': None, 'size_bytes': 397, 'start': '0x5f801f0', 'stop': '0x5f8037d'}}}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocations for the pipeline group-pass window (from .rela.dyn and .rela.plt):', '', 'step 0x5f801f0: no R_X86_64_RELATIVE record carries it as addend;', '  no whole-file stored qword equals it', '', 'The window is reached only through its single direct call (the pipeline', "prologue's site 0x5f8850b, see census.py output, reproduced by verify.py);", 'it is never tail-jumped to and never referenced through a function-pointer', 'slot.', '', 'pergroup 0x5f6a630: no R_X86_64_RELATIVE record carries it as addend;', '  no whole-file stored qword equals it', '', 'growhelper 0x5da8490: no R_X86_64_RELATIVE record carries it as addend;', '  no whole-file stored qword equals it']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    if frames_exact_mismatch(open(os.path.join(HERE, 'frames.txt')).read().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(os.path.join(HERE, 'records.json')))):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch(open(os.path.join(HERE, 'relocations.txt')).read().splitlines()):
        fail('relocations.txt exact mismatch')
    check_digest()
    check_manifest()
    check_excerpts()
    check_instructions()
    check_frames()
    check_census()
    check_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
