#!/usr/bin/env python3
"""Verification for the RE-001 slot-lookup-append packet.

Run from the clone root:
  python3 research/work-items/RE-001-slot-lookup-append-115/verify.py

Checks, all against the real binary work/hl-node-115.bin:
  1. SHA-256 digest and its provenance/artifacts.json binding.
  2. MANIFEST.sha256 over every other packet file.
  3. Excerpt regeneration byte-for-byte from a fresh objdump run.
  4. Gate and extra instructions byte-for-byte vs fresh objdump and vs
     the raw binary bytes at file offset (displayed address - 0x1000).
  5. FDE ranges for the windows, re-parsed from .eh_frame.
  6. Census site lists, recomputed by census.py, against records.json.
  7. The model tests (tests/test_slot_lookup_append_115.py) exit 0.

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
    "lookup": (0x5F45CF0, 0x5F45E5D, "lookup.txt"),
    "leaf": (0x5F6B620, 0x5F6B660, "leaf.txt"),
    "append": (0x5F78060, 0x5F780BF, "append.txt"),
}
GATE = {
    "lookup": [0x5F45CFC, 0x5F45D1C, 0x5F45D50],
    "leaf": [0x5F6B634],
    "append": [0x5F7808D],
}
EXTRA = {
    "lookup": [0x5F45D61],
    "leaf": [0x5F6B624],
    "append": [0x5F780AD],
}
EH_OFF, EH_SIZE = 0xCA6ED8, 0x77137C
ADDR_RE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")


EXPECTED_FRAMES_EXACT = ['0035bff8 0000000000000044 0035bffc FDE cie=00000000 pc=0000000005f45cf0..0000000005f45e5d', '0035dd8c 0000000000000010 0035dd90 FDE cie=00000000 pc=0000000005f6b620..0000000005f6b660', '0035e8e8 0000000000000024 0035e8ec FDE cie=00000000 pc=0000000005f78060..0000000005f780bf']


def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'append': {'fast_path': 'cursor != capacity end: store element at cursor, cursor += 8, element+0xb0 += 1', 'group': 'accumulator+0xa98 entries, 24 bytes each, indexed by the lookup index; +0x8 cursor, +0x10 capacity end; +0x0 never read here', 'grow_path': {'args': 'rdi = group entry, rsi = cursor value, rdx = pointer to a stack slot holding the element', 'call_site': '0x5f780ad', 'callee': '0x5d9ee20', 'modelled': False, 'note': 'callee recorded as a call site only; after it returns, element+0xb0 += 1 as on the fast path'}}, 'binary': {'path': 'work/hl-node-115.bin', 'provenance_binding': 'provenance/artifacts.json artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'branch_sites': {'0x5f45d28': 'slot+0x18 nonzero -> 0x5f45d58 (stage 2)', '0x5f45d33': 'stage-1 chain exhausted -> 0x5f45db0 (stage 3/list)', '0x5f45d50': 'stage-1/2 key match -> tail jump 0x5f6b620 (leaf)', '0x5f45d71': 'stage-2 bucket entry null -> 0x5f45db0', '0x5f45d9a': 'stage-2 chain bucket mismatch -> 0x5f45db0', '0x5f45db5': 'slot+0x50 nonzero -> 0x5f45e00 (stage 3)', '0x5f45dcd': 'append terminal -> tail jump 0x5f78060 (append)', '0x5f45df6': 'secondary key match, owner differs -> tail jump 0x5f6b620 (leaf)', '0x5f45e1a': 'stage-3 bucket entry null -> 0x5f45dc0 (append)', '0x5f45e42': 'stage-3 chain bucket mismatch -> 0x5f45dc0 (append)', '0x5f6b62b': 'element+0xb5 == 0 -> 0x5f6b65f (leaf returns, no update)', '0x5f7808b': 'group cursor == capacity end -> 0x5f780a8 (grow path)'}, 'callers': {'append_calls': ['0x5f539e4', '0x5f53a84', '0x5f53b24'], 'function': '0x5f52c50..0x5f53f02', 'leaf_calls': ['0x5f53747', '0x5f537af', '0x5f5390a'], 'lookup_calls': ['0x5f53342', '0x5f53373', '0x5f5366d', '0x5f53df6', '0x5f53e26', '0x5f53e72'], 'note': 'every census call site above lies inside one function, 0x5f52c50..0x5f53f02 (4690 bytes); that function is recorded as call sites only and is not modelled here'}, 'census': {'append': {'direct_calls': ['0x5f539e4', '0x5f53a84', '0x5f53b24'], 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': ['0x5f45dcd']}, 'leaf': {'direct_calls': ['0x5f53747', '0x5f537af', '0x5f5390a'], 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': ['0x5f45d50', '0x5f45df6']}, 'lookup': {'direct_calls': ['0x5f53342', '0x5f53373', '0x5f5366d', '0x5f53df6', '0x5f53e26', '0x5f53e72'], 'qword_file_offsets': [], 'relative_reloc_offsets': [], 'tail_jumps': []}}, 'cross_reference': "the append handler writes into the same accumulator+0xa98 group array (24-byte entries) that the 0x5f6b660 element-rate pass walks; the leaf's element fields +0x80/+0x88 are the same offsets the rate pass reads as threshold/high", 'decision_tree': {'owner_test': 'matched record +0x10 == element -> append; otherwise -> leaf', 'secondary_list': 'slot+0x50 == 0: walk nodes from slot+0x48, key at +0x8, next at +0x0; key match -> owner test; exhaustion -> append', 'stage1_chain': 'slot+0x18 == 0: walk nodes from slot+0x10, key at +0x8, next at +0x0; key match -> leaf; exhaustion -> stage3_or_list', 'stage2_recheck': 'at 0x5f45da4 the wrapper first qword is re-checked nonzero before the leaf tail-jump; in every reachable state it is the record just dereferenced, so a stage-2 key match always reaches the leaf', 'stage2_table': 'slot+0x18 != 0: bucket = key % slot+0x8; null bucket entry -> stage3_or_list; first record key compared directly; later record keys must re-hash to the same bucket or fall through to stage3_or_list; key match -> leaf', 'stage3_table': 'slot+0x50 != 0: bucket = key % slot+0x40; null bucket entry -> append; first record key compared directly; later record keys must re-hash to the same bucket or append; key match -> owner test'}, 'grow_callee_not_modelled': "0x5d9ee20 is outside this work item's windows; its internals and the native post-grow capacity are unknown and not claimed", 'leaf': {'gate': 'element+0xb5 byte == 0 returns with no update', 'updates_wrapping_u64': ['acc+0xfb0 = acc+0xfb0 + element+0x88 - element+0x80', 'acc+0xfb8 = acc+0xfb8 - element+0x88', 'acc+0xfc0 = acc+0xfc0 - 1']}, 'lookup_signature': {'args_in_order': ['rdi: slot-array base', 'rsi: accumulator', 'rcx: element', 'edx: int32 index (sign-extended)'], 'key': 'element+0x8 & 0x3fffffffffffffff, masked once up front', 'slot': 'array base + 112 * index', 'slot_fields': {'+0x0': 'stage-2 table base', '+0x10': 'stage-1 chain head', '+0x18': 'stage selector: 0 = chain, nonzero = hash table', '+0x38': 'stage-3 table base', '+0x40': 'stage-3 bucket count', '+0x48': 'secondary list head', '+0x50': 'secondary selector: 0 = list, nonzero = hash table', '+0x8': 'stage-2 bucket count'}, 'slot_fields_unknown': ['+0x20', '+0x28', '+0x30', '+0x58..+0x70']}, 'model': 'tools/slot_lookup_append_115.py', 'question': 'What does the node #115 slot lookup at 0x5f45cf0 do with a slot, an accumulator and an element, end to end (lookup hit, accumulator apply, group append)?', 'task': 'RE-001', 'tests': 'tests/test_slot_lookup_append_115.py (16 tests, run under plain python3 via its __main__ runner; pytest is not installed on this VM)', 'windows': {'append': {'cie': 0, 'end': '0x5f780bf', 'fde_file_offset': '0x35e8e8', 'fde_length_field': '0x24', 'size': 95, 'start': '0x5f78060'}, 'leaf': {'cie': 0, 'end': '0x5f6b660', 'fde_file_offset': '0x35dd8c', 'fde_length_field': '0x10', 'size': 64, 'start': '0x5f6b620'}, 'lookup': {'cie': 0, 'end': '0x5f45e5d', 'fde_file_offset': '0x35bff8', 'fde_length_field': '0x44', 'size': 365, 'start': '0x5f45cf0'}}}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['R_X86_64_RELATIVE relocations naming the packet windows, from census.py:', 'lookup 0x5f45cf0: none', 'leaf 0x5f6b620: none', 'append 0x5f78060: none', 'No window address appears as a RELATIVE addend in .rela.dyn or .rela.plt.']


def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'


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
    for name, addrs in list(GATE.items()) + list(EXTRA.items()):
        for addr in addrs:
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
    for name in ("lookup", "leaf", "append"):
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
        [sys.executable, "tests/test_slot_lookup_append_115.py"],
        capture_output=True, text=True, cwd=ROOT)
    if proc.returncode != 0:
        fail("model tests failed:\n" + proc.stdout + proc.stderr)
    print("ok: model tests")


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
