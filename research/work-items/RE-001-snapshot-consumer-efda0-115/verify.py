#!/usr/bin/env python3
"""Self-check for this work item.  Usage (from the repository root):
    python3 research/work-items/RE-001-snapshot-consumer-efda0-115/verify.py

Checks, in order (fails fast with a named check):
  1. artifact digest: work/hl-node-115.bin matches provenance/artifacts.json
  2. manifest: every packet file's SHA-256 matches MANIFEST.sha256
  3. excerpt regeneration: fresh objdump output is byte-for-byte the
     committed excerpt (walker.txt included: it was re-shipped verbatim
     from open PR #3049 and its header line records the same invocation)
  4. excerpt bytes: every instruction line's bytes match the raw binary
     at the mapped file offset (program-header mapping)
  5. FDE lines: every line of frames.txt appears in a fresh readelf dump
  6. census: a fresh census run reproduces callers.tsv and relocations.txt
  7. records: the JSON parses and the model spot-check render matches
  8. model tests: tests/test_snapshot_consumer_efda0_115.py exits 0
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "work" / "hl-node-115.bin"
PACKET = HERE

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
import census as census_mod
import export_excerpts as export_mod
import snapshot_consumer_efda0_115 as model

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + detail if detail else ""))
    if not ok:
        FAILURES.append(name)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_segments(data):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _f, p_offset, p_vaddr, _p, p_filesz, _m, _a = \
            struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            loads.append((p_offset, p_vaddr, p_filesz))
    return loads


def vaddr_to_offset(loads, vaddr, size):
    for p_offset, p_vaddr, p_filesz in loads:
        if p_vaddr <= vaddr and vaddr + size <= p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


INSTR_RE = re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]+?)(?:\t|$)")


EXPECTED_FRAMES_EXACT = ['003490fc 0000000000000010 00349100 FDE cie=00000000 pc=0000000005d4d490..0000000005d4d552', '003577ac 00000000000000a0 003577b0 FDE cie=00000000 pc=0000000005eedda0..0000000005eee30c', '003578fc 0000000000000010 00357900 FDE cie=00000000 pc=0000000005eee580..0000000005eee5a5', '00357ea4 0000000000000038 00357ea8 FDE cie=00000000 pc=0000000005effdd0..0000000005effea0', '00357ee0 0000000000000024 00357ee4 FDE cie=00000000 pc=0000000005effea0..0000000005effef5', '00377a3c 0000000000000038 00377a40 FDE cie=00000000 pc=00000000061d0ba0..00000000061d0d96', '00743d4c 0000000000000050 00013b20 FDE cie=00730230 pc=0000000005eefda0..0000000005ef0360', '00743da0 0000000000000020 00013b74 FDE cie=00730230 pc=0000000005eefd4a..0000000005eefd9a', '00743dc4 0000000000000048 00013b98 FDE cie=00730230 pc=0000000005ef0390..0000000005ef0608', '0074467c 0000000000000080 00014450 FDE cie=00730230 pc=0000000005ef66e0..0000000005ef8049', '00744724 0000000000000050 000144f8 FDE cie=00730230 pc=0000000005ef8360..0000000005ef94ee', '00744b7c 0000000000000030 00014950 FDE cie=00730230 pc=0000000005f007f0..0000000005f00b7e', '00744bb0 000000000000001c 00014984 FDE cie=00730230 pc=0000000005f006ac..0000000005f007ec']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'callers': [{'caller_fde': '0x5ef0390..0x5ef0608', 'note': 'twin caller pinned in open PR #3049; refreshes the snapshot, copies the published 312 bytes under the publish mutex to a stack buffer at rsp+0x20, unlocks, then calls the consumer', 'setup': 'rdi = rsp (out string on the caller stack), rsi = rsp+0x20 (snapshot copy), rdx = *(owner+0x780) (chain link)', 'site': '0x5ef0558'}, {'caller_fde': '0x5ef66e0..0x5ef8049', 'note': 'larger dump routine; also calls the sibling formatter 0x5eedda0 (sites 0x5ef674d, 0x5ef712b) and the helper 0x5eebd00 (sites 0x5ef6736, 0x5ef6dfb, 0x5ef7064); its own body is not pinned here', 'setup': "rdi = rsp+0x110 (out string), rsi = rsp+0x2b0 (snapshot copy from subobject+0x28, subobject = *(r12+0x128)), rdx = *(r12+0x780) (chain link, r12 = the caller's first argument)", 'site': '0x5ef7aad'}], 'census': {'direct_calls': {'0x5d4d490': [], '0x5eee580': ['0x5eeff28', '0x5ef841f'], '0x5eefda0': ['0x5ef0558', '0x5ef7aad'], '0x5effdd0': ['0x5f00809', '0x5f00819', '0x5f00829', '0x5f00839', '0x5f0084c', '0x5f0085f', '0x5f00872', '0x5f00885', '0x5f00898', '0x5f008ab', '0x5f008be', '0x5f008d1', '0x5f008e4', '0x5f008f7', '0x5f00929', '0x5f00939', '0x5f00949', '0x5f00959', '0x5f0096c', '0x5f0097f', '0x5f00992', '0x5f009a5', '0x5f009b8', '0x5f009cb', '0x5f009de', '0x5f009f1', '0x5f00a04', '0x5f00a17'], '0x5effea0': [], '0x5f007f0': [], '0x61d0ba0': ['0x5eedac6', '0x5eefe27', '0x5eefe65', '0x5ef009c']}, 'fmt_shared_note': "the fmt helper's fourth caller 0x5eedac6 sits in the sibling formatter 0x5eedda0 (FDE 0x5eedda0..0x5eee30c); the elapsed helper's second caller 0x5ef841f sits in the sibling consumer 0x5ef8360", 'internal_calls': 44, 'internal_indirect_calls': 3, 'internal_indirect_tail_jumps': 0, 'internal_tail_jumps': 0, 'relative_addends': {'0x5d4d490': 2, '0x5f007f0': 1}, 'stored_qwords': {'0x5d4d490': ['0x10f978', '0x15c568'], '0x5f007f0': ['0x7048']}, 'stored_qwords_note': "the listed qwords are .rela.dyn addend fields, not data pointers: 0x10f978/0x15c568 are the addends of the two RELATIVE records for the walker (0x64cde20, 0x64ecf80), and 0x7048 is the addend of the RELATIVE record for the initializer (0x63f3830, the .init_array slot). No pinned routine has a stored qword outside .rela.dyn. (Correction: open PR #3049's stored_qwords for the walker read 0x110978/0x15d568; the correct virtual addresses under the PT_LOAD mapping, vaddr == file offset in the first LOAD segment, are 0x10f978/0x15c568.)", 'tail_jumps': {}}, 'chain_walk': {'identity': '0x5d4d490', 'identity_global': '0x64ecf80', 'links': 3, 'rule': "compare the head link's slot +0x98 against the walker 0x5d4d490 (RELATIVE at 0x64ecf80); call the first mismatching link's slot +0x98 with (rdi = link), or the third link's slot unconditionally when the first two both match; the return is the slot_now value used for secs_since", 'slot': 'vtable +0x98'}, 'cleanup': {'fde': '0x5eefd4a..0x5eefd9a', 'rule': 'on exception the fragment disposes the two fmt strings and destroys the ostringstream, checks the stack canary, and resumes unwinding via _Unwind_Resume; five landing pads enter it at 0x5eefd4a, 0x5eefd53, 0x5eefd5b, 0x5eefd7e and 0x5eefd89'}, 'corrections': ["snapshot +0x128 is the filler's FOURTH argument (rcx, the first slot +0x98 return V, stored at counter_lo before the filler call) -- NOT the chain head. Open PR #3049's records.json snapshot field +0x128 ('chain head value, the filler's third argument') is wrong: the filler prologue moves rcx to r15 and stores r15 at snapshot+0x128 (filler.txt 0x5eef386, 0x5eef4f2); the third argument rdx (chain head) is never stored into the snapshot. The +0x130 field is zeroed by the filler and overwritten later with the second slot return via 0x5eee560, as #3049 records."], 'elapsed': {'address': '0x5eee580', 'fde': '0x5eee580..0x5eee5a5', 'rule': 'hi = snapshot+0x130, lo = snapshot+0x128; return hi - lo when lo < hi, else hi (unsigned 64-bit)', 'size_bytes': 37}, 'entry_loop': {'bounds': 'counts at snapshot+0xb0..+0x120 (14 slots), values at snapshot+0x40..+0xb0, names from the table at 0x6503dc0 (32-byte std::string entries)', 'format': 'per non-zero count: " " + name + "(" + count + "," + fmt(value) + "," + portion + "%)"', 'portion': '(double)value * 100.0 / (double)snapshot+0x00, printed with iostream default %g precision 6; a zero capacity gives inf (value > 0) or -nan (value == 0, the x86 DIVSD 0.0/0.0 indefinite QNaN)', 'skip_rule': 'a slot whose count is zero prints nothing (no name, no separators)'}, 'fmt': {'address': '0x61d0ba0', 'doubles': {'one_over_1024': {'address': '0x459168', 'value': 0.0009765625}, 'threshold': {'address': '0x4599e0', 'value': 1024.0}}, 'fde': '0x61d0ba0..0x61d0d96', 'format': 'snprintf(buf, 20, "%.2f %s", x, suffix) at 0x4311e3; the result is returned as a std::string (SSO for <= 15 chars, heap via _M_create above that)', 'rule': 'x = (double)value (unsigned, via the sign-bit fixup); scale by 1/1024 with suffix KB, then MB, then GB while x >= 1024.0; TB is the last suffix and is used unconditionally after the fourth scaling', 'size_bytes': 502, 'suffixes': [{'address': '0x43b717', 'text': 'KB'}, {'address': '0x43756a', 'text': 'MB'}, {'address': '0x436386', 'text': 'GB'}, {'address': '0x43a777', 'text': 'TB'}]}, 'header': {'format': '"Block cache " + name + " capacity: " + fmt(+0x00) + " usage: " + fmt(+0x08) + " table_size: " + u64(+0x10) + " occupancy: " + u64(+0x18) + " collections: " + u32(+0x120) + " last_copies: " + u32(+0x124) + " last_secs: " + ratio + " secs_since: " + secs + "\\n" + "Block cache entry stats(count,size,portion):"', 'last_secs': 'ratio = (double)elapsed(+0x130, +0x128) / 1000000.0, printed with iostream default %g precision 6', 'literals': [{'address': '0x4452f0', 'bytes': 12, 'text': 'Block cache '}, {'address': '0x43515e', 'bytes': 11, 'text': ' capacity: '}, {'address': '0x430f32', 'bytes': 8, 'text': ' usage: '}, {'address': '0x43714b', 'bytes': 13, 'text': ' table_size: '}, {'address': '0x43e64b', 'bytes': 12, 'text': ' occupancy: '}, {'address': '0x44de5d', 'bytes': 14, 'text': ' collections: '}, {'address': '0x44d02e', 'bytes': 14, 'text': ' last_copies: '}, {'address': '0x4382fb', 'bytes': 12, 'text': ' last_secs: '}, {'address': '0x43e658', 'bytes': 13, 'text': ' secs_since: '}, {'address': '0x4451e9', 'bytes': 1, 'text': '\\n'}, {'address': '0x95a518', 'bytes': 44, 'text': 'Block cache entry stats(count,size,portion):'}], 'secs_since': '(slot_now - snapshot+0x130) as unsigned 64-bit (wraps), divided by 1,000,000 by the magic multiply (0x431bde82d7b634db, high word, shift 18); verified equal to unsigned // 1_000_000 on 200,010 values'}, 'model_spot_checks': {'render': {'chain': [{'slot': 'walker', 'value': 0}, {'slot': 'walker', 'value': 0}, {'slot': '0x1111', 'value': 2000000000}], 'expected': 'Block cache test@0x1234#56 capacity: 1.00 MB usage: 512.00 KB table_size: 7 occupancy: 3 collections: 5 last_copies: 2 last_secs: 500 secs_since: 500\nBlock cache entry stats(count,size,portion): DataBlock(3,2.00 KB,0.195312%) FilterMetaBlock(5,1.00 MB,100%)\n', 'snapshot': {'capacity': 1048576, 'counts': [3, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 'last_value': 1500000000, 'name': 'test@0x1234#56', 'no_progress': 2, 'occupancy': 3, 'prev_value': 1000000000, 'sequence': 5, 'table_size': 7, 'usage': 524288, 'values': [2048, 0, 1048576, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}}}, 'name_table': {'address': '0x6503dc0', 'entries': [{'index': 0, 'literal': '0x443813', 'name': 'DataBlock'}, {'index': 1, 'literal': '0x444690', 'name': 'FilterBlock'}, {'index': 2, 'literal': '0x44d04b', 'name': 'FilterMetaBlock'}, {'index': 3, 'literal': '0x44dede', 'name': 'DeprecatedFilterBlock'}, {'index': 4, 'literal': '0x441a5a', 'name': 'IndexBlock'}, {'index': 5, 'literal': '0x430f60', 'name': 'OtherBlock'}, {'index': 6, 'literal': '0x44532e', 'name': 'WriteBuffer'}, {'index': 7, 'literal': '0x95b240', 'name': 'CompressionDictionaryBuildingBuffer'}, {'index': 8, 'literal': '0x43a503', 'name': 'FilterConstruction'}, {'index': 9, 'literal': '0x433fe7', 'name': 'BlockBasedTableReader'}, {'index': 10, 'literal': '0x4393e5', 'name': 'FileMetadata'}, {'index': 11, 'literal': '0x44a2c1', 'name': 'BlobValue'}, {'index': 12, 'literal': '0x43a516', 'name': 'BlobCache'}, {'index': 13, 'literal': '0x433ffd', 'name': 'Misc'}], 'entry_bytes': 32, 'guard': '0x64efa20', 'initializer': {'address': '0x5f007f0', 'destructor': '0x5effea0', 'fde': '0x5f007f0..0x5f00b7e', 'method': 'calls the std::string-from-const-char* helper 0x5effdd0 once per entry with (rdi = table + i*0x20, rsi = literal), then registers __cxa_atexit(destructor 0x5effea0, table, guard 0x64efa20); the table itself lives in .bss, so its contents exist only through this initializer, not in the file', 'string_init': {'address': '0x5effdd0', 'fde': '0x5effdd0..0x5effea0'}}, 'sibling_table': {'address': '0x6503c00', 'consumer': 'not pinned; the sibling consumer 0x5ef8360 (FDE 0x5ef8360..0x5ef94ee, one direct call at 0x5ef96db) is the unexamined candidate', 'entries': [{'index': 0, 'literal': '0x43c5e5', 'name': 'data-block'}, {'index': 1, 'literal': '0x442951', 'name': 'filter-block'}, {'index': 2, 'literal': '0x434002', 'name': 'filter-meta-block'}, {'index': 3, 'literal': '0x44295e', 'name': 'deprecated-filter-block'}, {'index': 4, 'literal': '0x43619d', 'name': 'index-block'}, {'index': 5, 'literal': '0x448717', 'name': 'other-block'}, {'index': 6, 'literal': '0x43a520', 'name': 'write-buffer'}, {'index': 7, 'literal': '0x960780', 'name': 'compression-dictionary-building-buffer'}, {'index': 8, 'literal': '0x438334', 'name': 'filter-construction'}, {'index': 9, 'literal': '0x44a2cb', 'name': 'block-based-table-reader'}, {'index': 10, 'literal': '0x430f6b', 'name': 'file-metadata'}, {'index': 11, 'literal': '0x43d68e', 'name': 'blob-value'}, {'index': 12, 'literal': '0x44381d', 'name': 'blob-cache'}, {'index': 13, 'literal': '0x44c271', 'name': 'misc'}], 'note': 'initialized by the same 0x5f007f0 function, immediately after our table (entries at 0x6503c00 + i*0x20)'}}, 'not_claimed': ['what the owner, the subobject, or the snapshot fields denote beyond the pinned offsets', 'what the slot +0x98 handler computes (its return is treated here only as a counter/timestamp value)', 'what the slot +0x70/+0x78/+0x80/+0x88 producers compute (their results are used only as the printed capacity/usage/table_size/occupancy)', 'the exact throw-site mapping of the five landing pads (they jump into the shared cleanup fragment 0x5eefd4a..0x5eefd9a; the exception table was not decoded)', 'the bodies of the two callers beyond the pinned call-site windows', 'the sibling consumer 0x5ef8360, the sibling formatter 0x5eedda0, and the helper 0x5eebd00', 'the role-to-index function 0x5f00570..0x5f006ac immediately before the initializer cleanup (jump-table entries for indices 1..12, unexamined)', "behaviour on a null chain link, a chain shorter than the walk needs, or a snapshot whose capacity is zero with a nonzero value (the model prints inf; the binary's stream would print inf the same way, but no binary run confirms it)", 'a runtime write to any relocated global after load (only the relocated values are pinned)'], 'routine': {'address': '0x5eefda0', 'arguments': ['out std::string* in rdi (a caller-stack string; the twin caller passes rsp, the big dump caller passes rsp+0x110)', 'snapshot record* in rsi (the published snapshot copy: twin caller rsp+0x20, big dump caller rsp+0x2b0)', 'chain link* in rdx (twin caller *(owner+0x780), big dump caller *(r12+0x780))'], 'fde': '0x5eefda0..0x5ef0360', 'internal_calls': 44, 'internal_indirect_calls': 3, 'internal_tail_jumps': 0, 'landing_pads': [{'pad': '0x5ef0324', 'target': '0x5eefd4a'}, {'pad': '0x5ef0330', 'target': '0x5eefd7e'}, {'pad': '0x5ef033c', 'target': '0x5eefd5b'}, {'pad': '0x5ef0348', 'target': '0x5eefd53'}, {'pad': '0x5ef0354', 'target': '0x5eefd89'}], 'returns': 'nothing (void); *out is assigned the built text', 'size_bytes': 1472}, 'snapshot': {'base_note': '312-byte published snapshot; the consumer reads the copy its caller made from the published base (owner-subobject +0x28, per open PR #3049)', 'fields': {'+0x00': 'capacity u64, slot +0x70 chain result, human-size formatted', '+0x08': 'usage u64, slot +0x78 chain result, human-size formatted', '+0x10': 'table_size u64, slot +0x88 result (0 when the slot is the identity 0x5d3ef80)', '+0x120': 'sequence u32, incremented on every fill (printed as collections)', '+0x124': 'no-progress counter u32, bumped when the progress check fails (printed as last_copies)', '+0x128': 'prev_value u64, the FIRST slot +0x98 return at fill time', '+0x130': 'last_value u64, the SECOND slot +0x98 return (last produced value)', '+0x18': 'occupancy u64, slot +0x80 result (-1 when the slot is the identity 0x5d3ef70); printed as an unsigned decimal, so -1 prints as 18446744073709551615', '+0x20': 'std::string name@0x<ptr>#<pid>, built by the filler 0x5eef380', '+0x40..+0xb0': 'values, 14 x u64, one per entry slot', '+0xb0..+0x120': 'counts, 14 x u64, one per entry slot; a zero count skips the line'}, 'size_bytes': 312}, 'tail': {'rule': "after the entry loop the consumer inserts one '\\n', then assigns the ostringstream content to *out (an _M_replace when the stream holds bytes, an _M_assign when it is empty); the destructor epilogue then disposes the stream and checks the canary"}, 'task': 'RE-001'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

def main():
    _exact_packet_check()
    data = BIN.read_bytes()
    loads = load_segments(data)

    # 1. artifact digest
    prov = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    want = next(f["sha256"] for f in prov["files"]
                if f["path"] == "artifacts/node/115/hl-node")
    check("artifact digest", sha256_file(BIN) == want, want[:12])

    # 2. manifest
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        manifest[name.strip()] = digest
    bad = [n for n, d in manifest.items()
           if sha256_file(PACKET / n) != d]
    extra = sorted(p.name for p in PACKET.iterdir()
                   if p.is_file() and p.name not in manifest
                   and p.name != "MANIFEST.sha256")
    check("manifest", not bad and not extra,
          "bad=%s extra=%s" % (bad, extra))

    # 3. excerpt regeneration
    regen_bad = []
    for name, (start, stop) in export_mod.EXCERPTS.items():
        out = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            cwd=str(ROOT), check=True, capture_output=True, text=True).stdout
        if (PACKET / name).read_text() != out:
            regen_bad.append(name)
    walker = subprocess.run(
        ["objdump", "-d", "--start-address=0x5d4d490",
         "--stop-address=0x5d4d552", "work/hl-node-115.bin"],
        cwd=str(ROOT), check=True, capture_output=True, text=True).stdout
    if (PACKET / "walker.txt").read_text() != walker:
        regen_bad.append("walker.txt")
    check("excerpt regeneration", not regen_bad, str(regen_bad))

    # 4. excerpt bytes vs raw binary
    n_lines = n_bad = 0
    for path in sorted(PACKET.glob("*.txt")):
        if path.name in ("frames.txt", "callers.tsv", "relocations.txt"):
            continue
        for line in path.read_text().splitlines():
            m = INSTR_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            n_lines += 1
            off = vaddr_to_offset(loads, addr, len(raw))
            if off is None or data[off:off + len(raw)] != raw:
                n_bad += 1
                if n_bad <= 5:
                    print("  byte mismatch %s:%#x" % (path.name, addr))
    check("excerpt bytes vs binary", n_bad == 0,
          "%d lines, %d bad" % (n_lines, n_bad))

    # 5. FDE lines
    frames_out = subprocess.run(
        ["readelf", "--debug-dump=frames-interp", str(BIN)],
        check=True, capture_output=True, text=True).stdout
    missing = [ln for ln in (PACKET / "frames.txt").read_text().splitlines()
               if ln.strip() and ln not in frames_out]
    check("FDE lines", not missing, str(missing))

    # 6. census reproduction
    calls = census_mod.scan_calls(data, census_mod.load_segments()[1],
                                  census_mod.fde_ranges())
    stored = census_mod.scan_stored_qwords(data, loads)
    rels = census_mod.scan_relative_relocations()
    tsv_lines = ["target\tkind\tsite"]
    for _name, target in census_mod.TARGETS.items():
        for kind in ("call", "jmp"):
            for site in calls[target][kind]:
                tsv_lines.append("0x%x\t%s\t0x%x" % (target, kind, site))
    rel_lines = []
    for _name, target in census_mod.TARGETS.items():
        rel_lines.append("0x%x relative_records:%s" % (
            target, (" " + " ".join("0x%x" % o for o in rels[target]))
            if rels[target] else " none"))
        rel_lines.append("0x%x stored_qwords:%s" % (
            target, (" " + " ".join(
                "0x%x%s" % (v, " (in .rela.dyn, addend field)" if r else "")
                for v, r in stored[target])) if stored[target] else " none"))
    tsv_ok = (PACKET / "callers.tsv").read_text().splitlines() == tsv_lines
    rel_ok = (PACKET / "relocations.txt").read_text().splitlines() == rel_lines
    check("census reproduction", tsv_ok and rel_ok,
          "tsv=%s rel=%s" % (tsv_ok, rel_ok))

    # 7. records + model spot check
    records = json.loads((PACKET / "records.json").read_text())
    spot = records["model_spot_checks"]["render"]
    snap = dict(spot["snapshot"])
    chain = [{"slot": model.WALKER if link["slot"] == "walker"
              else int(link["slot"], 16),
              "value": link["value"]} for link in spot["chain"]]
    rendered = model.render_snapshot(snap, chain)
    check("model spot check", rendered == spot["expected"])

    # 8. model tests
    proc = subprocess.run(
        [sys.executable, "tests/test_snapshot_consumer_efda0_115.py"],
        cwd=str(ROOT), capture_output=True, text=True)
    check("model tests", proc.returncode == 0,
          proc.stdout.strip().splitlines()[-1] if proc.stdout else proc.stderr[-200:])

    print("ALL CHECKS PASSED" if not FAILURES
          else "FAILURES: %s" % ", ".join(FAILURES))
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
