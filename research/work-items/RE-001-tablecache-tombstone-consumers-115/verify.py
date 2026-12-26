"""Verify the RE-001-tablecache-tombstone-consumers-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-tablecache-tombstone-consumers-115/verify.py

Checks (all against the node #115 binary, never against the PR):
  1. Binary digest matches provenance/artifacts.json.
  2. MANIFEST.sha256 entries match the files on disk.
  3. Every excerpt regenerates byte-for-byte from a fresh objdump run
     (including the re-shipped max_covering_seqnum.txt from #3900).
  4. Three seeded-random gate spots verify byte-for-byte against a
     fresh objdump run AND against the raw binary bytes.
  5. Every FDE in frames.txt exists in the binary's unwind tables.
  6. The census reproduces: re-run census.py and require the caller
     counts in records.json to match the fresh callers.tsv.
  7. RELATIVE relocations: the GOT slots resolve to the recorded
     targets, the vtable typeinfo pointers resolve, and the typeinfo
     name strings read from the binary match.
  8. The model tests pass (448 checks).
"""

import hashlib
import json
import random
import re
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)

WINDOWS = {
    "update_seqnums.txt": (0x5F3D4F0, 0x5F3D64A),
    "tablecache_get.txt": (0x5F40070, 0x5F40A8D),
    "get_cleanup.txt": (0x5F4000E, 0x5F40070),
    "null_stub.txt": (0x5EBA930, 0x5EBA937),
    "iterator_gate.txt": (0x5F0B050, 0x5F0B073),
    "get_tail_marker.txt": (0x616FB90, 0x616FBAE),
    "max_covering_seqnum.txt": (0x5F32900, 0x5F32A0A),
}

# (GOT/vtable slot address, expected RELATIVE addend)
RELATIVE_CHECKS = [
    (0x64ED6E8, 0x5EBA930),
    (0x64D5EA8, 0x5EBA930),
    (0x64D6768, 0x5EBA930),
    (0x64ECD48, 0x5D42220),
    (0x64ECD18, 0x5D3F090),
    (0x64ECE10, 0x5D420A0),
    (0x64C8DB8, 0x5D42220),
    (0x64C8EB8, 0x5D42220),
    (0x64C8DD8, 0x5D3F090),
    (0x64C8ED8, 0x5D3F090),
    (0x64C8DE0, 0x5D420A0),
    (0x64C9E40, 0x5D420A0),
    (0x64D5E88, 0x64D5E50),
    (0x64D6748, 0x64D6710),
    (0x64C8D98, 0x64C8D50),
    (0x64C8E98, 0x64C8D68),
    (0x64C9DF8, 0x64C9DA8),
]

# (typeinfo address, expected name string)
TYPEINFO_NAMES = [
    (0x64D5E50, "N7rocksdb17CuckooTableReaderE"),
    (0x64D6710, "N7rocksdb16PlainTableReaderE"),
    (0x64C8D50, "N7rocksdb12CacheWrapperE"),
    (0x64C8D68, "N7rocksdb25CacheWithSecondaryAdapterE"),
    (0x64C9DA8, "N7rocksdb12ChargedCacheE"),
]

FAILURES = []


def fail(msg):
    FAILURES.append(msg)
    print("FAIL: %s" % msg)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def objdump(start, stop, raw=False):
    cmd = ["objdump", "-d", "--start-address=%#x" % start,
           "--stop-address=%#x" % stop]
    if raw:
        cmd.append("--show-raw-insn")
    # The relative path matters: objdump prints it in the header line,
    # so regeneration must use the same relative path as
    # export_excerpts.py for byte-equality.
    cmd.append("work/hl-node-115.bin")
    return subprocess.run(cmd, capture_output=True, text=True,
                          check=True, cwd=ROOT).stdout


def section_map():
    out = subprocess.run(["readelf", "-S", str(BINARY)],
                         capture_output=True, text=True,
                         check=True).stdout
    secs = []
    for m in re.finditer(
            r"\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)",
            out):
        secs.append((m.group(1), int(m.group(2), 16),
                     int(m.group(3), 16), int(m.group(4), 16)))
    return secs


def va2off(va, secs):
    for _, addr, off, size in secs:
        if addr <= va < addr + size:
            return off + (va - addr)
    return None


EXPECTED_FRAMES_EXACT = ['0x5eba930..0x5eba937', '0x5f0b050..0x5f0b073', '0x5f32900..0x5f32a0a', '0x5f3d4f0..0x5f3d64a', '0x5f4000e..0x5f40070', '0x5f40070..0x5f40a8d', '0x616fb90..0x616fbae']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'task_id': 'RE-001', 'bounded_question': 'How does TableCache consult the fragmented range tombstones when serving a Get and when refreshing cached seqnums?', 'target': {'artifact': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'node': 115}, 'hosts': {'update_range_tombstone_seqnums': {'address': '0x5f3d4f0', 'fde': '0x5f3d4f0..0x5f3d64a', 'size_bytes': 346, 'role': 'For each level in [struct+0x08, struct+0x10) whose bit is CLEAR in the combined mask (struct+0x18 | struct+0x20 | base+0xf08), raise the cached max covering seqnum and refresh the covering-key string.', 'callers': [{'site': '0x5f44279', 'kind': 'call', 'containing_fde': '0x5f42f80..0x5f44309'}], 'iterator_build': {'site': '0x5f3d516', 'slot': '0x18', 'receiver': 'arg3 (rdx)', 'arg': 'arg2 (rsi)', 'canonical_guard': {'site': '0x5f3d4fb', 'got_slot': '0x64ed6e8', 'canonical': '0x5eba930', 'on_canonical': 'return immediately, no update'}, 'null_iterator': {'site': '0x5f3d51e', 'on_null': 'return immediately, no update'}}, 'level_loop': {'start': 'struct+0x08', 'end': 'struct+0x10', 'base': 'struct+0x00', 'mask_words': ['struct+0x18', 'struct+0x20', 'base+0xf08'], 'skip_rule': 'bit SET in the combined mask -> skip', 'per_level_table': 'base + level*8 + 0xe00', 'subobject': 'per-level-record + 0x98', 'key_slice': 'per-level-record + 0x10'}, 'iterator_release': {'site': '0x5f3d620', 'slot': '0x8', 'kind': 'tail_jump'}}, 'tablecache_get': {'address': '0x5f40070', 'fde': '0x5f40070..0x5f40a8d', 'size_bytes': 2589, 'role': 'Point lookup: consult the range tombstones first (when gated in), then perform the table Get via vtable slot 0x58. This packet pins the tombstone consultation; the value lookup itself is cited by contract.', 'callers': [{'site': '0x5f738e8', 'kind': 'call', 'containing_fde': '0x5f733c0..0x5f743d9'}], 'gate_order': [{'step': 1, 'site': '0x5f40176', 'check': 'cached max slot *(r13+0x1b0) is null', 'on_true': 'skip to the table Get (0x5f40199)'}, {'step': 2, 'site': '0x5f4018f', 'check': 'byte at arg3+0x35 is nonzero', 'on_true': 'skip to the table Get (0x5f40199)'}, {'step': 3, 'site': '0x5f40504', 'check': 'slot 0x18 equals the GOT 0x64ed6e8 canonical (0x5eba930)', 'on_true': 'skip to the table Get (0x5f40199)'}, {'step': 4, 'site': '0x5f40527', 'check': 'slot-0x18 build returns null', 'on_true': 'skip to the status check (0x5f405c2)'}, {'step': 5, 'site': '0x5f4055e', 'check': 'MaxCoveringTombstoneSeqnum runs; raise-and-refresh when greater', 'on_true': 'release iterator via slot 0x8, then the table Get (0x5f40199)'}], 'user_key_slice': {'note': 'built on the stack from the internal key: ptr = *(rcx), len = *(rcx+8) - 8 (the 8-byte seqnum/type trailer is stripped)', 'site': '0x5f4053e'}, 'iterator_build': {'site': '0x5f4051b', 'slot': '0x18', 'receiver': '*(arg5) (r14)', 'arg': 'arg3 (rdx)'}, 'iterator_release': {'site': '0x5f405bf', 'slot': '0x8', 'kind': 'call (returns to 0x5f405c2)'}, 'table_get': {'site': '0x5f401db', 'slot': '0x58', 'role': "the table reader's Get (cited by contract)"}, 'get_fallback_null_reader': {'site': '0x5f40636', 'target': '0x5f3f6c0', 'role': 'Get helper used when the reader is null (cited by contract)'}, 'get_tail_marker': {'site': '0x5f407bc', 'target': '0x616fb90', 'role': 'writes +0x108 = 1 and clears the byte at *(+0x1a0) when the status code is 7 and *(rcx+0x28) == 1 (cited by contract)'}, 'not_ready_path': {'sites': ['0x5f4082a', '0x5f40847'], 'targets': ['0x5f3cd50', '0x5f3d0d0'], 'role': 'lookup helpers used when the file is not yet opened (cited by contract)'}}, 'get_cleanup_fragment': {'address': '0x5f4000e', 'fde': '0x5f4000e..0x5f40070', 'size_bytes': 98, 'role': 'Exception-cleanup fragment FDE for Get: the landing pads at 0x5f40a69/0x5f40a75/0x5f40a81 jump here (0x5f40027/0x5f4000e/0x5f4001b).'}}, 'shared_update': {'cached_max_slot': '+0x1b0 (a u64* cell on the subobject)', 'covering_key_string': '+0x190 (a std::string* on the subobject)', 'has_covering_key_flag': '+0x198 (byte, set to 1 on a raise)', 'rule': "Let m = MaxCoveringTombstoneSeqnum(iterator, key). If m <= *cached_max, change nothing. Else store m into *cached_max; when the +0x190 string slot is non-null, replace the string with the key-array Slice at the returned seqnum's index; set +0x198 = 1.", 'fragment_index_arithmetic': 'index = (seq_ptr - seq_base) >> 3; entry = the 16-byte Slice at key_base + index * 16. In the binary: (rax - *(rdx+0x18)) >> 3 << 4 + *(rdx+0x30), where rdx = iterator+0x68 (the list) and rax = iterator+0x90 (the seq pointer).'}, 'null_stub': {'address': '0x5eba930', 'fde': '0x5eba930..0x5eba937', 'size_bytes': 7, 'body': 'endbr64; xor %eax,%eax; ret', 'meaning': 'the null-returning default for the slot-0x18 iterator build: a reader with this slot has no range tombstones to consult', 'got_slot_compared': '0x64ed6e8', 'relative_slots_with_same_addend': ['0x64d5ea8', '0x64d6768', '0x64ed6e8'], 'vtable_installers': [{'vtable': '0x64d5e90', 'typeinfo': 'N7rocksdb17CuckooTableReaderE', 'slot_0x00': '0x615b1b0', 'slot_0x18': '0x5eba930'}, {'vtable': '0x64d6750', 'typeinfo': 'N7rocksdb16PlainTableReaderE', 'slot_0x00': '0x61a3cc0', 'slot_0x18': '0x5eba930'}]}, 'iterator_gate_memtable': {'address': '0x5f0b050', 'fde': '0x5f0b050..0x5f0b073', 'size_bytes': 35, 'role': "MemTable-side iterator gate (cited; #3674/#3900 ground): return null when the +0x35 byte of the second argument is nonzero, or when the MemTable's +0xa60 byte is nonzero; else tail-jump to NewRangeTombstoneIteratorInternal 0x5f0a9c0. The +0x35 test is the same offset the Get gate tests.", 'callers': [{'site': '0x5d60641', 'kind': 'call', 'containing_fde': '0x5d60580..0x5d60837'}, {'site': '0x5d983f2', 'kind': 'call', 'containing_fde': '0x5d98230..0x5d98dac'}, {'site': '0x5dcdb7b', 'kind': 'call', 'containing_fde': '0x5dcd880..0x5dcde39'}, {'site': '0x5e67433', 'kind': 'call', 'containing_fde': '0x5e666a0..0x5e68ceb'}, {'site': '0x5ed0496', 'kind': 'call', 'containing_fde': '0x5ed01f0..0x5ed2238'}, {'site': '0x5ed2962', 'kind': 'call', 'containing_fde': '0x5ed2440..0x5ed5cbb'}, {'site': '0x5edd096', 'kind': 'call', 'containing_fde': '0x5edcf00..0x5edd742'}, {'site': '0x5ede0f5', 'kind': 'call', 'containing_fde': '0x5edd7e0..0x5ede23a'}, {'site': '0x5f0d1b3', 'kind': 'call', 'containing_fde': '0x5f0d050..0x5f0d704'}, {'site': '0x5f12dcf', 'kind': 'call', 'containing_fde': '0x5f12d50..0x5f12e6b'}, {'site': '0x5f12f45', 'kind': 'call', 'containing_fde': '0x5f12eb0..0x5f1305b'}]}, 'callee_contract': {'address': '0x5f32900', 'fde': '0x5f32900..0x5f32a0a', 'source_packet': 'RE-001-fragmented-tombstone-iterator-115 (#3900)', 'contract': 'SeekToCoveringTombstone; Valid check; return 0 when invalid, when seq_ptr == fragment range end, or when the fragment start key is greater than the key; else return *(+0x90).', 'direct_callers': [{'site': '0x5f0d1e5', 'kind': 'call', 'containing_fde': '0x5f0d050..0x5f0d704'}, {'site': '0x5f0e09c', 'kind': 'call', 'containing_fde': '0x5f0d740..0x5f0e2c7'}, {'site': '0x5f3d5aa', 'kind': 'call', 'containing_fde': '0x5f3d4f0..0x5f3d64a'}, {'site': '0x5f4055e', 'kind': 'call', 'containing_fde': '0x5f40070..0x5f40a8d'}]}, 'cache_chain_canonicals': {'note': "Get's cleanup regions walk +0x38 chains comparing vtable slots 0x18/0x38/0x40 against GOT canonicals (8 levels unrolled, then a virtual call). The canonicals resolve to cache-wrapper vtable slots; the chain resolution itself is cited by contract.", 'got_slots': {'0x64ecd48': {'target': '0x5d42220', 'role': 'slot 0x18 canonical'}, '0x64ecd18': {'target': '0x5d3f090', 'role': 'slot 0x38 canonical'}, '0x64ece10': {'target': '0x5d420a0', 'role': 'slot 0x40 canonical'}}, 'vtable_owners': [{'vtable': '0x64c8da0', 'typeinfo': 'N7rocksdb12CacheWrapperE', 'slots': {'0x18': '0x5d42220', '0x38': '0x5d3f090', '0x40': '0x5d420a0'}}, {'vtable': '0x64c8ea0', 'typeinfo': 'N7rocksdb25CacheWithSecondaryAdapterE', 'slots': {'0x18': '0x5d42220', '0x38': '0x5d3f090'}}, {'vtable': '0x64c9e00', 'typeinfo': 'N7rocksdb12ChargedCacheE', 'slots': {'0x40': '0x5d420a0'}}]}, 'literals': [{'address': '0x6504690', 'role': 'guard byte for the lazy static at 0x65046a0 (the +0x38-chain object in Get)'}, {'address': '0x65046a0', 'role': 'lazy-static 0x30-byte object: slot +0x00 = 0x5f3cb30 (deleter), +0x20 = 0xd, +0x28 = self'}], 'cited_only': [{'routine': '0x5f3f6c0', 'fde': '0x5f3f6c0..0x5f4000d', 'role': 'Get helper when the reader is null; 10 call sites'}, {'routine': '0x5f3cd50', 'fde': '0x5f3cd50..0x5f3d0aa', 'role': 'not-ready lookup helper 1; 2 call sites'}, {'routine': '0x5f3d0d0', 'fde': '0x5f3d0d0..0x5f3d4de', 'role': 'not-ready lookup helper 2; 2 call sites'}, {'routine': '0x5f0a9c0', 'fde': '0x5f0a9c0..0x5f0b04c', 'role': 'NewRangeTombstoneIteratorInternal; #3674 ground'}, {'routine': '0x5f3cb30', 'fde': '0x5f3cb30..0x5f3cb69', 'role': '0x20-byte deleter for the lazy static at 0x65046a0'}, {'routine': '0x5f42f80', 'fde': '0x5f42f80..0x5f44309', 'role': 'sole caller of UpdateRangeTombstoneSeqnums (site 0x5f44279); a 5001-byte multi-level lookup; its level-range struct is filled at 0x5f4308f/0x5f4309d'}, {'routine': '0x5f733c0', 'fde': '0x5f733c0..0x5f743d9', 'role': 'sole caller of TableCache::Get (site 0x5f738e8); passes the per-file record (index*0x3c8) and the +0x1118 struct as stack arguments'}], 'unknowns': ['The C++ names of the two hosts (described by behaviour).', 'The semantic identity of the key-array Slice refreshed into +0x190 (fragment start key vs end key vs timestamp key) — carried open from #3900.', 'The exact roles of the three mask words in the refresh loop (struct+0x18, struct+0x20, base+0xf08) beyond the observed skip rule.', 'The class behind the slot-0x18 receiver in each host (the vtable is not named; only the canonical guard is pinned).', "The identity of the +0x35 flag's owner struct (the same offset is tested by the MemTable gate 0x5f0b050 and by Get; likely a ReadOptions field, not proven here).", 'The full value-lookup behaviour of TableCache::Get beyond the tombstone consultation (slot-0x58 table Get, the +0x38/+0x40 cache chain-walks, the 0x5f3f6c0 fallback and the not-ready path are cited, not modelled).', 'The landing-pad / LSDA tables of both hosts.'], 'census': {'method': 'one objdump pass over the executable LOAD segment, direct call/jump/lea census plus 8-byte qword scan and RELATIVE relocations; see census.py', 'callers_tsv_rows': 59, 'dispatch_tsv_rows': 7132, 'counts': {'0x5f32900': {'calls': 4}, '0x5f3d4f0': {'calls': 1}, '0x5f40070': {'calls': 1}, '0x5f0b050': {'calls': 11}, '0x5f0a9c0': {'calls': 1, 'jumps': 1}, '0x5eba930': {'qwords': 3, 'relative': 3}, '0x5f3f6c0': {'calls': 10}, '0x616fb90': {'calls': 7}}}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocations for the RE-001-tablecache-tombstone-consumers-115 packet', '(node #115, artifact sha256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).', '', 'All rows below are R_X86_64_RELATIVE records from `readelf -r`', 'on work/hl-node-115.bin. On-disk qwords at RELATIVE targets are 0;', 'the addends in .rela.dyn are authoritative (verify.py checks them', 'via readelf -r, not by reading the file content).', '', 'GOT slot 0x64ed6e8 -> 0x5eba930 (the null-returning slot-0x18 stub)', "  The two hosts compare the reader's vtable slot 0x18 against this", '  GOT slot: equal means "no range tombstones", skip the consultation.', '  The same stub address is the addend of two further RELATIVE', '  records, both vtable slot-0x18 entries:', '    0x64d5ea8 -> 0x5eba930  (CuckooTableReader vtable 0x64d5e90,', '                            typeinfo N7rocksdb17CuckooTableReaderE,', '                            slot 0x00 = 0x615b1b0)', '    0x64d6768 -> 0x5eba930  (PlainTableReader vtable 0x64d6750,', '                            typeinfo N7rocksdb16PlainTableReaderE,', '                            slot 0x00 = 0x61a3cc0)', '  Typeinfo pointers resolve through their own RELATIVE records:', '    0x64d5e88 -> 0x64d5e50, 0x64d5e58 -> 0x97ba20 ("N7rocksdb17CuckooTableReaderE")', '    0x64d6748 -> 0x64d6710, 0x64d6718 -> 0x97c2f0 ("N7rocksdb16PlainTableReaderE")', '', 'GOT slot 0x64ecd48 -> 0x5d42220 (cache-chain slot-0x18 canonical)', '  Also the addend of two vtable slot-0x18 RELATIVE records:', '    0x64c8db8 -> 0x5d42220  (CacheWrapper vtable 0x64c8da0,', '                            typeinfo N7rocksdb12CacheWrapperE)', '    0x64c8eb8 -> 0x5d42220  (CacheWithSecondaryAdapter vtable 0x64c8ea0,', '                            typeinfo N7rocksdb25CacheWithSecondaryAdapterE)', '', 'GOT slot 0x64ecd18 -> 0x5d3f090 (cache-chain slot-0x38 canonical)', '  Also the addend of two vtable slot-0x38 RELATIVE records:', '    0x64c8dd8 -> 0x5d3f090  (CacheWrapper vtable 0x64c8da0)', '    0x64c8ed8 -> 0x5d3f090  (CacheWithSecondaryAdapter vtable 0x64c8ea0)', '', 'GOT slot 0x64ece10 -> 0x5d420a0 (cache-chain slot-0x40 canonical)', '  Also the addend of two vtable slot-0x40 RELATIVE records:', '    0x64c8de0 -> 0x5d420a0  (CacheWrapper vtable 0x64c8da0)', '    0x64c9e40 -> 0x5d420a0  (ChargedCache vtable 0x64c9e00,', '                            typeinfo N7rocksdb12ChargedCacheE)', '  Typeinfo pointers resolve through their own RELATIVE records:', '    0x64c8d98 -> 0x64c8d50 ("N7rocksdb12CacheWrapperE")', '    0x64c8e98 -> 0x64c8d68 ("N7rocksdb25CacheWithSecondaryAdapterE")', '    0x64c9df8 -> 0x64c9da8 ("N7rocksdb12ChargedCacheE")', '', 'PLT calls used by the pinned windows (no RELATIVE records; resolved', 'through .got.plt at load time, cited by contract):', '  0x63f0d90  std::string::_M_replace (called by both hosts to refresh', '           the +0x190 covering-key string)', '  0x63f0d80  operator delete(void*, size_t) (_ZdlPvm)', '  0x63f0dc0  operator delete[](void*) (_ZdaPv)', '  0x63f0dd0  operator new(unsigned long) (_Znwm)', '  0x63f0fc0  __cxa_guard_acquire', '  0x63f0fd0  __cxa_guard_release', '  0x63f0d70  __stack_chk_fail']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_DISPATCH_SHA256 = '68963cfa53a481cf5037fb62862e9efe47c6c689d9958e2c63ee4b101955d135'

def dispatch_sha256_mismatch(digest):
    return None if digest == EXPECTED_DISPATCH_SHA256 else 'dispatch.tsv'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if frames_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    if dispatch_sha256_mismatch(hashlib.sha256(open(_exact_dir / 'dispatch.tsv', 'rb').read()).hexdigest()):
        raise AssertionError('dispatch.tsv exact mismatch')
    # 1. digest
    digest = sha256_file(BINARY)
    if digest != ARTIFACT_SHA256:
        fail("binary digest %s != provenance %s" % (digest, ARTIFACT_SHA256))
    else:
        print("digest OK: %s" % digest)

    # 2. manifest
    manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    for line in manifest:
        parts = line.split()
        if len(parts) != 2:
            fail("malformed manifest line: %r" % line)
            continue
        want, name = parts
        path = PACKET / name
        if not path.exists():
            fail("manifest file missing: %s" % name)
        elif sha256_file(path) != want:
            fail("manifest mismatch: %s" % name)
    print("manifest OK: %d entries" % len(manifest))

    # 3. excerpts regenerate byte-for-byte
    for name, (start, stop) in WINDOWS.items():
        fresh = objdump(start, stop)
        saved = (PACKET / name).read_text()
        if fresh != saved:
            fail("excerpt %s does not regenerate byte-for-byte" % name)
    print("excerpts OK: %d windows" % len(WINDOWS))

    # 4. three seeded-random gate spots, byte-for-byte vs fresh
    # objdump AND vs the raw binary bytes.
    data = BINARY.read_bytes()
    secs = section_map()
    insn_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$")
    spots = []
    for name in sorted(WINDOWS):
        raw = objdump(*WINDOWS[name], raw=True)
        for line in raw.splitlines():
            m = insn_re.match(line)
            if m:
                addr = int(m.group(1), 16)
                bytestr = m.group(2).strip()
                if bytestr:
                    spots.append((addr, bytes.fromhex(bytestr)))
    rng = random.Random(20261107)
    chosen = rng.sample(spots, 3)
    for addr, raw_bytes in chosen:
        off = va2off(addr, secs)
        if off is None:
            fail("gate spot %#x has no file offset" % addr)
            continue
        if data[off:off + len(raw_bytes)] != raw_bytes:
            fail("gate spot %#x mismatches the raw binary" % addr)
    print("gate spots OK: %s"
          % ", ".join("%#x" % a for a, _ in chosen))

    # 5. frames
    frames_out = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    have = set()
    for m in re.finditer(r"FDE.*pc=([0-9a-f]+)\.\.([0-9a-f]+)", frames_out):
        have.add((int(m.group(1), 16), int(m.group(2), 16)))
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if not line.strip():
            continue
        s, e = line.split("..")
        if (int(s, 16), int(e, 16)) not in have:
            fail("FDE %s not in unwind tables" % line)
    print("frames OK")

    # 6. census reproduction
    subprocess.run([sys.executable, str(PACKET / "census.py")],
                   capture_output=True, text=True, check=True, cwd=ROOT)
    records = json.loads((PACKET / "records.json").read_text())
    fresh_counts = {}
    with open(PACKET / "callers.tsv") as f:
        next(f)
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) == 4:
                fresh_counts.setdefault(int(parts[0], 16), []).append(parts)
    for addr_s, want in records["census"]["counts"].items():
        addr = int(addr_s, 16)
        rows = fresh_counts.get(addr, [])
        calls = sum(1 for r in rows if r[2] == "call")
        jumps = sum(1 for r in rows if r[2] == "tail_jump")
        if "calls" in want and calls != want["calls"]:
            fail("census calls for %#x: %d != %d" % (addr, calls, want["calls"]))
        if "jumps" in want and jumps != want["jumps"]:
            fail("census jumps for %#x: %d != %d" % (addr, jumps, want["jumps"]))
    print("census OK")

    # 7. relocations
    rel_out = subprocess.run(["readelf", "-r", str(BINARY)],
                             capture_output=True, text=True,
                             check=True).stdout
    relmap = {}
    for line in rel_out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "R_X86_64_RELATIVE":
            try:
                relmap[int(parts[0], 16)] = int(parts[3], 16)
            except ValueError:
                pass
    for slot, want in RELATIVE_CHECKS:
        if relmap.get(slot) != want:
            fail("RELATIVE %#x -> %#x, want %#x"
                 % (slot, relmap.get(slot, -1), want))
    for ti, want_name in TYPEINFO_NAMES:
        name_ptr = relmap.get(ti + 0x8)
        if name_ptr is None:
            fail("no RELATIVE record for typeinfo %#x name" % ti)
            continue
        off = va2off(name_ptr, secs)
        if off is None:
            fail("typeinfo %#x name has no file offset" % ti)
            continue
        end = data.find(b"\x00", off)
        got = data[off:end].decode(errors="replace")
        if got != want_name:
            fail("typeinfo %#x name %r != %r" % (ti, got, want_name))
    print("relocations OK: %d RELATIVE checks, %d typeinfo names"
          % (len(RELATIVE_CHECKS), len(TYPEINFO_NAMES)))

    # 8. literals: the lazy-static addresses must be referenced by
    # lea in the Get excerpt (they live in .bss, so no file content).
    get_text = (PACKET / "tablecache_get.txt").read_text()
    for lit in ["# 6504690", "# 65046a0"]:
        if lit not in get_text:
            fail("literal %s not referenced in tablecache_get.txt" % lit)
    print("literals OK")

    # 9. model tests
    res = subprocess.run(
        [sys.executable, "tests/test_tablecache_tombstone_consumers_115.py"],
        capture_output=True, text=True, cwd=ROOT)
    print(res.stdout.strip().splitlines()[-1] if res.stdout else "")
    if res.returncode != 0:
        fail("model tests failed:\n%s" % res.stdout)

    if FAILURES:
        print("VERIFY FAILED: %d failure(s)" % len(FAILURES))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
