#!/usr/bin/env python3
"""Packet checker for RE-001-registry-create-115 (node #115).

Run from the repository root:

    python3 research/work-items/RE-001-registry-create-115/verify.py

11 checks: (1) artifact digest, (2) MANIFEST coverage, (3) excerpt
regeneration byte-for-byte, (4) raw-byte instruction check of every
excerpt line, (5) fixed spots + three seeded random gate spots
(random.seed(20261106)), (6) FDE presence, (7) relocation presence,
(8) literal read-back, (9) census reproduction, (10) vtable
re-derivation from relocations.txt plus model constants, (11) model
tests. Prints ALL CHECKS PASSED on success.
"""

import hashlib
import json
import random
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BINARY = ROOT / "work" / "hl-node-115.bin"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = {
    "translator.txt": (0x6076B20, 0x6077712),
    "find_wrapper.txt": (0x6076620, 0x6076B15),
    "status_builder.txt": (0x61CF670, 0x61CF767),
    "host.txt": (0x6077820, 0x60780A0),
    "creator.txt": (0x6071BA0, 0x6071CCB),
    "stats_ctor.txt": (0x6071A00, 0x6071B60),
    "stats_dtor.txt": (0x6070EA0, 0x607103C),
    "stats_dtor_delete.txt": (0x6071040, 0x607105B),
    "manager.txt": (0x606FA50, 0x606FA7D),
    "factory_matches.txt": (0x606FB40, 0x606FB4E),
    "factory_name.txt": (0x606FB50, 0x606FB5E),
    "pattern_matches.txt": (0x61F8670, 0x61F86F2),
    "pattern_name.txt": (0x61F8120, 0x61F8129),
    "match_helper.txt": (0x61F8430, 0x61F8670),
    "submatch.txt": (0x61F8280, 0x61F842B),
}

# Fixed gate spots: (address, substring expected in the line).
SPOTS = [
    (0x6076B20, "endbr64"),
    (0x6076620, "endbr64"),
    (0x61CF670, "endbr64"),
    (0x6071BA0, "endbr64"),
    (0x6077820, "endbr64"),
]

VTABLE_BASES = {
    "StatisticsImpl": 0x64D2D88,
    "FactoryEntry<Statistics>": 0x64D2E98,
    "_Sp_counted_ptr<StatisticsImpl>": 0x64D2EC8,
    "_Sp_counted_ptr<Statistics>": 0x64D2F00,
    "PatternEntry": 0x64D8ED0,
}

# Census routine name -> address (for check 9).
NAME_TO_ADDR = {
    "translator": 0x6076B20,
    "find_wrapper": 0x6076620,
    "status_builder": 0x61CF670,
    "creator": 0x6071BA0,
    "ctor": 0x6071A00,
    "dtor": 0x6070EA0,
    "dtor_delete": 0x6071040,
    "factory_matches": 0x606FB40,
    "factory_name": 0x606FB50,
    "pattern_matches": 0x61F8670,
    "pattern_name": 0x61F8120,
    "match_helper": 0x61F8430,
    "submatch": 0x61F8280,
    "manager": 0x606FA50,
    "shared_release": 0x5D35070,
    "find_entry": 0x609E510,
    "find_norm": 0x609A410,
    "host": 0x6077820,
}

LINE_RE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t")


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def load_segments(data):
    """(vaddr, file offset, file size) for PT_LOAD segments."""
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    out = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz,
         _memsz, _align) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            out.append((p_vaddr, p_offset, p_filesz))
    return out


def va_to_off(segments, va):
    for vaddr, offset, filesz in segments:
        if vaddr <= va < vaddr + filesz:
            return va - vaddr + offset
    fail("address %#x not in a file-backed segment" % va)


EXPECTED_FRAMES_EXACT = ['00369668 0000000000000010 0036966c FDE cie=00000000 pc=000000000606fa50..000000000606fa7d', '003696e0 0000000000000010 003696e4 FDE cie=00000000 pc=000000000606fb40..000000000606fb4e', '003696f4 0000000000000010 003696f8 FDE cie=00000000 pc=000000000606fb50..000000000606fb5e', '00369974 0000000000000018 00369978 FDE cie=00000000 pc=0000000006071040..000000000607105b', '00379c30 0000000000000010 00379c34 FDE cie=00000000 pc=00000000061f8120..00000000061f8129', '00379cec 000000000000004c 00379cf0 FDE cie=00000000 pc=00000000061f8280..00000000061f842b', '00379d3c 0000000000000048 00379d40 FDE cie=00000000 pc=00000000061f8430..00000000061f8670', '00379d88 0000000000000044 00379d8c FDE cie=00000000 pc=00000000061f8670..00000000061f86f2', '0075bb90 0000000000000064 0002b964 FDE cie=00730230 pc=0000000006070ea0..000000000607103c', '0075bce8 0000000000000044 0002babc FDE cie=00730230 pc=0000000006071a00..0000000006071b60', '0075bd54 0000000000000034 0002bb28 FDE cie=00730230 pc=0000000006071ba0..0000000006071ccb', '0075bef8 0000000000000050 0002bccc FDE cie=00730230 pc=0000000006076620..0000000006076b15', '0075bf4c 0000000000000050 0002bd20 FDE cie=00730230 pc=0000000006076b20..0000000006077712', '0075bfa0 0000000000000050 0002bd74 FDE cie=00730230 pc=0000000006077820..00000000060780a0', '0076cdc4 0000000000000064 0003cb98 FDE cie=00730230 pc=00000000061cf670..00000000061cf767']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': {'local_file': 'work/hl-node-115.bin', 'local_sha256_match': True, 'path': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'bounded_question': 'How does node #115 build a Statistics object when a caller asks for one by name through a registered factory, and what does the registry find (0x6076620), the translator (0x6076b20) and the Status builder (0x61cf670) pin down about that path?', 'callers_tsv_rows': 1582, 'census': {'counts': {'creator': {'lea': 1}, 'ctor': {'call': 2}, 'dtor': {'call': 5}, 'dtor_delete': {'call': 1, 'lea': 4}, 'factory_matches': {'call': 0, 'lea': 0, 'note': 'reached only through the FactoryEntry vtable slot 0x10; no direct sites'}, 'factory_name': {'call': 0, 'lea': 0, 'note': 'reached only through the FactoryEntry vtable slot 0x18; no direct sites'}, 'find_entry': {'call': 21}, 'find_norm': {'call': 3}, 'find_wrapper': {'call': 2}, 'host': {'call': 1}, 'manager': {'lea': 1}, 'match_helper': {'call': 2}, 'pattern_matches': {'call': 0, 'lea': 0, 'note': 'reached only through the PatternEntry vtable slot 0x10; no direct sites'}, 'pattern_name': {'call': 0, 'lea': 0, 'note': 'reached only through the PatternEntry vtable slot 0x18; no direct sites'}, 'shared_release': {'call': 654, 'jmp': 36}, 'status_builder': {'call': 847}, 'submatch': {'call': 1}, 'translator': {'call': 1}}, 'method': "one objdump pass over work/hl-node-115.bin; direct call/jmp targets and lea comment addresses matched against the packet's routines; enclosing FDE per site (see census.py)"}, 'literals': [{'address': '0x456270', 'value': 'Cannot make a sh'}, {'address': '0x4465db', 'value': 'Statistics'}, {'address': '0x432138', 'value': ' from unguarded one '}, {'address': '0x433f9f', 'value': 'Cannot reset object '}], 'creator': {'address': '0x6071ba0', 'behaviour': 'allocates 0x70, calls ctor 0x6071a00 with a zeroed 16-byte second arg, installs into *slot, deletes the old occupant (dtor 0x6070ea0 + sized delete 0x70 when old vtable slot 1 == 0x6071040, else virtual deleting destructor); never writes err_string, never returns null for this factory', 'fde': '0x6071ba0..0x6071ccb', 'note': 'full record in RE-001-basic-stats-factory-115 (#3386); re-shipped excerpt byte-identical', 'signature': 'creator(functor [ignored], name [ignored], Statistics** slot, err_string* [ignored]) -> installed object pointer'}, 'factory_entry': {'layout': 'pattern ptr +0x08, functor storage +0x10..0x20 (zero), manager 0x606fa50 at +0x20, creator 0x6071ba0 at +0x28', 'size_bytes': 48, 'vptr': '0x64d2e98', 'vtable_slots': {'0x10': 'Matches forward 0x606fb40', '0x18': 'Name forward 0x606fb50'}}, 'find_wrapper': {'address': '0x6076620', 'census': {'callers': ['translator 0x6076b20 at 0x6076b64', 'recursive parent call inside find_wrapper itself at 0x60767db (the parent recursion at 0x60767d3)'], 'direct_call_sites': 2}, 'entry_layout': {'first_qword': 'points at a {pthread_mutex_t 0x28, unordered_map at +0x28} struct', 'note': 'the second vector word is not read here', 'size_bytes': 96}, 'fde': '0x6076620..0x6076b15', 'functor_clone': 'the winning functor is cloned via manager op 2 into a stack temp, then into the result', 'instruction_count': 310, 'map_layout': {'hash_walk': '_Hash_bytes(key, 10, 0xc70f6907), bucket = hash % bucket_count, chain walk comparing node hash (node+0x40), length (node+0x10), memcmp', 'header': 'buckets +0x00, bucket_count +0x08, before_begin +0x10, element_count +0x18, max_load_factor float +0x20, next_resize +0x28, single_bucket +0x30', 'linear_walk_threshold': 'element_count <= 20, comparing stored length then key bytes in 8+2 chunks', 'node': 'next +0x00, key string +0x08 (ptr/len/cap), value vector +0x28 (begin/end/cap), hash +0x40; 0x48 bytes', 'type_key': 'Statistics', 'type_key_length': 10}, 'registry_layout': {'entries_vector': '+0x00 begin, +0x08 end', 'mutex': '+0x98 (pthread_mutex_lock/unlock; lock failure throws __throw_system_error)', 'parent': '+0x60'}, 'result_layout': 'functor[16] +0x00, manager +0x10, creator +0x18', 'search': "entries walked last-to-first, each entry's mutex locked, map searched for the type key; on a match the first FactoryEntry whose pattern Matches the name wins; no match in this registry recurses into parent at +0x60; no parent zeroes the 32-byte result (manager null = not found)", 'signature': 'find_wrapper(out 32-byte result, registry, name)', 'size_bytes': 1277}, 'hash': {'buckets': {'Statistics_bucket13': 4, 'Statistics_bucket7': 3}, 'function': '_Hash_bytes (MurmurHash64A, m 0xc6a4a7935bd1e995, r 47, seed mixed as seed ^ (len * m), 8-byte chunks, little-endian tail load, finalizer h ^= h>>47; h *= m; h ^= h>>47)', 'seed': '0xc70f6907', 'vectors': {'': '0x553e93901e462a6e', 'BasicStatistics': '0x09c2c29a91e52549', 'Statistics': '0xd971f53c71278410', 'TableFactory': '0x5fc34b207b5c1b2e'}, 'verified_against': 'system libstdc++ on 21 test vectors (see tests/test_registry_create_115.py)'}, 'host': {'address': '0x6077820', 'caller': '0x60780d1 in FDE 0x60780a0..0x60781ab (one direct call site)', 'fde': '0x6077820..0x60780a0', 'flow': "pthread_once registers BasicStatistics; empty name or 'BasicStatistics' (len 15 + memcmp) -> direct create via ctor + shared_ptr control; any other name -> Find 0x609e510 (result at rsp+0x30, local empty unordered_map at rsp+0x60 as the map arg) then, when the Find result's byte 0 == 0 and the out-string length (rsp+0xa8) != 0, translator 0x6076b20 at 0x6077dff; translator result code 3 -> path 0x6077ff1; code 0 -> fallback Find variant 0x609e2d0 (FDE 0x609e2d0..0x609e3e2, NOT pinned in this packet); the translator's result bytes are copied into out", 'note': 'full record in RE-001-basic-stats-factory-115 (#3386); re-shipped excerpt byte-identical', 'own_error': "Status(3, 0, 'Cannot reset object ', name) at 0x6077ea8"}, 'manager': {'address': '0x606fa50', 'fde': '0x606fa50..0x606fa7d', 'note': 'the BasicStatistics creator lambda captures nothing, so the functor slot stays zero; the creator is invoked through the function pointer at result+0x18 and ignores the functor', 'ops': {'0': '*(rdi) = 0x64d2d28 (functor typeinfo), return 0', '1': '*(rdi) = rsi (functor pointer), return 0', '2': 'clone: no-op, return 0', '3': 'destroy: no-op, return 0'}}, 'messages': {'0x432138': ' from unguarded one  (20, trailing space)', '0x433f9f': 'Cannot reset object  (20, trailing space)', '0x4465db': 'Statistics (10)', '0x456270': "Cannot make a sh... (16 bytes) + immediate 0x2064657261687320 (' shared ') = 'Cannot make a shared ' (21 chars)", 'could_not_load': "'Could not load ' built from immediates 0x6f6e20646c756f43 ('Could no') + 0x2064616f6c20746f ('ot load ', stored at +7) = 15 chars, then 'Statistics' appended"}, 'open_unknowns': ["Find pair 0x609e510 (2915 B / 658 insns) and 0x609a410 (620 B / 154 insns) bodies, plus '=' parser 0x60c1190 (1783 B / 369 insns) and its sub-helpers 0x61d11f0/0x60b97f0/0x60c0e90 — the host's first step for non-default names; a separate, larger item", 'Fallback Find variant 0x609e2d0 (FDE 0x609e2d0..0x609e3e2), reached from the host when the translator returns code 0', 'Second word of registry vector entries (not read by the find wrapper)', 'Global string at 0x6508980 (.bss; initial bytes zero) runtime contents, set by static init and referenced by the Find pair and the host', 'Creator-failure paths that never trigger for the BasicStatistics creator (it never returns null and never writes err_string)', "The host's caller at 0x60780d1 (FDE 0x60780a0..0x60781ab) — which public entry calls the host", 'find_norm 0x609a410 callers: 0x609b190 (in FDE 0x609a740..0x609b6f3), 0x609e5bf and 0x609ea72 (both inside find_entry 0x609e510)'], 'pattern_entry': {'match_helper': {'address': '0x61f8430', 'fde': '0x61f8430..0x61f8670', 'rules': ['empty sub-patterns: stored length must equal query length and bytes must match exactly (flag NOT consulted on this path, 0x61f8580)', 'sub-patterns and prefix_len == query length: the flag gates it (0x61f8550)', 'otherwise prefix + submatch tokens (modes 2 literal, 3 integer, 4 float, other = find-then-integer)']}, 'matches': 'helper on own name, then each extra pattern', 'registered_basic_statistics': {'extra_patterns_vector': '+0x30..0x38 (empty)', 'flag': '+0x48 = 1', 'name': 'BasicStatistics', 'name_length_copy': '+0x28', 'offset': '+0x50 = 0', 'sub_patterns_vector': '+0x58..0x60 (empty)'}, 'size_bytes': 112, 'submatch': {'address': '0x61f8280', 'fde': '0x61f8280..0x61f842b'}, 'vptr': '0x64d8ed0'}, 'shared_ptr_release': {'address': '0x5d35070', 'census': {'direct_call_sites': 654, 'direct_jump_sites': 36}, 'control_block': {'counts': '0x100000001 (from .rodata 0x459b20)', 'size_bytes': 24, 'vptr': '0x64d2f00 (_Sp_counted_ptr<Statistics>)'}, 'protocol': '0x100000001 fast path calls control slots 0x10/0x18 directly; otherwise atomic-dec, single-threaded flag at 0x64ed290 selects lock-xadd vs plain dec'}, 'status_builder': {'address': '0x61cf670', 'census': {'direct_call_sites': 847, 'note': 'the builder is the shared Status constructor used across the node'}, 'codes_used_by_this_item': {'3': 'NotSupported', '4': 'InvalidArgument'}, 'fde': '0x61cf670..0x61cf767', 'instruction_count': 75, 'layout': 'code u8 +0x00, subcode u8 +0x01, severity u8 +0x02, u16 zero +0x03, u8 zero +0x05, msg char* +0x08', 'message_rule': "msg1, or msg1 + ': ' + msg2 when msg2 is non-empty; frees the old message with delete[]", 'out_struct_bytes': 16}, 'task_id': 'RE-001', 'translator': {'address': '0x6076b20', 'census': {'caller': 'host 0x6077820 at 0x6077dff', 'direct_call_sites': 1}, 'creator_call': 'creator at *result+0x18 with (result, name, &slot at rsp+0x38, &err_string at rsp+0x90)', 'exception_path': 'an exception escaping after creation destroys the created object via its deleting destructor (landing pad 0x60776ae: __cxa_begin_catch + call *0x8(%rax) + rethrow)', 'fde': '0x6076b20..0x6077712', 'find_call': '0x6076620 into a 32-byte result at rsp+0x70', 'instruction_count': 643, 'outcomes': [{'condition': 'find result manager (result+0x10) is null', 'status': {'code': 3, 'message': 'Could not load Statistics: <name>', 'severity': 0, 'subcode': 0}}, {'condition': 'creator returns null and err_string is empty', 'slot_object_disposed': True, 'status': {'code': 4, 'message': 'Could not load Statistics: <name>', 'severity': 0, 'subcode': 0}}, {'condition': 'creator returns null and err_string is non-empty', 'slot_object_disposed': True, 'status': {'code': 4, 'message': '<err_string>: <name>', 'severity': 0, 'subcode': 0}}, {'condition': 'creator returns non-null but the slot is empty', 'note': 'msg1 has a trailing space, so the rendered message has a space before the colon', 'returned_object_deleted': False, 'status': {'code': 4, 'message': 'Cannot make a shared Statistics from unguarded one : <name>', 'severity': 0, 'subcode': 0}}, {'condition': 'creator returns non-null and the slot holds the object', 'control_block': {'counts': '0x100000001', 'size_bytes': 24, 'vptr': '0x64d2f00'}, 'install_order': "new pair installed into the caller's slot first, then the caller's old control is released via 0x5d35070", 'status': {'code': 0, 'message': None, 'severity': 0, 'subcode': 0}}], 'signature': 'translator(out Status*, name string, shared_ptr<Statistics>* out_slot)', 'size_bytes': 3058}, 'vtables': {'FactoryEntry<Statistics>': {'slots': 4, 'vptr': '0x64d2e98'}, 'PatternEntry': {'slots': 4, 'vptr': '0x64d8ed0'}, 'StatisticsImpl': {'pinned_slots': ['0x0', '0x8', '0x98', '0xa0', '0xa8', '0xb0', '0xb8', '0xc0', '0xd0', '0xd8', '0xe0', '0xe8', '0xf0'], 'slot_0xc8_note': '0x5d48960 forwarder; covered by open PR #2715, not a centerpiece of this item', 'slots': 32, 'vptr': '0x64d2d88'}, '_Sp_counted_ptr<Statistics>': {'slots': 5, 'vptr': '0x64d2f00'}, '_Sp_counted_ptr<StatisticsImpl>': {'slots': 5, 'vptr': '0x64d2ec8'}, 'functor_typeinfo': '0x64d2d28', 'rows': 31}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['0000064d2d80  000000000008 R_X86_64_RELATIVE                    64d2cf8', '0000064d2d88  000000000008 R_X86_64_RELATIVE                    6070ea0', '0000064d2d90  000000000008 R_X86_64_RELATIVE                    6071040', '0000064d2d98  000000000008 R_X86_64_RELATIVE                    609d760', '0000064d2da0  000000000008 R_X86_64_RELATIVE                    609dc40', '0000064d2da8  000000000008 R_X86_64_RELATIVE                    5d32560', '0000064d2db0  000000000008 R_X86_64_RELATIVE                    6095e70', '0000064d2db8  000000000008 R_X86_64_RELATIVE                    6096790', '0000064d2dc0  000000000008 R_X86_64_RELATIVE                    5d2e090', '0000064d2dc8  000000000008 R_X86_64_RELATIVE                    60956f0', '0000064d2dd0  000000000008 R_X86_64_RELATIVE                    609d0e0', '0000064d2dd8  000000000008 R_X86_64_RELATIVE                    60986b0', '0000064d2de0  000000000008 R_X86_64_RELATIVE                    6095710', '0000064d2de8  000000000008 R_X86_64_RELATIVE                    609de80', '0000064d2df0  000000000008 R_X86_64_RELATIVE                    609d980', '0000064d2df8  000000000008 R_X86_64_RELATIVE                    606fa20', '0000064d2e00  000000000008 R_X86_64_RELATIVE                    5d32a30', '0000064d2e08  000000000008 R_X86_64_RELATIVE                    5d2e770', '0000064d2e10  000000000008 R_X86_64_RELATIVE                    606fa30', '0000064d2e18  000000000008 R_X86_64_RELATIVE                    5d2ca10', '0000064d2e20  000000000008 R_X86_64_RELATIVE                    6070490', '0000064d2e28  000000000008 R_X86_64_RELATIVE                    6070610', '0000064d2e30  000000000008 R_X86_64_RELATIVE                    6070700', '0000064d2e38  000000000008 R_X86_64_RELATIVE                    606fba0', '0000064d2e40  000000000008 R_X86_64_RELATIVE                    6070dc0', '0000064d2e48  000000000008 R_X86_64_RELATIVE                    6070c50', '0000064d2e50  000000000008 R_X86_64_RELATIVE                    5d48960', '0000064d2e58  000000000008 R_X86_64_RELATIVE                    606ffd0', '0000064d2e60  000000000008 R_X86_64_RELATIVE                    606fef0', '0000064d2e68  000000000008 R_X86_64_RELATIVE                    6070b30', '0000064d2e70  000000000008 R_X86_64_RELATIVE                    6070810', '0000064d2e78  000000000008 R_X86_64_RELATIVE                    6076030', '0000064d2e80  000000000008 R_X86_64_RELATIVE                    606fa40', '0000064d2e90  000000000008 R_X86_64_RELATIVE                    64d2d10', '0000064d2e98  000000000008 R_X86_64_RELATIVE                    606fad0', '0000064d2ea0  000000000008 R_X86_64_RELATIVE                    606fda0', '0000064d2ea8  000000000008 R_X86_64_RELATIVE                    606fb40', '0000064d2eb0  000000000008 R_X86_64_RELATIVE                    606fb50', '0000064d2ec0  000000000008 R_X86_64_RELATIVE                    64d2d48', '0000064d2ec8  000000000008 R_X86_64_RELATIVE                    606fac0', '0000064d2ed0  000000000008 R_X86_64_RELATIVE                    606fb80', '0000064d2ed8  000000000008 R_X86_64_RELATIVE                    60710b0', '0000064d2ee0  000000000008 R_X86_64_RELATIVE                    606fb90', '0000064d2ee8  000000000008 R_X86_64_RELATIVE                    606fb30', '0000064d2ef8  000000000008 R_X86_64_RELATIVE                    64d2d60', '0000064d2f00  000000000008 R_X86_64_RELATIVE                    606fab0', '0000064d2f08  000000000008 R_X86_64_RELATIVE                    606fb60', '0000064d2f10  000000000008 R_X86_64_RELATIVE                    6071060', '0000064d2f18  000000000008 R_X86_64_RELATIVE                    606fb70', '0000064d2f20  000000000008 R_X86_64_RELATIVE                    606fb20', '0000064d8ec8  000000000008 R_X86_64_RELATIVE                    64d8e90', '0000064d8ed0  000000000008 R_X86_64_RELATIVE                    5ff2030', '0000064d8ed8  000000000008 R_X86_64_RELATIVE                    5ff2150', '0000064d8ee0  000000000008 R_X86_64_RELATIVE                    61f8670', '0000064d8ee8  000000000008 R_X86_64_RELATIVE                    61f8120']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    if frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch((PACKET / 'relocations.txt').read_text().splitlines()):
        fail('relocations.txt exact mismatch')

    data = BINARY.read_bytes()
    segments = load_segments(data)
    records = json.loads((PACKET / "records.json").read_text())

    # 1. Target digest.
    artifacts = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    digest = None
    for entry in artifacts["files"]:
        if entry["path"] == "artifacts/node/115/hl-node":
            digest = entry["sha256"]
    if digest != TARGET_SHA256:
        fail("provenance digest mismatch: %r" % digest)
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        fail("binary digest mismatch")
    print("digest OK")

    # 2. Manifest (recursive: every file under the packet).
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        digest_hex, name = line.split(None, 1)
        manifest[name.strip()] = digest_hex
    packet_files = sorted(
        str(p.relative_to(PACKET))
        for p in PACKET.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256")
    if sorted(manifest) != packet_files:
        fail("manifest file list mismatch: %s vs %s"
             % (sorted(manifest), packet_files))
    for name, digest_hex in manifest.items():
        actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if actual != digest_hex:
            fail("manifest hash mismatch for %s" % name)
    print("manifest OK (%d files)" % len(manifest))

    # 3 + 4. Excerpt regeneration and raw bytes.
    all_lines = []  # (address, bytes, text) for the random gate spots
    for name, (start, stop) in sorted(WINDOWS.items()):
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        stored = (PACKET / "excerpts" / name).read_text()
        if text != stored:
            fail("excerpt %s differs from a fresh objdump run" % name)
        for line in stored.splitlines():
            match = LINE_RE.match(line)
            if not match:
                continue
            addr = int(match.group(1), 16)
            raw = bytes(int(b, 16) for b in match.group(2).split())
            off = va_to_off(segments, addr)
            if data[off:off + len(raw)] != raw:
                fail("excerpt %s line %#x bytes mismatch" % (name, addr))
            all_lines.append((addr, raw, line))
    print("excerpts OK (%d windows, %d instruction lines byte-checked)"
          % (len(WINDOWS), len(all_lines)))

    # 5. Fixed spots + three seeded random gate spots.
    by_addr = {addr: line for addr, _raw, line in all_lines}
    for addr, mnemonic in SPOTS:
        if addr not in by_addr or mnemonic not in by_addr[addr]:
            fail("spot %#x (%s) not found" % (addr, mnemonic))
    rng = random.Random(20261106)
    chosen = rng.sample(all_lines, 3)
    for addr, raw, line in chosen:
        off = va_to_off(segments, addr)
        if data[off:off + len(raw)] != raw:
            fail("random gate spot %#x bytes mismatch" % addr)
    print("spots OK (%d fixed + 3 random: %s)"
          % (len(SPOTS),
             ", ".join("%#x" % addr for addr, _r, _l in chosen)))

    # 6. Frames.
    frames_text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line.strip() and line.strip() not in frames_text:
            fail("frames.txt line missing from fresh readelf: %s" % line)
    print("frames OK")

    # 7. Relocations.
    reloc_text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        if line.strip() and line.strip() not in reloc_text:
            fail("relocations.txt line missing from fresh readelf: %s" % line)
    print("relocations OK")

    # 8. Literals (prefix match at the recorded address).
    for literal in records["literals"]:
        addr = int(literal["address"], 16)
        want = literal["value"].encode()
        off = va_to_off(segments, addr)
        if data[off:off + len(want)] != want:
            fail("literal at %s mismatch" % literal["address"])
    print("literals OK (%d)" % len(records["literals"]))

    # 9. Census reproduction.
    before = (PACKET / "callers.tsv").read_bytes()
    subprocess.run([sys.executable, str(PACKET / "census.py")],
                   capture_output=True, text=True, check=True, cwd=ROOT)
    after = (PACKET / "callers.tsv").read_bytes()
    if before != after:
        fail("census.py did not reproduce callers.tsv")
    rows = {}
    data_rows = 0
    for line in after.decode().splitlines()[1:]:
        if not line.strip():
            continue
        data_rows += 1
        site, target, _caller, kind = line.split("\t")
        rows.setdefault(target, {"call": 0, "jmp": 0, "lea": 0})
        rows[target][kind] += 1
    if data_rows != records["callers_tsv_rows"]:
        fail("callers.tsv rows: got %d, want %d"
             % (data_rows, records["callers_tsv_rows"]))
    for name, entry in records["census"]["counts"].items():
        target_hex = "%#x" % NAME_TO_ADDR[name]
        got = rows.get(target_hex, {"call": 0, "jmp": 0, "lea": 0})
        for kind in ("call", "jmp", "lea"):
            want = entry.get(kind)
            if want is None:
                continue
            if got[kind] != want:
                fail("census %s %s: got %d, want %d"
                     % (name, kind, got[kind], want))
    print("census OK (%d rows)" % data_rows)

    # 10. Vtable slots re-derived from relocations.txt.
    reloc_map = {}
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        match = re.match(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)", line)
        if match:
            reloc_map[int(match.group(1), 16)] = int(match.group(2), 16)
    vtable_rows = 0
    for line in (PACKET / "vtables.tsv").read_text().splitlines()[1:]:
        if not line.strip():
            continue
        vtable_rows += 1
        name, slot_hex, target_hex, _role = line.split("\t")
        base = VTABLE_BASES[name]
        got = reloc_map.get(base + int(slot_hex, 16))
        if got != int(target_hex, 16):
            fail("vtable %s slot %s: got %#x, want %s"
                 % (name, slot_hex, got if got is not None else -1, target_hex))
    if vtable_rows != records["vtables"]["rows"]:
        fail("vtables.tsv rows: got %d, want %d"
             % (vtable_rows, records["vtables"]["rows"]))
    # Model constants match the packet.
    sys.path.insert(0, str(ROOT / "tools"))
    import registry_create_115 as model
    checks = [
        ("STATISTICS_IMPL_VPTR", model.STATISTICS_IMPL_VPTR, 0x64D2D88),
        ("COUNTED_STATS_VPTR", model.COUNTED_STATS_VPTR, 0x64D2F00),
        ("COUNTED_IMPL_VPTR", model.COUNTED_IMPL_VPTR, 0x64D2EC8),
        ("FACTORY_ENTRY_VPTR", model.FACTORY_ENTRY_VPTR, 0x64D2E98),
        ("PATTERN_ENTRY_VPTR", model.PATTERN_ENTRY_VPTR, 0x64D8ED0),
        ("FUNCTOR_TYPEINFO", model.FUNCTOR_TYPEINFO, 0x64D2D28),
        ("MANAGER", model.MANAGER, 0x606FA50),
        ("CREATOR", model.CREATOR, 0x6071BA0),
        ("HOST", model.HOST, 0x6077820),
        ("TRANSLATOR", model.TRANSLATOR, 0x6076B20),
        ("FIND_WRAPPER", model.FIND_WRAPPER, 0x6076620),
        ("STATUS_BUILDER", model.STATUS_BUILDER, 0x61CF670),
        ("TYPE_KEY_HASH", model.TYPE_KEY_HASH, 0xD971F53C71278410),
        ("HASH_SEED", model.HASH_SEED, 0xC70F6907),
    ]
    for label, got, want in checks:
        if got != want:
            fail("model %s: got %#x, want %#x" % (label, got, want))
    print("vtables OK (%d rows) + model constants OK" % vtable_rows)

    # 11. Model tests.
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "test_registry_create_115.py")],
        capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        fail("model tests failed:\n" + result.stdout + result.stderr)
    print("model tests OK: " + result.stdout.strip().splitlines()[-1])

    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
