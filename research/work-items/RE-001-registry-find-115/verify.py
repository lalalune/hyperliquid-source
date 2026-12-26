#!/usr/bin/env python3
"""Packet checker for RE-001-registry-find-115 (node #115).

Run from the repository root:

    python3 research/work-items/RE-001-registry-find-115/verify.py

11 checks: (1) artifact digest, (2) MANIFEST coverage, (3) excerpt
regeneration byte-for-byte, (4) raw-byte instruction check of every
excerpt line, (5) fixed spots + three seeded random gate spots
(random.seed(20261106)), (6) FDE presence, (7) relocation presence,
(8) literal read-back, (9) census reproduction, (10) GOT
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
    "find_entry.txt": (0x609E510, 0x609F073),
    "find_norm.txt": (0x609A410, 0x609A67C),
    "parser.txt": (0x60C1190, 0x60C1887),
    "trim.txt": (0x61D11F0, 0x61D1382),
    "value_extract.txt": (0x60B97F0, 0x60B9D70),
    "map_index.txt": (0x60C0E90, 0x60C112F),
    "worker.txt": (0x6097630, 0x60984E8),
    "thunk.txt": (0x6098510, 0x60985AF),
    "matcher.txt": (0x60BB9A0, 0x60BBDEB),
    "fallback.txt": (0x609E2D0, 0x609E3E2),
    "map_find.txt": (0x609A1B0, 0x609A2E7),
    "map_erase.txt": (0x609A2F0, 0x609A3DE),
    "map_clear.txt": (0x5D5B300, 0x5D5B39B),
    "value_copy.txt": (0x60B9D70, 0x60B9DFC),
    "resolver.txt": (0x60971C0, 0x609755B),
    "serializer.txt": (0x60BA600, 0x60BB855),
    "value_assign.txt": (0x60B79E0, 0x60B7AB8),
    "status_copy.txt": (0x60B7AC0, 0x60B7B29),
    "range_assign.txt": (0x60B7CD0, 0x60B7D73),
    "fallback_delegate.txt": (0x6097150, 0x6097192),
    "delegate_impl.txt": (0x6097110, 0x609714E),
    "value_dtor.txt": (0x5E33FB0, 0x5E33FEA),
    "cstr_ctor.txt": (0x60B7D80, 0x60B7E63),
    "cstr_replace.txt": (0x60B79B0, 0x60B79DE),
    "status_builder.txt": (0x61CF670, 0x61CF767),
}

# Fixed gate spots: (address, substring expected in the line).
SPOTS = [
    (0x609E510, "endbr64"),
    (0x609A410, "endbr64"),
    (0x60C1190, "endbr64"),
    (0x6097630, "endbr64"),
    (0x60BB9A0, "endbr64"),
]

# GOT-based vtable rows: the slot column holds the absolute GOT
# address (names ending in "-GOT"); the delegate vtable base
# itself was not pinned from locally retained evidence.
GOT_VTABLES = {"delegate-GOT"}

# Census routine name -> address (for check 9).
NAME_TO_ADDR = {
    "find_entry": 0x609E510,
    "find_norm": 0x609A410,
    "parser": 0x60C1190,
    "trim": 0x61D11F0,
    "value_extract": 0x60B97F0,
    "map_find": 0x609A1B0,
    "map_erase": 0x609A2F0,
    "map_index": 0x60C0E90,
    "map_clear": 0x5D5B300,
    "status_copy": 0x60B7AC0,
    "value_assign": 0x60B79E0,
    "range_assign": 0x60B7CD0,
    "value_copy": 0x60B9D70,
    "thunk": 0x6098510,
    "worker": 0x6097630,
    "matcher": 0x60BB9A0,
    "resolver": 0x60971C0,
    "serializer": 0x60BA600,
    "fallback": 0x609E2D0,
    "fallback_delegate": 0x6097150,
    "delegate_impl": 0x6097110,
    "value_dtor": 0x5E33FB0,
    "cstr_replace": 0x60B79B0,
    "cstr_ctor": 0x60B7D80,
    "status_builder": 0x61CF670,
    "shared_release": 0x5D35070,
    "rehash": 0x5D38260,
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


EXPECTED_FRAMES_EXACT = ['0075deb8 0000000000000050 0002dc8c FDE cie=00730230 pc=000000000609e510..000000000609f073', '0075da68 0000000000000050 0002d83c FDE cie=00730230 pc=000000000609a410..000000000609a67c', '0075f588 0000000000000050 0002f35c FDE cie=00730230 pc=00000000060c1190..00000000060c1887', '00377ac8 0000000000000048 00377acc FDE cie=00000000 pc=00000000061d11f0..00000000061d1382', '0075ec5c 0000000000000050 0002ea30 FDE cie=00730230 pc=00000000060b97f0..00000000060b9d70', '0075f538 000000000000004c 0002f30c FDE cie=00730230 pc=00000000060c0e90..00000000060c112f', '0075d60c 0000000000000050 0002d3e0 FDE cie=00730230 pc=0000000006097630..00000000060984e8', '0075d684 0000000000000034 0002d458 FDE cie=00730230 pc=0000000006098510..00000000060985af', '0075ed70 0000000000000050 0002eb44 FDE cie=00730230 pc=00000000060bb9a0..00000000060bbdeb', '0075de6c 000000000000002c 0002dc40 FDE cie=00730230 pc=000000000609e2d0..000000000609e3e2', '0075da18 000000000000004c 0002d7ec FDE cie=00730230 pc=000000000609a1b0..000000000609a2e7', '0036b074 000000000000002c 0036b078 FDE cie=00000000 pc=000000000609a2f0..000000000609a3de', '0034a32c 0000000000000028 0034a330 FDE cie=00000000 pc=0000000005d5b300..0000000005d5b39b', '0036c1e0 0000000000000030 0036c1e4 FDE cie=00000000 pc=00000000060b9d70..00000000060b9dfc', '0075d598 000000000000004c 0002d36c FDE cie=00730230 pc=00000000060971c0..000000000609755b', '0075ecd4 000000000000004c 0002eaa8 FDE cie=00730230 pc=00000000060ba600..00000000060bb855', '0036bd30 0000000000000028 0036bd34 FDE cie=00000000 pc=00000000060b79e0..00000000060b7ab8', '0036bd5c 0000000000000010 0036bd60 FDE cie=00000000 pc=00000000060b7ac0..00000000060b7b29', '0036bde0 0000000000000030 0036bde4 FDE cie=00000000 pc=00000000060b7cd0..00000000060b7d73', '0036b004 0000000000000020 0036b008 FDE cie=00000000 pc=0000000006097150..0000000006097192', '0036afe0 0000000000000020 0036afe4 FDE cie=00000000 pc=0000000006097110..000000000609714e', '00352074 000000000000001c 00352078 FDE cie=00000000 pc=0000000005e33fb0..0000000005e33fea', '0036be14 0000000000000038 0036be18 FDE cie=00000000 pc=00000000060b7d80..00000000060b7e63', '0036bd08 0000000000000024 0036bd0c FDE cie=00000000 pc=00000000060b79b0..00000000060b79de', '0076cdc4 0000000000000064 0003cb98 FDE cie=00730230 pc=00000000061cf670..00000000061cf767']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RELOCATIONS_EXACT = ['0000064eceb8  000000000008 R_X86_64_RELATIVE                    5d2e770', '0000064ecf50  000000000008 R_X86_64_RELATIVE                    5d48960', '0000064ecf80  000000000008 R_X86_64_RELATIVE                    5d4d490', '0000064ed290  00f800000006 R_X86_64_GLOB_DAT 0000000000000000 __libc_single_threaded@GLIBC_2.32 + 0']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_RECORDS_EXACT = {'artifact': {'local_file': 'work/hl-node-115.bin', 'local_sha256_match': True, 'path': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'bounded_question': "How does node #115 Find a component by name: the Find entry point 0x609e510, the normalizer 0x609a410, the '=' options parser 0x60c1190, the options-map merge, and the delegate table search (worker 0x6097630, matcher 0x60bb9a0, resolver 0x60971c0) -- and what does each step pin down about that path?", 'callers_tsv_rows': 1887, 'census': {'counts': {'cstr_ctor': {'call': 53}, 'cstr_replace': {'call': 2}, 'delegate_impl': {'call': 2}, 'fallback': {'call': 21}, 'fallback_delegate': {'call': 5}, 'find_entry': {'call': 21}, 'find_norm': {'call': 3}, 'host': {'call': 1}, 'map_clear': {'call': 98}, 'map_erase': {'call': 3}, 'map_find': {'call': 2}, 'map_index': {'call': 2}, 'matcher': {'call': 16}, 'parser': {'call': 6}, 'range_assign': {'call': 12}, 'rehash': {'call': 4}, 'resolver': {'call': 8}, 'serializer': {'call': 1}, 'shared_release': {'call': 654, 'jmp': 36}, 'status_builder': {'call': 847}, 'status_copy': {'call': 8}, 'thunk': {'call': 5}, 'trim': {'call': 6}, 'value_assign': {'call': 12}, 'value_copy': {'call': 4}, 'value_dtor': {'call': 44}, 'value_extract': {'call': 9}, 'worker': {'call': 2}}, 'method': "one objdump pass over work/hl-node-115.bin; direct call/jmp targets and lea comment addresses matched against the packet's routines; enclosing FDE per site (see census.py)"}, 'cstr_ctor': {'address': '0x60b7d80', 'behaviour': "std::string construct from a C string: strlen, SSO (<= 15) or _M_create + memcpy; throws __throw_logic_error (string at 0x963298, 'basic_string: construction from null is not valid') when the C string is null", 'fde': '0x60b7d80..0x60b7e63', 'signature': 'cstr_ctor(out string, const char*)'}, 'cstr_replace': {'address': '0x60b79b0', 'behaviour': '_M_replace(dst, 0, len, cstr, strlen(cstr)): assign a C string to an existing std::string', 'fde': '0x60b79b0..0x60b79de', 'signature': 'cstr_replace(dst string, const char*)'}, 'delegate_impl': {'address': '0x6097110', 'behaviour': "calls the object's vtable slot 0x48 (rdi = out, rsi = obj); reached from fallback_delegate 0x6097150 (r8d = 0) and from 0x6099e70.. at 0x609a032", 'fde': '0x6097110..0x609714e', 'signature': 'delegate_impl(out, obj)'}, 'fallback': {'address': '0x609e2d0', 'behaviour': "out zeroed at entry; b non-null -> delegate to fallback_delegate 0x6097150 (out-temp rsp+0x20, b) and move the temp out into the real out; b null and c+0x18 == 0 -> out stays zeroed (success); b null and c+0x18 != 0 -> Status code 4, msg1 = '', msg2 = 'Cannot configure null object ' (29 chars, trailing space), rendered ': Cannot configure null object '", 'fde': '0x609e2d0..0x609e3e2', 'signature': 'fallback(out, a [unused], b, c)'}, 'fallback_delegate': {'address': '0x6097150', 'behaviour': 'calls delegate_impl 0x6097110 (out, obj) with r8d = 0', 'fde': '0x6097150..0x6097192', 'signature': 'fallback_delegate(out, obj)'}, 'find_entry': {'address': '0x609e510', 'behaviour': "out zeroed at entry. (a) name empty or equal to the global default (0x6508980) -> clear the r8 string via _M_replace(0, len, '', 0), call map-clear 0x5d5b300(map), return. (b) delegate null -> call find_norm 0x609ea72 with an empty-string fallback and return. (c) delegate non-null -> call delegate vtable slot 0x78 (returns a std::string by sret into rsp+0xd0), then find_norm(out-temp rsp+0x70, name, fallback = delegate-string, outstr = r8, ctx = map); the temp out is MOVED into the real out (0x609e5c4); if out byte0 != 0 -> return. (d) if out byte0 == 0 -> delegate-name check: slot 0x80's target vs canonical GOT 0x64eceb8 (0x5d2e770); if different, call slot 0x80(delegate, r8-string) as a predicate (false -> return); if equal, compare the r8-string against slot 0x70's string, else slot 0x90's string (strlen + memcmp); a mismatch returns directly. (e) register path on a match: deep-copy the 0x50-byte value struct into a temp at rsp+0xd0 (taking shared ownership of the +0x48 control), replace the temp's name string wholesale with ';' via _M_replace(0, len, 0x43d5c7, 1), call thunk 0x6098510 -> worker 0x6097630; if the worker out byte0 != 0 -> cleanup + return (the worker error is swallowed); if 0 -> parse the worker's accumulated string (NOT the empty string) with the parser into a fresh temp map at rsp+0x70 (header {buckets-ptr = rsp+0xa0, bucket_count = 1, first = 0, count = 0, max_load = 1.0f, next_resize = 0, single_bucket = 0}) and merge the temp map's entries into the real map insert-if-absent (existing keys are NOT overwritten; the merge loop at 0x609e8b8 walks the temp list, linear-walks (<= 20) or bucket-walks the real map, skips found keys). A parser failure on this path is also swallowed: its message is freed, the temp map is destroyed (0x5d36110), and find_entry returns the success status left by find_norm", 'census': {'callers': 21, 'note': 'includes host 0x60779af (see #3386: 21 call sites incl. the host)'}, 'fde': '0x609e510..0x609f073', 'signature': 'find_entry(out, value-struct, delegate, name-string, name-out-string, map)', 'size_bytes': 2915}, 'find_norm': {'address': '0x609a410', 'behaviour': "out zeroed; name empty or equal to the global default -> assign the fallback to the out-string, return; else find '=' (0x3d) in the name: not found -> assign the name to the out-string, return; found -> call the parser (temp-out rsp+0x10, name, ctx): move the parser out into out; if out byte0 != 0 -> assign the name to the out-string, call map-clear 0x5d5b300(ctx), clear out (zero the whole status back to success) and return -- the parser error is swallowed; if out byte0 == 0 -> 'id' path: look up key 'id' (built as an SSO string, len 2, chars 0x6469) in the map via 0x609a1b0; if found -> out-string = the node's value string, call map-erase 0x609a2f0(map, node), and if the out-string then equals the global default name -> clear it (len 0, first byte 0); if not found -> if the fallback len == 0 -> assign the name, call map-clear; else assign the fallback. Return", 'census': {'callers': ['0x609b190 in 0x609a740', '0x609e5bf and 0x609ea72 in find_entry 0x609e510'], 'direct_call_sites': 3}, 'fde': '0x609a410..0x609a67c', 'signature': 'find_norm(out, name-string, fallback-string, out-string, ctx-map)', 'size_bytes': 620}, 'literals': [{'address': '0x43d5c7', 'value': ';'}, {'address': '0x4376fd', 'value': ''}, {'address': '0x44b52b', 'value': '={};'}, {'address': '0x969140', 'value': "Mismatched key value pair, '=' expected"}, {'address': '0x44ff0e', 'value': 'Unexpected char in key'}, {'address': '0x4362e1', 'value': 'Empty key found'}, {'address': '0x95ddc0', 'value': 'Mismatched curly braces for nested options'}, {'address': '0x964410', 'value': 'Unexpected chars after nested options'}, {'address': '0x4373cf', 'value': 'Cannot serialize option: '}, {'address': '0x44a46e', 'value': 'Cannot configure null object '}, {'address': '0x445245', 'value': '='}, {'address': '0x44ecd8', 'value': '{'}, {'address': '0x432097', 'value': '}'}, {'address': '0x44371c', 'value': 'default'}], 'map_clear': {'address': '0x5d5b300', 'behaviour': 'walk the node list at map+0x10, destroy both strings per node, sized-delete each 0x50-byte node, memset the buckets array to zero, zero +0x10 and +0x18', 'census': {'direct_call_sites': 98}, 'fde': '0x5d5b300..0x5d5b39b', 'signature': 'map_clear(map)'}, 'map_erase': {'address': '0x609a2f0', 'behaviour': "bucket from the node hash (+0x48) % bucket_count, walk the chain to unlink (fixing the bucket pointer and map+0x10 first-node if needed), destroy both strings, sized-delete the 0x50-byte node, decrement the element count; returns the node's next pointer", 'census': {'callers': ['find_norm 0x609a410 at 0x609a603', '0x609bcb0.. x2'], 'direct_call_sites': 3}, 'fde': '0x609a2f0..0x609a3de', 'signature': 'map_erase(map, node) -> next node'}, 'map_find': {'address': '0x609a1b0', 'behaviour': "linear walk (<= 20 elements) comparing key len (+0x10) + memcmp; else _Hash_bytes + bucket walk comparing the stored hash (+0x48), key len, memcmp. Buckets point to the node BEFORE the bucket's first node (libstdc++ before-begin trick). Returns node* or null", 'census': {'callers': ['find_norm 0x609a410 at 0x609a5bf', '0x609bcb0.. at 0x609c43f'], 'direct_call_sites': 2}, 'fde': '0x609a1b0..0x609a2e7', 'signature': 'map_find(map, key-string, [unused]) -> node* or null'}, 'map_index': {'address': '0x60c0e90', 'behaviour': "operator[]: find by hash/key; if absent, allocate a 0x50-byte node, copy the key via 0x60b7cd0 (range assign), value starts as '' (ptr = &buf+0x38, len 0), store the hash at +0x48, link into the bucket (rehash via 0x5d38260 when _M_need_rehash says so, called at 0x60c0fe2), element count++. Insert position: after the bucket's before-begin node; empty bucket -> list head (the old first node's bucket pointer moves to the new node; the new node's own bucket pointer becomes the map+0x10 sentinel). Returns &node->value string (node+0x28)", 'census': {'callers': ['parser 0x60c1190 at 0x60c1460', '0x60c18b0.. at 0x60c1a01'], 'direct_call_sites': 2}, 'fde': '0x60c0e90..0x60c112f', 'signature': 'map_index(map, key-string) -> &node->value string'}, 'matcher': {'address': '0x60bb9a0', 'behaviour': "rsi is node+0x28 (the object pointer), so offsets are node+0x28+off: if the prefix (r8) is 0 -> out zeroed (no match); if node+0xd4 == 4 -> no match; if node+0xd8 & 0x2000 -> Status code 3, msg1 = the name, msg2 = 'Cannot serialize option: ' (25 chars, trailing space); if node+0x60 != 0 -> virtual call *0x40(node+0x28) (rdi = out, rsi = node+0x50, rdx = value, rcx = name, r8 = &temp-string holding prefix + movslq(node+0x28), r9 = &temp) which fills out directly. Kind dispatch on node+0xd0: 0x16 -> 0x60bbbf0 path; 0x15 -> resolver path (0x60bba43); any other kind -> serializer path (0x60bbb78). 0x15 path: flag checks on node+0xd8 & 0x800/0x400/0x200 -> if any set, walk the name-object link rbp = *(rbp) (0x60bbcb0) ONCE and run the body on the linked object; a null link -> out zeroed (no match). Otherwise copy the value struct via 0x60b9d70, replace the copied name with ';' (0x43d5c7), call resolver 0x60971c0(out-temp, name-object at prefix + movslq(node+0x28), value-copy, '' via 0x60b7d80), move the result into the value-out via 0x60b79e0, destroy the copy via 0x5e33fb0, return zeroed. 0x16 path (0x60bbbf0): the value-out is cleared first (0x60bbc70); the same one-link flag-chain walk, but a null link ends in the chain-exhausted handling: if the 0xb1 flag (node+0xd9) is set -> value-out = the global default name (0x6508980 via _M_assign); else if value+0x04 != 0 -> value-out cleared ('' via 0x60b79b0); else -> the default name. If no flags are set: if node+0xd8 & 0x8000 is set AND value+0x28 != 2 -> delegate-name path, gated on value+0x04 == 0 or node+0xd8 & 0x100: call the name object's vtable slot 0x78 (rdi = temp string, rsi = name object), copy the result into the value-out via 0x60b79e0, return zeroed; the same gate with value+0x04 set and 0x100 clear is no match (out zeroed, value-out stays cleared). If 0x8000 is clear or value+0x28 == 2 -> the resolver path (0x60bbcc8): copy the value, replace name with ';', if the 0xb1 flag is set clear the copy's +0x04 byte, call the resolver, then if copy+0x04 == 0 -> assign the result to the value-out; else the result must contain '=' (0x445245, find) -- found -> assign, not found -> clear the value-out via 0x60b79b0. The resolver's result never contains '=' (it is the whole name when the name has no '=', or '{' + the part before the first '=' + '}'), so with +0x04 set and the 0xb1 flag clear the 0x16 resolver path always clears. Serializer path (0x60bbb78): if value+0x04 == 0 -> call the serializer; else if node+0xd8 & 0x100 == 0 -> out zeroed (no match); else call serializer 0x60ba600(object = r8 + movslq(node+0x28 int32), kind = node+0xd0 in esi, out-string = r12 value-out): returns true -> no match (out zeroed); returns false -> Status code 4, msg1 = the name, msg2 = 'Cannot serialize option: '", 'census': {'callers': ['3 in the worker at 0x6097853/0x6097d82/0x6097fe3', '13 in other Find-like paths: 0x5e36ec0.., 0x5e37850.., 0x5e38700.., 0x5e390a0.., 0x6084950.., 0x60854b0.., 0x6086010.., 0x6098ad0.., 0x60bbe50.., 0x60bc4e0.. x2, 0x60bf5f0.., 0x60bf7c0..'], 'direct_call_sites': 16}, 'fde': '0x60bb9a0..0x60bbdeb', 'signature': 'matcher(out, node+0x28, value, name, prefix, value-out)', 'size_bytes': 1099}, 'open_unknowns': ["The sibling entry point 0x609a740..0x609b6f3 (4019 B; the third find_norm caller at 0x609b190; takes 9+ args, copies the 0x50-byte value struct, uses magic 0x692e and a '.' char, calls 0x61d1390) -- a separate entry point with different behavior, a future candidate", "The global default name at 0x6508980 (a std::string; compared by length then memcmp in find_entry and find_norm): its runtime value is set by static init, and the initializer was not located. 11 lea reference sites, all readers: 0x6077907 (host), 0x607e8e0, 0x6086c84, 0x609a45e (find_norm), 0x609e567 (find_entry), 0x60a7534, 0x60bbc99 (matcher), 0x60bf710, 0x60bf730, 0x61372c8, 0x61d2974 (an exception/landing-pad path, not an initializer). A 'default' literal sits at 0x44371c in .rodata, but no lea referencing it as this global's initializer was established. The model parameterizes DEFAULT_NAME, defaulting to 'default' as the documented assumption", "The delegate vtable base address: the delegate's vtable slots 0x70/0x78/0x80/0x90 and the node+0x28 vtable slots 0x40/0x78 need a base, which was not pinned from locally retained evidence. Only the GOT/canonical entries are pinned (GOT 0x64eceb8 -> 0x5d2e770, 0x64ecf50 -> 0x5d48960, 0x64ecf80 -> 0x5d4d490); see vtables.tsv", "The serializer 0x60ba600's per-kind serialization rules (25 jump-table cases, 0..0x18): a documented boundary of this item, not modeled internally", "The value struct's +0x48 shared_ptr control vtable base for this item's value objects (the Statistics control vptr 0x64d2f00 was pinned in #3440 for Statistics objects only)", "Which construction paths install a non-null +0x28 delegate (the value struct's delegate slot) -- the enable-byte setter and the bucket_count writer at record+0x390 remain open from earlier items"], 'options_map': {'hash': '_Hash_bytes(key, len, 0xc70f6907)', 'header': 'buckets +0x00, bucket_count +0x08, first node +0x10, element_count +0x18, rehash policy +0x20..0x30', 'linear_walk_threshold': 'element_count <= 20', 'node': 'next +0x00, std::string key +0x08, std::string value +0x28, u64 hash +0x48; 0x50 bytes', 'rehash': '0x5d38260; grow to the smallest libstdc++ prime >= element count + 1; the list is re-linked so same-bucket nodes stay contiguous', 'type': "libstdc++ unordered_map<std::string, std::string> with before-begin bucket pointers (buckets hold the node before the bucket's first node)"}, 'parser': {'address': '0x60c1190', 'behaviour': 'trim the name via 0x61d11f0; if len > 2 and it starts with \'{\' (0x7b) and ends with \'}\' (0x7d), repeatedly strip outer braces and re-trim; then loop over key=value pairs separated by \';\': find_first_of with the delimiter set at 0x44b52b = \'={};\' (4 chars); the first delimiter must be \'=\' or error Status code 4 msg2 \'Unexpected char in key\' (0x44ff0e, 22 chars); the key is trimmed, an empty key -> error code 4 \'Empty key found\' (0x4362e1, 15 chars); the value is extracted by 0x60b97f0 (separator \';\', supports {...} brace groups with depth counting); if value extraction errors -> copy that Status into out via 0x60b7ac0; else store the pair into the ctx map via 0x60c0e90 (operator[] -- insert-if-absent, value default \'\', then _M_assign(map-value, extracted-value) -- so a duplicate key in one parse is OVERWRITTEN); advance the cursor past \';\'; at end (cursor == -1 or cursor >= len) -> out zeroed (success, byte0 == 0). No delimiter found at all -> error code 4 msg2 "Mismatched key value pair, \'=\' expected" (0x969140, 39 chars). The throw path uses the format string at 0x43e542 (\'basic_string::substr...\' / \'Unable to persist options.\')', 'census': {'callers': ['find_norm 0x609a410 at 0x609a499', 'find_entry 0x609e510 at 0x609e896', '0x6099e70..', '0x60c1bb0..', '0x60c3cf0..', '0x60c46f0..'], 'direct_call_sites': 6}, 'fde': '0x60c1190..0x60c1887', 'signature': 'parser(out, name-string, ctx-map)', 'size_bytes': 1783}, 'range_assign': {'address': '0x60b7cd0', 'behaviour': 'std::string range assign (SSO <= 15 else _M_create + memcpy)', 'fde': '0x60b7cd0..0x60b7d73', 'signature': 'range_assign(dst-string, begin, end)'}, 'rehash': {'address': '0x5d38260', 'behaviour': "libstdc++ unordered_map rehash: grow to the smallest prime >= element count + 1 and re-derive every bucket's before-begin node; the list is re-linked so same-bucket nodes stay contiguous", 'census': {'direct_call_sites': 4}, 'signature': 'rehash(map)'}, 'resolver': {'address': '0x60971c0', 'behaviour': "calls the name-object's vtable slot 0x60 (returns a string by sret into rsp+0x00); if the string has no '=' (0x3d) -> move the whole string into out; else build a new string = '{' + name-up-to-'=' + '}' (literals: 0x44ecd8 is '{' (1 char, bytes 7b 00), 0x432097 is '}' (1 char, bytes 7d 00)), move it into out. The rdx/rcx/r8 args are unused. Self-contained (only PLT callees)", 'census': {'callers': ['matcher 0x60bb9a0 (0x15 and 0x16 paths)', '6 more sites'], 'direct_call_sites': 8}, 'fde': '0x60971c0..0x609755b', 'signature': 'resolver(out-string, name-object, value?, empty-string?)', 'size_bytes': 923}, 'serializer': {'address': '0x60ba600', 'behaviour': 'BOUNDARY (not modeled internally): a type-directed value serializer with a jump table at 0x978650 (25 cases, kind 0..0x18); uses basic_string::_M_construct (PLT 0x63f1000, called 14x), numeric formatting with magnitude buckets (9 / 0x63 / 0x3e7 / 0x270f / 0xf423f / 0x98967f / 0x5f5e0ff, magic 0x346dc5d63886594b), and sub-callees 0x5f06bb0, 0x60ba450, 0x61d0f30, 0x61c7e30, 0x60b79e0. Interface contract: true = serialized-OK/continue (matcher: no match), false = Status code 4 in the matcher. Its per-kind rules are an open unknown for a future item', 'census': {'direct_call_sites': 1}, 'fde': '0x60ba600..0x60bb855', 'signature': 'serializer(object, kind-tag esi 0..0x18, out-string) -> bool', 'size_bytes': 4693}, 'shared_release': {'address': '0x5d35070', 'census': {'direct_call_sites': 654, 'direct_jump_sites': 36}, 'control_block': {'counts': '0x100000001 (from .rodata 0x459b20)', 'size_bytes': 24}, 'note': "the shared_ptr control release used by the value struct's +0x48 control (via 0x5d350c0 when non-null) and by the copy path (refcount inc via the 0x64ed290 __libc_single_threaded check)", 'protocol': '0x100000001 fast path calls control slots 0x10/0x18 directly; otherwise atomic-dec, single-threaded flag at 0x64ed290 selects lock-xadd vs plain dec'}, 'status_builder': {'address': '0x61cf670', 'census': {'direct_call_sites': 847, 'note': 'the builder is the shared Status constructor used across the node'}, 'codes_used_by_this_item': {'3': 'NotSupported', '4': 'InvalidArgument'}, 'fde': '0x61cf670..0x61cf767', 'instruction_count': 75, 'layout': 'code u8 +0x00, subcode u8 +0x01, severity u8 +0x02, u16 zero +0x03, u8 zero +0x05, msg char* +0x08', 'message_rule': "msg1, or msg1 + ': ' + msg2 when msg2 is non-empty; frees the old message with delete[]", 'note': 're-shipped from #3440; full record there', 'out_struct_bytes': 16}, 'status_copy': {'address': '0x60b7ac0', 'behaviour': "Status move-assign (6 bytes + string, zeroes src, frees dst's old heap string)", 'fde': '0x60b7ac0..0x60b7b29', 'signature': 'status_copy(dst, src)'}, 'task_id': 'RE-001', 'thunk': {'address': '0x6098510', 'behaviour': "signature (out = rdi, delegate = rsi, value = rdx, empty-string = rcx): clears the empty string (len 0, buf[0] = 0), builds a fresh empty temp string, calls worker 0x6097630(out, value, delegate, &fresh-empty-string, &cleared-empty-string). So the worker's 4th arg is the prefix string (empty from the thunk) and its 5th arg is the out-string accumulator", 'census': {'callers': ['find_entry 0x609e510 at 0x609e80f', '0x609d0e0..', '0x60b9680..', '0x60b9740..', '0x60d2820..'], 'direct_call_sites': 5}, 'fde': '0x6098510..0x60985af', 'signature': 'thunk(out, delegate, value, empty-string)', 'size_bytes': 159}, 'trim': {'address': '0x61d11f0', 'behaviour': "copies the string with leading/trailing isspace() removed; empty/all-whitespace -> out = ''", 'census': {'direct_call_sites': 6}, 'fde': '0x61d11f0..0x61d1382', 'signature': 'trim(out, str, [unused])', 'size_bytes': 402}, 'value_assign': {'address': '0x60b79e0', 'behaviour': 'std::string move-assign (SSO/heap paths)', 'fde': '0x60b79e0..0x60b7ab8', 'signature': 'value_assign(dst, src)'}, 'value_copy': {'address': '0x60b9d70', 'behaviour': 'deep-copies the 0x50-byte value struct (string via 0x60b7cd0, u32 +0x28, u8 +0x2c, 16B +0x38, u64 +0x30, u64 +0x48 with refcount inc on the control)', 'census': {'direct_call_sites': 4}, 'fde': '0x60b9d70..0x60b9dfc', 'signature': 'value_copy(dst, src)', 'size_bytes': 140}, 'value_dtor': {'address': '0x5e33fb0', 'behaviour': "releases the +0x48 control via 0x5d350c0 when non-null, frees the name string's heap buffer (sized delete via _ZdlPvm when the buffer is not the SSO inline buffer)", 'census': {'direct_call_sites': 44}, 'fde': '0x5e33fb0..0x5e33fea', 'signature': 'value_dtor(value-struct)', 'size_bytes': 58}, 'value_extract': {'address': '0x60b97f0', 'behaviour': "skips leading whitespace; if the next char is '{', brace-matching scan (depth +1 on '{', -1 on '}'); unbalanced -> Status code 4 msg2 'Mismatched curly braces for nested options' (0x95ddc0, 42 chars); balanced -> value = trimmed inner content, then skip whitespace and require ';' else error code 4 'Unexpected chars after nested options' (0x964410, 37 chars) -- but if the cursor is at/past end of string after the group, *cursor is left at that position and the parse succeeds (the parser ends on cursor >= len); else find ';' from start -> value = trimmed str[start..p) (or to end if no ';', with *cursor = -1); start >= len -> value-out cleared, *cursor = -1; success -> out zeroed. Calls 0x60b79e0 (value assign) on the trimmed value", 'census': {'direct_call_sites': 9}, 'fde': '0x60b97f0..0x60b9d70', 'signature': "value_extract(out, str, sep=';', start, &cursor, value-out)", 'size_bytes': 1408}, 'value_struct': {'layout': '{u32 +0x00, u8 +0x04, std::string +0x08 (ptr/len/buf16), u32 +0x28, u8 +0x2c, u64 +0x30, 16 bytes +0x38, u64 +0x48} where +0x48 is a shared_ptr control block (use-count at +0x08, released via 0x5d35070 or vtable slots 0x10/0x18 when count is 0x100000001)', 'size_bytes': 80}, 'vtables': {'note': 'the delegate vtable base and the node+0x28 vtable base were not pinned from locally retained evidence; only the GOT/canonical entries below are pinned (see vtables.tsv). The __libc_single_threaded GLOB_DAT at 0x64ed290 is consulted by the shared-control release paths -- not a threads flag', 'rows': 3}, 'worker': {'address': '0x6097630', 'behaviour': "iterates the delegate's vector at +0x08..+0x10 of 0x30-byte elements (begin at 0x8(%rsp), end at 0x70(%rsp), +0x30 per element); per element, walks a linked list starting at *(element+0x28)+0x10 (next at +0x00); per node filters: skip if +0xd4 in {4,5} ((x-4) <= 1), skip if +0xd8 & 0x2000; if value+0x04 != 0, extra dispatch (+0xd8 & 0x100 -> copy path 0x6097bd8; +0xd0 in {0x15,0x16} -> path 0x6097ef8); otherwise the common path. Each attempt builds name = prefix-string + node name (the first append is the prefix string, which is empty from the thunk; the element's name-string pointer at element+0x20 is passed to the matcher as its r8 prefix, NOT concatenated into the name) and calls matcher 0x60bb9a0(out-temp rsp+0x80, node+0x28, value, combined-name, prefix = element+0x20, value-out rsp+0x90). There are exactly 3 matcher call sites in the worker: 0x6097853 (common first), 0x6097d82 (copy path), 0x6097fe3 (0x6097ef8 path) -- there is NO second matcher attempt per node. If the matcher out byte0 != 0 -> copy its 6-byte status + string into the real out and RETURN (first match wins). If byte0 == 0 and the value-out string (rsp+0x90; its length is at rsp+0x98) is non-empty -> append name2 = prefix + node name + '=' (0x445245) + value-out into the out-string accumulator (the worker adds NO ';' separator between pairs -- no 0x43d5c7 reference exists in the worker) and continue to the next node; the value-out string is moved into the name build, leaving it empty. If nothing matches -> out zeroed. Length guard constant 0x3fffffffffffffff used in reserve checks. The copy path (0x6097bd8) builds a full 0x50-byte value-struct copy at rsp+0x110 with +0x04 forced to 1 (refcount inc via 0x64ed290 __libc_single_threaded check) and calls the matcher at 0x6097d82 with the copy. The 0x6097ef8 path: if value+0x28 == 2 -> proceed; else if node+0xd8 & 0x8000 -> skip the node entirely (jump 0x60976fb); else build the name and call the matcher at 0x6097fe3 with the original value", 'census': {'callers': ['thunk 0x6098510 at 0x6098566', '0x60985e0.. at 0x609861f'], 'direct_call_sites': 2}, 'fde': '0x6097630..0x60984e8', 'signature': 'worker(out, value-struct, delegate, prefix-string, out-string)', 'size_bytes': 3768}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_VTABLES_EXACT = ['vtable\tslot\ttarget\trole', 'delegate-GOT\t0x64eceb8\t0x5d2e770\tcanonical delegate target compared against slot 0x80', 'delegate-GOT\t0x64ecf50\t0x5d48960\tforwarder 0x5d48960', 'delegate-GOT\t0x64ecf80\t0x5d4d490\t0x5d4d490']

def vtables_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VTABLES_EXACT else 'vtables.tsv'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if frames_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if vtables_exact_mismatch(open(_exact_dir / 'vtables.tsv').read().splitlines()):
        raise AssertionError('vtables.tsv exact mismatch')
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

    # 10. GOT rows re-derived from relocations.txt.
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
        if name in GOT_VTABLES:
            got = reloc_map.get(int(slot_hex, 16))
        else:
            fail("unknown vtable %s (only GOT rows are pinned here)" % name)
        if got != int(target_hex, 16):
            fail("vtable %s slot %s: got %#x, want %s"
                 % (name, slot_hex, got if got is not None else -1, target_hex))
    if vtable_rows != records["vtables"]["rows"]:
        fail("vtables.tsv rows: got %d, want %d"
             % (vtable_rows, records["vtables"]["rows"]))
    # Model constants match the packet.
    sys.path.insert(0, str(ROOT / "tools"))
    import registry_find_115 as model
    checks = [
        ("FIND_ENTRY", model.FIND_ENTRY, 0x609E510),
        ("FIND_NORM", model.FIND_NORM, 0x609A410),
        ("PARSER", model.PARSER, 0x60C1190),
        ("TRIM", model.TRIM, 0x61D11F0),
        ("VALUE_EXTRACT", model.VALUE_EXTRACT, 0x60B97F0),
        ("MAP_FIND", model.MAP_FIND, 0x609A1B0),
        ("MAP_ERASE", model.MAP_ERASE, 0x609A2F0),
        ("MAP_INDEX", model.MAP_INDEX, 0x60C0E90),
        ("MAP_CLEAR", model.MAP_CLEAR, 0x5D5B300),
        ("STATUS_COPY", model.STATUS_COPY, 0x60B7AC0),
        ("VALUE_ASSIGN", model.VALUE_ASSIGN, 0x60B79E0),
        ("RANGE_ASSIGN", model.RANGE_ASSIGN, 0x60B7CD0),
        ("VALUE_COPY", model.VALUE_COPY, 0x60B9D70),
        ("THUNK", model.THUNK, 0x6098510),
        ("WORKER", model.WORKER, 0x6097630),
        ("MATCHER", model.MATCHER, 0x60BB9A0),
        ("RESOLVER", model.RESOLVER, 0x60971C0),
        ("SERIALIZER", model.SERIALIZER, 0x60BA600),
        ("FALLBACK", model.FALLBACK, 0x609E2D0),
        ("FALLBACK_DELEGATE", model.FALLBACK_DELEGATE, 0x6097150),
        ("DELEGATE_IMPL", model.DELEGATE_IMPL, 0x6097110),
        ("VALUE_DTOR", model.VALUE_DTOR, 0x5E33FB0),
        ("CSTR_REPLACE", model.CSTR_REPLACE, 0x60B79B0),
        ("CSTR_CTOR", model.CSTR_CTOR, 0x60B7D80),
        ("STATUS_BUILDER", model.STATUS_BUILDER, 0x61CF670),
        ("CANONICAL_DELEGATE", model.CANONICAL_DELEGATE, 0x5D2E770),
        ("LIBC_SINGLE_THREADED", model.LIBC_SINGLE_THREADED, 0x64ED290),
        ("HASH_SEED", model.HASH_SEED, 0xC70F6907),
        ("LINEAR_WALK_LIMIT", model.LINEAR_WALK_LIMIT, 20),
        ("VALUE_SIZE", model.VALUE_SIZE, 0x50),
        ("MAP_NODE_SIZE", model.MAP_NODE_SIZE, 0x50),
        ("NOT_SUPPORTED", model.NOT_SUPPORTED, 3),
        ("INVALID_ARGUMENT", model.INVALID_ARGUMENT, 4),
    ]
    for label, got, want in checks:
        if got != want:
            fail("model %s: got %#x, want %#x" % (label, got, want))
    print("vtables OK (%d rows) + model constants OK" % vtable_rows)

    # 11. Model tests.
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "test_registry_find_115.py")],
        capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        fail("model tests failed:\n" + result.stdout + result.stderr)
    print("model tests OK: " + result.stdout.strip().splitlines()[-1])

    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
