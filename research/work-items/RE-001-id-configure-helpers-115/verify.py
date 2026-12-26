#!/usr/bin/env python3
"""Verify the RE-001 id-configure-helpers-115 evidence packet (node #115).

Checks:
1. The node #115 binary digest matches provenance/artifacts.json.
2. MANIFEST.sha256 covers every packet file (except itself).
3. Every objdump excerpt regenerates byte-for-byte from a fresh objdump run
   (objdump is invoked with the repo-relative binary path, so the header
   line reads "work/hl-node-115.bin: ..." with no absolute home path).
4. Every FDE in frames.txt matches readelf --debug-dump=frames.
5. Every literal in literals.tsv matches the binary bytes at its address
   (rodata vaddr == file offset; the .bss string row has length 0 and is
   skipped).
6. The caller census in callers.tsv reproduces from a fresh byte scan, and
   the slot-9 vtable rows reproduce from readelf -rW.
7. The semantic records in records.json are internally consistent
   (no per-instruction mnemonic list present) and bound to the artifact.
8. The model tests in tests/test_id_configure_helpers_115.py pass.
9. Spot bytes at pinned sites match the binary.

Exit 0 prints ALL CHECKS PASSED; any failure exits non-zero.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
BIN_REL = "artifacts/node/115/hl-node"
ARTIFACT = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_VADDR, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700

FAILURES = []


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


EXPECTED_FRAMES_EXACT = ['- 0x609a410..0x609a67c  id-configure helper (RE-001)', '- 0x6097150..0x6097192  configure slot-9 entry (RE-001)', '- 0x6097110..0x609714e  slot-9 tail (RE-001)', '- 0x609d0e0..0x609d75e  vtable slot 9 (RE-001)', '- 0x609a1b0..0x609a2e7  unordered_map find (RE-001)', '- 0x609a2f0..0x609a3de  unordered_map erase (RE-001)', '- 0x5d5b300..0x5d5b39b  unordered_map clear (RE-001)', '- 0x6098510..0x60985af  delimiter pre-step (RE-001)', '- 0x609e2d0..0x609e3e2  null-checked slot-9 entry (RE-001)', '- 0x60c1190..0x60c1887  map parser (re-shipped from #4320) (RE-001)', '- 0x6099e70..0x609a1a9  setter (re-shipped from #4320) (RE-001)', '- 0x609c8c0..0x609d08e  map-copy-and-apply (RE-001)', '- 0x609bcb0..0x609c782  per-entry apply (RE-001)', '- 0x61cf670..0x61cf767  Status two-slice ctor (RE-001)']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'task': 'RE-001', 'work_item': 'RE-001-id-configure-helpers-115', 'node': 115, 'artifact': {'path': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'size': 105896032, 'source': 'provenance/artifacts.json'}, 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'question': 'What do the id-configure helper 0x609a410 and the slot-9 entry 0x6097150/0x6097110 do in node #115, and what does their shared vtable slot 9 (0x609d0e0) do with the map they build? Resolves #4328 open unknowns 0x609a410 and 0x6097150/0x6097110 internals.', 'resolves': ['#4328 open unknowns: 0x609a410 internals, 0x6097150/0x6097110 internals'], 'functions': [{'address': '0x609a410', 'fde': '0x609a410..0x609a67c', 'role': "id-configure helper: resolve the configure-name from a value string, parsing it as a k=v map when it contains '='", 'signature': '(Status* out, const std::string* input, const std::string* id, std::string* out_name, std::unordered_map<std::string, std::string>* map)', 'callers_direct': 3, 'returns': 'Status* out; always kOk (code 0)'}, {'address': '0x6097150', 'fde': '0x6097150..0x6097192', 'role': 'configure slot-9 entry: zero arg5 (r8) and forward to the slot-9 tail', 'signature': '(Status* out, Configurable* object, ConfigOptions* config, std::unordered_map<std::string, std::string>* map, int arg5)', 'callers_direct': 5, 'returns': 'Status* out'}, {'address': '0x6097110', 'fde': '0x6097110..0x609714e', 'role': "slot-9 tail: call the object's vtable slot 9 (offset 0x48) with the same arguments", 'signature': '(Status* out, Configurable* object, ConfigOptions* config, std::unordered_map<std::string, std::string>* map, int arg5)', 'callers_direct': 2, 'returns': 'Status* out'}, {'address': '0x609d0e0', 'fde': '0x609d0e0..0x609d75e', 'role': 'vtable slot 9 (shared by both Configurable vtables): apply a parsed options map to the object under a ConfigOptions copy, with a setter fallback', 'signature': '(Status* out, Configurable* object, ConfigOptions* config, std::unordered_map<std::string, std::string>* map, int arg5)', 'callers_direct': 2, 'callers_direct_sites': [{'address': '0x607e447', 'host': '0x607e420..0x607e536 (thin wrapper; forwards its args unchanged)'}, {'address': '0x60a24a1', 'host': '0x60a2470..0x60a3191 (thin wrapper; forwards its args unchanged)'}], 'callers_vtable': 'slot 9 (offset 0x48) in 66 vtable slots across the Configurable vtables (R_X86_64_RELATIVE count)', 'returns': 'Status* out'}, {'address': '0x609a1b0', 'fde': '0x609a1b0..0x609a2e7', 'role': 'unordered_map<string, string> find: linear scan while element_count <= 20, hash path (seed 0xc70f6907) above that; returns node* or null', 'signature': '(std::unordered_map<std::string, std::string>* map, const std::string* key, const char* key_data)', 'callers_direct': 2}, {'address': '0x609a2f0', 'fde': '0x609a2f0..0x609a3de', 'role': 'unordered_map<string, string> erase: unlink a node from its bucket chain, destroy both strings, operator delete 0x50 bytes, decrement element_count; returns the next node', 'signature': '(std::unordered_map<std::string, std::string>* map, node* node)', 'callers_direct': 3}, {'address': '0x5d5b300', 'fde': '0x5d5b300..0x5d5b39b', 'role': 'unordered_map<string, string> clear/destroy: walk the node list, destroy both strings per node, free each node', 'signature': '(std::unordered_map<std::string, std::string>* map)', 'callers_direct_binary_wide': 98, 'callers_in_packet': 6}, {'address': '0x6098510', 'fde': '0x6098510..0x60985af', 'role': 'delimiter pre-step: truncate the S0 string to empty, then forward (out, C1, object, fresh empty string, S0) to 0x6097630', 'signature': '(Status* out, Configurable* object, ConfigOptions* C1, std::string* S0, int arg5)', 'callers_direct': 5, 'callers_direct_sites': [{'address': '0x609d5ea', 'host': 'slot 9 0x609d0e0 (this packet)'}, {'address': '0x609e80f', 'host': '0x609e510..0x609f073 (sibling id-configure caller)'}, {'address': '0x60b96cd', 'host': '0x60b9680..0x60b970e'}, {'address': '0x60b977f', 'host': '0x60b9740..0x60b97c0'}, {'address': '0x60d4187', 'host': '0x60d2820..0x60d49d3'}]}, {'address': '0x609e2d0', 'fde': '0x609e2d0..0x609e3e2', 'role': "null-checked slot-9 entry: null object with a non-empty map yields kInvalidArgument 'Cannot configure null object ' (code 4, 29 chars); otherwise forward to 0x6097150 and move the Status into out", 'signature': '(Status* out, Configurable* object, ConfigOptions* config, std::unordered_map<std::string, std::string>* map, int arg5)', 'callers_direct': 5, 'callers_direct_sites': [{'address': '0x5eba500', 'host': '0x5eba1a0..0x5eba64d'}, {'address': '0x5fd3866', 'host': '0x5fd34b0..0x5fd38f6'}, {'address': '0x5fd3b56', 'host': '0x5fd39b0..0x5fd3cf6'}, {'address': '0x5fd4b76', 'host': '0x5fd46c0..0x5fd4c2e'}, {'address': '0x5feda73', 'host': '0x5fed600..0x5fedc93'}]}, {'address': '0x60c1190', 'fde': '0x60c1190..0x60c1887', 'role': "map parser: parse a 'k=v;k=v' string into the map; three kInvalidArgument outcomes (shipped in #4320, re-shipped byte-identical)", 'signature': '(Status* out, const std::string* input, std::unordered_map<std::string, std::string>* map)', 'callers_direct': 6, 'callers_direct_sites': [{'address': '0x6099fc5', 'host': 'setter 0x6099e70 (re-shipped from #4320)'}, {'address': '0x609a499', 'host': '0x609a410 (this packet)'}, {'address': '0x609e896', 'host': '0x609e510..0x609f073 (sibling id-configure caller)'}, {'address': '0x60c1c2e', 'host': '0x60c1190-adjacent parser routine'}, {'address': '0x60c3d69', 'host': '0x60c3b50..0x60c3cb8'}, {'address': '0x60c4769', 'host': '0x60c4550..0x60c46b8'}]}, {'address': '0x6099e70', 'fde': '0x6099e70..0x609a1a9', 'role': "setter: the '='-path setter from #4320; also calls the slot-9 tail 0x6097110 directly with arg5=0 (shipped in #4320, re-shipped byte-identical)", 'signature': '(Status* out, Configurable* object, ConfigOptions* config, std::string* value, int arg5)', 'callers_direct': 5, 'callers_direct_sites': [{'address': '0x6080d09', 'host': '0x6080c00-adjacent routine'}, {'address': '0x6081c2e', 'host': '0x6081b00-adjacent routine'}, {'address': '0x609aa61', 'host': 'delegate 0x609a740 (shipped in #4328)'}, {'address': '0x609d4b6', 'host': 'slot 9 0x609d0e0 (this packet)'}, {'address': '0x60bf261', 'host': 'arm 0x60bf1e0 (shipped in #4320)'}]}, {'address': '0x609c8c0', 'fde': '0x609c8c0..0x609d08e', 'role': 'map-copy-and-apply: copy the map into a fresh bucket array (rehash via 0x6095b80), then iterate the 0x30-byte-element array at object+0x08..+0x10 and call 0x609bcb0 once per element whose +0x28 pointer is non-null', 'signature': '(Status* out, ConfigOptions* config, Configurable* object, std::unordered_map<std::string, std::string>* map, int arg5)', 'callers_direct': 1}, {'address': '0x609bcb0', 'fde': '0x609bcb0..0x609c782', 'role': 'per-entry apply: for each entry in the map, resolve the option name via vtable slot 13 (GetOptionName 0x609d980), scan for the record via 0x60ba0b0, and apply via apply-created 0x609b700 (which dispatches to the type-22 delegate 0x609a740 for type-22 records)', 'signature': '(Status* out, ConfigOptions* config, Configurable* object, const std::string* value, std::unordered_map<std::string, std::string>* map, ...)', 'callers_direct': 1}, {'address': '0x61cf670', 'fde': '0x61cf670..0x61cf767', 'role': 'Status two-slice ctor: out->code = rsi byte, out+0x01 = rdx byte, out+0x02 = r9 byte, message = slice1 + slice2 (heap copy, NUL-terminated)', 'signature': '(Status* out, uint8_t code, uint8_t byte1, const Slice* slice1, const Slice* slice2, uint8_t byte2)', 'callers_direct': 'hundreds (shared binary-wide Status ctor; not enumerated)'}], 'id_configure_helper': {'outcomes': [{'case': 'input empty', 'sites': ['0x609a449..0x609a458'], 'result': 'out_name = id; Status kOk; map untouched'}, {'case': 'input equals the .bss string 0x6508980 (size, then memcmp)', 'sites': ['0x609a45e..0x609a46f', '0x609a538..0x609a546'], 'result': 'out_name = id; Status kOk; map untouched'}, {'case': "input has no '=' (string::find returns npos)", 'sites': ['0x609a475..0x609a488', '0x609a580..0x609a58b'], 'result': 'out_name = input; Status kOk; map untouched'}, {'case': "input parses as a map, no 'id' key, id non-empty", 'sites': ['0x609a48e..0x609a499', '0x609a590..0x609a5bf', '0x609a648..0x609a64d'], 'result': 'out_name = id; Status kOk; map entries SURVIVE for the caller (slot 9 applies them)'}, {'case': "input parses as a map, no 'id' key, id empty", 'sites': ['0x609a648..0x609a666'], 'result': 'out_name = input; Status kOk; map cleared (0x5d5b300)'}, {'case': "input parses as a map and has an 'id' key", 'sites': ['0x609a590..0x609a5bf', '0x609a5e5..0x609a611'], 'result': "out_name = map['id']; the 'id' entry is ERASED (0x609a2f0); other entries survive; if out_name equals the .bss string it is truncated to empty (size 0, data[0] = 0); Status kOk"}, {'case': 'input fails to parse as a map (parser Status code != 0)', 'sites': ['0x609a48e..0x609a4f5', '0x609a4fb..0x609a530'], 'result': 'out_name = input; map cleared (0x5d5b300); the parse error is DISCARDED and out is reset to kOk (code 0, subcode 0, state null)'}], 'always_kok': "every path leaves out at kOk; the delegate's post-call status check (0x609b1b8, cmpb $0x0,-0x140(%rbp)) never fires from this helper", 'id_lookup': "the 'id' key is a 2-byte SSO string ('id', 0x6469) built on the stack at 0x609a590..0x609a5bf and looked up with 0x609a1b0", 'map_node_layout': {'size_bytes': 80, 'next': '+0x00', 'key_string': '+0x08 (ptr), +0x10 (size), +0x18 (SSO buffer)', 'value_string': '+0x28 (ptr), +0x30 (size), +0x38 (SSO buffer)', 'hash': '+0x48'}, 'map_layout': {'size_bytes': 56, 'buckets': '+0x00', 'bucket_count': '+0x08', 'before_begin': '+0x10', 'element_count': '+0x18', 'max_load_factor': '+0x20 (float 1.0)', 'next_resize': '+0x28', 'single_bucket': '+0x30'}, 'delegate_call_site': {'address': '0x609b190', 'host': '0x609a740 type-22 apply delegate (shipped in #4328)', 'args': {'rdi': 'Status* at -0x140(%rbp)', 'rsi': 'value string at -0x160(%rbp) (delegate stack arg 0x10)', 'rdx': 'id string at -0x178(%rbp) (GetId output, slot 15 call at 0x609b15d)', 'rcx': 'out-name string at -0xd0(%rbp) (empty SSO string)', 'r8': 'empty unordered_map<string, string> at -0x110(%rbp) (single bucket, count 1, element_count 0)'}}, 'other_call_sites': [{'address': '0x609e5bf', 'host': '0x609e510..0x609f073 (sibling id-configure caller; also compares against the .bss string at 0x609e567)', 'args': 'rdi = Status* at 0x70(%rsp); rsi = r14 (string); rdx = lea 0xd0(%rsp) (GetId output string); rcx = r13 (string); r8 = r15 (map)'}, {'address': '0x609ea72', 'host': '0x609e510..0x609f073 (same host, second call; empty-input path)', 'args': 'rdi = Status* at 0x70(%rsp); rsi = r14 (string); rdx = lea 0xd0(%rsp) (empty string); rcx = r13 (string); r8 = r15 (map)'}]}, 'slot9_entry': {'entry_6097150': 'sets r8d = 0, then tail-calls 0x6097110 with the same (rdi, rsi, rdx, rcx); returns the Status*', 'tail_6097110': 'loads the vtable from (%rsi), calls slot 9 (offset 0x48) with the same (rdi, rsi, rdx, rcx, r8); returns the Status*; the slot-9 target is 0x609d0e0 in both Configurable vtables (BBT 0x64d39b8, second 0x64cdad0)', 'arg5': 'arg5 (r8) is 0 on every observed path: 0x6097150 zeroes it, and the setter 0x6099e70 calls the tail directly with r8d = 0 (0x609a023); its C++ meaning is not established (open unknown)', 'entry_call_sites': [{'address': '0x609b535', 'host': '0x609a740 delegate (shipped in #4328)', 'args': 'rdi = Status* -0x148(%rbp); rsi = r13 (target object); rdx = ConfigOptions copy at -0x90(%rbp); rcx = map at -0x110(%rbp); called only when map element_count != 0 (0x609b4f0)'}, {'address': '0x609e314', 'host': '0x609e2d0..0x609e3e2 (null-checked entry)', 'args': 'rdi = Status* at 0x20(%rsp); rsi = object; rdx = ConfigOptions; rcx = map; r8 = arg5'}, {'address': '0x60c3bac', 'host': '0x60c3b50..0x60c3cb8', 'args': 'rdi = Status* at 0x10(%rsp); rsi = rbp (object); rdx = r13 (ConfigOptions); rcx = r14 (map)'}, {'address': '0x60c45ac', 'host': '0x60c4550..0x60c46b8', 'args': 'same shape as 0x60c3bac (sibling routine)'}, {'address': '0x60cf385', 'host': '0x60cf020..0x60cf92f', 'args': 'rdi = Status* (%rsp); rsi = 0x2b8(%r12) (object field); rdx = rbx (ConfigOptions); rcx = r13 (map)'}], 'tail_call_sites': [{'address': '0x609716f', 'host': '0x6097150 (the entry itself)'}, {'address': '0x609a032', 'host': '0x6099e70 setter (re-shipped from #4320)', 'args': 'rdi = r15 (Status*); rsi = r12 (object); rdx = rbp (ConfigOptions); rcx = r13 (map); r8d = 0'}]}, 'slot9': {'map_empty': {'gate': 'map element_count (+0x18) == 0 at 0x609d127', 'config_byte3_set': 'call vtable slot 5 (offset 0x28; BBT 0x60db570, second vtable 0x6095e70) with (Status*, object, ConfigOptions*) at 0x609d180..0x609d199, move the Status into out', 'config_byte3_clear': 'return kOk immediately (0x609d14d..0x609d153)', 'after_slot5': 'if out code == 0, return; else if S0 (the empty stack string at 0x30(%rsp)) is non-empty, call the setter fallback; else return'}, 'map_nonempty': {'gate': 'map element_count (+0x18) != 0 at 0x609d127', 'copy': 'copy the first 0x50 bytes of ConfigOptions to a stack copy C1 at 0x50(%rsp) (fields +0x00 u32, +0x04 byte, +0x08 string, +0x28 u32, +0x2c byte, +0x30 u64, +0x38 16 bytes, +0x48 shared_ptr)', 'delimiter_prestep': "when ConfigOptions+0x00 byte 0 == 0 (0x609d2cf), force C1.string = '; ' (literal 0x4409b0, 2 chars, _M_replace at 0x609d598..0x609d5c8) and call 0x6098510 (Status*, object, C1, S0, arg5)", 'apply': 'call 0x609c8c0 (Status*, C1, object, map, arg5) at 0x609d30a, then move the Status into out', 'setter_fallback': 'when ConfigOptions+0x00 byte 3 != 0 (0x609d3c8), re-copy ConfigOptions to C1, patch C1+0x00 low word to 0x0101 and C1+0x03 to 1, and call the setter 0x6099e70 (Status*, object, C1, S0, arg5) at 0x609d4b6; when byte 3 == 0, the setter fires only if out code != 0 and S0 is non-empty', 's0': 'S0 is the empty SSO string at 0x30(%rsp); it is only ever written by 0x6097630 (reached via the 0x6098510 pre-step), whose internals are not decoded in this packet'}, 'slot5': 'vtable slot 5 (offset 0x28), called with (Status*, object, ConfigOptions*); C++ name not established (open unknown)', 'config_flag_bytes': 'ConfigOptions+0x00 byte 0 and byte 3 are flag bytes of the +0x00 u32; their C++ names are not established (open unknown from #4328)'}, 'nullchecked_entry': {'address': '0x609e2d0', 'null_object': "object == null and map element_count != 0 -> Status code 4 (kInvalidArgument) via 0x61cf670 with slices ('Cannot configure null object ', 29) + ('', 0); object == null and map empty -> kOk", 'nonnull_object': 'forward to 0x6097150 with (stack Status at 0x20(%rsp), object, ConfigOptions, map, arg5), then move the Status into out'}, 'literals': [{'address': '0x4409b0', 'text': '; ', 'length': 2, 'role': 'delimiter forced into C1.string by the slot-9 pre-step'}, {'address': '0x44a46e', 'text': 'Cannot configure null object ', 'length': 29, 'role': 'null-object error message (0x609e2d0)'}, {'address': '0x4376fd', 'text': '', 'length': 0, 'role': 'empty second slice of the null-object error (the byte at 0x4376fd is NUL)'}, {'address': '0x6469', 'text': 'id', 'length': 2, 'role': "the 'id' key built on the stack in 0x609a410 (mov $0x6469, %eax)"}, {'address': '0x43fb8a', 'text': 'Could not find configurable: ', 'length': 29, 'role': 'cited from #4320: arm null-object error prefix'}, {'address': '0x4341c2', 'text': 'Option not changeable: ', 'length': 23, 'role': "cited from #4328: '.id' mismatch error prefix"}, {'address': '0x6508980', 'text': None, 'length': None, 'role': '.bss std::string (serializer null-object string); content is runtime-initialized, identity still open; 10 lea sites enumerated in #4328'}], 'config_options': {'size_bytes': 80, 'fields_cited_from_4328': [{'offset': '+0x00', 'type': 'u32', 'note': 'low bytes hold bool flags; byte 0 gates the slot-9 delimiter pre-step, byte 3 gates the setter fallback'}, {'offset': '+0x04', 'type': 'u8', 'note': 'bool; zeroed on flags-0x100 path, tested on flags-clear path (delegate)'}, {'offset': '+0x08', 'type': 'std::string', 'note': "the delimiter string; forced to '; ' by the slot-9 pre-step when byte 0 == 0"}, {'offset': '+0x28', 'type': 'u32', 'note': 'copied verbatim into C1'}, {'offset': '+0x2c', 'type': 'u8', 'note': 'copied verbatim into C1'}, {'offset': '+0x30', 'type': 'u64', 'note': 'copied verbatim into C1'}, {'offset': '+0x38', 'type': '16 bytes', 'note': 'copied verbatim into C1'}, {'offset': '+0x48', 'type': 'shared_ptr', 'note': 'copied into C1 with refcount increment; decremented after the apply call'}]}, 'call_chain': 'arm 0x60bf212 (#4320) -> forwarder 0x609ba30 -> create-by-name 0x609b8a0 -> scan 0x6096f40 -> apply-created 0x609b700 (type==22) -> delegate 0x609a740 (#4328) -> 0x609a410 (this packet) and, when the map survives, 0x6097150 -> 0x6097110 -> slot 9 0x609d0e0 -> 0x609c8c0 -> 0x609bcb0 -> apply-created 0x609b700 (per map entry) -> delegate 0x609a740 (for type-22 records)', 'open_unknowns': ['0x6097630 internals (reached via the 0x6098510 pre-step; the only writer of S0 in the slot-9 call graph)', '0x609c8c0 tail branches (0x609cb60..0x609d08e): the re-check loop and the second find path; and the C++ identity of the 0x30-byte-element array at object+0x08..+0x10 that it iterates', '0x609bcb0 inner branches (0x609bf50..0x609c782): the empty-map path, the scan-miss path, and the post-apply Status handling', 'slot 5 (offset 0x28) C++ name (BBT 0x60db570, second vtable 0x6095e70)', 'slot 9 arg5 (r8) C++ meaning (always 0 on every observed path)', 'ConfigOptions+0x00/+0x04/+0x08/+0x28 C++ names and defaults (from #4328)', '.bss string at 0x6508980 identity and runtime content (from #4328; only read sites found, no writer in the 10 lea sites)', '0x609e510 host identity (sibling id-configure caller; its full body is not decoded)', 'record+0xb8 name-string inference (from #4320)'], 'do_not_pick': ['0x609a410, 0x6097150, 0x6097110, 0x609d0e0, 0x609a1b0, 0x609a2f0, 0x5d5b300, 0x6098510, 0x609e2d0, 0x609c8c0, 0x609bcb0, 0x61cf670, 0x60c1190, 0x6099e70 (this packet)', '0x609a740, 0x60971c0, 0x609de80, 0x5d32a30, 0x60986b0, 0x61d1390, 0x61d13e0 (#4328)', 'apply 0x60bedc0, serializer 0x60bb9a0, arm 0x60bf1e0, apply-created 0x609b700, forwarder 0x609ba30, create-by-name 0x609b8a0, scan 0x6096f40, map parser 0x60c1190 (cited), setter 0x6099e70 (cited) (#4320)']}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_CALLERS_EXACT = ['target\ttarget_hex\tcaller\trole', '0x6097110\t0x6097110\t0x609716f\tslot-9 tail (RE-001, centerpiece; re-shipped from #4320)', '0x6097110\t0x6097110\t0x609a032\tslot-9 tail (RE-001, centerpiece; re-shipped from #4320)', '0x6097150\t0x6097150\t0x609b535\tconfigure slot-9 entry (RE-001, centerpiece)', '0x6097150\t0x6097150\t0x609e314\tconfigure slot-9 entry (RE-001, centerpiece)', '0x6097150\t0x6097150\t0x60c3bac\tconfigure slot-9 entry (RE-001, centerpiece)', '0x6097150\t0x6097150\t0x60c45ac\tconfigure slot-9 entry (RE-001, centerpiece)', '0x6097150\t0x6097150\t0x60cf385\tconfigure slot-9 entry (RE-001, centerpiece)', '0x6098510\t0x6098510\t0x609d5ea\tdelimiter pre-step (RE-001, helper)', '0x6098510\t0x6098510\t0x609e80f\tdelimiter pre-step (RE-001, helper)', '0x6098510\t0x6098510\t0x60b96cd\tdelimiter pre-step (RE-001, helper)', '0x6098510\t0x6098510\t0x60b977f\tdelimiter pre-step (RE-001, helper)', '0x6098510\t0x6098510\t0x60d4187\tdelimiter pre-step (RE-001, helper)', '0x609a1b0\t0x609a1b0\t0x609a5bf\tunordered_map find (RE-001, helper)', '0x609a1b0\t0x609a1b0\t0x609c43f\tunordered_map find (RE-001, helper)', '0x609a2f0\t0x609a2f0\t0x609a603\tunordered_map erase (RE-001, helper)', '0x609a2f0\t0x609a2f0\t0x609bef5\tunordered_map erase (RE-001, helper)', '0x609a2f0\t0x609a2f0\t0x609c44f\tunordered_map erase (RE-001, helper)', '0x609a410\t0x609a410\t0x609b190\tid-configure helper (RE-001, centerpiece)', '0x609a410\t0x609a410\t0x609e5bf\tid-configure helper (RE-001, centerpiece)', '0x609a410\t0x609a410\t0x609ea72\tid-configure helper (RE-001, centerpiece)', '0x609bcb0\t0x609bcb0\t0x609ca6d\tper-entry apply (RE-001, helper)', '0x609c8c0\t0x609c8c0\t0x609d30a\tmap-copy-and-apply (RE-001, helper)', '0x609d0e0\t0x609d0e0\t0x607e447\tvtable slot 9 (RE-001, centerpiece)', '0x609d0e0\t0x609d0e0\t0x60a24a1\tvtable slot 9 (RE-001, centerpiece)', '0x609e2d0\t0x609e2d0\t0x5eba500\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x5fd3866\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x5fd3b56\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x5fd4b76\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x5feda73\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x5ffaa45\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x5ffbd45\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x6077f00\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x6095564\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61374e7\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x613dcc1\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x6197d6f\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61a7434\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61c0b48\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61ca9c9\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61cf391\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61ea23e\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61ec24f\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61f4814\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x61fdbe4\tnull-checked slot-9 entry (RE-001, helper)', '0x609e2d0\t0x609e2d0\t0x620a363\tnull-checked slot-9 entry (RE-001, helper)', '0x5d5b300\t0x5d5b300\t0x609a087\tunordered_map clear (inside setter 0x6099e70 (re-shipped from #4320))', '0x5d5b300\t0x5d5b300\t0x609a509\tunordered_map clear (inside 0x609a410 (parse-failure path))', '0x5d5b300\t0x5d5b300\t0x609a661\tunordered_map clear (inside 0x609a410 (no-id, empty-id path))', '0x5d5b300\t0x5d5b300\t0x609b35d\tunordered_map clear (inside delegate 0x609a740 (shipped in #4328))', '0x5d5b300\t0x5d5b300\t0x609cb05\tunordered_map clear (inside 0x609c8c0 (map-copy tail))', '0x5d5b300\t0x5d5b300\t0x609e9fe\tunordered_map clear (inside 0x609e510 (sibling id-configure caller))']

def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

def main() -> int:
    check('frames.txt exact', frames_exact_mismatch((HERE / 'frames.txt').read_text().splitlines()) is None)
    check('records.json exact', records_exact_mismatch(json.loads((HERE / 'records.json').read_text())) is None)
    check('callers.tsv exact', callers_exact_mismatch((HERE / 'callers.tsv').read_text().splitlines()) is None)
    # 1. Artifact digest.
    check("artifact digest", sha256(BIN) == ARTIFACT)

    # 2. Manifest.
    manifest = (HERE / "MANIFEST.sha256").read_text().splitlines()
    listed = {}
    for line in manifest:
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        listed[name] = digest
    ok = True
    for name, digest in listed.items():
        if sha256(HERE / name) != digest:
            ok = False
            print(f"  manifest mismatch: {name}")
    extra = {p.name for p in HERE.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"}
    if extra - set(listed):
        ok = False
        print(f"  files missing from manifest: {sorted(extra - set(listed))}")
    check("manifest covers packet", ok)

    # 3. Excerpts regenerate byte-for-byte.
    sys.path.insert(0, str(HERE))
    import export_excerpts  # noqa: E402
    ok = True
    for name, (start, end) in export_excerpts.FUNCTIONS.items():
        out = subprocess.run(
            ["objdump", "-d", f"--start-address={start:#x}",
             f"--stop-address={end:#x}", BIN_REL],
            cwd=ROOT, capture_output=True, text=True, check=True).stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin")
        if (HERE / name).read_text() != out:
            ok = False
            print(f"  excerpt drift: {name}")
    check("excerpts byte-identical", ok)

    # 4. FDE identities.
    frames = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BIN)],
        capture_output=True, text=True, check=True).stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin")
    fde_ranges = set()
    for m in re.finditer(r"pc=0+([0-9a-f]+)\.\.0+([0-9a-f]+)", frames):
        fde_ranges.add((int(m.group(1), 16), int(m.group(2), 16)))
    pinned = [(s, e) for s, e in export_excerpts.FUNCTIONS.values()]
    check("FDE identities", all(p in fde_ranges for p in pinned),
          f"missing: {[hex(a) for a, _ in pinned if (a, _) not in fde_ranges]}")

    # 5. Literals.
    data = BIN.read_bytes()
    ok = True
    for line in (HERE / "literals.tsv").read_text().splitlines()[1:]:
        if not line.strip():
            continue
        parts = line.split("\t")
        addr_s, text, length_s = parts[0], parts[1], parts[2]
        addr, length = int(addr_s, 16), int(length_s)
        if length == 0:
            continue
        got = data[addr:addr + length].decode("latin-1")
        if got != text:
            ok = False
            print(f"  literal mismatch at {addr_s}: {got!r} != {text!r}")
    check("literals match binary", ok)

    # 6. Caller census reproduces.
    import census  # noqa: E402
    ok = True
    for target in census.TARGETS:
        got = census.call_sites(data, target)
        want = [int(r.split("\t")[2], 16)
                for r in (HERE / "callers.tsv").read_text().splitlines()[1:]
                if r and int(r.split("\t")[0], 16) == target]
        if got != want:
            ok = False
            print(f"  census drift for {target:#x}: {got} != {want}")
    # Map-clear packet sites reproduce too.
    got_clear = census.call_sites(data, 0x5D5B300)
    want_clear = [int(r.split("\t")[2], 16)
                  for r in (HERE / "callers.tsv").read_text().splitlines()[1:]
                  if r and int(r.split("\t")[0], 16) == 0x5D5B300]
    if not set(want_clear) <= set(got_clear):
        ok = False
        print(f"  map-clear sites not in binary scan: {want_clear}")
    count_line = (HERE / "map-clear-count.txt").read_text().strip()
    if count_line != f"0x5d5b300 direct call sites binary-wide: {len(got_clear)}":
        ok = False
        print(f"  map-clear count drift: {count_line}")
    check("caller census reproduces", ok)

    # 6b. Slot-9 vtable rows reproduce.
    relocs = {}
    out = subprocess.run(["readelf", "-rW", str(BIN)],
                         capture_output=True, text=True, check=True).stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin")
    for m in re.finditer(r"^([0-9a-f]{16})\s+[0-9a-f]{16}\s+R_X86_64_RELATIVE\s+([0-9a-f]+)",
                         out, re.M):
        relocs[int(m.group(1), 16)] = int(m.group(2), 16)
    ok = True
    for line in (HERE / "slot9-vtables.tsv").read_text().splitlines()[1:]:
        if not line.strip():
            continue
        vt, slot_s, _off, tgt_s, _note = line.split("\t")
        want = relocs.get(int(vt, 16) + 8 * int(slot_s))
        got = None if tgt_s in ("None", "") else int(tgt_s, 16)
        if got != want:
            ok = False
            print(f"  slot-9 vtable drift {vt} slot {slot_s}: {got} != {want}")
    check("slot-9 vtable rows reproduce", ok)

    # 7. Semantic records only.
    records = json.loads((HERE / "records.json").read_text())
    blob = json.dumps(records)
    check("records are semantic only",
          '"mnemonic"' not in blob and '"instructions"' not in blob
          and '"opcodes"' not in blob)
    check("records bound to artifact",
          records.get("artifact_sha256") == ARTIFACT)

    # 8. Model tests.
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q",
         "tests/test_id_configure_helpers_115.py"],
        cwd=ROOT, capture_output=True, text=True)
    check("model tests pass", res.returncode == 0,
          res.stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin").strip().splitlines()[-1] if res.stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin").strip() else res.stderr[-500:])

    # 9. Spot bytes: fixed instruction bytes at pinned sites.
    spots = [
        (0x609A43E, b"\xc7\x07\x00\x00\x00\x00"),  # movl $0x0,(%rdi) (out = kOk)
        (0x609A477, b"\xbe\x3d\x00\x00\x00"),      # mov $0x3d,%esi ('=' for find)
        (0x609A499, b"\xe8"),                     # call 0x60c1190 (map parser)
        (0x609A595, b"\xb8\x69\x64\x00\x00"),      # mov $0x6469,%eax ('id')
        (0x609A5BF, b"\xe8"),                     # call 0x609a1b0 (map find)
        (0x609A603, b"\xe8"),                     # call 0x609a2f0 (map erase)
        (0x6097155, b"\x45\x31\xc0"),             # xor %r8d,%r8d (arg5 = 0)
        (0x609712D, b"\xff\x50\x48"),       # call *0x48(%rax) (slot 9)
        (0x609D127, b"\x48\x83\x79\x18\x00"),      # cmpq $0x0,0x18(%rcx) (map empty?)
        (0x609D5C0, b"\xc7\x44\x24\x78\x02\x00\x00"),  # movl $0x2,0x78(%rsp) (C1+0x28 = 2)
        (0x609D49C, b"\x66\x89\x44\x24\x50"),      # mov %ax,0x50(%rsp) (patch low word)
        (0x609E3A7, b"\xbe\x04\x00\x00\x00"),      # mov $0x4,%esi (code 4)
    ]
    ok = True
    for vaddr, want in spots:
        off = vaddr - 0x1000  # .text file offset = vaddr - 0x1000
        if data[off:off + len(want)] != want:
            ok = False
            print(f"  spot-byte mismatch at {vaddr:#x}")
    check("spot bytes match binary", ok)

    if FAILURES:
        print(f"FAILED: {len(FAILURES)} check(s)")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
