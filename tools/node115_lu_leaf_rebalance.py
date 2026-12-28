#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-leaf-rebalance.

Checks the node #115 binary (never executed) against the packet:
binary digest/size, FDE bytes and hashes, body/tail split, ret byte,
pinned opcode sites (via the packet objdump), GOT relocations, panic
Locations, direct-caller census, and packet/records agreement.
Returns exit 0 only when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn with its
.dynsym/.gnu.version symbol identities, the hex and objdump
exhibits, records.json and the MANIFEST are parsed exactly
in-process instead of by loose slices and text scraping (the old
verifier opened the binary, packet and records by path following
symlinks, assumed the va - 0x1000 / va - 0x2000 / va mappings
without checking them against the ELF, accepted the hex exhibit
in any case/spacing/wrapping strip()+fromhex() would take,
dropped objdump lines its regex missed, read only the leaf_op
headline tuple out of records.json, parsed readelf text for the
.text range and the GOT census letting a later line overwrite an
earlier slot and substring-matching the raw line, never checked
the MANIFEST at all, and let a missing binary die with a
traceback).  The exhibit is the whole leaf-rebalance FDE
(fde4790, 2008 bytes; the recorded 467 total counts its 70
continuation byte lines exactly as the old address regex counted
them, merging into 397 instructions, body 168 / tail 299, 16
calls, 39 jumps, the single ret at 0x4d24a46, 5 nops, 22 pinned
spot sites): its stored objdump rows tile the range exactly and
their byte columns match the single-line lowercase hex exhibit.
.rela.dyn is read in-process (60723 entries, duplicate slots
refused; the five GOT slots resolve exactly, memmove/memcpy by
symbol@version, the rest by addend; no addend names the leaf
entry), the leaf FDE (0x4d24790..0x4d24f68) and the three cited
helper FDE ranges are required in .eh_frame exactly, and the
direct-E8 caller census keeps the old every-position scan
semantics bounds-safe with the recorded two callers pinned
exactly.  fail(), text_range(), relocations(), verify() and
main() keep their exact merged shapes and verdicts (including
the merged exact-str fail() guard; main() fails closed when the
binary is absent and recomputes the MANIFEST digests), and the
eight-entry MANIFEST (count updated 7 -> 8 for the appended
identity test) is checked exactly.  Importing this module
mutates nothing and reads nothing.
"""

import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
from pathlib import Path
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



SLUG = "RE-001-node115-lu-leaf-rebalance"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
PACKET_DIR = Path(PACKET)
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHA = BINARY_SHA256
_SHA_EXACT = SHA
BINARY_SIZE = 105896032
SIZE = BINARY_SIZE
FDE_START = 0x4D24790
FDE_END = 0x4D24F68
RET_ADDR = 0x4D24A46
FDE_SHA256 = "01c9a71131bfd73b82c18f003c8eaef6d6916568be522e6f8dcbb27df46349c1"
BODY_SHA256 = "e04c61b08e03affa861426c717e4fa2b59bce128e0dca02eee4c06bbff1ddc0a"
BODY_BYTES = 695
TAIL_BYTES = 1313
TOTAL_INSTRS = 467
BODY_INSTRS = 168
TAIL_INSTRS = 299
NOPS = 5
TEXT_VA, TEXT_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8
EXPECT_RELA = 60723

# (address, substring that must appear in the objdump line)
SPOT_CHECKS = [(80889774, 'mov    rbp,QWORD PTR [rsi]'),
 (80889781, 'movzx  ebx,WORD PTR [rbp+0xe6]'),
 (80889844, 'call   r14'),
 (80889897, 'call   r14'),
 (80889906, 'mov    WORD PTR [rbp+0xe6],ax'),
 (80889918, 'cmp    ax,0x4'),
 (80889948, 'movzx  edx,WORD PTR [rsi+0xe4]'),
 (80889967, 'mov    rsi,QWORD PTR [rax+rdx*8+0xe0]'),
 (80890043, 'cmp    ebx,0xc'),
 (80890215, 'call   4ca2500'),
 (80890235, 'call   4c93c20'),
 (80890284, 'call   4c9b3b0'),
 (80890469, 'call   QWORD PTR [rip+'),
 (80890475, 'movzx  eax,WORD PTR [rbx+0xe6]'),
 (80890504, 'je     4d24eec'),
 (80890888, 'mov    DWORD PTR [r14+r13*4+0xb8],r15d'),
 (80891306, 'dec    WORD PTR [rbx+0xe6]'),
 (80891628, 'test   rax,rax'),
 (80891642, 'mov    BYTE PTR [rax],0x1'),
 (80891702, 'lea    rdi,[rip+'),
 (80891721, 'call   QWORD PTR [rip+'),
 (80891746, 'call   QWORD PTR [rip+')]

# GOT slot -> expected relocation target description
GOT_CHECKS = {105772392: 'memmove@GLIBC_2.2.5',
 105772296: 'memcpy@GLIBC_2.14',
 105772192: '635de30',
 105772728: '1680e80',
 105772848: '1680e60'}

# Location struct VA -> (file string VA, file len, line, col)
LOCATIONS = {105489680: (4408568, 91, 1360, 31), 105489728: (4408568, 91, 1876, 5)}

E8_CALLERS = {80960629: 'e816ebfeff', 80960859: 'e830eafeff'}

# Helper FDE ranges this packet cites but does not claim (all disjoint).
HELPER_FDES = {'merge': (80356608, 80357653),
 'redistribute_left': (80296992, 80297752),
 'redistribute_right': (80327600, 80328447)}

EXHIBITS = {'fde4790': (80889744, 80891752, 2008, 467)}

MANIFEST_FILES = ['EVIDENCE.md',
 'README.md',
 'fde4790.hex',
 'fde4790.objdump.txt',
 'records.json',
 '../../../tools/node115_lu_leaf_rebalance.py',
 '../../../tests/test_node115_lu_leaf_rebalance.py',
 '../../../tests/test_node115_lu_leaf_rebalance_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)

_EXHIBITS_EXACT = {'fde4790': (80889744, 80891752, 2008, 467)}
_SPOT_CHECKS_EXACT = [(80889774, 'mov    rbp,QWORD PTR [rsi]'),
 (80889781, 'movzx  ebx,WORD PTR [rbp+0xe6]'),
 (80889844, 'call   r14'),
 (80889897, 'call   r14'),
 (80889906, 'mov    WORD PTR [rbp+0xe6],ax'),
 (80889918, 'cmp    ax,0x4'),
 (80889948, 'movzx  edx,WORD PTR [rsi+0xe4]'),
 (80889967, 'mov    rsi,QWORD PTR [rax+rdx*8+0xe0]'),
 (80890043, 'cmp    ebx,0xc'),
 (80890215, 'call   4ca2500'),
 (80890235, 'call   4c93c20'),
 (80890284, 'call   4c9b3b0'),
 (80890469, 'call   QWORD PTR [rip+'),
 (80890475, 'movzx  eax,WORD PTR [rbx+0xe6]'),
 (80890504, 'je     4d24eec'),
 (80890888, 'mov    DWORD PTR [r14+r13*4+0xb8],r15d'),
 (80891306, 'dec    WORD PTR [rbx+0xe6]'),
 (80891628, 'test   rax,rax'),
 (80891642, 'mov    BYTE PTR [rax],0x1'),
 (80891702, 'lea    rdi,[rip+'),
 (80891721, 'call   QWORD PTR [rip+'),
 (80891746, 'call   QWORD PTR [rip+')]
_GOT_CHECKS_EXACT = {105772392: 'memmove@GLIBC_2.2.5',
 105772296: 'memcpy@GLIBC_2.14',
 105772192: '635de30',
 105772728: '1680e80',
 105772848: '1680e60'}
_LOCATIONS_EXACT = {105489680: (4408568, 91, 1360, 31), 105489728: (4408568, 91, 1876, 5)}
_E8_CALLERS_EXACT = {80960629: 'e816ebfeff', 80960859: 'e830eafeff'}
_HELPER_FDES_EXACT = {'merge': (80356608, 80357653),
 'redistribute_left': (80296992, 80297752),
 'redistribute_right': (80327600, 80328447)}
_MANIFEST_FILES_EXACT = ['EVIDENCE.md',
 'README.md',
 'fde4790.hex',
 'fde4790.objdump.txt',
 'records.json',
 '../../../tools/node115_lu_leaf_rebalance.py',
 '../../../tests/test_node115_lu_leaf_rebalance.py',
 '../../../tests/test_node115_lu_leaf_rebalance_identity.py']
CALL_SITES = {'fde4790': (80889844,
             80889897,
             80890215,
             80890235,
             80890284,
             80890469,
             80890886,
             80890936,
             80890989,
             80891049,
             80891089,
             80891398,
             80891666,
             80891692,
             80891721,
             80891746)}
JUMPS = {'fde4790': ((80889922, 80890075),
             (80889938, 80890090),
             (80889958, 80890100),
             (80890046, 80890222),
             (80890070, 80890210),
             (80890085, 80890374),
             (80890095, 80890294),
             (80890108, 80891727),
             (80890193, 80890268),
             (80890220, 80890309),
             (80890266, 80890309),
             (80890339, 80890374),
             (80890362, 80890439),
             (80890448, 80890488),
             (80890486, 80890364),
             (80890504, 80891628),
             (80890536, 80890672),
             (80890625, 80891650),
             (80890666, 80890808),
             (80890682, 80891727),
             (80890774, 80891676),
             (80891106, 80891306),
             (80891120, 80891600),
             (80891169, 80891136),
             (80891185, 80891306),
             (80891304, 80891200),
             (80891335, 80890464),
             (80891365, 80891702),
             (80891417, 80891458),
             (80891456, 80891424),
             (80891472, 80890464),
             (80891593, 80891488),
             (80891595, 80890464),
             (80891617, 80891200),
             (80891623, 80891306),
             (80891631, 80890364),
             (80891645, 80890364),
             (80891671, 80890364),
             (80891697, 80890364))}
RETS = {'fde4790': (80890438,)}

EXPECTED_RECORDS = {'base_commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
 'binary': {'path': 'artifacts/node/115/hl-node',
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032},
 'caller_chain': {'completion_flag_gate': '0x4da86ea',
                  'completion_flag_init': '0x4da86b7',
                  'completion_flag_init_bytes': 'c6 44 24 07 00',
                  'completion_flag_ptr_arg': '0x4da86c1',
                  'completion_helper': '0x4da86a0',
                  'flag_byte_initial_value': 0,
                  'resolver': '0x4d35b60',
                  'resolver_call_site': '0x4da86c9'},
 'coordinate_system': '.text file offset = VA - 0x1000; .data.rel.ro/.got '
                      'file offset = VA - 0x2000; .rodata file offset = VA',
 'direct_e8_callers': [{'address': '0x4d35c75',
                        'bytes': 'e8 16 eb fe ff',
                        'in': 'resolver 0x4d35b60 (rightmost-leaf path)'},
                       {'address': '0x4d35d5b',
                        'bytes': 'e8 30 ea fe ff',
                        'in': 'resolver 0x4d35b60 (remaining-levels == 0 '
                              'leaf path)'}],
 'flag_condition': {'condition': 'root key count == 0 at loop exit',
                    'count_load': '0x4d24a6b',
                    'count_zero_extend': '0x4d24a7b',
                    'flag_ptr_load': '0x4d24ef5',
                    'flag_ptr_saved': '[rsp+0x50] (entry rdx)',
                    'flag_store': '0x4d24efa',
                    'flag_store_bytes': 'c6 00 01',
                    'nonzero_exit': '0x4d24eef (jne 0x4d249fc, flag '
                                    'untouched)',
                    'parent_null_branch': '0x4d24a88 (je 0x4d24eec)',
                    'root_count_test': '0x4d24eec (test rax,rax)',
                    'semantics': 'flag = 1 exactly when the rebalance '
                                 'cascade reaches a node with no parent '
                                 'whose key count is 0; the completion '
                                 "helper then promotes that root's first "
                                 'child and frees the old root, so the '
                                 'tree height shrinks by one. The flag is '
                                 'NOT set when the removed node is itself '
                                 'the root (single-node tree) or when any '
                                 'ancestor keeps a positive key count.'},
 'got_sites': 0,
 'got_slots': {'free': '0x64df4a0',
               'free_target': '0x635de30',
               'memcpy': '0x64df508',
               'memcpy_target': 'memcpy@GLIBC_2.14',
               'memmove': '0x64df568',
               'memmove_target': 'memmove@GLIBC_2.2.5',
               'panic_entry': '0x64df6b8',
               'panic_entry_target': '0x1680e80',
               'panic_wrapper': '0x64df730',
               'panic_wrapper_target': '0x1680e60',
               'panic_wrapper_transform': 'len -> 2*len+1'},
 'helpers_not_decoded': {'merge': {'body_bytes': 969,
                                   'body_end_ret': '0x4ca28c9',
                                   'call_sites': ['0x4d24967 (direction 1 '
                                                  '= left sibling)',
                                                  '0x4d24967 via 0x4d24962 '
                                                  '(direction 0 = right '
                                                  'sibling)'],
                                   'fde_end': '0x4ca2915',
                                   'start': '0x4ca2500'},
                         'redistribute_left': {'body_bytes': 428,
                                               'body_end_ret': '0x4c93ecc',
                                               'call_sites': ['0x4d2497b '
                                                              '(esi = 1, '
                                                              'first '
                                                              'level)',
                                                              '0x4d24f12 '
                                                              '(esi = 5 - '
                                                              'current '
                                                              'count, '
                                                              'upward '
                                                              'loop)'],
                                               'fde_end': '0x4c93f18',
                                               'start': '0x4c93c20'},
                         'redistribute_right': {'body_bytes': 796,
                                                'body_end_ret': '0x4c9b6cc',
                                                'call_sites': ['0x4d249ac '
                                                               '(esi = 1, '
                                                               'first '
                                                               'level)',
                                                               '0x4d24f2c '
                                                               '(esi = 5 - '
                                                               'current '
                                                               'count, '
                                                               'upward '
                                                               'loop)'],
                                                'fde_end': '0x4c9b6ff',
                                                'start': '0x4c9b3b0'}},
 'inviting_prior': '#195 (PR #2302)',
 'leaf_op': {'body_bytes': 695,
             'body_end_ret': '0x4d24a46',
             'body_instructions': 168,
             'body_sha256': 'e04c61b08e03affa861426c717e4fa2b59bce128e0dca02eee4c06bbff1ddc0a',
             'bytes': 2008,
             'cie': '00000000',
             'end': '0x4d24f68',
             'full_sha256': '01c9a71131bfd73b82c18f003c8eaef6d6916568be522e6f8dcbb27df46349c1',
             'nops': 5,
             'signature': 'f(out: *mut [u8; 48], loc: *const Loc, flag: '
                          '*mut u8)',
             'start': '0x4d24790',
             'tail_bytes': 1313,
             'tail_instructions': 299,
             'total_instructions': 467},
 'limitations': ['Merge helper 0x4ca2500 and redistribute helpers '
                 '0x4c93c20 / 0x4c9b3b0 internals are not decoded; only '
                 'their dispatch threshold, call sites, and argument '
                 'shapes are pinned.',
                 'The loc second field (+0x8, remaining levels below the '
                 'node, 0 at both call sites) is carried +1 into the '
                 'sibling frames; its exact downstream use inside the '
                 'merge core is not fully traced.',
                 'The two panic message lengths (123 and, after the '
                 'wrapper transform, 81) span packed adjacent string '
                 "literals in .rodata; the packet quotes each message's "
                 'leading literal and pins its Location, and does not '
                 'claim the trailing packed bytes are part of one source '
                 'literal.',
                 'The freed node (r12) is identified as the merged-away '
                 'node by dataflow (current node on a left merge, right '
                 'sibling on a right merge); the free wrapper 0x635de30 '
                 'itself is not decoded.',
                 'Static analysis only; the node binary was never '
                 'executed.'],
 'loc_layout': ['[0] node pointer',
                '[0x8] remaining levels below the node (0 = leaf, at both '
                'call sites)',
                '[0x10] key index within the node'],
 'merge_core': {'children_memmove': '0x4d24e06 (memcpy via 0x64df508)',
                'free_call': '0x4d24a65 (GOT 0x64df4a0)',
                'parent_count_dec': '0x4d24daa',
                'reparent_loops': ['0x4d24d00 (single-step)',
                                   '[0x4d24d40] unrolled-by-4',
                                   '0x4d24e20 (single-step)',
                                   '0x4d24e60 (unrolled-by-4)'],
                'separator_store': '0x4d24c08',
                'sibling_count_store': '0x4d24bc8',
                'upward_loop_entry': '0x4d24a47'},
 'node_layout_328': {'capacity_keys': 11,
                     'children': 'pointers at +0xe8 + 8*i (12 slots, '
                                 '[232,328))',
                     'key_array': 'u32 keys at +0xb8 + 4*i',
                     'key_count_u16': '+0xe6',
                     'parent': '+0xb0',
                     'second_counter_u16': '+0xe4 = child index within '
                                           "parent's children array",
                     'value_slots': '16 bytes each at +16*i: [0] u64 '
                                    'value, [8] flag byte'},
 'out_layout_48': ['[0] removed key u64 (saved at entry, [rsp+0x60])',
                   '[0x8] removed value u64 (saved at entry, [rsp+0x58])',
                   '[0x10] removed value flag byte (saved at entry, '
                   '[rsp+0x6])',
                   '[0x18] node pointer',
                   '[0x20] merge-path kept-node pointer ([rsp+0x38])',
                   '[0x28] loc levels field (r14 = loc+0x8)'],
 'out_writes': ['0x4d24a10 ([out] = key)',
                '0x4d24a18 ([out+0x8] = value)',
                '0x4d24a21 ([out+0x10] = flag byte)',
                '0x4d24a24 ([out+0x18] = node)',
                '0x4d24a2d ([out+0x20])',
                '0x4d24a31 ([out+0x28] = r14)'],
 'panics': [{'col': 31,
             'condition': 'right-sibling path with parent key count == 0 '
                          '(0x4d248fc je, 0x4d24b3a je)',
             'file': '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs',
             'file_len': 91,
             'file_va': '0x4344f8',
             'leading_message': 'internal error: entered unreachable code: '
                                'empty internal node',
             'leading_message_len': 61,
             'length_passed': 123,
             'location_struct': '0x649a510',
             'message_va': '0x9133db',
             'panic_call': '0x4d24f62 (GOT 0x64df6b8)',
             'path': '0x4d24f4f'},
            {'col': 5,
             'condition': 'children-memmove length mismatch after a '
                          'parent-level merge (0x4d24de2 jne)',
             'file': '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs',
             'file_len': 91,
             'file_va': '0x4344f8',
             'length_after_wrapper': 81,
             'length_passed': 40,
             'location_struct': '0x649a540',
             'message': 'assertion failed: src.len() == dst.len()',
             'message_va': '0x913439',
             'panic_call': '0x4d24f36 (GOT 0x64df730, wrapper len -> '
                           '2*len+1)',
             'path': '0x4d24f36'}],
 'removal_entry': {'count_dec': '0x4d24832 (mov [rbp+0xe6],ax; eax = old '
                                'count - 1 at 0x4d2482f)',
                   'key_memmove': '0x4d247f4 (GOT 0x64df568)',
                   'key_save': '0x4d247c4 (removed key -> [rsp+0x60])',
                   'value_flag_save': '0x4d24816 (value-slot byte +0x8 -> '
                                      '[rsp+0x6])',
                   'value_memmove': '0x4d24829 (GOT 0x64df568)',
                   'value_save': '0x4d24807 (value qword -> [rsp+0x58])'},
 'second_counter_e4': {'reads': ['0x4d2485c (entry sibling selection)',
                                 '0x4d24a95 (upward-loop sibling '
                                 'selection)',
                                 '0x4d35cb0 (resolver upward walk)'],
                       'selection_rule': '0 -> right sibling (children[1] '
                                         'at +0xf0); nonzero -> left '
                                         'sibling (children[index-1] at '
                                         '+0xe0 + 8*index)',
                       'semantics': "the node's 0-based index within its "
                                    "parent's children array",
                       'writes': ['0x4d24d13 (single-step reparent loop)',
                                  '0x4d24d4f/0x4d24d68/0x4d24d81/0x4d24d9a '
                                  '(unrolled-by-4 reparent loop)',
                                  '0x4d24e33 (single-step reparent loop)',
                                  '0x4d24e6f/0x4d24e88/0x4d24ea1/0x4d24ebb '
                                  '(unrolled-by-4 reparent loop)']},
 'task': 'RE-001-node115-lu-leaf-rebalance',
 'thresholds': {'merge_gate': 'combined (old current + sibling) < 12, i.e. '
                              'merged size <= 11 = capacity; sites '
                              '0x4d248bb, 0x4d2494e, 0x4d24afe, 0x4d24b92 '
                              '(upward gates use combined + 1 < 12 with '
                              'the already-decremented count)',
                'underflow_gate': 'new key count <= 4 triggers rebalance; '
                                  'sites 0x4d2483e (ja exit), 0x4d24a72 '
                                  '(ja exit), 0x4d249f6 (jbe enter loop)'}}


# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# struct.error / KeyError deep inside a check.  The helpers that used
# Exact-type checks
# use identity (type(value) is bytes), never equality membership
# (type(value) in (bytes, bytearray)): a metaclass __eq__ returning
# True would otherwise bypass the membership test and leak a foreign
# iterable into bytes(value).  Spellings the packet actually
# uses are preserved: objdump continuation byte lines and headers,
# and the eight recorded MANIFEST entries.

_U64 = (1 << 64) - 1
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"(\.byte|[a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(\S(?:.*\S)?))?\Z")
_CONT_RE = re.compile(r" *([0-9a-f]+):\t[0-9a-f]{2}(?: [0-9a-f]{2})* \Z")
_LABEL_RE = re.compile(r"[0-9a-f]+ <.+>:\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


def _int(value, what, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("%s must be an exact int in [%d, %d]: %r"
                         % (what, low, high, value))
    return value


def _va(value, what="virtual address"):
    return _int(value, what, 1, _U64)


def _data(value, what="data"):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes: %r"
                         % (what, type(value).__name__))
    return value


def _text(value, what):
    if type(value) is not str or any(
            (ord(c) < 0x20 and c not in "\t\n") or ord(c) == 0x7F
            or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError("%s must be exact printable text" % what)
    return value


def _decode_text(raw, what):
    try:
        return _text(_data(raw, what).decode("utf-8"), what)
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact UTF-8 text" % what) from exc


def _label(value, what="label"):
    _text(value, what)
    if not value or value != value.strip():
        raise ValueError("%s must be non-empty and unpadded: %r"
                         % (what, value))
    return value


def _path(value, what="path"):
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    _text(value, what)
    if not value or "\x00" in value:
        raise ValueError("%s must be a non-empty path: %r" % (what, value))
    return value


def _read_file(path, what="file"):
    path = _path(path, what + " path")
    # Exact identity includes the path itself: a symlinked exhibit,
    # binary, records file or manifest entry (or a symlinked directory
    # above it) is refused, never followed to whatever it points at.
    absolute = os.path.abspath(path)
    prefix = os.path.sep
    for part in absolute.split(os.path.sep):
        if not part:
            continue
        prefix = os.path.join(prefix, part)
        try:
            info = os.lstat(prefix)
        except OSError as exc:
            raise ValueError("%s is not a regular file: %r"
                             % (what, path)) from exc
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("%s path is a symlink: %r" % (what, prefix))
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("%s is not a regular file: %r" % (what, path))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(absolute, flags)
    except OSError as exc:
        raise ValueError("%s is not a regular file: %r"
                         % (what, path)) from exc
    with os.fdopen(fd, "rb") as fh:
        opened = os.fstat(fh.fileno())
        if (not stat.S_ISREG(opened.st_mode)
                or opened.st_dev != info.st_dev
                or opened.st_ino != info.st_ino):
            raise ValueError("%s changed identity while opening: %r"
                             % (what, path))
        return fh.read()


def _range_pair(lo, hi, what="range"):
    _va(lo, what + " start")
    _int(hi, what + " end", 2, _U64 + 1)
    if hi <= lo:
        raise ValueError("%s must be non-empty and forward: %r..%r"
                         % (what, lo, hi))
    return (lo, hi)


def _json_value(value, what, exact, seen, depth):
    if depth > 100:
        raise ValueError("%s is nested too deeply" % what)
    if type(value) is dict:
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact strings" % what)
            _text(key, what + " key")
            _json_value(item, what, exact, seen, depth + 1)
    elif type(value) is list:
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for item in value:
            _json_value(item, what, exact, seen, depth + 1)
    elif type(value) is str:
        _text(value, what + " string")
    elif type(value) is int:
        if not -(1 << 63) <= value <= _U64:
            raise ValueError("%s int out of range: %r" % (what, value))
    elif exact:
        # This packet records no null/bool/float fact; those
        # spellings must not alias a recorded fact (false is not
        # an FDE byte count, 2008.0 is not a leaf FDE byte total).
        raise ValueError("%s must carry exact dict/list/str/int "
                         "values, not %s" % (what, type(value).__name__))
    elif value is not None and type(value) is not bool and not (
            type(value) is float and value == value
            and abs(value) != float("inf")):
        raise ValueError("%s carries a non-JSON value: %r" % (what, value))
    return value


def _parse_json(raw, what, exact=False):
    text = _decode_text(raw, what)

    def pairs(items):
        out = {}
        for key, item in items:
            if key in out:
                raise ValueError("%s has a duplicate key: %r" % (what, key))
            out[key] = item
        return out

    def constant(name):
        raise ValueError("%s carries a non-JSON constant: %s" % (what, name))

    try:
        value = json.loads(text, object_pairs_hook=pairs,
                           parse_constant=constant)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("%s is not exact JSON" % what) from exc
    return _json_value(value, what, exact, frozenset(), 0)


def _read_records(raw):
    rec = _parse_json(raw, "records.json", exact=True)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    return rec


def _manifest_entries(text):
    _text(text, "MANIFEST.sha256")
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("MANIFEST.sha256 must end with one newline")
    entries = []
    seen = set()
    for line in text[:-1].split("\n"):
        digest, sep, name = line.partition("  ")
        local = name == os.path.basename(name) and name not in (
            "", ".", "..", "MANIFEST.sha256") and "*" not in name
        sibling = re.fullmatch(
            r"\.\./\.\./\.\./(tools|tests)/[A-Za-z0-9_.\-]+", name) \
            and ".." not in name.split("/")[3:]
        if (not sep or not _DIGEST_RE.match(digest)
                or not (local or sibling)
                or name in seen or any(c.isspace() for c in name)):
            raise ValueError("malformed MANIFEST.sha256 line: %r" % line)
        seen.add(name)
        entries.append((digest, name))
    if not entries:
        raise ValueError("MANIFEST.sha256 is empty")
    return entries


def _exact_keys(table, want, what):
    """Exact key set of a table, keys validated before sorting."""
    if type(table) is not dict:
        raise ValueError("%s table is not exact" % what)
    for key in table:
        _text(key, what + " key")
    if type(want) is not list and type(want) is not tuple:
        raise ValueError("%s table is not exact" % what)
    for key in want:
        _text(key, what + " key")
    if sorted(table) != sorted(want):
        raise ValueError("%s table is not exact" % what)



def _insn_line(line):
    _text(line, "instruction line")
    if "\n" in line or "\r" in line:
        raise ValueError("instruction line must be one line: %r" % line)
    m = _INSN_RE.match(line)
    if not m:
        raise ValueError("not a strict objdump instruction line: %r" % line)
    addr_text, byte_text, mnemonic, operands = m.groups()
    if len(addr_text) > 1 and addr_text.startswith("0"):
        raise ValueError("instruction address is not canonical: %r" % line)
    addr = _va(int(addr_text, 16), "instruction address")
    if len(byte_text.split(" ")) > 15:
        raise ValueError("instruction byte column overlong: %r" % line)
    return addr, mnemonic, operands or ""


def _is_header(line):
    return (not line
            or line.endswith(":     file format elf64-x86-64")
            or re.match(r"Disassembly of section \S+:\Z", line)
            or _LABEL_RE.match(line))


def _parse_line(l):
    """(addr, bytes, mnemonic, operands) for a strict instruction line.

    Recognised non-instruction lines (blank, file-format/section
    headers, labels, continuation byte lines) return None; a
    malformed instruction-like line raises instead of silently
    dropping the instruction from the census.
    """
    _text(l, "instruction line")
    if "\n" in l or "\r" in l:
        raise ValueError("instruction line must be one line: %r" % l)
    if _is_header(l) or _CONT_RE.match(l):
        return None
    m = _INSN_RE.match(l)
    if not m:
        raise ValueError("not a strict objdump instruction line: %r" % l)
    addr_text, byte_text, mnemonic, operands = m.groups()
    if len(addr_text) > 1 and addr_text.startswith("0"):
        raise ValueError("instruction address is not canonical: %r" % l)
    _va(int(addr_text, 16), "instruction address")
    if len(byte_text.split(" ")) > 15:
        raise ValueError("instruction byte column overlong: %r" % l)
    return addr_text, byte_text, mnemonic, operands or ""


def _strict_tuples(lines):
    """Strict instruction tuples, tiling exactly with continuations."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    out = []
    expect = None
    prev_shown = 0
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line):
            if out or expect is not None:
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            addr = _va(int(cont.group(1), 16), "continuation address")
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical: %r"
                                 % line)
            nbytes = len(_strip_strict(line.split("\t")[1]).split(" "))
            if expect is None or addr != expect:
                raise ValueError("continuation does not tile: %r" % line)
            expect = addr + nbytes
            continue
        parsed = _parse_line(line)
        addr = int(parsed[0], 16)
        if expect is not None and addr != expect and not (
                prev_shown == 7 and expect < addr <= expect + 8):
            raise ValueError("instruction addresses do not tile: %r" % line)
        prev_shown = len(parsed[1].split(" "))
        expect = addr + prev_shown
        out.append(parsed)
    return out


def _elf_span(data, sec, what):
    offset, size = sec[4], sec[5]
    if offset > len(data) or size > len(data) - offset:
        raise ValueError("%s span is outside the image" % what)


def _elf_sections(data):
    """Section name -> (name offset, type, addr, offset, size,
    entsize), whole -- the merged elf_sections() shape."""
    data = _data(data, "ELF image")
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("ELF image has no ELF header")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError("ELF image is not 64-bit little-endian v1")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if e_shentsize != 64 or e_shoff == 0:
        raise ValueError("ELF section header table is not exact")
    if e_shoff > len(data):
        raise ValueError("ELF section header table is outside the image")

    def header(index):
        off = e_shoff + index * 64
        if off + 64 > len(data):
            raise ValueError("ELF section header %d is truncated" % index)
        return struct.unpack_from("<IIQQQQIIQQ", data, off)

    first = header(0)
    if e_shnum == 0:
        e_shnum = first[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = first[6]
    _int(e_shnum, "section count", 1, 1 << 20)
    _int(e_shstrndx, "section-name table index", 0, e_shnum - 1)
    if e_shoff + e_shnum * 64 > len(data):
        raise ValueError("ELF section header table is truncated")
    raw = [header(i) for i in range(e_shnum)]
    strtab = raw[e_shstrndx]
    if strtab[1] != 3:
        raise ValueError("section-name table is not a string table")
    _elf_span(data, strtab, "section-name table")
    str_off, str_size = strtab[4], strtab[5]
    secs = {}
    for nm, typ, flags, addr, offset, size, _link, _info, _align, entsize \
            in raw:
        _int(nm, "section name offset", 0, max(str_size - 1, 0))
        if str_size == 0 and nm != 0:
            raise ValueError("section name offset escapes the string table")
        end = data.find(b"\x00", str_off + nm, str_off + str_size)
        if end < 0:
            raise ValueError("section name is not NUL-terminated")
        try:
            name = data[str_off + nm:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("section name is not ASCII") from exc
        _text(name, "section name")
        if name in secs:
            raise ValueError("duplicate section name: %r" % name)
        if addr + size > _U64 + 1:
            raise ValueError("section %r span wraps past u64" % name)
        if typ != 8:  # not SHT_NOBITS: file-backed span must be inside
            _elf_span(data, (nm, typ, flags, addr, offset, size),
                      "section %r" % name)
        secs[name] = (nm, typ, addr, offset, size, entsize)
    return secs



def _leb(data, p, signed):
    data = _data(data, "LEB128 data")
    _int(p, "LEB128 offset", 0, len(data) - 1)
    result = 0
    shift = 0
    start = p
    while True:
        if p - start >= 10:
            raise ValueError("LEB128 value is overlong")
        byte = data[p]
        p += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
        if p >= len(data):
            raise ValueError("LEB128 value is truncated")
    if signed:
        if byte & 0x40:
            result -= 1 << shift
        if not -(1 << 63) <= result < (1 << 63):
            raise ValueError("signed LEB128 value escapes i64")
        probe, rest = result, bytearray()
        while True:
            byte = probe & 0x7F
            probe >>= 7
            if (probe == 0 and not byte & 0x40) \
                    or (probe == -1 and byte & 0x40):
                rest.append(byte)
                break
            rest.append(byte | 0x80)
        if bytes(rest) != data[start:p]:
            raise ValueError("signed LEB128 value is not minimal")
    else:
        if result > _U64:
            raise ValueError("unsigned LEB128 value escapes u64")
        if p - start > 1 and data[p - 1] == 0:
            raise ValueError("unsigned LEB128 value is not minimal")
    return result, p



def _uleb(data, pos):
    return _leb(data, pos, False)


def _sleb(data, pos):
    return _leb(data, pos, True)


# DWARF encoded-value format sizes (uleb/sleb formats are variable).
ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
            0x0A: 2, 0x0B: 4, 0x0C: 8}


def _enc_value(data, pos, enc):
    data = _data(data, "encoded value data")
    _int(pos, "encoded value offset", 0, len(data))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return _uleb(data, pos)
    if fmt == 0x09:
        return _sleb(data, pos)
    if fmt not in ENC_SIZE:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    size = ENC_SIZE[fmt]
    if pos + size > len(data):
        raise ValueError("encoded value is truncated")
    return int.from_bytes(data[pos:pos + size], "little",
                          signed=fmt in (0x0A, 0x0B, 0x0C)), pos + size


def _parse_eh_frame(data, base_va):
    """FDEs as (init, init + range) from exact .eh_frame section bytes.

    CIE pointer is relative to the CIE_id field (rec+4, not rec).
    Version-1 CIEs carry the return-address register as a single byte.
    Code/data alignment and return-address register come BEFORE the 'z'
    augmentation data.  Records tile the section exactly; a CIE whose
    FDE encoding is not pcrel sdata4 (0x1b), an unknown CIE reference,
    an empty FDE range, or garbage after the zero terminator raises.
    """
    data = _data(data, ".eh_frame data")
    _va(base_va, ".eh_frame base address")
    fdes, cies, pos, n = [], {}, 0, len(data)
    while pos < n:
        if pos + 4 > n:
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            if any(data[pos:n]):
                raise ValueError(".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(".eh_frame extended length is not exact here")
        if length < 4 or pos + 4 + length > n:
            raise ValueError(".eh_frame record escapes the section")
        rec_end = pos + 4 + length
        cie_id = struct.unpack_from("<I", data, pos + 4)[0]
        if cie_id == 0:
            body = pos + 8
            if body >= rec_end:
                raise ValueError("CIE record is truncated")
            version = data[body]
            body += 1
            if version not in (1, 3):
                raise ValueError("CIE version is not exact: %r" % version)
            aug_end = data.find(b"\x00", body, rec_end)
            if aug_end < 0:
                raise ValueError("CIE augmentation is not NUL-terminated")
            try:
                aug = data[body:aug_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CIE augmentation is not ASCII") from exc
            _text(aug, "CIE augmentation")
            body = aug_end + 1
            _, body = _uleb(data, body)
            _, body = _sleb(data, body)
            if version == 1:
                body += 1
            else:
                _, body = _uleb(data, body)
            if body > rec_end:
                raise ValueError("CIE record is truncated")
            fde_enc = None
            if aug.startswith("z"):
                alen, body = _uleb(data, body)
                adata = data[body:body + alen]
                if len(adata) != alen or body + alen > rec_end:
                    raise ValueError("CIE augmentation data escapes record")
                q = 0
                for ch in aug[1:]:
                    if ch == "R":
                        if q >= alen:
                            raise ValueError("CIE FDE encoding is truncated")
                        fde_enc = adata[q]
                        q += 1
                    elif ch == "P":
                        if q >= alen:
                            raise ValueError("CIE personality is truncated")
                        penc = adata[q]
                        q += 1
                        _, q = _enc_value(adata, q, penc)
                        if q > alen:
                            raise ValueError("CIE personality escapes record")
                    elif ch in "Lb":
                        if q >= alen:
                            raise ValueError("CIE augmentation is truncated")
                        q += 1
                    elif ch == "e":
                        if q + 2 > alen:
                            raise ValueError("CIE augmentation is truncated")
                        q += 2
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                if q != alen:
                    raise ValueError("CIE augmentation length mismatch")
                body += alen
            elif aug:
                raise ValueError("unknown CIE augmentation: %r" % aug)
            if fde_enc != 0x1B:
                raise ValueError("CIE FDE encoding is not pcrel sdata4: "
                                 "%r" % (fde_enc,))
            cies[pos] = fde_enc
        else:
            cie_addr = (pos + 4) - cie_id
            if cie_addr not in cies:
                raise ValueError("FDE references an unknown CIE at %#x" % pos)
            if pos + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field = pos + 8
            loc = struct.unpack_from("<i", data, field)[0] + field + base_va
            rng = struct.unpack_from("<I", data, field + 4)[0]
            _range_pair(loc, loc + rng, "FDE range")
            fdes.append((loc, loc + rng))
        pos = rec_end
    return fdes



























def _require(cond, msg):
    """One verdict identity: exact bool condition, exact str message."""
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "verdict requires exact bool condition and str message")
    if not cond:
        raise ValueError(msg)

















def _sections(data):
    """ELF sections plus the header identity the mappings rely on."""
    data = _data(data, "ELF image")
    sections = _elf_sections(data)
    machine, version = struct.unpack_from("<HI", data, 18)
    if machine != 62 or version != 1:
        raise ValueError("ELF image is not x86-64 v1")
    for needed in (".text", ".eh_frame", ".rela.dyn"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    _nm, _tt, text_addr, text_off, text_size, _e = sections[".text"]
    # The old verifier hard-coded the va - 0x1000 mapping and
    # never checked it; main() additionally requires .text and
    # .rela.dyn to be the recorded slices exactly.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, exact."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _nm, _typ, _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]




def _packet_dir(packet_dir):
    """Packet directory as a Path: a str assignment is
    accepted exactly, anything else refused."""
    _path(packet_dir, "packet path")
    return Path(packet_dir)


def _packet():
    return _packet_dir(PACKET_DIR)



def _instruction_addrs(lines):
    """Instruction addresses of a stored objdump exhibit, headers
    and continuations validated exactly.  Continuation byte
    lines are not instructions, exactly as the recorded counts
    count them."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    out = []
    seen_insn = False
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line):
            if seen_insn:
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            if not seen_insn:
                raise ValueError("continuation has no instruction")
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical")
            continue
        parsed = _parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        seen_insn = True
        out.append(int(parsed[0], 16))
    if not out:
        raise ValueError("objdump exhibit has no instruction")
    return out














def _check_manifest(packet_dir=None):
    """MANIFEST.sha256 identity: the eight recorded entries
    in order, digests recomputed through the symlink-refusing
    reader, paths confined to the packet and its tools/tests
    siblings.  The old verifier split lines on whitespace and
    followed symlinks."""
    packet = _packet() if packet_dir is None else _packet_dir(packet_dir)
    _validate_tables()
    entries = _manifest_entries(_decode_text(
        _read_file(packet / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    if [name for _digest, name in entries] != MANIFEST_NAMES:
        raise ValueError("MANIFEST.sha256 entries are not exact")
    for digest, name in entries:
        path = Path(os.path.normpath(packet / name))
        got = hashlib.sha256(
            _read_file(path, "MANIFEST entry")).hexdigest()
        if got != digest:
            raise ValueError("MANIFEST digest mismatch: %s" % name)
    return len(entries)













def _exhibit_tuples(lines, start, stop, claimed):
    """Strict tuples tiling one excerpt exactly.  Continuation byte
    lines merge into their instruction and must tile its address;
    any gap, reordering, duplicate or malformed line is refused
    instead of being silently dropped by the old tab-split counter,
    which counted any line whose third field was non-empty."""
    _range_pair(start, stop, "excerpt range")
    claimed = _data(claimed, "hex exhibit")
    if len(claimed) != stop - start:
        raise ValueError("hex exhibit length is not exact")
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    strict = []
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line):
            if strict:
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            if not strict:
                raise ValueError("continuation has no instruction")
            addr_text, byte_text, mnemonic, operands = strict[-1]
            addr = int(addr_text, 16)
            shown = byte_text.split(" ")
            cont_addr = int(cont.group(1), 16)
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical")
            if cont_addr != addr + len(shown):
                raise ValueError("continuation does not tile: %r" % line)
            cont_bytes = _strip_strict(line.split("\t")[1]).split(" ")
            strict[-1] = (addr_text, " ".join(shown + cont_bytes),
                          mnemonic, operands)
            continue
        parsed = _parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        strict.append(parsed)
    expect = start
    rows = []
    for i, (addr_text, byte_text, mn, op) in enumerate(strict):
        addr = int(addr_text, 16)
        if addr != expect and not (
                rows and len(rows[-1][1].split(" ")) == 7
                and expect < addr <= expect + 8):
            raise ValueError("instruction addresses do not tile: "
                             "%#x != %#x" % (addr, expect))
        if rows and addr != expect:
            # Previous column was truncated at seven bytes; expand
            # it to the full instruction, verified against the hex.
            p_addr, _p_bytes, p_mn, p_op = rows[-1]
            full = claimed[int(p_addr, 16) - start:addr - start]
            if len(full) > 15:
                raise ValueError("instruction overlong at %s" % p_addr)
            rows[-1] = (p_addr, " ".join("%02x" % b for b in full),
                        p_mn, p_op)
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if addr + len(shown) > stop:
            raise ValueError("instruction range escapes the excerpt")
        if claimed[addr - start:addr - start + len(shown)] != shown:
            raise ValueError("objdump bytes != hex exhibit at %#x"
                             % addr)
        rows.append((addr_text, byte_text, mn, op))
        expect = addr + len(shown)
    if expect != stop and not (
            rows and len(rows[-1][1].split(" ")) == 7
            and expect < stop <= expect + 8):
        raise ValueError("objdump exhibit does not tile its range")
    if expect != stop:
        p_addr, _p_bytes, p_mn, p_op = rows[-1]
        full = claimed[int(p_addr, 16) - start:stop - start]
        rows[-1] = (p_addr, " ".join("%02x" % b for b in full),
                    p_mn, p_op)
    return rows


def _parse_body(lines, claimed=None, start=None, end=None):
    """(call sites, jump (site, target) pairs, bare ret sites)
    from whole-FDE objdump lines of one claimed FDE,
    parsed exactly.

    The old check regex-counted `call` mnemonics and jump
    targets over subprocess objdump output, so a line with a
    re-spelled address, bytes that do not match the binary,
    or an operand target disagreeing with the rel8/rel32 in
    its own byte column was counted unchecked. Here every
    line must be a header/label, a continuation tiling the
    previous instruction, or a strict instruction line inside
    the FDE at a strictly increasing address whose shown
    bytes match the claimed body bytes (when given); a direct
    call/jump target must agree with its own displacement.
    Census semantics are preserved: every `call` mnemonic
    line is a call site and every j* line with a hex operand
    target is a jump, exactly as the old regexes counted."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    if start is None or end is None:
        raise ValueError("FDE range must be explicit")
    _range_pair(start, end, "FDE range")
    if claimed is not None:
        claimed = _data(claimed, "FDE bytes")
        if len(claimed) != end - start:
            raise ValueError("FDE bytes length is not exact")
    calls, jumps, rets = [], [], []
    prev_addr = None
    expect = None
    seen_insn = False
    for line in lines:
        _text(line, "objdump line")
        if line == "...":
            expect = None
            continue
        bad = re.match(
            r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *"
            r"\t\(bad\)\Z", line)
        if bad:
            addr = int(bad.group(1), 16)
            if not start <= addr < end or (
                    prev_addr is not None and addr <= prev_addr):
                raise ValueError("objdump (bad) line is not exact: %r"
                                 % (line,))
            shown = bytes.fromhex(bad.group(2).replace(" ", ""))
            if claimed is not None and claimed[
                    addr - start:
                    addr - start + len(shown)] != shown:
                raise ValueError("objdump bytes != binary at %#x" % addr)
            seen_insn = True
            prev_addr = addr
            expect = addr + len(shown)
            continue
        if _is_header(line):
            if seen_insn and not _LABEL_RE.match(line):
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            if expect is None:
                raise ValueError("continuation has no instruction")
            cont_addr = int(cont.group(1), 16)
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical")
            cont_bytes = bytes.fromhex(
                _strip_strict(line.split("\t")[1]).replace(" ", ""))
            if cont_addr != expect:
                raise ValueError("continuation does not tile: %r" % line)
            if claimed is not None and claimed[
                    cont_addr - start:
                    cont_addr - start + len(cont_bytes)] != cont_bytes:
                raise ValueError("objdump bytes != binary at %#x"
                                 % cont_addr)
            expect = cont_addr + len(cont_bytes)
            continue
        parsed = _parse_line(line)
        if parsed is None:
            raise ValueError("objdump line is not an instruction: %r"
                             % (line,))
        addr_text, byte_text, mnemonic, operands = parsed
        addr = int(addr_text, 16)
        if not start <= addr < end:
            raise ValueError("objdump instruction outside the FDE: %r"
                             % (line,))
        if prev_addr is not None and addr <= prev_addr:
            raise ValueError("objdump addresses do not increase: %r"
                             % (line,))
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if claimed is not None and claimed[
                addr - start:addr - start + len(shown)] != shown:
            raise ValueError("objdump bytes != binary at %#x" % addr)
        seen_insn = True
        prev_addr = addr
        expect = addr + len(shown)
        target_text = operands.split(" ", 1)[0] if operands else ""
        if mnemonic == "call":
            calls.append(addr)
            if re.fullmatch(r"[0-9a-f]+", target_text):
                if len(shown) < 5 or shown[0] != 0xE8:
                    raise ValueError(
                        "direct call byte column is not E8 rel32: %r"
                        % (line,))
                rel = struct.unpack("<i", shown[1:5])[0]
                if addr + 5 + rel != int(target_text, 16):
                    raise ValueError(
                        "direct call rel32 != operand target: %r"
                        % (line,))
        elif re.fullmatch(r"j\w+", mnemonic) and re.fullmatch(
                r"[0-9a-f]+", target_text):
            target = int(target_text, 16)
            if shown[0] in (0xE8, 0xE9) and len(shown) >= 5:
                rel = struct.unpack("<i", shown[1:5])[0]
                if addr + 5 + rel != target:
                    raise ValueError(
                        "direct jump rel32 != operand target: %r"
                        % (line,))
            elif shown[0] == 0x0F and len(shown) >= 6 and                     0x80 <= shown[1] <= 0x8F:
                rel = struct.unpack("<i", shown[2:6])[0]
                if addr + 6 + rel != target:
                    raise ValueError(
                        "conditional jump rel32 != operand target: %r"
                        % (line,))
            elif shown[0] == 0xEB or 0x70 <= shown[0] <= 0x7F:
                if len(shown) != 2:
                    raise ValueError(
                        "short jump byte column is not rel8: %r"
                        % (line,))
                rel = struct.unpack("<b", shown[1:2])[0]
                if addr + 2 + rel != target:
                    raise ValueError(
                        "short jump rel8 != operand target: %r"
                        % (line,))
            jumps.append((addr, target))
        elif mnemonic == "ret" and not operands:
            rets.append(addr)
    if not seen_insn:
        raise ValueError("objdump output has no instruction")
    return calls, jumps, rets













def _validate_tables():
    _path(ROOT, "repo path"); _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if not str(PACKET).endswith(os.path.join(
            "research", "work-items", SLUG)):
        raise ValueError("PACKET table is not exact")
    if SLUG != "RE-001-node115-lu-leaf-rebalance":
        raise ValueError("SLUG table is not exact")
    if BINARY_SHA256 != _SHA_EXACT or SHA != _SHA_EXACT \
            or not _DIGEST_RE.match(BINARY_SHA256):
        raise ValueError("BINARY_SHA256 table is not exact")
    if BINARY_SIZE != 105896032 or SIZE != BINARY_SIZE:
        raise ValueError("BINARY_SIZE table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_LEN) != (0x1419300, 0x1418300,
                                         0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8,
                                              60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if (FDE_START, FDE_END, RET_ADDR) != (0x4D24790, 0x4D24F68,
                                          0x4D24A46):
        raise ValueError("FDE table is not exact")
    if FDE_SHA256 != ("01c9a71131bfd73b82c18f003c8eaef6d6916568be"
                      "522e6f8dcbb27df46349c1") \
            or BODY_SHA256 != ("e04c61b08e03affa861426c717e4fa2b59"
                               "bce128e0dca02eee4c06bbff1ddc0a"):
        raise ValueError("FDE digest table is not exact")
    if (BODY_BYTES, TAIL_BYTES, TOTAL_INSTRS, BODY_INSTRS,
            TAIL_INSTRS, NOPS) != (695, 1313, 467, 168, 299, 5):
        raise ValueError("count table is not exact")
    if BODY_BYTES + TAIL_BYTES != FDE_END - FDE_START:
        raise ValueError("body/tail split is not exact")
    if RET_ADDR != FDE_START + BODY_BYTES - 1:
        raise ValueError("ret address is not exact")
    if EXHIBITS != _EXHIBITS_EXACT:
        raise ValueError("EXHIBITS table is not exact")
    if SPOT_CHECKS != _SPOT_CHECKS_EXACT or len(SPOT_CHECKS) != 22:
        raise ValueError("SPOT_CHECKS table is not exact")
    if GOT_CHECKS != _GOT_CHECKS_EXACT or len(GOT_CHECKS) != 5:
        raise ValueError("GOT_CHECKS table is not exact")
    if LOCATIONS != _LOCATIONS_EXACT or len(LOCATIONS) != 2:
        raise ValueError("LOCATIONS table is not exact")
    if E8_CALLERS != _E8_CALLERS_EXACT or len(E8_CALLERS) != 2:
        raise ValueError("E8_CALLERS table is not exact")
    if HELPER_FDES != _HELPER_FDES_EXACT or len(HELPER_FDES) != 3:
        raise ValueError("HELPER_FDES table is not exact")
    if MANIFEST_FILES != _MANIFEST_FILES_EXACT:
        raise ValueError("MANIFEST_FILES table is not exact")
    if MANIFEST_NAMES != MANIFEST_FILES:
        raise ValueError("MANIFEST_NAMES table is not exact")
    names = list(EXHIBITS)
    if names != ["fde4790"]:
        raise ValueError("EXHIBITS names are not exact")
    for name, (lo, hi, nbytes, nstrict) in EXHIBITS.items():
        _label(name, "exhibit name"); _range_pair(lo, hi, name)
        if nbytes != hi - lo or nstrict != TOTAL_INSTRS:
            raise ValueError("exhibit counts are not exact: %s" % name)
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("exhibit is outside .text: %s" % name)
        if (lo, hi) != (FDE_START, FDE_END):
            raise ValueError("exhibit is not the leaf FDE: %s" % name)
    for addr, needle in SPOT_CHECKS:
        _va(addr, "spot-check address"); _label(needle, "spot needle")
        if not FDE_START <= addr < FDE_END:
            raise ValueError("spot check is outside the FDE")
    if len({addr for addr, _n in SPOT_CHECKS}) != len(SPOT_CHECKS):
        raise ValueError("spot-check addresses are not exact")
    for slot, want in GOT_CHECKS.items():
        _va(slot, "GOT slot"); _label(want, "GOT target")
    for loc_va, fields in LOCATIONS.items():
        _va(loc_va, "Location address")
        if type(fields) is not tuple or len(fields) != 4:
            raise ValueError("LOCATIONS table is not exact")
        _va(fields[0], "Location file address")
        for value in fields[1:]:
            _int(value, "Location field", 1, 1 << 32)
    for site, shown in E8_CALLERS.items():
        _va(site, "E8 caller site")
        if type(shown) is not str \
                or not re.fullmatch(r"e8[0-9a-f]{8}", shown):
            raise ValueError("E8 caller bytes are not exact")
        rel = struct.unpack("<i", bytes.fromhex(shown)[1:5])[0]
        if site + 5 + rel != FDE_START:
            raise ValueError("E8 caller does not target the leaf op")
    for label, (lo, hi) in HELPER_FDES.items():
        _label(label, "helper label"); _range_pair(lo, hi, label)
        if lo < FDE_END and FDE_START < hi:
            raise ValueError("helper overlaps the leaf FDE: %s" % label)
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump"),
                        (RETS, "ret")):
        if type(table) is not dict or set(table) != set(names):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi = EXHIBITS[name][0], EXHIBITS[name][1]
            if type(rows) is not tuple:
                raise ValueError(what + " table is not exact")
            sites = []
            for row in rows:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not lo <= site < hi:
                    raise ValueError(what + " site is outside its "
                                     "exhibit")
                if type(row) is tuple:
                    if len(row) != 2:
                        raise ValueError(what + " table is not exact")
                    _va(row[1], what + " target")
                sites.append(site)
            if sites != sorted(sites) or len(set(sites)) != len(sites):
                raise ValueError(what + " table is not exact")
    if {n: len(r) for n, r in CALL_SITES.items()} != {"fde4790": 16}:
        raise ValueError("call table is not exact")
    if {n: len(r) for n, r in JUMPS.items()} != {"fde4790": 39}:
        raise ValueError("jump table is not exact")
    if {n: len(r) for n, r in RETS.items()} != {"fde4790": 1}:
        raise ValueError("ret table is not exact")
    if RETS["fde4790"] != (RET_ADDR,):
        raise ValueError("ret table is not exact")
    if (type(MANIFEST_FILES) is not list or len(MANIFEST_FILES) != 8
            or len(set(MANIFEST_FILES)) != 8 or any(
                type(name) is not str or not name
                for name in MANIFEST_FILES)):
        raise ValueError("MANIFEST_FILES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered headline number, caller, GOT slot or
    Location fact is refused instead of the old verifier reading
    only the leaf_op headline tuple out of records.json."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    leaf = rec["leaf_op"]
    _require((leaf["start"], leaf["end"]) == (hex(FDE_START),
                                              hex(FDE_END))
             and leaf["bytes"] == FDE_END - FDE_START
             and leaf["body_bytes"] == BODY_BYTES
             and leaf["tail_bytes"] == TAIL_BYTES
             and leaf["total_instructions"] == TOTAL_INSTRS
             and leaf["body_instructions"] == BODY_INSTRS
             and leaf["tail_instructions"] == TAIL_INSTRS
             and leaf["nops"] == NOPS
             and leaf["full_sha256"] == FDE_SHA256
             and leaf["body_sha256"] == BODY_SHA256
             and leaf["body_end_ret"] == hex(RET_ADDR),
             "records leaf_op is not exact")
    _require(rec["binary"]["sha256"] == BINARY_SHA256
             and rec["binary"]["size"] == BINARY_SIZE
             and rec["got_sites"] == 0
             and rec["task"] == SLUG,
             "records headline is not exact")
    _require([row["address"] for row in rec["direct_e8_callers"]]
             == [hex(site) for site in sorted(E8_CALLERS)],
             "records E8 callers are not exact")
    return rec


def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: one lowercase unspaced
    hex line plus one newline, pinned length.  The old reader
    strip()ed a path-followed read and bytes.fromhex() took any
    case/spacing/wrapping, so those spellings all aliased the
    recorded spelling."""
    what = "%s.hex" % name
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not re.fullmatch(r"[0-9a-f]+\n", text):
        raise ValueError(
            "%s is not one lowercase unspaced hex line" % what)
    claimed = bytes.fromhex(text[:-1])
    if len(claimed) != hi - lo:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _stored_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier regex-matched a path-followed read and
    silently dropped every line the regex missed."""
    packet = _packet_dir(packet)
    what = "%s.objdump.txt" % name
    text = _decode_text(_read_file(packet / what, what), what)
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("%s ending is not exact" % what)
    return text[:-1].split("\n")


def _check_packet(packet):
    """Packet exhibit/records identity, without the binary:
    (records, {name: pinned bytes}, {name: objdump lines}) after
    exact validation.  The recorded 467 total counts the 70
    continuation byte lines exactly as the old address regex
    counted them; they merge into 397 instructions (body 168 =
    144 + 24 continuations, tail 299 = 253 + 46)."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    pinned, all_lines = {}, {}
    for name, (lo, hi, _nbytes, strict) in EXHIBITS.items():
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        _require(hashlib.sha256(claimed).hexdigest() == FDE_SHA256,
                 "%s.hex digest is not exact" % name)
        _require(hashlib.sha256(claimed[:BODY_BYTES]).hexdigest()
                 == BODY_SHA256 and claimed[BODY_BYTES - 1] == 0xC3,
                 "%s.hex body digest/ret is not exact" % name)
        lines = _stored_lines(packet, name)
        addrs = _instruction_addrs(lines)
        cont = [line for line in lines if _CONT_RE.match(line)]
        _require(len(addrs) + len(cont) == strict
                 and len(addrs) == 397 and len(cont) == 70,
                 "%s.objdump.txt strict count is not exact" % name)
        body_lines = sum(
            1 for line in lines
            if re.match(r" *([0-9a-f]+):\t", line)
            and int(re.match(r" *([0-9a-f]+):\t", line).group(1), 16)
            < RET_ADDR + 1)
        _require(body_lines == BODY_INSTRS
                 and strict - body_lines == TAIL_INSTRS,
                 "%s.objdump.txt body/tail split is not exact" % name)
        rows = _exhibit_tuples(lines, lo, hi, claimed)
        _require(len(rows) == 397,
                 "%s.objdump.txt row count is not exact" % name)
        nops = [row for row in rows
                if row[2] == "nop" or row[3].startswith("nop ")
                or " nop " in row[3]]
        _require(len(nops) == NOPS,
                 "%s.objdump.txt nop count is not exact" % name)
        by_addr = {}
        for line in lines:
            match = re.match(r" *([0-9a-f]+):\t", line)
            if match and not _CONT_RE.match(line):
                by_addr[int(match.group(1), 16)] = line
        for addr, needle in SPOT_CHECKS:
            _require(addr in by_addr and needle in by_addr[addr],
                     "spot check is not exact at %#x" % addr)
        calls, jumps, rets = _parse_body(lines, claimed, lo, hi)
        _require(calls == list(CALL_SITES[name]),
                 "%s exhibited call sites are not exact" % name)
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(rets == list(RETS[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        for addr_text, byte_text, _mn, operands in rows:
            match = re.search(r"# ([0-9a-f]+) <", operands)
            if match:
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                _require(len(shown) >= 4
                         and int(addr_text, 16) + len(shown)
                         + struct.unpack("<i", shown[-4:])[0]
                         == int(match.group(1), 16),
                         "%s comment target is not exact at %s"
                         % (name, addr_text))
        pinned[name] = claimed
        all_lines[name] = lines
    return records, pinned, all_lines


def _mapped_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the
    old verifier assumed va - 0x1000 / va - 0x2000 / va without
    checking any of them against the ELF."""
    _va(va, what + " address")
    _int(size, what + " size", 1, _U64)
    hits = [name for name, (_nm, _typ, addr, off, sec_size, _e)
            in sections.items()
            if addr - off == delta and addr <= va
            and va + size <= addr + sec_size]
    if not hits:
        raise ValueError("%s address is in no section with the "
                         "recorded mapping: %#x" % (what, va))
    return va - delta


def fail(msg):
    # Merged exact-str guard, preserved: a non-str message (123,
    # None) was printed/recorded unchecked, so the failure record
    # itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    raise AssertionError(msg)


def _image_at(path, what="binary"):
    return _read_file(_path(path, what + " path"), what)


def text_range(binary_path):
    """(.text address, offset, size) read from the ELF itself,
    exact recorded slice; the old helper parsed readelf text and
    took the first .text-shaped line pair it found."""
    image = _image_at(binary_path)
    sections = _sections(image)
    _nm, _typ, addr, off, size, _e = sections[".text"]
    if (addr, off, size) != (TEXT_VA, TEXT_OFF, TEXT_LEN):
        raise ValueError(".text slice is not the recorded slice")
    return addr, off, size


_RELA_TYPES = {0: "R_X86_64_NONE", 1: "R_X86_64_64",
               6: "R_X86_64_GLOB_DAT", 7: "R_X86_64_JUMP_SLOT",
               8: "R_X86_64_RELATIVE", 37: "R_X86_64_IRELATIVE"}


def _dynstr_text(dynstr, offset, what):
    _int(offset, what + " offset", 0, max(len(dynstr) - 1, 0))
    end = dynstr.find(b"\x00", offset)
    if end < 0:
        raise ValueError("%s is not NUL-terminated" % what)
    try:
        return _text(dynstr[offset:end].decode("ascii"), what)
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not ASCII" % what) from exc


def _verneed_map(data, off, size, dynstr):
    """vna_other -> version name from .gnu.version_r, exact."""
    data = _data(data, "verneed data")
    _int(off, "verneed offset", 0, len(data))
    _int(size, "verneed size", 0, len(data) - off)
    out = {}
    pos, end = off, off + size
    while pos < end:
        if pos + 16 > end:
            raise ValueError("verneed record is truncated")
        _ver, _cnt, _file, aux, nxt = struct.unpack_from(
            "<HHIII", data, pos)
        if aux == 0:
            raise ValueError("verneed record has no vernaux")
        apos = pos + aux
        while True:
            if apos + 16 > end:
                raise ValueError("vernaux record is truncated")
            _hash, _flags, other, name_off, anext = \
                struct.unpack_from("<IHHII", data, apos)
            name = _dynstr_text(dynstr, name_off, "version name")
            if other in out and out[other] != name:
                raise ValueError("duplicate version index: %d" % other)
            out[other] = name
            if anext == 0:
                break
            apos += anext
            if apos >= end:
                raise ValueError("vernaux chain escapes the section")
        if nxt == 0:
            break
        pos += nxt
        if pos >= end:
            raise ValueError("verneed chain escapes the section")
    return out


def _rela_rows(image):
    """slot -> (type name, symbol@version or None, addend) for
    .rela.dyn, parsed in-process; duplicate slots refused.  The
    old verifier parsed readelf text, let a later line overwrite
    an earlier slot, and substring-matched the raw line."""
    image = _data(image, "ELF image")
    sections = _sections(image)
    rela = sections[".rela.dyn"]
    if (rela[3], rela[4], rela[5]) != (RELA_OFF, RELA_SIZE, 24):
        raise ValueError(".rela.dyn slice is not exact")
    for needed in (".dynsym", ".dynstr"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    _nm, _typ, _addr, sym_off, sym_size, sym_ent = sections[".dynsym"]
    if sym_ent != 24 or sym_size % sym_ent:
        raise ValueError(".dynsym entry identity is not exact")
    _nm, _typ, _addr, str_off, str_size, _e = sections[".dynstr"]
    dynstr = image[str_off:str_off + str_size]
    versions = {}
    versym = []
    if ".gnu.version_r" in sections and ".gnu.version" in sections:
        _nm, _typ, _addr, vr_off, vr_size, _e = \
            sections[".gnu.version_r"]
        versions = _verneed_map(image, vr_off, vr_size, dynstr)
        _nm, _typ, _addr, vs_off, vs_size, _e = \
            sections[".gnu.version"]
        if vs_size % 2:
            raise ValueError(".gnu.version identity is not exact")
        versym = [struct.unpack_from("<H", image, vs_off + 2 * i)[0]
                  for i in range(vs_size // 2)]

    def symbol(index):
        if index == 0:
            return None
        if index >= sym_size // sym_ent:
            raise ValueError("relocation symbol index escapes .dynsym")
        name_off = struct.unpack_from(
            "<I", image, sym_off + index * sym_ent)[0]
        name = _dynstr_text(dynstr, name_off, "symbol name")
        if index < len(versym):
            other = versym[index] & 0x7FFF
            if other in versions:
                return "%s@%s" % (name, versions[other])
        return name

    rows = {}
    entries = _rela_entries(image)
    if len(entries) != EXPECT_RELA:
        raise ValueError(".rela.dyn count is not exact")
    for offset, info, addend in entries:
        if offset in rows:
            raise ValueError(".rela.dyn has duplicate offsets")
        rtype = info & 0xFFFFFFFF
        rows[offset] = (_RELA_TYPES.get(rtype, "R_X86_64_%d" % rtype),
                        symbol(info >> 32), addend)
    return rows


def relocations(binary_path):
    """(text, {slot: (type, addend hex or None, raw line)}) --
    the merged shape, now read in-process through the identity
    reader instead of readelf text."""
    image = _image_at(binary_path)
    rows = _rela_rows(image)
    lines, out = [], {}
    for slot in sorted(rows):
        typ, sym, addend = rows[slot]
        raw = "%x %s %s %x" % (slot, typ, sym or "", addend)
        lines.append(raw)
        out[slot] = (typ, "%x" % addend if sym is None else None, raw)
    return "\n".join(lines), out


def _e8_census_scan(text_bytes, text_va, target):
    """Every-position E8 census over .text, bounds-safe: the old
    scan stopped five bytes early through range(len - 5) and
    read the displacement of a truncated tail unchecked."""
    text_bytes = _data(text_bytes, "census bytes")
    _va(text_va, "census address"); _va(target, "census target")
    found = {}
    for i in range(max(len(text_bytes) - 4, 0)):
        if text_bytes[i] == 0xE8:
            rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
            va = text_va + i
            if va + 5 + rel == target:
                found[va] = text_bytes[i:i + 5].hex()
    return found


def _regen_rows(binary_path, start, stop):
    """Regenerated objdump rows (addr, byte text, mnemonic text)
    for [start, stop), parsed exactly with continuations merged;
    a malformed instruction-like line raises instead of being
    dropped."""
    _range_pair(start, stop, "objdump range")
    path = _path(binary_path, "binary path")
    out = subprocess.run(
        ["objdump", "-d", "-Mintel", "--start-address=%s" % hex(start),
         "--stop-address=%s" % hex(stop), path],
        capture_output=True, text=True, check=True).stdout
    lines = []
    for ln in out.splitlines():
        if _is_header(ln):
            continue
        cont = _CONT_RE.match(ln)
        if cont:
            if not lines:
                raise ValueError("objdump continuation has no "
                                 "instruction: %r" % (ln,))
            addr, byte_text, mnemonic = lines[-1]
            cont_bytes = _strip_strict(ln.split("\t")[1])
            if int(cont.group(1), 16) != addr + len(byte_text.split(" ")):
                raise ValueError("objdump continuation does not tile: %r"
                                 % (ln,))
            lines[-1] = (addr, byte_text + " " + cont_bytes, mnemonic)
            continue
        parsed = _parse_line(ln)
        if parsed is None:
            raise ValueError("objdump line is not an instruction: %r"
                             % (ln,))
        addr_text, byte_text, mnemonic, operands = parsed
        addr = int(addr_text, 16)
        if not start <= addr < stop:
            raise ValueError("objdump instruction outside the range: %r"
                             % (ln,))
        lines.append((addr, byte_text,
                      mnemonic + (" " + operands if operands else "")))
    if not lines:
        raise ValueError("objdump output has no instruction")
    return lines


def verify(root, packet_dir, binary_path):
    _validate_tables()
    _path(root, "root path")
    packet = _packet_dir(packet_dir)
    try:
        image = _image_at(binary_path)
    except ValueError as exc:
        fail("identity reader %s" % exc)
    if len(image) != BINARY_SIZE:
        fail("binary size %d != %d" % (len(image), BINARY_SIZE))
    if hashlib.sha256(image).hexdigest() != BINARY_SHA256:
        fail("binary digest mismatch")
    try:
        sections = _sections(image)
        text = sections[".text"]
        if (text[2], text[3], text[4]) != (TEXT_VA, TEXT_OFF,
                                           TEXT_LEN):
            raise ValueError(".text slice is not the recorded slice")
        _records, pinned, stored_lines = _check_packet(packet)
        claimed = pinned["fde4790"]
        offset = _mapped_offset(sections, FDE_START,
                                FDE_END - FDE_START, 0x1000, "leaf FDE")
        fde = image[offset:offset + (FDE_END - FDE_START)]
        if fde != claimed:
            fail("packet hex does not match binary FDE bytes")
        if hashlib.sha256(fde).hexdigest() != FDE_SHA256:
            fail("FDE digest mismatch")
        if hashlib.sha256(fde[:BODY_BYTES]).hexdigest() != BODY_SHA256:
            fail("body digest mismatch")
        if fde[BODY_BYTES - 1] != 0xC3:
            fail("body does not end with ret")
        # FDE bounds from .eh_frame itself, not just the constants:
        # the leaf FDE exactly, and every cited helper range at a
        # recorded FDE start, duplicate starts refused.
        fde_map = {}
        eh = sections[".eh_frame"]
        for lo, hi in _parse_eh_frame(
                image[eh[3]:eh[3] + eh[4]], eh[2]):
            if lo in fde_map:
                raise ValueError("duplicate FDE start: %#x" % lo)
            fde_map[lo] = hi
        if fde_map.get(FDE_START) != FDE_END:
            fail("leaf FDE bounds in .eh_frame mismatch")
        for label, (lo, hi) in HELPER_FDES.items():
            if fde_map.get(lo) != hi:
                fail("helper FDE bounds mismatch: %s" % label)
        # Stored objdump regenerates exactly from the binary.
        stored = [(int(a, 16), b.split(),
                   (mn + (" " + op if op else "")))
                  for a, b, mn, op in _exhibit_tuples(
                      stored_lines["fde4790"], FDE_START, FDE_END,
                      claimed)]
        regen = [(a, b.split(), m) for a, b, m in
                 _regen_rows(binary_path, FDE_START, FDE_END)]
        if stored != regen:
            fail("objdump regeneration mismatch")
        # GOT relocations, resolved in-process.
        rows = _rela_rows(image)
        for slot, want in GOT_CHECKS.items():
            typ, sym, addend = rows.get(slot, (None, None, None))
            if "@" in want:
                if sym != want:
                    fail("GOT %#x resolution mismatch: %r" % (slot, sym))
            elif "%x" % (addend or 0) != want or sym is not None:
                fail("GOT %#x addend mismatch: %r" % (slot, addend))
        # Panic Locations: inline len/line/col + file string via
        # the RELATIVE addend, mappings checked against the ELF.
        for loc_va, (file_va, file_len, line_no, col_no) in \
                LOCATIONS.items():
            off = _mapped_offset(sections, loc_va, 24, 0x2000,
                                 "Location")
            _q0, ln, line, col = struct.unpack_from(
                "<QQII", image, off)
            typ, sym, addend = rows.get(loc_va, (None, None, None))
            if addend != file_va or sym is not None:
                fail("Location %#x file addend mismatch" % loc_va)
            if (ln, line, col) != (file_len, line_no, col_no):
                fail("Location %#x fields %r mismatch"
                     % (loc_va, (ln, line, col)))
            str_off = _mapped_offset(sections, file_va, file_len, 0,
                                     "Location file string")
            if image[str_off:str_off + file_len] != (
                    b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
                    b"/library/alloc/src/collections/btree/node.rs"):
                fail("Location %#x file string mismatch" % loc_va)
        # Panic message leading literals (.rodata mapping va).
        for va, literal in (
                (0x9133DB, b"internal error: entered unreachable "
                           b"code: empty internal node"),
                (0x913439, b"assertion failed: src.len() == "
                           b"dst.len()")):
            off = _mapped_offset(sections, va, len(literal), 0,
                                 "panic message")
            if image[off:off + len(literal)] != literal:
                fail("panic message %#x mismatch" % va)
        # Direct E8 caller census over all of .text.
        text_bytes = image[TEXT_OFF:TEXT_OFF + TEXT_LEN]
        found = _e8_census_scan(text_bytes, TEXT_VA, FDE_START)
        if found != E8_CALLERS:
            fail("E8 caller census mismatch: %r" % (found,))
        # No GOT slot resolves to the leaf op.
        if any(addend == FDE_START
               for _typ, _sym, addend in rows.values()):
            fail("unexpected GOT relocation to leaf op")
    except ValueError as exc:
        fail("identity reader %s" % exc)
    print(json.dumps({
        "fde": {"start": hex(FDE_START), "end": hex(FDE_END),
                "bytes": 2008, "body_bytes": BODY_BYTES,
                "tail_bytes": TAIL_BYTES},
        "census": {"e8_callers": len(found), "got_sites": 0},
        "flag": {"store": "0x4d24efa",
                 "condition": "root count == 0"},
        "second_counter": {"offset": "+0xe4",
                           "meaning": "child index in parent"},
    }, indent=2))
    return 0


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    packet_dir = os.path.join(root, "research", "work-items",
                              "RE-001-node115-lu-leaf-rebalance")
    binary_path = os.path.join(root, "artifacts", "node", "115",
                               "hl-node")
    try:
        result = verify(root, packet_dir, binary_path)
        count = _check_manifest(packet_dir)
        if count != 8:
            fail("MANIFEST count %d != 8" % count)
        return result
    except AssertionError as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print("FAIL: identity reader %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
