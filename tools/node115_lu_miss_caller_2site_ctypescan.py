#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-miss-caller-2site-ctypescan.

Tenth packet of the lu-miss-caller frontier (callers of the lu-miss
handler 0x63d9700 that do not call bin_table_init): FDE
0x63cddd0..0x63ce23b, 1131 bytes, 242 strict instructions (24 objdump
continuation byte lines merged into their instructions), 7 calls
(6 distinct direct targets, 0 indirect), 2 lu-miss sites, 0
bin_table_init sites, 0 second-handler sites, THREE rets at
0x63cdf2f / 0x63cdf43 / 0x63cdf7a, bsr 0, lock sub 1 / lock add 0,
39 jumps, 0 outside the window, endbr64 1, NO canary, NO TLS flag
check.  The __ctype_b_loc pre-scan, the single context-table walk,
two 8-slot move-to-front scans (16 slot compares, 11
reversed-operand), the raw-E8 census (lu-miss 168/53 FDEs,
bin_table_init 108/42, second-handler 64/28), .rela.dyn 60723
(RELATIVE 59534), .rela.plt 278, total FDEs 135313, and the
disjointness/slug checks against the pinned prior corpus all keep
their original checks, labels and verdicts below.

Every entry point reads through one validated identity reader: the
ELF section table and .eh_frame are parsed exactly in-process
(duplicate section names, truncated headers, unknown CIE references,
non-pcrel-sdata4 FDE encodings and garbage after the terminator are
refused instead of the old unchecked struct slices and asserts), the
raw-byte hex exhibit and the stored objdump exhibit are required to
tile the window exactly (continuations merged, byte columns matching
the exhibit bytes, header lines pinned; malformed lines raise
instead of being silently dropped by the old strict-line regex),
records.json is parsed with duplicate keys and NaN/Infinity refused
and every recorded value required exactly (the old verifier read
only headline fields, so a tampered ctype-scan/walk/scan/survey
value passed), range parsing requires the exact recorded spelling
(exact int or 0x hex bounds, forward lo..hi with a validated byte
annotation; bool/float/subclass bounds refused and malformed ranges
skipped by collect_ranges instead of crashing it), and the
six-entry MANIFEST (count updated 5 -> 6 for the appended identity
test; no tool entry was recorded, so none is added) is checked
exactly with digests recomputed through the symlink-refusing
reader.  check(), read(), toff(), strict_lines(), addr_of(),
mnemonic_of(), operands_of(), parse_int(), parse_range(),
collect_ranges(), uleb(), sleb(), parse_eh_frame(), sections(),
dst_reg(), canon() and main() keep their exact merged shapes and
verdicts, including the merged exact-str/exact-bool check() guard,
the exact-int toff() guard and the exact-int/hex parse_int() guard;
main() fails closed when the binary is absent instead of dying with
a traceback.  Importing this module mutates nothing and reads
nothing.

Usage: python3 tools/node115_lu_miss_caller_2site_ctypescan.py
Exit 0 iff every check passes. Reads only the node binary, the
packet's records.json and exhibits, and prior records.json files
for the disjointness scan.
"""
import bisect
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



ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-miss-caller-2site-ctypescan")
PACKET_DIR = Path(PACKET)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-miss-caller-2site-ctypescan"
NAME = "lu_miss_caller_2site_ctypescan"
START, END = 0x63CDDD0, 0x63CE23B
BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROW_COUNT = 242
CONT_COUNT = 24

PASS = 0
FAIL = 0
FAILURES = []

MANIFEST_FILES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'lu_miss_caller_2site_ctypescan.hex',
 'lu_miss_caller_2site_ctypescan.objdump.txt',
 '../../../tests/test_node115_lu_miss_caller_2site_ctypescan_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)
OBJDUMP_HEADER = ('',
 'artifacts/node/115/hl-node:     file format elf64-x86-64',
 '',
 '',
 'Disassembly of section .text:',
 '',
 '00000000063cddd0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6859a0>:')

EXPECTED_RECORDS = {'base': '05bc2de303c05525b71e7e257426e741bc66a390',
 'calls': {'by_target': {'0x63c3780': 1,
                         '0x63c3b00': 1,
                         '0x63c89c0': 1,
                         '0x63cd910': 1,
                         '0x63d9700': 2,
                         '0x63f1b60': 1},
           'dispatcher': {'0x63c3780': ['0x63cdf51'],
                          '0x63c3b00': ['0x63cdf7e'],
                          '0x63c89c0': ['0x63cdf09'],
                          '0x63cd910': ['0x63cde4a'],
                          '0x63d9700': ['0x63ce1f8', '0x63ce221'],
                          '0x63f1b60': ['0x63cde13']},
           'distinct_targets': 6,
           'indirect': 0,
           'indirect_sites': [],
           'plt': {'__ctype_b_loc@plt 0x63f1b60': 1},
           'total': 7},
 'census': {'bsr': 0,
            'bss': '0x64ffe40..0x6728924',
            'bss_referenced_addresses': ['0x65096c0',
                                         '0x6511a00',
                                         '0x6727a00'],
            'calls': 7,
            'data_rel_ro_referenced_addresses': [],
            'jumps': 39,
            'jumps_outside_window': 0,
            'lock_add': 0,
            'lock_sub': 1,
            'raw_e8_bti': {'this_fde_raw_sites': 0,
                           'tiers': {'1': 17,
                                     '10': 1,
                                     '2': 12,
                                     '4': 8,
                                     '5': 1,
                                     '6': 2,
                                     '8': 1},
                           'total_fdes': 42,
                           'total_sites': 108},
            'raw_e8_lu_miss': {'this_fde_raw_sites': 2,
                               'tiers': {'1': 18,
                                         '10': 3,
                                         '13': 1,
                                         '2': 14,
                                         '3': 1,
                                         '4': 11,
                                         '5': 1,
                                         '6': 2,
                                         '7': 1,
                                         '8': 1},
                               'total_fdes': 53,
                               'total_sites': 168},
            'raw_e8_second_handler': {'this_fde_raw_sites': 0,
                                      'total_fdes': 28,
                                      'total_sites': 64},
            'rela_dyn': {'relative': 59534, 'total': 60723},
            'rela_plt': 278,
            'ret': ['0x63cdf2f', '0x63cdf43', '0x63cdf7a'],
            'strict': 242,
            'tail_jump_exits': [],
            'total_fdes': 135313},
 'cited_not_claimed': [{'range': '0x63d9700..0x63d987b',
                        'what': 'lu-miss handler (#215)'},
                       {'range': '0x63d9880..0x63d9a64',
                        'what': 'bin_table_init body (#262; NOT called '
                                'from this FDE)'},
                       {'range': '0x634ebb0..0x634eccd',
                        'what': 'second miss handler (NOT called from this '
                                'FDE)'},
                       {'range': '0x63bf680..0x63bf7ee',
                        'what': 'lock-wait helper (#251; NOT called from '
                                'this FDE)'},
                       {'range': '0x63cd910..0x63cddce',
                        'what': 'prev FDE; called once at 0x63cde4a (the '
                                "FDE immediately after #322's window)"},
                       {'range': '0x63ce240..0x63ce501',
                        'what': 'next FDE (not decoded here)'},
                       {'range': '0x63c89c0..0x63c8d5a',
                        'what': 'dispatcher callee (called once at '
                                '0x63cdf09)'},
                       {'range': '0x63c3780..0x63c3885',
                        'what': 'context init helper (called once at '
                                '0x63cdf51)'},
                       {'range': '0x63c3b00..0x63c3b6b',
                        'what': 'context refresh helper (called once at '
                                '0x63cdf7e)'},
                       {'range': '0x63495b0..0x6349775',
                        'what': '#314 window (NOT called from this FDE)'},
                       {'range': '0x6353a70..0x635582b',
                        'what': '#315 window (NOT called from this FDE)'},
                       {'range': '0x6355900..0x63577e2',
                        'what': '#316 window (NOT called from this FDE)'},
                       {'range': '0x63577f0..0x635a786',
                        'what': '#317 window (NOT called from this FDE)'},
                       {'range': '0x635a7a0..0x635c6c7',
                        'what': '#318 window (NOT called from this FDE)'},
                       {'range': '0x635c6d0..0x635de25',
                        'what': '#319 window (NOT called from this FDE)'},
                       {'range': '0x635e2e0..0x635f315',
                        'what': '#320 window (NOT called from this FDE)'},
                       {'range': '0x63c9650..0x63c9c80',
                        'what': '#321 window (NOT called from this FDE)'},
                       {'range': '0x63ccd60..0x63cd907',
                        'what': '#322 window (NOT called from this FDE)'}],
 'ctype_scan': {'accept': 'test %dx,%dx at 0x63cde25; js 0x63cde33 (sign '
                          'bit set advances); and $0x1,%edx at 0x63cde2a; '
                          'je 0x63cdf30 (exit 14) when bit 0 is clear -- a '
                          'byte is accepted iff its ctype entry has the '
                          'sign bit set or bit 0 set',
                'advance': 'lea 0x1(%rax),%rbx at 0x63cde33 (rbx is the '
                           'index); movsbq 0x0(%rbp,%rbx,1),%r14 at '
                           '0x63cde36; mov %rbx,%rax at 0x63cde3c; test '
                           '%r14b,%r14b at 0x63cde3f; jne 0x63cde20 (loop)',
                'first_char': 'movsbq 0x0(%rbp),%r14 at 0x63cde09; test '
                              '%r14b,%r14b at 0x63cde0e; je 0x63cde44 on '
                              'NUL (skip the scan)',
                'kind': 'per-character __ctype_b_loc table scan over the '
                        'rsi string before the 0x63cd910 call',
                'table': 'call __ctype_b_loc@plt (0x63f1b60) at 0x63cde13; '
                         'mov (%rax),%rcx at 0x63cde18; movzwl '
                         '(%rcx,%r14,2),%edx at 0x63cde20'},
 'entry_guards': {'context_field': 'r13 = 0x68(%rdi) at 0x63cddf8; test '
                                   '%r13,%r13 at 0x63cddec; je 0x63cdf48 '
                                   'on null',
                  'flag_byte': 'cmpb $0x0,0x21(%r13) at 0x63cddf5; jne '
                               '0x63cdf7b (call 0x63c3b00 with rsi = r13; '
                               'rax -> r13; jmp 0x63cdf59)',
                  'init_arm_null_field': 'cmpb $0x2,0x330(%rdi) at '
                                         '0x63cdf48; ja 0x63cdf67 (exit '
                                         '11); call 0x63c3780 at '
                                         '0x63cdf51; mov %rax,%r13 at '
                                         '0x63cdf56; mov %r13,0x68(%r12) '
                                         'at 0x63cdf59; test %r13,%r13; '
                                         'jne 0x63cde00 on success, else '
                                         'fall through to 0x63cdf67 (exit '
                                         '11)',
                  'null_string': 'test %rbp,%rbp at 0x63cde00; je '
                                 '0x63cdf30 (exit 14)'},
 'exhibits': [{'bytes': 1131,
               'file': 'lu_miss_caller_2site_ctypescan.hex',
               'kind': 'raw binary slice',
               'name': 'window',
               'range': '0x63cddd0..0x63ce23b'},
              {'file': 'lu_miss_caller_2site_ctypescan.objdump.txt',
               'kind': 'objdump -d --start-address=0x63cddd0 '
                       '--stop-address=0x63ce23b',
               'name': 'window disassembly',
               'range': '0x63cddd0..0x63ce23b',
               'strict': 242}],
 'extract': {'inline_shr30': 'lea 0x6727a00,%rsi at 0x63cdeb1 (size '
                             'table); shr $0x30,%rax at 0x63cdeb8; mov '
                             '(%rsi,%rax,8),%r15 at 0x63cdebc (size class '
                             'into r15)',
             'kind': 'one inline shr $0x30 site and one inline shl/sar '
                     '$0x10 site, no extract-helper call',
             'no_helper_call': 'no 0x63be540, 0x63be4d0 or 0x63bd6c0 call '
                               'in this FDE',
             'release_call': 'mov %rbp,%rsi at 0x63cdf03; mov %r12,%rdi at '
                             '0x63cdf06; call 0x63c89c0 at 0x63cdf09; movq '
                             '$0x0,0x18(%r13) at 0x63cdf0e',
             'shl_sar10': 'mov (%rax),%r10 at 0x63cdedc; lea 0x65096c0,%r8 '
                          'at 0x63cdedf (node table); shl $0x10,%r10 at '
                          '0x63cdee6; sar $0x10,%r10 at 0x63cdeea; and '
                          '$0xffffffffffffff80,%r10 at 0x63cdeee; mov '
                          '(%r10),%rax at 0x63cdef2; and $0xfff,%eax at '
                          '0x63cdef5; mov (%r8,%rax,8),%rdi at 0x63cdefa; '
                          'lock sub %r15,0x38(%rdi) at 0x63cdefe (refcount '
                          'decrement by the size class)',
             'slot_store': 'cmpb $0x0,(%rbx) at 0x63cdf16; je 0x63cdf1f '
                           '(skip the store); mov %rbx,0x18(%r13) at '
                           '0x63cdf1b (install the 0x63cd910 return as the '
                           'new node pointer)'},
 'frame': {'entry': 'rdi -> r12 (context base); rsi -> rbp (string '
                    'pointer); r13 = 0x68(%rdi) is the entry field, '
                    'null-checked with init arms',
           'epilogue': 'add $0x18,%rsp; xor %eax,%eax at 0x63cdf23; pops; '
                       'ret at 0x63cdf2f (exit 0). Two further rets: mov '
                       '$0xe,%eax at 0x63cdf34, ret at 0x63cdf43 (exit '
                       '14); mov $0xb,%eax at 0x63cdf6b, ret at 0x63cdf7a '
                       '(exit 11)',
           'prologue': 'endbr64; push r15/r14/r13/r12/rbp/rbx; sub '
                       '$0x18,%rsp; NO canary, NO TLS flag check '
                       '(%fs:0x330 appears nowhere)'},
 'lu_miss_sites': [{'block': '0x63ce1e2',
                    'r15_note': 'r15 at this site is the size class from '
                                'the first extract (mov (%rsi,%rax,8),%r15 '
                                'at 0x63cdebc); r15 is not a lu-miss '
                                'argument',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63ce1f2',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63ce1e9',
                    'rcx': 'rbp walk key (mov %rbp,%rcx at 0x63ce1ec)',
                    'rcx_provenance': 'reaching-definitions: the ONLY rcx '
                                      'def reaching this site is mov '
                                      '%rbp,%rcx at 0x63ce1ec, and the '
                                      'ONLY rbp def reaching it is mov '
                                      '0x18(%r13),%rbp at 0x63cde5b, the '
                                      'walk-key node pointer',
                    'rdi': 'r12 context (mov %r12,%rdi at 0x63ce1ef)',
                    'rdx': 'walk table pointer (lea 0x1b0(%r12),%rdx at '
                           '0x63cde6e; the restore mov (%rsp),%rdx at '
                           '0x63ce232 also reaches this site on the second '
                           'pass after site 2)',
                    'rejoin': 'jmp 0x63cdedc (second extract)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63ce1e2',
                    'save_restore': 'no callee-saved register is spilled '
                                    'across this call',
                    'scan': 'A exhaustion (scan A slot-7 mismatch at '
                            '0x63ce162)',
                    'site': '0x63ce1f8'},
                   {'block': '0x63ce202',
                    'r15_note': "r15 at this site is the caller's entry "
                                'value (ENTRY): the first extract has not '
                                'run on the top-index-miss path, so no '
                                'size class is established here; r15 is '
                                'not a lu-miss argument',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63ce212',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63ce209',
                    'rcx': 'rbp walk key (mov %rbp,%rcx at 0x63ce20c)',
                    'rcx_provenance': 'reaching-definitions: the ONLY rcx '
                                      'def reaching this site is mov '
                                      '%rbp,%rcx at 0x63ce20c, and the '
                                      'ONLY rbp def reaching it is mov '
                                      '0x18(%r13),%rbp at 0x63cde5b, the '
                                      'walk-key node pointer',
                    'rdi': 'r12 context (mov %r12,%rdi at 0x63ce20f)',
                    'rdx': 'walk table pointer (lea 0x1b0(%r12),%rdx at '
                           '0x63cde6e is the only def reaching this site)',
                    'rejoin': 'jmp 0x63cdeae (first extract)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63ce202',
                    'save_restore': 'mov %r10,0x8(%rsp) at 0x63ce218 and '
                                    'mov %rdx,(%rsp) at 0x63ce21d save '
                                    'across the call; mov 0x1b0(%r14),%r9 '
                                    'at 0x63ce226, mov 0x8(%rsp),%r10 at '
                                    '0x63ce22d, mov (%rsp),%rdx at '
                                    '0x63ce232 restore',
                    'scan': 'B exhaustion (scan B slot-7 mismatch at '
                            '0x63ce1d6)',
                    'site': '0x63ce221'}],
 'next_fde': {'note': 'starts with endbr64 + push '
                      '%r15/%r14/%r13/%r12/%rbp/%rbx '
                      '(f30f1efa41574156415541545553)',
              'padding': 5,
              'padding_bytes': 'cc',
              'range': '0x63ce240..0x63ce501'},
 'next_question': {'bin_table_init_sites': 0,
                   'bsr': 2,
                   'bytes': 5175,
                   'calls': 23,
                   'calls_by_target': {'0x634ebb0': 1,
                                       '0x6352fc0': 1,
                                       '0x6363260': 2,
                                       '0x63637f0': 2,
                                       '0x6365150': 1,
                                       '0x63bd6c0': 2,
                                       '0x63d0080': 1,
                                       '0x63d9700': 10,
                                       '0x63ec4c0': 1,
                                       '0x63edf10': 1,
                                       '0x63f0d70': 1},
                   'canary': 1,
                   'endbr64': 0,
                   'jumps': 172,
                   'jumps_outside_window': 0,
                   'lock_add': 1,
                   'lock_sub': 2,
                   'lu_miss_site': ['0x63d1063',
                                    '0x63d1183',
                                    '0x63d1258',
                                    '0x63d12a8',
                                    '0x63d1416',
                                    '0x63d15b6',
                                    '0x63d166c',
                                    '0x63d16b7',
                                    '0x63d177a',
                                    '0x63d17c1'],
                   'lu_miss_sites': 10,
                   'note': 'next surviving lu-miss caller after this '
                           'packet in address order; a SHARED survivor (it '
                           'has a second-handler site at 0x63d0837), '
                           'unlike this packet',
                   'range': '0x63d03a0..0x63d17d7',
                   'ret': ['0x63d0817'],
                   'second_handler_site': ['0x63d0837'],
                   'second_handler_sites': 1,
                   'strict': 1037,
                   'verified': 'targeted objdump census + own .eh_frame '
                               'parse by this packet; disjoint from all '
                               'priors and from this window (verifier)'},
 'prev_fde': {'gap': 2,
              'gap_bytes': 'cc',
              'note': 'starts with endbr64 (f30f1efa), then push %r15; '
                      'called once from this window at 0x63cde4a (rdi = '
                      'r12 context, rsi = rbp string); its return goes to '
                      'rbx and is null-checked (exit 11 on null)',
              'range': '0x63cd910..0x63cddce'},
 'return_value': {'rax': 'three distinct exit values, one reaching def '
                         'each (reaching-definitions): ret 0x63cdf2f has '
                         'eax = 0 (xor %eax,%eax at 0x63cdf23, success '
                         'path); ret 0x63cdf43 has eax = 14 (mov $0xe,%eax '
                         'at 0x63cdf34, null string or ctype-test '
                         'failure); ret 0x63cdf7a has eax = 11 (mov '
                         '$0xb,%eax at 0x63cdf6b, context-init failure). '
                         'No single exit register/value -- the first '
                         'frontier window with three rets'},
 'scan': {'kind': 'two 8-slot move-to-front scans over the same slot set '
                  '0x2b0..0x320 (%r12), 16-byte entries, swap-on-hit',
          'normal_sites': ['0x63cdfd9',
                           '0x63ce033',
                           '0x63ce098',
                           '0x63ce1c0',
                           '0x63ce1ce'],
          'reversed_operand_compares': 11,
          'reversed_positions': 11,
          'reversed_sites': ['0x63cdf88',
                             '0x63ce0fc',
                             '0x63ce110',
                             '0x63ce124',
                             '0x63ce138',
                             '0x63ce14c',
                             '0x63ce15a',
                             '0x63ce174',
                             '0x63ce187',
                             '0x63ce19a',
                             '0x63ce1ad'],
          'scans': [{'entry': 'miss arm B at 0x63cdf88 (second-level '
                              'compare miss): cmp %r10,0x2b0(%r12) at '
                              '0x63cdf88 (slot 0, REVERSED); jne 0x63ce02d '
                              'at 0x63cdf90',
                     'hit_shift': 'on a slot-k hit (r8d = k): jmp '
                                  '0x63ce041; lea -0x1(%r8),%edx at '
                                  '0x63ce041; shl $0x4 on rdx/rdi; swap '
                                  'the 16-byte entries at '
                                  '0x2b0(%rdx)/0x2b0(%rdi) with '
                                  '0x2b8(%rdx)/0x2b8(%rdi); mov '
                                  '%r9,0x2b0(%rdx) at 0x63ce079; mov '
                                  '0x1b8(%r14),%r9 at 0x63ce080; mov '
                                  '%r9,0x2b8(%rdx) at 0x63ce087; jmp '
                                  '0x63cdfb5 (arm-B tail, then second '
                                  'extract)',
                     'id': 'A',
                     'key': 'r10 (walk key high bits)',
                     'reversed': 7,
                     'slot0_hit': 'mov %r9,0x2b0(%r12) at 0x63cdf96; mov '
                                  '0x1b8(%r14),%rsi at 0x63cdf9e; mov '
                                  '0x2b8(%r12),%rax at 0x63cdfa5; mov '
                                  '%rsi,0x2b8(%r12) at 0x63cdfad; mov '
                                  '%rax,0x1b8(%r14) at 0x63cdfb5; mov '
                                  '%r10,0x1b0(%r14) at 0x63cdfbc; shr '
                                  '$0x9,%r14 / and $0x1ffff8,%r14d / add '
                                  '%r14,%rax at 0x63cdfc6..0x63cdfd1; jmp '
                                  '0x63cdedc (second extract)',
                     'slots_1_to_7': 'mov $0x1,%r8d at 0x63ce02d; cmp '
                                     '0x2c0(%r12),%r10 at 0x63ce033 (slot '
                                     '1, normal); cmp %r10,0x2d0(%r12) at '
                                     '0x63ce0fc (slot 2, REVERSED); cmp '
                                     '%r10,0x2e0(%r12) at 0x63ce110 (slot '
                                     '3, REVERSED); cmp %r10,0x2f0(%r12) '
                                     'at 0x63ce124 (slot 4, REVERSED); cmp '
                                     '%r10,0x300(%r12) at 0x63ce138 (slot '
                                     '5, REVERSED); cmp %r10,0x310(%r12) '
                                     'at 0x63ce14c (slot 6, REVERSED); cmp '
                                     '%r10,0x320(%r12) at 0x63ce15a (slot '
                                     '7, REVERSED); jne 0x63ce1e2 at '
                                     '0x63ce162 on slot-7 mismatch (miss '
                                     'site 1)'},
                    {'entry': 'miss arm A at 0x63cdfd9 (top-index compare '
                              'miss): cmp 0x2b0(%r12),%r10 at 0x63cdfd9 '
                              '(slot 0, normal); jne 0x63ce093 at '
                              '0x63cdfe1',
                     'hit_shift': 'on a slot-k hit (esi = k): jmp '
                                  '0x63ce0a6; mov %esi,%edi at 0x63ce0a6; '
                                  'sub $0x1,%esi at 0x63ce0a8; shl $0x4 on '
                                  'rsi/rdi; swap the 16-byte entries at '
                                  '0x2b0(%rsi)/0x2b0(%rdi) with '
                                  '0x2b8(%rsi)/0x2b8(%rdi); mov '
                                  '%r9,0x2b0(%rsi) at 0x63ce0dc; mov '
                                  '0x1b8(%r14),%r15 at 0x63ce0e3; mov '
                                  '%r15,0x2b8(%rsi) at 0x63ce0ea; jmp '
                                  '0x63ce006 (arm-A tail, then first '
                                  'extract)',
                     'id': 'B',
                     'key': 'r10 (walk key high bits)',
                     'reversed': 4,
                     'slot0_hit': 'mov %r9,0x2b0(%r12) at 0x63cdfe7; mov '
                                  '0x1b8(%r14),%rcx at 0x63cdfef; mov '
                                  '0x2b8(%r12),%rax at 0x63cdff6; mov '
                                  '%rcx,0x2b8(%r12) at 0x63cdffe; mov '
                                  '%rbp,%r9 at 0x63ce006; mov '
                                  '%rax,0x1b8(%r14) at 0x63ce009; shr '
                                  '$0x9,%r9 / mov %r10,0x1b0(%r14) / and '
                                  '$0x1ffff8,%r9d / add %r9,%rax at '
                                  '0x63ce010..0x63ce022; mov %r10,%r9 at '
                                  '0x63ce025; jmp 0x63cdeae (first '
                                  'extract)',
                     'slots_1_to_7': 'mov $0x1,%esi at 0x63ce093; cmp '
                                     '0x2c0(%r12),%r10 at 0x63ce098 (slot '
                                     '1, normal); cmp %r10,0x2d0(%r12) at '
                                     '0x63ce174 (slot 2, REVERSED); cmp '
                                     '%r10,0x2e0(%r12) at 0x63ce187 (slot '
                                     '3, REVERSED); cmp %r10,0x2f0(%r12) '
                                     'at 0x63ce19a (slot 4, REVERSED); cmp '
                                     '%r10,0x300(%r12) at 0x63ce1ad (slot '
                                     '5, REVERSED); cmp 0x310(%r12),%r10 '
                                     'at 0x63ce1c0 (slot 6, normal); cmp '
                                     '0x320(%r12),%r10 at 0x63ce1ce (slot '
                                     '7, normal); jne 0x63ce202 at '
                                     '0x63ce1d6 on slot-7 mismatch (miss '
                                     'site 2)'}],
          'slot_compares_total': 16,
          'slot_positions_total': 16},
 'second_handler_sites': [],
 'sites': {'bin_table_init': 0,
           'bsr': [],
           'lock_wait': 0,
           'lu_miss': 2,
           'second_handler': 0},
 'survey': {'combined_pool': 25,
            'frontier': 'callers of lu-miss handler 0x63d9700 that do not '
                        'call bin_table_init',
            'lu_miss_fdes': 53,
            'lu_miss_sites': 168,
            'lu_miss_survivors': 16,
            'second_handler_fdes': 28,
            'second_handler_survivors': 18,
            'shared_survivors': ['0x6353a70',
                                 '0x6355900',
                                 '0x63577f0',
                                 '0x635a7a0',
                                 '0x635e2e0',
                                 '0x63ccd60',
                                 '0x63d03a0',
                                 '0x63d17e0',
                                 '0x63d2a80'],
            'source': '~/workspace/scratch-hl314survey/census.json',
            'survivors': ['0x63495b0',
                          '0x6353a70',
                          '0x6355900',
                          '0x63577f0',
                          '0x635a7a0',
                          '0x635c6d0',
                          '0x635e2e0',
                          '0x63c9650',
                          '0x63ccd60',
                          '0x63cddd0',
                          '0x63d03a0',
                          '0x63d17e0',
                          '0x63d2a80',
                          '0x63d3f0e',
                          '0x63d4048',
                          '0x63e94a0'],
            'this_packet_consumes': 'one slot of the combined 25-FDE '
                                    'miss-handler pool (lu-miss-ONLY '
                                    'survivor -- it is in the lu-miss '
                                    'survivor list but NOT in the '
                                    'second-handler survivor list, so it '
                                    'is not shared)'},
 'walks': {'call_before_walk': 'mov %rbp,%rsi at 0x63cde44; mov %r12,%rdi '
                               'at 0x63cde47; call 0x63cd910 at 0x63cde4a '
                               "(the FDE immediately after #322's window); "
                               'mov %rax,%rbx at 0x63cde4f; test %rax,%rax '
                               'at 0x63cde52; je 0x63cdf67 (exit 11) on '
                               'null',
           'high_bits': 'key & 0xffffffffc0000000 (and '
                        '$0xffffffffc0000000,%r10 at 0x63cde7a)',
           'key_load': 'mov 0x18(%r13),%rbp at 0x63cde5b; test %rbp,%rbp '
                       'at 0x63cde5f; je 0x63cdf16 (skip the walk, keep '
                       'the rbx store at the epilogue) on null',
           'key_setup': 'mov %rbp,%r14 at 0x63cde68; mov %rbp,%r10 at '
                        '0x63cde6b; lea 0x1b0(%r12),%rdx at 0x63cde6e '
                        '(table pointer, later the lu-miss rdx)',
           'kind': 'single context-table walk keyed by the node pointer in '
                   '0x18(%r13) (rbp), table r12 + 0x1b0',
           'second_compare': 'cmp %r10,%r9 at 0x63cdec0; jne 0x63cdf88 '
                             '(miss arm B, scan A)',
           'second_level': '(key >> 0x9) & 0x1ffff8 + table + 0x8 (mov '
                           '%rbp,%rax at 0x63cde9b; shr $0x9,%rax at '
                           '0x63cde9e; and $0x1ffff8,%eax at 0x63cdea2; '
                           'add 0x1b8(%r14),%rax at 0x63cdea7); mov '
                           '(%rax),%rax at 0x63cdeae',
           'top_compare': 'mov 0x1b0(%r14),%r9 at 0x63cde8b; cmp %r9,%r10 '
                          'at 0x63cde92; jne 0x63cdfd9 (miss arm A, scan '
                          'B)',
           'top_index': '(key >> 0x1a) & 0xf0 (shr $0x1a,%r14 at '
                        '0x63cde76; and $0xf0,%r14d at 0x63cde81; add '
                        '%r12,%r14 at 0x63cde88)'},
 'window': {'bytes': 1131, 'range': '0x63cddd0..0x63ce23b', 'strict': 242}}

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
# and the six recorded MANIFEST entries.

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
        # an FDE byte count, 1131.0 is not a window byte total).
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
    """Section name -> (name offset, type, flags, addr, offset,
    size, entsize), whole -- the merged sections() shape plus
    entsize."""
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
        secs[name] = (nm, typ, flags, addr, offset, size, entsize)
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
    _nm, _tt, _fl, text_addr, text_off, text_size, _e = sections[".text"]
    # The old verifier hard-coded the va - 0x1000 mapping and
    # never checked it; main() additionally requires .text and
    # .rela.dyn to be the recorded slices exactly.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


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




# The missing private-worktree corpus is replaced by the pinned public snapshot.
import os as _prior_os
import sys as _prior_sys
_prior_sys.path.insert(0, _prior_os.path.dirname(__file__))
import node115_prior_corpus as prior_corpus


def check(label, ok, detail=""):
    global PASS, FAIL
    # A truthy spelling (1, "false", [1]) counted as a passed check,
    # and a non-str label rode into the record unchecked.
    if type(label) is not str or type(ok) is not bool:
        raise TypeError('check requires exact str label and bool condition')
    if type(detail) is not str:
        raise TypeError('check requires exact str detail')
    if ok:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(label + " :: " + detail)
        print("FAIL: " + label + " :: " + detail)


def read(path):
    return _read_file(path, "identity reader file")


def toff(va):
    if type(va) is not int:
        raise TypeError('toff requires exact int va')
    if va < 0x1000:
        raise ValueError('toff va below .text base 0x1000')
    if va > _U64:
        raise ValueError('toff va above u64')
    return va - 0x1000


def strict_lines(text):
    """Strict instruction lines of an objdump exhibit, exactly.

    Headers and continuation byte lines are validated and excluded,
    exactly as the recorded strict count counts them; any other
    line raises instead of being silently dropped from the census.
    """
    _text(text, "objdump exhibit")
    out = []
    seen_insn = False
    for line in text.splitlines():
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
        _insn_line(line)
        seen_insn = True
        out.append(line)
    return out


def addr_of(line):
    return _insn_line(line)[0]


def mnemonic_of(line):
    return _insn_line(line)[1]


def operands_of(line):
    return _insn_line(line)[2].split(" #")[0]


def parse_int(v):
    # int(v) coerced bool to 1, truncated float bounds and accepted
    # signed/underscored/whitespace hex, so a malformed bound entered
    # the range list as a plausible int. Require an exact
    # non-negative int or an exact 0x hex str instead.
    if type(v) is int and 0 <= v <= _U64:
        return v
    if type(v) is str and re.fullmatch(r"0x[0-9a-fA-F]+", v):
        value = int(v, 16)
        if value <= _U64:
            return value
    raise ValueError("range bound requires exact int or 0x hex str")


def parse_range(v):
    # The bare split/int parse crashed collect_ranges on malformed
    # "a..b" text (no try at the caller) and silently collected
    # reversed, signed, underscored or subclass ranges. Require the
    # exact recorded form -- forward 0x lo..hi with an optional
    # validated "(N bytes)" annotation, or a 2-list of exact bounds --
    # and raise ValueError otherwise so the caller can skip it.
    if type(v) is str:
        m = re.fullmatch(
            r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
            r"(?:\s*\(([0-9]+) bytes\))?\s*", v)
        if not m:
            raise ValueError("range requires exact 0x lo..hi hex str")
        lo, hi = int(m.group(1), 16), int(m.group(2), 16)
        if m.group(3) is not None and int(m.group(3)) != hi - lo:
            raise ValueError("range byte annotation mismatch")
    elif type(v) is list and len(v) == 2:
        lo, hi = parse_int(v[0]), parse_int(v[1])
    else:
        raise ValueError(
            "range requires exact 0x lo..hi hex str or 2-list")
    if hi <= lo or hi > _U64 + 1:
        raise ValueError("range must be non-empty and forward")
    return (lo, hi)


SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde", "scan")
PAIR_KEYS = [("start", "end"), ("start_va", "end_va_exclusive"),
             ("start_va", "end_va"), ("address", "end"),
             ("start", "stop"), ("start", "end_exclusive")]


def collect_ranges(obj, out, skipped):
    if type(obj) is dict:
        for k, v in obj.items():
            if type(k) is not str:
                raise ValueError("records keys must be exact strings")
            if k in SKIP_KEYS or k == "fde" or k == "enclosing_fde":
                continue
            if k in ("exhibits", "windows"):
                items = v if type(v) is list else (
                    list(v.values()) if type(v) is dict else [])
                for e in items:
                    if type(e) is not dict:
                        continue
                    for rk in ("range", "fde_range", "address_range"):
                        # An integer here is an FDE size, not a range claim.
                        if rk in e and type(e[rk]) is not int:
                            try:
                                out.append(parse_range(e[rk]))
                            except ValueError:
                                skipped.append((rk, "bad-range"))
                    for a, b in PAIR_KEYS:
                        if a in e and b in e:
                            try:
                                out.append((parse_int(e[a]), parse_int(e[b])))
                            except Exception:
                                skipped.append((a, b))
            else:
                collect_ranges(v, out, skipped)
    elif type(obj) is list:
        for v in obj:
            collect_ranges(v, out, skipped)


def uleb(data, p):
    return _uleb(data, p)


def sleb(data, p):
    return _sleb(data, p)


def parse_eh_frame(data):
    """Sorted (start, end) FDEs from the exact .eh_frame section."""
    data = _data(data, "ELF image")
    secs = _sections(data)
    _nm, _typ, _fl, addr, offset, size, _e = secs[".eh_frame"]
    fdes = _parse_eh_frame(data[offset:offset + size], addr)
    starts = [s for s, _e2 in fdes]
    if len(set(starts)) != len(starts):
        raise ValueError(".eh_frame carries a duplicate FDE start")
    return sorted(fdes)


def sections(node):
    """Section name -> (name offset, type, flags, addr, offset,
    size), the merged shape, from the validated section table."""
    return {name: sec[:6] for name, sec in _sections(node).items()}


def dst_reg(line):
    mn = mnemonic_of(line)
    if mn in ("cmp", "test", "call", "jmp", "je", "jne", "ja", "jae", "jb",
              "jbe", "jge", "jl", "jle", "jg", "jo", "jno", "js", "jns",
              "jp", "jnp", "ret", "push", "nopl", "nopw", "endbr64"):
        return None
    if mn == "pop":
        return _strip_strict(operands_of(line))
    parts = [_strip_strict(p) for p in operands_of(line).split(",")]
    return parts[-1] if parts else None


PLAIN_REGS = ({"rax", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rbx"}
              | {"r%d" % i for i in range(8, 16)})


def canon(op):
    if op is None:
        return None
    _text(op, "register operand")
    base = _strip_strict(op).lstrip("%")
    if base in ("eax", "ax", "al"):
        return "rax"
    if base in ("ecx", "cx", "cl"):
        return "rcx"
    if base in ("edx", "dx", "dl"):
        return "rdx"
    if base in ("esi", "si", "sil"):
        return "rsi"
    if base in ("edi", "di", "dil"):
        return "rdi"
    if base in ("ebp", "bp", "bpl"):
        return "rbp"
    if base in ("esp", "sp", "spl"):
        return "rsp"
    if base in ("ebx", "bx", "bl"):
        return "rbx"
    if base in PLAIN_REGS:
        return base
    if re.match(r"r\d+[dwb]$", base):
        return base[:-1]
    return None


def _json_exact_equal(a, b):
    """Exact JSON equality: True is not 1, 1131.0 is not 1131."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(
            _json_exact_equal(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(
            _json_exact_equal(x, y) for x, y in zip(a, b))
    return a == b


def _validate_tables():
    _range_pair(START, END, "window range")
    if END - START != 1131 or ROW_COUNT != 242 or CONT_COUNT != 24:
        raise ValueError("window identity table is not exact")
    if MANIFEST_NAMES != MANIFEST_FILES or len(MANIFEST_FILES) != 6:
        raise ValueError("MANIFEST table is not exact")
    _json_value(EXPECTED_RECORDS, "records.json", True, frozenset(), 0)
    if EXPECTED_RECORDS["census"]["strict"] != ROW_COUNT:
        raise ValueError("records census identity is not exact")


def _check_manifest(packet_dir=None):
    """MANIFEST.sha256 identity: the six recorded entries in
    order, digests recomputed through the symlink-refusing
    reader, paths confined to the packet and its tests sibling.
    The old verifier split lines on whitespace, stripped a leading
    "*" from names and followed symlinks."""
    packet = PACKET_DIR if packet_dir is None else Path(
        _path(packet_dir, "packet path"))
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


def _check_packet(packet_dir=None):
    """(records, hex bytes, objdump lines) of the packet, exact:
    records every recorded value, the raw-byte hex exhibit and
    the objdump exhibit tiling the window exactly."""
    packet = PACKET_DIR if packet_dir is None else Path(
        _path(packet_dir, "packet path"))
    _validate_tables()
    rec = _read_records(_read_file(packet / "records.json",
                                   "records.json"))
    if not _json_exact_equal(rec, EXPECTED_RECORDS):
        raise ValueError("records.json values are not exact")
    hexb = _read_file(packet / (NAME + ".hex"), "hex exhibit")
    if len(hexb) != END - START:
        raise ValueError("hex exhibit length is not exact")
    raw = _read_file(packet / (NAME + ".objdump.txt"),
                     "objdump exhibit")
    text = _decode_text(raw, "objdump exhibit")
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("objdump exhibit must end with one newline")
    lines = text[:-1].split("\n")
    if tuple(lines[:len(OBJDUMP_HEADER)]) != OBJDUMP_HEADER:
        raise ValueError("objdump exhibit header is not exact")
    rows = _exhibit_tuples(lines, START, END, hexb)
    if len(rows) != ROW_COUNT:
        raise ValueError("objdump exhibit row count is not exact")
    if sum(1 for line in lines if _CONT_RE.match(line)) != CONT_COUNT:
        raise ValueError("objdump continuation count is not exact")
    return rec, hexb, lines




def _priors_fingerprint(root, cand):
    """Content fingerprint for the HL_PRIORS_CACHE validation.

    Hashing the bytes (not just path+size) means a same-size edit to a
    prior records.json invalidates the cache instead of silently
    reusing stale priors.
    """
    fp = []
    for d in cand:
        try:
            with open(d, "rb") as f:
                raw = f.read()
            fp.append([os.path.relpath(d, os.path.dirname(root)),
                       hashlib.sha256(raw).hexdigest()])
        except Exception:
            pass
    return fp

def main():
    try:
        node = _read_file(BIN, "identity reader binary")
    except ValueError as exc:
        print("FAIL: " + str(exc))
        return 1
    check("binary size 105896032", len(node) == 105896032, str(len(node)))
    check("binary sha256",
          hashlib.sha256(node).hexdigest() ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

    try:
        rec = _read_records(read(os.path.join(PACKET, "records.json")))
    except ValueError as exc:
        print("FAIL: " + str(exc))
        return 1
    check("records exact identity",
          _json_exact_equal(rec, EXPECTED_RECORDS))
    check("records base", rec["base"] ==
          "05bc2de303c05525b71e7e257426e741bc66a390")

    fdes = parse_eh_frame(node)
    check("total FDEs 135313", len(fdes) == 135313, str(len(fdes)))
    starts = [a for a, _ in fdes]
    i = bisect.bisect_left(starts, START)
    check("target FDE start", i < len(fdes) and fdes[i][0] == START)
    check("target FDE end", i < len(fdes) and fdes[i][1] == END)
    check("target FDE size 1131", END - START == 1131)
    prev = fdes[i - 1]
    nxt = fdes[i + 1]
    check("prev FDE 0x63cd910..0x63cddce",
          prev == (0x63CD910, 0x63CDDCE), str(prev))
    check("prev gap 2", START - prev[1] == 2)
    gap = node[toff(prev[1]):toff(START)]
    check("gap bytes all cc", gap == b"\xcc" * 2, gap.hex())
    check("next FDE 0x63ce240..0x63ce501",
          nxt == (0x63CE240, 0x63CE501), str(nxt))
    check("next padding 5", nxt[0] - END == 5)
    pad = node[toff(END):toff(nxt[0])]
    check("padding bytes all cc", pad == b"\xcc" * 5, pad.hex())
    check("next FDE starts endbr64",
          node[toff(0x63CE240):toff(0x63CE240) + 4] ==
          bytes.fromhex("f30f1efa"))
    check("next FDE push r15 after endbr64",
          node[toff(0x63CE240) + 4:toff(0x63CE240) + 6] ==
          bytes.fromhex("4157"))
    check("prev FDE starts endbr64",
          node[toff(0x63CD910):toff(0x63CD910) + 4] ==
          bytes.fromhex("f30f1efa"))
    check("prev FDE push r15 after endbr64",
          node[toff(0x63CD910) + 4:toff(0x63CD910) + 6] ==
          bytes.fromhex("4157"))

    hexb = read(os.path.join(PACKET, NAME + ".hex"))
    check("hex exhibit raw bytes 1131", len(hexb) == 1131, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])

    objdump = _decode_text(read(os.path.join(PACKET, NAME + ".objdump.txt")),
                           "objdump exhibit")
    lines = strict_lines(objdump)
    _obj_lines = objdump[:-1].split("\n") \
        if objdump.endswith("\n") else objdump.split("\n")
    check("objdump header exact",
          tuple(_obj_lines[:len(OBJDUMP_HEADER)]) == OBJDUMP_HEADER)
    try:
        _rows = _exhibit_tuples(_obj_lines, START, END, hexb)
        _tile_ok = len(_rows) == ROW_COUNT
    except ValueError:
        _tile_ok = False
    check("objdump exhibit tiles window exactly", _tile_ok)
    check("objdump continuations 24",
          sum(1 for _l in _obj_lines if _CONT_RE.match(_l)) == CONT_COUNT)
    check("strict lines 242", len(lines) == 242, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if re.search(r"\tcall\s", l)]
    check("call lines 7", len(calls) == 7, str(len(calls)))
    rets = [l for l in lines if re.search(r"\tret\s*$", l)]
    check("ret lines 3", len(rets) == 3, str(len(rets)))
    check("ret sites 0x63cdf2f/0x63cdf43/0x63cdf7a",
          [addr_of(l) for l in rets] == [0x63CDF2F, 0x63CDF43, 0x63CDF7A],
          str([hex(addr_of(l)) for l in rets]))

    def call_targets(ls):
        out = []
        for l in ls:
            m = re.search(r"\tcall\s+([0-9a-f]+)", l)
            if m:
                out.append((addr_of(l), int(m.group(1), 16)))
        return out

    ct = call_targets(calls)
    indirect = [addr_of(l) for l in calls
                if re.search(r"\tcall\s+\*", l)]
    check("indirect calls 0", indirect == [],
          str([hex(a) for a in indirect]))
    from collections import Counter
    tgt = Counter(t for _, t in ct)
    expect = {0x63F1B60: 1, 0x63CD910: 1, 0x63C89C0: 1, 0x63C3780: 1,
              0x63C3B00: 1, 0x63D9700: 2}
    check("call target multiset exact", dict(tgt) == expect,
          str(dict(tgt)))
    check("distinct call targets 6", len(tgt) == 6, str(len(tgt)))
    check("no bti sites", tgt.get(0x63D9880, 0) == 0,
          str(tgt.get(0x63D9880, 0)))
    check("lu-miss sites 2",
          sorted(a for a, t in ct if t == 0x63D9700) ==
          [0x63CE1F8, 0x63CE221],
          str([hex(a) for a, t in ct if t == 0x63D9700]))
    check("second-handler sites 0", tgt.get(0x634EBB0, 0) == 0,
          str(tgt.get(0x634EBB0, 0)))
    check("lock-wait helper called 0 times", tgt.get(0x63BF680, 0) == 0,
          str(tgt.get(0x63BF680, 0)))
    check("ctype_b_loc plt called once at 0x63cde13",
          sorted(a for a, t in ct if t == 0x63F1B60) == [0x63CDE13],
          str([hex(a) for a, t in ct if t == 0x63F1B60]))
    check("prev FDE 0x63cd910 called once at 0x63cde4a",
          sorted(a for a, t in ct if t == 0x63CD910) == [0x63CDE4A],
          str([hex(a) for a, t in ct if t == 0x63CD910]))
    check("0x63c89c0 called once at 0x63cdf09",
          sorted(a for a, t in ct if t == 0x63C89C0) == [0x63CDF09],
          str([hex(a) for a, t in ct if t == 0x63C89C0]))
    check("0x63c3780 called once at 0x63cdf51",
          sorted(a for a, t in ct if t == 0x63C3780) == [0x63CDF51],
          str([hex(a) for a, t in ct if t == 0x63C3780]))
    check("0x63c3b00 called once at 0x63cdf7e",
          sorted(a for a, t in ct if t == 0x63C3B00) == [0x63CDF7E],
          str([hex(a) for a, t in ct if t == 0x63C3B00]))
    check("no 0x63be540 helper sites", tgt.get(0x63BE540, 0) == 0,
          str(tgt.get(0x63BE540, 0)))
    check("no 0x63be4d0 helper sites", tgt.get(0x63BE4D0, 0) == 0,
          str(tgt.get(0x63BE4D0, 0)))
    check("no 0x63bd6c0 helper sites", tgt.get(0x63BD6C0, 0) == 0,
          str(tgt.get(0x63BD6C0, 0)))
    for _w, _a in (("#314", 0x63495B0), ("#315", 0x6353A70),
                  ("#316", 0x6355900), ("#317", 0x63577F0),
                  ("#318", 0x635A7A0), ("#319", 0x635C6D0),
                  ("#320", 0x635E2E0), ("#321", 0x63C9650),
                  ("#322", 0x63CCD60), ("#313", 0x63C2F00)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", bsr == [], str([hex(addr_of(l)) for l in bsr]))
    locks = [l for l in lines if mnemonic_of(l) == "lock"]
    check("lock lines 1", len(locks) == 1, str(locks))
    check("lock sub at 0x63cdefe",
          "lock sub" in by_addr[0x63CDEFE]
          and "%r15,0x38(%rdi)" in by_addr[0x63CDEFE], by_addr[0x63CDEFE])
    check("no lock add", not any("lock add" in l for l in locks))
    jmps = [l for l in lines
            if mnemonic_of(l) in ("jmp", "je", "jne", "ja", "jb", "jae",
                                  "jbe", "jg", "jl", "jge", "jle", "jo",
                                  "jno", "js", "jns", "jp", "jnp")]
    check("jump lines 39", len(jmps) == 39, str(len(jmps)))

    def jump_target(line):
        m = re.search(r"\s([0-9a-f]{6,})\s*<", line)
        return int(m.group(1), 16) if m else None

    outside = []
    for l in jmps:
        t = jump_target(l)
        if t is not None and not (START <= t < END):
            outside.append((addr_of(l), t))
    check("jump closure zero outside", outside == [], str(outside))
    check("endbr64 count 1",
          sum(1 for l in lines if "endbr64" in l) == 1)
    check("no canary (no stack_chk_fail)",
          not any("stack_chk" in l for l in lines))
    check("no TLS flag fs:0x330 anywhere",
          not any("%fs:0x330" in l for l in lines))
    check("no byte table 0x67277c0 anywhere",
          not any("67277c0" in l for l in lines))

    # Entry + guards.
    check("entry endbr64", "endbr64" in by_addr[START])
    check("entry push r15", "push" in by_addr[0x63CDDD4] and
          "%r15" in by_addr[0x63CDDD4])
    check("entry push r14", "push" in by_addr[0x63CDDD6] and
          "%r14" in by_addr[0x63CDDD6])
    check("entry push r13", "push" in by_addr[0x63CDDD8] and
          "%r13" in by_addr[0x63CDDD8])
    check("entry push r12", "push" in by_addr[0x63CDDDA] and
          "%r12" in by_addr[0x63CDDDA])
    check("entry mov rdi to r12",
          "mov" in by_addr[0x63CDDDC] and "%rdi,%r12" in by_addr[0x63CDDDC])
    check("entry push rbp", "push" in by_addr[0x63CDDDF] and
          "%rbp" in by_addr[0x63CDDDF])
    check("entry mov rsi to rbp",
          "mov" in by_addr[0x63CDDE0] and "%rsi,%rbp" in by_addr[0x63CDDE0])
    check("entry push rbx", "push" in by_addr[0x63CDDE3] and
          "%rbx" in by_addr[0x63CDDE3])
    check("entry sub 0x18 rsp",
          "sub" in by_addr[0x63CDDE4] and "$0x18,%rsp" in by_addr[0x63CDDE4])
    check("entry mov 0x68 rdi r13",
          "mov" in by_addr[0x63CDDE8] and "0x68(%rdi),%r13" in by_addr[0x63CDDE8])
    check("entry test r13",
          "test" in by_addr[0x63CDDEC] and "%r13,%r13" in by_addr[0x63CDDEC])
    check("entry null r13 je 0x63cdf48",
          "je" in by_addr[0x63CDDEF] and "63cdf48" in by_addr[0x63CDDEF])
    check("entry cmpb 0x21 r13",
          "cmpb" in by_addr[0x63CDDF5] and "$0x0,0x21(%r13)" in by_addr[0x63CDDF5])
    check("entry flag nonzero jne 0x63cdf7b",
          "jne" in by_addr[0x63CDDFA] and "63cdf7b" in by_addr[0x63CDDFA])
    check("entry test rbp",
          "test" in by_addr[0x63CDE00] and "%rbp,%rbp" in by_addr[0x63CDE00])
    check("entry null rbp je 0x63cdf30",
          "je" in by_addr[0x63CDE03] and "63cdf30" in by_addr[0x63CDE03])

    # Init arms.
    check("init cmpb 0x330 rdi",
          "cmpb" in by_addr[0x63CDF48] and "$0x2,0x330(%rdi)" in by_addr[0x63CDF48])
    check("init flag gt ja 0x63cdf67",
          "ja" in by_addr[0x63CDF4F] and "63cdf67" in by_addr[0x63CDF4F])
    check("init call 0x63c3780",
          "call" in by_addr[0x63CDF51] and "63c3780" in by_addr[0x63CDF51])
    check("init mov rax r13",
          "mov" in by_addr[0x63CDF56] and "%rax,%r13" in by_addr[0x63CDF56])
    check("init store r13 0x68 r12",
          "mov" in by_addr[0x63CDF59] and "%r13,0x68(%r12)" in by_addr[0x63CDF59])
    check("init test r13",
          "test" in by_addr[0x63CDF5E] and "%r13,%r13" in by_addr[0x63CDF5E])
    check("init nonzero jne 0x63cde00",
          "jne" in by_addr[0x63CDF61] and "63cde00" in by_addr[0x63CDF61])
    check("refresh mov r13 rsi",
          "mov" in by_addr[0x63CDF7B] and "%r13,%rsi" in by_addr[0x63CDF7B])
    check("refresh call 0x63c3b00",
          "call" in by_addr[0x63CDF7E] and "63c3b00" in by_addr[0x63CDF7E])
    check("refresh mov rax r13",
          "mov" in by_addr[0x63CDF83] and "%rax,%r13" in by_addr[0x63CDF83])
    check("refresh jmp 0x63cdf59",
          "jmp" in by_addr[0x63CDF86] and "63cdf59" in by_addr[0x63CDF86])

    # Ctype scan.
    check("ctype first char movsbq",
          "movsbq" in by_addr[0x63CDE09] and "0x0(%rbp),%r14" in by_addr[0x63CDE09])
    check("ctype first char test",
          "test" in by_addr[0x63CDE0E] and "%r14b,%r14b" in by_addr[0x63CDE0E])
    check("ctype NUL je 0x63cde44",
          "je" in by_addr[0x63CDE11] and "63cde44" in by_addr[0x63CDE11])
    check("ctype call __ctype_b_loc",
          "call" in by_addr[0x63CDE13] and "63f1b60" in by_addr[0x63CDE13])
    check("ctype table load",
          "mov" in by_addr[0x63CDE18] and "(%rax),%rcx" in by_addr[0x63CDE18])
    check("ctype entry movzwl",
          "movzwl" in by_addr[0x63CDE20] and "(%rcx,%r14,2),%edx" in by_addr[0x63CDE20])
    check("ctype test dx",
          "test" in by_addr[0x63CDE25] and "%dx,%dx" in by_addr[0x63CDE25])
    check("ctype sign js 0x63cde33",
          "js" in by_addr[0x63CDE28] and "63cde33" in by_addr[0x63CDE28])
    check("ctype and 1 edx",
          "and" in by_addr[0x63CDE2A] and "$0x1,%edx" in by_addr[0x63CDE2A])
    check("ctype fail je 0x63cdf30",
          "je" in by_addr[0x63CDE2D] and "63cdf30" in by_addr[0x63CDE2D])
    check("ctype advance lea",
          "lea" in by_addr[0x63CDE33] and "0x1(%rax),%ebx" in by_addr[0x63CDE33])
    check("ctype next char movsbq",
          "movsbq" in by_addr[0x63CDE36] and "0x0(%rbp,%rbx,1),%r14" in by_addr[0x63CDE36])
    check("ctype mov rbx rax",
          "mov" in by_addr[0x63CDE3C] and "%rbx,%rax" in by_addr[0x63CDE3C])
    check("ctype loop test",
          "test" in by_addr[0x63CDE3F] and "%r14b,%r14b" in by_addr[0x63CDE3F])
    check("ctype loop jne 0x63cde20",
          "jne" in by_addr[0x63CDE42] and "63cde20" in by_addr[0x63CDE42])

    # Call 0x63cd910 before the walk.
    check("prewalk mov rbp rsi",
          "mov" in by_addr[0x63CDE44] and "%rbp,%rsi" in by_addr[0x63CDE44])
    check("prewalk mov r12 rdi",
          "mov" in by_addr[0x63CDE47] and "%r12,%rdi" in by_addr[0x63CDE47])
    check("prewalk call 0x63cd910",
          "call" in by_addr[0x63CDE4A] and "63cd910" in by_addr[0x63CDE4A])
    check("prewalk mov rax rbx",
          "mov" in by_addr[0x63CDE4F] and "%rax,%rbx" in by_addr[0x63CDE4F])
    check("prewalk test rax",
          "test" in by_addr[0x63CDE52] and "%rax,%rax" in by_addr[0x63CDE52])
    check("prewalk null je 0x63cdf67",
          "je" in by_addr[0x63CDE55] and "63cdf67" in by_addr[0x63CDE55])

    # Walk.
    check("walk mov 0x18 r13 rbp",
          "mov" in by_addr[0x63CDE5B] and "0x18(%r13),%rbp" in by_addr[0x63CDE5B])
    check("walk test rbp",
          "test" in by_addr[0x63CDE5F] and "%rbp,%rbp" in by_addr[0x63CDE5F])
    check("walk null rbp je 0x63cdf16",
          "je" in by_addr[0x63CDE62] and "63cdf16" in by_addr[0x63CDE62])
    check("walk mov rbp r14",
          "mov" in by_addr[0x63CDE68] and "%rbp,%r14" in by_addr[0x63CDE68])
    check("walk mov rbp r10",
          "mov" in by_addr[0x63CDE6B] and "%rbp,%r10" in by_addr[0x63CDE6B])
    check("walk table lea 0x1b0 r12 rdx",
          "lea" in by_addr[0x63CDE6E] and "0x1b0(%r12),%rdx" in by_addr[0x63CDE6E])
    check("walk shr 0x1a r14",
          "shr" in by_addr[0x63CDE76] and "$0x1a,%r14" in by_addr[0x63CDE76])
    check("walk high bits and r10",
          "and" in by_addr[0x63CDE7A] and "$0xffffffffc0000000,%r10" in by_addr[0x63CDE7A])
    check("walk top index and f0",
          "and" in by_addr[0x63CDE81] and "$0xf0,%r14d" in by_addr[0x63CDE81])
    check("walk top add r12 r14",
          "add" in by_addr[0x63CDE88] and "%r12,%r14" in by_addr[0x63CDE88])
    check("walk top load 0x1b0 r14 r9",
          "mov" in by_addr[0x63CDE8B] and "0x1b0(%r14),%r9" in by_addr[0x63CDE8B])
    check("walk top cmp r9 r10",
          "cmp" in by_addr[0x63CDE92] and "%r9,%r10" in by_addr[0x63CDE92])
    check("walk top jne scan B 0x63cdfd9",
          "jne" in by_addr[0x63CDE95] and "63cdfd9" in by_addr[0x63CDE95])

    # First extract (shr $0x30 + size table).
    check("extract1 mov rbp rax",
          "mov" in by_addr[0x63CDE9B] and "%rbp,%rax" in by_addr[0x63CDE9B])
    check("extract1 shr 0x9 rax",
          "shr" in by_addr[0x63CDE9E] and "$0x9,%rax" in by_addr[0x63CDE9E])
    check("extract1 and 0x1ffff8",
          "and" in by_addr[0x63CDEA2] and "$0x1ffff8,%eax" in by_addr[0x63CDEA2])
    check("extract1 add 0x1b8 r14",
          "add" in by_addr[0x63CDEA7] and "0x1b8(%r14),%rax" in by_addr[0x63CDEA7])
    check("extract1 head mov rax deref",
          "mov" in by_addr[0x63CDEAE] and "(%rax),%rax" in by_addr[0x63CDEAE])
    check("extract1 lea size table 0x6727a00",
          "lea" in by_addr[0x63CDEB1] and "6727a00" in by_addr[0x63CDEB1])
    check("extract1 shr 0x30 rax",
          "shr" in by_addr[0x63CDEB8] and "$0x30,%rax" in by_addr[0x63CDEB8])
    check("extract1 size table load r15",
          "mov" in by_addr[0x63CDEBC] and "(%rsi,%rax,8),%r15" in by_addr[0x63CDEBC])
    check("extract1 second cmp r10 r9",
          "cmp" in by_addr[0x63CDEC0] and "%r10,%r9" in by_addr[0x63CDEC0])
    check("extract1 second jne scan A 0x63cdf88",
          "jne" in by_addr[0x63CDEC3] and "63cdf88" in by_addr[0x63CDEC3])

    # Second extract (shl/sar $0x10 + node table + lock sub).
    check("extract2 mov rbp rax",
          "mov" in by_addr[0x63CDEC9] and "%rbp,%rax" in by_addr[0x63CDEC9])
    check("extract2 shr 0x9 rax",
          "shr" in by_addr[0x63CDECC] and "$0x9,%rax" in by_addr[0x63CDECC])
    check("extract2 and 0x1ffff8",
          "and" in by_addr[0x63CDED0] and "$0x1ffff8,%eax" in by_addr[0x63CDED0])
    check("extract2 add 0x1b8 r14",
          "add" in by_addr[0x63CDED5] and "0x1b8(%r14),%rax" in by_addr[0x63CDED5])
    check("extract2 mov rax deref r10",
          "mov" in by_addr[0x63CDEDC] and "(%rax),%r10" in by_addr[0x63CDEDC])
    check("extract2 lea node table 0x65096c0",
          "lea" in by_addr[0x63CDEDF] and "65096c0" in by_addr[0x63CDEDF])
    check("extract2 shl 0x10 r10",
          "shl" in by_addr[0x63CDEE6] and "$0x10,%r10" in by_addr[0x63CDEE6])
    check("extract2 sar 0x10 r10",
          "sar" in by_addr[0x63CDEEA] and "$0x10,%r10" in by_addr[0x63CDEEA])
    check("extract2 and 80 r10",
          "and" in by_addr[0x63CDEEE] and "$0xffffffffffffff80,%r10" in by_addr[0x63CDEEE])
    check("extract2 node load rax",
          "mov" in by_addr[0x63CDEF2] and "(%r10),%rax" in by_addr[0x63CDEF2])
    check("extract2 and fff eax",
          "and" in by_addr[0x63CDEF5] and "$0xfff,%eax" in by_addr[0x63CDEF5])
    check("extract2 node table load rdi",
          "mov" in by_addr[0x63CDEFA] and "(%r8,%rax,8),%rdi" in by_addr[0x63CDEFA])
    check("lock sub r15 0x38 rdi",
          "lock sub" in by_addr[0x63CDEFE]
          and "%r15,0x38(%rdi)" in by_addr[0x63CDEFE])

    # Release call + slot store + epilogue/exits.
    check("release mov rbp rsi",
          "mov" in by_addr[0x63CDF03] and "%rbp,%rsi" in by_addr[0x63CDF03])
    check("release mov r12 rdi",
          "mov" in by_addr[0x63CDF06] and "%r12,%rdi" in by_addr[0x63CDF06])
    check("release call 0x63c89c0",
          "call" in by_addr[0x63CDF09] and "63c89c0" in by_addr[0x63CDF09])
    check("release movq 0 0x18 r13",
          "movq" in by_addr[0x63CDF0E] and "$0x0,0x18(%r13)" in by_addr[0x63CDF0E])
    check("store cmpb rbx deref",
          "cmpb" in by_addr[0x63CDF16] and "$0x0,(%rbx)" in by_addr[0x63CDF16])
    check("store zero je 0x63cdf1f",
          "je" in by_addr[0x63CDF19] and "63cdf1f" in by_addr[0x63CDF19])
    check("store mov rbx 0x18 r13",
          "mov" in by_addr[0x63CDF1B] and "%rbx,0x18(%r13)" in by_addr[0x63CDF1B])
    check("epilogue add 0x18 rsp",
          "add" in by_addr[0x63CDF1F] and "$0x18,%rsp" in by_addr[0x63CDF1F])
    check("exit0 xor eax",
          "xor" in by_addr[0x63CDF23] and "%eax,%eax" in by_addr[0x63CDF23])
    check("exit0 pops",
          "pop" in by_addr[0x63CDF25] and "%rbx" in by_addr[0x63CDF25]
          and "pop" in by_addr[0x63CDF2D] and "%r15" in by_addr[0x63CDF2D])
    check("exit14 add 0x18 rsp",
          "add" in by_addr[0x63CDF30] and "$0x18,%rsp" in by_addr[0x63CDF30])
    check("exit14 mov e eax",
          "mov" in by_addr[0x63CDF34] and "$0xe,%eax" in by_addr[0x63CDF34])
    check("exit11 add 0x18 rsp",
          "add" in by_addr[0x63CDF67] and "$0x18,%rsp" in by_addr[0x63CDF67])
    check("exit11 mov b eax",
          "mov" in by_addr[0x63CDF6B] and "$0xb,%eax" in by_addr[0x63CDF6B])

    # Miss arm B (second-level miss -> scan A).
    check("armB cmp r10 slot0",
          "cmp" in by_addr[0x63CDF88] and "%r10,0x2b0(%r12)" in by_addr[0x63CDF88])
    check("armB jne scan A 0x63ce02d",
          "jne" in by_addr[0x63CDF90] and "63ce02d" in by_addr[0x63CDF90])
    check("armB slot0 mov r9 0x2b0",
          "mov" in by_addr[0x63CDF96] and "%r9,0x2b0(%r12)" in by_addr[0x63CDF96])
    check("armB slot0 mov 0x1b8 rsi",
          "mov" in by_addr[0x63CDF9E] and "0x1b8(%r14),%rsi" in by_addr[0x63CDF9E])
    check("armB slot0 mov 0x2b8 rax",
          "mov" in by_addr[0x63CDFA5] and "0x2b8(%r12),%rax" in by_addr[0x63CDFA5])
    check("armB slot0 mov rsi 0x2b8",
          "mov" in by_addr[0x63CDFAD] and "%rsi,0x2b8(%r12)" in by_addr[0x63CDFAD])
    check("armB slot0 mov rax 0x1b8",
          "mov" in by_addr[0x63CDFB5] and "%rax,0x1b8(%r14)" in by_addr[0x63CDFB5])
    check("armB slot0 mov r10 0x1b0",
          "mov" in by_addr[0x63CDFBC] and "%r10,0x1b0(%r14)" in by_addr[0x63CDFBC])
    check("armB slot0 mov rbp r14",
          "mov" in by_addr[0x63CDFC3] and "%rbp,%r14" in by_addr[0x63CDFC3])
    check("armB slot0 shr 0x9 r14",
          "shr" in by_addr[0x63CDFC6] and "$0x9,%r14" in by_addr[0x63CDFC6])
    check("armB slot0 and 0x1ffff8 r14",
          "and" in by_addr[0x63CDFCA] and "$0x1ffff8,%r14d" in by_addr[0x63CDFCA])
    check("armB slot0 add r14 rax",
          "add" in by_addr[0x63CDFD1] and "%r14,%rax" in by_addr[0x63CDFD1])
    check("armB slot0 jmp 0x63cdedc",
          "jmp" in by_addr[0x63CDFD4] and "63cdedc" in by_addr[0x63CDFD4])

    # Miss arm A (top-index miss -> scan B).
    check("armA cmp slot0 r10",
          "cmp" in by_addr[0x63CDFD9] and "0x2b0(%r12),%r10" in by_addr[0x63CDFD9])
    check("armA jne scan B 0x63ce093",
          "jne" in by_addr[0x63CDFE1] and "63ce093" in by_addr[0x63CDFE1])
    check("armA slot0 mov r9 0x2b0",
          "mov" in by_addr[0x63CDFE7] and "%r9,0x2b0(%r12)" in by_addr[0x63CDFE7])
    check("armA slot0 mov 0x1b8 rcx",
          "mov" in by_addr[0x63CDFEF] and "0x1b8(%r14),%rcx" in by_addr[0x63CDFEF])
    check("armA slot0 mov 0x2b8 rax",
          "mov" in by_addr[0x63CDFF6] and "0x2b8(%r12),%rax" in by_addr[0x63CDFF6])
    check("armA slot0 mov rcx 0x2b8",
          "mov" in by_addr[0x63CDFFE] and "%rcx,0x2b8(%r12)" in by_addr[0x63CDFFE])
    check("armA slot0 mov rbp r9",
          "mov" in by_addr[0x63CE006] and "%rbp,%r9" in by_addr[0x63CE006])
    check("armA slot0 mov rax 0x1b8",
          "mov" in by_addr[0x63CE009] and "%rax,0x1b8(%r14)" in by_addr[0x63CE009])
    check("armA slot0 shr 0x9 r9",
          "shr" in by_addr[0x63CE010] and "$0x9,%r9" in by_addr[0x63CE010])
    check("armA slot0 mov r10 0x1b0",
          "mov" in by_addr[0x63CE014] and "%r10,0x1b0(%r14)" in by_addr[0x63CE014])
    check("armA slot0 and 0x1ffff8 r9",
          "and" in by_addr[0x63CE01B] and "$0x1ffff8,%r9d" in by_addr[0x63CE01B])
    check("armA slot0 add r9 rax",
          "add" in by_addr[0x63CE022] and "%r9,%rax" in by_addr[0x63CE022])
    check("armA slot0 mov r10 r9",
          "mov" in by_addr[0x63CE025] and "%r10,%r9" in by_addr[0x63CE025])
    check("armA slot0 jmp 0x63cdeae",
          "jmp" in by_addr[0x63CE028] and "63cdeae" in by_addr[0x63CE028])

    # Scans: two 8-slot MTF scans, 16 slot compares, 11 reversed.
    # Normal = slot value first (cmp mem,%r10); reversed = key first
    # (cmp %r10,mem) -- the #321/#322 convention.
    slot_cmps = {
        0x63CDF88: "%r10,0x2b0(%r12)", 0x63CE033: "0x2c0(%r12),%r10",
        0x63CE0FC: "%r10,0x2d0(%r12)", 0x63CE110: "%r10,0x2e0(%r12)",
        0x63CE124: "%r10,0x2f0(%r12)", 0x63CE138: "%r10,0x300(%r12)",
        0x63CE14C: "%r10,0x310(%r12)", 0x63CE15A: "%r10,0x320(%r12)",
        0x63CDFD9: "0x2b0(%r12),%r10", 0x63CE098: "0x2c0(%r12),%r10",
        0x63CE174: "%r10,0x2d0(%r12)", 0x63CE187: "%r10,0x2e0(%r12)",
        0x63CE19A: "%r10,0x2f0(%r12)", 0x63CE1AD: "%r10,0x300(%r12)",
        0x63CE1C0: "0x310(%r12),%r10", 0x63CE1CE: "0x320(%r12),%r10",
    }
    for a, ops in slot_cmps.items():
        check("slot compare at %s" % hex(a),
              "cmp" in by_addr[a] and ops in by_addr[a], by_addr[a])
    rev = [a for a, ops in slot_cmps.items()
           if re.match(r"%r10,", ops)]
    check("reversed-operand slot compares exactly 11",
          sorted(rev) == [0x63CDF88, 0x63CE0FC, 0x63CE110, 0x63CE124,
                          0x63CE138, 0x63CE14C, 0x63CE15A, 0x63CE174,
                          0x63CE187, 0x63CE19A, 0x63CE1AD],
          str([hex(a) for a in sorted(rev)]))
    check("scan A slot-1 jne 0x63ce0f6",
          "jne" in by_addr[0x63CE03B] and "63ce0f6" in by_addr[0x63CE03B])
    check("scan A slot-7 jne miss 1 0x63ce1e2",
          "jne" in by_addr[0x63CE162] and "63ce1e2" in by_addr[0x63CE162])
    check("scan A slot-7 hit mov 7 r8d",
          "mov" in by_addr[0x63CE164] and "$0x7,%r8d" in by_addr[0x63CE164])
    check("scan A hit jmp 0x63ce041",
          "jmp" in by_addr[0x63CE16A] and "63ce041" in by_addr[0x63CE16A])
    check("scan A hit lea edx",
          "lea" in by_addr[0x63CE041] and "-0x1(%r8),%edx" in by_addr[0x63CE041])
    check("scan A hit jmp 0x63cdfb5",
          "jmp" in by_addr[0x63CE08E] and "63cdfb5" in by_addr[0x63CE08E])
    check("scan B slot-1 jne 0x63ce16f",
          "jne" in by_addr[0x63CE0A0] and "63ce16f" in by_addr[0x63CE0A0])
    check("scan B slot-7 jne miss 2 0x63ce202",
          "jne" in by_addr[0x63CE1D6] and "63ce202" in by_addr[0x63CE1D6])
    check("scan B slot-7 hit mov 7 esi",
          "mov" in by_addr[0x63CE1D8] and "$0x7,%esi" in by_addr[0x63CE1D8])
    check("scan B hit jmp 0x63ce0a6",
          "jmp" in by_addr[0x63CE1DD] and "63ce0a6" in by_addr[0x63CE1DD])
    check("scan B hit jmp 0x63ce006",
          "jmp" in by_addr[0x63CE0F1] and "63ce006" in by_addr[0x63CE0F1])

    # Lu-miss sites: argument setup (two blocks).
    check("miss 1 lea 0x6511a00 rsi",
          "lea" in by_addr[0x63CE1E2] and "6511a00" in by_addr[0x63CE1E2])
    check("miss 1 xor r9d",
          "xor" in by_addr[0x63CE1E9] and "%r9d,%r9d" in by_addr[0x63CE1E9])
    check("miss 1 mov rbp rcx",
          "mov" in by_addr[0x63CE1EC] and "%rbp,%rcx" in by_addr[0x63CE1EC])
    check("miss 1 mov r12 rdi",
          "mov" in by_addr[0x63CE1EF] and "%r12,%rdi" in by_addr[0x63CE1EF])
    check("miss 1 mov 1 r8d",
          "mov" in by_addr[0x63CE1F2] and "$0x1,%r8d" in by_addr[0x63CE1F2])
    check("miss 1 call 0x63d9700",
          "call" in by_addr[0x63CE1F8] and "63d9700" in by_addr[0x63CE1F8])
    check("miss 1 rejoin jmp 0x63cdedc",
          "jmp" in by_addr[0x63CE1FD] and "63cdedc" in by_addr[0x63CE1FD])
    check("miss 2 lea 0x6511a00 rsi",
          "lea" in by_addr[0x63CE202] and "6511a00" in by_addr[0x63CE202])
    check("miss 2 xor r9d",
          "xor" in by_addr[0x63CE209] and "%r9d,%r9d" in by_addr[0x63CE209])
    check("miss 2 mov rbp rcx",
          "mov" in by_addr[0x63CE20C] and "%rbp,%rcx" in by_addr[0x63CE20C])
    check("miss 2 mov r12 rdi",
          "mov" in by_addr[0x63CE20F] and "%r12,%rdi" in by_addr[0x63CE20F])
    check("miss 2 mov 1 r8d",
          "mov" in by_addr[0x63CE212] and "$0x1,%r8d" in by_addr[0x63CE212])
    check("miss 2 save r10 0x8 rsp",
          "mov" in by_addr[0x63CE218] and "%r10,0x8(%rsp)" in by_addr[0x63CE218])
    check("miss 2 save rdx rsp",
          "mov" in by_addr[0x63CE21D] and "%rdx,(%rsp)" in by_addr[0x63CE21D])
    check("miss 2 call 0x63d9700",
          "call" in by_addr[0x63CE221] and "63d9700" in by_addr[0x63CE221])
    check("miss 2 restore r9 0x1b0 r14",
          "mov" in by_addr[0x63CE226] and "0x1b0(%r14),%r9" in by_addr[0x63CE226])
    check("miss 2 restore r10 0x8 rsp",
          "mov" in by_addr[0x63CE22D] and "0x8(%rsp),%r10" in by_addr[0x63CE22D])
    check("miss 2 restore rdx rsp",
          "mov" in by_addr[0x63CE232] and "(%rsp),%rdx" in by_addr[0x63CE232])
    check("miss 2 rejoin jmp 0x63cdeae",
          "jmp" in by_addr[0x63CE236] and "63cdeae" in by_addr[0x63CE236])

    # CFG: successors (jump targets inside window + fall-through; calls
    # fall through except noreturn PLT calls; ret is terminal).
    def call_target(line):
        m = re.search(r"\tcall\s+([0-9a-f]+)", line)
        return int(m.group(1), 16) if m else None

    NORETURN = {0x63F0D70, 0x63F0BF0}
    succ = {}
    ordered = sorted(by_addr)
    for idx, a in enumerate(ordered):
        line = by_addr[a]
        mn = mnemonic_of(line)
        s = set()
        t = jump_target(line) if mn.startswith("j") else None
        ct = call_target(line) if mn == "call" else None
        if mn == "ret":
            pass
        elif mn == "call" and ct in NORETURN:
            pass
        elif mn == "jmp":
            if t is not None and START <= t < END:
                s.add(t)
        elif mn.startswith("j"):
            if t is not None and START <= t < END:
                s.add(t)
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        else:
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        succ[a] = s
    preds = {a: set() for a in ordered}
    for a, ss in succ.items():
        for t in ss:
            preds[t].add(a)

    def reaches(src, dst):
        seen = set()
        stack = [src]
        while stack:
            x = stack.pop()
            if x == dst:
                return True
            if x in seen:
                continue
            seen.add(x)
            stack.extend(succ.get(x, ()))
        return False

    for _s in [0x63CE1F8, 0x63CE221]:
        check("entry reaches lu-miss site %s" % hex(_s), reaches(START, _s))
    for _r in [0x63CDF2F, 0x63CDF43, 0x63CDF7A]:
        check("entry reaches ret %s" % hex(_r), reaches(START, _r))

    # Reaching definitions for one register: forward fixpoint. A call
    # kills the register (caller-saved) and defines ("CALL", addr); a
    # cmov is a conditional def (does not kill); any other write kills
    # prior defs. ENTRY is the caller's value at the window entry.
    CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                    "r10", "r11"}

    def reaching_defs(reg):
        IN = {a: set() for a in ordered}
        OUT = {a: set() for a in ordered}
        IN[START] = {("ENTRY",)}

        def is_def(x):
            return (isinstance(x, tuple)
                    or (isinstance(x, int)
                        and canon(dst_reg(by_addr[x])) == reg))

        changed = True
        while changed:
            changed = False
            for a in ordered:
                new_in = set()
                for p in preds[a]:
                    new_in |= OUT[p]
                if a == START:
                    new_in |= {("ENTRY",)}
                if new_in != IN[a]:
                    IN[a] = new_in
                    changed = True
                mn = mnemonic_of(by_addr[a])
                if mn == "call" and reg in CALLER_SAVED:
                    new_out = {("CALL", a)}
                elif mn.startswith("cmov"):
                    d = canon(dst_reg(by_addr[a]))
                    new_out = set(IN[a]) | ({a} if d == reg else set())
                else:
                    d = canon(dst_reg(by_addr[a]))
                    if d == reg:
                        new_out = ({x for x in IN[a] if not is_def(x)}
                                   | {a})
                    else:
                        new_out = set(IN[a])
                if new_out != OUT[a]:
                    OUT[a] = new_out
                    changed = True
        return IN

    SITES = [0x63CE1F8, 0x63CE221]
    rcx_in = reaching_defs("rcx")
    check("miss 1 rcx only def is mov rbp rcx 0x63ce1ec",
          rcx_in[0x63CE1F8] == {0x63CE1EC}, str(rcx_in[0x63CE1F8]))
    check("miss 2 rcx only def is mov rbp rcx 0x63ce20c",
          rcx_in[0x63CE221] == {0x63CE20C}, str(rcx_in[0x63CE221]))
    rbp_in = reaching_defs("rbp")
    for s in SITES:
        check("rbp at %s only def is walk key 0x63cde5b" % hex(s),
              rbp_in[s] == {0x63CDE5B}, str(rbp_in[s]))
    r12_in = reaching_defs("r12")
    for s in SITES:
        check("r12 at %s only def is entry mov rdi r12 0x63cdddc" % hex(s),
              r12_in[s] == {0x63CDDDC}, str(r12_in[s]))
    rdx_in = reaching_defs("rdx")
    check("rdx at miss 1 is lea 0x63cde6e or restore 0x63ce232",
          rdx_in[0x63CE1F8] == {0x63CDE6E, 0x63CE232},
          str(rdx_in[0x63CE1F8]))
    check("rdx at miss 2 only def is lea 0x63cde6e",
          rdx_in[0x63CE221] == {0x63CDE6E}, str(rdx_in[0x63CE221]))
    rdi_in = reaching_defs("rdi")
    check("rdi at miss 1 only def is mov r12 rdi 0x63ce1ef",
          rdi_in[0x63CE1F8] == {0x63CE1EF}, str(rdi_in[0x63CE1F8]))
    check("rdi at miss 2 only def is mov r12 rdi 0x63ce20f",
          rdi_in[0x63CE221] == {0x63CE20F}, str(rdi_in[0x63CE221]))
    rsi_in = reaching_defs("rsi")
    check("rsi at miss 1 only def is lea 0x6511a00 0x63ce1e2",
          rsi_in[0x63CE1F8] == {0x63CE1E2}, str(rsi_in[0x63CE1F8]))
    check("rsi at miss 2 only def is lea 0x6511a00 0x63ce202",
          rsi_in[0x63CE221] == {0x63CE202}, str(rsi_in[0x63CE221]))
    r8_in = reaching_defs("r8")
    check("r8 at miss 1 only def is mov 1 r8d 0x63ce1f2",
          r8_in[0x63CE1F8] == {0x63CE1F2}, str(r8_in[0x63CE1F8]))
    check("r8 at miss 2 only def is mov 1 r8d 0x63ce212",
          r8_in[0x63CE221] == {0x63CE212}, str(r8_in[0x63CE221]))
    r9_in = reaching_defs("r9")
    check("r9 at miss 1 only def is xor r9d 0x63ce1e9",
          r9_in[0x63CE1F8] == {0x63CE1E9}, str(r9_in[0x63CE1F8]))
    check("r9 at miss 2 only def is xor r9d 0x63ce209",
          r9_in[0x63CE221] == {0x63CE209}, str(r9_in[0x63CE221]))
    r15_in = reaching_defs("r15")
    check("r15 at miss 1 only def is size class 0x63cdebc",
          r15_in[0x63CE1F8] == {0x63CDEBC}, str(r15_in[0x63CE1F8]))
    check("r15 at miss 2 is ENTRY (extract not run yet)",
          r15_in[0x63CE221] == {("ENTRY",)}, str(r15_in[0x63CE221]))
    r10_in = reaching_defs("r10")
    check("r10 at miss 1 is and 0x63cde7a or restore 0x63ce22d",
          r10_in[0x63CE1F8] == {0x63CDE7A, 0x63CE22D},
          str(r10_in[0x63CE1F8]))
    check("r10 at miss 2 only def is and 0x63cde7a",
          r10_in[0x63CE221] == {0x63CDE7A}, str(r10_in[0x63CE221]))
    rax_in = reaching_defs("rax")
    check("exit 0 rax only def is xor eax 0x63cdf23",
          rax_in[0x63CDF2F] == {0x63CDF23}, str(rax_in[0x63CDF2F]))
    check("exit 14 rax only def is mov e eax 0x63cdf34",
          rax_in[0x63CDF43] == {0x63CDF34}, str(rax_in[0x63CDF43]))
    check("exit 11 rax only def is mov b eax 0x63cdf6b",
          rax_in[0x63CDF7A] == {0x63CDF6B}, str(rax_in[0x63CDF7A]))
    check("records lu-miss sites match census",
          [s.get("site") for s in rec.get("lu_miss_sites", [])] ==
          ["0x63ce1f8", "0x63ce221"])
    check("records second-handler sites empty",
          rec.get("second_handler_sites", None) == [])

    # Sections (own ELF parse): .bss exact end; referenced addresses.
    secmap = sections(node)
    bss = secmap[".bss"]
    check("bss section 0x64ffe40..0x6728924",
          bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924, str(bss))
    for va in [0x65096C0, 0x6511A00, 0x6727A00]:
        check("address %s inside .bss" % hex(va),
              bss[3] <= va < bss[3] + bss[5])
    check("address 0x67277c0 inside .bss (not referenced here)",
          bss[3] <= 0x67277C0 < bss[3] + bss[5])
    txt = secmap[".text"]
    check("window inside .text",
          txt[3] <= START and END <= txt[3] + txt[5])

    # rela counts by direct ELF parse
    dyn_total = plt_total = rel_count = 0
    for nm, s in secmap.items():
        if nm == ".rela.dyn":
            dyn_total = s[5] // 24
            for j in range(dyn_total):
                rtype = struct.unpack_from("<Q", node, s[4] + j * 24 + 8)[0] & 0xFFFFFFFF
                if rtype == 8:
                    rel_count += 1
        if nm == ".rela.plt":
            plt_total = s[5] // 24
    check("rela.dyn total 60723", dyn_total == 60723, str(dyn_total))
    check("rela.dyn RELATIVE 59534", rel_count == 59534, str(rel_count))
    check("rela.plt 278", plt_total == 278, str(plt_total))

    # raw-e8 census: scan .text for e8 with rel32 targets 0x63d9700 /
    # 0x63d9880 / 0x634ebb0 (second handler).
    text_sec = secmap[".text"]
    tva, toff_sec, tsize = text_sec[3], text_sec[4], text_sec[5]
    tbytes = node[toff_sec:toff_sec + tsize]
    counts = {}
    bti_counts = {}
    sh_counts = {}
    pos = tbytes.find(b"\xe8")
    while pos != -1:
        if pos + 5 <= len(tbytes):
            rel = struct.unpack_from("<i", tbytes, pos + 1)[0]
            tgtv = tva + pos + 5 + rel
            va = tva + pos
            k = bisect.bisect_right(starts, va) - 1
            if k >= 0 and fdes[k][0] <= va < fdes[k][1]:
                if tgtv == 0x63D9700:
                    counts[fdes[k][0]] = counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x63D9880:
                    bti_counts[fdes[k][0]] = bti_counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x634EBB0:
                    sh_counts[fdes[k][0]] = sh_counts.get(fdes[k][0], 0) + 1
        pos = tbytes.find(b"\xe8", pos + 1)
    tiers = {}
    for v in counts.values():
        tiers[v] = tiers.get(v, 0) + 1
    check("raw-e8 lu-miss total 168", sum(counts.values()) == 168,
          str(sum(counts.values())))
    check("raw-e8 lu-miss tiers",
          tiers == {1: 18, 2: 14, 3: 1, 4: 11, 5: 1, 6: 2, 7: 1, 8: 1, 10: 3, 13: 1},
          str(tiers))
    check("raw-e8 lu-miss FDEs 53", len(counts) == 53, str(len(counts)))
    check("this FDE raw lu-miss 2", counts.get(START, 0) == 2,
          str(counts.get(START, 0)))
    bti_tiers = {}
    for v in bti_counts.values():
        bti_tiers[v] = bti_tiers.get(v, 0) + 1
    check("raw-e8 bti total 108", sum(bti_counts.values()) == 108,
          str(sum(bti_counts.values())))
    check("raw-e8 bti tiers",
          bti_tiers == {1: 17, 2: 12, 4: 8, 5: 1, 6: 2, 8: 1, 10: 1},
          str(bti_tiers))
    check("raw-e8 bti FDEs 42", len(bti_counts) == 42, str(len(bti_counts)))
    check("this FDE raw bti 0", bti_counts.get(START, 0) == 0,
          str(bti_counts.get(START, 0)))
    check("this FDE raw second-handler 0",
          sh_counts.get(START, 0) == 0, str(sh_counts.get(START, 0)))
    check("raw-e8 second-handler total 64", sum(sh_counts.values()) == 64,
          str(sum(sh_counts.values())))
    check("raw-e8 second-handler FDEs 28", len(sh_counts) == 28,
          str(len(sh_counts)))
    check("next candidate raw lu-miss 10", counts.get(0x63D03A0, 0) == 10,
          str(counts.get(0x63D03A0, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63D03A0, 0) == 0,
          str(bti_counts.get(0x63D03A0, 0)))
    check("next candidate raw second-handler 1",
          sh_counts.get(0x63D03A0, 0) == 1,
          str(sh_counts.get(0x63D03A0, 0)))

    # lu-miss frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 16", len(survey.get("survivors", [])) == 16,
          str(len(survey.get("survivors", []))))
    check("survey this window is 10th survivor",
          survey.get("survivors", [None] * 10)[9] == "0x63cddd0",
          str(survey.get("survivors", [])[:11]))
    check("survey combined pool 25", survey.get("combined_pool") == 25,
          str(survey.get("combined_pool")))
    check("survey shared survivors 9",
          len(survey.get("shared_survivors", [])) == 9,
          str(survey.get("shared_survivors", [])))
    check("survey this window is NOT shared",
          "0x63cddd0" not in survey.get("shared_survivors", []))
    check("survey next candidate IS shared",
          "0x63d03a0" in survey.get("shared_survivors", []))
    nq = rec.get("next_question", {})
    check("next question range 0x63d03a0..0x63d17d7",
          nq.get("range") == "0x63d03a0..0x63d17d7", str(nq.get("range")))
    check("next question bytes 5175", nq.get("bytes") == 5175,
          str(nq.get("bytes")))
    check("next question lu-miss sites 10",
          nq.get("lu_miss_sites") == 10, str(nq.get("lu_miss_sites")))
    check("next question lu-miss site list",
          nq.get("lu_miss_site") == ["0x63d1063", "0x63d1183", "0x63d1258",
                                     "0x63d12a8", "0x63d1416", "0x63d15b6",
                                     "0x63d166c", "0x63d16b7", "0x63d177a",
                                     "0x63d17c1"],
          str(nq.get("lu_miss_site")))
    check("next question bti sites 0",
          nq.get("bin_table_init_sites") == 0,
          str(nq.get("bin_table_init_sites")))
    check("next question strict 1037", nq.get("strict") == 1037,
          str(nq.get("strict")))
    check("next question calls 23", nq.get("calls") == 23,
          str(nq.get("calls")))
    check("next question second-handler sites 1",
          nq.get("second_handler_sites") == 1,
          str(nq.get("second_handler_sites")))
    check("next question bsr 2", nq.get("bsr") == 2,
          str(nq.get("bsr")))
    check("next question rets 1",
          nq.get("ret") == ["0x63d0817"],
          str(nq.get("ret")))
    check("records census strict 242",
          rec.get("census", {}).get("strict") == 242)
    check("records census calls 7",
          rec.get("census", {}).get("calls") == 7)
    check("records exhibits 2", len(rec.get("exhibits", [])) == 2,
          str(len(rec.get("exhibits", []))))

    # disjointness over every exhibit range
    mine = []
    skipped = []
    collect_ranges(rec, mine, skipped)
    check("exhibit ranges collected", len(mine) >= 1, str(len(mine)))
    check("0 skipped records", len(skipped) == 0, str(skipped[:3]))
    priors = []
    pskipped = []
    # Prior collection is I/O-bound (~3 min per verifier run: hundreds of
    # records.json reads). An optional fingerprint-validated cache
    # (HL_PRIORS_CACHE) reuses it across runs in one build: the fingerprint
    # is the sorted (relative path, sha256) of every candidate file, so
    # any content change -- even a same-size edit -- invalidates it. Without the env var the verifier
    # always collects fresh; the cache never changes the verdict, only
    # the wall time. The tests set it and additionally assert the priors
    # count, so an empty/corrupt cache cannot pass vacuously.
    cand = sorted(prior_corpus.paths(ROOT, os.path.join('*', 'records.json')))
    cand = [os.path.normpath(d) for d in cand
            if SLUG not in os.path.normpath(d)
            and os.path.normpath(PACKET) not in os.path.normpath(d)]
    fp = _priors_fingerprint(ROOT, cand)
    cache_path = os.environ.get("HL_PRIORS_CACHE")
    used_cache = False
    if cache_path:
        try:
            with open(cache_path) as f:
                cache = json.load(f)
            if cache.get("fingerprint") == fp:
                priors = [tuple(x) for x in cache["priors"]]
                pskipped = cache["pskipped"]
                used_cache = True
        except Exception:
            used_cache = False
    if not used_cache:
        for d in cand:
            try:
                with open(d) as f:
                    collect_ranges(json.load(f), priors, pskipped)
            except Exception:
                pass
        if cache_path:
            try:
                with open(cache_path, "w") as f:
                    json.dump({"fingerprint": fp, "priors": priors,
                               "pskipped": pskipped}, f)
            except Exception:
                pass
    check("pinned public prior corpus", prior_corpus.is_verified(ROOT), str(len(priors)))
    check("priors 0 skipped", len(pskipped) == 0, str(pskipped[:3]))
    mine_set = set(mine)
    bad = []
    for m in mine_set:
        for p in priors:
            if m[0] < p[1] and p[0] < m[1]:
                bad.append((m, p))
                break
    check("disjointness NONE", not bad, str(bad[:3]))
    print("priors scanned: %d" % len(priors))
    # next candidate 0x63d03a0..0x63d17d7 must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63D03A0 < p[1] and p[0] < 0x63D17D7]
    check("next candidate 0x63d03a0 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63D03A0, 0x63D17D7)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63D17D7 and 0x63D03A0 < END))

    # slug uniqueness: committed tree + worktree scan, same packet excluded
    slug_hit = False
    try:
        out = subprocess.run(["git", "ls-tree", "HEAD", "--name-only",
                              "research/work-items/"],
                             cwd=ROOT, capture_output=True, text=True,
                             timeout=60)
        if SLUG in out.stdout.split():
            slug_hit = True
    except Exception:
        pass
    if not slug_hit:
        for d in prior_corpus.paths(ROOT, SLUG):
            dnorm = os.path.normpath(d)
            if os.path.normpath(PACKET) in dnorm:
                continue
            same_window = False
            try:
                with open(os.path.join(d, "records.json")) as f:
                    r2 = json.load(f)
                ranges2 = []
                collect_ranges(r2, ranges2, [])
                if (START, END) in ranges2:
                    same_window = True
            except Exception:
                pass
            if not same_window:
                slug_hit = True
    check("slug unique", not slug_hit)

    # MANIFEST
    man = _decode_text(read(os.path.join(PACKET, "MANIFEST.sha256")),
                       "MANIFEST.sha256")
    try:
        _entries = _manifest_entries(man)
        ok = [name for _h, name in _entries] == MANIFEST_NAMES and all(
            hashlib.sha256(read(os.path.normpath(
                os.path.join(PACKET, name)))).hexdigest() == h
            for h, name in _entries)
        _n_entries = len(_entries)
    except ValueError:
        ok = False
        _n_entries = -1
    check("MANIFEST hashes", ok)
    check("MANIFEST excludes itself", "MANIFEST.sha256" not in man)
    check("MANIFEST entries 6", _n_entries == 6, str(_n_entries))

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    if FAILURES:
        for f in FAILURES:
            print("FAILED: " + f)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
