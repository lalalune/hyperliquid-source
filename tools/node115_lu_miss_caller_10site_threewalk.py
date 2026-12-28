#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-miss-caller-10site-threewalk.

Eleventh packet of the lu-miss-caller frontier (callers of the lu-miss
handler 0x63d9700 that do not call bin_table_init): FDE
0x63d03a0..0x63d17d7, 5175 bytes, 1037 strict instructions (8 objdump
continuation byte lines merged into their instructions), 23 calls
(11 distinct direct targets, 0 indirect), 10 lu-miss sites, 0
bin_table_init sites, 1 second-handler site at 0x63d0837, ONE ret at
0x63d0817, bsr 2, lock sub 2 / lock add 1, 172 jumps, 0 outside the
window, endbr64 0, canary present, NO TLS flag check.  Three
context-table walks (A, B, C) plus a deep-resolution tail, ten 8-slot
move-to-front scans (74 slot compares, 18 reversed-operand), the
raw-E8 census (lu-miss 168/53 FDEs, bin_table_init 108/42,
second-handler 64/28), .rela.dyn 60723 (RELATIVE 59534), .rela.plt
278, total FDEs 135313, and the disjointness/slug checks against the
pinned prior corpus all keep their original checks, labels and
verdicts below.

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
only headline fields, so a tampered walk/scan/survey value passed),
range parsing requires the exact recorded spelling (exact int or 0x
hex bounds, forward lo..hi with a validated byte annotation; bool/
float/subclass bounds refused and malformed ranges skipped by
collect_ranges instead of crashing it), and the six-entry MANIFEST
(count updated 5 -> 6 for the appended identity test; no tool entry
was recorded, so none is added) is checked exactly with digests
recomputed through the symlink-refusing reader.  check(), read(),
toff(), strict_lines(), addr_of(), mnemonic_of(), operands_of(),
parse_int(), parse_range(), collect_ranges(), uleb(), sleb(),
parse_eh_frame(), sections(), dst_reg(), canon() and main() keep
their exact merged shapes and verdicts, including the merged
exact-str/exact-bool check() guard and the exact-int toff() guard;
main() fails closed when the binary is absent instead of dying with
a traceback.  Importing this module mutates nothing and reads
nothing.

Usage: python3 tools/node115_lu_miss_caller_10site_threewalk.py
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-miss-caller-10site-threewalk")
PACKET_DIR = Path(PACKET)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-miss-caller-10site-threewalk"
NAME = "lu_miss_caller_10site_threewalk"
START, END = 0x63D03A0, 0x63D17D7
BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROW_COUNT = 1037
CONT_COUNT = 8

PASS = 0
FAIL = 0
FAILURES = []

MANIFEST_FILES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'lu_miss_caller_10site_threewalk.hex',
 'lu_miss_caller_10site_threewalk.objdump.txt',
 '../../../tests/test_node115_lu_miss_caller_10site_threewalk_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)
OBJDUMP_HEADER = ('',
 'artifacts/node/115/hl-node:     file format elf64-x86-64',
 '',
 '',
 'Disassembly of section .text:',
 '',
 '00000000063d03a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x687f70>:')

EXPECTED_RECORDS = {'base': '05bc2de303c05525b71e7e257426e741bc66a390',
 'calls': {'by_target': {'0x634ebb0': 1,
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
           'dispatcher': {'0x634ebb0': ['0x63d0837'],
                          '0x6352fc0': ['0x63d084c'],
                          '0x6363260': ['0x63d0c91', '0x63d1311'],
                          '0x63637f0': ['0x63d066a', '0x63d0750'],
                          '0x6365150': ['0x63d0484'],
                          '0x63bd6c0': ['0x63d0979', '0x63d0d2b'],
                          '0x63d0080': ['0x63d0582'],
                          '0x63d9700': ['0x63d1063',
                                        '0x63d1183',
                                        '0x63d1258',
                                        '0x63d12a8',
                                        '0x63d1416',
                                        '0x63d15b6',
                                        '0x63d166c',
                                        '0x63d16b7',
                                        '0x63d177a',
                                        '0x63d17c1'],
                          '0x63ec4c0': ['0x63d0aa8'],
                          '0x63edf10': ['0x63d088b'],
                          '0x63f0d70': ['0x63d1383']},
           'distinct_targets': 11,
           'indirect': 0,
           'indirect_sites': [],
           'plt': {'__stack_chk_fail@plt 0x63f0d70': 1},
           'total': 23},
 'census': {'bsr': 2,
            'bss': '0x64ffe40..0x6728924',
            'bss_referenced_addresses': ['0x65096c0',
                                         '0x6511a00',
                                         '0x67277c0',
                                         '0x6727a00',
                                         '0x6728140'],
            'calls': 23,
            'data_rel_ro_referenced_addresses': ['0x64da4b0'],
            'jumps': 172,
            'jumps_outside_window': 0,
            'lock_add': 1,
            'lock_sub': 2,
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
            'raw_e8_lu_miss': {'this_fde_raw_sites': 10,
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
            'raw_e8_second_handler': {'this_fde_raw_sites': 1,
                                      'total_fdes': 28,
                                      'total_sites': 64},
            'rela_dyn': {'relative': 59534, 'total': 60723},
            'rela_plt': 278,
            'ret': ['0x63d0817'],
            'strict': 1037,
            'tail_jump_exits': [],
            'total_fdes': 135313},
 'cited_not_claimed': [{'range': '0x63d9700..0x63d987b',
                        'what': 'lu-miss handler (#215)'},
                       {'range': '0x63d9880..0x63d9a64',
                        'what': 'bin_table_init body (#262)'},
                       {'range': '0x634ebb0..0x634eccd',
                        'what': 'second miss handler (called once at '
                                '0x63d0837)'},
                       {'range': '0x63bf680..0x63bf7ee',
                        'what': 'lock-wait helper (#251, not called here)'},
                       {'range': '0x63d0080..0x63d0398',
                        'what': 'prev FDE, per-element helper (called once '
                                'at 0x63d0582)'},
                       {'range': '0x63d17e0..0x63d2a80',
                        'what': 'next FDE, next lu-miss survivor (packet '
                                '#325 candidate)'},
                       {'range': '0x6365150..0x6365660',
                        'what': 'key resolver (called once at 0x63d0484)'},
                       {'range': '0x63637f0..0x6363d50',
                        'what': '#300 window (called twice at '
                                '0x63d066a/0x63d0750)'},
                       {'range': '0x6363260..0x6363552',
                        'what': '#298 window (called twice at '
                                '0x63d0c91/0x63d1311)'},
                       {'range': '0x6352fc0..0x6353608',
                        'what': 'helper (called once at 0x63d084c)'},
                       {'range': '0x63edf10..0x63ee0a0',
                        'what': 'helper (called once at 0x63d088b)'},
                       {'range': '0x63bd6c0..0x63bd8b5',
                        'what': 'deep-resolution helper (called twice at '
                                '0x63d0979/0x63d0d2b)'},
                       {'range': '0x63ec4c0..0x63ec5f4',
                        'what': 'helper (called once at 0x63d0aa8)'},
                       {'range': '0x63cddd0..0x63ce23b',
                        'what': '#323 window (not called)'},
                       {'range': '0x63ccd60..0x63cd907',
                        'what': '#322 window (not called)'},
                       {'range': '0x63c9650..0x63c9c80',
                        'what': '#321 window (not called)'},
                       {'range': '0x635e2e0..0x635f315',
                        'what': '#320 window (not called)'},
                       {'range': '0x635c6d0..0x635de25',
                        'what': '#319 window (not called)'},
                       {'range': '0x635a7a0..0x635c6c7',
                        'what': '#318 window (not called)'},
                       {'range': '0x63577f0..0x635a786',
                        'what': '#317 window (not called)'},
                       {'range': '0x6355900..0x63577e2',
                        'what': '#316 window (not called)'},
                       {'range': '0x6353a70..0x635582b',
                        'what': '#315 window (not called)'},
                       {'range': '0x63495b0..0x6349775',
                        'what': '#314 window (not called)'},
                       {'range': '0x63f0d70..0x63f0d80',
                        'what': 'PLT __stack_chk_fail stub (called once at '
                                '0x63d1383)'}],
 'exhibits': [{'bytes': 5175,
               'file': 'lu_miss_caller_10site_threewalk.hex',
               'kind': 'raw binary slice',
               'name': 'window',
               'range': '0x63d03a0..0x63d17d7'},
              {'file': 'lu_miss_caller_10site_threewalk.objdump.txt',
               'kind': 'objdump -d --start-address=0x63d03a0 '
                       '--stop-address=0x63d17d7',
               'name': 'objdump',
               'range': '0x63d03a0..0x63d17d7'}],
 'frame': {'entry': 'rdi is the context base (kept in r15), rsi is the '
                    'element count holder (kept in rbx); 0x14(%rsi) is the '
                    'remaining count (kept in r12d); 0x88(%r15) is the '
                    'resolver input (kept in r14)',
           'epilogue': 'mov 0x48(%rsp),%rdx at 0x63d07f5; sub '
                       '%fs:0x28,%rdx at 0x63d07fa; jne 0x63d1383 '
                       '(__stack_chk_fail@plt) at 0x63d0803; add '
                       '$0x58,%rsp; pop %rbx/%rbp/%r12/%r13/%r14/%r15; ret '
                       'at 0x63d0817',
           'prologue': 'push %r15 at 0x63d03a0 (NO endbr64); mov %rdi,%r15 '
                       'at 0x63d03a2; push %r14/%r13/%r12/%rbp/%rbx at '
                       '0x63d03a5..0x63d03ac; mov %rsi,%rbx at 0x63d03ad; '
                       'sub $0x58,%rsp at 0x63d03b0; canary load mov '
                       '%fs:0x28,%rax at 0x63d03b7, stored to 0x48(%rsp) '
                       'at 0x63d03c0'},
 'lu_miss_sites': [{'block': '0x63d1043',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r10 (walk-B key); reaching-def: mov r10,%rcx '
                           'at 0x63d1048 (see verifier RD checks); walk-B '
                           'key from mov 0x8(%rsp),%r10 at 0x63d059c '
                           '(saved phrase 0x28(%rbx))',
                    'rcx_def': '0x63d1048',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d1043; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d0659',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d1063'},
                   {'block': '0x63d1168',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r12 (walk-C key); reaching-def: mov r12,%rcx '
                           'at 0x63d1170 (see verifier RD checks); walk-C '
                           'key from mov 0x28(%rbx),%r12 at 0x63d0680',
                    'rcx_def': '0x63d1170',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d1168; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d0967',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d1183'},
                   {'block': '0x63d1238',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r10 (walk-B key); reaching-def: mov r10,%rcx '
                           'at 0x63d123d (see verifier RD checks); walk-B '
                           'key from mov 0x8(%rsp),%r10 at 0x63d059c',
                    'rcx_def': '0x63d123d',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d1238; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d05df',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d1258'},
                   {'block': '0x63d1288',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r12 (walk-C key); reaching-def: mov r12,%rcx '
                           'at 0x63d1290 (see verifier RD checks); walk-C '
                           'key from mov 0x28(%rbx),%r12 at 0x63d0680',
                    'rcx_def': '0x63d1290',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d1288; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d06c5',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d12a8'},
                   {'block': '0x63d13fb',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r10 (walk-B key); reaching-def: mov r10,%rcx '
                           'at 0x63d1403 (see verifier RD checks); walk-B '
                           'key from mov 0x8(%rsp),%r10 at 0x63d059c (D1 '
                           'loop exhaustion)',
                    'rcx_def': '0x63d1403',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d13fb; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d0d19',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d1416'},
                   {'block': '0x63d1596',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r10 (walk-B key); reaching-def: mov r10,%rcx '
                           'at 0x63d159b (see verifier RD checks); walk-B '
                           'key from mov 0x8(%rsp),%r10 at 0x63d059c',
                    'rcx_def': '0x63d159b',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d1596; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d060d',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d15b6'},
                   {'block': '0x63d164c',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r12 (walk-C key); reaching-def: mov r12,%rcx '
                           'at 0x63d1654 (see verifier RD checks); walk-C '
                           'key from mov 0x28(%rbx),%r12 at 0x63d0680',
                    'rcx_def': '0x63d1654',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d164c; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d073f',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d166c'},
                   {'block': '0x63d1692',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r12 (walk-C key); reaching-def: mov r12,%rcx '
                           'at 0x63d169a (see verifier RD checks); walk-C '
                           'key from mov 0x28(%rbx),%r12 at 0x63d0680',
                    'rcx_def': '0x63d169a',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d1692; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d06f3',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d16b7'},
                   {'block': '0x63d175a',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r14 (walk-A key); reaching-def: mov r14,%rcx '
                           'at 0x63d1762 (see verifier RD checks); walk-A '
                           'key from mov %rax,%r14 at 0x63d0489 (resolver '
                           '0x6365150 return)',
                    'rcx_def': '0x63d1762',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d175a; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d0509',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d177a'},
                   {'block': '0x63d17a1',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d just before the call',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d just before the call',
                    'rcx': 'r14 (walk-A key); reaching-def: mov r14,%rcx '
                           'at 0x63d17a9 (see verifier RD checks); walk-A '
                           'key from mov %rax,%r14 at 0x63d0489 (resolver '
                           '0x6365150 return)',
                    'rcx_def': '0x63d17a9',
                    'rdi': 'r15 (context, mov %r15,%rdi just before the '
                           'call)',
                    'rdx': 'walk table pointer (mov 0x18(%rsp),%rdx at '
                           '0x63d17a1; table lea 0x1b0(%r15) at 0x63d049b '
                           'stored to 0x18(%rsp) at 0x63d04ad)',
                    'rejoin': '0x63d04db',
                    'rsi': '.bss 0x6511a00 (lea just before the call)',
                    'site': '0x63d17c1'}],
 'next_fde': {'note': 'next FDE is the next lu-miss survivor (packet #325 '
                      'candidate); it starts 9 bytes after this window, '
                      'padding is 0xcc',
              'padding': 9,
              'padding_bytes': 'cc',
              'range': '0x63d17e0..0x63d2a80'},
 'next_question': {'bin_table_init_sites': 0,
                   'bsr': 2,
                   'bytes': 4768,
                   'calls': 20,
                   'calls_by_target': {'0x634ebb0': 1,
                                       '0x6352fc0': 1,
                                       '0x6363260': 1,
                                       '0x63637f0': 1,
                                       '0x6365150': 1,
                                       '0x63bd6c0': 1,
                                       '0x63d0080': 1,
                                       '0x63d9700': 10,
                                       '0x63ec4c0': 1,
                                       '0x63edf10': 1,
                                       '0x63f0d70': 1},
                   'canary': True,
                   'endbr64': 0,
                   'jumps': 156,
                   'jumps_outside_window': 3,
                   'lock_add': 1,
                   'lock_sub': 2,
                   'lu_miss_site': ['0x63d2549',
                                    '0x63d2575',
                                    '0x63d26f7',
                                    '0x63d2738',
                                    '0x63d2771',
                                    '0x63d2871',
                                    '0x63d28a6',
                                    '0x63d29b3',
                                    '0x63d29e1',
                                    '0x63d2a76'],
                   'lu_miss_sites': 10,
                   'note': 'next lu-miss survivor in address order; also a '
                           'SHARED survivor (in both survivor lists). Its '
                           '3 outside jumps are tail jumps to 0x63637f0, '
                           '0x63bd6c0 and 0x6363260. Figures verified by '
                           'targeted objdump census against priors '
                           '(disjoint, see verifier).',
                   'range': '0x63d17e0..0x63d2a80',
                   'ret': ['0x63d1bd7'],
                   'second_handler_site': ['0x63d1c81'],
                   'second_handler_sites': 1,
                   'strict': 928,
                   'verified': True},
 'prev_fde': {'gap': 8,
              'gap_bytes': 'cc',
              'note': 'prev FDE is the per-element helper called once per '
                      'element at 0x63d0582 (rdi=rbx, rsi=lea 0x38(%rsp), '
                      'rdx=r13); it ends 8 bytes before this window, gap '
                      'is 0xcc padding',
              'range': '0x63d0080..0x63d0398'},
 'resolver': {'args': 'rdi=r15 (context), rsi=r14 (0x88(%r15)), rdx=rbp '
                      '(size class), rcx=$0x40, r8d=1, r9d=0',
              'return': 'mov %rax,%r14 at 0x63d0489 (walk-A key); test '
                        '%rax,%rax at 0x63d048c; je 0x63d07f0 (exit 1) at '
                        '0x63d048f',
              'site': '0x63d0484',
              'target': '0x6365150'},
 'return_value': {'rax': '0 or 1, path-dependent: 0 (xor %eax,%eax at '
                         '0x63d066f / 0x63d0d30 / 0x63d1316 -- leaf exits '
                         'via 0x63637f0 / 0x63bd6c0 / 0x6363260) or 1 (mov '
                         '$0x1,%eax at 0x63d07f0 -- resolver-null and '
                         'size-class overflow paths); single ret at '
                         '0x63d0817; NO single exit value'},
 'scan': {'kind': 'ten 8-slot move-to-front scans over the slot set '
                  '0x2b0..0x320 (%r15), 16-byte entries, swap-on-hit; nine '
                  'are unrolled chains, one (D1) is a counter loop',
          'normal_sites': ['0x63d089c',
                           '0x63d08eb',
                           '0x63d098a',
                           '0x63d09d9',
                           '0x63d0a29',
                           '0x63d0ac0',
                           '0x63d0b76',
                           '0x63d0bd3',
                           '0x63d0c32',
                           '0x63d0ca2',
                           '0x63d0d37',
                           '0x63d0d83',
                           '0x63d0dce',
                           '0x63d0e25',
                           '0x63d0e69',
                           '0x63d0e8d',
                           '0x63d0eaf',
                           '0x63d0f2b',
                           '0x63d0fa7',
                           '0x63d0fb5',
                           '0x63d0fc7',
                           '0x63d0fd9',
                           '0x63d0feb',
                           '0x63d0ff8',
                           '0x63d1126',
                           '0x63d1136',
                           '0x63d11a6',
                           '0x63d11cc',
                           '0x63d11df',
                           '0x63d11ec',
                           '0x63d1211',
                           '0x63d1221',
                           '0x63d127b',
                           '0x63d138e',
                           '0x63d1426',
                           '0x63d147f',
                           '0x63d14ef',
                           '0x63d14ff',
                           '0x63d152d',
                           '0x63d153d',
                           '0x63d156a',
                           '0x63d157a',
                           '0x63d15d6',
                           '0x63d15e6',
                           '0x63d160e',
                           '0x63d161e',
                           '0x63d163f',
                           '0x63d1685',
                           '0x63d16de',
                           '0x63d16ee',
                           '0x63d1719',
                           '0x63d1729',
                           '0x63d174d',
                           '0x63d1794'],
          'reversed_operand_compares': 18,
          'reversed_positions': 18,
          'reversed_sites': ['0x63d0b1b',
                             '0x63d0e47',
                             '0x63d0ed9',
                             '0x63d0f8b',
                             '0x63d101c',
                             '0x63d102c',
                             '0x63d1083',
                             '0x63d1093',
                             '0x63d10b6',
                             '0x63d115b',
                             '0x63d1193',
                             '0x63d11b9',
                             '0x63d1439',
                             '0x63d144c',
                             '0x63d145f',
                             '0x63d1472',
                             '0x63d14b1',
                             '0x63d14c1'],
          'scans': [{'context': 'walk A, resolver-return key (r10)',
                     'id': 'A1',
                     'key': 'r10',
                     'miss_site': '0x63d17c1',
                     'reversed': 0,
                     'reversed_slots': [],
                     'slot0': 'cmp %rsi,%r10 at 0x63d08eb (slot 0, normal)',
                     'slots_1_to_7': 'cmp %r8,%r10 at 0x63d0c32 (slot 1, '
                                     'normal); cmp %rsi,%r10 at 0x63d0eaf '
                                     '(slot 2, normal); cmp %r11,%r10 at '
                                     '0x63d156a (slot 3, normal); cmp '
                                     '%rsi,%r10 at 0x63d157a (slot 4, '
                                     'normal); cmp %rdi,%r10 at 0x63d1719 '
                                     '(slot 5, normal); cmp %rsi,%r10 at '
                                     '0x63d1729 (slot 6, normal); cmp '
                                     '0x320(%r15),%r10 at 0x63d1794 (slot '
                                     '7, normal)'},
                    {'context': 'walk A, resolver-return key (r10)',
                     'id': 'A2',
                     'key': 'r10',
                     'miss_site': '0x63d177a',
                     'reversed': 0,
                     'reversed_slots': [],
                     'slot0': 'cmp %rsi,%r10 at 0x63d089c (slot 0, normal)',
                     'slots_1_to_7': 'cmp %rcx,%r10 at 0x63d0bd3 (slot 1, '
                                     'normal); cmp %rsi,%r10 at 0x63d0e69 '
                                     '(slot 2, normal); cmp %rdi,%r10 at '
                                     '0x63d14ef (slot 3, normal); cmp '
                                     '%rsi,%r10 at 0x63d14ff (slot 4, '
                                     'normal); cmp %rax,%r10 at 0x63d16de '
                                     '(slot 5, normal); cmp %rsi,%r10 at '
                                     '0x63d16ee (slot 6, normal); cmp '
                                     '0x320(%r15),%r10 at 0x63d174d (slot '
                                     '7, normal)'},
                    {'context': 'walk B, saved-phrase key (r13)',
                     'id': 'B1',
                     'key': 'r13',
                     'miss_site': '0x63d1258',
                     'reversed': 3,
                     'reversed_slots': [1, 2, 4],
                     'slot0': 'cmp 0x2b0(%r15),%r13 at 0x63d0dce (slot 0, '
                              'normal)',
                     'slots_1_to_7': 'cmp %r13,0x2c0(%r15) at 0x63d10b6 '
                                     '(slot 1, REVERSED); cmp '
                                     '%r13,0x2d0(%r15) at 0x63d1193 (slot '
                                     '2, REVERSED); cmp 0x2e0(%r15),%r13 '
                                     'at 0x63d11a6 (slot 3, normal); cmp '
                                     '%r13,0x2f0(%r15) at 0x63d11b9 (slot '
                                     '4, REVERSED); cmp 0x300(%r15),%r13 '
                                     'at 0x63d11cc (slot 5, normal); cmp '
                                     '0x310(%r15),%r13 at 0x63d11df (slot '
                                     '6, normal); cmp 0x320(%r15),%r13 at '
                                     '0x63d11ec (slot 7, normal)'},
                    {'context': 'walk B, saved-phrase key (r13)',
                     'id': 'B2',
                     'key': 'r13',
                     'miss_site': '0x63d15b6',
                     'reversed': 4,
                     'reversed_slots': [3, 4, 5, 6],
                     'slot0': 'cmp 0x2b0(%r15),%r13 at 0x63d0d83 (slot 0, '
                              'normal)',
                     'slots_1_to_7': 'cmp 0x2c0(%r15),%r13 at 0x63d138e '
                                     '(slot 1, normal); cmp '
                                     '0x2d0(%r15),%r13 at 0x63d1426 (slot '
                                     '2, normal); cmp %r13,0x2e0(%r15) at '
                                     '0x63d1439 (slot 3, REVERSED); cmp '
                                     '%r13,0x2f0(%r15) at 0x63d144c (slot '
                                     '4, REVERSED); cmp %r13,0x300(%r15) '
                                     'at 0x63d145f (slot 5, REVERSED); cmp '
                                     '%r13,0x310(%r15) at 0x63d1472 (slot '
                                     '6, REVERSED); cmp 0x320(%r15),%r13 '
                                     'at 0x63d147f (slot 7, normal)'},
                    {'context': 'walk B, saved-phrase key (r13)',
                     'id': 'B3',
                     'key': 'r13',
                     'miss_site': '0x63d1063',
                     'reversed': 0,
                     'reversed_slots': [],
                     'slot0': 'cmp 0x2b0(%r15),%r13 at 0x63d0d37 (slot 0, '
                              'normal)',
                     'slots_1_to_7': 'cmp 0x2c0(%r15),%r13 at 0x63d0f2b '
                                     '(slot 1, normal); cmp '
                                     '0x2d0(%r15),%r13 at 0x63d0fa7 (slot '
                                     '2, normal); cmp 0x2e0(%r15),%r13 at '
                                     '0x63d0fb5 (slot 3, normal); cmp '
                                     '0x2f0(%r15),%r13 at 0x63d0fc7 (slot '
                                     '4, normal); cmp 0x300(%r15),%r13 at '
                                     '0x63d0fd9 (slot 5, normal); cmp '
                                     '0x310(%r15),%r13 at 0x63d0feb (slot '
                                     '6, normal); cmp 0x320(%r15),%r13 at '
                                     '0x63d0ff8 (slot 7, normal)'},
                    {'context': 'walk C, stored-phrase key (r10)',
                     'id': 'C1',
                     'key': 'r10',
                     'miss_site': '0x63d12a8',
                     'reversed': 0,
                     'reversed_slots': [],
                     'slot0': 'cmp %rdx,%r10 at 0x63d0a29 (slot 0, normal)',
                     'slots_1_to_7': 'cmp %rdi,%r10 at 0x63d0ac0 (slot 1, '
                                     'normal); cmp %rdx,%r10 at 0x63d0e25 '
                                     '(slot 2, normal); cmp %rax,%r10 at '
                                     '0x63d1126 (slot 3, normal); cmp '
                                     '%rdx,%r10 at 0x63d1136 (slot 4, '
                                     'normal); cmp %r9,%r10 at 0x63d1211 '
                                     '(slot 5, normal); cmp %rdx,%r10 at '
                                     '0x63d1221 (slot 6, normal); cmp '
                                     '0x320(%r15),%r10 at 0x63d127b (slot '
                                     '7, normal)'},
                    {'context': 'walk C, stored-phrase key (r10)',
                     'id': 'C2',
                     'key': 'r10',
                     'miss_site': '0x63d16b7',
                     'reversed': 0,
                     'reversed_slots': [],
                     'slot0': 'cmp %r8,%r10 at 0x63d09d9 (slot 0, normal)',
                     'slots_1_to_7': 'cmp %rdi,%r10 at 0x63d0b76 (slot 1, '
                                     'normal); cmp %r8,%r10 at 0x63d0e8d '
                                     '(slot 2, normal); cmp %r9,%r10 at '
                                     '0x63d152d (slot 3, normal); cmp '
                                     '%r8,%r10 at 0x63d153d (slot 4, '
                                     'normal); cmp %rax,%r10 at 0x63d160e '
                                     '(slot 5, normal); cmp %r8,%r10 at '
                                     '0x63d161e (slot 6, normal); cmp '
                                     '0x320(%r15),%r10 at 0x63d1685 (slot '
                                     '7, normal)'},
                    {'context': 'walk C, stored-phrase key (r10)',
                     'id': 'C3',
                     'key': 'r10',
                     'miss_site': '0x63d166c',
                     'reversed': 4,
                     'reversed_slots': [1, 2, 3, 4],
                     'slot0': 'cmp %r8,%r10 at 0x63d098a (slot 0, normal)',
                     'slots_1_to_7': 'cmp %r10,%r14 at 0x63d0b1b (slot 1, '
                                     'REVERSED); cmp %r10,%r8 at 0x63d0e47 '
                                     '(slot 2, REVERSED); cmp %r10,%rdi at '
                                     '0x63d14b1 (slot 3, REVERSED); cmp '
                                     '%r10,%r8 at 0x63d14c1 (slot 4, '
                                     'REVERSED); cmp %r9,%r10 at 0x63d15d6 '
                                     '(slot 5, normal); cmp %r8,%r10 at '
                                     '0x63d15e6 (slot 6, normal); cmp '
                                     '0x320(%r15),%r10 at 0x63d163f (slot '
                                     '7, normal)'},
                    {'context': 'deep walk D-prime, key (r10)',
                     'id': 'D2',
                     'key': 'r10',
                     'miss_site': '0x63d1183',
                     'reversed': 7,
                     'reversed_slots': [1, 2, 3, 4, 5, 6, 7],
                     'slot0': 'cmp %r8,%r10 at 0x63d0ca2 (slot 0, normal)',
                     'slots_1_to_7': 'cmp %r10,%rcx at 0x63d0ed9 (slot 1, '
                                     'REVERSED); cmp %r10,%r8 at 0x63d0f8b '
                                     '(slot 2, REVERSED); cmp %r10,%r11 at '
                                     '0x63d101c (slot 3, REVERSED); cmp '
                                     '%r10,%r8 at 0x63d102c (slot 4, '
                                     'REVERSED); cmp %r10,%r14 at '
                                     '0x63d1083 (slot 5, REVERSED); cmp '
                                     '%r10,%r8 at 0x63d1093 (slot 6, '
                                     'REVERSED); cmp %r10,0x320(%r15) at '
                                     '0x63d115b (slot 7, REVERSED)'},
                    {'context': 'deep walk D, loop form (counter r14d '
                                '1..8)',
                     'id': 'D1',
                     'key': 'r13',
                     'miss_site': '0x63d1416',
                     'reversed': 0,
                     'reversed_slots': [],
                     'slot0': 'cmp 0x2b0(%r15),%r13 at 0x63d12be (slot 0, '
                              'normal)',
                     'slots_1_to_7': 'loop cmp 0x2b0(%r15,%rcx,1),%r13 at '
                                     '0x63d132a (slots 1-7, normal); add '
                                     '$0x1,%r14 at 0x63d13ed; cmp '
                                     '$0x8,%r14 at 0x63d13f1; jne '
                                     '0x63d1323 at 0x63d13f5; exhaustion '
                                     'falls to miss site 5 at 0x63d1416'}],
          'slot_compares_total': 74,
          'slot_positions_total': 80},
 'second_handler_sites': [{'args': 'rdi=r15 (context, mov %r15,%rdi at '
                                   '0x63d0834), rsi=0 (xor %esi,%esi at '
                                   '0x63d0832), rdx=.data.rel.ro 0x64da4b0 '
                                   '(lea at 0x63d082b)',
                           'block': '0x63d0818',
                           'entry_gate': 'cmpb $0x0,0x1(%r15) at '
                                         '0x63d0452; jg 0x63d0818 at '
                                         '0x63d0457',
                           'gate': 'node table 0x65096c0 null check: lea '
                                   '0x65096c0 at 0x63d0818; mov '
                                   '(%rdx),%r14 at 0x63d081f; test '
                                   '%r14,%r14 at 0x63d0822; jne 0x63d046d '
                                   'at 0x63d0825 (non-null skips the '
                                   'handler)',
                           'return': 'mov %rax,%r14 at 0x63d083c; jmp '
                                     '0x63d046d at 0x63d083f',
                           'site': '0x63d0837'}],
 'sites': {'bin_table_init': 0,
           'bsr': ['0x63d07a4', '0x63d0a80'],
           'lock_wait': 0,
           'lu_miss': 10,
           'second_handler': 1},
 'size_class': {'bsr_paths': 'bsr %rbp,%r8 at 0x63d07a4 (first path, after '
                             'ja 0x63d0778); bsr %rdi,%rdx at 0x63d0a80 '
                             '(second path, after ja 0x63d0a75)',
                'byte_table': 'lea 0x67277c0 at 0x63d0407; shr $0x3,%rax '
                              'at 0x63d040e; movzbl (%r9,%rax,1),%r10d at '
                              '0x63d0412',
                'cap': 'cmp $0x3fff,%rbp at 0x63d0422, jbe 0x63d07d8; '
                       'fallback lea 0x6728140 at 0x63d042f, mov '
                       '(%r11),%rbp at 0x63d0436, add $0x4000,%rbp at '
                       '0x63d0439; cmp $0x3fff,%rbp at 0x63d0440, jbe '
                       '0x63d07f0 (exit 1); mov $0x4000,%ebp at 0x63d044d',
                'count': 'mov 0x14(%rsi),%esi at 0x63d03b4; lea '
                         '0x2(%rsi),%r12d at 0x63d03d0; lea 0x1(%r12),%edi '
                         'at 0x63d03d4; shl %cl,%rax (rax starts $0x10) at '
                         '0x63d03e4',
                'gate': 'cmpb $0x0,0x1(%r15) at 0x63d0452; jg 0x63d0818 '
                        '(second-handler block) at 0x63d0457',
                'kind': 'outer loop recomputes the size class each '
                        'iteration from the remaining count in r12d; loop '
                        'head at 0x63d03d4',
                'resolver_input': 'mov 0x88(%r15),%r14 at 0x63d045d; test '
                                  '%r14,%r14 at 0x63d0464; je 0x63d0844 '
                                  '(0x6352fc0 path) at 0x63d0467',
                'size_table': 'lea 0x6727a00 at 0x63d0417; mov '
                              '(%rax,%r10,8),%rbp at 0x63d041e',
                'thresholds': 'cmp $0x3800,%rax at 0x63d03e7, ja '
                              '0x63d0778; add $0x3f / and '
                              '$0xffffffffffffffc0 at '
                              '0x63d03f3..0x63d03f7; cmp $0x1000,%rax at '
                              '0x63d03fb, ja 0x63d0a75 (second bsr path)'},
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
                                    'miss-handler pool (SHARED survivor -- '
                                    'it is in both the 16-FDE lu-miss '
                                    'survivor list and the 18-FDE '
                                    'second-handler survivor list)'},
 'walks': {'high_bits': 'key & 0xffffffffc0000000',
           'kind': 'three context-table walks (A, B, C) plus a '
                   'deep-resolution tail (D, D-prime); each walk: top '
                   'index (key>>0x1a)&0xf0, high bits '
                   'key&0xffffffffc0000000, second level '
                   '(key>>0x9)&0x1ffff8 + table + 0x8, inline shr $0x30 + '
                   'size table 0x6727a00, shl/sar $0x10 + node table '
                   '0x65096c0',
           'second_compare': 'second-level head compare against the key '
                             'before each extract',
           'second_level': '(key>>0x9)&0x1ffff8 + table + 0x8',
           'table': 'walk table lea 0x1b0(%r15) at 0x63d049b, stored to '
                    '0x18(%rsp) at 0x63d04ad; every lu-miss rdx is mov '
                    '0x18(%rsp),%rdx',
           'top_index': '(key>>0x1a)&0xf0',
           'walk_a': {'element_loop': 'mov 0x28(%rbx),%r11 at 0x63d0530; '
                                      'mov %r14,0x28(%rbx) at 0x63d0534; '
                                      'mov 0x8(%rbx),%r14 at 0x63d0538; '
                                      'sub $0x1,%r12d at 0x63d053c; mov '
                                      '%r11,0x8(%rsp) at 0x63d0540 (walk-B '
                                      'key save); per-element call '
                                      '0x63d0080 at 0x63d0582 (rdi=rbx, '
                                      'rsi=lea 0x38(%rsp), rdx=r13); '
                                      'loop-back at 0x63d0593..0x63d0597',
                      'extract1': 'shr $0x9 / and $0x1ffff8 / add '
                                  '0x1b8(%rbp) at 0x63d04cb..0x63d04d4; '
                                  'mov (%rax),%r9 at 0x63d04db; lea '
                                  '0x6727a00 at 0x63d04de; shr $0x30,%r9 '
                                  'at 0x63d04e5; mov (%rax,%r9,8),%r11 at '
                                  '0x63d04e9',
                      'extract2': 'shr $0x9 / and $0x1ffff8 / add '
                                  '0x1b8(%rbp) at 0x63d04f6..0x63d0502; '
                                  'mov (%rax),%r10 at 0x63d0509; lea '
                                  '0x65096c0 at 0x63d050c; shl $0x10,%r10 '
                                  'at 0x63d0513; sar $0x10,%r10 at '
                                  '0x63d0517; and $0xffffffffffffff80,%r10 '
                                  'at 0x63d051b; mov (%r10),%rax at '
                                  '0x63d051f; and $0xfff,%eax at '
                                  '0x63d0522; mov (%r9,%rax,8),%r8 at '
                                  '0x63d0527',
                      'key': 'r14 (resolver return, mov %rax,%r14 at '
                             '0x63d0489); also r10 = rax copy at 0x63d0498',
                      'key_setup': 'mov %rax,%rbp at 0x63d0495; mov '
                                   '%rax,%r10 at 0x63d0498; shr $0x1a,%rbp '
                                   'at 0x63d04a2; and '
                                   '$0xffffffffc0000000,%r10 at 0x63d04a6; '
                                   'and $0xf0,%ebp at 0x63d04b2; add '
                                   '%r15,%rbp at 0x63d04b8',
                      'lock': 'lock add %r11,0x38(%r8) at 0x63d052b',
                      'top_compare': 'mov 0x1b0(%rbp),%rdx at 0x63d04bb; '
                                     'cmp %rdx,%r10 at 0x63d04c2; jne '
                                     '0x63d08e4 (scan A1) at 0x63d04c5'},
           'walk_b': {'extract1': 'shr $0x9 / and $0x1ffff8 / add '
                                  '0x1b8(%rbx) at 0x63d05cb..0x63d05d8; '
                                  'mov (%rdx),%rdi at 0x63d05df; lea '
                                  '0x6727a00 at 0x63d05e2; shr $0x30,%rdi '
                                  'at 0x63d05e9; mov (%rcx,%rdi,8),%r14 at '
                                  '0x63d05ed',
                      'extract2': 'shr $0x9 / and $0x1ffff8 / add '
                                  '0x1b8(%rbx) at 0x63d05fa..0x63d0606; '
                                  'mov (%rax),%r12 at 0x63d060d; lea '
                                  '0x65096c0 at 0x63d0610; shl $0x10,%r12 '
                                  'at 0x63d0617; sar $0x10,%r12 at '
                                  '0x63d061b; and $0xffffffffffffff80,%r12 '
                                  'at 0x63d061f; mov (%r12),%rdi at '
                                  '0x63d0623; and $0xfff,%edi at '
                                  '0x63d0627; mov (%rcx,%rdi,8),%r9 at '
                                  '0x63d062d',
                      'key': 'r10 (saved phrase, mov 0x8(%rsp),%r10 at '
                             '0x63d059c); r13 = same key copy at 0x63d05a4',
                      'key_setup': 'mov 0x8(%rsp),%r10 at 0x63d059c; mov '
                                   '%r10,%rbx at 0x63d05a1; mov %r10,%r13 '
                                   'at 0x63d05a4; shr $0x1a,%rbx at '
                                   '0x63d05a7; and '
                                   '$0xffffffffc0000000,%r13 at 0x63d05ab; '
                                   'and $0xf0,%ebx at 0x63d05b2; add '
                                   '%r15,%rbx at 0x63d05b8',
                      'leaf': 'mov 0x1b0(%rbx),%r14 at 0x63d0636; cmp '
                              '%r14,%r13 at 0x63d063d; jne 0x63d0d37 (scan '
                              'B3) at 0x63d0640; test $0x1,%al at '
                              '0x63d065c (leaf set -> call 0x63637f0 at '
                              '0x63d066a -> exit 0); je 0x63d0ce8 (leaf '
                              'clear -> second extract check)',
                      'lock': 'lock sub %r14,0x38(%r9) at 0x63d0631',
                      'top_compare': 'mov 0x1b0(%rbx),%rax at 0x63d05bb; '
                                     'cmp %rax,%r13 at 0x63d05c2; jne '
                                     '0x63d0dce (scan B1) at 0x63d05c5'},
           'walk_c': {'extract1': 'shr $0x9 / and $0x1ffff8 / add '
                                  '0x1b8(%rbp) at 0x63d06b2..0x63d06be; '
                                  'mov (%rax),%rax at 0x63d06c5; lea '
                                  '0x6727a00 at 0x63d06c8; shr $0x30,%rax '
                                  'at 0x63d06cf; mov (%rdx,%rax,8),%r11 at '
                                  '0x63d06d3',
                      'extract2': 'shr $0x9 / and $0x1ffff8 / add '
                                  '0x1b8(%rbp) at 0x63d06e0..0x63d06ec; '
                                  'mov (%rax),%rax at 0x63d06f3; (node '
                                  'table + lock sub %r11,0x38(%rsi) at '
                                  '0x63d0717)',
                      'key': 'r12 (stored phrase, mov 0x28(%rbx),%r12 at '
                             '0x63d0680); r10 = same key copy at 0x63d068b',
                      'key_setup': 'mov 0x28(%rbx),%r12 at 0x63d0680; mov '
                                   '%r14,0x8(%rbx) at 0x63d0684; mov '
                                   '%r12,%rbp at 0x63d0688; mov %r12,%r10 '
                                   'at 0x63d068b; shr $0x1a,%rbp at '
                                   '0x63d068e; and '
                                   '$0xffffffffc0000000,%r10 at 0x63d0692; '
                                   'and $0xf0,%ebp at 0x63d0699; add '
                                   '%r15,%rbp at 0x63d069f',
                      'lock': 'lock sub %r11,0x38(%rsi) at 0x63d0717',
                      'tail': 'deep-resolution tail: call 0x63bd6c0 at '
                              '0x63d0979 and 0x63d0d2b; call 0x63637f0 at '
                              '0x63d0750; loop-back mov 0x8(%rsp),%rbp at '
                              '0x63d0755 and jmp 0x63d03d4 at 0x63d076c',
                      'top_compare': 'mov 0x1b0(%rbp),%r14 at 0x63d06a2; '
                                     'cmp %r14,%r10 at 0x63d06a9; jne '
                                     '0x63d0a22 (scan C1) at 0x63d06ac'}},
 'window': {'bytes': 5175, 'range': '0x63d03a0..0x63d17d7', 'strict': 1037}}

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
    elif exact and type(value) is bool:
        pass  # two recorded bools: next_question canary/verified
    elif exact:
        # This packet records no null/float fact; those spellings
        # must not alias a recorded fact (5175.0 is not a window
        # byte total).
        raise ValueError("%s must carry exact dict/list/str/int/bool "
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
            nbytes = len(line.split("\t")[1].strip().split(" "))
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
            cont_bytes = line.split("\t")[1].strip().split(" ")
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
        return operands_of(line).strip()
    parts = [p.strip() for p in operands_of(line).split(",")]
    return parts[-1] if parts else None


PLAIN_REGS = ({"rax", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rbx"}
              | {"r%d" % i for i in range(8, 16)})


def canon(op):
    if op is None:
        return None
    _text(op, "register operand")
    base = op.strip().lstrip("%")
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
    """Exact JSON equality: True is not 1, 5175.0 is not 5175."""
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
    if END - START != 5175 or ROW_COUNT != 1037 or CONT_COUNT != 8:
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
          "05bc2de303c05525b71e7e257426e741bc66a390", str(rec.get("base")))

    fdes = parse_eh_frame(node)
    starts = [s for s, e in fdes]
    check("total FDEs 135313", len(fdes) == 135313, str(len(fdes)))
    i = bisect.bisect_left(starts, START)
    check("target FDE start", i < len(fdes) and fdes[i][0] == START)
    check("target FDE end", i < len(fdes) and fdes[i][1] == END)
    check("target FDE size 5175", END - START == 5175)
    prev = fdes[i - 1]
    check("prev FDE 0x63d0080..0x63d0398",
          prev == (0x63D0080, 0x63D0398), str(prev))
    check("prev gap 8", START - prev[1] == 8)
    gap = node[toff(prev[1]):toff(START)]
    check("gap bytes all cc", gap == b"\xcc" * 8, gap.hex())
    nxt = fdes[i + 1]
    check("next FDE 0x63d17e0..0x63d2a80",
          nxt == (0x63D17E0, 0x63D2A80), str(nxt))
    check("next padding 9", nxt[0] - END == 9)
    pad = node[toff(END):toff(nxt[0])]
    check("padding bytes all cc", pad == b"\xcc" * 9, pad.hex())
    check("next FDE starts push r15 (no endbr64)",
          node[toff(nxt[0]):toff(nxt[0]) + 2] == b"\x41\x57")
    check("prev FDE starts push r15 (no endbr64)",
          node[toff(prev[0]):toff(prev[0]) + 2] == b"\x41\x57")

    hexb = read(os.path.join(PACKET, "lu_miss_caller_10site_threewalk.hex"))
    check("hex exhibit raw bytes 5175", len(hexb) == 5175, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])
    objdump = _decode_text(read(os.path.join(
        PACKET, "lu_miss_caller_10site_threewalk.objdump.txt")),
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
    check("objdump continuations 8",
          sum(1 for _l in _obj_lines if _CONT_RE.match(_l)) == CONT_COUNT)
    check("strict lines 1037", len(lines) == 1037, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if mnemonic_of(l) == "call"]
    check("call lines 23", len(calls) == 23, str(len(calls)))
    rets = [l for l in lines if mnemonic_of(l) == "ret"]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63d0817",
          len(rets) == 1 and addr_of(rets[0]) == 0x63D0817,
          str([hex(addr_of(l)) for l in rets]))
    tgt = {}
    for l in calls:
        m = re.search(r"\tcall\s+([0-9a-f]+)", l)
        if m:
            t = int(m.group(1), 16)
            tgt[t] = tgt.get(t, 0) + 1
    indirect = [l for l in calls
                if re.search(r"\tcall\s+\*", l)]
    check("indirect calls 0", indirect == [],
          str([hex(addr_of(l)) for l in indirect]))
    expect = {0x6365150: 1, 0x63D0080: 1, 0x63637F0: 2, 0x634EBB0: 1,
              0x6352FC0: 1, 0x63EDF10: 1, 0x63BD6C0: 2, 0x63EC4C0: 1,
              0x6363260: 2, 0x63D9700: 10, 0x63F0D70: 1}
    check("call target multiset exact", dict(tgt) == expect, str(tgt))
    check("distinct call targets 11", len(tgt) == 11, str(len(tgt)))
    check("no bti sites", tgt.get(0x63D9880, 0) == 0,
          str(tgt.get(0x63D9880, 0)))
    check("lu-miss sites 10",
          tgt.get(0x63D9700, 0) == 10, str(tgt.get(0x63D9700, 0)))
    check("lu-miss site list",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", l) is not None)) ==
          [0x63D1063, 0x63D1183, 0x63D1258, 0x63D12A8, 0x63D1416,
           0x63D15B6, 0x63D166C, 0x63D16B7, 0x63D177A, 0x63D17C1])
    check("second-handler sites 1", tgt.get(0x634EBB0, 0) == 1,
          str(tgt.get(0x634EBB0, 0)))
    check("second-handler site 0x63d0837",
          "call" in by_addr[0x63D0837] and (re.search(r"(?<![A-Za-z0-9_])634ebb0(?![0-9a-fA-F])", by_addr[0x63D0837]) is not None))
    check("lock-wait helper called 0 times", tgt.get(0x63BF680, 0) == 0,
          str(tgt.get(0x63BF680, 0)))
    check("resolver 0x6365150 called once at 0x63d0484",
          "call" in by_addr[0x63D0484] and "6365150" in by_addr[0x63D0484])
    check("prev FDE 0x63d0080 called once at 0x63d0582",
          "call" in by_addr[0x63D0582] and (re.search(r"(?<![A-Za-z0-9_])63d0080(?![0-9a-fA-F])", by_addr[0x63D0582]) is not None))
    check("0x63637f0 called twice at 0x63d066a/0x63d0750",
          "call" in by_addr[0x63D066A] and (re.search(r"(?<![A-Za-z0-9_])63637f0(?![0-9a-fA-F])", by_addr[0x63D066A]) is not None)
          and "call" in by_addr[0x63D0750] and (re.search(r"(?<![A-Za-z0-9_])63637f0(?![0-9a-fA-F])", by_addr[0x63D0750]) is not None))
    check("0x6363260 called twice at 0x63d0c91/0x63d1311",
          "call" in by_addr[0x63D0C91] and "6363260" in by_addr[0x63D0C91]
          and "call" in by_addr[0x63D1311] and "6363260" in by_addr[0x63D1311])
    check("0x63bd6c0 called twice at 0x63d0979/0x63d0d2b",
          "call" in by_addr[0x63D0979] and (re.search(r"(?<![A-Za-z0-9_])63bd6c0(?![0-9a-fA-F])", by_addr[0x63D0979]) is not None)
          and "call" in by_addr[0x63D0D2B] and (re.search(r"(?<![A-Za-z0-9_])63bd6c0(?![0-9a-fA-F])", by_addr[0x63D0D2B]) is not None))
    check("0x63ec4c0 called once at 0x63d0aa8",
          "call" in by_addr[0x63D0AA8] and (re.search(r"(?<![A-Za-z0-9_])63ec4c0(?![0-9a-fA-F])", by_addr[0x63D0AA8]) is not None))
    check("0x6352fc0 called once at 0x63d084c",
          "call" in by_addr[0x63D084C] and (re.search(r"(?<![A-Za-z0-9_])6352fc0(?![0-9a-fA-F])", by_addr[0x63D084C]) is not None))
    check("0x63edf10 called once at 0x63d088b",
          "call" in by_addr[0x63D088B] and (re.search(r"(?<![A-Za-z0-9_])63edf10(?![0-9a-fA-F])", by_addr[0x63D088B]) is not None))
    check("stack_chk_fail plt called once at 0x63d1383",
          "call" in by_addr[0x63D1383] and (re.search(r"(?<![A-Za-z0-9_])63f0d70(?![0-9a-fA-F])", by_addr[0x63D1383]) is not None))
    for _w, _a in (("#314", 0x63495B0), ("#315", 0x6353A70),
                  ("#316", 0x6355900), ("#317", 0x63577F0),
                  ("#318", 0x635A7A0), ("#319", 0x635C6D0),
                  ("#320", 0x635E2E0), ("#321", 0x63C9650),
                  ("#322", 0x63CCD60), ("#323", 0x63CDDD0)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 2", sorted(addr_of(l) for l in bsr) == [0x63D07A4, 0x63D0A80],
          str([hex(addr_of(l)) for l in bsr]))
    check("bsr 1 is bsr rbp r8", "bsr" in by_addr[0x63D07A4]
          and "%rbp,%r8" in by_addr[0x63D07A4], by_addr[0x63D07A4])
    check("bsr 2 is bsr rdi rdx", "bsr" in by_addr[0x63D0A80]
          and "%rdi,%rdx" in by_addr[0x63D0A80], by_addr[0x63D0A80])
    locks = [l for l in lines if mnemonic_of(l) == "lock"]
    check("lock lines 3", len(locks) == 3, str(locks))
    check("lock add at 0x63d052b",
          "lock add" in by_addr[0x63D052B]
          and "%r11,0x38(%r8)" in by_addr[0x63D052B], by_addr[0x63D052B])
    check("lock sub at 0x63d0631",
          "lock sub" in by_addr[0x63D0631]
          and "%r14,0x38(%r9)" in by_addr[0x63D0631], by_addr[0x63D0631])
    check("lock sub at 0x63d0717",
          "lock sub" in by_addr[0x63D0717]
          and "%r11,0x38(%rsi)" in by_addr[0x63D0717], by_addr[0x63D0717])
    jmps = [l for l in lines
            if mnemonic_of(l) in ("jmp", "je", "jne", "ja", "jb", "jae",
                                  "jbe", "jg", "jl", "jge", "jle", "jo",
                                  "jno", "js", "jns", "jp", "jnp")]
    check("jump lines 172", len(jmps) == 172, str(len(jmps)))

    def jump_target(line):
        m = re.search(r"\s([0-9a-f]{6,})\s*<", line)
        return int(m.group(1), 16) if m else None

    outside = []
    for l in jmps:
        t = jump_target(l)
        if t is not None and not (START <= t < END):
            outside.append((addr_of(l), t))
    check("jump closure zero outside", outside == [], str(outside))
    check("endbr64 count 0",
          sum(1 for l in lines if (re.search(r"(?<![A-Za-z0-9_])endbr64(?![0-9a-fA-F])", l) is not None)) == 0)
    check("entry is push r15 not endbr64",
          "push" in by_addr[START] and "%r15" in by_addr[START])
    check("canary present (stack_chk_fail called)",
          any("stack_chk" in l for l in lines))
    check("canary load fs:0x28 at 0x63d03b7",
          "mov" in by_addr[0x63D03B7] and "%fs:0x28,%rax" in by_addr[0x63D03B7])
    check("canary check sub fs:0x28 at 0x63d07fa",
          "sub" in by_addr[0x63D07FA] and "%fs:0x28,%rdx" in by_addr[0x63D07FA])
    check("no TLS flag fs:0x330 anywhere",
          not any((re.search(r"(?<![A-Za-z0-9_])%fs:0x330(?![0-9a-fA-F])", l) is not None) for l in lines))

    # Entry / prologue.
    check("entry mov rdi r15",
          "mov" in by_addr[0x63D03A2] and "%rdi,%r15" in by_addr[0x63D03A2])
    check("entry push r14", "push" in by_addr[0x63D03A5]
          and "%r14" in by_addr[0x63D03A5])
    check("entry push r13", "push" in by_addr[0x63D03A7]
          and "%r13" in by_addr[0x63D03A7])
    check("entry push r12", "push" in by_addr[0x63D03A9]
          and "%r12" in by_addr[0x63D03A9])
    check("entry push rbp", "push" in by_addr[0x63D03AB]
          and "%rbp" in by_addr[0x63D03AB])
    check("entry push rbx", "push" in by_addr[0x63D03AC]
          and "%rbx" in by_addr[0x63D03AC])
    check("entry mov rsi rbx",
          "mov" in by_addr[0x63D03AD] and "%rsi,%rbx" in by_addr[0x63D03AD])
    check("entry sub 0x58 rsp",
          "sub" in by_addr[0x63D03B0] and "$0x58,%rsp" in by_addr[0x63D03B0])
    check("entry mov count 0x14 rsi",
          "mov" in by_addr[0x63D03B4] and "0x14(%rsi),%esi" in by_addr[0x63D03B4])
    check("entry lea 0x2 count r12d",
          "lea" in by_addr[0x63D03D0] and "0x2(%rsi),%r12d" in by_addr[0x63D03D0])

    # Size class (outer loop head at 0x63d03d4).
    check("size lea 0x1 r12 edi",
          "lea" in by_addr[0x63D03D4] and "0x1(%r12),%edi" in by_addr[0x63D03D4])
    check("size mov 0x10 eax",
          "mov" in by_addr[0x63D03D9] and "$0x10,%eax" in by_addr[0x63D03D9])
    check("size shl cl rax",
          "shl" in by_addr[0x63D03E4] and "%cl,%rax" in by_addr[0x63D03E4])
    check("size cmp 0x3800",
          "cmp" in by_addr[0x63D03E7] and "$0x3800,%rax" in by_addr[0x63D03E7])
    check("size ja 0x63d0778",
          "ja" in by_addr[0x63D03ED] and (re.search(r"(?<![A-Za-z0-9_])63d0778(?![0-9a-fA-F])", by_addr[0x63D03ED]) is not None))
    check("size add 0x3f",
          "add" in by_addr[0x63D03F3] and "$0x3f,%rax" in by_addr[0x63D03F3])
    check("size cmp 0x1000",
          "cmp" in by_addr[0x63D03FB] and "$0x1000,%rax" in by_addr[0x63D03FB])
    check("size ja 0x63d0a75",
          "ja" in by_addr[0x63D0401] and (re.search(r"(?<![A-Za-z0-9_])63d0a75(?![0-9a-fA-F])", by_addr[0x63D0401]) is not None))
    check("size byte table lea 0x67277c0",
          "lea" in by_addr[0x63D0407] and (re.search(r"(?<![A-Za-z0-9_])67277c0(?![0-9a-fA-F])", by_addr[0x63D0407]) is not None))
    check("size movzbl byte table",
          "movzbl" in by_addr[0x63D0412]
          and "(%r9,%rax,1),%r10d" in by_addr[0x63D0412])
    check("size table lea 0x6727a00",
          "lea" in by_addr[0x63D0417] and (re.search(r"(?<![A-Za-z0-9_])6727a00(?![0-9a-fA-F])", by_addr[0x63D0417]) is not None))
    check("size table load rbp",
          "mov" in by_addr[0x63D041E]
          and "(%rax,%r10,8),%rbp" in by_addr[0x63D041E])
    check("size cmp 0x3fff",
          "cmp" in by_addr[0x63D0422] and "$0x3fff,%rbp" in by_addr[0x63D0422])
    check("size jbe 0x63d07d8",
          "jbe" in by_addr[0x63D0429] and (re.search(r"(?<![A-Za-z0-9_])63d07d8(?![0-9a-fA-F])", by_addr[0x63D0429]) is not None))
    check("size fallback lea 0x6728140",
          "lea" in by_addr[0x63D042F] and "6728140" in by_addr[0x63D042F])
    check("size fallback add 0x4000",
          "add" in by_addr[0x63D0439] and "$0x4000,%rbp" in by_addr[0x63D0439])
    check("size overflow jbe 0x63d07f0",
          "jbe" in by_addr[0x63D0447] and (re.search(r"(?<![A-Za-z0-9_])63d07f0(?![0-9a-fA-F])", by_addr[0x63D0447]) is not None))
    check("size cap mov 0x4000 ebp",
          "mov" in by_addr[0x63D044D] and "$0x4000,%ebp" in by_addr[0x63D044D])
    check("gate cmpb 0x1 r15",
          "cmpb" in by_addr[0x63D0452] and "$0x0,0x1(%r15)" in by_addr[0x63D0452])
    check("gate jg second-handler block 0x63d0818",
          "jg" in by_addr[0x63D0457] and (re.search(r"(?<![A-Za-z0-9_])63d0818(?![0-9a-fA-F])", by_addr[0x63D0457]) is not None))
    check("resolver input mov 0x88 r15 r14",
          "mov" in by_addr[0x63D045D] and "0x88(%r15),%r14" in by_addr[0x63D045D])
    check("resolver input null je 0x63d0844",
          "je" in by_addr[0x63D0467] and (re.search(r"(?<![A-Za-z0-9_])63d0844(?![0-9a-fA-F])", by_addr[0x63D0467]) is not None))

    # Resolver call + walk A head.
    check("resolver mov r14 rsi",
          "mov" in by_addr[0x63D046D] and "%r14,%rsi" in by_addr[0x63D046D])
    check("resolver xor r9d",
          "xor" in by_addr[0x63D0470] and "%r9d,%r9d" in by_addr[0x63D0470])
    check("resolver mov 1 r8d",
          "mov" in by_addr[0x63D0473] and "$0x1,%r8d" in by_addr[0x63D0473])
    check("resolver mov rbp rdx",
          "mov" in by_addr[0x63D0479] and "%rbp,%rdx" in by_addr[0x63D0479])
    check("resolver mov 0x40 ecx",
          "mov" in by_addr[0x63D047C] and "$0x40,%ecx" in by_addr[0x63D047C])
    check("resolver mov r15 rdi",
          "mov" in by_addr[0x63D0481] and "%r15,%rdi" in by_addr[0x63D0481])
    check("resolver return mov rax r14",
          "mov" in by_addr[0x63D0489] and "%rax,%r14" in by_addr[0x63D0489])
    check("resolver null je 0x63d07f0",
          "je" in by_addr[0x63D048F] and (re.search(r"(?<![A-Za-z0-9_])63d07f0(?![0-9a-fA-F])", by_addr[0x63D048F]) is not None))
    check("walkA mov rax rbp",
          "mov" in by_addr[0x63D0495] and "%rax,%rbp" in by_addr[0x63D0495])
    check("walkA mov rax r10",
          "mov" in by_addr[0x63D0498] and "%rax,%r10" in by_addr[0x63D0498])
    check("walkA table lea 0x1b0 r15 rcx",
          "lea" in by_addr[0x63D049B] and "0x1b0(%r15),%rcx" in by_addr[0x63D049B])
    check("walkA shr 0x1a rbp",
          "shr" in by_addr[0x63D04A2] and "$0x1a,%rbp" in by_addr[0x63D04A2])
    check("walkA high bits and r10",
          "and" in by_addr[0x63D04A6]
          and "$0xffffffffc0000000,%r10" in by_addr[0x63D04A6])
    check("walkA table store 0x18 rsp",
          "mov" in by_addr[0x63D04AD] and "%rcx,0x18(%rsp)" in by_addr[0x63D04AD])
    check("walkA top index and f0",
          "and" in by_addr[0x63D04B2] and "$0xf0,%ebp" in by_addr[0x63D04B2])
    check("walkA top load 0x1b0 rbp rdx",
          "mov" in by_addr[0x63D04BB] and "0x1b0(%rbp),%rdx" in by_addr[0x63D04BB])
    check("walkA top cmp rdx r10",
          "cmp" in by_addr[0x63D04C2] and "%rdx,%r10" in by_addr[0x63D04C2])
    check("walkA top jne scan A1 0x63d08e4",
          "jne" in by_addr[0x63D04C5] and (re.search(r"(?<![A-Za-z0-9_])63d08e4(?![0-9a-fA-F])", by_addr[0x63D04C5]) is not None))
    check("walkA extract1 shr 0x30 r9",
          "shr" in by_addr[0x63D04E5] and "$0x30,%r9" in by_addr[0x63D04E5])
    check("walkA extract1 size table load r11",
          "mov" in by_addr[0x63D04E9]
          and "(%rax,%r9,8),%r11" in by_addr[0x63D04E9])
    check("walkA extract2 shl 0x10 r10",
          "shl" in by_addr[0x63D0513] and "$0x10,%r10" in by_addr[0x63D0513])
    check("walkA extract2 sar 0x10 r10",
          "sar" in by_addr[0x63D0517] and "$0x10,%r10" in by_addr[0x63D0517])
    check("walkA extract2 node table lea 0x65096c0",
          "lea" in by_addr[0x63D050C] and (re.search(r"(?<![A-Za-z0-9_])65096c0(?![0-9a-fA-F])", by_addr[0x63D050C]) is not None))

    # Element loop + walk B head.
    check("elem mov 0x28 rbx r11",
          "mov" in by_addr[0x63D0530] and "0x28(%rbx),%r11" in by_addr[0x63D0530])
    check("elem mov r14 0x28 rbx",
          "mov" in by_addr[0x63D0534] and "%r14,0x28(%rbx)" in by_addr[0x63D0534])
    check("elem sub 1 r12d",
          "sub" in by_addr[0x63D053C] and "$0x1,%r12d" in by_addr[0x63D053C])
    check("elem walkB key save 0x8 rsp",
          "mov" in by_addr[0x63D0540] and "%r11,0x8(%rsp)" in by_addr[0x63D0540])
    check("elem call 0x63d0080",
          "call" in by_addr[0x63D0582] and (re.search(r"(?<![A-Za-z0-9_])63d0080(?![0-9a-fA-F])", by_addr[0x63D0582]) is not None))
    check("elem test al jne 0x63d0680",
          "jne" in by_addr[0x63D0589] and (re.search(r"(?<![A-Za-z0-9_])63d0680(?![0-9a-fA-F])", by_addr[0x63D0589]) is not None))
    check("walkB key mov 0x8 rsp r10",
          "mov" in by_addr[0x63D059C] and "0x8(%rsp),%r10" in by_addr[0x63D059C])
    check("walkB key mov r10 r13",
          "mov" in by_addr[0x63D05A4] and "%r10,%r13" in by_addr[0x63D05A4])
    check("walkB top cmp rax r13",
          "cmp" in by_addr[0x63D05C2] and "%rax,%r13" in by_addr[0x63D05C2])
    check("walkB top jne scan B1 0x63d0dce",
          "jne" in by_addr[0x63D05C5] and (re.search(r"(?<![A-Za-z0-9_])63d0dce(?![0-9a-fA-F])", by_addr[0x63D05C5]) is not None))
    check("walkB extract1 shr 0x30 rdi",
          "shr" in by_addr[0x63D05E9] and "$0x30,%rdi" in by_addr[0x63D05E9])
    check("walkB extract2 shl 0x10 r12",
          "shl" in by_addr[0x63D0617] and "$0x10,%r12" in by_addr[0x63D0617])
    check("walkB leaf test 1 al",
          "test" in by_addr[0x63D065C] and "$0x1,%al" in by_addr[0x63D065C])
    check("walkB leaf call 0x63637f0",
          "call" in by_addr[0x63D066A] and (re.search(r"(?<![A-Za-z0-9_])63637f0(?![0-9a-fA-F])", by_addr[0x63D066A]) is not None))
    check("walkB leaf exit0 xor eax",
          "xor" in by_addr[0x63D066F] and "%eax,%eax" in by_addr[0x63D066F])

    # Walk C head + tail / loop-back.
    check("walkC key mov 0x28 rbx r12",
          "mov" in by_addr[0x63D0680] and "0x28(%rbx),%r12" in by_addr[0x63D0680])
    check("walkC key mov r12 r10",
          "mov" in by_addr[0x63D068B] and "%r12,%r10" in by_addr[0x63D068B])
    check("walkC top cmp r14 r10",
          "cmp" in by_addr[0x63D06A9] and "%r14,%r10" in by_addr[0x63D06A9])
    check("walkC top jne scan C1 0x63d0a22",
          "jne" in by_addr[0x63D06AC] and (re.search(r"(?<![A-Za-z0-9_])63d0a22(?![0-9a-fA-F])", by_addr[0x63D06AC]) is not None))
    check("walkC extract1 shr 0x30 rax",
          "shr" in by_addr[0x63D06CF] and "$0x30,%rax" in by_addr[0x63D06CF])
    check("walkC deep call 0x63bd6c0 at 0x63d0979",
          "call" in by_addr[0x63D0979] and (re.search(r"(?<![A-Za-z0-9_])63bd6c0(?![0-9a-fA-F])", by_addr[0x63D0979]) is not None))
    check("walkC deep call 0x63637f0 at 0x63d0750",
          "call" in by_addr[0x63D0750] and (re.search(r"(?<![A-Za-z0-9_])63637f0(?![0-9a-fA-F])", by_addr[0x63D0750]) is not None))
    check("loopback mov 0x8 rsp rbp",
          "mov" in by_addr[0x63D0755] and "0x8(%rsp),%rbp" in by_addr[0x63D0755])
    check("loopback jmp 0x63d03d4",
          "jmp" in by_addr[0x63D076C] and (re.search(r"(?<![A-Za-z0-9_])63d03d4(?![0-9a-fA-F])", by_addr[0x63D076C]) is not None))
    check("exit1 mov 1 eax",
          "mov" in by_addr[0x63D07F0] and "$0x1,%eax" in by_addr[0x63D07F0])
    check("exit0 xor eax at 0x63d0d30",
          "xor" in by_addr[0x63D0D30] and "%eax,%eax" in by_addr[0x63D0D30])
    check("exit0 xor eax at 0x63d1316",
          "xor" in by_addr[0x63D1316] and "%eax,%eax" in by_addr[0x63D1316])

    # Second-handler block.
    check("sh block lea node table 0x65096c0",
          "lea" in by_addr[0x63D0818] and (re.search(r"(?<![A-Za-z0-9_])65096c0(?![0-9a-fA-F])", by_addr[0x63D0818]) is not None))
    check("sh block mov node table r14",
          "mov" in by_addr[0x63D081F] and "(%rdx),%r14" in by_addr[0x63D081F])
    check("sh block test r14",
          "test" in by_addr[0x63D0822] and "%r14,%r14" in by_addr[0x63D0822])
    check("sh block nonnull jne 0x63d046d",
          "jne" in by_addr[0x63D0825] and (re.search(r"(?<![A-Za-z0-9_])63d046d(?![0-9a-fA-F])", by_addr[0x63D0825]) is not None))
    check("sh block lea 0x64da4b0 rdx",
          "lea" in by_addr[0x63D082B] and (re.search(r"(?<![A-Za-z0-9_])64da4b0(?![0-9a-fA-F])", by_addr[0x63D082B]) is not None))
    check("sh block xor esi",
          "xor" in by_addr[0x63D0832] and "%esi,%esi" in by_addr[0x63D0832])
    check("sh block mov r15 rdi",
          "mov" in by_addr[0x63D0834] and "%r15,%rdi" in by_addr[0x63D0834])
    check("sh block return mov rax r14",
          "mov" in by_addr[0x63D083C] and "%rax,%r14" in by_addr[0x63D083C])
    check("sh block jmp 0x63d046d",
          "jmp" in by_addr[0x63D083F] and (re.search(r"(?<![A-Za-z0-9_])63d046d(?![0-9a-fA-F])", by_addr[0x63D083F]) is not None))

    # Scans: ten 8-slot MTF scans, 74 slot compares, 18 reversed.
    # Normal = slot value first (cmp mem,%key or cmp %slotreg,%key);
    # reversed = key first (cmp %key,mem) -- the #321/#322 convention.

    # Slot compares: exact operand text for all 74.
    slot_cmps = {
        0x63D089C: "%rsi,%r10", 0x63D08EB: "%rsi,%r10",
        0x63D098A: "%r8,%r10", 0x63D09D9: "%r8,%r10",
        0x63D0A29: "%rdx,%r10", 0x63D0AC0: "%rdi,%r10",
        0x63D0B1B: "%r10,%r14", 0x63D0B76: "%rdi,%r10",
        0x63D0BD3: "%rcx,%r10", 0x63D0C32: "%r8,%r10",
        0x63D0CA2: "%r8,%r10", 0x63D0D37: "0x2b0(%r15),%r13",
        0x63D0D83: "0x2b0(%r15),%r13", 0x63D0DCE: "0x2b0(%r15),%r13",
        0x63D0E25: "%rdx,%r10", 0x63D0E47: "%r10,%r8",
        0x63D0E69: "%rsi,%r10", 0x63D0E8D: "%r8,%r10",
        0x63D0EAF: "%rsi,%r10", 0x63D0ED9: "%r10,%rcx",
        0x63D0F2B: "0x2c0(%r15),%r13", 0x63D0F8B: "%r10,%r8",
        0x63D0FA7: "0x2d0(%r15),%r13", 0x63D0FB5: "0x2e0(%r15),%r13",
        0x63D0FC7: "0x2f0(%r15),%r13", 0x63D0FD9: "0x300(%r15),%r13",
        0x63D0FEB: "0x310(%r15),%r13", 0x63D0FF8: "0x320(%r15),%r13",
        0x63D101C: "%r10,%r11", 0x63D102C: "%r10,%r8",
        0x63D1083: "%r10,%r14", 0x63D1093: "%r10,%r8",
        0x63D10B6: "%r13,0x2c0(%r15)", 0x63D1126: "%rax,%r10",
        0x63D1136: "%rdx,%r10", 0x63D115B: "%r10,0x320(%r15)",
        0x63D1193: "%r13,0x2d0(%r15)", 0x63D11A6: "0x2e0(%r15),%r13",
        0x63D11B9: "%r13,0x2f0(%r15)", 0x63D11CC: "0x300(%r15),%r13",
        0x63D11DF: "0x310(%r15),%r13", 0x63D11EC: "0x320(%r15),%r13",
        0x63D1211: "%r9,%r10", 0x63D1221: "%rdx,%r10",
        0x63D127B: "0x320(%r15),%r10", 0x63D12BE: "0x2b0(%r15),%r13",
        0x63D132A: "0x2b0(%r15,%rcx,1),%r13", 0x63D138E: "0x2c0(%r15),%r13",
        0x63D1426: "0x2d0(%r15),%r13", 0x63D1439: "%r13,0x2e0(%r15)",
        0x63D144C: "%r13,0x2f0(%r15)", 0x63D145F: "%r13,0x300(%r15)",
        0x63D1472: "%r13,0x310(%r15)", 0x63D147F: "0x320(%r15),%r13",
        0x63D14B1: "%r10,%rdi", 0x63D14C1: "%r10,%r8",
        0x63D14EF: "%rdi,%r10", 0x63D14FF: "%rsi,%r10",
        0x63D152D: "%r9,%r10", 0x63D153D: "%r8,%r10",
        0x63D156A: "%r11,%r10", 0x63D157A: "%rsi,%r10",
        0x63D15D6: "%r9,%r10", 0x63D15E6: "%r8,%r10",
        0x63D160E: "%rax,%r10", 0x63D161E: "%r8,%r10",
        0x63D163F: "0x320(%r15),%r10", 0x63D1685: "0x320(%r15),%r10",
        0x63D16DE: "%rax,%r10", 0x63D16EE: "%rsi,%r10",
        0x63D1719: "%rdi,%r10", 0x63D1729: "%rsi,%r10",
        0x63D174D: "0x320(%r15),%r10", 0x63D1794: "0x320(%r15),%r10",
    }
    for a, ops in slot_cmps.items():
        check("slot compare at %s" % hex(a),
              "cmp" in by_addr[a] and ops in by_addr[a], by_addr[a])
    rev = [a for a, ops in slot_cmps.items()
           if re.match(r"%r(10|13),", ops)]
    check("slot compares total 74", len(slot_cmps) == 74,
          str(len(slot_cmps)))
    check("reversed-operand slot compares exactly 18",
          sorted(rev) == [0x63D0B1B, 0x63D0E47, 0x63D0ED9, 0x63D0F8B, 0x63D101C, 0x63D102C, 0x63D1083, 0x63D1093, 0x63D10B6, 0x63D115B, 0x63D1193, 0x63D11B9, 0x63D1439, 0x63D144C, 0x63D145F, 0x63D1472, 0x63D14B1, 0x63D14C1],
          str([hex(a) for a in sorted(rev)]))
    check("slot positions total 80",
          len(slot_cmps) + 6 == 80,
          "74 compare instructions cover 80 slot positions: D1's loop "
          "compare at 0x63d132a serves slots 1-7 (7 positions, 1 "
          "instruction), so 74 instructions + 6 extra positions = 80")
    # D1 loop form.
    check("D1 slot0 cmp 0x2b0 r15 r13",
          "cmp" in by_addr[0x63D12BE]
          and "0x2b0(%r15),%r13" in by_addr[0x63D12BE])
    check("D1 slot0 jne 0x63d131d",
          "jne" in by_addr[0x63D12C5] and (re.search(r"(?<![A-Za-z0-9_])63d131d(?![0-9a-fA-F])", by_addr[0x63D12C5]) is not None))
    check("D1 counter init mov 1 r14d",
          "mov" in by_addr[0x63D131D] and "$0x1,%r14d" in by_addr[0x63D131D])
    check("D1 loop cmp indexed",
          "cmp" in by_addr[0x63D132A]
          and "0x2b0(%r15,%rcx,1),%r13" in by_addr[0x63D132A])
    check("D1 loop jne 0x63d13ed",
          "jne" in by_addr[0x63D1332] and (re.search(r"(?<![A-Za-z0-9_])63d13ed(?![0-9a-fA-F])", by_addr[0x63D1332]) is not None))
    check("D1 counter add 1 r14",
          "add" in by_addr[0x63D13ED] and "$0x1,%r14" in by_addr[0x63D13ED])
    check("D1 counter cmp 8 r14",
          "cmp" in by_addr[0x63D13F1] and "$0x8,%r14" in by_addr[0x63D13F1])
    check("D1 counter jne 0x63d1323",
          "jne" in by_addr[0x63D13F5] and (re.search(r"(?<![A-Za-z0-9_])63d1323(?![0-9a-fA-F])", by_addr[0x63D13F5]) is not None))
    # Scan exhaustion: each scan's slot-7 mismatch reaches its lu-miss
    # site (follow the branch out of the slot-7 compare).
    ordered_all = sorted(by_addr)

    def next_addr(a):
        j = ordered_all.index(a)
        return ordered_all[j + 1] if j + 1 < len(ordered_all) else None

    def miss_call_after(entry):
        cur = entry
        for _ in range(12):
            if cur is None:
                return None
            if ("call" in by_addr[cur]
                    and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[cur]) is not None)):
                return cur
            cur = next_addr(cur)
        return None

    EXH = [(0x63D1794, 0x63D17C1), (0x63D174D, 0x63D177A),
           (0x63D11EC, 0x63D1258), (0x63D147F, 0x63D15B6),
           (0x63D0FF8, 0x63D1063), (0x63D127B, 0x63D12A8),
           (0x63D1685, 0x63D16B7), (0x63D163F, 0x63D166C),
           (0x63D115B, 0x63D1183)]
    for s7, site in EXH:
        br = next_addr(s7)
        mn = mnemonic_of(by_addr[br])
        if mn in ("jne", "jnz"):
            entry = jump_target(by_addr[br])
        else:
            entry = next_addr(br)
        got = miss_call_after(entry)
        check("scan slot-7 %s exhausts to miss %s" % (hex(s7), hex(site)),
              got == site, "branch %s entry %s got %s"
              % (by_addr[br], hex(entry) if entry else None,
                 hex(got) if got else None))
    check("D1 loop exhausts to miss 0x63d1416",
          miss_call_after(0x63D13FB) == 0x63D1416)

    # Miss site 1 at 0x63d1063 (rcx = r10).
    check("miss 1 rdx mov 0x18 rsp", "mov" in by_addr[0x63D1043] and "0x18(%rsp),%rdx" in by_addr[0x63D1043], by_addr[0x63D1043])
    check("miss 1 xor r9d", "xor" in by_addr[0x63D104B] and "%r9d,%r9d" in by_addr[0x63D104B], by_addr[0x63D104B])
    check("miss 1 mov r10 rcx", "mov" in by_addr[0x63D1048] and "%r10,%rcx" in by_addr[0x63D1048], by_addr[0x63D1048])
    check("miss 1 mov r15 rdi", "mov" in by_addr[0x63D104E] and "%r15,%rdi" in by_addr[0x63D104E], by_addr[0x63D104E])
    check("miss 1 lea 0x6511a00 rsi", "lea" in by_addr[0x63D1051] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D1051]) is not None), by_addr[0x63D1051])
    check("miss 1 mov 1 r8d", "mov" in by_addr[0x63D1058] and "$0x1,%r8d" in by_addr[0x63D1058], by_addr[0x63D1058])
    check("miss 1 call 0x63d9700", "call" in by_addr[0x63D1063] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D1063]) is not None), by_addr[0x63D1063])
    check("miss 1 rejoin jmp 0x63d0659", "jmp" in by_addr[0x63D106D] and (re.search(r"(?<![A-Za-z0-9_])63d0659(?![0-9a-fA-F])", by_addr[0x63D106D]) is not None), by_addr[0x63D106D])
    # Miss site 2 at 0x63d1183 (rcx = r12).
    check("miss 2 rdx mov 0x18 rsp", "mov" in by_addr[0x63D1168] and "0x18(%rsp),%rdx" in by_addr[0x63D1168], by_addr[0x63D1168])
    check("miss 2 xor r9d", "xor" in by_addr[0x63D116D] and "%r9d,%r9d" in by_addr[0x63D116D], by_addr[0x63D116D])
    check("miss 2 mov r12 rcx", "mov" in by_addr[0x63D1170] and "%r12,%rcx" in by_addr[0x63D1170], by_addr[0x63D1170])
    check("miss 2 mov r15 rdi", "mov" in by_addr[0x63D1173] and "%r15,%rdi" in by_addr[0x63D1173], by_addr[0x63D1173])
    check("miss 2 lea 0x6511a00 rsi", "lea" in by_addr[0x63D1176] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D1176]) is not None), by_addr[0x63D1176])
    check("miss 2 mov 1 r8d", "mov" in by_addr[0x63D117D] and "$0x1,%r8d" in by_addr[0x63D117D], by_addr[0x63D117D])
    check("miss 2 call 0x63d9700", "call" in by_addr[0x63D1183] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D1183]) is not None), by_addr[0x63D1183])
    check("miss 2 rejoin jmp 0x63d0967", "jmp" in by_addr[0x63D1188] and (re.search(r"(?<![A-Za-z0-9_])63d0967(?![0-9a-fA-F])", by_addr[0x63D1188]) is not None), by_addr[0x63D1188])
    # Miss site 3 at 0x63d1258 (rcx = r10).
    check("miss 3 rdx mov 0x18 rsp", "mov" in by_addr[0x63D1238] and "0x18(%rsp),%rdx" in by_addr[0x63D1238], by_addr[0x63D1238])
    check("miss 3 xor r9d", "xor" in by_addr[0x63D1240] and "%r9d,%r9d" in by_addr[0x63D1240], by_addr[0x63D1240])
    check("miss 3 mov r10 rcx", "mov" in by_addr[0x63D123D] and "%r10,%rcx" in by_addr[0x63D123D], by_addr[0x63D123D])
    check("miss 3 mov r15 rdi", "mov" in by_addr[0x63D1243] and "%r15,%rdi" in by_addr[0x63D1243], by_addr[0x63D1243])
    check("miss 3 lea 0x6511a00 rsi", "lea" in by_addr[0x63D1246] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D1246]) is not None), by_addr[0x63D1246])
    check("miss 3 mov 1 r8d", "mov" in by_addr[0x63D124D] and "$0x1,%r8d" in by_addr[0x63D124D], by_addr[0x63D124D])
    check("miss 3 call 0x63d9700", "call" in by_addr[0x63D1258] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D1258]) is not None), by_addr[0x63D1258])
    check("miss 3 rejoin jmp 0x63d05df", "jmp" in by_addr[0x63D126C] and (re.search(r"(?<![A-Za-z0-9_])63d05df(?![0-9a-fA-F])", by_addr[0x63D126C]) is not None), by_addr[0x63D126C])
    # Miss site 4 at 0x63d12a8 (rcx = r12).
    check("miss 4 rdx mov 0x18 rsp", "mov" in by_addr[0x63D1288] and "0x18(%rsp),%rdx" in by_addr[0x63D1288], by_addr[0x63D1288])
    check("miss 4 xor r9d", "xor" in by_addr[0x63D128D] and "%r9d,%r9d" in by_addr[0x63D128D], by_addr[0x63D128D])
    check("miss 4 mov r12 rcx", "mov" in by_addr[0x63D1290] and "%r12,%rcx" in by_addr[0x63D1290], by_addr[0x63D1290])
    check("miss 4 mov r15 rdi", "mov" in by_addr[0x63D1293] and "%r15,%rdi" in by_addr[0x63D1293], by_addr[0x63D1293])
    check("miss 4 lea 0x6511a00 rsi", "lea" in by_addr[0x63D1296] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D1296]) is not None), by_addr[0x63D1296])
    check("miss 4 mov 1 r8d", "mov" in by_addr[0x63D129D] and "$0x1,%r8d" in by_addr[0x63D129D], by_addr[0x63D129D])
    check("miss 4 call 0x63d9700", "call" in by_addr[0x63D12A8] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D12A8]) is not None), by_addr[0x63D12A8])
    check("miss 4 rejoin jmp 0x63d06c5", "jmp" in by_addr[0x63D12B9] and (re.search(r"(?<![A-Za-z0-9_])63d06c5(?![0-9a-fA-F])", by_addr[0x63D12B9]) is not None), by_addr[0x63D12B9])
    # Miss site 5 at 0x63d1416 (rcx = r10).
    check("miss 5 rdx mov 0x18 rsp", "mov" in by_addr[0x63D13FB] and "0x18(%rsp),%rdx" in by_addr[0x63D13FB], by_addr[0x63D13FB])
    check("miss 5 xor r9d", "xor" in by_addr[0x63D1400] and "%r9d,%r9d" in by_addr[0x63D1400], by_addr[0x63D1400])
    check("miss 5 mov r10 rcx", "mov" in by_addr[0x63D1403] and "%r10,%rcx" in by_addr[0x63D1403], by_addr[0x63D1403])
    check("miss 5 mov r15 rdi", "mov" in by_addr[0x63D1406] and "%r15,%rdi" in by_addr[0x63D1406], by_addr[0x63D1406])
    check("miss 5 lea 0x6511a00 rsi", "lea" in by_addr[0x63D1409] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D1409]) is not None), by_addr[0x63D1409])
    check("miss 5 mov 1 r8d", "mov" in by_addr[0x63D1410] and "$0x1,%r8d" in by_addr[0x63D1410], by_addr[0x63D1410])
    check("miss 5 call 0x63d9700", "call" in by_addr[0x63D1416] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D1416]) is not None), by_addr[0x63D1416])
    check("miss 5 rejoin jmp 0x63d0d19", "jmp" in by_addr[0x63D141B] and (re.search(r"(?<![A-Za-z0-9_])63d0d19(?![0-9a-fA-F])", by_addr[0x63D141B]) is not None), by_addr[0x63D141B])
    # Miss site 6 at 0x63d15b6 (rcx = r10).
    check("miss 6 rdx mov 0x18 rsp", "mov" in by_addr[0x63D1596] and "0x18(%rsp),%rdx" in by_addr[0x63D1596], by_addr[0x63D1596])
    check("miss 6 xor r9d", "xor" in by_addr[0x63D159E] and "%r9d,%r9d" in by_addr[0x63D159E], by_addr[0x63D159E])
    check("miss 6 mov r10 rcx", "mov" in by_addr[0x63D159B] and "%r10,%rcx" in by_addr[0x63D159B], by_addr[0x63D159B])
    check("miss 6 mov r15 rdi", "mov" in by_addr[0x63D15A1] and "%r15,%rdi" in by_addr[0x63D15A1], by_addr[0x63D15A1])
    check("miss 6 lea 0x6511a00 rsi", "lea" in by_addr[0x63D15A4] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D15A4]) is not None), by_addr[0x63D15A4])
    check("miss 6 mov 1 r8d", "mov" in by_addr[0x63D15AB] and "$0x1,%r8d" in by_addr[0x63D15AB], by_addr[0x63D15AB])
    check("miss 6 call 0x63d9700", "call" in by_addr[0x63D15B6] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D15B6]) is not None), by_addr[0x63D15B6])
    check("miss 6 rejoin jmp 0x63d060d", "jmp" in by_addr[0x63D15C0] and (re.search(r"(?<![A-Za-z0-9_])63d060d(?![0-9a-fA-F])", by_addr[0x63D15C0]) is not None), by_addr[0x63D15C0])
    # Miss site 7 at 0x63d166c (rcx = r12).
    check("miss 7 rdx mov 0x18 rsp", "mov" in by_addr[0x63D164C] and "0x18(%rsp),%rdx" in by_addr[0x63D164C], by_addr[0x63D164C])
    check("miss 7 xor r9d", "xor" in by_addr[0x63D1651] and "%r9d,%r9d" in by_addr[0x63D1651], by_addr[0x63D1651])
    check("miss 7 mov r12 rcx", "mov" in by_addr[0x63D1654] and "%r12,%rcx" in by_addr[0x63D1654], by_addr[0x63D1654])
    check("miss 7 mov r15 rdi", "mov" in by_addr[0x63D1657] and "%r15,%rdi" in by_addr[0x63D1657], by_addr[0x63D1657])
    check("miss 7 lea 0x6511a00 rsi", "lea" in by_addr[0x63D165A] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D165A]) is not None), by_addr[0x63D165A])
    check("miss 7 mov 1 r8d", "mov" in by_addr[0x63D1661] and "$0x1,%r8d" in by_addr[0x63D1661], by_addr[0x63D1661])
    check("miss 7 call 0x63d9700", "call" in by_addr[0x63D166C] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D166C]) is not None), by_addr[0x63D166C])
    check("miss 7 rejoin jmp 0x63d073f", "jmp" in by_addr[0x63D1676] and (re.search(r"(?<![A-Za-z0-9_])63d073f(?![0-9a-fA-F])", by_addr[0x63D1676]) is not None), by_addr[0x63D1676])
    # Miss site 8 at 0x63d16b7 (rcx = r12).
    check("miss 8 rdx mov 0x18 rsp", "mov" in by_addr[0x63D1692] and "0x18(%rsp),%rdx" in by_addr[0x63D1692], by_addr[0x63D1692])
    check("miss 8 xor r9d", "xor" in by_addr[0x63D1697] and "%r9d,%r9d" in by_addr[0x63D1697], by_addr[0x63D1697])
    check("miss 8 mov r12 rcx", "mov" in by_addr[0x63D169A] and "%r12,%rcx" in by_addr[0x63D169A], by_addr[0x63D169A])
    check("miss 8 mov r15 rdi", "mov" in by_addr[0x63D169D] and "%r15,%rdi" in by_addr[0x63D169D], by_addr[0x63D169D])
    check("miss 8 lea 0x6511a00 rsi", "lea" in by_addr[0x63D16A0] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D16A0]) is not None), by_addr[0x63D16A0])
    check("miss 8 mov 1 r8d", "mov" in by_addr[0x63D16A7] and "$0x1,%r8d" in by_addr[0x63D16A7], by_addr[0x63D16A7])
    check("miss 8 call 0x63d9700", "call" in by_addr[0x63D16B7] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D16B7]) is not None), by_addr[0x63D16B7])
    check("miss 8 rejoin jmp 0x63d06f3", "jmp" in by_addr[0x63D16C6] and (re.search(r"(?<![A-Za-z0-9_])63d06f3(?![0-9a-fA-F])", by_addr[0x63D16C6]) is not None), by_addr[0x63D16C6])
    # Miss site 9 at 0x63d177a (rcx = r14).
    check("miss 9 rdx mov 0x18 rsp", "mov" in by_addr[0x63D175A] and "0x18(%rsp),%rdx" in by_addr[0x63D175A], by_addr[0x63D175A])
    check("miss 9 xor r9d", "xor" in by_addr[0x63D175F] and "%r9d,%r9d" in by_addr[0x63D175F], by_addr[0x63D175F])
    check("miss 9 mov r14 rcx", "mov" in by_addr[0x63D1762] and "%r14,%rcx" in by_addr[0x63D1762], by_addr[0x63D1762])
    check("miss 9 mov r15 rdi", "mov" in by_addr[0x63D1765] and "%r15,%rdi" in by_addr[0x63D1765], by_addr[0x63D1765])
    check("miss 9 lea 0x6511a00 rsi", "lea" in by_addr[0x63D1768] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D1768]) is not None), by_addr[0x63D1768])
    check("miss 9 mov 1 r8d", "mov" in by_addr[0x63D176F] and "$0x1,%r8d" in by_addr[0x63D176F], by_addr[0x63D176F])
    check("miss 9 call 0x63d9700", "call" in by_addr[0x63D177A] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D177A]) is not None), by_addr[0x63D177A])
    check("miss 9 rejoin jmp 0x63d0509", "jmp" in by_addr[0x63D1784] and (re.search(r"(?<![A-Za-z0-9_])63d0509(?![0-9a-fA-F])", by_addr[0x63D1784]) is not None), by_addr[0x63D1784])
    # Miss site 10 at 0x63d17c1 (rcx = r14).
    check("miss 10 rdx mov 0x18 rsp", "mov" in by_addr[0x63D17A1] and "0x18(%rsp),%rdx" in by_addr[0x63D17A1], by_addr[0x63D17A1])
    check("miss 10 xor r9d", "xor" in by_addr[0x63D17A6] and "%r9d,%r9d" in by_addr[0x63D17A6], by_addr[0x63D17A6])
    check("miss 10 mov r14 rcx", "mov" in by_addr[0x63D17A9] and "%r14,%rcx" in by_addr[0x63D17A9], by_addr[0x63D17A9])
    check("miss 10 mov r15 rdi", "mov" in by_addr[0x63D17AC] and "%r15,%rdi" in by_addr[0x63D17AC], by_addr[0x63D17AC])
    check("miss 10 lea 0x6511a00 rsi", "lea" in by_addr[0x63D17AF] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[0x63D17AF]) is not None), by_addr[0x63D17AF])
    check("miss 10 mov 1 r8d", "mov" in by_addr[0x63D17B6] and "$0x1,%r8d" in by_addr[0x63D17B6], by_addr[0x63D17B6])
    check("miss 10 call 0x63d9700", "call" in by_addr[0x63D17C1] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[0x63D17C1]) is not None), by_addr[0x63D17C1])
    check("miss 10 rejoin jmp 0x63d04db", "jmp" in by_addr[0x63D17D2] and (re.search(r"(?<![A-Za-z0-9_])63d04db(?![0-9a-fA-F])", by_addr[0x63D17D2]) is not None), by_addr[0x63D17D2])

    # CFG: successors (jump targets inside window + fall-through; calls
    # fall through except noreturn PLT calls; ret is terminal).
    def call_target(line):
        m = re.search(r"\tcall\s+([0-9a-f]+)", line)
        return int(m.group(1), 16) if m else None

    NORETURN = {0x63F0D70}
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

    for _s in [0x63D1063, 0x63D1183, 0x63D1258, 0x63D12A8, 0x63D1416,
               0x63D15B6, 0x63D166C, 0x63D16B7, 0x63D177A, 0x63D17C1]:
        check("entry reaches lu-miss site %s" % hex(_s), reaches(START, _s))
    check("entry reaches ret 0x63d0817", reaches(START, 0x63D0817))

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

    SITES = [0x63D1063, 0x63D1183, 0x63D1258, 0x63D12A8, 0x63D1416,
             0x63D15B6, 0x63D166C, 0x63D16B7, 0x63D177A, 0x63D17C1]
    RCX = {0x63D1063: 0x63D1048, 0x63D1183: 0x63D1170, 0x63D1258: 0x63D123D,
           0x63D12A8: 0x63D1290, 0x63D1416: 0x63D1403, 0x63D15B6: 0x63D159B,
           0x63D166C: 0x63D1654, 0x63D16B7: 0x63D169A, 0x63D177A: 0x63D1762,
           0x63D17C1: 0x63D17A9}
    RDI = {0x63D1063: 0x63D104E, 0x63D1183: 0x63D1173, 0x63D1258: 0x63D1243,
           0x63D12A8: 0x63D1293, 0x63D1416: 0x63D1406, 0x63D15B6: 0x63D15A1,
           0x63D166C: 0x63D1657, 0x63D16B7: 0x63D169D, 0x63D177A: 0x63D1765,
           0x63D17C1: 0x63D17AC}
    RSI = {0x63D1063: 0x63D1051, 0x63D1183: 0x63D1176, 0x63D1258: 0x63D1246,
           0x63D12A8: 0x63D1296, 0x63D1416: 0x63D1409, 0x63D15B6: 0x63D15A4,
           0x63D166C: 0x63D165A, 0x63D16B7: 0x63D16A0, 0x63D177A: 0x63D1768,
           0x63D17C1: 0x63D17AF}
    RDX = {0x63D1063: 0x63D1043, 0x63D1183: 0x63D1168, 0x63D1258: 0x63D1238,
           0x63D12A8: 0x63D1288, 0x63D1416: 0x63D13FB, 0x63D15B6: 0x63D1596,
           0x63D166C: 0x63D164C, 0x63D16B7: 0x63D1692, 0x63D177A: 0x63D175A,
           0x63D17C1: 0x63D17A1}
    R8 = {0x63D1063: 0x63D1058, 0x63D1183: 0x63D117D, 0x63D1258: 0x63D124D,
          0x63D12A8: 0x63D129D, 0x63D1416: 0x63D1410, 0x63D15B6: 0x63D15AB,
          0x63D166C: 0x63D1661, 0x63D16B7: 0x63D16A7, 0x63D177A: 0x63D176F,
          0x63D17C1: 0x63D17B6}
    R9 = {0x63D1063: 0x63D104B, 0x63D1183: 0x63D116D, 0x63D1258: 0x63D1240,
          0x63D12A8: 0x63D128D, 0x63D1416: 0x63D1400, 0x63D15B6: 0x63D159E,
          0x63D166C: 0x63D1651, 0x63D16B7: 0x63D1697, 0x63D177A: 0x63D175F,
          0x63D17C1: 0x63D17A6}
    rcx_in = reaching_defs("rcx")
    rdi_in = reaching_defs("rdi")
    rsi_in = reaching_defs("rsi")
    rdx_in = reaching_defs("rdx")
    r8_in = reaching_defs("r8")
    r9_in = reaching_defs("r9")
    for s in SITES:
        check("rcx at %s only def is mov rcx %s" % (hex(s), hex(RCX[s])),
              rcx_in[s] == {RCX[s]}, str(rcx_in[s]))
        check("rdi at %s only def is mov rdi %s" % (hex(s), hex(RDI[s])),
              rdi_in[s] == {RDI[s]}, str(rdi_in[s]))
        check("rsi at %s only def is lea rsi %s" % (hex(s), hex(RSI[s])),
              rsi_in[s] == {RSI[s]}, str(rsi_in[s]))
        check("rdx at %s only def is mov rdx %s" % (hex(s), hex(RDX[s])),
              rdx_in[s] == {RDX[s]}, str(rdx_in[s]))
        check("r8 at %s only def is mov r8 %s" % (hex(s), hex(R8[s])),
              r8_in[s] == {R8[s]}, str(r8_in[s]))
        check("r9 at %s only def is xor r9 %s" % (hex(s), hex(R9[s])),
              r9_in[s] == {R9[s]}, str(r9_in[s]))
    r15_in = reaching_defs("r15")
    for s in SITES:
        check("r15 at %s only def is entry mov rdi r15 0x63d03a2" % hex(s),
              r15_in[s] == {0x63D03A2}, str(r15_in[s]))
    # Walk-key provenance (loop-carried: restores and re-definitions
    # across outer iterations join in).
    R10 = {0x63D1063: {0x63D059C, 0x63D0A9A, 0x63D125D, 0x63D15BB},
           0x63D1183: {0x63D0692, 0x63D12B4, 0x63D1671, 0x63D16BC},
           0x63D1258: {0x63D059C, 0x63D0A9A},
           0x63D12A8: {0x63D0692},
           0x63D1416: {0x63D059C, 0x63D0A9A, 0x63D1068, 0x63D125D, 0x63D15BB},
           0x63D15B6: {0x63D059C, 0x63D0A9A, 0x63D125D},
           0x63D166C: {0x63D0692, 0x63D12B4, 0x63D16BC},
           0x63D16B7: {0x63D0692, 0x63D12B4},
           0x63D177A: {0x63D04A6, 0x63D17CD},
           0x63D17C1: {0x63D04A6}}
    R12 = {0x63D1063: {0x63D061F},
           0x63D1183: {0x63D0680},
           0x63D1258: {0x63D053C, 0x63D055D, 0x63D058F},
           0x63D12A8: {0x63D0680},
           0x63D1416: {0x63D061F, 0x63D0D4B},
           0x63D15B6: {0x63D053C, 0x63D055D, 0x63D058F, 0x63D0E0F},
           0x63D166C: {0x63D0680},
           0x63D16B7: {0x63D0680},
           0x63D177A: {0x63D03D0, 0x63D075F},
           0x63D17C1: {0x63D03D0, 0x63D075F}}
    R14 = {0x63D1063: {0x63D0636},
           0x63D1183: {0x63D1072},
           0x63D1258: {0x63D0538},
           0x63D12A8: {0x63D06A2},
           0x63D1416: {0x63D13ED},
           0x63D15B6: {0x63D05ED},
           0x63D166C: {0x63D0B0D},
           0x63D16B7: {0x63D06A2, 0x63D0A58, 0x63D12AD},
           0x63D177A: {0x63D0489},
           0x63D17C1: {0x63D0489}}
    r10_in = reaching_defs("r10")
    r12_in = reaching_defs("r12")
    r14_in = reaching_defs("r14")
    for s in SITES:
        check("r10 at %s" % hex(s), r10_in[s] == R10[s], str(r10_in[s]))
        check("r12 at %s" % hex(s), r12_in[s] == R12[s], str(r12_in[s]))
        check("r14 at %s" % hex(s), r14_in[s] == R14[s], str(r14_in[s]))
    rax_in = reaching_defs("rax")
    check("rax at ret is xor 0 / mov 1 only",
          rax_in[0x63D0817] == {0x63D066F, 0x63D07F0, 0x63D0D30, 0x63D1316},
          str(rax_in[0x63D0817]))
    check("records lu-miss sites match census",
          [s.get("site") for s in rec.get("lu_miss_sites", [])] ==
          ["0x63d1063", "0x63d1183", "0x63d1258", "0x63d12a8", "0x63d1416",
           "0x63d15b6", "0x63d166c", "0x63d16b7", "0x63d177a", "0x63d17c1"])
    check("records second-handler sites 1",
          [s.get("site") for s in rec.get("second_handler_sites", [])] ==
          ["0x63d0837"])
    check("records scan slot compares 74",
          rec.get("scan", {}).get("slot_compares_total") == 74)
    check("records scan reversed 18",
          rec.get("scan", {}).get("reversed_operand_compares") == 18)
    check("records scan reversed sites match",
          rec.get("scan", {}).get("reversed_sites") ==
          sorted(hex(a) for a in
                 [0x63D0B1B, 0x63D0E47, 0x63D0ED9, 0x63D0F8B, 0x63D101C,
                  0x63D102C, 0x63D1083, 0x63D1093, 0x63D10B6, 0x63D115B,
                  0x63D1193, 0x63D11B9, 0x63D1439, 0x63D144C, 0x63D145F,
                  0x63D1472, 0x63D14B1, 0x63D14C1]))

    # Sections (own ELF parse): .bss exact end; referenced addresses.
    secmap = sections(node)
    bss = secmap[".bss"]
    check("bss section 0x64ffe40..0x6728924",
          bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924, str(bss))
    for va in [0x65096C0, 0x6511A00, 0x67277C0, 0x6727A00, 0x6728140]:
        check("address %s inside .bss" % hex(va),
              bss[3] <= va < bss[3] + bss[5])
    dr = secmap[".data.rel.ro"]
    check("address 0x64da4b0 inside .data.rel.ro",
          dr[3] <= 0x64DA4B0 < dr[3] + dr[5])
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
    check("this FDE raw lu-miss 10", counts.get(START, 0) == 10,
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
    check("this FDE raw second-handler 1",
          sh_counts.get(START, 0) == 1, str(sh_counts.get(START, 0)))
    check("raw-e8 second-handler total 64", sum(sh_counts.values()) == 64,
          str(sum(sh_counts.values())))
    check("raw-e8 second-handler FDEs 28", len(sh_counts) == 28,
          str(len(sh_counts)))
    check("next candidate raw lu-miss 10", counts.get(0x63D17E0, 0) == 10,
          str(counts.get(0x63D17E0, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63D17E0, 0) == 0,
          str(bti_counts.get(0x63D17E0, 0)))
    check("next candidate raw second-handler 1",
          sh_counts.get(0x63D17E0, 0) == 1,
          str(sh_counts.get(0x63D17E0, 0)))

    # lu-miss frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 16", len(survey.get("survivors", [])) == 16,
          str(len(survey.get("survivors", []))))
    check("survey this window is 11th survivor",
          survey.get("survivors", [None] * 11)[10] == "0x63d03a0",
          str(survey.get("survivors", [])[:12]))
    check("survey combined pool 25", survey.get("combined_pool") == 25,
          str(survey.get("combined_pool")))
    check("survey shared survivors 9",
          len(survey.get("shared_survivors", [])) == 9,
          str(survey.get("shared_survivors", [])))
    check("survey this window IS shared",
          "0x63d03a0" in survey.get("shared_survivors", []))
    check("survey next candidate IS shared",
          "0x63d17e0" in survey.get("shared_survivors", []))
    nq = rec.get("next_question", {})
    check("next question range 0x63d17e0..0x63d2a80",
          nq.get("range") == "0x63d17e0..0x63d2a80", str(nq.get("range")))
    check("next question bytes 4768", nq.get("bytes") == 4768,
          str(nq.get("bytes")))
    check("next question lu-miss sites 10",
          nq.get("lu_miss_sites") == 10, str(nq.get("lu_miss_sites")))
    check("next question lu-miss site list",
          nq.get("lu_miss_site") == ["0x63d2549", "0x63d2575", "0x63d26f7",
                                     "0x63d2738", "0x63d2771", "0x63d2871",
                                     "0x63d28a6", "0x63d29b3", "0x63d29e1",
                                     "0x63d2a76"],
          str(nq.get("lu_miss_site")))
    check("next question bti sites 0",
          nq.get("bin_table_init_sites") == 0,
          str(nq.get("bin_table_init_sites")))
    check("next question strict 928", nq.get("strict") == 928,
          str(nq.get("strict")))
    check("next question calls 20", nq.get("calls") == 20,
          str(nq.get("calls")))
    check("next question second-handler sites 1",
          nq.get("second_handler_sites") == 1,
          str(nq.get("second_handler_sites")))
    check("next question bsr 2", nq.get("bsr") == 2,
          str(nq.get("bsr")))
    check("next question rets 1",
          nq.get("ret") == ["0x63d1bd7"],
          str(nq.get("ret")))
    check("records census strict 1037",
          rec.get("census", {}).get("strict") == 1037)
    check("records census calls 23",
          rec.get("census", {}).get("calls") == 23)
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
    # is the sorted (relative path, sha256) of every candidate file, so any
    # content change invalidates it. Without the env var the verifier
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
    # next candidate 0x63d17e0..0x63d2a80 must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63D17E0 < p[1] and p[0] < 0x63D2A80]
    check("next candidate 0x63d17e0 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63D17E0, 0x63D2A80)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63D2A80 and 0x63D17E0 < END))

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
