#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-miss-caller-6site-twowalk.

Ninth packet of the lu-miss-caller frontier (callers of the lu-miss
handler 0x63d9700 that do not call bin_table_init): FDE
0x63ccd60..0x63cd907, 2983 bytes, 613 strict instructions (11 objdump
continuation byte lines merged into their instructions), 31 calls
(31 direct, 0 indirect, 18 distinct targets), 6 lu-miss sites, 0
bin_table_init sites, 1 second-handler site, 1 ret at 0x63cd044,
bsr 0, lock sub 1 / lock add 1, 87 jumps, 0 outside the window,
endbr64 and a canary present, the trylock-guarded install, the two
context-table walks (walk A keyed by the 0x6364880 return value,
walk B keyed by the saved node pointer), six 8-slot move-to-front
scans (24 slot-compare instructions, 8 reversed-operand), the
shared-survivor pool accounting, the raw-E8 census (lu-miss 168/53
FDEs, bin_table_init 108/42, second-handler 64/28), .rela.dyn 60723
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
only headline fields, so a tampered walk/scan/survey value passed),
range parsing requires the exact recorded spelling (exact int or
0x hex bounds, forward lo..hi with a validated byte annotation;
bool/float/subclass bounds refused and malformed ranges skipped by
collect_ranges instead of crashing it), and the six-entry MANIFEST
(count updated 5 -> 6 for the appended identity test; no tool entry
was recorded, so none is added) is checked exactly with digests
recomputed through the symlink-refusing reader.  check(), read(),
toff(), strict_lines(), addr_of(), mnemonic_of(), operands_of(),
parse_int(), parse_range(), collect_ranges(), uleb(), sleb(),
parse_eh_frame(), sections(), dst_reg(), canon() and main() keep
their exact merged shapes and verdicts, including the merged
exact-str/exact-bool check() guard and the exact-int toff() guard;
the exact-int/hex parse_int() guard recently proposed for the
sibling miss-caller tools is included here for this tool.  main()
fails closed when the binary is absent instead of dying with a
traceback.  Importing this module mutates nothing and reads
nothing.

Usage: python3 tools/node115_lu_miss_caller_6site_twowalk.py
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
                      "RE-001-node115-lu-miss-caller-6site-twowalk")
PACKET_DIR = Path(PACKET)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-miss-caller-6site-twowalk"
NAME = "lu_miss_caller_6site_twowalk"
START, END = 0x63CCD60, 0x63CD907
BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROW_COUNT = 613
CONT_COUNT = 11

PASS = 0
FAIL = 0
FAILURES = []

MANIFEST_FILES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'lu_miss_caller_6site_twowalk.hex',
 'lu_miss_caller_6site_twowalk.objdump.txt',
 '../../../tests/test_node115_lu_miss_caller_6site_twowalk_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)
OBJDUMP_HEADER = ('',
 'artifacts/node/115/hl-node:     file format elf64-x86-64',
 '',
 '',
 'Disassembly of section .text:',
 '',
 '00000000063ccd60 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x684930>:')

EXPECTED_RECORDS = {'base': '05bc2de303c05525b71e7e257426e741bc66a390',
 'calls': {'by_target': {'0x634ebb0': 1,
                         '0x6352fc0': 1,
                         '0x6363260': 1,
                         '0x63637f0': 1,
                         '0x6364880': 1,
                         '0x63bd6c0': 1,
                         '0x63bf680': 3,
                         '0x63c66d0': 1,
                         '0x63c9500': 2,
                         '0x63cba10': 1,
                         '0x63d39a0': 1,
                         '0x63d3aa0': 1,
                         '0x63d9700': 6,
                         '0x63ec4c0': 1,
                         '0x63edf10': 1,
                         '0x63f0b70': 4,
                         '0x63f0d70': 1,
                         '0x63f17b0': 3},
           'dispatcher': {'0x6352fc0': ['0x63cd1b8'],
                          '0x6363260': ['0x63cd4f5'],
                          '0x63637f0': ['0x63cd130'],
                          '0x6364880': ['0x63cce3d'],
                          '0x63bd6c0': ['0x63cd320'],
                          '0x63bf680': ['0x63cd04b',
                                        '0x63cd143',
                                        '0x63cd21b'],
                          '0x63c66d0': ['0x63ccfdc'],
                          '0x63c9500': ['0x63cd20b', '0x63cd24f'],
                          '0x63cba10': ['0x63ccdfd'],
                          '0x63d39a0': ['0x63ccf79'],
                          '0x63d3aa0': ['0x63ccdc7'],
                          '0x63ec4c0': ['0x63cd41a'],
                          '0x63edf10': ['0x63cd1f6']},
           'distinct_targets': 18,
           'indirect': 0,
           'indirect_sites': [],
           'plt': {'__stack_chk_fail@plt 0x63f0d70': 1,
                   'pthread_mutex_trylock@plt 0x63f17b0': 3,
                   'pthread_mutex_unlock@plt 0x63f0b70': 4},
           'total': 31},
 'census': {'bsr': 0,
            'bss': '0x64ffe40..0x6728924',
            'bss_referenced_addresses': ['0x65096c0',
                                         '0x6511a00',
                                         '0x67277c0',
                                         '0x6727a00'],
            'calls': 31,
            'data_rel_ro_referenced_addresses': ['0x64da4b0'],
            'jumps': 87,
            'jumps_outside_window': 0,
            'lock_add': 1,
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
            'raw_e8_lu_miss': {'this_fde_raw_sites': 6,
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
            'ret': ['0x63cd044'],
            'strict': 613,
            'tail_jump_exits': [],
            'total_fdes': 135313},
 'cited_not_claimed': [{'range': '0x63d9700..0x63d987b',
                        'what': 'lu-miss handler (#215)'},
                       {'range': '0x63d9880..0x63d9a64',
                        'what': 'bin_table_init body (#262; NOT called '
                                'from this FDE)'},
                       {'range': '0x634ebb0..0x634eccd',
                        'what': 'second miss handler (called once at '
                                '0x63cd27f)'},
                       {'range': '0x63bf680..0x63bf7ee',
                        'what': 'lock-wait helper (#251; called 3 times at '
                                '0x63cd04b, 0x63cd143, 0x63cd21b, one per '
                                'trylock retry arm)'},
                       {'range': '0x6364880..0x6365142',
                        'what': 'key-resolver helper (called once at '
                                '0x63cce3d; its return is the walk-A key)'},
                       {'range': '0x63d3aa0..0x63d3af6',
                        'what': 'install probe helper (called once at '
                                '0x63ccdc7)'},
                       {'range': '0x63cba10..0x63ccd22',
                        'what': 'allocator/installer helper (called once '
                                'at 0x63ccdfd)'},
                       {'range': '0x63d39a0..0x63d39fc',
                        'what': 'dispatcher callee (called once at '
                                '0x63ccf79)'},
                       {'range': '0x63c66d0..0x63c6be8',
                        'what': 'dispatcher callee (called once at '
                                '0x63ccfdc)'},
                       {'range': '0x63637f0..0x6363d50',
                        'what': '#300 window (called once at 0x63cd130)'},
                       {'range': '0x6352fc0..0x6353608',
                        'what': 'dispatcher callee (called once at '
                                '0x63cd1b8)'},
                       {'range': '0x63edf10..0x63ee0a0',
                        'what': 'dispatcher callee (called once at '
                                '0x63cd1f6)'},
                       {'range': '0x63ec4c0..0x63ec5f4',
                        'what': 'dispatcher callee (called once at '
                                '0x63cd41a)'},
                       {'range': '0x63bd6c0..0x63bd8b5',
                        'what': 'extract callee (called once at '
                                '0x63cd320)'},
                       {'range': '0x6363260..0x6363552',
                        'what': '#298 window (called once at 0x63cd4f5)'},
                       {'range': '0x63c9500..0x63c964d',
                        'what': "prev FDE of #321's window (called twice "
                                'at 0x63cd20b and 0x63cd24f)'},
                       {'range': '0x63ccd30..0x63ccd5e',
                        'what': 'prev FDE (not decoded here)'},
                       {'range': '0x63cd910..0x63cddce',
                        'what': 'next FDE (not decoded here; called once '
                                'from the next candidate)'},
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
                        'what': '#321 window (NOT called from this FDE)'}],
 'exhibits': [{'bytes': 2983,
               'file': 'lu_miss_caller_6site_twowalk.hex',
               'kind': 'raw binary slice',
               'range': '0x63ccd60..0x63cd907'},
              {'file': 'lu_miss_caller_6site_twowalk.objdump.txt',
               'kind': 'objdump -d --start-address=0x63ccd60 '
                       '--stop-address=0x63cd907',
               'range': '0x63ccd60..0x63cd907',
               'strict': 613}],
 'extract': {'inline_shr30': 'shr $0x30,%rax at 0x63cce9a (walk A, size '
                             'table 0x6727a00 via lea at 0x63cce93; mov '
                             '(%r14,%rax,8),%r10 at 0x63cce9e); shr '
                             '$0x30,%rax at 0x63cd0b0 (walk B, mov '
                             '(%r14,%rax,8),%r14 at 0x63cd0b4); shr '
                             '$0x30,%rax at 0x63cd2dd (walk-B leaf, cmp '
                             '$0x23,%rax at 0x63cd2e1)',
             'kind': 'three inline shr $0x30 sites and three inline '
                     'shl/sar $0x10 sites, no extract-helper call',
             'no_helper_call': 'no 0x63be540 or 0x63be4d0 call in this FDE '
                               '(0x63bd6c0 IS called once, at 0x63cd320)',
             'shl_sar10': 'shl $0x10,%r11 at 0x63ccec8; sar $0x10,%r11 at '
                          '0x63ccecc; and $0xffffffffffffff80,%r11 at '
                          '0x63cced0; mov (%r11),%rax at 0x63cced4; and '
                          '$0xfff,%eax at 0x63cced7; mov (%rdi,%rax,8),%r8 '
                          'at 0x63ccedc with rdi = lea 0x65096c0 at '
                          '0x63ccec1; lock add %r10,0x38(%r8) at 0x63ccee0 '
                          '(walk A refcount add). Walk B: shl $0x10,%r12 '
                          'at 0x63cd0de; sar $0x10,%r12 at 0x63cd0e2; and '
                          '$0xffffffffffffff80,%r12 at 0x63cd0e6; mov '
                          '(%r12),%rax at 0x63cd0ea; and $0xfff,%eax at '
                          '0x63cd0ee; mov (%rcx,%rax,8),%rsi at 0x63cd0f3 '
                          'with rcx = lea 0x65096c0 at 0x63cd0d7; lock sub '
                          '%r14,0x38(%rsi) at 0x63cd0f7 (walk B refcount '
                          'decrement). Leaf: shl $0x10,%rsi at 0x63cd314; '
                          'sar $0x10,%rsi at 0x63cd318; and '
                          '$0xffffffffffffff80,%rsi at 0x63cd31c; call '
                          '0x63bd6c0 at 0x63cd320'},
 'frame': {'endbr64': 1,
           'entry': 'rdi -> rbx (context base); rsi -> r13; r12 = '
                    '0x68(%rdi); rbp = (%r12) is the trylock node',
           'epilogue': 'mov 0x20(%rsp),%rax at 0x63cd01d; canary check sub '
                       '%fs:0x28,%rdx at 0x63cd027; jne 0x63cd67c '
                       '(__stack_chk_fail); add $0x48,%rsp; pops; ret at '
                       '0x63cd044',
           'lock_wait_arms': 'three lock-wait-helper (0x63bf680) retry '
                             'arms: 0x63cd048 (prologue node rbp), '
                             '0x63cd140 (installed node r13), 0x63cd218 '
                             '(second node r15); each sets 0x68 to 1 and '
                             'jumps back to retry the trylock',
           'prologue': 'endbr64; push r15/r14/r13/r12/rbp/rbx; sub '
                       '$0x48,%rsp; canary %fs:0x28 saved to 0x38(%rsp)',
           'trylock_guard': 'lea 0x40(%rbp),%rdi at 0x63ccd90; call '
                            'pthread_mutex_trylock@plt at 0x63ccd94; test '
                            '%eax,%eax; jne 0x63cd048 (lock-wait path)'},
 'install': {'allocator': 'lea 0x28(%rsp),%rcx at 0x63ccde5; mov %r12,%rdx '
                          'at 0x63ccdea; mov %r13,%rsi at 0x63ccded; lea '
                          '0x1f(%rsp),%r9 at 0x63ccdf0; lea 0x30(%rsp),%r8 '
                          'at 0x63ccdf5; mov %rbx,%rdi at 0x63ccdfa; call '
                          '0x63cba10 at 0x63ccdfd; test %al,%al at '
                          '0x63cce02; jne 0x63cd135 (found: xor %eax,%eax; '
                          'jmp epilogue check)',
             'gate': 'cmpb $0x0,0x1(%rbx) at 0x63cce0a; jg 0x63cd260 '
                     '(second-handler path); mov 0x88(%rbx),%r14 at '
                     '0x63cce14; test %r14,%r14 at 0x63cce1b; je 0x63cd1b0 '
                     '(0x6352fc0 / 0x63edf10 path)',
             'kind': 'trylock-guarded install of a fresh node before the '
                     'two lookups: 0x63d3aa0 probe, then 0x63cba10 '
                     'allocator/installer, then 16-byte zero-init plus '
                     'node-field init',
             'node_init': 'mov %rcx,0x20(%rsp) at 0x63ccf12 (saves the new '
                          'node pointer, later the walk-B key and the exit '
                          'value); mov %r12,(%rcx) at 0x63ccf1f; movq '
                          '$0x0,0x18(%rcx) at 0x63ccf22; mov '
                          '%r10,0x60(%rcx) at 0x63ccf2a; mov '
                          '%r9,0x68(%rcx) at 0x63ccf33; movb '
                          '$0x1,0x80(%rcx) at 0x63ccf37; movl '
                          '$0x0,0x84(%rcx) at 0x63ccf3e',
             'probe': 'lea 0x40(%r12),%rbp at 0x63ccdb5; lea '
                      '0x20(%rsp),%rcx at 0x63ccdbc; mov %r13,%rsi at '
                      '0x63ccdc1; mov %rbp,%rdi at 0x63ccdc4; call '
                      '0x63d3aa0 at 0x63ccdc7; test %al,%al at 0x63ccdcc; '
                      'je 0x63cd000 (alternate exit: rbx = saved node '
                      'pointer from 0x20(%rsp), flag 0x80 set, unlock, '
                      'epilogue)',
             'second_node': 'mov 0x30(%rsp),%r12 at 0x63ccf9a; mov '
                            '(%r12),%r15 at 0x63ccf9f; lea 0x40(%r15),%rdi '
                            'at 0x63ccfa3; trylock at 0x63ccfa7 with '
                            'lock-wait retry at 0x63cd218; mov '
                            '0x20(%rsp),%rsi at 0x63ccfc8; lea '
                            '0x10(%r12),%rdi at 0x63ccfcd; movl '
                            '$0x1,0x84(%rsi) at 0x63ccfd2; call 0x63c66d0 '
                            'at 0x63ccfdc; unlock at 0x63ccff3; jmp '
                            '0x63cd01d (epilogue)',
             'zero_init': 'pxor %xmm0,%xmm0 at 0x63ccee5; movdqu '
                          '0x8(%r12),%xmm1 at 0x63ccee9; movups %xmm0 to '
                          '0x20/0x30/0x40/0x50(%rcx) at '
                          '0x63ccef5/0x63ccef9/0x63ccefd/0x63ccf01; movups '
                          '%xmm1 to 0x8(%rcx) at 0x63ccf09'},
 'lu_miss_sites': [{'block': '0x63cd6ee',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63cd6fe',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63cd6f5',
                    'rcx': 'walk-A key (no mov in the block; value flows '
                           'in from mov %rax,%rcx at 0x63cce42)',
                    'rcx_provenance': 'reaching-definitions '
                                      '(noreturn-aware): the ONLY rcx def '
                                      'reaching this site is mov %rax,%rcx '
                                      'at 0x63cce42, the 0x6364880 return '
                                      'value. The __stack_chk_fail call at '
                                      '0x63cd67c is noreturn and its '
                                      'fall-through edge is excluded; '
                                      'without that exclusion a naive '
                                      'may-analysis also reports it, but '
                                      'it cannot actually reach.',
                    'rdi': 'rbx context (mov %rbx,%rdi at 0x63cd6fb)',
                    'rdx': 'r15 table pointer (mov %r15,%rdx at 0x63cd6f8)',
                    'rejoin': 'jmp 0x63cce90 (walk-A head)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63cd6ee',
                    'save_restore': 'mov %r11,0x8(%rsp) at 0x63cd704 and '
                                    'mov %rax,(%rsp) at 0x63cd709 save '
                                    'across the call; mov 0x1b0(%r13),%r9 '
                                    'at 0x63cd712, mov 0x8(%rsp),%r11 at '
                                    '0x63cd719, mov (%rsp),%rcx at '
                                    '0x63cd71e restore',
                    'scan': 'A1 exhaustion',
                    'site': '0x63cd70d'},
                   {'block': '0x63cd794',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63cd7a4',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63cd79b',
                    'rcx': 'walk-A key (no mov in the block; value flows '
                           'in)',
                    'rcx_provenance': 'reaching-definitions '
                                      '(noreturn-aware): rcx defs reaching '
                                      'this site are mov %rax,%rcx at '
                                      '0x63cce42 and mov (%rsp),%rcx at '
                                      '0x63cd71e, the miss-1 return '
                                      'restore of the rax saved at '
                                      '0x63cd709 -- both the same walk-A '
                                      'key (the 0x6364880 return value)',
                    'rdi': 'rbx context (mov %rbx,%rdi at 0x63cd7a1)',
                    'rdx': 'r15 table pointer (mov %r15,%rdx at 0x63cd79e)',
                    'rejoin': 'jmp 0x63ccebe (walk-A extract)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63cd794',
                    'save_restore': 'mov %r10,0x8(%rsp) at 0x63cd7aa and '
                                    'mov %rcx,(%rsp) at 0x63cd7af save '
                                    'across the call; mov 0x8(%rsp),%r10 '
                                    'at 0x63cd7b8, mov (%rsp),%rcx at '
                                    '0x63cd7bd restore',
                    'scan': 'A2 exhaustion',
                    'site': '0x63cd7b3'},
                   {'block': '0x63cd7d4',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63cd7e4',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63cd7db',
                    'rcx': 'r13 walk-B key (mov %r13,%rcx at 0x63cd7de)',
                    'rcx_provenance': 'reaching-definitions: the ONLY r13 '
                                      'def reaching this site is mov '
                                      '0x20(%rsp),%r13 at 0x63cd06b, the '
                                      'saved node pointer loaded at the '
                                      'walk-B head; the mov %rcx,%r13 at '
                                      '0x63cd2c7 (B2 hit path) does not '
                                      'reach the miss blocks',
                    'rdi': 'rbx context (mov %rbx,%rdi at 0x63cd7ea)',
                    'rdx': 'r15 table pointer (mov %r15,%rdx at 0x63cd7e1)',
                    'rejoin': 'jmp 0x63cd0ad (walk-B second-level deref)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63cd7d4',
                    'save_restore': 'mov %r10,(%rsp) at 0x63cd7ed saves '
                                    'across the call; mov 0x1b0(%rbp),%r11 '
                                    'at 0x63cd7f6, mov (%rsp),%r10 at '
                                    '0x63cd7fd restore',
                    'scan': 'B1 exhaustion',
                    'site': '0x63cd7f1'},
                   {'block': '0x63cd814',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63cd824',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63cd81b',
                    'rcx': 'r13 walk-B key (mov %r13,%rcx at 0x63cd81e)',
                    'rcx_provenance': 'same as site 3: only mov '
                                      '0x20(%rsp),%r13 at 0x63cd06b '
                                      'reaches',
                    'rdi': 'rbx context (mov %rbx,%rdi at 0x63cd82a)',
                    'rdx': 'r15 table pointer (mov %r15,%rdx at 0x63cd821)',
                    'rejoin': 'jmp 0x63cd0d4 (walk-B resolve)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63cd814',
                    'save_restore': 'mov %r10,(%rsp) at 0x63cd82d saves '
                                    'across the call; mov (%rsp),%r10 at '
                                    '0x63cd836 restores',
                    'scan': 'B2 exhaustion',
                    'site': '0x63cd831'},
                   {'block': '0x63cd84d',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63cd85d',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63cd854',
                    'rcx': 'r13 walk-B key (mov %r13,%rcx at 0x63cd857)',
                    'rcx_provenance': 'same as site 3: only mov '
                                      '0x20(%rsp),%r13 at 0x63cd06b '
                                      'reaches',
                    'rdi': 'rbx context (mov %rbx,%rdi at 0x63cd863)',
                    'rdx': 'r15 table pointer (mov %r15,%rdx at 0x63cd85a)',
                    'rejoin': 'jmp 0x63cd11f (walk-B leaf)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63cd84d',
                    'save_restore': 'mov %r10,(%rsp) at 0x63cd866 saves '
                                    'across the call; mov (%rsp),%r10 at '
                                    '0x63cd86f restores',
                    'scan': 'B3 exhaustion',
                    'site': '0x63cd86a'},
                   {'block': '0x63cd8e4',
                    'r8d': 1,
                    'r8d_def': 'mov $0x1,%r8d at 0x63cd8f4',
                    'r9d': 0,
                    'r9d_def': 'xor %r9d,%r9d at 0x63cd8eb',
                    'rcx': 'r13 walk-B key (mov %r13,%rcx at 0x63cd8ee)',
                    'rcx_provenance': 'same as site 3: only mov '
                                      '0x20(%rsp),%r13 at 0x63cd06b '
                                      'reaches',
                    'rdi': 'rbx context (mov %rbx,%rdi at 0x63cd8fa)',
                    'rdx': 'r15 table pointer (mov %r15,%rdx at 0x63cd8f1)',
                    'rejoin': 'jmp 0x63cd30e (walk-B leaf resolve)',
                    'rsi': '0x6511a00 (.bss) via lea at 0x63cd8e4',
                    'save_restore': 'no callee-saved register is spilled '
                                    'across this call',
                    'scan': 'B4 exhaustion',
                    'site': '0x63cd8fd'}],
 'next_fde': {'note': 'starts with endbr64 + push '
                      '%r15/%r14/%r13/%r12/%rbp/%rbx '
                      '(f30f1efa41574156415541545553); called once from '
                      'the next candidate 0x63cddd0 at 0x63cde4a',
              'padding': 9,
              'padding_bytes': 'cc',
              'range': '0x63cd910..0x63cddce'},
 'next_question': {'bin_table_init_sites': 0,
                   'bsr': 0,
                   'bytes': 1131,
                   'calls': 7,
                   'calls_by_target': {'0x63c3780': 1,
                                       '0x63c3b00': 1,
                                       '0x63c89c0': 1,
                                       '0x63cd910': 1,
                                       '0x63d9700': 2,
                                       '0x63f1b60': 1},
                   'endbr64': 1,
                   'jumps': 39,
                   'lock_add': 0,
                   'lock_sub': 1,
                   'lu_miss_site': ['0x63ce1f8', '0x63ce221'],
                   'lu_miss_sites': 2,
                   'note': 'three rets, not one -- counted by targeted '
                           'objdump census; calls the FDE immediately '
                           'after this window (0x63cd910) once; '
                           'lu-miss-ONLY survivor (not in the '
                           'second-handler list)',
                   'range': '0x63cddd0..0x63ce23b',
                   'ret': ['0x63cdf2f', '0x63cdf43', '0x63cdf7a'],
                   'second_handler_sites': 0,
                   'strict': 242,
                   'verified': 'targeted objdump census + own .eh_frame '
                               'parse by this packet; disjoint from all '
                               'priors and from this window (verifier)'},
 'prev_fde': {'gap': 2,
              'gap_bytes': 'cc',
              'note': 'starts with endbr64 (f30f1efa), then lea',
              'range': '0x63ccd30..0x63ccd5e'},
 'return_value': {'rax': 'path-dependent: reaching defs at ret are mov '
                         '0x20(%rsp),%rax at 0x63cd01d (saved node '
                         'pointer, main epilogue path) and xor %eax,%eax '
                         'at 0x63cd135 (0x63cba10-found path), 0x63cd254 '
                         '(0x63c9500 path), 0x63cd325 (0x63bd6c0 path) and '
                         '0x63cd4fa (0x6363260 path) -- no single exit '
                         'value is established, unlike #314 (rbx), #315 '
                         '(r12), #316 (r13), #317 (r12), #319 (0), #320 '
                         '(r15)'},
 'scan': {'kind': 'six 8-slot move-to-front scans over the context table '
                  'slots 0x2b0..0x320 (%rbx), 16-byte entries, '
                  'swap-on-hit: A1/A2 keyed by r11 (walk-A key), '
                  'B1/B2/B3/B4 keyed by r10 (walk-B key)',
          'reversed_operand_compares': 8,
          'reversed_positions': 14,
          'reversed_sites': ['0x63cd48b',
                             '0x63cd290',
                             '0x63cd750',
                             '0x63cd762',
                             '0x63cd774',
                             '0x63cd781',
                             '0x63cd378',
                             '0x63cd573'],
          'scans': [{'exhaustion': 'slot-7 mismatch jne 0x63cd6ee (miss '
                                   'block 1) at 0x63cd6e2; match mov '
                                   '$0x7,%esi at 0x63cd6e4, jmp 0x63cd498 '
                                   '(MTF swap)',
                     'id': 'A1',
                     'key': 'r11 (walk-A key)',
                     'reversed': 1,
                     'slot0': 'cmp 0x2b0(%rbx),%r11 at 0x63cd158 (normal); '
                              'jne 0x63cd486 at 0x63cd15f',
                     'slots_1_7': '0x63cd48b REVERSED, 0x63cd686, '
                                  '0x63cd698, 0x63cd6aa, 0x63cd6bc, '
                                  '0x63cd6ce, 0x63cd6db normal'},
                    {'exhaustion': 'slot-7 mismatch jne 0x63cd794 (miss '
                                   'block 2) at 0x63cd788; match mov '
                                   '$0x7,%esi at 0x63cd78a, jmp 0x63cd436 '
                                   '(MTF swap)',
                     'id': 'A2',
                     'key': 'r11 (walk-A key)',
                     'reversed': 5,
                     'slot0': 'cmp %r11,0x2b0(%rbx) at 0x63cd290 '
                              '(REVERSED); jne 0x63cd424 at 0x63cd297',
                     'slots_1_7': '0x63cd429 normal, 0x63cd72c, 0x63cd73e '
                                  'normal, 0x63cd750, 0x63cd762, '
                                  '0x63cd774, 0x63cd781 REVERSED'},
                    {'exhaustion': 'loop counter rcx reaches 8 at '
                                   '0x63cd7c6, falls through to miss block '
                                   '3 at 0x63cd7d4',
                     'id': 'B1',
                     'key': 'r10 (walk-B key)',
                     'loop': 'cmp 0x2b0(%rbx,%rsi,1),%r10 at 0x63cd5d7 '
                             '(normal, slots 1-7); jne 0x63cd7c6 at '
                             '0x63cd5df',
                     'reversed': 0,
                     'slot0': 'cmp 0x2b0(%rbx),%r10 at 0x63cd3c4 (normal); '
                              'jne 0x63cd5cb at 0x63cd3cb'},
                    {'exhaustion': 'loop counter rcx reaches 8 at '
                                   '0x63cd806, falls through to miss block '
                                   '4 at 0x63cd814',
                     'id': 'B2',
                     'key': 'r10 (walk-B key)',
                     'loop': 'cmp %r10,0x2b0(%rbx,%rsi,1) at 0x63cd573 '
                             '(REVERSED, slots 1-7); jne 0x63cd806 at '
                             '0x63cd57b',
                     'reversed': 8,
                     'slot0': 'cmp %r10,0x2b0(%rbx) at 0x63cd378 '
                              '(REVERSED); jne 0x63cd567 at 0x63cd37f'},
                    {'exhaustion': 'loop counter r8 reaches 8 at '
                                   '0x63cd83f, falls through to miss block '
                                   '5 at 0x63cd84d',
                     'id': 'B3',
                     'key': 'r10 (walk-B key)',
                     'loop': 'cmp 0x2b0(%rbx,%r11,1),%r10 at 0x63cd50e '
                             '(normal, slots 1-7); jne 0x63cd83f at '
                             '0x63cd516',
                     'reversed': 0,
                     'slot0': 'cmp 0x2b0(%rbx),%r10 at 0x63cd32c (normal); '
                              'jne 0x63cd501 at 0x63cd333'},
                    {'exhaustion': 'loop counter r8 reaches 8 at '
                                   '0x63cd8da, falls through to miss block '
                                   '6 at 0x63cd8e4',
                     'id': 'B4',
                     'key': 'r10 (walk-B key)',
                     'loop': 'cmp 0x2b0(%rbx,%rsi,1),%r10 at 0x63cd885 '
                             '(normal, slots 1-7); jne 0x63cd8da at '
                             '0x63cd88d',
                     'reversed': 0,
                     'slot0': 'cmp 0x2b0(%rbx),%r10 at 0x63cd62f (normal); '
                              'jne 0x63cd878 at 0x63cd636'}],
          'slot_compares_total': 24,
          'slot_positions_total': 48},
 'second_handler_sites': [{'after': 'mov %rax,%r14 at 0x63cd284; jmp '
                                    '0x63cce24 (size-class region)',
                           'block': '0x63cd260',
                           'gate': 'lea 0x65096c0,%rdx at 0x63cd260; mov '
                                   '(%rdx),%r14 at 0x63cd267; test '
                                   '%r14,%r14 at 0x63cd26a; jne 0x63cce24 '
                                   'at 0x63cd26d (node table non-null '
                                   'skips the handler)',
                           'rdi': 'rbx context (mov %rbx,%rdi at '
                                  '0x63cd27c)',
                           'rdx': '0x64da4b0 (.data.rel.ro) via lea at '
                                  '0x63cd273',
                           'rsi': '0 (xor %esi,%esi at 0x63cd27a)',
                           'site': '0x63cd27f'}],
 'sites': {'bin_table_init': 0,
           'bsr': [],
           'lock_wait': 3,
           'lu_miss': 6,
           'second_handler': 1},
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
                                    'it is in BOTH the lu-miss survivor '
                                    'list and the second-handler survivor '
                                    'list)'},
 'walks': {'kind': 'two context-table walks over rbx + 0x1b0 tables: walk '
                   'A keyed by the 0x6364880 return, walk B keyed by the '
                   'saved node pointer in 0x20(%rsp)',
           'walk_a': {'high_bits': 'key & 0xffffffffc0000000 (mov '
                                   '%rax,%r11 at 0x63cce51; and '
                                   '$0xffffffffc0000000,%r11 at 0x63cce5f)',
                      'key_setup': 'mov %rax,%r13 at 0x63cce4e; mov '
                                   '%rax,%r11 at 0x63cce51; lea '
                                   '0x1b0(%rbx),%r15 at 0x63cce54 (table '
                                   'pointer, later the lu-miss rdx)',
                      'second_compare': 'cmp %r11,%r9 at 0x63ccea2; '
                                        'mismatch jne 0x63cd290 (scan A2)',
                      'second_level': '(key >> 0x9) & 0x1ffff8 + table + '
                                      '0x8 (shr $0x9,%rax at 0x63cce80; '
                                      'and $0x1ffff8,%eax at 0x63cce84; '
                                      'add 0x1b8(%r13),%rax at 0x63cce89); '
                                      'walk-A head mov (%rax),%rax at '
                                      '0x63cce90',
                      'size_class': 'lea 0x67277c0 (byte table) at '
                                    '0x63cce24; movzbl 0x19(%rcx),%ecx at '
                                    '0x63cce39; edx = 0xc8; call 0x6364880 '
                                    'at 0x63cce3d; mov %rax,%rcx at '
                                    '0x63cce42 (walk-A key); test '
                                    '%rax,%rax at 0x63cce45; je 0x63cd230 '
                                    '(zero 0x20(%rsp), re-check '
                                    '0x1f(%rsp), call 0x63c9500 or exit 0)',
                      'top_compare': 'cmp %r9,%r11 at 0x63cce77 (r9 = '
                                     '0x1b0(%r13)); mismatch jne 0x63cd158 '
                                     '(scan A1)',
                      'top_index': '(key >> 0x1a) & 0xf0 (shr $0x1a,%r13 '
                                   'at 0x63cce5b; and $0xf0,%r13d at '
                                   '0x63cce66; add %rbx,%r13 at '
                                   '0x63cce6d)'},
           'walk_b': {'entry': 'cmpb $0x0,0x1f(%rsp) at 0x63cd060; jne '
                               '0x63cd200 (call 0x63c9500 with rdi=rbx, '
                               'rsi=r12, rdx=0x30(%rsp) at 0x63cd20b, then '
                               'jmp 0x63cd06b)',
                      'high_bits': 'key & 0xffffffffc0000000 (mov '
                                   '%r13,%r10 at 0x63cd073; and '
                                   '$0xffffffffc0000000,%r10 at 0x63cd07a)',
                      'key_load': 'mov 0x20(%rsp),%r13 at 0x63cd06b '
                                  '(walk-B key = saved node pointer); mov '
                                  '%r13,%rbp at 0x63cd070; mov %r13,%r10 '
                                  'at 0x63cd073',
                      'leaf': 'mov %r13,%rax at 0x63cd10c; shr $0x9 at '
                              '0x63cd10f; and $0x1ffff8 at 0x63cd113; add '
                              '0x1b8(%rbp) at 0x63cd118; mov (%rax),%rax '
                              'at 0x63cd11f; test $0x1,%al at 0x63cd122; '
                              'je 0x63cd2dd (shr $0x30; cmp $0x23; jbe '
                              '0x63cd4e8 -> call 0x6363260 then exit 0; '
                              'else scan B4 at 0x63cd62f, else call '
                              '0x63bd6c0 at 0x63cd320 then exit 0); set -> '
                              'call 0x63637f0 at 0x63cd130 then exit 0',
                      'resolve': 'mov %r13,%rax at 0x63cd0c1; shr $0x9 at '
                                 '0x63cd0c4; and $0x1ffff8 at 0x63cd0c8; '
                                 'add 0x1b8(%rbp) at 0x63cd0cd; mov '
                                 '(%rax),%r12 at 0x63cd0d4; shl/sar $0x10 '
                                 'extract + node table 0x65096c0 + lock '
                                 'sub refcount decrement at '
                                 '0x63cd0d7..0x63cd0f7; mov '
                                 '0x1b0(%rbp),%r14 at 0x63cd0fc; cmp '
                                 '%r14,%r10 at 0x63cd103; mismatch jne '
                                 '0x63cd32c (scan B3)',
                      'second_compare': 'cmp %r10,%r11 at 0x63cd0b8; '
                                        'mismatch jne 0x63cd378 (scan B2)',
                      'second_level': '(key >> 0x9) & 0x1ffff8 + table + '
                                      '0x8 (shr $0x9,%rax at 0x63cd09d; '
                                      'and $0x1ffff8,%eax at 0x63cd0a1; '
                                      'add 0x1b8(%rbp),%rax at 0x63cd0a6); '
                                      'mov (%rax),%rax at 0x63cd0ad',
                      'top_compare': 'cmp %r11,%r10 at 0x63cd091 (r11 = '
                                     '0x1b0(%rbp)); mismatch jne 0x63cd3c4 '
                                     '(scan B1)',
                      'top_index': '(key >> 0x1a) & 0xf0 (shr $0x1a,%rbp '
                                   'at 0x63cd076; and $0xf0,%ebp at '
                                   '0x63cd081; add %rbx,%rbp at '
                                   '0x63cd087)'}},
 'window': {'bytes': 2983, 'range': '0x63ccd60..0x63cd907', 'strict': 613}}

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
        # an FDE byte count, 2983.0 is not a window byte total).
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
    """Exact JSON equality: True is not 1, 2983.0 is not 2983."""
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
    if END - START != 2983 or ROW_COUNT != 613 or CONT_COUNT != 11:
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
    check("target FDE size 2983", END - START == 2983)
    prev = fdes[i - 1]
    nxt = fdes[i + 1]
    check("prev FDE 0x63ccd30..0x63ccd5e",
          prev == (0x63CCD30, 0x63CCD5E), str(prev))
    check("prev gap 2", START - prev[1] == 2)
    gap = node[toff(prev[1]):toff(START)]
    check("gap bytes all cc", gap == b"\xcc" * 2, gap.hex())
    check("next FDE 0x63cd910..0x63cddce",
          nxt == (0x63CD910, 0x63CDDCE), str(nxt))
    check("next padding 9", nxt[0] - END == 9)
    pad = node[toff(END):toff(nxt[0])]
    check("padding bytes all cc", pad == b"\xcc" * 9, pad.hex())
    check("next FDE starts endbr64",
          node[toff(0x63CD910):toff(0x63CD910) + 4] ==
          bytes.fromhex("f30f1efa"))
    check("next FDE push r15 after endbr64",
          node[toff(0x63CD910) + 4:toff(0x63CD910) + 6] ==
          bytes.fromhex("4157"))

    hexb = read(os.path.join(PACKET, NAME + ".hex"))
    check("hex exhibit raw bytes 2983", len(hexb) == 2983, str(len(hexb)))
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
    check("objdump continuations 11",
          sum(1 for _l in _obj_lines if _CONT_RE.match(_l)) == CONT_COUNT)
    check("strict lines 613", len(lines) == 613, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if re.search(r"\tcall\s", l)]
    check("call lines 31", len(calls) == 31, str(len(calls)))
    rets = [l for l in lines if re.search(r"\tret\s*$", l)]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63cd044", [addr_of(l) for l in rets] == [0x63CD044],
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
    expect = {0x634EBB0: 1, 0x6352FC0: 1, 0x6363260: 1, 0x63637F0: 1,
              0x6364880: 1, 0x63BD6C0: 1, 0x63BF680: 3, 0x63C66D0: 1,
              0x63C9500: 2, 0x63CBA10: 1, 0x63D39A0: 1, 0x63D3AA0: 1,
              0x63D9700: 6, 0x63EC4C0: 1, 0x63EDF10: 1, 0x63F0B70: 4,
              0x63F0D70: 1, 0x63F17B0: 3}
    check("call target multiset exact", dict(tgt) == expect,
          str(dict(tgt)))
    check("distinct call targets 18", len(tgt) == 18, str(len(tgt)))
    check("no bti sites", tgt.get(0x63D9880, 0) == 0,
          str(tgt.get(0x63D9880, 0)))
    check("lu-miss sites 6",
          sorted(a for a, t in ct if t == 0x63D9700) ==
          [0x63CD70D, 0x63CD7B3, 0x63CD7F1, 0x63CD831, 0x63CD86A, 0x63CD8FD],
          str([hex(a) for a, t in ct if t == 0x63D9700]))
    check("second-handler sites 1",
          sorted(a for a, t in ct if t == 0x634EBB0) == [0x63CD27F],
          str([hex(a) for a, t in ct if t == 0x634EBB0]))
    check("lock-wait helper called 3 times", tgt.get(0x63BF680, 0) == 3,
          str(tgt.get(0x63BF680, 0)))
    check("trylock plt called 3 times", tgt.get(0x63F17B0, 0) == 3,
          str(tgt.get(0x63F17B0, 0)))
    check("unlock plt called 4 times", tgt.get(0x63F0B70, 0) == 4,
          str(tgt.get(0x63F0B70, 0)))
    check("stack_chk_fail plt called once", tgt.get(0x63F0D70, 0) == 1,
          str(tgt.get(0x63F0D70, 0)))
    check("no 0x63be540 helper sites", tgt.get(0x63BE540, 0) == 0,
          str(tgt.get(0x63BE540, 0)))
    check("no 0x63be4d0 helper sites", tgt.get(0x63BE4D0, 0) == 0,
          str(tgt.get(0x63BE4D0, 0)))
    check("0x63bd6c0 helper called once at 0x63cd320",
          sorted(a for a, t in ct if t == 0x63BD6C0) == [0x63CD320],
          str([hex(a) for a, t in ct if t == 0x63BD6C0]))
    check("prev FDE 0x63c9500 called twice",
          sorted(a for a, t in ct if t == 0x63C9500) ==
          [0x63CD20B, 0x63CD24F],
          str([hex(a) for a, t in ct if t == 0x63C9500]))
    check("#298 window called once at 0x63cd4f5",
          sorted(a for a, t in ct if t == 0x6363260) == [0x63CD4F5],
          str([hex(a) for a, t in ct if t == 0x6363260]))
    check("#300 window called once at 0x63cd130",
          sorted(a for a, t in ct if t == 0x63637F0) == [0x63CD130],
          str([hex(a) for a, t in ct if t == 0x63637F0]))
    check("#314 window not called", tgt.get(0x63495B0, 0) == 0,
          str(tgt.get(0x63495B0, 0)))
    check("#315 window not called", tgt.get(0x6353A70, 0) == 0,
          str(tgt.get(0x6353A70, 0)))
    check("#316 window not called", tgt.get(0x6355900, 0) == 0,
          str(tgt.get(0x6355900, 0)))
    check("#317 window not called", tgt.get(0x63577F0, 0) == 0,
          str(tgt.get(0x63577F0, 0)))
    check("#318 window not called", tgt.get(0x635A7A0, 0) == 0,
          str(tgt.get(0x635A7A0, 0)))
    check("#319 window not called", tgt.get(0x635C6D0, 0) == 0,
          str(tgt.get(0x635C6D0, 0)))
    check("#320 window not called", tgt.get(0x635E2E0, 0) == 0,
          str(tgt.get(0x635E2E0, 0)))
    check("#321 window not called", tgt.get(0x63C9650, 0) == 0,
          str(tgt.get(0x63C9650, 0)))
    check("#313 window not called", tgt.get(0x63C2F00, 0) == 0,
          str(tgt.get(0x63C2F00, 0)))
    bsr = [addr_of(l) for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", bsr == [], str([hex(a) for a in bsr]))
    locks = [(addr_of(l), operands_of(l)) for l in lines
             if mnemonic_of(l) == "lock"]
    check("lock lines 2", len(locks) == 2, str(locks))
    check("lock add at 0x63ccee0",
          locks[0][0] == 0x63CCEE0 and "add" in locks[0][1], str(locks))
    check("lock sub at 0x63cd0f7",
          locks[1][0] == 0x63CD0F7 and "sub" in locks[1][1], str(locks))
    jmps = []
    for l in lines:
        m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|jno|js|jns|jp|jnp)\s+([0-9a-f]+)", l)
        if m:
            jmps.append((addr_of(l), int(m.group(2), 16)))
    check("jump lines 87", len(jmps) == 87, str(len(jmps)))
    outside = [(a, t) for a, t in jmps if not (START <= t < END)]
    check("jump closure zero outside", outside == [], str(outside))

    # Entry + frame: endbr64, canary, trylock-guarded prologue.
    check("entry endbr64", (re.search(r"(?<![A-Za-z0-9_])endbr64(?![0-9a-fA-F])", by_addr[START]) is not None))
    check("entry push r15", "push" in by_addr[0x63CCD64] and
          "%r15" in by_addr[0x63CCD64])
    check("entry push r14", "push" in by_addr[0x63CCD66] and
          "%r14" in by_addr[0x63CCD66])
    check("entry push r13", "push" in by_addr[0x63CCD68] and
          "%r13" in by_addr[0x63CCD68])
    check("entry mov rsi to r13",
          "mov" in by_addr[0x63CCD6A] and "%rsi,%r13" in by_addr[0x63CCD6A])
    check("entry push r12", "push" in by_addr[0x63CCD6D] and
          "%r12" in by_addr[0x63CCD6D])
    check("entry push rbp", "push" in by_addr[0x63CCD6F] and
          "%rbp" in by_addr[0x63CCD6F])
    check("entry push rbx", "push" in by_addr[0x63CCD70] and
          "%rbx" in by_addr[0x63CCD70])
    check("entry mov rdi to rbx",
          "mov" in by_addr[0x63CCD71] and "%rdi,%rbx" in by_addr[0x63CCD71])
    check("entry sub 0x48 rsp",
          "sub" in by_addr[0x63CCD74] and "$0x48,%rsp" in by_addr[0x63CCD74])
    check("entry mov 0x68 rdi r12",
          "mov" in by_addr[0x63CCD78] and "0x68(%rdi),%r12" in by_addr[0x63CCD78])
    check("canary load fs:0x28",
          "mov" in by_addr[0x63CCD7C] and "%fs:0x28,%rax" in by_addr[0x63CCD7C])
    check("canary save 0x38 rsp",
          "mov" in by_addr[0x63CCD85] and "%rax,0x38(%rsp)" in by_addr[0x63CCD85])
    check("prologue mov r12 deref rbp",
          "mov" in by_addr[0x63CCD8C] and "(%r12),%rbp" in by_addr[0x63CCD8C])
    check("prologue lea 0x40 rbp rdi",
          "lea" in by_addr[0x63CCD90] and "0x40(%rbp),%rdi" in by_addr[0x63CCD90])
    check("prologue trylock call",
          "call" in by_addr[0x63CCD94] and (re.search(r"(?<![A-Za-z0-9_])63f17b0(?![0-9a-fA-F])", by_addr[0x63CCD94]) is not None))
    check("prologue trylock test eax",
          "test" in by_addr[0x63CCD99] and "%eax,%eax" in by_addr[0x63CCD99])
    check("prologue trylock fail jne 0x63cd048",
          "jne" in by_addr[0x63CCD9B] and (re.search(r"(?<![A-Za-z0-9_])63cd048(?![0-9a-fA-F])", by_addr[0x63CCD9B]) is not None))
    check("lock-wait 1 mov rbp rdi",
          "mov" in by_addr[0x63CD048] and "%rbp,%rdi" in by_addr[0x63CD048])
    check("lock-wait 1 call 0x63bf680",
          "call" in by_addr[0x63CD04B] and (re.search(r"(?<![A-Za-z0-9_])63bf680(?![0-9a-fA-F])", by_addr[0x63CD04B]) is not None))
    check("lock-wait 1 set byte 0x68 rbp",
          "movb" in by_addr[0x63CD050] and "$0x1,0x68(%rbp)" in by_addr[0x63CD050])
    check("lock-wait 1 jmp retry 0x63ccda1",
          "jmp" in by_addr[0x63CD054] and (re.search(r"(?<![A-Za-z0-9_])63ccda1(?![0-9a-fA-F])", by_addr[0x63CD054]) is not None))
    check("refcount addq 0x38 rbp",
          "addq" in by_addr[0x63CCDA1] and "$0x1,0x38(%rbp)" in by_addr[0x63CCDA1])
    check("owner cmp 0x30 rbp rbx",
          "cmp" in by_addr[0x63CCDA6] and "0x30(%rbp),%rbx" in by_addr[0x63CCDA6])
    check("owner je 0x63ccdb5",
          "je" in by_addr[0x63CCDAA] and (re.search(r"(?<![A-Za-z0-9_])63ccdb5(?![0-9a-fA-F])", by_addr[0x63CCDAA]) is not None))
    check("owner update addq 0x28 rbp",
          "addq" in by_addr[0x63CCDAC] and "$0x1,0x28(%rbp)" in by_addr[0x63CCDAC])
    check("owner update mov rbx 0x30 rbp",
          "mov" in by_addr[0x63CCDB1] and "%rbx,0x30(%rbp)" in by_addr[0x63CCDB1])
    check("no TLS flag fs:0x330 anywhere",
          not any((re.search(r"(?<![A-Za-z0-9_])%fs:0x330(?![0-9a-fA-F])", l) is not None) for l in lines))

    # Install: 0x63d3aa0 probe, 0x63cba10 allocator, zero-init + node init.
    check("probe lea 0x40 r12 rbp",
          "lea" in by_addr[0x63CCDB5] and "0x40(%r12),%rbp" in by_addr[0x63CCDB5])
    check("probe lea 0x20 rsp rcx",
          "lea" in by_addr[0x63CCDBC] and "0x20(%rsp),%rcx" in by_addr[0x63CCDBC])
    check("probe mov r13 rsi",
          "mov" in by_addr[0x63CCDC1] and "%r13,%rsi" in by_addr[0x63CCDC1])
    check("probe mov rbp rdi",
          "mov" in by_addr[0x63CCDC4] and "%rbp,%rdi" in by_addr[0x63CCDC4])
    check("probe call 0x63d3aa0",
          "call" in by_addr[0x63CCDC7] and (re.search(r"(?<![A-Za-z0-9_])63d3aa0(?![0-9a-fA-F])", by_addr[0x63CCDC7]) is not None))
    check("probe test al",
          "test" in by_addr[0x63CCDCC] and "%al,%al" in by_addr[0x63CCDCC])
    check("probe zero je 0x63cd000",
          "je" in by_addr[0x63CCDCE] and (re.search(r"(?<![A-Za-z0-9_])63cd000(?![0-9a-fA-F])", by_addr[0x63CCDCE]) is not None))
    check("probe unlock call",
          "call" in by_addr[0x63CCDE0] and (re.search(r"(?<![A-Za-z0-9_])63f0b70(?![0-9a-fA-F])", by_addr[0x63CCDE0]) is not None))
    check("alloc lea 0x28 rsp rcx",
          "lea" in by_addr[0x63CCDE5] and "0x28(%rsp),%rcx" in by_addr[0x63CCDE5])
    check("alloc mov r12 rdx",
          "mov" in by_addr[0x63CCDEA] and "%r12,%rdx" in by_addr[0x63CCDEA])
    check("alloc mov r13 rsi",
          "mov" in by_addr[0x63CCDED] and "%r13,%rsi" in by_addr[0x63CCDED])
    check("alloc lea 0x1f rsp r9",
          "lea" in by_addr[0x63CCDF0] and "0x1f(%rsp),%r9" in by_addr[0x63CCDF0])
    check("alloc lea 0x30 rsp r8",
          "lea" in by_addr[0x63CCDF5] and "0x30(%rsp),%r8" in by_addr[0x63CCDF5])
    check("alloc mov rbx rdi",
          "mov" in by_addr[0x63CCDFA] and "%rbx,%rdi" in by_addr[0x63CCDFA])
    check("alloc call 0x63cba10",
          "call" in by_addr[0x63CCDFD] and (re.search(r"(?<![A-Za-z0-9_])63cba10(?![0-9a-fA-F])", by_addr[0x63CCDFD]) is not None))
    check("alloc test al",
          "test" in by_addr[0x63CCE02] and "%al,%al" in by_addr[0x63CCE02])
    check("alloc nonzero jne 0x63cd135",
          "jne" in by_addr[0x63CCE04] and (re.search(r"(?<![A-Za-z0-9_])63cd135(?![0-9a-fA-F])", by_addr[0x63CCE04]) is not None))
    check("install gate cmpb 0x1 rbx",
          "cmpb" in by_addr[0x63CCE0A] and "$0x0,0x1(%rbx)" in by_addr[0x63CCE0A])
    check("install gate jg 0x63cd260",
          "jg" in by_addr[0x63CCE0E] and (re.search(r"(?<![A-Za-z0-9_])63cd260(?![0-9a-fA-F])", by_addr[0x63CCE0E]) is not None))
    check("install mov 0x88 rbx r14",
          "mov" in by_addr[0x63CCE14] and "0x88(%rbx),%r14" in by_addr[0x63CCE14])
    check("install test r14",
          "test" in by_addr[0x63CCE1B] and "%r14,%r14" in by_addr[0x63CCE1B])
    check("install null je 0x63cd1b0",
          "je" in by_addr[0x63CCE1E] and (re.search(r"(?<![A-Za-z0-9_])63cd1b0(?![0-9a-fA-F])", by_addr[0x63CCE1E]) is not None))
    check("install call 0x6352fc0",
          "call" in by_addr[0x63CD1B8] and (re.search(r"(?<![A-Za-z0-9_])6352fc0(?![0-9a-fA-F])", by_addr[0x63CD1B8]) is not None))
    check("install call 0x63edf10",
          "call" in by_addr[0x63CD1F6] and (re.search(r"(?<![A-Za-z0-9_])63edf10(?![0-9a-fA-F])", by_addr[0x63CD1F6]) is not None))

    # Second-handler path (0x63cd260).
    check("second lea 0x65096c0 rdx",
          "lea" in by_addr[0x63CD260] and (re.search(r"(?<![A-Za-z0-9_])65096c0(?![0-9a-fA-F])", by_addr[0x63CD260]) is not None))
    check("second mov rdx deref r14",
          "mov" in by_addr[0x63CD267] and "(%rdx),%r14" in by_addr[0x63CD267])
    check("second test r14",
          "test" in by_addr[0x63CD26A] and "%r14,%r14" in by_addr[0x63CD26A])
    check("second nonzero jne 0x63cce24",
          "jne" in by_addr[0x63CD26D] and (re.search(r"(?<![A-Za-z0-9_])63cce24(?![0-9a-fA-F])", by_addr[0x63CD26D]) is not None))
    check("second lea 0x64da4b0 rdx",
          "lea" in by_addr[0x63CD273] and (re.search(r"(?<![A-Za-z0-9_])64da4b0(?![0-9a-fA-F])", by_addr[0x63CD273]) is not None))
    check("second xor esi",
          "xor" in by_addr[0x63CD27A] and "%esi,%esi" in by_addr[0x63CD27A])
    check("second mov rbx rdi",
          "mov" in by_addr[0x63CD27C] and "%rbx,%rdi" in by_addr[0x63CD27C])
    check("second call 0x634ebb0",
          "call" in by_addr[0x63CD27F] and (re.search(r"(?<![A-Za-z0-9_])634ebb0(?![0-9a-fA-F])", by_addr[0x63CD27F]) is not None))
    check("second mov rax r14",
          "mov" in by_addr[0x63CD284] and "%rax,%r14" in by_addr[0x63CD284])
    check("second jmp 0x63cce24",
          "jmp" in by_addr[0x63CD287] and (re.search(r"(?<![A-Za-z0-9_])63cce24(?![0-9a-fA-F])", by_addr[0x63CD287]) is not None))

    # Size class + walk A (key = 0x6364880 return).
    check("size lea 0x67277c0 rcx",
          "lea" in by_addr[0x63CCE24] and (re.search(r"(?<![A-Za-z0-9_])67277c0(?![0-9a-fA-F])", by_addr[0x63CCE24]) is not None))
    check("size xor r8d",
          "xor" in by_addr[0x63CCE2B] and "%r8d,%r8d" in by_addr[0x63CCE2B])
    check("size mov r14 rsi",
          "mov" in by_addr[0x63CCE2E] and "%r14,%rsi" in by_addr[0x63CCE2E])
    check("size mov rbx rdi",
          "mov" in by_addr[0x63CCE31] and "%rbx,%rdi" in by_addr[0x63CCE31])
    check("size mov c8 edx",
          "mov" in by_addr[0x63CCE34] and "$0xc8,%edx" in by_addr[0x63CCE34])
    check("size movzbl 0x19 rcx",
          "movzbl" in by_addr[0x63CCE39] and "0x19(%rcx),%ecx" in by_addr[0x63CCE39])
    check("resolver call 0x6364880",
          "call" in by_addr[0x63CCE3D] and "6364880" in by_addr[0x63CCE3D])
    check("walk A key mov rax rcx",
          "mov" in by_addr[0x63CCE42] and "%rax,%rcx" in by_addr[0x63CCE42])
    check("walk A key test rax",
          "test" in by_addr[0x63CCE45] and "%rax,%rax" in by_addr[0x63CCE45])
    check("walk A key zero je 0x63cd230",
          "je" in by_addr[0x63CCE48] and (re.search(r"(?<![A-Za-z0-9_])63cd230(?![0-9a-fA-F])", by_addr[0x63CCE48]) is not None))
    check("walk A mov rax r13",
          "mov" in by_addr[0x63CCE4E] and "%rax,%r13" in by_addr[0x63CCE4E])
    check("walk A mov rax r11",
          "mov" in by_addr[0x63CCE51] and "%rax,%r11" in by_addr[0x63CCE51])
    check("walk A table lea 0x1b0 rbx r15",
          "lea" in by_addr[0x63CCE54] and "0x1b0(%rbx),%r15" in by_addr[0x63CCE54])
    check("walk A shr 0x1a r13",
          "shr" in by_addr[0x63CCE5B] and "$0x1a,%r13" in by_addr[0x63CCE5B])
    check("walk A high bits and r11",
          "and" in by_addr[0x63CCE5F] and
          "$0xffffffffc0000000,%r11" in by_addr[0x63CCE5F])
    check("walk A top index and f0",
          "and" in by_addr[0x63CCE66] and "$0xf0,%r13d" in by_addr[0x63CCE66])
    check("walk A top add rbx r13",
          "add" in by_addr[0x63CCE6D] and "%rbx,%r13" in by_addr[0x63CCE6D])
    check("walk A top load 0x1b0 r13 r9",
          "mov" in by_addr[0x63CCE70] and "0x1b0(%r13),%r9" in by_addr[0x63CCE70])
    check("walk A top cmp r9 r11",
          "cmp" in by_addr[0x63CCE77] and "%r9,%r11" in by_addr[0x63CCE77])
    check("walk A top jne scan A1 0x63cd158",
          "jne" in by_addr[0x63CCE7A] and (re.search(r"(?<![A-Za-z0-9_])63cd158(?![0-9a-fA-F])", by_addr[0x63CCE7A]) is not None))
    check("walk A second shr 0x9 rax",
          "shr" in by_addr[0x63CCE80] and "$0x9,%rax" in by_addr[0x63CCE80])
    check("walk A second and 0x1ffff8",
          "and" in by_addr[0x63CCE84] and "$0x1ffff8,%eax" in by_addr[0x63CCE84])
    check("walk A second add 0x1b8 r13",
          "add" in by_addr[0x63CCE89] and "0x1b8(%r13),%rax" in by_addr[0x63CCE89])
    check("walk A head mov rax deref",
          "mov" in by_addr[0x63CCE90] and "(%rax),%rax" in by_addr[0x63CCE90])
    check("extract A lea size table 0x6727a00",
          "lea" in by_addr[0x63CCE93] and (re.search(r"(?<![A-Za-z0-9_])6727a00(?![0-9a-fA-F])", by_addr[0x63CCE93]) is not None))
    check("extract A shr 0x30 rax",
          "shr" in by_addr[0x63CCE9A] and "$0x30,%rax" in by_addr[0x63CCE9A])
    check("extract A size table load r10",
          "mov" in by_addr[0x63CCE9E] and "(%r14,%rax,8),%r10" in by_addr[0x63CCE9E])
    check("walk A second cmp r11 r9",
          "cmp" in by_addr[0x63CCEA2] and "%r11,%r9" in by_addr[0x63CCEA2])
    check("walk A second jne scan A2 0x63cd290",
          "jne" in by_addr[0x63CCEA5] and (re.search(r"(?<![A-Za-z0-9_])63cd290(?![0-9a-fA-F])", by_addr[0x63CCEA5]) is not None))
    check("walk A mov rcx rax",
          "mov" in by_addr[0x63CCEAB] and "%rcx,%rax" in by_addr[0x63CCEAB])
    check("walk A shr 0x9 rax 2",
          "shr" in by_addr[0x63CCEAE] and "$0x9,%rax" in by_addr[0x63CCEAE])
    check("walk A and 0x1ffff8 2",
          "and" in by_addr[0x63CCEB2] and "$0x1ffff8,%eax" in by_addr[0x63CCEB2])
    check("walk A add 0x1b8 r13 2",
          "add" in by_addr[0x63CCEB7] and "0x1b8(%r13),%rax" in by_addr[0x63CCEB7])
    check("walk A mov rax deref r11",
          "mov" in by_addr[0x63CCEBE] and "(%rax),%r11" in by_addr[0x63CCEBE])
    check("extract A lea node table 0x65096c0",
          "lea" in by_addr[0x63CCEC1] and (re.search(r"(?<![A-Za-z0-9_])65096c0(?![0-9a-fA-F])", by_addr[0x63CCEC1]) is not None))
    check("extract A shl 0x10 r11",
          "shl" in by_addr[0x63CCEC8] and "$0x10,%r11" in by_addr[0x63CCEC8])
    check("extract A sar 0x10 r11",
          "sar" in by_addr[0x63CCECC] and "$0x10,%r11" in by_addr[0x63CCECC])
    check("extract A and 80 r11",
          "and" in by_addr[0x63CCED0] and
          "$0xffffffffffffff80,%r11" in by_addr[0x63CCED0])
    check("extract A node load rax",
          "mov" in by_addr[0x63CCED4] and "(%r11),%rax" in by_addr[0x63CCED4])
    check("extract A and fff eax",
          "and" in by_addr[0x63CCED7] and "$0xfff,%eax" in by_addr[0x63CCED7])
    check("extract A node table load r8",
          "mov" in by_addr[0x63CCEDC] and "(%rdi,%rax,8),%r8" in by_addr[0x63CCEDC])
    check("lock add r10 0x38 r8",
          "lock" in by_addr[0x63CCEE0] and "add" in by_addr[0x63CCEE0] and
          "%r10,0x38(%r8)" in by_addr[0x63CCEE0])
    check("zero-init pxor xmm0",
          "pxor" in by_addr[0x63CCEE5] and "%xmm0,%xmm0" in by_addr[0x63CCEE5])
    check("zero-init movdqu 0x8 r12 xmm1",
          "movdqu" in by_addr[0x63CCEE9] and "0x8(%r12),%xmm1" in by_addr[0x63CCEE9])
    check("zero-init movups 0x20 rcx",
          "movups" in by_addr[0x63CCEF5] and "%xmm0,0x20(%rcx)" in by_addr[0x63CCEF5])
    check("zero-init movups 0x50 rcx",
          "movups" in by_addr[0x63CCF01] and "%xmm0,0x50(%rcx)" in by_addr[0x63CCF01])
    check("zero-init movups xmm1 0x8 rcx",
          "movups" in by_addr[0x63CCF09] and "%xmm1,0x8(%rcx)" in by_addr[0x63CCF09])
    check("node init save rcx 0x20 rsp",
          "mov" in by_addr[0x63CCF12] and "%rcx,0x20(%rsp)" in by_addr[0x63CCF12])
    check("node init mov r12 deref rcx",
          "mov" in by_addr[0x63CCF1F] and "%r12,(%rcx)" in by_addr[0x63CCF1F])
    check("node init movq 0 0x18 rcx",
          "movq" in by_addr[0x63CCF22] and "$0x0,0x18(%rcx)" in by_addr[0x63CCF22])
    check("node init mov r10 0x60 rcx",
          "mov" in by_addr[0x63CCF2A] and "%r10,0x60(%rcx)" in by_addr[0x63CCF2A])
    check("node init mov r9 0x68 rcx",
          "mov" in by_addr[0x63CCF33] and "%r9,0x68(%rcx)" in by_addr[0x63CCF33])
    check("node init movb 1 0x80 rcx",
          "movb" in by_addr[0x63CCF37] and "$0x1,0x80(%rcx)" in by_addr[0x63CCF37])
    check("node init movl 0 0x84 rcx",
          "movl" in by_addr[0x63CCF3E] and "$0x0,0x84(%rcx)" in by_addr[0x63CCF3E])
    check("node trylock call",
          "call" in by_addr[0x63CCF48] and (re.search(r"(?<![A-Za-z0-9_])63f17b0(?![0-9a-fA-F])", by_addr[0x63CCF48]) is not None))
    check("node trylock fail jne 0x63cd140",
          "jne" in by_addr[0x63CCF4F] and (re.search(r"(?<![A-Za-z0-9_])63cd140(?![0-9a-fA-F])", by_addr[0x63CCF4F]) is not None))
    check("lock-wait 2 mov r13 rdi",
          "mov" in by_addr[0x63CD140] and "%r13,%rdi" in by_addr[0x63CD140])
    check("lock-wait 2 call 0x63bf680",
          "call" in by_addr[0x63CD143] and (re.search(r"(?<![A-Za-z0-9_])63bf680(?![0-9a-fA-F])", by_addr[0x63CD143]) is not None))
    check("lock-wait 2 set byte 0x68 r13",
          "movb" in by_addr[0x63CD148] and "$0x1,0x68(%r13)" in by_addr[0x63CD148])
    check("lock-wait 2 jmp retry 0x63ccf55",
          "jmp" in by_addr[0x63CD14D] and (re.search(r"(?<![A-Za-z0-9_])63ccf55(?![0-9a-fA-F])", by_addr[0x63CD14D]) is not None))
    check("node refcount addq 0x38 r13",
          "addq" in by_addr[0x63CCF55] and "$0x1,0x38(%r13)" in by_addr[0x63CCF55])
    check("node owner cmp 0x30 r13 rbx",
          "cmp" in by_addr[0x63CCF5A] and "0x30(%r13),%rbx" in by_addr[0x63CCF5A])
    check("node owner update addq 0x28 r13",
          "addq" in by_addr[0x63CCF60] and "$0x1,0x28(%r13)" in by_addr[0x63CCF60])
    check("node restore rcx 0x20 rsp",
          "mov" in by_addr[0x63CCF69] and "0x20(%rsp),%rcx" in by_addr[0x63CCF69])
    check("node restore rdx 0x28 rsp",
          "mov" in by_addr[0x63CCF6E] and "0x28(%rsp),%rdx" in by_addr[0x63CCF6E])
    check("node call 0x63d39a0",
          "call" in by_addr[0x63CCF79] and (re.search(r"(?<![A-Za-z0-9_])63d39a0(?![0-9a-fA-F])", by_addr[0x63CCF79]) is not None))
    check("node mov r12 deref rdi",
          "mov" in by_addr[0x63CCF7E] and "(%r12),%rdi" in by_addr[0x63CCF7E])
    check("node mov eax ebp",
          "mov" in by_addr[0x63CCF82] and "%eax,%ebp" in by_addr[0x63CCF82])
    check("node unlock call",
          "call" in by_addr[0x63CCF8C] and (re.search(r"(?<![A-Za-z0-9_])63f0b70(?![0-9a-fA-F])", by_addr[0x63CCF8C]) is not None))
    check("node test bpl",
          "test" in by_addr[0x63CCF91] and "%bpl,%bpl" in by_addr[0x63CCF91])
    check("node nonzero jne walk B 0x63cd060",
          "jne" in by_addr[0x63CCF94] and (re.search(r"(?<![A-Za-z0-9_])63cd060(?![0-9a-fA-F])", by_addr[0x63CCF94]) is not None))
    check("second node mov r12 r15 deref",
          "mov" in by_addr[0x63CCF9F] and "(%r12),%r15" in by_addr[0x63CCF9F])
    check("second node trylock call",
          "call" in by_addr[0x63CCFA7] and (re.search(r"(?<![A-Za-z0-9_])63f17b0(?![0-9a-fA-F])", by_addr[0x63CCFA7]) is not None))
    check("second node trylock fail jne 0x63cd218",
          "jne" in by_addr[0x63CCFAE] and (re.search(r"(?<![A-Za-z0-9_])63cd218(?![0-9a-fA-F])", by_addr[0x63CCFAE]) is not None))
    check("lock-wait 3 mov r15 rdi",
          "mov" in by_addr[0x63CD218] and "%r15,%rdi" in by_addr[0x63CD218])
    check("lock-wait 3 call 0x63bf680",
          "call" in by_addr[0x63CD21B] and (re.search(r"(?<![A-Za-z0-9_])63bf680(?![0-9a-fA-F])", by_addr[0x63CD21B]) is not None))
    check("lock-wait 3 jmp retry 0x63ccfb4",
          "jmp" in by_addr[0x63CD225] and (re.search(r"(?<![A-Za-z0-9_])63ccfb4(?![0-9a-fA-F])", by_addr[0x63CD225]) is not None))
    check("second node mov 0x20 rsp rsi",
          "mov" in by_addr[0x63CCFC8] and "0x20(%rsp),%rsi" in by_addr[0x63CCFC8])
    check("second node movl 1 0x84 rsi",
          "movl" in by_addr[0x63CCFD2] and "$0x1,0x84(%rsi)" in by_addr[0x63CCFD2])
    check("second node call 0x63c66d0",
          "call" in by_addr[0x63CCFDC] and (re.search(r"(?<![A-Za-z0-9_])63c66d0(?![0-9a-fA-F])", by_addr[0x63CCFDC]) is not None))
    check("second node unlock call",
          "call" in by_addr[0x63CCFF3] and (re.search(r"(?<![A-Za-z0-9_])63f0b70(?![0-9a-fA-F])", by_addr[0x63CCFF3]) is not None))
    check("second node jmp epilogue 0x63cd01d",
          "jmp" in by_addr[0x63CCFF8] and (re.search(r"(?<![A-Za-z0-9_])63cd01d(?![0-9a-fA-F])", by_addr[0x63CCFF8]) is not None))

    # Walk B (key = saved node pointer in 0x20(%rsp)).
    check("walk B cmpb 0x1f rsp",
          "cmpb" in by_addr[0x63CD060] and "$0x0,0x1f(%rsp)" in by_addr[0x63CD060])
    check("walk B jne 0x63cd200",
          "jne" in by_addr[0x63CD065] and (re.search(r"(?<![A-Za-z0-9_])63cd200(?![0-9a-fA-F])", by_addr[0x63CD065]) is not None))
    check("walk B call 0x63c9500",
          "call" in by_addr[0x63CD20B] and (re.search(r"(?<![A-Za-z0-9_])63c9500(?![0-9a-fA-F])", by_addr[0x63CD20B]) is not None))
    check("walk B jmp 0x63cd06b",
          "jmp" in by_addr[0x63CD210] and (re.search(r"(?<![A-Za-z0-9_])63cd06b(?![0-9a-fA-F])", by_addr[0x63CD210]) is not None))
    check("walk B key mov 0x20 rsp r13",
          "mov" in by_addr[0x63CD06B] and "0x20(%rsp),%r13" in by_addr[0x63CD06B])
    check("walk B mov r13 rbp",
          "mov" in by_addr[0x63CD070] and "%r13,%rbp" in by_addr[0x63CD070])
    check("walk B mov r13 r10",
          "mov" in by_addr[0x63CD073] and "%r13,%r10" in by_addr[0x63CD073])
    check("walk B shr 0x1a rbp",
          "shr" in by_addr[0x63CD076] and "$0x1a,%rbp" in by_addr[0x63CD076])
    check("walk B high bits and r10",
          "and" in by_addr[0x63CD07A] and
          "$0xffffffffc0000000,%r10" in by_addr[0x63CD07A])
    check("walk B top index and f0",
          "and" in by_addr[0x63CD081] and "$0xf0,%ebp" in by_addr[0x63CD081])
    check("walk B top add rbx rbp",
          "add" in by_addr[0x63CD087] and "%rbx,%rbp" in by_addr[0x63CD087])
    check("walk B top load 0x1b0 rbp r11",
          "mov" in by_addr[0x63CD08A] and "0x1b0(%rbp),%r11" in by_addr[0x63CD08A])
    check("walk B top cmp r11 r10",
          "cmp" in by_addr[0x63CD091] and "%r11,%r10" in by_addr[0x63CD091])
    check("walk B top jne scan B1 0x63cd3c4",
          "jne" in by_addr[0x63CD094] and (re.search(r"(?<![A-Za-z0-9_])63cd3c4(?![0-9a-fA-F])", by_addr[0x63CD094]) is not None))
    check("walk B second shr 0x9 rax",
          "shr" in by_addr[0x63CD09D] and "$0x9,%rax" in by_addr[0x63CD09D])
    check("walk B second and 0x1ffff8",
          "and" in by_addr[0x63CD0A1] and "$0x1ffff8,%eax" in by_addr[0x63CD0A1])
    check("walk B second add 0x1b8 rbp",
          "add" in by_addr[0x63CD0A6] and "0x1b8(%rbp),%rax" in by_addr[0x63CD0A6])
    check("walk B mov rax deref",
          "mov" in by_addr[0x63CD0AD] and "(%rax),%rax" in by_addr[0x63CD0AD])
    check("extract B shr 0x30 rax",
          "shr" in by_addr[0x63CD0B0] and "$0x30,%rax" in by_addr[0x63CD0B0])
    check("extract B size table load r14",
          "mov" in by_addr[0x63CD0B4] and "(%r14,%rax,8),%r14" in by_addr[0x63CD0B4])
    check("walk B second cmp r10 r11",
          "cmp" in by_addr[0x63CD0B8] and "%r10,%r11" in by_addr[0x63CD0B8])
    check("walk B second jne scan B2 0x63cd378",
          "jne" in by_addr[0x63CD0BB] and (re.search(r"(?<![A-Za-z0-9_])63cd378(?![0-9a-fA-F])", by_addr[0x63CD0BB]) is not None))
    check("walk B resolve shr 0x9 rax",
          "shr" in by_addr[0x63CD0C4] and "$0x9,%rax" in by_addr[0x63CD0C4])
    check("walk B resolve mov rax deref r12",
          "mov" in by_addr[0x63CD0D4] and "(%rax),%r12" in by_addr[0x63CD0D4])
    check("extract B lea node table 0x65096c0",
          "lea" in by_addr[0x63CD0D7] and (re.search(r"(?<![A-Za-z0-9_])65096c0(?![0-9a-fA-F])", by_addr[0x63CD0D7]) is not None))
    check("extract B shl 0x10 r12",
          "shl" in by_addr[0x63CD0DE] and "$0x10,%r12" in by_addr[0x63CD0DE])
    check("extract B sar 0x10 r12",
          "sar" in by_addr[0x63CD0E2] and "$0x10,%r12" in by_addr[0x63CD0E2])
    check("extract B and 80 r12",
          "and" in by_addr[0x63CD0E6] and
          "$0xffffffffffffff80,%r12" in by_addr[0x63CD0E6])
    check("extract B node load rax",
          "mov" in by_addr[0x63CD0EA] and "(%r12),%rax" in by_addr[0x63CD0EA])
    check("extract B and fff eax",
          "and" in by_addr[0x63CD0EE] and "$0xfff,%eax" in by_addr[0x63CD0EE])
    check("extract B node table load rsi",
          "mov" in by_addr[0x63CD0F3] and "(%rcx,%rax,8),%rsi" in by_addr[0x63CD0F3])
    check("lock sub r14 0x38 rsi",
          "lock" in by_addr[0x63CD0F7] and "sub" in by_addr[0x63CD0F7] and
          "%r14,0x38(%rsi)" in by_addr[0x63CD0F7])
    check("walk B mov 0x1b0 rbp r14",
          "mov" in by_addr[0x63CD0FC] and "0x1b0(%rbp),%r14" in by_addr[0x63CD0FC])
    check("walk B cmp r14 r10",
          "cmp" in by_addr[0x63CD103] and "%r14,%r10" in by_addr[0x63CD103])
    check("walk B jne scan B3 0x63cd32c",
          "jne" in by_addr[0x63CD106] and (re.search(r"(?<![A-Za-z0-9_])63cd32c(?![0-9a-fA-F])", by_addr[0x63CD106]) is not None))
    check("walk B leaf mov rax deref",
          "mov" in by_addr[0x63CD11F] and "(%rax),%rax" in by_addr[0x63CD11F])
    check("walk B leaf test 1 al",
          "test" in by_addr[0x63CD122] and "$0x1,%al" in by_addr[0x63CD122])
    check("walk B leaf je 0x63cd2dd",
          "je" in by_addr[0x63CD124] and (re.search(r"(?<![A-Za-z0-9_])63cd2dd(?![0-9a-fA-F])", by_addr[0x63CD124]) is not None))
    check("walk B leaf call 0x63637f0",
          "call" in by_addr[0x63CD130] and (re.search(r"(?<![A-Za-z0-9_])63637f0(?![0-9a-fA-F])", by_addr[0x63CD130]) is not None))
    check("walk B leaf xor eax",
          "xor" in by_addr[0x63CD135] and "%eax,%eax" in by_addr[0x63CD135])
    check("walk B leaf jmp 0x63cd022",
          "jmp" in by_addr[0x63CD137] and (re.search(r"(?<![A-Za-z0-9_])63cd022(?![0-9a-fA-F])", by_addr[0x63CD137]) is not None))
    check("walk B leaf shr 0x30 rax",
          "shr" in by_addr[0x63CD2DD] and "$0x30,%rax" in by_addr[0x63CD2DD])
    check("walk B leaf cmp 0x23 rax",
          "cmp" in by_addr[0x63CD2E1] and "$0x23,%rax" in by_addr[0x63CD2E1])
    check("walk B leaf jbe 0x63cd4e8",
          "jbe" in by_addr[0x63CD2E5] and (re.search(r"(?<![A-Za-z0-9_])63cd4e8(?![0-9a-fA-F])", by_addr[0x63CD2E5]) is not None))
    check("walk B leaf jne scan B4 0x63cd62f",
          "jne" in by_addr[0x63CD2F5] and (re.search(r"(?<![A-Za-z0-9_])63cd62f(?![0-9a-fA-F])", by_addr[0x63CD2F5]) is not None))
    check("walk B leaf shl 0x10 rsi",
          "shl" in by_addr[0x63CD314] and "$0x10,%rsi" in by_addr[0x63CD314])
    check("walk B leaf sar 0x10 rsi",
          "sar" in by_addr[0x63CD318] and "$0x10,%rsi" in by_addr[0x63CD318])
    check("walk B leaf call 0x63bd6c0",
          "call" in by_addr[0x63CD320] and (re.search(r"(?<![A-Za-z0-9_])63bd6c0(?![0-9a-fA-F])", by_addr[0x63CD320]) is not None))
    check("walk B leaf xor eax 2",
          "xor" in by_addr[0x63CD325] and "%eax,%eax" in by_addr[0x63CD325])
    check("walk B leaf call 0x6363260",
          "call" in by_addr[0x63CD4F5] and "6363260" in by_addr[0x63CD4F5])
    check("walk B leaf xor eax 3",
          "xor" in by_addr[0x63CD4FA] and "%eax,%eax" in by_addr[0x63CD4FA])

    # Scans: six 8-slot MTF scans, 24 slot compares, 8 reversed.
    slot_cmps = {
        0x63CD158: "0x2b0(%rbx),%r11", 0x63CD48B: "%r11,0x2c0(%rbx)",
        0x63CD686: "0x2d0(%rbx),%r11", 0x63CD698: "0x2e0(%rbx),%r11",
        0x63CD6AA: "0x2f0(%rbx),%r11", 0x63CD6BC: "0x300(%rbx),%r11",
        0x63CD6CE: "0x310(%rbx),%r11", 0x63CD6DB: "0x320(%rbx),%r11",
        0x63CD290: "%r11,0x2b0(%rbx)", 0x63CD429: "0x2c0(%rbx),%r11",
        0x63CD72C: "0x2d0(%rbx),%r11", 0x63CD73E: "0x2e0(%rbx),%r11",
        0x63CD750: "%r11,0x2f0(%rbx)", 0x63CD762: "%r11,0x300(%rbx)",
        0x63CD774: "%r11,0x310(%rbx)", 0x63CD781: "%r11,0x320(%rbx)",
        0x63CD3C4: "0x2b0(%rbx),%r10", 0x63CD5D7: "0x2b0(%rbx,%rsi,1),%r10",
        0x63CD378: "%r10,0x2b0(%rbx)", 0x63CD573: "%r10,0x2b0(%rbx,%rsi,1)",
        0x63CD32C: "0x2b0(%rbx),%r10", 0x63CD50E: "0x2b0(%rbx,%r11,1),%r10",
        0x63CD62F: "0x2b0(%rbx),%r10", 0x63CD885: "0x2b0(%rbx,%rsi,1),%r10",
    }
    for a, ops in slot_cmps.items():
        check("slot compare at %s" % hex(a),
              "cmp" in by_addr[a] and ops in by_addr[a], by_addr[a])
    rev = [a for a, ops in slot_cmps.items()
           if re.match(r"%r1[01],", ops)]
    check("reversed-operand slot compares exactly 8",
          sorted(rev) == [0x63CD290, 0x63CD378, 0x63CD48B, 0x63CD573,
                          0x63CD750, 0x63CD762, 0x63CD774, 0x63CD781],
          str([hex(a) for a in sorted(rev)]))
    check("scan A1 slot-0 jne 0x63cd486",
          "jne" in by_addr[0x63CD15F] and (re.search(r"(?<![A-Za-z0-9_])63cd486(?![0-9a-fA-F])", by_addr[0x63CD15F]) is not None))
    check("scan A1 slot-7 jne miss 1 0x63cd6ee",
          "jne" in by_addr[0x63CD6E2] and (re.search(r"(?<![A-Za-z0-9_])63cd6ee(?![0-9a-fA-F])", by_addr[0x63CD6E2]) is not None))
    check("scan A1 slot-7 hit mov 7 esi",
          "mov" in by_addr[0x63CD6E4] and "$0x7,%esi" in by_addr[0x63CD6E4])
    check("scan A2 slot-0 jne 0x63cd424",
          "jne" in by_addr[0x63CD297] and (re.search(r"(?<![A-Za-z0-9_])63cd424(?![0-9a-fA-F])", by_addr[0x63CD297]) is not None))
    check("scan A2 slot-7 jne miss 2 0x63cd794",
          "jne" in by_addr[0x63CD788] and (re.search(r"(?<![A-Za-z0-9_])63cd794(?![0-9a-fA-F])", by_addr[0x63CD788]) is not None))
    check("scan B1 slot-0 jne 0x63cd5cb",
          "jne" in by_addr[0x63CD3CB] and (re.search(r"(?<![A-Za-z0-9_])63cd5cb(?![0-9a-fA-F])", by_addr[0x63CD3CB]) is not None))
    check("scan B1 loop jne 0x63cd7c6",
          "jne" in by_addr[0x63CD5DF] and (re.search(r"(?<![A-Za-z0-9_])63cd7c6(?![0-9a-fA-F])", by_addr[0x63CD5DF]) is not None))
    check("scan B1 loop add 1 rcx",
          "add" in by_addr[0x63CD7C6] and "$0x1,%rcx" in by_addr[0x63CD7C6])
    check("scan B1 loop cmp 8 rcx",
          "cmp" in by_addr[0x63CD7CA] and "$0x8,%rcx" in by_addr[0x63CD7CA])
    check("scan B1 loop jne 0x63cd5d0",
          "jne" in by_addr[0x63CD7CE] and (re.search(r"(?<![A-Za-z0-9_])63cd5d0(?![0-9a-fA-F])", by_addr[0x63CD7CE]) is not None))
    check("scan B2 slot-0 jne 0x63cd567",
          "jne" in by_addr[0x63CD37F] and (re.search(r"(?<![A-Za-z0-9_])63cd567(?![0-9a-fA-F])", by_addr[0x63CD37F]) is not None))
    check("scan B2 loop jne 0x63cd806",
          "jne" in by_addr[0x63CD57B] and (re.search(r"(?<![A-Za-z0-9_])63cd806(?![0-9a-fA-F])", by_addr[0x63CD57B]) is not None))
    check("scan B2 loop add 1 rcx",
          "add" in by_addr[0x63CD806] and "$0x1,%rcx" in by_addr[0x63CD806])
    check("scan B3 slot-0 jne 0x63cd501",
          "jne" in by_addr[0x63CD333] and (re.search(r"(?<![A-Za-z0-9_])63cd501(?![0-9a-fA-F])", by_addr[0x63CD333]) is not None))
    check("scan B3 loop jne 0x63cd83f",
          "jne" in by_addr[0x63CD516] and (re.search(r"(?<![A-Za-z0-9_])63cd83f(?![0-9a-fA-F])", by_addr[0x63CD516]) is not None))
    check("scan B3 loop add 1 r8",
          "add" in by_addr[0x63CD83F] and "$0x1,%r8" in by_addr[0x63CD83F])
    check("scan B4 slot-0 jne 0x63cd878",
          "jne" in by_addr[0x63CD636] and (re.search(r"(?<![A-Za-z0-9_])63cd878(?![0-9a-fA-F])", by_addr[0x63CD636]) is not None))
    check("scan B4 loop jne 0x63cd8da",
          "jne" in by_addr[0x63CD88D] and (re.search(r"(?<![A-Za-z0-9_])63cd8da(?![0-9a-fA-F])", by_addr[0x63CD88D]) is not None))
    check("scan B4 loop add 1 r8",
          "add" in by_addr[0x63CD8DA] and "$0x1,%r8" in by_addr[0x63CD8DA])

    # Lu-miss sites: argument setup (six blocks).
    miss_blocks = [
        (0x63CD6EE, 0x63CD6F5, 0x63CD6F8, 0x63CD6FB, 0x63CD6FE, None,
         0x63CD70D, 0x63CD722, 0x63CCE90),
        (0x63CD794, 0x63CD79B, 0x63CD79E, 0x63CD7A1, 0x63CD7A4, None,
         0x63CD7B3, 0x63CD7C1, 0x63CCEBE),
        (0x63CD7D4, 0x63CD7DB, 0x63CD7E1, 0x63CD7EA, 0x63CD7E4, 0x63CD7DE,
         0x63CD7F1, 0x63CD801, 0x63CD0AD),
        (0x63CD814, 0x63CD81B, 0x63CD821, 0x63CD82A, 0x63CD824, 0x63CD81E,
         0x63CD831, 0x63CD83A, 0x63CD0D4),
        (0x63CD84D, 0x63CD854, 0x63CD85A, 0x63CD863, 0x63CD85D, 0x63CD857,
         0x63CD86A, 0x63CD873, 0x63CD11F),
        (0x63CD8E4, 0x63CD8EB, 0x63CD8F1, 0x63CD8FA, 0x63CD8F4, 0x63CD8EE,
         0x63CD8FD, 0x63CD902, 0x63CD30E),
    ]
    for n, (blk, r9a, rdxa, rdia, r8a, rcxa, site, jmpa, rejoin) in             enumerate(miss_blocks, 1):
        check("miss %d lea 0x6511a00 rsi" % n,
              "lea" in by_addr[blk] and (re.search(r"(?<![A-Za-z0-9_])6511a00(?![0-9a-fA-F])", by_addr[blk]) is not None))
        check("miss %d xor r9d" % n,
              "xor" in by_addr[r9a] and "%r9d,%r9d" in by_addr[r9a])
        check("miss %d mov r15 rdx" % n,
              "mov" in by_addr[rdxa] and "%r15,%rdx" in by_addr[rdxa])
        check("miss %d mov rbx rdi" % n,
              "mov" in by_addr[rdia] and "%rbx,%rdi" in by_addr[rdia])
        check("miss %d mov 1 r8d" % n,
              "mov" in by_addr[r8a] and "$0x1,%r8d" in by_addr[r8a])
        if rcxa is not None:
            check("miss %d mov r13 rcx" % n,
                  "mov" in by_addr[rcxa] and "%r13,%rcx" in by_addr[rcxa])
        check("miss %d call 0x63d9700" % n,
              "call" in by_addr[site] and (re.search(r"(?<![A-Za-z0-9_])63d9700(?![0-9a-fA-F])", by_addr[site]) is not None))
        check("miss %d rejoin jmp %s" % (n, hex(rejoin)),
              "jmp" in by_addr[jmpa] and hex(rejoin)[2:] in by_addr[jmpa])
    check("miss 1 save r11 0x8 rsp",
          "mov" in by_addr[0x63CD704] and "%r11,0x8(%rsp)" in by_addr[0x63CD704])
    check("miss 1 save rax rsp",
          "mov" in by_addr[0x63CD709] and "%rax,(%rsp)" in by_addr[0x63CD709])
    check("miss 1 restore r11 0x8 rsp",
          "mov" in by_addr[0x63CD719] and "0x8(%rsp),%r11" in by_addr[0x63CD719])
    check("miss 1 restore rcx rsp",
          "mov" in by_addr[0x63CD71E] and "(%rsp),%rcx" in by_addr[0x63CD71E])
    check("miss 2 save r10 0x8 rsp",
          "mov" in by_addr[0x63CD7AA] and "%r10,0x8(%rsp)" in by_addr[0x63CD7AA])
    check("miss 2 save rcx rsp",
          "mov" in by_addr[0x63CD7AF] and "%rcx,(%rsp)" in by_addr[0x63CD7AF])
    check("miss 2 restore r10 0x8 rsp",
          "mov" in by_addr[0x63CD7B8] and "0x8(%rsp),%r10" in by_addr[0x63CD7B8])
    check("miss 2 restore rcx rsp",
          "mov" in by_addr[0x63CD7BD] and "(%rsp),%rcx" in by_addr[0x63CD7BD])
    check("miss 3 save r10 rsp",
          "mov" in by_addr[0x63CD7ED] and "%r10,(%rsp)" in by_addr[0x63CD7ED])
    check("miss 3 restore r11 0x1b0 rbp",
          "mov" in by_addr[0x63CD7F6] and "0x1b0(%rbp),%r11" in by_addr[0x63CD7F6])
    check("miss 3 restore r10 rsp",
          "mov" in by_addr[0x63CD7FD] and "(%rsp),%r10" in by_addr[0x63CD7FD])

    # Epilogue + alternate exits.
    check("alt exit mov 0x20 rsp rbx",
          "mov" in by_addr[0x63CD000] and "0x20(%rsp),%rbx" in by_addr[0x63CD000])
    check("alt exit movb 1 0x80 rbx",
          "movb" in by_addr[0x63CD009] and "$0x1,0x80(%rbx)" in by_addr[0x63CD009])
    check("alt exit unlock call",
          "call" in by_addr[0x63CD018] and (re.search(r"(?<![A-Za-z0-9_])63f0b70(?![0-9a-fA-F])", by_addr[0x63CD018]) is not None))
    check("epilogue mov 0x20 rsp rax",
          "mov" in by_addr[0x63CD01D] and "0x20(%rsp),%rax" in by_addr[0x63CD01D])
    check("epilogue mov 0x38 rsp rdx",
          "mov" in by_addr[0x63CD022] and "0x38(%rsp),%rdx" in by_addr[0x63CD022])
    check("epilogue canary sub fs:0x28 rdx",
          "sub" in by_addr[0x63CD027] and "%fs:0x28,%rdx" in by_addr[0x63CD027])
    check("epilogue canary jne 0x63cd67c",
          "jne" in by_addr[0x63CD030] and (re.search(r"(?<![A-Za-z0-9_])63cd67c(?![0-9a-fA-F])", by_addr[0x63CD030]) is not None))
    check("epilogue add 0x48 rsp",
          "add" in by_addr[0x63CD036] and "$0x48,%rsp" in by_addr[0x63CD036])
    check("epilogue pop rbx",
          "pop" in by_addr[0x63CD03A] and "%rbx" in by_addr[0x63CD03A])
    check("epilogue pop r15",
          "pop" in by_addr[0x63CD042] and "%r15" in by_addr[0x63CD042])
    check("canary fail call stack_chk_fail",
          "call" in by_addr[0x63CD67C] and (re.search(r"(?<![A-Za-z0-9_])63f0d70(?![0-9a-fA-F])", by_addr[0x63CD67C]) is not None))
    check("zero node movq 0 0x20 rsp",
          "movq" in by_addr[0x63CD230] and "$0x0,0x20(%rsp)" in by_addr[0x63CD230])
    check("zero node cmpb 0x1f rsp",
          "cmpb" in by_addr[0x63CD239] and "$0x0,0x1f(%rsp)" in by_addr[0x63CD239])
    check("zero node je 0x63cd135",
          "je" in by_addr[0x63CD23E] and (re.search(r"(?<![A-Za-z0-9_])63cd135(?![0-9a-fA-F])", by_addr[0x63CD23E]) is not None))
    check("zero node call 0x63c9500",
          "call" in by_addr[0x63CD24F] and (re.search(r"(?<![A-Za-z0-9_])63c9500(?![0-9a-fA-F])", by_addr[0x63CD24F]) is not None))
    check("zero node xor eax",
          "xor" in by_addr[0x63CD254] and "%eax,%eax" in by_addr[0x63CD254])

    # CFG: successors (jump targets inside window + fall-through; calls
    # fall through except noreturn PLT calls; ret is terminal).
    def jump_target(line):
        m = re.search(r"\s([0-9a-f]{6,})\s*<", line)
        return int(m.group(1), 16) if m else None

    def call_target(line):
        m = re.search(r"	call\s+([0-9a-f]+)", line)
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

    for _s in [0x63CD70D, 0x63CD7B3, 0x63CD7F1, 0x63CD831, 0x63CD86A,
               0x63CD8FD]:
        check("entry reaches lu-miss site %s" % hex(_s), reaches(START, _s))
    check("entry reaches ret", reaches(START, 0x63CD044))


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

    SITES = [0x63CD70D, 0x63CD7B3, 0x63CD7F1, 0x63CD831, 0x63CD86A, 0x63CD8FD]
    rcx_in = reaching_defs("rcx")
    check("miss 1 rcx only def is mov rax rcx 0x63cce42",
          rcx_in[0x63CD70D] == {0x63CCE42}, str(rcx_in[0x63CD70D]))
    check("miss 2 rcx defs are 0x63cce42 and restore 0x63cd71e",
          rcx_in[0x63CD7B3] == {0x63CCE42, 0x63CD71E},
          str(rcx_in[0x63CD7B3]))
    check("miss 3 rcx only def is mov r13 rcx 0x63cd7de",
          rcx_in[0x63CD7F1] == {0x63CD7DE}, str(rcx_in[0x63CD7F1]))
    check("miss 4 rcx only def is mov r13 rcx 0x63cd81e",
          rcx_in[0x63CD831] == {0x63CD81E}, str(rcx_in[0x63CD831]))
    check("miss 5 rcx only def is mov r13 rcx 0x63cd857",
          rcx_in[0x63CD86A] == {0x63CD857}, str(rcx_in[0x63CD86A]))
    check("miss 6 rcx only def is mov r13 rcx 0x63cd8ee",
          rcx_in[0x63CD8FD] == {0x63CD8EE}, str(rcx_in[0x63CD8FD]))
    r13_in = reaching_defs("r13")
    for s in SITES[2:]:
        check("r13 at %s only def is walk-B key 0x63cd06b" % hex(s),
              r13_in[s] == {0x63CD06B}, str(r13_in[s]))
    r15_in = reaching_defs("r15")
    for s in SITES:
        check("r15 at %s only def is lea 0x1b0 rbx 0x63cce54" % hex(s),
              r15_in[s] == {0x63CCE54}, str(r15_in[s]))
    rbx_in = reaching_defs("rbx")
    for s in SITES:
        check("rbx at %s only def is entry mov rdi rbx 0x63ccd71" % hex(s),
              rbx_in[s] == {0x63CCD71}, str(rbx_in[s]))
    rdx_in = reaching_defs("rdx")
    rdx_expect = {0x63CD70D: 0x63CD6F8, 0x63CD7B3: 0x63CD79E,
                  0x63CD7F1: 0x63CD7E1, 0x63CD831: 0x63CD821,
                  0x63CD86A: 0x63CD85A, 0x63CD8FD: 0x63CD8F1}
    for s in SITES:
        check("rdx at %s only def is mov r15 rdx %s" % (hex(s), hex(rdx_expect[s])),
              rdx_in[s] == {rdx_expect[s]}, str(rdx_in[s]))
    rdi_in = reaching_defs("rdi")
    rdi_expect = {0x63CD70D: 0x63CD6FB, 0x63CD7B3: 0x63CD7A1,
                  0x63CD7F1: 0x63CD7EA, 0x63CD831: 0x63CD82A,
                  0x63CD86A: 0x63CD863, 0x63CD8FD: 0x63CD8FA}
    for s in SITES:
        check("rdi at %s only def is mov rbx rdi %s" % (hex(s), hex(rdi_expect[s])),
              rdi_in[s] == {rdi_expect[s]}, str(rdi_in[s]))
    rsi_in = reaching_defs("rsi")
    rsi_expect = {0x63CD70D: 0x63CD6EE, 0x63CD7B3: 0x63CD794,
                  0x63CD7F1: 0x63CD7D4, 0x63CD831: 0x63CD814,
                  0x63CD86A: 0x63CD84D, 0x63CD8FD: 0x63CD8E4}
    for s in SITES:
        check("rsi at %s only def is lea 0x6511a00 %s" % (hex(s), hex(rsi_expect[s])),
              rsi_in[s] == {rsi_expect[s]}, str(rsi_in[s]))
    r8_in = reaching_defs("r8")
    r8_expect = {0x63CD70D: 0x63CD6FE, 0x63CD7B3: 0x63CD7A4,
                 0x63CD7F1: 0x63CD7E4, 0x63CD831: 0x63CD824,
                 0x63CD86A: 0x63CD85D, 0x63CD8FD: 0x63CD8F4}
    for s in SITES:
        check("r8 at %s only def is mov 1 r8d %s" % (hex(s), hex(r8_expect[s])),
              r8_in[s] == {r8_expect[s]}, str(r8_in[s]))
    r9_in = reaching_defs("r9")
    r9_expect = {0x63CD70D: 0x63CD6F5, 0x63CD7B3: 0x63CD79B,
                 0x63CD7F1: 0x63CD7DB, 0x63CD831: 0x63CD81B,
                 0x63CD86A: 0x63CD854, 0x63CD8FD: 0x63CD8EB}
    for s in SITES:
        check("r9 at %s only def is xor r9d %s" % (hex(s), hex(r9_expect[s])),
              r9_in[s] == {r9_expect[s]}, str(r9_in[s]))
    rax_in = reaching_defs("rax")
    check("exit rax path-dependent (5 defs reach ret)",
          rax_in[0x63CD044] == {0x63CD01D, 0x63CD135, 0x63CD254, 0x63CD325,
                                0x63CD4FA},
          str(rax_in[0x63CD044]))
    check("records lu-miss sites match census",
          [s.get("site") for s in rec.get("lu_miss_sites", [])] ==
          ["0x63cd70d", "0x63cd7b3", "0x63cd7f1", "0x63cd831", "0x63cd86a",
           "0x63cd8fd"])
    check("records second-handler sites match census",
          [s.get("site") for s in rec.get("second_handler_sites", [])] ==
          ["0x63cd27f"])

    # Sections (own ELF parse): .bss exact end; referenced addresses.
    secmap = sections(node)
    bss = secmap[".bss"]
    check("bss section 0x64ffe40..0x6728924",
          bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924, str(bss))
    for va in [0x65096C0, 0x6511A00, 0x67277C0, 0x6727A00]:
        check("address %s inside .bss" % hex(va),
              bss[3] <= va < bss[3] + bss[5])
    check("address 0x64da4b0 inside .data.rel.ro",
          secmap[".data.rel.ro"][3] <= 0x64DA4B0 <
          secmap[".data.rel.ro"][3] + secmap[".data.rel.ro"][5])
    txt = secmap[".text"]
    check("0x63c4c40 inside .text",
          txt[3] <= 0x63C4C40 < txt[3] + txt[5])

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
    check("this FDE raw lu-miss 6", counts.get(START, 0) == 6,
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
    check("next candidate raw lu-miss 2", counts.get(0x63CDDD0, 0) == 2,
          str(counts.get(0x63CDDD0, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63CDDD0, 0) == 0,
          str(bti_counts.get(0x63CDDD0, 0)))
    check("next candidate raw second-handler 0",
          sh_counts.get(0x63CDDD0, 0) == 0,
          str(sh_counts.get(0x63CDDD0, 0)))

    # lu-miss frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 16", len(survey.get("survivors", [])) == 16,
          str(len(survey.get("survivors", []))))
    check("survey this window is 9th survivor",
          survey.get("survivors", [None] * 9)[8] == "0x63ccd60",
          str(survey.get("survivors", [])[:10]))
    check("survey combined pool 25", survey.get("combined_pool") == 25,
          str(survey.get("combined_pool")))
    check("survey shared survivors 9",
          len(survey.get("shared_survivors", [])) == 9,
          str(survey.get("shared_survivors", [])))
    check("survey this window IS shared",
          "0x63ccd60" in survey.get("shared_survivors", []))
    check("survey next candidate NOT shared",
          "0x63cddd0" not in survey.get("shared_survivors", []))
    nq = rec.get("next_question", {})
    check("next question range 0x63cddd0..0x63ce23b",
          nq.get("range") == "0x63cddd0..0x63ce23b", str(nq.get("range")))
    check("next question bytes 1131", nq.get("bytes") == 1131,
          str(nq.get("bytes")))
    check("next question lu-miss sites 2",
          nq.get("lu_miss_sites") == 2, str(nq.get("lu_miss_sites")))
    check("next question lu-miss site list",
          nq.get("lu_miss_site") == ["0x63ce1f8", "0x63ce221"],
          str(nq.get("lu_miss_site")))
    check("next question bti sites 0",
          nq.get("bin_table_init_sites") == 0,
          str(nq.get("bin_table_init_sites")))
    check("next question strict 242", nq.get("strict") == 242,
          str(nq.get("strict")))
    check("next question calls 7", nq.get("calls") == 7,
          str(nq.get("calls")))
    check("next question second-handler sites 0",
          nq.get("second_handler_sites") == 0,
          str(nq.get("second_handler_sites")))
    check("next question bsr 0", nq.get("bsr") == 0,
          str(nq.get("bsr")))
    check("next question rets 3",
          nq.get("ret") == ["0x63cdf2f", "0x63cdf43", "0x63cdf7a"],
          str(nq.get("ret")))
    check("records census strict 613",
          rec.get("census", {}).get("strict") == 613)
    check("records census calls 31",
          rec.get("census", {}).get("calls") == 31)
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
    # next candidate 0x63cddd0..0x63ce23b must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63CDDD0 < p[1] and p[0] < 0x63CE23B]
    check("next candidate 0x63cddd0 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63CDDD0, 0x63CE23B)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63CE23B and 0x63CDDD0 < END))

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
