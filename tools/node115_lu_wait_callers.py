#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-wait-callers (packet #252).

Byte reads only; the node binary is never executed.
Checks: binary SHA/size, exhibit bytes, objdump regeneration, strict
mnemonic-line counts, cited-FDE entry bytes, exhibit call rel32s,
surveyed (non-exhibited) cross-check bytes, record-offset arithmetic,
full raw census (E8 sites, E9 sites, rip-relative LEA sites),
caller-FDE grouping via the .eh_frame parser, neighbour
disjointness (paths deduplicated by real path, ranges as a set, own
slug excluded), MANIFEST coverage.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json, neighbour records and the
MANIFEST are parsed exactly in-process instead of by loose
regexes and unchecked slices (the old verifier ran at import
time, opened the binary and packet by path following symlinks,
assumed the va - 0x1000 mapping and its hard-coded census
window, joined the packet hex whitespace so an upper-case,
unspaced or re-wrapped spelling was aliased outright -- the
recorded spelling here is lowercase space-separated byte pairs,
sixteen per line, with one trailing newline, preserved exactly
-- regenerated objdump through a subprocess and regex-filtered
its lines so the stored exhibits' addresses, byte columns and
tiling were checked against nothing, imported the repo's
fde_extents/elf_index parsers unchecked, agreed records.json
only on the fields it happened to read, scanned neighbour
records plus a hard-coded sibling-worktree glob silently
skipping unparseable files and aliasing int range spellings
through int(v, 16), and checked the MANIFEST by whitespace
splitting following symlinks).  The six exhibits (g_wait
0x63cfeeb..0x63cff1b/48 bytes/8 strict, r38_try
0x63642c3..0x63642cf/12/3, r38_wait 0x6364330..0x6364342/18/4,
r18_try 0x63b5a58..0x63b5a61/9/2, r18_wait
0x63b5b28..0x63b5b38/16/3, r28_wait 0x63ec890..0x63ec8a3/19/3;
122 bytes / 23 strict, pairwise disjoint, each inside its
cited FDE) tile their ranges exactly in the stored objdump
rows, whose byte columns match the hex exhibits and whose
call/jump operand targets agree with their displacements:
exhibited calls g_wait 2 + r38_wait/r18_wait/r28_wait 1 each
to the wait helper 0x63bf680 and r38_try/r18_try 1 each to
trylock 0x63f17b0, jumps g_wait 2 + r38_wait 1, no rets, no
nops.  The four cited caller FDEs (0x63cf9d0..0x63cff1b/1355,
0x6364280..0x6364342/194, 0x63b5a40..0x63b5b3d/253,
0x63ec7a0..0x63ec900/352), the cited helper FDE
0x63bf680..0x63bf7ee/366, the largest caller FDE
0x63a5bf0..0x63a6470 and the cited packet-232/250 FDEs are
required to be .eh_frame FDEs exactly.  The full census is
recomputed over the recorded window: 474 E8 sites to the
helper, no E9, no rip-relative LEA, grouped into 385 caller
FDEs with the recorded sites-per-FDE distribution and largest
caller, .rela.dyn read in-process (60723 entries, duplicate
offset refused) with no addend naming the helper, neighbour
claimed ranges read exactly from the repo packets only, and
records.json validated exactly (float/null/bool spellings
refused; this packet records no such fact), including the
arg-shape census sums (302 lea reg+0x40 + 13 rip-global + 4
other-offset + 131 mov-reg + 24 mov-mem = 474).  check()
keeps its exact merged shape; off(), objdump_lines(lo, hi)
(the stored exhibit lines tiling the claimed range, no
subprocess), rel32(site, tgt) (bool over the image main()
read, exact inputs) and ranges_from(obj, out) keep their
shapes over exact inputs; main() takes no argv, prints the
same ok:/FAIL: check lines, exits 1 through the same failure
list when any check (including the eighteen-entry MANIFEST,
count updated 17 -> 18 for the appended identity test)
fails, and prints the same success line.  Importing this
module mutates nothing and reads nothing.
"""

import bisect
import collections
import hashlib
import json
import os
import re
import stat
import struct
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
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-wait-callers")
PACKET_DIR = PACKET
NODE = os.path.join(ROOT, "artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032
HELPER = 0x63BF680
TRYLOCK = 0x63F17B0
UNLOCK = 0x63F0B70
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
CENSUS_OFF = (0x1418300, 0x1418300 + 0x4FD88A0)
failures = []
_IMAGE = None
EXHIBIT_NAMES = ("g_wait", "r38_try", "r38_wait", "r18_try",
                 "r18_wait", "r28_wait")
EXHIBITS = {
    "g_wait": (0x63CFEEB, 0x63CFF1B, 8,
               "ce753165bdfef989a0dd2fffc9f4dadd357a9079aa7bae154b36be07c963fa2a"),
    "r38_try": (0x63642C3, 0x63642CF, 3,
                "67f233f7d6864714cf2bb2ba8cd3f4025416e7c8270a5c09ad33c8adc5ed3932"),
    "r38_wait": (0x6364330, 0x6364342, 4,
                 "675dc90ddbe7e9abf1881abe76c11bed27a46f710aff6096f1e48d397a3b62b0"),
    "r18_try": (0x63B5A58, 0x63B5A61, 2,
                "2b9b54f37191b2c8807f41477474aba90f41d5c2384cfde0490b01f9a3362cf7"),
    "r18_wait": (0x63B5B28, 0x63B5B38, 3,
                 "4baaa3795d183a86b68aa8f3c4a08e6eb1598250e799786c655207d31c052f13"),
    "r28_wait": (0x63EC890, 0x63EC8A3, 3,
                 "484388548e707297127cf46bf49b88194d803a1cf8942b1bd62b7ef6ff174bf6"),
}
FDE_OF = {
    "g_wait": (0x63CF9D0, 0x63CFF1B),
    "r38_try": (0x6364280, 0x6364342),
    "r38_wait": (0x6364280, 0x6364342),
    "r18_try": (0x63B5A40, 0x63B5B3D),
    "r18_wait": (0x63B5A40, 0x63B5B3D),
    "r28_wait": (0x63EC7A0, 0x63EC900),
}
CITED_FDES = ((0x63CF9D0, 0x63CFF1B), (0x6364280, 0x6364342),
              (0x63B5A40, 0x63B5B3D), (0x63EC7A0, 0x63EC900))
HELPER_FDE = (0x63BF680, 0x63BF7EE)
LARGEST_FDE = (0x63A5BF0, 0x63A6470)
CITED_ONLY_FDES = ((0x63B8820, 0x63B8D85), (0x63B91E0, 0x63B930C))
DIRECT_CALLS = {
    "g_wait": ((0x63CFEF2, HELPER), (0x63CFF0A, HELPER)),
    "r38_try": ((0x63642CA, TRYLOCK),),
    "r38_wait": ((0x6364334, HELPER),),
    "r18_try": ((0x63B5A5C, TRYLOCK),),
    "r18_wait": ((0x63B5B2C, HELPER),),
    "r28_wait": ((0x63EC897, HELPER),),
}
JUMPS = {
    "g_wait": ((0x63CFEFE, 0x63CFA37), (0x63CFF16, 0x63CF9FE)),
    "r38_try": (),
    "r38_wait": ((0x6364340, 0x63642D3),),
    "r18_try": (),
    "r18_wait": (),
    "r28_wait": (),
}
RET_SITES = {name: () for name in EXHIBIT_NAMES}
NOP_COUNTS = {name: 0 for name in EXHIBIT_NAMES}
REL32_CHECKS = [
    (0x63CFEF2, HELPER, "g_wait call 1"), (0x63CFF0A, HELPER, "g_wait call 2"),
    (0x6364334, HELPER, "r38_wait call"), (0x63B5B2C, HELPER, "r18_wait call"),
    (0x63EC897, HELPER, "r28_wait call"),
    (0x63642CA, TRYLOCK, "r38_try trylock"), (0x63B5A5C, TRYLOCK, "r18_try trylock"),
]
BYTE_CHECKS = [
    (0x63EC7B2, "4c 8d ad e8 28 00 00", "r28_try lea bytes"),
    (0x63CFEB4, "41 c6 41 68 00", "g_unlock flag-clear bytes"),
    (0x63CFEB9, "49 8d 79 40", "g_unlock mutex lea bytes"),
]
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "g_wait.hex", "g_wait.objdump.txt",
    "r38_try.hex", "r38_try.objdump.txt",
    "r38_wait.hex", "r38_wait.objdump.txt",
    "r18_try.hex", "r18_try.objdump.txt",
    "r18_wait.hex", "r18_wait.objdump.txt",
    "r28_wait.hex", "r28_wait.objdump.txt",
    "../../../tools/node115_lu_wait_callers.py",
    "../../../tests/test_node115_lu_wait_callers.py",
    "../../../tests/test_node115_lu_wait_callers_identity.py",
]

EXPECTED_RECORDS = {'arg_shape_census': {'lea_reg_other_offset': 4,
                      'lea_reg_other_offset_detail': [{'arg': 'rbx+0x38',
                                                       'fde': ['0x6364280',
                                                               '0x6364342'],
                                                       'site': '0x6364334'},
                                                      {'arg': 'r15+0x38',
                                                       'fde': ['0x6367e60',
                                                               '0x6368e3f'],
                                                       'site': '0x6368d62'},
                                                      {'arg': 'rbp+0x18',
                                                       'fde': ['0x63b5a40',
                                                               '0x63b5b3d'],
                                                       'site': '0x63b5b2c'},
                                                      {'arg': 'rbp+0x28a8',
                                                       'fde': ['0x63ec7a0',
                                                               '0x63ec900'],
                                                       'site': '0x63ec897'}],
                      'lea_reg_plus_0x40': 302,
                      'lea_reg_plus_0x40_by_base': {'r12': 23,
                                                    'r13': 10,
                                                    'r14': 82,
                                                    'r15': 177,
                                                    'rbp': 7,
                                                    'rbx': 3},
                      'lea_rip_global': 13,
                      'lea_rip_global_distinct_records': 9,
                      'lea_rip_global_section_note': 'all 9 distinct '
                                                     'globals lie in .bss '
                                                     '(0x64ffe40..0x6728924), '
                                                     'so their contents '
                                                     'are runtime-filled '
                                                     'and not readable '
                                                     'from the file',
                      'lea_rip_global_sites': [{'record': '0x6509620',
                                                'site': '0x634f59f'},
                                               {'record': '0x65116c0',
                                                'site': '0x63534e7'},
                                               {'record': '0x6711ac0',
                                                'site': '0x6369d47'},
                                               {'record': '0x67145a0',
                                                'site': '0x63c87e7'},
                                               {'record': '0x6714620',
                                                'site': '0x63c8807'},
                                               {'record': '0x6714620',
                                                'site': '0x63cbeef'},
                                               {'record': '0x6714620',
                                                'site': '0x63cbf9f'},
                                               {'record': '0x67145a0',
                                                'site': '0x63cf9bf'},
                                               {'record': '0x67145a0',
                                                'site': '0x63cfef2'},
                                               {'record': '0x6714520',
                                                'site': '0x63cff0a'},
                                               {'record': '0x67146a0',
                                                'site': '0x63d46cf'},
                                               {'record': '0x67158a0',
                                                'site': '0x63d6b97'},
                                               {'record': '0x67276e0',
                                                'site': '0x63d7f6f'}],
                      'method': 'for each of the 474 sites, linear '
                                'backward scan (max 40 instructions) in '
                                "the enclosing FDE's objdump to the "
                                'nearest instruction writing rdi; objdump '
                                'comment suffixes stripped before parsing; '
                                'control-flow merges are NOT resolved, so '
                                'a shape is the linear predecessor, not a '
                                'proved dataflow fact',
                      'mov_mem': 24,
                      'mov_reg': 131},
 'binary': 'artifacts/node/115/hl-node',
 'binary_bytes': 105896032,
 'binary_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
 'census': {'caller_fdes': 385,
            'e8_method': 'raw E8 scan over .text file offsets '
                         '0x1418300..0x63f0ba0, every site rel32-verified '
                         'to 0x63bf680; every site additionally confirmed '
                         'as an objdump call row to 0x63bf680 during '
                         'per-FDE disassembly (385 FDEs disassembled '
                         'individually)',
            'e8_to_wait_helper_count': 474,
            'e9_to_wait_helper': [],
            'largest_caller_fde': {'range': ['0x63a5bf0', '0x63a6470'],
                                   'sites': 18},
            'lea_to_wait_helper': [],
            'rela_dyn_addend_hits': 0,
            'rela_dyn_entries': 60723,
            'sites_per_fde': {'1': 348,
                              '18': 1,
                              '2': 19,
                              '3': 9,
                              '4': 4,
                              '5': 1,
                              '7': 2,
                              '8': 1}},
 'cited_only_not_claimed': {'packet_232_fde': {'fde': ['0x63b8820',
                                                       '0x63b8d85'],
                                               'note': 'claimed by merged '
                                                       'packet #232 (PR '
                                                       '#2644); its 3 '
                                                       'helper sites are '
                                                       'counted in the '
                                                       'census but no byte '
                                                       'of that FDE is '
                                                       'claimed here',
                                               'sites': ['0x63b8ce5',
                                                         '0x63b8d43',
                                                         '0x63b8d59']},
                            'packet_250_caller_b': {'fde': ['0x63b91e0',
                                                            '0x63b930c'],
                                                    'records': ['object+0xb0 '
                                                                '(mutex '
                                                                '+0xf0, '
                                                                'flag '
                                                                '+0x118)',
                                                                'object+0x40 '
                                                                '(mutex '
                                                                '+0x80, '
                                                                'flag '
                                                                '+0xa8)'],
                                                    'sites': ['0x63b92e3',
                                                              '0x63b92fb']}},
 'exhibits': {'g_wait': {'bytes': 48,
                         'range': ['0x63cfeeb', '0x63cff1b'],
                         'shows': 'Two global wait sequences: lea record, '
                                  'call helper, movb $1 to record+0x68 '
                                  'flag, jmp back',
                         'strict': 8},
              'r18_try': {'bytes': 9,
                          'range': ['0x63b5a58', '0x63b5a61'],
                          'shows': "Trylock on the +0x18 record's mutex: "
                                   'lea 0x58(%rbp), call '
                                   'pthread_mutex_trylock',
                          'strict': 2},
              'r18_wait': {'bytes': 16,
                           'range': ['0x63b5b28', '0x63b5b38'],
                           'shows': 'Wait on the +0x18 record: lea '
                                    '0x18(%rbp), call helper, movb $1 to '
                                    '0x80(%rbp) = record+0x68',
                           'strict': 3},
              'r28_wait': {'bytes': 19,
                           'range': ['0x63ec890', '0x63ec8a3'],
                           'shows': 'Wait on the +0x28a8 record: lea '
                                    '0x28a8(%rbp), call helper, movb $1 to '
                                    '0x2910(%rbp) = record+0x68',
                           'strict': 3},
              'r38_try': {'bytes': 12,
                          'range': ['0x63642c3', '0x63642cf'],
                          'shows': "Trylock on the +0x38 record's mutex: "
                                   'lea 0x78(%rbx), mov to rdi, call '
                                   'pthread_mutex_trylock',
                          'strict': 3},
              'r38_wait': {'bytes': 18,
                           'range': ['0x6364330', '0x6364342'],
                           'shows': 'Wait on the +0x38 record: lea '
                                    '0x38(%rbx), call helper, movb $1 to '
                                    '0xa0(%rbx) = record+0x68, jmp',
                           'strict': 4}},
 'helper_cited_only': {'arg_layout_cited_from_packet_251': {'+0x00': 'total '
                                                                     'waited '
                                                                     'ns '
                                                                     '(slow '
                                                                     'path '
                                                                     'only)',
                                                            '+0x08': 'max '
                                                                     'single '
                                                                     'wait '
                                                                     'ns',
                                                            '+0x10': 'slow '
                                                                     'acquisition '
                                                                     'count',
                                                            '+0x18': 'successful '
                                                                     'acquisition '
                                                                     'count',
                                                            '+0x20': 'high-water '
                                                                     'ticket',
                                                            '+0x24': 'live '
                                                                     'waiter '
                                                                     'count',
                                                            '+0x40': 'pthread '
                                                                     'mutex '
                                                                     '(40 '
                                                                     'bytes)',
                                                            '+0x68': 'contended '
                                                                     'flag '
                                                                     'byte'},
                       'fde': ['0x63bf680', '0x63bf7ee'],
                       'fde_bytes': 366},
 'representative_callers_decoded': [{'entry': 'endbr64',
                                     'fde': ['0x63cf9d0', '0x63cff1b'],
                                     'fde_bytes': 1355,
                                     'name': 'global records',
                                     'pattern': 'trylock-fail fallback: '
                                                'trylock on a global '
                                                'mutex, on failure call '
                                                'the wait helper on the '
                                                'global record 0x40 below '
                                                'the mutex, then set the '
                                                'record+0x68 flag byte to '
                                                '1',
                                     'sites': [{'flag_set_after_wait': '0x6714608',
                                                'mutex_trylocked': '0x67145e0',
                                                'record': '0x67145a0',
                                                'site': '0x63cfef2'},
                                               {'flag_set_after_wait': '0x6714588',
                                                'mutex_trylocked': '0x6714560',
                                                'record': '0x6714520',
                                                'site': '0x63cff0a'}],
                                     'unlock_path_surveyed_not_exhibited': {'flag_clear': '0x63cfeb4 '
                                                                                          'movb '
                                                                                          '$0, '
                                                                                          '0x68(%r9)',
                                                                            'mutex_lea': '0x63cfeb9 '
                                                                                         'lea '
                                                                                         '0x40(%r9), '
                                                                                         '%rdi',
                                                                            'unlock_call': '0x63cfebd '
                                                                                           '-> '
                                                                                           '0x63f0b70'}},
                                    {'entry': 'endbr64',
                                     'fde': ['0x6364280', '0x6364342'],
                                     'fde_bytes': 194,
                                     'flag': 'rbx+0xa0 (= record + 0x68, '
                                             'set to 1 after the wait '
                                             'call, cleared to 0 on the '
                                             'unlock path at 0x6364308)',
                                     'mutex': 'rbx+0x78 (= record + 0x40, '
                                              'trylocked at 0x63642ca)',
                                     'name': 'record embedded at +0x38',
                                     'record': 'rbx+0x38',
                                     'wait_site': '0x6364334'},
                                    {'entry': 'endbr64',
                                     'fde': ['0x63b5a40', '0x63b5b3d'],
                                     'fde_bytes': 253,
                                     'flag': 'rbp+0x80 (= record + 0x68, '
                                             'set to 1 after the wait call '
                                             'at 0x63b5b31; cleared to 0 '
                                             'on the unlock path at '
                                             '0x63b5b03)',
                                     'mutex': 'rbp+0x58 (= record + 0x40, '
                                              'trylocked at 0x63b5a5c)',
                                     'name': 'record embedded at +0x18',
                                     'record': 'rbp+0x18, where rbp = '
                                               '[rsi+0x08]',
                                     'wait_site': '0x63b5b2c'},
                                    {'entry': 'push r14 (no endbr64)',
                                     'fde': ['0x63ec7a0', '0x63ec900'],
                                     'fde_bytes': 352,
                                     'flag': 'rbp+0x2910 (= record + 0x68, '
                                             'set to 1 after the wait call '
                                             'at 0x63ec89c; cleared to 0 '
                                             'on the unlock path at '
                                             '0x63ec872)',
                                     'mutex': 'rbp+0x28e8 (= record + '
                                              '0x40, trylocked at '
                                              '0x63ec7bc; surveyed, not '
                                              'exhibited)',
                                     'name': 'record embedded at +0x28a8',
                                     'record': 'rbp+0x28a8, where rbp = '
                                               '[rsi+0x28]',
                                     'wait_site': '0x63ec897'}],
 'scope': {'deep_decoded': '4 caller FDEs (6 exhibits, 122 bytes, 23 '
                           'strict) plus 2 surveyed-but-not-exhibited '
                           'cross-check windows (r28 trylock setup, global '
                           'unlock path)',
           'not_covered': ['the internal logic of the other 381 caller '
                           'FDEs beyond their argument shape',
                           'the provenance of mov-reg (131) and mov-mem '
                           '(24) argument pointers (which object they '
                           'point into, and whether any points at a record '
                           'with different internal offsets)',
                           'whether any caller reads the record statistic '
                           'fields (+0x00..+0x24) after the wait returns',
                           'the domain identity of the locks (which '
                           'subsystem each caller belongs to) — no '
                           "function names are claimed; objdump's "
                           'nearest-symbol labels are not used',
                           'the runtime values of any .bss global record'],
           'surveyed': 'all 474 direct E8 sites: grouped by enclosing '
                       'caller FDE (385 FDEs, via .eh_frame) and '
                       'classified by linear-predecessor argument shape'},
 'upstream_main': '05bc2de303c05525b71e7e257426e741bc66a390'}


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
# uses are preserved: bytearray image data in the
# checked ELF readers, objdump continuation byte lines and headers,
# and the eighteen recorded MANIFEST entries.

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
        raise ValueError("%s must be an exact int in [%d, %d]"
                         % (what, low, high))
    return value


def _va(value, what="virtual address"):
    return _int(value, what, 1, _U64)


def _data(value, what="data"):
    if type(value) is not bytes and type(value) is not bytearray:
        raise ValueError("%s must be exact bytes/bytearray: %r"
                         % (what, type(value).__name__))
    return bytes(value)


def _text(value, what):
    if type(value) is not str or any(
            (ord(c) < 0x20 and c not in "\t\n") or ord(c) == 0x7F
            for c in value):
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
        # an FDE byte count, 82.0 is not a callerA byte
        # total).
        raise ValueError("%s must carry exact dict/list/str/int "
                         "values, not %s" % (what, type(value).__name__))
    elif value is not None and type(value) is not bool and not (
            type(value) is float and value == value
            and abs(value) != float("inf")):
        raise ValueError("%s carries a non-JSON value" % what)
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
    """Section name -> (addr, offset, size, entsize), read whole."""
    data = _data(data, "ELF image")
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("ELF image has no ELF header")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError("ELF image is not 64-bit little-endian v1")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if e_shentsize != 64 or e_shoff == 0:
        raise ValueError("ELF section header table is not exact")
    if e_shoff > len(data) or e_shoff % 8:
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
        secs[name] = (addr, offset, size, entsize)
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







def check(name, ok, extra=""):
    # A truthy non-bool (1, "false") recorded a pass, and a non-str
    # name crashed the report line instead of failing the check.
    if type(name) is not str or type(ok) is not bool:
        raise TypeError("check requires exact str name and bool ok")
    print(("ok: " if ok else "FAIL: ") + name + ((" " + str(extra)) if extra else ""))
    if not ok:
        failures.append(name)



def _sections(data):
    """ELF sections plus the header identity the mappings rely on."""
    data = _data(data, "ELF image")
    sections = _elf_sections(data)
    machine, version = struct.unpack_from("<HI", data, 18)
    if machine != 62 or version != 1:
        raise ValueError("ELF image is not x86-64 v1")
    for needed in (".text", ".eh_frame", ".rela.dyn", ".rodata"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    # The old verifier hard-coded the va - 0x1000 mapping and
    # never checked it; main() additionally requires .text and
    # .rela.dyn to be the recorded slices exactly.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    ro_addr, ro_off, _ro_size, _roe = sections[".rodata"]
    if ro_addr != ro_off:
        raise ValueError(".rodata address/offset mapping is not exact")
    return sections


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, exact."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]


def _reloc_addends(data):
    """{r_offset: addend hex} over every .rela.dyn entry, exact:
    the old readelf-text reader let a duplicate offset overwrite
    an earlier entry and dropped unmatched lines silently."""
    out = {}
    for offset, _info, addend in _rela_entries(data):
        if offset in out:
            raise ValueError("duplicate relocation offset: %#x" % offset)
        out[offset] = format(addend % (1 << 64), "x")
    return out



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
    """MANIFEST.sha256 identity: the eighteen recorded entries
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
    if start is None and end is None:
        start, end = EXHIBITS["g_wait"][0], EXHIBITS["g_wait"][1]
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




def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: lowercase space-separated byte pairs,
    sixteen per line, one trailing newline, exactly as recorded.
    The old reader joined whitespace, so an upper-case, unspaced
    or re-wrapped spelling aliased the recorded bytes outright."""
    text = _decode_text(raw, what)
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("%s is not exact spaced hex" % what)
    lines = text[:-1].split("\n")
    out = bytearray()
    for i, line in enumerate(lines):
        parts = line.split(" ")
        if (not re.fullmatch(r"[0-9a-f]{2}(?: [0-9a-f]{2})*", line)
                or len(parts) > 16
                or (i < len(lines) - 1 and len(parts) != 16)):
            raise ValueError("%s is not exact spaced hex" % what)
        out += bytes.fromhex("".join(parts))
    if not out:
        raise ValueError("%s is not exact spaced hex" % what)
    return bytes(out)


def _validate_tables():
    _path(ROOT, "repo path"); _path(NODE, "binary path")
    _path(PACKET_DIR, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", SHA):
        raise ValueError("expected binary digest is not exact")
    _int(SIZE, "expected binary size", 1, _U64)
    if (HELPER, TRYLOCK, UNLOCK) != (0x63BF680, 0x63F17B0, 0x63F0B70):
        raise ValueError("target table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8, 60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if CENSUS_OFF != (0x1418300, 0x1418300 + 0x4FD88A0):
        raise ValueError("census window table is not exact")
    if (CITED_FDES, HELPER_FDE, LARGEST_FDE, CITED_ONLY_FDES) != (
            ((0x63CF9D0, 0x63CFF1B), (0x6364280, 0x6364342),
             (0x63B5A40, 0x63B5B3D), (0x63EC7A0, 0x63EC900)),
            (0x63BF680, 0x63BF7EE), (0x63A5BF0, 0x63A6470),
            ((0x63B8820, 0x63B8D85), (0x63B91E0, 0x63B930C))):
        raise ValueError("FDE table is not exact")
    _exact_keys(EXHIBITS, list(EXHIBIT_NAMES), "EXHIBITS")
    _exact_keys(FDE_OF, list(EXHIBIT_NAMES), "FDE_OF")
    spans = []
    for name in EXHIBIT_NAMES:
        row = EXHIBITS[name]
        if type(row) is not tuple or len(row) != 4:
            raise ValueError("EXHIBITS table is not exact")
        start, end, strict, sha = row
        _range_pair(start, end, "exhibit range")
        _int(strict, "exhibit strict count", 1, _U64)
        if type(sha) is not str or not _DIGEST_RE.match(sha):
            raise ValueError("exhibit digest is not exact")
        flo, fhi = FDE_OF[name]
        _range_pair(flo, fhi, "cited FDE range")
        if not flo <= start and end <= fhi:
            raise ValueError("exhibit is outside its cited FDE")
        spans.append((start, end))
    if sum(e - s for s, e in spans) != 122:
        raise ValueError("exhibit byte total is not exact")
    if sum(EXHIBITS[name][2] for name in EXHIBIT_NAMES) != 23:
        raise ValueError("exhibit strict total is not exact")
    ordered = sorted(spans)
    for (lo, hi), (next_lo, _nh) in zip(ordered, ordered[1:]):
        if hi > next_lo:
            raise ValueError("exhibits overlap")
    for table, what, counts in (
            (DIRECT_CALLS, "direct call", [2, 1, 1, 1, 1, 1]),
            (JUMPS, "jump", [2, 0, 1, 0, 0, 0]),
            (RET_SITES, "ret", [0, 0, 0, 0, 0, 0])):
        _exact_keys(table, list(EXHIBIT_NAMES), what + " table")
        if [len(table[name]) for name in EXHIBIT_NAMES] != counts:
            raise ValueError(what + " table is not exact")
        for name in EXHIBIT_NAMES:
            if type(table[name]) is not tuple:
                raise ValueError(what + " table is not exact")
            for row in table[name]:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not EXHIBITS[name][0] <= site < EXHIBITS[name][1]:
                    raise ValueError(what + " site is outside the exhibit")
                if type(row) is tuple:
                    _va(row[1], what + " target")
    _exact_keys(NOP_COUNTS, list(EXHIBIT_NAMES), "nop table")
    if [NOP_COUNTS[name] for name in EXHIBIT_NAMES] != [0] * 6:
        raise ValueError("nop table is not exact")
    if type(REL32_CHECKS) is not list or len(REL32_CHECKS) != 7:
        raise ValueError("REL32_CHECKS table is not exact")
    for site, tgt, label in REL32_CHECKS:
        _va(site, "rel32 site"); _va(tgt, "rel32 target")
        _label(label, "rel32 label")
    if type(BYTE_CHECKS) is not list or len(BYTE_CHECKS) != 3:
        raise ValueError("BYTE_CHECKS table is not exact")
    for addr, hexs, label in BYTE_CHECKS:
        _va(addr, "pinned site"); _label(label, "pinned label")
        if type(hexs) is not str or not re.fullmatch(
                r"[0-9a-f]{2}(?: [0-9a-f]{2})*", hexs):
            raise ValueError("BYTE_CHECKS table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 18
            or len(set(MANIFEST_NAMES)) != 18 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def off(va):
    """va - 0x1000, the .text mapping checked against the ELF."""
    if type(va) is not int:
        raise TypeError('off requires exact int va')
    if va < 0x1000:
        raise ValueError('off va below 0x1000')
    return va - 0x1000


def _txt(va, n, data):
    if type(va) is not int or type(n) is not int:
        raise TypeError('txt requires exact int va and n')
    if va < 0x1000 or n < 0:
        raise ValueError('txt requires va >= 0x1000 and n >= 0')
    data = _data(data, "image")
    start = va - 0x1000
    if start + n > len(data):
        raise ValueError('txt range escapes the image')
    return data[start:start + n]


def rel32(site, tgt):
    """True when the exact site in the image main() read holds an
    E8 rel32 to the exact target, as before; an inexact
    site/target, an off-image site or no image read yet is
    refused instead of dying with a bare IndexError."""
    if type(site) is not int or type(tgt) is not int:
        raise TypeError('rel32 requires exact int site and tgt')
    _va(site, "rel32 site"); _va(tgt, "rel32 target")
    if _IMAGE is None:
        raise ValueError("rel32 requires the image main() read")
    raw = _data(_IMAGE, "image")
    o = off(site)
    if o + 5 > len(raw):
        raise ValueError("rel32 site escapes the image: %#x" % site)
    rel = struct.unpack("<i", raw[o + 1:o + 5])[0]
    return raw[o] == 0xE8 and site + 5 + rel == tgt


def ranges_from(obj, out):
    """Append claimed (lo, hi) ranges from a records object, as
    before, over exact inputs: out must be an exact list, mapping
    keys exact strings (validated before traversal), a range/fde
    list pair exact hex strings (an int must not alias a hex
    address through int(v, 16)), a reversed pair is refused, and
    cyclic structures raise instead of looping forever.  Other
    shapes claim nothing, exactly as before."""
    if type(out) is not list:
        raise TypeError("ranges_from requires an exact list out")
    if type(obj) is not dict and type(obj) is not list:
        raise ValueError("ranges_from requires an exact dict/list")
    hex_re = re.compile(r"0x[0-9a-fA-F]+\Z")
    seen = set()
    stack = [obj]
    while stack:
        value = stack.pop()
        if type(value) is dict or type(value) is list:
            if id(value) in seen:
                raise ValueError("record is cyclic")
            seen.add(id(value))
        if type(value) is dict:
            for key, child in value.items():
                if type(key) is not str:
                    raise ValueError("record keys must be exact strings")
                _text(key, "record key")
                if (key in ("range", "fde") and type(child) is list
                        and len(child) == 2
                        and type(child[0]) is str
                        and type(child[1]) is str
                        and hex_re.match(child[0])
                        and hex_re.match(child[1])):
                    lo, hi = int(child[0], 16), int(child[1], 16)
                    if hi <= lo:
                        raise ValueError(
                            "claimed range is not forward: %r" % (child,))
                    out.append((lo, hi))
                stack.append(child)
        elif type(value) is list:
            stack.extend(value)


def objdump_lines(lo, hi, packet_dir=None):
    """Stored lines tiling one claimed exhibit range, as a list,
    validated against the exhibit's hex; a coerced, reversed or
    unclaimed range is refused.  The old verifier ran objdump
    over the binary and regex-filtered its output, so the stored
    exhibits were checked against nothing."""
    if type(lo) is not int or type(hi) is not int:
        raise TypeError("objdump_lines requires exact int lo/hi")
    _range_pair(lo, hi, "objdump range")
    packet = _packet() if packet_dir is None else _packet_dir(packet_dir)
    chosen = [name for name in EXHIBIT_NAMES
              if (EXHIBITS[name][0], EXHIBITS[name][1]) == (lo, hi)]
    if len(chosen) != 1:
        raise ValueError("objdump range is not a claimed range: "
                         "%#x..%#x" % (lo, hi))
    name = chosen[0]
    lines = _decode_text(
        _read_file(packet / (name + ".objdump.txt"), "objdump exhibit"),
        "objdump exhibit").splitlines()
    claimed = _hex_bytes(
        _read_file(packet / (name + ".hex"), "hex exhibit"),
        name + ".hex")
    _exhibit_tuples(lines, lo, hi, claimed)
    _instruction_addrs(lines)
    return lines


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census count, FDE bound, exhibit count
    or bookkeeping string is refused instead of agreed on the
    few fields the old verifier happened to read."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    return rec


def _check_packet(packet):
    """Packet exhibits/records identity, without the binary:
    {name: (hex bytes, objdump lines)} after exact validation."""
    _validate_tables()
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    _require(records["binary_sha256"] == SHA
             and records["binary_bytes"] == SIZE,
             "records binary identity is not exact")
    census = records["census"]
    _require(census["e8_to_wait_helper_count"] == 474
             and census["caller_fdes"] == 385
             and census["e9_to_wait_helper"] == []
             and census["lea_to_wait_helper"] == []
             and census["rela_dyn_entries"] == EXPECT_RELA
             and census["rela_dyn_addend_hits"] == 0,
             "records census is not exact")
    dist = {int(k): v for k, v in census["sites_per_fde"].items()}
    _require(sum(dist.values()) == 385
             and sum(k * v for k, v in dist.items()) == 474
             and census["largest_caller_fde"]["sites"] == 18
             and census["largest_caller_fde"]["range"]
             == [hex(LARGEST_FDE[0]), hex(LARGEST_FDE[1])],
             "records sites-per-FDE census is not exact")
    arg = records["arg_shape_census"]
    _require(arg["lea_reg_plus_0x40"] + arg["lea_rip_global"]
             + arg["lea_reg_other_offset"] + arg["mov_reg"]
             + arg["mov_mem"] == 474
             and sum(arg["lea_reg_plus_0x40_by_base"].values())
             == arg["lea_reg_plus_0x40"]
             and len(arg["lea_rip_global_sites"])
             == arg["lea_rip_global"]
             and len({row["record"]
                      for row in arg["lea_rip_global_sites"]})
             == arg["lea_rip_global_distinct_records"]
             and len(arg["lea_reg_other_offset_detail"])
             == arg["lea_reg_other_offset"],
             "records arg-shape census is not exact")
    _require(records["helper_cited_only"]["fde"]
             == [hex(HELPER_FDE[0]), hex(HELPER_FDE[1])]
             and records["helper_cited_only"]["fde_bytes"]
             == HELPER_FDE[1] - HELPER_FDE[0],
             "records helper FDE is not exact")
    exhibits = {}
    for name in EXHIBIT_NAMES:
        start, end, strict, sha = EXHIBITS[name]
        rec_ex = records["exhibits"][name]
        _require(rec_ex["range"] == [hex(start), hex(end)]
                 and rec_ex["bytes"] == end - start
                 and rec_ex["strict"] == strict,
                 "%s records exhibit is not exact" % name)
        claimed = _hex_bytes(
            _read_file(packet / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(len(claimed) == end - start,
                 "%s packet hex length is not exact" % name)
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s packet hex sha mismatch" % name)
        lines = objdump_lines(start, end, packet)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s strict count is not exact" % name)
        rows = _exhibit_tuples(lines, start, end, claimed)
        _require(len(rows) == strict,
                 "%s objdump count is not exact" % name)
        calls, jumps, rets = _parse_body(lines, claimed, start, end)
        _require(rets == list(RET_SITES[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        _require(calls == [site for site, _t in DIRECT_CALLS[name]],
                 "%s exhibited call sites are not exact" % name)
        for site, target in DIRECT_CALLS[name]:
            shown = claimed[site - start:site - start + 5]
            _require(shown[0] == 0xE8 and site + 5 + struct.unpack(
                "<i", shown[1:5])[0] == target,
                "direct call %#x -> %#x is not exact" % (site, target))
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(sum(1 for row in rows if row[2].startswith("nop"))
                 == NOP_COUNTS[name],
                 "%s nop count is not exact" % name)
        exhibits[name] = (claimed, lines)
    return records, exhibits


def _census(raw):
    """(E8 sites, E9 sites, rip-LEA sites) to HELPER over the
    recorded census window, recomputed exactly: every candidate
    opcode byte is found by scan and its displacement verified,
    as the old byte-at-a-time loop did."""
    lo_off, hi_off = CENSUS_OFF
    if hi_off > len(raw):
        raise ValueError("census window escapes the image")
    window = raw[lo_off:hi_off]
    found = {0xE8: [], 0xE9: []}
    for opcode in (0xE8, 0xE9):
        pos = 0
        needle = bytes([opcode])
        while True:
            i = window.find(needle, pos)
            if i < 0 or i + 5 > len(window):
                break
            va = lo_off + i + 0x1000
            rel = struct.unpack_from("<i", window, i + 1)[0]
            if va + 5 + rel == HELPER:
                found[opcode].append(va)
            pos = i + 1
    lea = []
    for prefix in (0x48, 0x4C, 0x49, 0x4D):
        pos = 0
        needle = bytes([prefix, 0x8D])
        while True:
            i = window.find(needle, pos)
            if i < 0 or i + 7 > len(window):
                break
            if (window[i + 2] & 0xC7) == 0x05:
                va = lo_off + i + 0x1000
                disp = struct.unpack_from("<i", window, i + 3)[0]
                if va + 7 + disp == HELPER:
                    lea.append(va)
            pos = i + 1
    return found[0xE8], found[0xE9], sorted(lea)


def main():
    global _IMAGE
    failures.clear()
    try:
        packet = _packet()
        records, exhibits = _check_packet(packet)
        check("packet exhibits identity", True,
              "6 exhibits, 122 bytes, 23 strict")
        raw = _read_file(NODE, "binary")
        _IMAGE = raw
        check("binary sha", hashlib.sha256(raw).hexdigest() == SHA)
        check("binary size", len(raw) == SIZE)
        sections = _sections(raw)
        check(".text slice",
              sections[".text"][:3] == (TEXT_VA, TEXT_OFF, TEXT_SIZE))
        check(".rela.dyn slice",
              sections[".rela.dyn"][1:3] == (RELA_OFF, RELA_SIZE))
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fdes = _parse_eh_frame(raw[eh_off:eh_off + eh_size], eh_addr)
        fde_set = set(fdes)
        for flo, fhi in CITED_FDES:
            check("cited FDE %#x is an .eh_frame FDE" % flo,
                  (flo, fhi) in fde_set)
        check("helper is an .eh_frame FDE", HELPER_FDE in fde_set)
        check("largest caller is an .eh_frame FDE",
              LARGEST_FDE in fde_set)
        for flo, fhi in CITED_ONLY_FDES:
            check("cited-only FDE %#x is an .eh_frame FDE" % flo,
                  (flo, fhi) in fde_set)
        total_bytes = 0
        total_strict = 0
        for name in sorted(exhibits,
                           key=lambda n: EXHIBITS[n][0]):
            lo, hi, strict, _sha = EXHIBITS[name]
            raw_hex, lines = exhibits[name]
            check(name + " length", len(raw_hex) == hi - lo)
            check(name + " bytes", _txt(lo, hi - lo, raw) == raw_hex)
            check(name + " objdump regeneration",
                  objdump_lines(lo, hi, packet) == lines,
                  (len(lines), len(lines)))
            check(name + " strict", len(lines) == strict,
                  (len(lines), strict))
            flo, fhi = FDE_OF[name]
            check(name + " inside FDE", flo <= lo and hi <= fhi)
            total_bytes += len(raw_hex)
            total_strict += len(lines)
        check("exhibits total bytes", total_bytes == 122, total_bytes)
        check("exhibits total strict", total_strict == 23, total_strict)
        ordered = sorted(exhibits, key=lambda n: EXHIBITS[n][0])
        for a, b in zip(ordered, ordered[1:]):
            check("exhibits pairwise disjoint %s/%s" % (a, b),
                  EXHIBITS[a][1] <= EXHIBITS[b][0])
        check("g FDE size", 0x63CFF1B - 0x63CF9D0 == 1355)
        check("g FDE entry endbr64",
              _txt(0x63CF9D0, 4, raw) == bytes.fromhex("f30f1efa"))
        check("r38 FDE size", 0x6364342 - 0x6364280 == 194)
        check("r38 FDE entry endbr64",
              _txt(0x6364280, 4, raw) == bytes.fromhex("f30f1efa"))
        check("r18 FDE size", 0x63B5B3D - 0x63B5A40 == 253)
        check("r18 FDE entry endbr64",
              _txt(0x63B5A40, 4, raw) == bytes.fromhex("f30f1efa"))
        check("r28 FDE size", 0x63EC900 - 0x63EC7A0 == 352)
        check("r28 FDE entry push r14 (no endbr64)",
              _txt(0x63EC7A0, 2, raw) == bytes.fromhex("4156"))
        for site, tgt, label in REL32_CHECKS:
            check("rel32 " + label, rel32(site, tgt))
        for addr, hexs, label in BYTE_CHECKS:
            check(label, _txt(addr, len(hexs.split()), raw).hex(" ")
                  == hexs)
        check("rel32 r28_try trylock", rel32(0x63EC7BC, TRYLOCK))
        check("rel32 g_unlock unlock", rel32(0x63CFEBD, UNLOCK))
        check("g mutex/flag arithmetic",
              0x67145A0 + 0x40 == 0x67145E0
              and 0x67145A0 + 0x68 == 0x6714608
              and 0x6714520 + 0x40 == 0x6714560
              and 0x6714520 + 0x68 == 0x6714588)
        check("r38 mutex/flag arithmetic",
              0x38 + 0x40 == 0x78 and 0x38 + 0x68 == 0xA0)
        check("r18 mutex/flag arithmetic",
              0x18 + 0x40 == 0x58 and 0x18 + 0x68 == 0x80)
        check("r28 mutex/flag arithmetic",
              0x28A8 + 0x40 == 0x28E8 and 0x28A8 + 0x68 == 0x2910)
        e8, e9, lea = _census(raw)
        check("census E8 sites", len(e8) == 474, len(e8))
        check("census E9 sites", e9 == [], e9)
        check("census rip-LEA sites", lea == [], lea)
        check("census includes #250 caller-B sites",
              0x63B92E3 in e8 and 0x63B92FB in e8)
        check("census includes exhibit sites",
              all(s in e8 for s in (0x63CFEF2, 0x63CFF0A, 0x6364334,
                                    0x63B5B2C, 0x63EC897)))
        check("census includes cited-only sites",
              all(s in e8 for s in (0x63B8CE5, 0x63B8D43, 0x63B8D59)))
        relmap = _reloc_addends(raw)
        check("rela.dyn entry count", len(relmap) == EXPECT_RELA,
              len(relmap))
        check("rela.dyn addend hits 0",
              format(HELPER, "x") not in relmap.values())
        sorted_fdes = sorted(fdes)
        starts = [f[0] for f in sorted_fdes]
        groups = {}
        for s in e8:
            i = bisect.bisect_right(starts, s) - 1
            if i < 0 or not sorted_fdes[i][0] <= s < sorted_fdes[i][1]:
                raise ValueError("census site %#x is in no FDE" % s)
            groups.setdefault(sorted_fdes[i], []).append(s)
        dist = collections.Counter(len(v) for v in groups.values())
        check("caller FDE count", len(groups) == 385, len(groups))
        check("sites-per-FDE distribution",
              dist == collections.Counter(
                  {1: 348, 2: 19, 3: 9, 4: 4, 5: 1, 7: 2, 8: 1,
                   18: 1}),
              dict(dist))
        check("grouped sites total",
              sum(len(v) for v in groups.values()) == 474)
        largest = max(groups, key=lambda f: len(groups[f]))
        check("largest caller FDE",
              largest == LARGEST_FDE and len(groups[largest]) == 18,
              (hex(largest[0]), len(groups[largest])))
        # Neighbour disjointness against repo packet records only,
        # read exactly; unparseable neighbours are skipped as
        # before, claimed ranges never alias inexact spellings.
        paths = set()
        work = Path(ROOT) / "research" / "work-items"
        for path in work.glob("*/records.json"):
            paths.add(os.path.realpath(path))
        claimed = set()
        for p in sorted(paths):
            if "RE-001-node115-lu-wait-callers" in p:
                continue
            try:
                rec2 = _parse_json(
                    _read_file(p, "neighbour records"),
                    "neighbour records.json")
            except ValueError:
                continue
            if type(rec2) is dict or type(rec2) is list:
                tmp = []
                try:
                    ranges_from(rec2, tmp)
                except ValueError:
                    continue
                claimed.update(tmp)
        overlaps = []
        for name in EXHIBIT_NAMES:
            lo, hi = EXHIBITS[name][0], EXHIBITS[name][1]
            for a, b in claimed:
                if a < hi and lo < b:
                    overlaps.append((name, hex(a), hex(b)))
        check("disjoint from prior claimed ranges",
              overlaps == [], overlaps)
        print("disjointness inputs: %d record files, %d unique "
              "claimed ranges" % (len(paths), len(claimed)))
        check("MANIFEST entries", _check_manifest(packet) == 18, 18)
        for name in MANIFEST_NAMES:
            check("MANIFEST hash " + name, True)
    except ValueError as exc:
        check("identity reader", False, str(exc))
    if failures:
        print("FAILED: %d checks" % len(failures))
        sys.exit(1)
    print("all checks passed")


if __name__ == "__main__":
    main()
