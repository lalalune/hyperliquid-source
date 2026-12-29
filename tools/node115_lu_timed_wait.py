#!/usr/bin/env python3
"""Verifier for the RE-001-node115-lu-timed-wait packet.

Checks the node #115 binary (never executes it) against the packet's
pinned records: target digest, timed-wait body hash, single ret, futex
numbers, xorshift shifts, division magic, deadline-add call, GOT census
inside the body, and the caller census (0 direct E8, 40 GOT sites).
Exits nonzero naming the failing check.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and unchecked
spellings (the old verifier opened the binary and packet by path
following symlinks, assumed the va - 0x1000 mapping and the .text
slice without checking either against the ELF, agreed records.json
only on the body byte count and sha it happened to read, accepted
the hex exhibit in any case/spacing/wrapping bytes.fromhex would
take, never read the stored objdump exhibit or the MANIFEST at
all, and let a lone-surrogate fail() message through unchecked).
The single exhibit is the timed-wait FDE 0x5bb2440..0x5bb35ed
(4525 bytes, 1090 strict instructions plus 74 continuation byte
lines, 13 nop rows, 57 calls -- 40 GOT-indirect, 15 direct E8 and
2 register-indirect futex calls -- 206 jumps all contained, one
ret at 0x5bb3486): its stored objdump rows tile the range exactly,
their byte columns match the single-line lowercase hex exhibit,
and direct call/jump targets and GOT comment slots agree with
their own displacements.  .rela.dyn is read in-process (60723
entries, duplicate offsets refused; every recorded GOT resolution
addend resolves exactly) and the body is required to be an
.eh_frame FDE exactly.  The GOT/E8 census inside the body and the
whole-.text caller census (0 direct E8, 40 GOT-self sites) keep
the old opcode-scan semantics over the recorded .text slice.
fail() and the nested site() keep their exact merged shapes
(site() still refuses bool/float/str and below-body addresses;
fail() now also refuses lone-surrogate messages), main() prints
the same FAIL: lines and success line, and the eight-entry
MANIFEST (count updated 7 -> 8 for the appended identity test)
is checked exactly.  Importing this module mutates nothing and
reads nothing.
"""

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



SLUG = 'RE-001-node115-lu-timed-wait'
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / SLUG
PACKET_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "research", "work-items", SLUG)
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
RECORDS = PACKET / "records.json"

TARGET_SIZE = 105896032
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_SIZE = TARGET_SIZE
BIN_SHA256 = TARGET_SHA
BODY_LO, BODY_HI = 0x5BB2440, 0x5BB35ED
BODY_SHA = "4f25e4444597bae4621a1bbb55307355749ce1e2e970efdb90f4e47ed0de9f19"
RET_SITE = 0x5BB3486
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
GOT_CLEANUP, GOT_CREATE, GOT_HELPER = 0x64EC150, 0x64EC158, 0x64EC160
GOT_CTOR, GOT_DEADLINE_ADD = 0x64EC170, 0x64EC178
GOT_SYSCALL, GOT_YIELD, GOT_SELF = 0x64E06B8, 0x64E1558, 0x64E0FF0

STRICT_COUNT = 1090
CONTINUATION_COUNT = 74
NOP_COUNT = 13
REG_INDIRECT_CALLS = (0x5BB29B7, 0x5BB2C8A)
NEEDLES = [
    (0x5BB2440, "55415741564155415453", "body prologue"),
    (0x5BB2456, "48bb157c4a7fb979379e", "golden-ratio constant load"),
    (0x5BB2490, "81fa00ca9a3b", "deadline nanos cmp 10^9"),
    (0x5BB25BC, "bfca000000", "first timed futex nr 202"),
    (0x5BB25C4, "ba80000000", "futex wait op 0x80"),
    (0x5BB29A0, "bfca000000", "first untimed futex nr 202"),
    (0x5BB2F14, "48c7c0f6ffffff", "xadd -10 setup"),
    (0x5BB317B, "c1e60d", "xorshift <<13"),
    (0x5BB3182, "c1ef11", "xorshift >>17"),
    (0x5BB3189, "c1e105", "xorshift <<5"),
    (0x5BB3192, "4869f183de1b43", "division magic 0x431bde83"),
    (0x5BB3199, "48c1ee32", "division shift 50"),
    (0x5BB319D, "69f640420f00", "mod 10^6 multiply"),
    (0x5BB33E3, "bfca000000", "wake futex nr 202"),
    (0x5BB33E8, "ba81000000", "wake op 0x81"),
    (0x5BB3486, "c3", "single ret"),
]
# Opcode-scan census inside the body, old semantics exactly: starts
# in [BODY_LO, BODY_HI - 6), so the final E8 at 0x5bb35e8 (ending
# exactly at BODY_HI) is not a scan start and unwind counts 4.
GOT_SCAN = {
    0x64DF4A0: 3, 0x64DF508: 1, 0x64DF520: 3, 0x64DF620: 3,
    0x64DF848: 3, 0x64E06B8: 3, 0x64E0820: 3, 0x64E1558: 2,
    0x64EC150: 10, 0x64EC158: 3, 0x64EC160: 3, 0x64EC170: 2,
    0x64EC178: 1,
}
E8_SCAN = {
    0x5BB3CA0: 2, 0x5BB5130: 2, 0x5BB5450: 1, 0x5C84210: 2,
    0x5C842E0: 3, 0x63F0A50: 4,
}
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "fde2440.hex", "fde2440.objdump.txt",
    "../../../tools/node115_lu_timed_wait.py",
    "../../../tests/test_node115_lu_timed_wait.py",
    "../../../tests/test_node115_lu_timed_wait_identity.py",
]

CALL_SITES = (0x5bb24d4,
 0x5bb24fb,
 0x5bb2527,
 0x5bb2568,
 0x5bb2576,
 0x5bb25d5,
 0x5bb25eb,
 0x5bb2631,
 0x5bb264d,
 0x5bb26b9,
 0x5bb272c,
 0x5bb2848,
 0x5bb2850,
 0x5bb286d,
 0x5bb29b7,
 0x5bb2a50,
 0x5bb2b94,
 0x5bb2b9c,
 0x5bb2bb8,
 0x5bb2c8a,
 0x5bb2ca0,
 0x5bb2cc9,
 0x5bb2d0b,
 0x5bb2d75,
 0x5bb2d8b,
 0x5bb2dd1,
 0x5bb2df2,
 0x5bb2ef7,
 0x5bb2fb5,
 0x5bb2fbd,
 0x5bb2fd9,
 0x5bb3104,
 0x5bb315a,
 0x5bb31ac,
 0x5bb3355,
 0x5bb33f4,
 0x5bb346b,
 0x5bb348e,
 0x5bb34a0,
 0x5bb34b2,
 0x5bb34c0,
 0x5bb34d2,
 0x5bb34e1,
 0x5bb34f0,
 0x5bb34ff,
 0x5bb350c,
 0x5bb3519,
 0x5bb3526,
 0x5bb3535,
 0x5bb3544,
 0x5bb3576,
 0x5bb357f,
 0x5bb359a,
 0x5bb35a3,
 0x5bb35c5,
 0x5bb35d8,
 0x5bb35e8)
JUMPS = ((0x5bb24ad, 0x5bb2782),
 (0x5bb24b3, 0x5bb2752),
 (0x5bb24c7, 0x5bb24e0),
 (0x5bb24c9, 0x5bb2a0a),
 (0x5bb24e9, 0x5bb2782),
 (0x5bb24ef, 0x5bb2752),
 (0x5bb2506, 0x5bb27d0),
 (0x5bb251c, 0x5bb27d0),
 (0x5bb2560, 0x5bb27d0),
 (0x5bb256e, 0x5bb29cc),
 (0x5bb258b, 0x5bb25de),
 (0x5bb258d, 0x5bb298a),
 (0x5bb25e0, 0x5bb29c1),
 (0x5bb260e, 0x5bb264a),
 (0x5bb263b, 0x5bb25a0),
 (0x5bb2645, 0x5bb25a9),
 (0x5bb2657, 0x5bb2694),
 (0x5bb2660, 0x5bb2701),
 (0x5bb266b, 0x5bb26c4),
 (0x5bb267a, 0x5bb2701),
 (0x5bb2690, 0x5bb266d),
 (0x5bb2692, 0x5bb26c9),
 (0x5bb26b0, 0x5bb29c1),
 (0x5bb26bf, 0x5bb29c1),
 (0x5bb26d5, 0x5bb26ef),
 (0x5bb26da, 0x5bb26f3),
 (0x5bb26e2, 0x5bb2701),
 (0x5bb26eb, 0x5bb26dc),
 (0x5bb26ed, 0x5bb26f3),
 (0x5bb26f5, 0x5bb2701),
 (0x5bb2723, 0x5bb28ea),
 (0x5bb2732, 0x5bb29cc),
 (0x5bb274c, 0x5bb2a0a),
 (0x5bb2754, 0x5bb2740),
 (0x5bb2758, 0x5bb27a0),
 (0x5bb2766, 0x5bb2752),
 (0x5bb2768, 0x5bb27a0),
 (0x5bb277c, 0x5bb2a0a),
 (0x5bb2784, 0x5bb2770),
 (0x5bb2788, 0x5bb28ef),
 (0x5bb2790, 0x5bb27a0),
 (0x5bb279e, 0x5bb2782),
 (0x5bb27c2, 0x5bb24f4),
 (0x5bb27d7, 0x5bb2850),
 (0x5bb27e3, 0x5bb34e9),
 (0x5bb27ec, 0x5bb34cb),
 (0x5bb2802, 0x5bb34da),
 (0x5bb281c, 0x5bb286a),
 (0x5bb2825, 0x5bb2875),
 (0x5bb2843, 0x5bb27d0),
 (0x5bb284e, 0x5bb27d0),
 (0x5bb2863, 0x5bb27e9),
 (0x5bb2865, 0x5bb34e9),
 (0x5bb2873, 0x5bb281e),
 (0x5bb2884, 0x5bb28c2),
 (0x5bb28af, 0x5bb294b),
 (0x5bb28bd, 0x5bb294f),
 (0x5bb28e4, 0x5bb2565),
 (0x5bb28ea, 0x5bb29cc),
 (0x5bb28f6, 0x5bb24ce),
 (0x5bb290e, 0x5bb2940),
 (0x5bb2933, 0x5bb2920),
 (0x5bb2937, 0x5bb24e0),
 (0x5bb2944, 0x5bb2940),
 (0x5bb2946, 0x5bb24e0),
 (0x5bb296f, 0x5bb2573),
 (0x5bb2984, 0x5bb25de),
 (0x5bb2993, 0x5bb29c1),
 (0x5bb29bf, 0x5bb29a0),
 (0x5bb29d5, 0x5bb29e2),
 (0x5bb29e8, 0x5bb24b8),
 (0x5bb29ff, 0x5bb24e0),
 (0x5bb2a05, 0x5bb3471),
 (0x5bb2a13, 0x5bb3473),
 (0x5bb2a3f, 0x5bb2a70),
 (0x5bb2a6a, 0x5bb2f0d),
 (0x5bb2a78, 0x5bb2ad0),
 (0x5bb2a81, 0x5bb2a50),
 (0x5bb2a95, 0x5bb2ac0),
 (0x5bb2ab3, 0x5bb2aa0),
 (0x5bb2ab7, 0x5bb2a56),
 (0x5bb2ac4, 0x5bb2ac0),
 (0x5bb2ac6, 0x5bb2a56),
 (0x5bb2ad2, 0x5bb2aeb),
 (0x5bb2ae5, 0x5bb2a66),
 (0x5bb2b08, 0x5bb2c99),
 (0x5bb2b27, 0x5bb2b9c),
 (0x5bb2b32, 0x5bb3499),
 (0x5bb2b3b, 0x5bb34ab),
 (0x5bb2b4e, 0x5bb3487),
 (0x5bb2b67, 0x5bb2bb5),
 (0x5bb2b70, 0x5bb2bc0),
 (0x5bb2b8f, 0x5bb2b20),
 (0x5bb2b9a, 0x5bb2b20),
 (0x5bb2bae, 0x5bb2b38),
 (0x5bb2bb0, 0x5bb3499),
 (0x5bb2bbe, 0x5bb2b69),
 (0x5bb2bd6, 0x5bb2e68),
 (0x5bb2c10, 0x5bb2c1d),
 (0x5bb2c1b, 0x5bb2c22),
 (0x5bb2c44, 0x5bb2d08),
 (0x5bb2c58, 0x5bb2d25),
 (0x5bb2c67, 0x5bb2d29),
 (0x5bb2c92, 0x5bb2c70),
 (0x5bb2c94, 0x5bb2e90),
 (0x5bb2ca8, 0x5bb2b0e),
 (0x5bb2cbe, 0x5bb2b0e),
 (0x5bb2d03, 0x5bb2b0e),
 (0x5bb2d1f, 0x5bb2c5e),
 (0x5bb2d27, 0x5bb2d86),
 (0x5bb2d35, 0x5bb2e9b),
 (0x5bb2d3b, 0x5bb2ea6),
 (0x5bb2d80, 0x5bb2e90),
 (0x5bb2dae, 0x5bb2ded),
 (0x5bb2dde, 0x5bb2d40),
 (0x5bb2de8, 0x5bb2d49),
 (0x5bb2dff, 0x5bb2e68),
 (0x5bb2e0e, 0x5bb2ecf),
 (0x5bb2e17, 0x5bb2eb6),
 (0x5bb2e2d, 0x5bb2ecf),
 (0x5bb2e39, 0x5bb2e20),
 (0x5bb2e48, 0x5bb2eca),
 (0x5bb2e53, 0x5bb2ecf),
 (0x5bb2e5b, 0x5bb2ecf),
 (0x5bb2e64, 0x5bb2e55),
 (0x5bb2e66, 0x5bb2ecf),
 (0x5bb2e8e, 0x5bb2ef4),
 (0x5bb2e99, 0x5bb2ea6),
 (0x5bb2eae, 0x5bb2a5e),
 (0x5bb2eb4, 0x5bb2f14),
 (0x5bb2ec8, 0x5bb2e50),
 (0x5bb2ef2, 0x5bb2e90),
 (0x5bb2f09, 0x5bb2e9b),
 (0x5bb2f0b, 0x5bb2ea6),
 (0x5bb2f0f, 0x5bb3473),
 (0x5bb2f27, 0x5bb3471),
 (0x5bb2f47, 0x5bb2fbd),
 (0x5bb2f52, 0x5bb34f8),
 (0x5bb2f5b, 0x5bb3512),
 (0x5bb2f70, 0x5bb3505),
 (0x5bb2f89, 0x5bb2fd6),
 (0x5bb2f92, 0x5bb2fe8),
 (0x5bb2fb0, 0x5bb2f40),
 (0x5bb2fbb, 0x5bb2f40),
 (0x5bb2fcf, 0x5bb2f58),
 (0x5bb2fd1, 0x5bb34f8),
 (0x5bb2fe6, 0x5bb2f94),
 (0x5bb2ffb, 0x5bb311a),
 (0x5bb3016, 0x5bb3035),
 (0x5bb302f, 0x5bb3133),
 (0x5bb3048, 0x5bb3020),
 (0x5bb304c, 0x5bb312c),
 (0x5bb3059, 0x5bb3070),
 (0x5bb3060, 0x5bb3070),
 (0x5bb306c, 0x5bb3023),
 (0x5bb3073, 0x5bb352e),
 (0x5bb3081, 0x5bb3087),
 (0x5bb30cb, 0x5bb30ff),
 (0x5bb30e5, 0x5bb353d),
 (0x5bb30f7, 0x5bb3035),
 (0x5bb30fd, 0x5bb3133),
 (0x5bb3118, 0x5bb30cd),
 (0x5bb3127, 0x5bb31d9),
 (0x5bb3153, 0x5bb31ba),
 (0x5bb3166, 0x5bb3170),
 (0x5bb316c, 0x5bb3175),
 (0x5bb316e, 0x5bb31ba),
 (0x5bb3173, 0x5bb31ba),
 (0x5bb31bf, 0x5bb31d9),
 (0x5bb31c5, 0x5bb31e9),
 (0x5bb31d2, 0x5bb31f2),
 (0x5bb31d4, 0x5bb3317),
 (0x5bb31e7, 0x5bb31c7),
 (0x5bb31ec, 0x5bb3317),
 (0x5bb321d, 0x5bb325e),
 (0x5bb325c, 0x5bb3230),
 (0x5bb3262, 0x5bb3317),
 (0x5bb3311, 0x5bb3270),
 (0x5bb3333, 0x5bb34bd),
 (0x5bb33ad, 0x5bb3416),
 (0x5bb33dd, 0x5bb3411),
 (0x5bb340c, 0x5bb33d0),
 (0x5bb3438, 0x5bb3458),
 (0x5bb343d, 0x5bb351f),
 (0x5bb3456, 0x5bb3430),
 (0x5bb345c, 0x5bb3471),
 (0x5bb3494, 0x5bb354a),
 (0x5bb34a6, 0x5bb354a),
 (0x5bb34b8, 0x5bb354a),
 (0x5bb34c6, 0x5bb3339),
 (0x5bb34d8, 0x5bb354a),
 (0x5bb34e7, 0x5bb354a),
 (0x5bb34f6, 0x5bb354a),
 (0x5bb352c, 0x5bb354a),
 (0x5bb353b, 0x5bb354a),
 (0x5bb354c, 0x5bb3556),
 (0x5bb354e, 0x5bb35ac),
 (0x5bb3550, 0x5bb35ac),
 (0x5bb3552, 0x5bb35ca),
 (0x5bb3554, 0x5bb35ca),
 (0x5bb3565, 0x5bb357c),
 (0x5bb358b, 0x5bb35a0),
 (0x5bb35a8, 0x5bb35ac),
 (0x5bb35aa, 0x5bb35ca),
 (0x5bb35b5, 0x5bb35c2),
 (0x5bb35d6, 0x5bb35dd))

EXPECTED_RECORDS = {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
 'bodies': {'timed_wait': {'bytes': 4525,
                           'instructions': 1164,
                           'instructions_excluding_nop_padding': 1144,
                           'range': '0x5bb2440..0x5bb35ed',
                           'ret': '0x5bb3486',
                           'sha256': '4f25e4444597bae4621a1bbb55307355749ce1e2e970efdb90f4e47ed0de9f19'}},
 'census': {'callers_e8': 0,
            'callers_got_0x64e0ff0': 40,
            'e8_clock_0x5c842e0': 3,
            'e8_grow_0x5bb5450': 1,
            'e8_remaining_0x5c84210': 2,
            'e8_timeout_0x5bb3ca0': 2,
            'e8_tls_check_0x5bb5130': 2,
            'e8_unwind_resume': 4,
            'got_cleanup_0x64ec150': 10,
            'got_ctor_0x64ec170': 2,
            'got_deadline_add_0x64ec178': 1,
            'got_dealloc_0x64df4a0': 3,
            'got_helper_0x64ec160': 3,
            'got_memcpy_0x64df508': 1,
            'got_sched_yield_0x64e1558': 2,
            'got_syscall_0x64e06b8_direct': 3,
            'got_table_create_0x64ec158': 3,
            'syscall_register_indirect': 2},
 'component': 'base/src/lu.rs conversion context, timed wait FDE 0x5bb2440',
 'deadline_add': {'address': '0x5ca94e0',
                  'bytes': 72,
                  'call_site': '0x5bb31ac',
                  'got': '0x64ec178'},
 'deadline_sentinel': {'hex': '0x3b9aca00',
                       'untimed_when_nanos_equals': 1000000000},
 'drain': {'accumulator_seed': 20,
           'entry_bytes': 24,
           'grow_call': '0x5bb5450',
           'grow_site': '0x5bb30ff',
           'inline_capacity_entries': 8,
           'relocation_memcpy_bytes': 176,
           'slot_bit0_clear': '0x5bb31d9',
           'wake_flag_set_site': '0x5bb3067',
           'xadd_minus_10': '0x5bb2f14'},
 'futex_sites': {'nr': 202,
                 'timed_first': '0x5bb25d5',
                 'timed_second': '0x5bb2d75',
                 'total': 5,
                 'untimed_first_register_indirect': '0x5bb29b7',
                 'untimed_second_register_indirect': '0x5bb2c8a',
                 'wait_op': '0x80',
                 'wake': '0x5bb33f4',
                 'wake_op': '0x81'},
 'got_resolutions': {'0x64e0ff0': '0x5bb2440',
                     '0x64ec148': '0x64fff28',
                     '0x64ec150': '0x5bb66b0',
                     '0x64ec158': '0x5bb6400',
                     '0x64ec160': '0x5bb6790',
                     '0x64ec168': '0x64fff20',
                     '0x64ec170': '0x5bb6070',
                     '0x64ec178': '0x5ca94e0'},
 'inviting_prior': {'packet': 189, 'pr': 2197},
 'signature': {'args': 'rdi = slot pointer, rsi = deadline seconds, edx = '
                       'deadline nanoseconds',
               'returns': 'u8: 0 = drain complete / timeout exit, 1 = slot '
                          'word below 0x10 in second spin loop'},
 'spin_loops': {'first': {'or1_cmpxchg': ['0x5bb275d', '0x5bb2795'],
                          'or8_cmpxchg': ['0x5bb2747', '0x5bb2777'],
                          'range': '0x5bb24a8..0x5bb27cf',
                          'rounds': 10,
                          'yield': '0x5bb24d4'},
                'second': {'below_0x10_return_1': '0x5bb2f0d',
                           'or2_cmpxchg': '0x5bb2ad7',
                           'range': '0x5bb2a70..0x5bb2b0e',
                           'rounds': 10,
                           'yield': '0x5bb2a50'}},
 'target': {'node': 115,
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032},
 'waiter_node': {'first_phase_home': '[rsp+0x138] (constructor 0x5bb6070, '
                                     'refcount GOT 0x64ec168)',
                 'layout': {'+0x0': 'key (slot, or slot|1 in second phase)',
                            '+0x10': 'status word (first-phase exit tests '
                                     '== 1)',
                            '+0x18': '8 at enqueue',
                            '+0x20': 'futex word, 1 while waiting',
                            '+0x24': 'has-deadline byte (edx != 10^9)',
                            '+0x8': 'list link, 0 at enqueue'},
                 'second_phase_home': 'TLS struct (fs:0 - 0x4d8)'},
 'xorshift': {'magic': '0x431bde83',
              'mod': 1000000,
              'seed_field': '[bucket+0x28]',
              'shift': 50,
              'shifts': [13, 17, 5]}}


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
    if type(value) is not bytes and type(value) is not bytearray:
        raise ValueError("%s must be exact bytes/bytearray: %r"
                         % (what, type(value).__name__))
    return bytes(value)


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
        # an FDE byte count, 82.0 is not a callerA byte
        # total).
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
    if start is None and end is None:
        start, end = BODY_LO, BODY_HI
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







def _hex_exhibit(raw, what="fde2440.hex"):
    """Exact hex exhibit, as recorded: lowercase unspaced hex on
    one line plus one newline, pinned length and digest.  The old
    reader ran bytes.fromhex over read_text().strip(), so upper
    case, embedded spaces and re-wrapped lines all aliased the
    recorded spelling."""
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not re.fullmatch(r"[0-9a-f]+\n", text):
        raise ValueError(
            "%s is not one line of lowercase unspaced hex" % what)
    claimed = bytes.fromhex(text[:-1])
    if len(claimed) != BODY_HI - BODY_LO:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _validate_tables():
    _path(str(ROOT), "repo path"); _path(PACKET_DIR, "packet path")
    _path(str(PACKET), "packet path"); _path(str(NODE), "binary path")
    _path(str(RECORDS), "records path")
    if SLUG != 'RE-001-node115-lu-timed-wait':
        raise ValueError("SLUG table is not exact")
    if (TARGET_SIZE, BIN_SIZE) != (105896032, 105896032):
        raise ValueError("expected binary size is not exact")
    if TARGET_SHA != BIN_SHA256 or not re.fullmatch(
            r"[0-9a-f]{64}", TARGET_SHA):
        raise ValueError("expected binary digest is not exact")
    if (BODY_LO, BODY_HI, RET_SITE) != (0x5BB2440, 0x5BB35ED,
                                        0x5BB3486):
        raise ValueError("body range table is not exact")
    _range_pair(BODY_LO, BODY_HI, "body range")
    if BODY_HI - BODY_LO != 4525 or not re.fullmatch(
            r"[0-9a-f]{64}", BODY_SHA):
        raise ValueError("body identity table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8,
                                              60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if (GOT_CLEANUP, GOT_CREATE, GOT_HELPER, GOT_CTOR,
            GOT_DEADLINE_ADD, GOT_SYSCALL, GOT_YIELD, GOT_SELF) != (
            0x64EC150, 0x64EC158, 0x64EC160, 0x64EC170, 0x64EC178,
            0x64E06B8, 0x64E1558, 0x64E0FF0):
        raise ValueError("GOT slot table is not exact")
    if (STRICT_COUNT, CONTINUATION_COUNT, NOP_COUNT) != (1090, 74, 13):
        raise ValueError("exhibit count table is not exact")
    if REG_INDIRECT_CALLS != (0x5BB29B7, 0x5BB2C8A):
        raise ValueError("register-indirect call table is not exact")
    if type(NEEDLES) is not list or len(NEEDLES) != 16:
        raise ValueError("NEEDLES table is not exact")
    for row in NEEDLES:
        if type(row) is not tuple or len(row) != 3:
            raise ValueError("NEEDLES table is not exact")
        va, needle, name = row
        _va(va, "needle site"); _label(name, "needle name")
        if not BODY_LO <= va < BODY_HI or not re.fullmatch(
                r"(?:[0-9a-f]{2})+", needle) \
                or va + len(needle) // 2 > BODY_HI:
            raise ValueError("NEEDLES table is not exact")
    if [row[0] for row in NEEDLES] != sorted(row[0] for row in NEEDLES):
        raise ValueError("NEEDLES table is not exact")
    for table, what, count in ((CALL_SITES, "call", 57),
                               (JUMPS, "jump", 206)):
        if type(table) is not tuple or len(table) != count:
            raise ValueError(what + " table is not exact")
        sites = []
        for row in table:
            site = row[0] if type(row) is tuple else row
            _va(site, what + " site")
            if not BODY_LO <= site < BODY_HI:
                raise ValueError(what + " site is outside the body")
            if type(row) is tuple:
                if len(row) != 2:
                    raise ValueError(what + " table is not exact")
                _va(row[1], what + " target")
                if not BODY_LO <= row[1] < BODY_HI:
                    raise ValueError(what + " target is outside the body")
            sites.append(site)
        if sites != sorted(sites) or len(set(sites)) != len(sites):
            raise ValueError(what + " table is not exact")
    if RET_SITE not in [row[0] for row in NEEDLES]:
        raise ValueError("ret site is not a needle")
    for table, what, total in ((GOT_SCAN, "GOT census", 40),
                               (E8_SCAN, "E8 census", 14)):
        if type(table) is not dict or sum(table.values()) != total:
            raise ValueError(what + " table is not exact")
        for slot, count in table.items():
            _va(slot, what + " slot")
            _int(count, what + " count", 1, _U64)
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 8
            or len(set(MANIFEST_NAMES)) != 8 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census, GOT resolution or bookkeeping
    string is refused instead of agreed on the body byte count
    and sha the old verifier happened to read."""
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


def _objdump_lines(packet):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier never read this exhibit at all."""
    packet = _packet_dir(packet)
    text = _decode_text(
        _read_file(packet / "fde2440.objdump.txt",
                   "fde2440.objdump.txt"),
        "fde2440.objdump.txt")
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("fde2440.objdump.txt ending is not exact")
    return text[:-1].split("\n")


def _check_packet(packet):
    """Packet exhibit/records identity, without the binary:
    (records, pinned body bytes, objdump lines) after exact
    validation.  Needles are checked on the pinned bytes first,
    so each corruption control fails at its own check."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    _require(records["target"] == {"node": 115, "sha256": TARGET_SHA,
                                    "size": TARGET_SIZE},
             "records target identity is not exact")
    _require(records["bodies"]["timed_wait"]["bytes"]
             == BODY_HI - BODY_LO
             and records["bodies"]["timed_wait"]["sha256"] == BODY_SHA
             and records["bodies"]["timed_wait"]["range"]
             == "0x5bb2440..0x5bb35ed"
             and records["bodies"]["timed_wait"]["ret"] == "0x5bb3486",
             "records body identity is not exact")
    claimed = _hex_exhibit(
        _read_file(packet / "fde2440.hex", "fde2440.hex"))
    for va, needle, name in NEEDLES:
        off = va - BODY_LO
        _require(claimed[off:off + len(needle) // 2]
                 == bytes.fromhex(needle),
                 "fde2440.hex missing %s at body offset %s"
                 % (name, hex(off)))
    _require(hashlib.sha256(claimed).hexdigest() == BODY_SHA,
             "fde2440.hex sha mismatch")
    _require(claimed[RET_SITE - BODY_LO] == 0xC3,
             "ret misplaced (expected c3 at body offset 0x1046)")
    lines = _objdump_lines(packet)
    _require(len(_instruction_addrs(lines)) == STRICT_COUNT,
             "objdump strict count is not exact")
    _require(sum(1 for line in lines if _CONT_RE.match(line))
             == CONTINUATION_COUNT,
             "objdump continuation count is not exact")
    rows = _exhibit_tuples(lines, BODY_LO, BODY_HI, claimed)
    _require(len(rows) == STRICT_COUNT,
             "objdump row count is not exact")
    calls, jumps, rets = _parse_body(lines, claimed, BODY_LO, BODY_HI)
    _require(calls == list(CALL_SITES),
             "exhibited call sites are not exact")
    _require(jumps == list(JUMPS), "exhibited jumps are not exact")
    _require(rets == [RET_SITE],
             "ret sites: %s" % [hex(x) for x in rets])
    _require(sum(1 for row in rows if row[2].startswith("nop"))
             == NOP_COUNT, "nop count is not exact")
    reg_indirect = []
    for addr_text, byte_text, mnemonic, operands in rows:
        if mnemonic != "call":
            continue
        addr = int(addr_text, 16)
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if shown[:2] == b"\xff\x15":
            slot = addr + 6 + struct.unpack("<i", shown[2:6])[0]
            _require(("# %x" % slot) in operands,
                     "GOT call comment slot is not exact at %#x" % addr)
        elif shown[0] != 0xE8:
            reg_indirect.append(addr)
    _require(reg_indirect == list(REG_INDIRECT_CALLS),
             "register-indirect call sites are not exact")
    return records, claimed, lines


def _body_census(body):
    """(GOT slot counts, recorded-target E8 counts) by opcode scan
    over the body, old semantics exactly: scan starts in
    [0, len(body) - 6), every displacement verified."""
    body = _data(body, "body bytes")
    if len(body) != BODY_HI - BODY_LO:
        raise ValueError("body length is not exact")
    got = {}
    e8 = {target: 0 for target in E8_SCAN}
    for i in range(len(body) - 6):
        if body[i] == 0xFF and body[i + 1] == 0x15:
            disp = struct.unpack_from("<i", body, i + 2)[0]
            slot = BODY_LO + i + 6 + disp
            got[slot] = got.get(slot, 0) + 1
        if body[i] == 0xE8:
            rel = struct.unpack_from("<i", body, i + 1)[0]
            target = BODY_LO + i + 5 + rel
            if target in e8:
                e8[target] += 1
    return got, e8


def _caller_census(text):
    """(direct E8 callers, GOT-self sites) over one exact .text
    slice, old opcode-scan semantics exactly (E8 first, GOT
    indirect only in the elif, starts in [0, len(text) - 6))."""
    text = _data(text, ".text slice")
    if len(text) != TEXT_SIZE:
        raise ValueError(".text slice length is not exact")
    e8_self = 0
    got_self = 0
    for i in range(len(text) - 6):
        b = text[i]
        if b == 0xE8:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if TEXT_VA + i + 5 + rel == BODY_LO:
                e8_self += 1
        elif b == 0xFF and text[i + 1] == 0x15:
            disp = struct.unpack_from("<i", text, i + 2)[0]
            if TEXT_VA + i + 6 + disp == GOT_SELF:
                got_self += 1
    return e8_self, got_self


def _e8_census(text, base_va, targets):
    """{target: hit count} for direct E8 rel32 entries over one
    exact slice, recomputed by opcode scan with every
    displacement verified."""
    text = _data(text, ".text slice")
    _va(base_va, ".text base address")
    if type(targets) is not list and type(targets) is not tuple:
        raise ValueError("census targets must be an exact list/tuple")
    hits = {}
    for target in targets:
        _va(target, "census target")
        if target in hits:
            raise ValueError("census target is duplicated")
        hits[target] = 0
    pos = 0
    while True:
        pos = text.find(b"\xe8", pos)
        if pos < 0 or pos + 5 > len(text):
            break
        rel = struct.unpack_from("<i", text, pos + 1)[0]
        target = base_va + pos + 5 + rel
        if target in hits:
            hits[target] += 1
        pos += 1
    return hits


def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed; a lone-surrogate
    # message is not exact text either and is refused the same way.
    if type(msg) is not str or any(
            0xD800 <= ord(c) <= 0xDFFF for c in msg):
        raise ValueError('fail requires exact str message')
    print(f"FAIL: {msg}")
    sys.exit(1)


def main():
    try:
        _validate_tables()
        records, pinned, _lines = _check_packet(PACKET)
        if records["bodies"]["timed_wait"]["bytes"] != BODY_HI - BODY_LO:
            fail("records body byte count mismatch (4525 expected)")
        if records["bodies"]["timed_wait"]["sha256"] != BODY_SHA:
            fail("records body sha mismatch")

        data = _read_file(NODE, "binary")
        if len(data) != TARGET_SIZE:
            fail(f"node size {len(data)} != {TARGET_SIZE}")
        if hashlib.sha256(data).hexdigest() != TARGET_SHA:
            fail("node digest mismatch")
        sections = _sections(data)
        if sections[".text"][:3] != (TEXT_VA, TEXT_OFF, TEXT_SIZE):
            fail(".text slice is not exact")
        if sections[".rela.dyn"][1:3] != (RELA_OFF, RELA_SIZE):
            fail(".rela.dyn slice is not exact")
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fde_set = set(_parse_eh_frame(
            data[eh_off:eh_off + eh_size], eh_addr))
        if (BODY_LO, BODY_HI) not in fde_set:
            fail("eh_frame FDE bounds are not exact")
        rela = {}
        for offset, info, addend in _rela_entries(data):
            if offset in rela:
                raise ValueError(
                    "duplicate relocation offset: %#x" % offset)
            rela[offset] = (info, addend)
        if len(rela) != EXPECT_RELA:
            fail("rela.dyn entries are not exact")
        for slot_text, target_text in \
                records["got_resolutions"].items():
            slot = int(slot_text, 16)
            entry = rela.get(slot)
            if entry is None or entry[0] != 8 \
                    or entry[1] != int(target_text, 16):
                fail("GOT resolution %s is not exact" % slot_text)

        body = data[BODY_LO - 0x1000:BODY_HI - 0x1000]
        if len(body) != BODY_HI - BODY_LO:
            fail("body length mismatch")
        if hashlib.sha256(body).hexdigest() != BODY_SHA:
            fail("body hash mismatch")
        # Needle checks run on the pinned bytes first (in
        # _check_packet), so each corruption control fails at its
        # own check rather than at the equality check.
        def site(va):
            # bool/float or below-body va gives a negative offset that
            # indexes pinned/body from the tail (site(BODY_LO - 1) == -1).
            if type(va) is not int:
                raise TypeError('site requires exact int va')
            if va < BODY_LO:
                raise ValueError('site requires va >= BODY_LO')
            return va - BODY_LO
        needles = [
            (site(va), bytes.fromhex(needle), name)
            for va, needle, name in NEEDLES
        ]
        for off, needle, name in needles:
            if pinned[off:off + len(needle)] != needle:
                fail(f"fde2440.hex missing {name} at body offset {hex(off)}")
        if pinned != body:
            fail("fde2440.hex != binary body")
        if body[0x1046] != 0xC3:
            fail("ret misplaced (expected c3 at body offset 0x1046)")

        text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
        # GOT census inside the body: exact slot matches only.
        counts, e8_counts = _body_census(body)
        want = {GOT_CLEANUP: 10, GOT_CREATE: 3, GOT_HELPER: 3,
                GOT_CTOR: 2, GOT_DEADLINE_ADD: 1, GOT_SYSCALL: 3,
                GOT_YIELD: 2}
        for slot, n in want.items():
            if counts.get(slot, 0) != n:
                fail(f"GOT {hex(slot)} sites != {n} "
                     f"(got {counts.get(slot, 0)})")
        if counts != GOT_SCAN:
            fail("GOT census inside the body is not exact")
        if e8_counts != E8_SCAN:
            fail("E8 census inside the body is not exact")
        # Caller census for the body itself: 0 direct E8, 40
        # GOT-self sites.
        e8_self, got_self = _caller_census(text)
        if e8_self != 0:
            fail(f"direct E8 callers != 0 (got {e8_self})")
        if got_self != 40:
            fail(f"GOT caller sites != 40 (got {got_self})")
        if _check_manifest(PACKET) != 8:
            fail("MANIFEST entry count is not exact")
    except ValueError as exc:
        fail("identity reader: %s" % exc)
    print(f"Verified node #115 lu timed-wait packet: body 0x5bb2440..0x5bb35ed "
          f"(4525B, single ret), 5 futex sites, xorshift 13/17/5 mod 10^6, "
          f"0 direct callers, 40 GOT caller sites")
    return 0


if __name__ == "__main__":
    sys.exit(main())
