#!/usr/bin/env python3
"""Verify the RE-001-node115-lu-vtable-consumers packet against node #115.

Static only: reads the node binary and the packet files, never executes
the node. Exits non-zero on the first failed check.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the five
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and unchecked
spellings (the old verifier opened the binary and exhibits by
path following symlinks, assumed the va - 0x1000 / va - 0x2000 /
.rodata mappings and the .text slice without checking any of
them against the ELF, accepted each hex exhibit in any
case/spacing/wrapping bytes.fromhex would take, regex-scraped
mnemonics from the two drop-twin objdump exhibits and never read
the other three, never read records.json or the MANIFEST at
all, let a duplicate .rela.dyn offset overwrite an earlier
entry, and let a lone-surrogate fail() message through
unchecked).  The five exhibits are the consumer/drop FDEs
(consumer_caller2 224B/58 instructions, consumer_statemachine
535B/120 strict instructions plus 6 continuation byte lines --
the 126 recorded -- drop_dispatch 99B/35, the drop twins 135B/40
each; 39 calls, 29 jumps, one ret each): their stored objdump
rows tile each range exactly, their byte columns match the
single-line lowercase hex exhibits, direct call/jump targets and
every rip-relative comment target agree with their own
displacements, and the twin tag offsets, tail jumps to
0x15df190 and mnemonic skeletons are checked on the pinned
bytes.  .rela.dyn is read in-process (60723 entries, duplicate
offsets refused; both vtables' drop/method/Location slots and
the five recorded GOT resolutions are RELATIVE addends exactly,
the memcpy slot carries no RELATIVE addend as recorded, and
every exhibited GOT slot has a relocation), each body plus the
once shim and the caller-2 caller are required to be .eh_frame
FDEs exactly, and the vtable/Location structs are read through
section mappings validated against the ELF.  The whole-.text
lea census (vtable bases 2 + 2, fn slots 0 + 0) and E8 census
(consumers 1 + 1, twins 1 + 1, dispatch 25, worker 24) keep the
old opcode-scan semantics over the recorded .text slice.
fail() keeps its exact merged shape (SystemExit "FAIL: ...";
it now also refuses lone-surrogate messages), main() prints
the same two success lines and fails closed when the binary is
absent, and the sixteen-entry MANIFEST (count updated 15 -> 16
for the appended identity test) is checked exactly.  Importing
this module mutates nothing and reads nothing.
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



SLUG = 'RE-001-node115-lu-vtable-consumers'
TOOL = Path(__file__).resolve()
ROOT = TOOL.parents[1]
PACKET = ROOT / "research" / "work-items" / SLUG
PACKET_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "research", "work-items", SLUG)
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"

NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_SIZE = 105896032
TARGET_SHA = NODE_SHA
TARGET_SIZE = NODE_SIZE

BODIES = {
    "consumer_caller2": (0x15D6230, 0x15D6310,
                         "4982a51852ff7709fdd0d104296add56d533678116639b9e048b58dd98c9958a"),
    "consumer_statemachine": (0x15D2FB0, 0x15D31C7,
                              "8b9ec6864d1b6d12a4966512a7032e37f85cf2d36231a9b8457a698153adc8a3"),
    "drop_dispatch": (0x15DACD0, 0x15DAD33,
                      "f2bec9916cea0d6777f085c003c668dc9c6bda5537e22b77432fbd4420295aad"),
    "drop_caller2": (0x15E04B0, 0x15E0537,
                     "b0ae26f9b7b2bbc3aabb3870508f6e021f4ee9623d99a60f9b1181f711299193"),
    "drop_statemachine": (0x15D9CA0, 0x15D9D27,
                          "48a28e67e9de8132092d95a6e3e456d14ddc7e80a37a6186f8153a3d75aac505"),
}
# name -> (strict rows, continuation lines, recorded instructions, ret)
EXHIBITS = {
    "consumer_caller2": (58, 0, 58, 0x15D6297),
    "consumer_statemachine": (120, 6, 126, 0x15D3174),
    "drop_dispatch": (35, 0, 35, 0x15DAD1C),
    "drop_caller2": (40, 0, 40, 0x15E04F7),
    "drop_statemachine": (40, 0, 40, 0x15D9CE7),
}

# (vtable base, drop addend, size, align, method addend, location slot,
#  line, column)
VTABLES = [
    (0x64012E8, 0x15E04B0, 160, 8, 0x15D5B00, 0x6401308, 159, 64),
    (0x64014A8, 0x15D9CA0, 168, 8, 0x15D6E00, 0x64014C8, 220, 26),
]

GOT_EXPECTED = {
    0x64DF480: 0x6355830,   # allocator
    0x64DF4A0: 0x635DE30,   # deallocator used by drop_dispatch
    0x64DF9F0: 0x5C87D50,   # once helper, shared with #185
    0x64DFDC8: 0x5CE8DA0,   # drop helper, shared with #183
    0x64DFDB8: 0x5CE86D0,   # drop helper, shared with #183
}
MEMCPY_SLOT = 0x64DF508  # dynamic symbol; no RELATIVE addend

LEA_EXPECTED = {
    0x64012E8: [0x15D6272, 0x15D62E0],
    0x64014A8: [0x15D3076, 0x15D3136],
    0x6401300: [],
    0x64014C0: [],
}

E8_EXPECTED = {
    0x15D2FB0: [0x15D869B],
    0x15D6230: [0x1534F75],
    0x15E04B0: [0x15D62FD],
    0x15D9CA0: [0x15D31A1],
    0x15DACD0: None,  # count only: 25
    0x15D6730: None,  # count only: 24
}
E8_COUNTS = {0x15DACD0: 25, 0x15D6730: 24}

TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
TAIL_TARGET = 0x15DF190
LOCATION_FILE = b"base/src/lu.rs"
# Once shim and the caller-2 consumer's direct caller, recorded
# as FDE ranges in records.json.
EXTRA_FDES = ((0x15D8690, 0x15D86A2), (0x1534ED0, 0x1534FEB))
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "consumer_caller2.hex", "consumer_caller2.objdump.txt",
    "consumer_statemachine.hex", "consumer_statemachine.objdump.txt",
    "drop_dispatch.hex", "drop_dispatch.objdump.txt",
    "drop_caller2.hex", "drop_caller2.objdump.txt",
    "drop_statemachine.hex", "drop_statemachine.objdump.txt",
    "../../../tools/node115_lu_vtable_consumers.py",
    "../../../tests/test_node115_lu_vtable_consumers.py",
    "../../../tests/test_node115_lu_vtable_consumers_identity.py",
]

CALL_SITES = {'consumer_caller2': (22897225,
                      22897250,
                      22897287,
                      22897314,
                      22897365,
                      22897386,
                      22897393,
                      22897405,
                      22897413,
                      22897418),
 'consumer_statemachine': (22884384,
                           22884433,
                           22884464,
                           22884491,
                           22884509,
                           22884580,
                           22884629,
                           22884656,
                           22884683,
                           22884701,
                           22884735,
                           22884750,
                           22884769,
                           22884787,
                           22884796,
                           22884801),
 'drop_caller2': (22938856, 22938881, 22938916, 22938924, 22938929),
 'drop_dispatch': (22916326, 22916390, 22916398),
 'drop_statemachine': (22912216, 22912241, 22912276, 22912284, 22912289)}
JUMPS = {'consumer_caller2': ((22897234, 22897304),
                      (22897264, 22897322),
                      (22897371, 22897266),
                      (22897391, 22897410)),
 'consumer_statemachine': ((22884301, 22884743),
                           (22884442, 22884725),
                           (22884499, 22884515),
                           (22884638, 22884725),
                           (22884691, 22884707),
                           (22884759, 22884774),
                           (22884777, 22884793)),
 'drop_caller2': ((22938811, 22938864),
                  (22938820, 22938864),
                  (22938829, 22938864),
                  (22938845, 22938872),
                  (22938854, 22938887),
                  (22938862, 22938887),
                  (22938879, 22938887),
                  (22938901, 22933904)),
 'drop_dispatch': ((22916321, 22916328), (22916335, 22916375)),
 'drop_statemachine': ((22912171, 22912224),
                       (22912180, 22912224),
                       (22912189, 22912224),
                       (22912205, 22912232),
                       (22912214, 22912247),
                       (22912222, 22912247),
                       (22912239, 22912247),
                       (22912261, 22933904))}

EXPECTED_RECORDS = {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
 'claimed_bodies': [{'bytes': 224,
                     'cie': '0x103d604',
                     'fde_section_offset': '0x3b4240',
                     'instructions': 58,
                     'lsda': '0x182450',
                     'name': 'consumer_caller2',
                     'range': ['0x15d6230', '0x15d6310'],
                     'sha256': '4982a51852ff7709fdd0d104296add56d533678116639b9e048b58dd98c9958a'},
                    {'bytes': 535,
                     'cie': '0x103d604',
                     'fde_section_offset': '0x3b3f64',
                     'instructions': 126,
                     'lsda': '0x1821c0',
                     'name': 'consumer_statemachine',
                     'range': ['0x15d2fb0', '0x15d31c7'],
                     'sha256': '8b9ec6864d1b6d12a4966512a7032e37f85cf2d36231a9b8457a698153adc8a3'},
                    {'bytes': 99,
                     'cie': '0x103d604',
                     'fde_section_offset': '0x3b4eec',
                     'instructions': 35,
                     'lsda': '0x182e44',
                     'name': 'drop_dispatch',
                     'range': ['0x15dacd0', '0x15dad33'],
                     'sha256': 'f2bec9916cea0d6777f085c003c668dc9c6bda5537e22b77432fbd4420295aad'},
                    {'bytes': 135,
                     'cie': '0x103d604',
                     'fde_section_offset': '0x3b69e0',
                     'instructions': 40,
                     'lsda': '0x183d0c',
                     'name': 'drop_caller2',
                     'range': ['0x15e04b0', '0x15e0537'],
                     'sha256': 'b0ae26f9b7b2bbc3aabb3870508f6e021f4ee9623d99a60f9b1181f711299193'},
                    {'bytes': 135,
                     'cie': '0x103d604',
                     'fde_section_offset': '0x3b49e8',
                     'instructions': 40,
                     'lsda': '0x182ba0',
                     'name': 'drop_statemachine',
                     'range': ['0x15d9ca0', '0x15d9d27'],
                     'sha256': '48a28e67e9de8132092d95a6e3e456d14ddc7e80a37a6186f8153a3d75aac505'}],
 'e8_census': [{'in_fde': '0x15d8690..0x15d86a2',
                'role': 'consumer_statemachine',
                'sites': ['0x15d869b'],
                'target': '0x15d2fb0'},
               {'in_fde': '0x1534ed0..0x1534feb',
                'role': 'consumer_caller2',
                'sites': ['0x1534f75'],
                'target': '0x15d6230'},
               {'in_fde': '0x15d6230..0x15d6310',
                'role': 'drop_twin_caller2',
                'sites': ['0x15d62fd'],
                'target': '0x15e04b0'},
               {'in_fde': '0x15d2fb0..0x15d31c7',
                'role': 'drop_twin_statemachine',
                'sites': ['0x15d31a1'],
                'target': '0x15d9ca0'},
               {'count': 25,
                'role': 'drop_dispatch',
                'target': '0x15dacd0'},
               {'count': 24,
                'role': 'shared worker',
                'target': '0x15d6730'}],
 'got_resolutions': [{'role': 'allocator (160/168/80/32-byte allocs)',
                      'slot': '0x64df480',
                      'target': '0x6355830'},
                     {'role': 'deallocator used by drop_dispatch with '
                              '(data, size, align)',
                      'slot': '0x64df4a0',
                      'target': '0x635de30'},
                     {'role': 'once helper, shared with #185',
                      'slot': '0x64df9f0',
                      'target': '0x5c87d50'},
                     {'role': 'drop helper, shared with #183 conversion '
                              'drop path',
                      'slot': '0x64dfdc8',
                      'target': '0x5ce8da0'},
                     {'role': 'drop helper, shared with #183 conversion '
                              'drop path',
                      'slot': '0x64dfdb8',
                      'target': '0x5ce86d0'},
                     {'role': 'memcpy (dynamic symbol, runtime-resolved; '
                              'no RELATIVE addend)',
                      'slot': '0x64df508',
                      'target': None}],
 'lea_sites': [{'in_fde': '0x15d6230..0x15d6310',
                'role': 'caller-2 vtable base',
                'sites': ['0x15d6272', '0x15d62e0'],
                'target': '0x64012e8'},
               {'in_fde': '0x15d2fb0..0x15d31c7',
                'role': 'state-machine vtable base',
                'sites': ['0x15d3076', '0x15d3136'],
                'target': '0x64014a8'},
               {'role': 'caller-2 fn slot direct',
                'sites': [],
                'target': '0x6401300'},
               {'role': 'state-machine fn slot direct',
                'sites': [],
                'target': '0x64014c0'}],
 'once_record': {'address': '0x6401200',
                 'fields': ['0',
                            '8',
                            '8',
                            'shim 0x15d8690 (REL)',
                            'consumer 0x15d2fb0 (REL)',
                            'once.rs string 0x44e31f (REL)',
                            '76',
                            '(159, 50)'],
                 'note': 'record semantics not fully decoded; the shim '
                         "adapts a cell pointer into the consumer's "
                         'pointer-to-pointer argument',
                 'shim': {'bytes': 18,
                          'calls_consumer_at': '0x15d869b',
                          'range': ['0x15d8690', '0x15d86a2']}},
 'open_points': ['the final [vtable+0x18] method invocation for these two '
                 'trait objects is not singled out: 4840 raw [reg+0x18] '
                 'indirect call/jmp sites exist binary-wide and none is '
                 'linked to these vtables by a static reference',
                 "the Q table's slot +0x8 (from #185) is still open: the "
                 'table address is runtime data and no static instance is '
                 'linked to the coop/proceed path',
                 'the once record 0x6401200 full semantics, the '
                 'format/parse call via GOT 0x64df6e8, and the 19-byte '
                 'forwarding shim 0x15ebba0 are not decoded',
                 "the caller-2 consumer's single direct caller (FDE "
                 '0x1534ed0..0x1534feb, site 0x1534f75) is not decoded'],
 'packet': 'RE-001-node115-lu-vtable-consumers',
 'prior_packets_cited_not_reclaimed': [{'packet': 'RE-001-node115-lu-f64-scaling',
                                        'pr': 2106,
                                        'role': 'conversion 0x15d5cb0, '
                                                'caller state machine '
                                                '0x15d6e00, caller-2 '
                                                '0x15d5b00, guard '
                                                '0x15d6ef0'},
                                       {'packet': 'RE-001-node115-lu-tag-meaning',
                                        'pr': 2125,
                                        'role': 'helper 0x5cf2d30, tag 1 '
                                                'vs 3 = empty-vs-set'},
                                       {'packet': 'RE-001-node115-lu-coop-context',
                                        'pr': 2137,
                                        'role': 'inviting prior packet: '
                                                'coop callee 0x5cf3b90, '
                                                'proceed 0x5cfc310, fn '
                                                'slots '
                                                '0x64014c0/0x6401300, next '
                                                'question answered here in '
                                                'part'}],
 'target': {'node': 115,
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032},
 'vtables': [{'base': '0x64012e8',
              'following_location': {'column': 64,
                                     'file': 'base/src/lu.rs',
                                     'file_slot_relative': '0x4326c1',
                                     'length': 14,
                                     'line': 159,
                                     'slot': '0x6401308'},
              'for': 'caller-2 0x15d5b00',
              'slots': {'align': 8,
                        'drop_relative': '0x15e04b0',
                        'method_relative': '0x15d5b00',
                        'size': 160}},
             {'base': '0x64014a8',
              'following_location': {'column': 26,
                                     'file': 'base/src/lu.rs',
                                     'file_slot_relative': '0x4326c1',
                                     'length': 14,
                                     'line': 220,
                                     'slot': '0x64014c8'},
              'for': 'state machine 0x15d6e00',
              'slots': {'align': 8,
                        'drop_relative': '0x15d9ca0',
                        'method_relative': '0x15d6e00',
                        'size': 168}}],
 'worker_handoff': {'bytes': 1733,
                    'note': 'cited as context from #183/#185 guard '
                            'context, not fully decoded here',
                    'observed': ['called as (rdi, rsi, edx=1, rcx=cloned '
                                 'struct, r8=vtable) from both consumers',
                                 'stores the (data, vtable) pair into heap '
                                 'task structures',
                                 'final call 0x15d60b0 with (string '
                                 "0x469bfb 'tokio_spawn_forever', length "
                                 '19, arg1, arg2, struct)',
                                 'two call [rax+0x20] sites (0x15d6a55, '
                                 '0x15d6bf2) run on a cmpxchg 0xcc->0x84 '
                                 "guarded singleton's +0x10 object, not on "
                                 'the lu vtables',
                                 'three landing-pad calls to drop_dispatch '
                                 '0x15dacd0 with (data, vtable)'],
                    'range': ['0x15d6730', '0x15d6df5']}}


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
# and the sixteen recorded MANIFEST entries.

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
        # This packet records exactly one null fact (the memcpy
        # GOT target) and no bool/float fact; those spellings
        # must not alias a recorded fact (false is not an FDE
        # byte count, 224.0 is not a consumer byte total).
        if value is not None:
            raise ValueError("%s must carry exact "
                             "dict/list/str/int/null values, not %s"
                             % (what, type(value).__name__))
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
    """MANIFEST.sha256 identity: the sixteen recorded entries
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









def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: lowercase unspaced hex on
    one line plus one newline, pinned length.  The old reader ran
    bytes.fromhex over read_text().strip(), so upper case,
    embedded spaces and re-wrapped lines all aliased the recorded
    spelling."""
    what = "%s.hex" % name
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not re.fullmatch(r"[0-9a-f]+\n", text):
        raise ValueError(
            "%s is not one line of lowercase unspaced hex" % what)
    claimed = bytes.fromhex(text[:-1])
    if len(claimed) != hi - lo:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _validate_tables():
    _path(str(ROOT), "repo path"); _path(PACKET_DIR, "packet path")
    _path(str(PACKET), "packet path"); _path(str(NODE), "binary path")
    if SLUG != 'RE-001-node115-lu-vtable-consumers':
        raise ValueError("SLUG table is not exact")
    if (NODE_SIZE, TARGET_SIZE) != (105896032, 105896032):
        raise ValueError("expected binary size is not exact")
    if NODE_SHA != TARGET_SHA or not re.fullmatch(
            r"[0-9a-f]{64}", NODE_SHA):
        raise ValueError("expected binary digest is not exact")
    if type(BODIES) is not dict or list(BODIES) != [
            "consumer_caller2", "consumer_statemachine",
            "drop_dispatch", "drop_caller2", "drop_statemachine"]:
        raise ValueError("BODIES table is not exact")
    for name, (lo, hi, sha) in BODIES.items():
        _label(name, "body name"); _range_pair(lo, hi, name + " range")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("BODIES digest table is not exact")
    if {name: (hi - lo) for name, (lo, hi, _s) in BODIES.items()} != {
            "consumer_caller2": 224, "consumer_statemachine": 535,
            "drop_dispatch": 99, "drop_caller2": 135,
            "drop_statemachine": 135}:
        raise ValueError("BODIES size table is not exact")
    if EXHIBITS != {
            "consumer_caller2": (58, 0, 58, 0x15D6297),
            "consumer_statemachine": (120, 6, 126, 0x15D3174),
            "drop_dispatch": (35, 0, 35, 0x15DAD1C),
            "drop_caller2": (40, 0, 40, 0x15E04F7),
            "drop_statemachine": (40, 0, 40, 0x15D9CE7)}:
        raise ValueError("EXHIBITS table is not exact")
    for name, (strict, cont, recorded, ret) in EXHIBITS.items():
        lo, hi, _sha = BODIES[name]
        if strict + cont != recorded or not lo <= ret < hi:
            raise ValueError("EXHIBITS table is not exact")
    if VTABLES != [
            (0x64012E8, 0x15E04B0, 160, 8, 0x15D5B00, 0x6401308,
             159, 64),
            (0x64014A8, 0x15D9CA0, 168, 8, 0x15D6E00, 0x64014C8,
             220, 26)]:
        raise ValueError("VTABLES table is not exact")
    if GOT_EXPECTED != {
            0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30,
            0x64DF9F0: 0x5C87D50, 0x64DFDC8: 0x5CE8DA0,
            0x64DFDB8: 0x5CE86D0}:
        raise ValueError("GOT resolution table is not exact")
    if MEMCPY_SLOT != 0x64DF508 or MEMCPY_SLOT in GOT_EXPECTED:
        raise ValueError("memcpy slot table is not exact")
    if LEA_EXPECTED != {
            0x64012E8: [0x15D6272, 0x15D62E0],
            0x64014A8: [0x15D3076, 0x15D3136],
            0x6401300: [], 0x64014C0: []}:
        raise ValueError("LEA census table is not exact")
    if E8_EXPECTED != {
            0x15D2FB0: [0x15D869B], 0x15D6230: [0x1534F75],
            0x15E04B0: [0x15D62FD], 0x15D9CA0: [0x15D31A1],
            0x15DACD0: None, 0x15D6730: None}:
        raise ValueError("E8 census table is not exact")
    if E8_COUNTS != {0x15DACD0: 25, 0x15D6730: 24}:
        raise ValueError("E8 count table is not exact")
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
    if TAIL_TARGET != 0x15DF190 or LOCATION_FILE != b"base/src/lu.rs":
        raise ValueError("tail/Location table is not exact")
    if EXTRA_FDES != ((0x15D8690, 0x15D86A2),
                      (0x1534ED0, 0x1534FEB)):
        raise ValueError("extra FDE table is not exact")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump")):
        if type(table) is not dict or set(table) != set(BODIES):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi, _sha = BODIES[name]
            if type(rows) is not tuple:
                raise ValueError(what + " table is not exact")
            sites = []
            for row in rows:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not lo <= site < hi:
                    raise ValueError(what + " site is outside its body")
                if type(row) is tuple:
                    if len(row) != 2:
                        raise ValueError(what + " table is not exact")
                    _va(row[1], what + " target")
                sites.append(site)
            if sites != sorted(sites) or len(set(sites)) != len(sites):
                raise ValueError(what + " table is not exact")
    if {name: len(rows) for name, rows in CALL_SITES.items()} != {
            "consumer_caller2": 10, "consumer_statemachine": 16,
            "drop_dispatch": 3, "drop_caller2": 5,
            "drop_statemachine": 5}:
        raise ValueError("call table is not exact")
    if {name: len(rows) for name, rows in JUMPS.items()} != {
            "consumer_caller2": 4, "consumer_statemachine": 7,
            "drop_dispatch": 2, "drop_caller2": 8,
            "drop_statemachine": 8}:
        raise ValueError("jump table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 16
            or len(set(MANIFEST_NAMES)) != 16 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census, vtable slot, GOT resolution or
    bookkeeping string is refused instead of never being read at
    all, as the old verifier left records.json."""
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


def _objdump_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier regex-scraped mnemonics from two of the five
    exhibits and never read the other three."""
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
    exact validation.  Each hex digest is checked before its
    objdump exhibit, so each corruption control fails at its own
    named check."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    _require(records["packet"] == SLUG
             and records["target"] == {
                 "node": 115, "sha256": NODE_SHA, "size": NODE_SIZE},
             "records target identity is not exact")
    claimed_bodies = {row["name"]: row
                      for row in records["claimed_bodies"]}
    _require(list(claimed_bodies) == list(BODIES),
             "records claimed bodies are not exact")
    for name, (lo, hi, sha) in BODIES.items():
        row = claimed_bodies[name]
        _require(row["range"] == [hex(lo), hex(hi)]
                 and row["bytes"] == hi - lo
                 and row["sha256"] == sha
                 and row["instructions"] == EXHIBITS[name][2],
                 "records %s identity is not exact" % name)
    _require({int(row["slot"], 16):
              (None if row["target"] is None
               else int(row["target"], 16))
              for row in records["got_resolutions"]}
             == {**GOT_EXPECTED, MEMCPY_SLOT: None},
             "records GOT resolutions are not exact")
    _require({int(row["target"], 16):
              [int(site, 16) for site in row["sites"]]
              for row in records["lea_sites"]} == LEA_EXPECTED,
             "records lea census is not exact")
    bodies, all_lines = {}, {}
    for name, (lo, hi, sha) in BODIES.items():
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s.hex sha mismatch" % name)
        lines = _objdump_lines(packet, name)
        strict, cont, recorded, ret = EXHIBITS[name]
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s.objdump.txt strict count is not exact" % name)
        _require(sum(1 for line in lines if _CONT_RE.match(line))
                 == cont,
                 "%s.objdump.txt continuation count is not exact"
                 % name)
        rows = _exhibit_tuples(lines, lo, hi, claimed)
        _require(len(rows) == strict,
                 "%s.objdump.txt row count is not exact" % name)
        calls, jumps, rets = _parse_body(lines, claimed, lo, hi)
        _require(calls == list(CALL_SITES[name]),
                 "%s exhibited call sites are not exact" % name)
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(rets == [ret],
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        # Every rip-relative comment target must agree with the
        # disp32 in its own byte column; GOT call/jmp slots are
        # collected for the relocation check in main().
        for addr_text, byte_text, mnemonic, operands in rows:
            match = re.search(r"# ([0-9a-f]+) <", operands)
            if match:
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                _require(len(shown) >= 4
                         and int(addr_text, 16) + len(shown)
                         + struct.unpack("<i", shown[-4:])[0]
                         == int(match.group(1), 16),
                         "%s comment target is not exact at %s"
                         % (name, addr_text))
        bodies[name] = claimed
        all_lines[name] = lines
    # Twin tag-shift: caller-2 drop checks [rdi+0x98/0x90/0x88],
    # state-machine drop checks [rdi+0xa0/0x98/0x90]; both end in
    # a tail jump to 0x15df190, checked on the pinned bytes.
    dc, ds = bodies["drop_caller2"], bodies["drop_statemachine"]
    _require(dc[6] == 0x98 and ds[6] == 0xA0,
             "twin first tag offsets are not 0x98 / 0xa0")
    for claimed, name in ((dc, "drop_caller2"),
                          (ds, "drop_statemachine")):
        lo = BODIES[name][0]
        jmp = claimed[0x65:0x65 + 5]
        _require(jmp[0] == 0xE9
                 and lo + 0x65 + 5
                 + struct.unpack_from("<i", jmp, 1)[0] == TAIL_TARGET,
                 "%s tail jump does not target 0x15df190" % name)
    # Twin mnemonic skeletons must match, from the strict rows.
    def mnemonics(name):
        lo, hi, _sha = BODIES[name]
        return [row[2] for row in _exhibit_tuples(
            all_lines[name], lo, hi, bodies[name])]
    _require(mnemonics("drop_caller2")
             == mnemonics("drop_statemachine"),
             "drop twin mnemonic sequences differ")
    return records, bodies, all_lines


def _got_slots(all_lines, bodies):
    """GOT slots named by exhibited ff15/ff25 rows, exact."""
    slots = set()
    for name, lines in all_lines.items():
        lo, hi, _sha = BODIES[name]
        for addr_text, byte_text, _mn, operands in _exhibit_tuples(
                lines, lo, hi, bodies[name]):
            shown = bytes.fromhex(byte_text.replace(" ", ""))
            if shown[:2] in (b"\xff\x15", b"\xff\x25"):
                slot = int(addr_text, 16) + 6 \
                    + struct.unpack("<i", shown[2:6])[0]
                _require(("# %x" % slot) in operands,
                         "GOT comment slot is not exact at %s"
                         % addr_text)
                slots.add(slot)
    return slots


def _lea_census(text, base_va, targets):
    """{target: lea sites} over one exact .text slice, old
    opcode-scan semantics exactly: REX 48/49/4c/4d 8d with a
    rip-relative modrm, every displacement verified."""
    text = _data(text, ".text slice")
    _va(base_va, ".text base address")
    if type(targets) is not list and type(targets) is not tuple:
        raise ValueError("census targets must be an exact list/tuple")
    hits = {}
    for target in targets:
        _va(target, "census target")
        if target in hits:
            raise ValueError("census target is duplicated")
        hits[target] = []
    for match in re.finditer(b"[\x48\x49\x4c\x4d]\x8d", text):
        i = match.start()
        if i + 7 > len(text) or (text[i + 2] & 0xC7) != 0x05:
            continue
        target = base_va + i + 7 \
            + struct.unpack_from("<i", text, i + 3)[0]
        if target in hits:
            hits[target].append(base_va + i)
    return hits


def _e8_census(text, base_va, targets):
    """{target: direct E8 caller sites} over one exact slice,
    recomputed by opcode scan with every displacement verified,
    old semantics exactly."""
    text = _data(text, ".text slice")
    _va(base_va, ".text base address")
    if type(targets) is not list and type(targets) is not tuple:
        raise ValueError("census targets must be an exact list/tuple")
    hits = {}
    for target in targets:
        _va(target, "census target")
        if target in hits:
            raise ValueError("census target is duplicated")
        hits[target] = []
    pos = 0
    while True:
        pos = text.find(b"\xe8", pos)
        if pos < 0 or pos + 5 > len(text):
            break
        target = base_va + pos + 5 \
            + struct.unpack_from("<i", text, pos + 1)[0]
        if target in hits:
            hits[target].append(base_va + pos)
        pos += 1
    return hits


def _va_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the
    old verifier assumed va - 0x1000 / va - 0x2000 / va without
    checking any of them against the ELF."""
    _va(va, what + " address")
    _int(size, what + " size", 1, _U64)
    hits = []
    for name, (addr, off, sec_size, _entsize) in sections.items():
        if addr - off == delta and addr <= va \
                and va + size <= addr + sec_size:
            hits.append((name, va - delta))
    if len(hits) != 1:
        raise ValueError("%s mapping is not exact" % what)
    return hits[0][1]


def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed; a lone-surrogate
    # message is not exact text either and is refused the same way.
    if type(msg) is not str or any(
            0xD800 <= ord(c) <= 0xDFFF for c in msg):
        raise ValueError('fail requires exact str message')
    try:
        msg.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('fail requires UTF-8 text message') from None
    raise SystemExit(f"FAIL: {msg}")


def main():
    try:
        _validate_tables()
        records, pinned, all_lines = _check_packet(PACKET)
        data = _read_file(NODE, "binary")
        if len(data) != NODE_SIZE:
            fail(f"node size {len(data)} != {NODE_SIZE}")
        if hashlib.sha256(data).hexdigest() != NODE_SHA:
            fail("node digest mismatch")
        sections = _sections(data)
        if sections[".text"][:3] != (TEXT_VA, TEXT_OFF, TEXT_SIZE):
            fail(".text slice is not exact")
        if sections[".rela.dyn"][1:3] != (RELA_OFF, RELA_SIZE):
            fail(".rela.dyn slice is not exact")
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fde_set = set(_parse_eh_frame(
            data[eh_off:eh_off + eh_size], eh_addr))
        for name, (lo, hi, _sha) in BODIES.items():
            if (lo, hi) not in fde_set:
                fail("eh_frame FDE bounds are not exact: %s" % name)
        for lo, hi in EXTRA_FDES:
            if (lo, hi) not in fde_set:
                fail("eh_frame FDE bounds are not exact: %#x" % lo)
        rela = {}
        for offset, info, addend in _rela_entries(data):
            if offset in rela:
                raise ValueError(
                    "duplicate relocation offset: %#x" % offset)
            rela[offset] = (info & 0xFFFFFFFF, addend)
        if len(rela) != EXPECT_RELA:
            fail("rela.dyn entries are not exact")

        def qword(va, what):
            off = _va_offset(sections, va, 8, 0x2000, what)
            return struct.unpack_from("<Q", data, off)[0]

        def resolve_slot(va, want=None):
            # Old semantics: a non-zero file qword wins, else the
            # RELATIVE addend.  Identity adds: a recorded target
            # must be the RELATIVE addend exactly (records name
            # these slots *_relative), never a file value alone.
            value = qword(va, "slot")
            entry = rela.get(va)
            if want is not None and (entry is None
                                     or entry != (8, want)):
                fail(f"slot {va:#x} relocation is not exact")
            if value:
                return value
            if entry is not None and entry[0] == 8:
                return entry[1]
            fail(f"slot {va:#x} has no RELATIVE relocation")

        for name, (lo, hi, sha) in BODIES.items():
            off = _va_offset(sections, lo, hi - lo, 0x1000, name)
            body = data[off:off + (hi - lo)]
            if len(body) != hi - lo \
                    or hashlib.sha256(body).hexdigest() != sha:
                fail(f"{name} body mismatch")
            if pinned[name] != body:
                fail(f"{name}.hex does not match binary body")

        for base, drop, size, align, method, loc_slot, line, col \
                in VTABLES:
            dv = resolve_slot(base, drop)
            if dv != drop:
                fail(f"vtable {base:#x} drop slot is {dv:#x}, "
                     f"expected {drop:#x}")
            sv = qword(base + 8, "vtable size")
            av = qword(base + 16, "vtable align")
            if sv != size or av != align:
                fail(f"vtable {base:#x} size/align are {sv}/{av}, "
                     f"expected {size}/{align}")
            mv = resolve_slot(base + 24, method)
            if mv != method:
                fail(f"vtable {base:#x} method slot is {mv:#x}, "
                     f"expected {method:#x}")
            # Following Location: file pointer -> "base/src/lu.rs",
            # len, line, column, through validated mappings.
            fv = resolve_slot(loc_slot, 0x4326C1)
            file_off = _va_offset(sections, fv, len(LOCATION_FILE),
                                  0, "location file string")
            fstr = data[file_off:file_off + len(LOCATION_FILE)]
            if fstr != LOCATION_FILE:
                fail(f"location file string at {fv:#x} is {fstr!r}")
            lv = qword(loc_slot + 8, "location length")
            pair = qword(loc_slot + 16, "location line/column")
            if lv != 14 or (pair & 0xFFFFFFFF) != line \
                    or (pair >> 32) != col:
                fail(f"location at {loc_slot:#x} is len={lv} "
                     f"line/col={pair:#x}")

        for slot, target in GOT_EXPECTED.items():
            value = resolve_slot(slot, target)
            if value != target:
                fail(f"GOT {slot:#x} resolves to {value:#x}, "
                     f"expected {target:#x}")
        # memcpy is dynamic-symbol resolved: a relocation entry
        # exists but carries no RELATIVE addend, as recorded.
        entry = rela.get(MEMCPY_SLOT)
        if entry is None or entry[0] == 8:
            fail("memcpy GOT slot relocation is not exact")
        for slot in _got_slots(all_lines, pinned):
            if slot not in rela:
                fail(f"exhibited GOT {slot:#x} has no relocation")

        text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
        lea = _lea_census(text, TEXT_VA, list(LEA_EXPECTED))
        for target, expected in LEA_EXPECTED.items():
            if lea[target] != expected:
                fail(f"lea sites for {target:#x} are "
                     f"{[hex(s) for s in lea[target]]}, "
                     f"expected {[hex(s) for s in expected]}")
        e8 = _e8_census(text, TEXT_VA, list(E8_EXPECTED))
        for target, expected in E8_EXPECTED.items():
            if expected is not None:
                if e8[target] != expected:
                    fail(f"E8 sites for {target:#x} are "
                         f"{[hex(s) for s in e8[target]]}, "
                         f"expected {[hex(s) for s in expected]}")
            elif len(e8[target]) != E8_COUNTS[target]:
                fail(f"E8 count for {target:#x} is "
                     f"{len(e8[target])}, "
                     f"expected {E8_COUNTS[target]}")
        if _check_manifest(PACKET) != 16:
            fail("MANIFEST entry count is not exact")
    except ValueError as exc:
        fail("identity reader: %s" % exc)
    print("Verified node #115 lu.rs vtable consumers packet: "
          "consumer_caller2 0x15d6230..0x15d6310 (224B), "
          "consumer_statemachine 0x15d2fb0..0x15d31c7 (535B), "
          "drop_dispatch 0x15dacd0..0x15dad33 (99B), "
          "drop twins 135B each")
    print("Vtables: 2 (160B caller-2, 168B state machine); "
          "lea sites: 2 + 2, fn-slot lea: 0 + 0; "
          "E8: consumers 1 + 1, twins 1 + 1, dispatch 25, worker 24")


if __name__ == "__main__":
    main()
