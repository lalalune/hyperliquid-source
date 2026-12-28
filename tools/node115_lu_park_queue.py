#!/usr/bin/env python3
"""Verifier for the RE-001-node115-lu-park-queue packet.

Byte reads only; the node binary is never executed.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn/.dynsym,
the objdump/hex exhibits, records.json and the MANIFEST are
parsed exactly in-process instead of by loose regexes, a
readelf subprocess and unchecked slices (the old verifier
never parsed the ELF sections or .eh_frame -- FDE bounds came
from records constants -- assumed the va - 0x1000 mapping,
compared the packet hex as a stripped string so an
upper-case, spaced or re-wrapped spelling was aliased
outright -- the recorded spelling here is one line of
lowercase unspaced hex with one trailing newline, preserved
exactly -- never read the stored objdump exhibits at all, so
their addresses, byte columns and tiling were checked
against nothing, agreed records.json only on the fields it
happened to read, resolved GOT slots by regex over readelf
text dropping unmatched lines, and opened every file by path
following symlinks).  The claimed FDE is park
0x5bb42e0..0x5bb4663 (899 bytes, 252 strict instructions,
ret 0x5bb45d5, futex-wake tail at 0x5bb45a6); the lookup
0x5bb4d00..0x5bb4f78 (632 bytes, 155 strict) and cleanup
0x5bb66b0..0x5bb678b (219 bytes, 56 strict) context exhibits
and the recorded timer FDE 0x5c842e0..0x5c843a9 are each
required to be an .eh_frame FDE exactly; 1750 exhibit bytes
/ 463 strict in all.  Exhibited call sites (park 10, lookup
10, cleanup 0; direct park 0x5bb42f1 -> lookup and
0x5bb445e -> timer), GOT-indirect call slots (park 8, lookup
8, cleanup 0), jumps (park 49, lookup 22, cleanup 12), rets
and nop counts (park 0, lookup 1, cleanup 1) are read from
tiled objdump rows whose byte columns match the exhibit
bytes and whose call/jump operand targets agree with their
displacements; the census is recomputed over .text (0 direct
E8 callers of park, 3 GOT-indirect sites through slot
0x64ec188), .rela.dyn is read in-process (60723 entries,
duplicate offset refused) with the recorded addends naming
park/cleanup and the syscall/clock_gettime import slots
resolved through .dynsym, and records.json is validated
exactly (float/null/bool spellings refused; this packet
records no such fact).  fail() and va2off() keep their exact
merged shapes; main() takes no argv, prints the same success
line, and exits 1 through fail() naming the failing check,
the ten-entry MANIFEST included.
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



ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-park-queue")
PACKET_DIR = PACKET
NODE = os.path.join(ROOT, "artifacts/node/115/hl-node")
BINARY = NODE
TARGET_SIZE = 105896032
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = TARGET_SIZE
BINARY_SHA256 = TARGET_SHA
PARK_LO, PARK_HI = 0x5BB42E0, 0x5BB4663
PARK_SHA = "15a928dcf95723b20a24cf6f2e8fed16118e2f4b0f3fbbe869dc6c6502d82c02"
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
FAILURES = []
EXHIBIT_NAMES = ("park", "lookup", "cleanup")
EXHIBITS = {'cleanup': (96167600,
             96167819,
             56,
             '07e5acee699b1717f2efc65eb632bff9494a25abcf533dd0295857525993312e'),
 'lookup': (96161024,
            96161656,
            155,
            '378177049f010512086faa19f4330e5d085e6a9c1e57eac068bb59d3f639a450'),
 'park': (96158432,
          96159331,
          252,
          '15a928dcf95723b20a24cf6f2e8fed16118e2f4b0f3fbbe869dc6c6502d82c02')}
FDES = {
    "park": (0x5BB42E0, 0x5BB4663),
    "lookup": (0x5BB4D00, 0x5BB4F78),
    "cleanup": (0x5BB66B0, 0x5BB678B),
    "timer": (0x5C842E0, 0x5C843A9),
}
CALL_SITES = {'cleanup': (),
 'lookup': (96161288,
            96161325,
            96161383,
            96161490,
            96161567,
            96161580,
            96161599,
            96161618,
            96161634,
            96161650),
 'park': (96158449,
          96158814,
          96158935,
          96159162,
          96159196,
          96159222,
          96159242,
          96159268,
          96159295,
          96159325)}
DIRECT_CALLS = {'cleanup': (),
 'lookup': (),
 'park': ((96158449, 96161024), (96158814, 97010400))}
JUMPS = {'cleanup': ((96167620, 96167776),
             (96167631, 96167776),
             (96167652, 96167616),
             (96167670, 96167699),
             (96167697, 96167680),
             (96167704, 96167760),
             (96167713, 96167777),
             (96167738, 96167785),
             (96167744, 96167728),
             (96167746, 96167774),
             (96167772, 96167776),
             (96167774, 96167657)),
 'lookup': ((96161111, 96161313),
            (96161126, 96161560),
            (96161135, 96161573),
            (96161160, 96161184),
            (96161168, 96161196),
            (96161170, 96161586),
            (96161190, 96161605),
            (96161215, 96161370),
            (96161228, 96161433),
            (96161262, 96161104),
            (96161308, 96161104),
            (96161359, 96161132),
            (96161365, 96161560),
            (96161427, 96161234),
            (96161436, 96161443),
            (96161441, 96161542),
            (96161447, 96161501),
            (96161452, 96161624),
            (96161485, 96161542),
            (96161499, 96161542),
            (96161504, 96161640),
            (96161540, 96161487)),
 'park': ((96158463, 96158545),
          (96158493, 96159190),
          (96158502, 96158538),
          (96158532, 96159219),
          (96158540, 96159175),
          (96158564, 96158582),
          (96158580, 96158560),
          (96158589, 96158663),
          (96158597, 96158673),
          (96158616, 96158725),
          (96158621, 96158734),
          (96158636, 96158753),
          (96158650, 96158755),
          (96158659, 96158640),
          (96158661, 96158755),
          (96158668, 96158843),
          (96158698, 96158785),
          (96158706, 96158688),
          (96158723, 96158618),
          (96158732, 96158623),
          (96158751, 96158640),
          (96158758, 96158797),
          (96158773, 96158789),
          (96158783, 96158793),
          (96158787, 96158843),
          (96158800, 96158838),
          (96158823, 96158949),
          (96158831, 96158954),
          (96158833, 96159037),
          (96158841, 96158850),
          (96158879, 96159233),
          (96158888, 96159172),
          (96158923, 96159172),
          (96158944, 96159172),
          (96158952, 96159037),
          (96159013, 96159030),
          (96159018, 96159306),
          (96159040, 96159049),
          (96159093, 96159265),
          (96159106, 96159142),
          (96159136, 96159295),
          (96159208, 96158504),
          (96159214, 96158538),
          (96159228, 96158538),
          (96159257, 96158894),
          (96159263, 96159172),
          (96159284, 96159108),
          (96159290, 96159142),
          (96159301, 96159142))}
RET_SITES = {'cleanup': (96167776,), 'lookup': (96161559,), 'park': (96159189,)}
NOP_COUNTS = {'cleanup': 1, 'lookup': 1, 'park': 0}
GOT_CALLS = {'cleanup': (),
 'lookup': ((96161383, 105824608),
            (96161490, 105824608),
            (96161567, 105773128),
            (96161580, 105777184),
            (96161599, 105772576),
            (96161618, 105772576),
            (96161634, 105772576),
            (96161650, 105772576)),
 'park': ((96158935, 105824592),
          (96159162, 105776824),
          (96159196, 105824592),
          (96159222, 105824592),
          (96159242, 105824592),
          (96159268, 105824592),
          (96159295, 105824592),
          (96159325, 105772912))}
BYTE_CHECKS = [
    (0x5BB45A6, "bf ca 00 00 00"),
    (0x5BB45AE, "ba 81 00 00 00"),
    (0x5BB45B3, "b9 01 00 00 00"),
    (0x5BB44EF, "c1 e6 0d"),
    (0x5BB44F8, "c1 e8 11"),
    (0x5BB4501, "c1 e1 05"),
    (0x5BB450D, "83 de 1b 43"),
    (0x5BB4517, "40 42 0f 00"),
    (0x5BB4521, "00 ca 9a 3b"),
    (0x5BB4532, "00 36 65 c4"),
    (0x5BB4D10, "15 7c 4a 7f b9 79 37 9e"),
]
GOT_ADDENDS = {0x64EC150: 0x5BB66B0, 0x64EC188: 0x5BB42E0}
GOT_IMPORTS = {0x64E06B8: "syscall", 0x64E1248: "clock_gettime"}
CENSUS_GOT_SITES = (0x5CF4E8E, 0x5CF521B, 0x5CFD965)
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json", "park.hex",
    "park.objdump.txt", "lookup.objdump.txt", "cleanup.objdump.txt",
    "../../../tools/node115_lu_park_queue.py",
    "../../../tests/test_node115_lu_park_queue.py",
    "../../../tests/test_node115_lu_park_queue_identity.py",
]

EXPECTED_RECORDS = {'bodies': {'cleanup': {'bytes': 219,
                        'hi': '0x5bb678b',
                        'lo': '0x5bb66b0',
                        'role': 'context: mark-dead + unlink-one + '
                                'futex-wake helper'},
            'lookup': {'bytes': 632,
                       'hi': '0x5bb4f78',
                       'lo': '0x5bb4d00',
                       'role': 'context: hash-bucket queue lookup, returns '
                               'the 64-byte entry'},
            'park': {'body_proper_bytes': 758,
                     'bytes': 899,
                     'hi': '0x5bb4663',
                     'instructions': 257,
                     'lo': '0x5bb42e0',
                     'nop_padding': 2,
                     'ret': '0x5bb45d5',
                     'sha256': '15a928dcf95723b20a24cf6f2e8fed16118e2f4b0f3fbbe869dc6c6502d82c02',
                     'unwind_tail_bytes': 141},
            'timer': {'bytes': 201,
                      'hi': '0x5c843a9',
                      'lo': '0x5c842e0',
                      'role': 'context: clock_gettime wrapper returning '
                              '(secs, nanos)'}},
 'census': {'e8_park': [],
            'got_park': ['0x5cf4e8e', '0x5cf521b', '0x5cfd965'],
            'got_park_callers': {'0x5cf4e8e': 'FDE 0x5cf47f0..0x5cf50f2 '
                                              '(2306B), rdi = [r14+0xb8]',
                                 '0x5cf521b': 'FDE 0x5cf5100..0x5cf55d7 '
                                              '(1239B), rdi = r14+0xc8, '
                                              'rsi = [r14+0xc8] before the '
                                              'add',
                                 '0x5cfd965': 'wake 0x5cfd8c0, rdi = '
                                              '&stored-item slot, rsi = '
                                              'stored item'}},
 'correction_of_187': {'corrected': 'FDE range 0x5bb42e0..0x5bb4663 is 899 '
                                    'bytes; 643 ends mid-instruction '
                                    'inside the late release block '
                                    '(0x5bb4563 is inside the lock xadd at '
                                    '0x5bb4560..0x5bb4565)',
                       'prior_claim': '0x5bb42e0 is 643 bytes',
                       'prior_source': 'PR #2179 records.json '
                                       'park_queue_callee.bytes'},
 'fde': {'cleanup': {'cie': '0x00000000',
                     'eh_frame_offset': '0x00330560',
                     'range': ['0x5bb66b0', '0x5bb678b']},
         'lookup': {'cie': '0x00000000',
                    'eh_frame_offset': '0x00330314',
                    'range': ['0x5bb4d00', '0x5bb4f78']},
         'park': {'cie': '0x00000000',
                  'eh_frame_offset': '0x003302c8',
                  'range': ['0x5bb42e0', '0x5bb4663']},
         'timer': {'cie': '0x0039672c',
                   'eh_frame_offset': '0x00725b08',
                   'range': ['0x5c842e0', '0x5c843a9']}},
 'futex_call': {'count': 1,
                'got': '0x64e06b8',
                'got_target': 'syscall@GLIBC_2.2.5',
                'op': '0x81',
                'op_meaning': 'FUTEX_PRIVATE_FLAG | FUTEX_WAKE',
                'site': '0x5bb45a6',
                'syscall_nr': 202,
                'uaddr': 'removed node + 0x20'},
 'got': {'0x64e06b8': 'syscall@GLIBC_2.2.5',
         '0x64e1248': 'clock_gettime@GLIBC_2.17',
         '0x64ec148': 'table variable 0x64fff28',
         '0x64ec150': '0x5bb66b0',
         '0x64ec158': '0x5bb6400',
         '0x64ec160': '0x5bb6790',
         '0x64ec188': '0x5bb42e0'},
 'jitter': {'addend': 'now nanos (edx from clock_gettime)',
            'clamp_rule': 'if sum >= 10^9: secs += 1 (jo -> panic), nanos '
                          '-= 10^9',
            'magic': '0x431bde83',
            'magic_shift': 50,
            'modulus': 1000000,
            'seed_field': '[rbx+0x28]',
            'shifts': [13, 17, 5],
            'taken_when': 'now (secs, nanos) strictly greater than stored '
                          'deadline'},
 'lookup': {'claim': 'lock cmpxchg entry 0 -> 1',
            'entry_stride': 64,
            'hash_constant': '0x9e3779b97f4a7c15',
            'shift_source': '[table+0x18], index shift = 64 - '
                            '[table+0x18]'},
 'node_fields': {'+0x0': 'key (slot pointer in source list; item pointer '
                         'after requeue)',
                 '+0x10': 'cleared to 0 on the wake path',
                 '+0x20': 'futex word (cleared to 0, then futex-wake '
                          'address)',
                 '+0x8': 'next node'},
 'panic_location': {'col': 33,
                    'file': '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/time.rs',
                    'file_len': 71,
                    'file_ptr': '0x44182f',
                    'line': 429,
                    'message': 'overflow when adding duration to instant',
                    'message_addr': '0x94a2c1',
                    'message_len': 40,
                    'site': '0x5bb464a',
                    'trigger': 'inc rax; jo (signed overflow of the '
                               'seconds increment)'},
 'queue_struct': {'entry_bytes': 64,
                  'fields': {'+0x0': 'state word (claim 0->1; release lock '
                                     'xadd -1)',
                             '+0x10': 'list tail',
                             '+0x18': 'deadline seconds (qword)',
                             '+0x20': 'deadline nanoseconds (dword)',
                             '+0x28': 'xorshift32 seed (dword)',
                             '+0x8': 'list head (singly linked via '
                                     'node+0x8)'}}}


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
# and the ten recorded MANIFEST entries.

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
        # an FDE byte count, 899.0 is not a park byte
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


def parse_line(l):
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


STRICT = re.compile(
    r"^ *([1-9a-f][0-9a-f]*):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"(\.byte|[a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(.*))?$")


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
        parsed = parse_line(line)
        addr = int(parsed[0], 16)
        if expect is not None and addr != expect and not (
                prev_shown == 7 and expect < addr <= expect + 8):
            raise ValueError("instruction addresses do not tile: %r" % line)
        prev_shown = len(parsed[1].split(" "))
        expect = addr + prev_shown
        out.append(parsed)
    return out


def strict_lines(text):
    _text(text, "objdump text")
    lines = text.split("\n")
    _strict_tuples(lines)  # every line is a header/continuation/insn
    return [line for line in lines if parse_line(line) is not None]


def addr_of(line):
    return _insn_line(line)[0]


def mnemonic_of(line):
    return _insn_line(line)[1]


def operands_of(line):
    # Strip the trailing "# target <symbol>" annotation from operands:
    # it is annotation, not part of the last operand.
    return _strip_strict(_insn_line(line)[2].split(" #", 1)[0])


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



def uleb(data, pos):
    return _leb(data, pos, False)


def sleb(data, pos):
    return _leb(data, pos, True)


# DWARF encoded-value format sizes (uleb/sleb formats are variable).
ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
            0x0A: 2, 0x0B: 4, 0x0C: 8}


def enc_value(data, pos, enc):
    data = _data(data, "encoded value data")
    _int(pos, "encoded value offset", 0, len(data))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(data, pos)
    if fmt == 0x09:
        return sleb(data, pos)
    if fmt not in ENC_SIZE:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    size = ENC_SIZE[fmt]
    if pos + size > len(data):
        raise ValueError("encoded value is truncated")
    return int.from_bytes(data[pos:pos + size], "little",
                          signed=fmt in (0x0A, 0x0B, 0x0C)), pos + size


def parse_eh_frame(data, base_va):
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
            _, body = uleb(data, body)
            _, body = sleb(data, body)
            if version == 1:
                body += 1
            else:
                _, body = uleb(data, body)
            if body > rec_end:
                raise ValueError("CIE record is truncated")
            fde_enc = None
            if aug.startswith("z"):
                alen, body = uleb(data, body)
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
                        _, q = enc_value(adata, q, penc)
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







def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    print(f"FAIL: {msg}")
    sys.exit(1)


def va2off(va):
    # A float va inside a section returned a float offset (unusable as
    # an index/slice bound); bool/str va fell through to hex(va).
    if type(va) is not int:
        raise TypeError('va2off requires exact int va')
    if TEXT_VA <= va < TEXT_VA + TEXT_SIZE:
        return va - 0x1000
    if 0x430400 <= va < 0x430400 + 0x76E640:
        return va
    if 0x63F3C20 <= va < 0x63F3C20 + 0xEB628:
        return va - 0x2000
    if 0x64DF458 <= va < 0x64DF458 + 0xED00:
        return va - 0x2000
    fail(f"VA out of mapped sections: {hex(va)}")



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


def parse_sections(data):
    """{name: (addr, offset, size)} for .text and .rela.dyn, with
    the whole section table validated first."""
    sections = _sections(data)
    return {name: sections[name][:3]
            for name in (".text", ".rela.dyn")}


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, exact."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]


def parse_rela_relative(data):
    """{r_offset: r_addend} for R_X86_64_RELATIVE entries, exact:
    a duplicate r_offset is refused instead of overwriting."""
    data = _data(data, "ELF image")
    out = {}
    for offset, info, addend in _rela_entries(data):
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            if offset in out:
                raise ValueError(
                    "duplicate RELATIVE r_offset: %#x" % offset)
            out[offset] = addend
    return out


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



def mnemonic(line):
    # Original shape over exact lines: the mnemonic of one
    # strict instruction line, None for a header/continuation;
    # the old tab-split returned whatever token sat in the
    # third field of any line, checked against nothing.
    _text(line, "instruction line")
    if "\n" in line or "\r" in line:
        raise ValueError("instruction line must be one line: %r" % line)
    if _is_header(line) or _CONT_RE.match(line):
        return None
    return parse_line(line)[2]


def jump_target(line):
    # Original shape over exact lines: the hex operand target
    # of one strict instruction line, None when the operand
    # carries no hex target (or the line is a
    # header/continuation); the old regex took the first
    # 6+-hex-digit token anywhere in the last tab field.
    _text(line, "instruction line")
    if "\n" in line or "\r" in line:
        raise ValueError("instruction line must be one line: %r" % line)
    if _is_header(line) or _CONT_RE.match(line):
        return None
    operands = parse_line(line)[3]
    target_text = operands.split(" ", 1)[0] if operands else ""
    if re.fullmatch(r"[0-9a-f]+", target_text):
        return int(target_text, 16)
    return None




def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: one line of lowercase unspaced hex
    with one trailing newline, exactly as recorded. The old
    reader compared the stripped packet string, so an
    upper-case, spaced or re-wrapped spelling was never
    refused as a spelling (it merely mismatched), and a
    reader joining whitespace would alias it outright."""
    text = _decode_text(raw, what)
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("%s is not exact single-line hex" % what)
    line = text[:-1]
    if not re.fullmatch(r"[0-9a-f]+", line) or len(line) % 2:
        raise ValueError("%s is not exact single-line hex" % what)
    return bytes.fromhex(line)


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
        parsed = parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        seen_insn = True
        out.append(int(parsed[0], 16))
    if not out:
        raise ValueError("objdump exhibit has no instruction")
    return out




def strict_count(objdump_path):
    """Instruction lines (continuations not counted, as recorded)
    in one stored exhibit, every line exact and the path read
    without following symlinks."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    return len(_instruction_addrs(text.splitlines()))


def check_manifest(packet_dir=None):
    """MANIFEST.sha256 identity: the ten recorded entries in
    order, digests recomputed through the symlink-refusing
    reader, paths confined to the packet and its tools/tests
    siblings.  The old verifier never checked the MANIFEST."""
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


def parse_objdump(path):
    """Return list of (addr, mnemonic-text) for real instructions only.

    Same shape as the original, over strict lines: every line
    must be a header, a continuation tiling its instruction, or
    a strict instruction line, read without following symlinks;
    the old regex silently dropped any line it did not match.
    """
    lines = _decode_text(
        _read_file(path, "objdump exhibit"),
        "objdump exhibit").splitlines()
    _strict_tuples(lines)
    ins = []
    for line in lines:
        if parse_line(line) is not None:
            addr_text = _strip_strict(line.split(":", 1)[0])
            ins.append((int(addr_text, 16),
                        _strip_strict(line.split("\t", 2)[2])))
    if not ins:
        raise ValueError("objdump exhibit has no instruction")
    return ins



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
        parsed = parse_line(line)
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
        start, end = EXHIBITS["park"][0], EXHIBITS["park"][1]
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
        parsed = parse_line(line)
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
    _path(ROOT, "repo path"); _path(BINARY, "binary path")
    _path(PACKET_DIR, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", BINARY_SHA256):
        raise ValueError("expected binary digest is not exact")
    _int(BINARY_SIZE, "expected binary size", 1, _U64)
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8, 60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if (PARK_LO, PARK_HI) != (0x5BB42E0, 0x5BB4663):
        raise ValueError("park FDE table is not exact")
    _exact_keys(FDES, ["park", "lookup", "cleanup", "timer"], "FDES")
    if FDES != {"park": (0x5BB42E0, 0x5BB4663),
                "lookup": (0x5BB4D00, 0x5BB4F78),
                "cleanup": (0x5BB66B0, 0x5BB678B),
                "timer": (0x5C842E0, 0x5C843A9)}:
        raise ValueError("FDES table is not exact")
    _exact_keys(EXHIBITS, list(EXHIBIT_NAMES), "EXHIBITS")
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
        if (start, end) != FDES[name]:
            raise ValueError("exhibit is not its recorded FDE: %s" % name)
        spans.append((start, end))
    if sum(e - s for s, e in spans) != 1750:
        raise ValueError("exhibit byte total is not exact")
    if sum(EXHIBITS[name][2] for name in EXHIBIT_NAMES) != 463:
        raise ValueError("exhibit strict total is not exact")
    ordered = sorted(spans)
    for (lo, hi), (next_lo, _nh) in zip(ordered, ordered[1:]):
        if hi > next_lo:
            raise ValueError("exhibits overlap")
    for table, what, counts in (
            (CALL_SITES, "call site", [10, 10, 0]),
            (DIRECT_CALLS, "direct call", [2, 0, 0]),
            (GOT_CALLS, "GOT call", [8, 8, 0]),
            (JUMPS, "jump", [49, 22, 12]),
            (RET_SITES, "ret", [1, 1, 1])):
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
    if [NOP_COUNTS[name] for name in EXHIBIT_NAMES] != [0, 1, 1]:
        raise ValueError("nop table is not exact")
    if type(BYTE_CHECKS) is not list or len(BYTE_CHECKS) != 11:
        raise ValueError("BYTE_CHECKS table is not exact")
    for addr, hexs in BYTE_CHECKS:
        _va(addr, "pinned site")
        if type(hexs) is not str or not re.fullmatch(
                r"[0-9a-f]{2}(?: [0-9a-f]{2})*", hexs):
            raise ValueError("BYTE_CHECKS table is not exact")
    if GOT_ADDENDS != {0x64EC150: 0x5BB66B0, 0x64EC188: 0x5BB42E0}:
        raise ValueError("GOT addend table is not exact")
    if GOT_IMPORTS != {0x64E06B8: "syscall",
                       0x64E1248: "clock_gettime"}:
        raise ValueError("GOT import table is not exact")
    if CENSUS_GOT_SITES != (0x5CF4E8E, 0x5CF521B, 0x5CFD965):
        raise ValueError("census GOT site table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 10
            or len(set(MANIFEST_NAMES)) != 10 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _objdump_bytes(lines, start, end):
    """Exhibit bytes from the tiled objdump byte columns, for the
    context exhibits recorded without a hex file; the tiling is
    then re-validated against these bytes by _exhibit_tuples."""
    _range_pair(start, end, "exhibit range")
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    out = bytearray()
    expect = start
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line):
            continue
        cont = _CONT_RE.match(line)
        if cont:
            addr = int(cont.group(1), 16)
            if addr != expect:
                raise ValueError("continuation does not tile: %r" % line)
            shown = bytes.fromhex(
                _strip_strict(line.split("\t")[1]).replace(" ", ""))
            out += shown
            expect = addr + len(shown)
            continue
        parsed = parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        addr = int(parsed[0], 16)
        if addr != expect:
            raise ValueError("instruction addresses do not tile: "
                             "%#x != %#x" % (addr, expect))
        shown = bytes.fromhex(parsed[1].replace(" ", ""))
        out += shown
        expect = addr + len(shown)
    if expect != end or len(out) != end - start:
        raise ValueError("objdump exhibit does not tile its range")
    return bytes(out)


def _got_imports(data):
    """{GOT slot: imported symbol name} from .rela.dyn + .dynsym,
    read in-process; the old readelf-text reader dropped every
    line its regex did not match and substring-checked the rest."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    for needed in (".dynsym", ".dynstr"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    _a, sym_off, sym_size, sym_ent = sections[".dynsym"]
    _a, str_off, str_size, _e = sections[".dynstr"]
    if sym_ent != 24 or sym_size % sym_ent:
        raise ValueError(".dynsym entry identity is not exact")
    out = {}
    for offset, info, _addend in _rela_entries(data):
        sym = info >> 32
        if not sym:
            continue
        if sym * sym_ent + sym_ent > sym_size:
            raise ValueError("relocation symbol index escapes .dynsym")
        name_off = struct.unpack_from(
            "<I", data, sym_off + sym * sym_ent)[0]
        if name_off >= str_size:
            raise ValueError("symbol name offset escapes .dynstr")
        end = data.find(b"\x00", str_off + name_off, str_off + str_size)
        if end < 0:
            raise ValueError("symbol name is not NUL-terminated")
        try:
            name = data[str_off + name_off:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("symbol name is not ASCII") from exc
        _text(name, "symbol name")
        if offset in out and out[offset] != name:
            raise ValueError("duplicate import slot: %#x" % offset)
        out[offset] = name
    return out


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census site, FDE bound, exhibit count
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
    {name: (exhibit bytes, objdump lines)} after exact
    validation, needle checks first so each corruption fails
    at its own check rather than at the equality check."""
    _validate_tables()
    records = _read_records(
        _read_file(packet / "records.json", "records.json"))
    park_rec = records.get("bodies", {}).get("park", {}) \
        if type(records.get("bodies")) is dict else {}
    if type(park_rec) is not dict or park_rec.get("bytes") != 899:
        raise ValueError("records park byte count != 899")
    if park_rec.get("sha256") != PARK_SHA:
        raise ValueError("records park sha mismatch")
    records = _validate_records(records)
    exhibits = {}
    for name in EXHIBIT_NAMES:
        start, end, strict, sha = EXHIBITS[name]
        lines = _decode_text(
            _read_file(packet / (name + ".objdump.txt"),
                       "objdump exhibit"),
            "objdump exhibit").splitlines()
        shown = _objdump_bytes(lines, start, end)
        if name == "park":
            claimed = _hex_bytes(
                _read_file(packet / "park.hex", "hex exhibit"),
                "park.hex")
            tail = claimed[0x5BB45A6 - PARK_LO:0x5BB45C0 - PARK_LO]
            if b"\xbf\xca\x00\x00\x00" not in tail:
                raise ValueError("futex nr 202 (mov edi,0xca) missing")
            if b"\xba\x81\x00\x00\x00" not in tail:
                raise ValueError("futex op 0x81 missing")
            if b"\xb9\x01\x00\x00\x00" not in tail:
                raise ValueError("futex count 1 missing")
            for needle, label in (
                    (b"\xc1\xe6\x0d", "shl 13"),
                    (b"\xc1\xe8\x11", "shr 17"),
                    (b"\xc1\xe1\x05", "shl 5"),
                    (b"\x83\xde\x1b\x43", "magic 0x431bde83"),
                    (b"\x40\x42\x0f\x00", "10^6"),
                    (b"\x00\xca\x9a\x3b", "10^9"),
                    (b"\x00\x36\x65\xc4", "-10^9")):
                if needle not in claimed:
                    raise ValueError("park body missing %s" % label)
            if claimed != shown:
                raise ValueError("park.hex != objdump body")
        else:
            claimed = shown
        _require(len(claimed) == end - start,
                 "%s exhibit length is not exact" % name)
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s exhibit sha mismatch" % name)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s strict count is not exact" % name)
        rows = _exhibit_tuples(lines, start, end, claimed)
        _require(len(rows) == strict,
                 "%s objdump count is not exact" % name)
        calls, jumps, rets = _parse_body(lines, claimed, start, end)
        _require(rets == list(RET_SITES[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        _require(calls == list(CALL_SITES[name]),
                 "%s exhibited call sites are not exact" % name)
        for site, target in DIRECT_CALLS[name]:
            shown5 = claimed[site - start:site - start + 5]
            _require(shown5[0] == 0xE8 and site + 5 + struct.unpack(
                "<i", shown5[1:5])[0] == target,
                "direct call %#x -> %#x is not exact" % (site, target))
        got_calls = [(site, site + 6 + struct.unpack(
            "<i", claimed[site - start + 2:site - start + 6])[0])
            for site in calls
            if claimed[site - start:site - start + 2] == b"\xff\x15"]
        _require(got_calls == list(GOT_CALLS[name]),
                 "%s GOT-indirect call slots are not exact" % name)
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(sum(1 for row in rows if row[2].startswith("nop"))
                 == NOP_COUNTS[name],
                 "%s nop count is not exact" % name)
        exhibits[name] = (claimed, lines)
    for addr, hexs in BYTE_CHECKS:
        want = bytes.fromhex(hexs)
        inside = [n for n in EXHIBIT_NAMES
                  if EXHIBITS[n][0] <= addr
                  and addr + len(want) <= EXHIBITS[n][1]]
        _require(len(inside) == 1,
                 "pinned bytes %#x are not inside one exhibit" % addr)
        name = inside[0]
        _require(exhibits[name][0][addr - EXHIBITS[name][0]:
                                   addr - EXHIBITS[name][0] + len(want)]
                 == want, "pinned bytes %#x are not exact" % addr)
    return records, exhibits


def main():
    try:
        packet = _packet()
        records, exhibits = _check_packet(packet)
        if check_manifest(packet) != 10:
            raise ValueError("MANIFEST entry count is not exact")
        data = _read_file(BINARY, "binary")
        if len(data) != TARGET_SIZE:
            raise ValueError("node size %d != %d"
                             % (len(data), TARGET_SIZE))
        if hashlib.sha256(data).hexdigest() != TARGET_SHA:
            raise ValueError("node digest mismatch")
        sections = _sections(data)
        if sections[".text"][:3] != (TEXT_VA, TEXT_OFF, TEXT_SIZE):
            raise ValueError(".text slice is not exact")
        if sections[".rela.dyn"][1:3] != (RELA_OFF, RELA_SIZE):
            raise ValueError(".rela.dyn slice is not exact")
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
        for name in ("park", "lookup", "cleanup", "timer"):
            if FDES[name] not in fdes:
                raise ValueError("%s is not an .eh_frame FDE" % name)
        for name in EXHIBIT_NAMES:
            start, end = EXHIBITS[name][0], EXHIBITS[name][1]
            if data[va2off(start):va2off(end)] != exhibits[name][0]:
                raise ValueError("%s bytes != binary body" % name)
        if data[va2off(0x5BB45D5)] != 0xC3:
            raise ValueError("no ret at 0x5bb45d5")
        for site, tgt in DIRECT_CALLS["park"]:
            off = va2off(site)
            if data[off] != 0xE8:
                raise ValueError("no E8 at %s" % hex(site))
            disp = struct.unpack_from("<i", data, off + 1)[0]
            if site + 5 + disp != tgt:
                raise ValueError(
                    "E8 at %s targets %s, not %s"
                    % (hex(site), hex(site + 5 + disp), hex(tgt)))
        msg = data[va2off(0x94A2C1):va2off(0x94A2C1) + 40]
        if msg != b"overflow when adding duration to instant":
            raise ValueError("panic message mismatch: %r" % msg)
        fstr = data[va2off(0x44182F):va2off(0x44182F) + 71]
        if fstr != (b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
                    b"/library/std/src/time.rs"):
            raise ValueError("panic location file mismatch")
        loc = records["panic_location"]
        if (loc["line"], loc["col"]) != (429, 33):
            raise ValueError("panic location line/col mismatch")
        relmap = _reloc_addends(data)
        if len(relmap) != EXPECT_RELA:
            raise ValueError("rela.dyn entry count is not exact")
        for slot, target in GOT_ADDENDS.items():
            if relmap.get(slot) != format(target, "x"):
                raise ValueError("GOT slot %#x does not name %#x"
                                 % (slot, target))
        imports = _got_imports(data)
        for slot, symbol in GOT_IMPORTS.items():
            if imports.get(slot) != symbol:
                raise ValueError("GOT slot %#x is not the %s import"
                                 % (slot, symbol))
        text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
        e8 = []
        pos = text.find(b"\xe8")
        while pos >= 0:
            if pos + 5 <= len(text):
                disp = struct.unpack_from("<i", text, pos + 1)[0]
                if TEXT_VA + pos + 5 + disp == PARK_LO:
                    e8.append(TEXT_VA + pos)
            pos = text.find(b"\xe8", pos + 1)
        if e8:
            raise ValueError("direct E8 callers found: %s"
                             % [hex(x) for x in e8])
        ind = []
        pos = text.find(b"\xff\x15")
        while pos >= 0:
            if pos + 6 <= len(text):
                disp = struct.unpack_from("<i", text, pos + 2)[0]
                if TEXT_VA + pos + 6 + disp == 0x64EC188:
                    ind.append(TEXT_VA + pos)
            pos = text.find(b"\xff\x15", pos + 1)
        if tuple(ind) != CENSUS_GOT_SITES:
            raise ValueError("GOT sites mismatch: %s"
                             % [hex(x) for x in ind])
        if records["census"]["got_park"] != [hex(x) for x in ind]:
            raise ValueError("records census mismatch")
        if records["census"]["e8_park"] != []:
            raise ValueError("records census mismatch")
        golden = bytes.fromhex("157c4a7fb979379e")
        if golden not in data[va2off(0x5BB4D0E):va2off(0x5BB4D20)]:
            raise ValueError("lookup golden-ratio constant missing")
    except ValueError as exc:
        fail("identity reader: %s" % exc)
    print("Verified node #115 lu.rs park-queue packet: park "
          "0x5bb42e0..0x5bb4663 (899B), futex wake-private x1, "
          "xorshift 13/17/5 mod 10^6, 0 direct callers, 3 GOT sites")


if __name__ == "__main__":
    main()
