#!/usr/bin/env python3
"""Static verifier for the node #115 lu RwLock read-wait packet (RE-001).

Checks the family wait body at 0x5bb1a60 against the node #115 binary
without executing anything: target digest, body hash, FDE range, single
ret, fast-path/acquire/claim/release sites, futex numbers, golden ratio,
GOT resolutions, panic Location file/lines and message, the whole-.text
caller census (0 direct E8, 127 GOT-indirect FF 15 sites, 0
register-indirect slot loads), and the internal call census.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn/.dynsym,
the objdump/hex exhibits, records.json and the MANIFEST are
parsed exactly in-process instead of by loose regexes,
objdump/readelf subprocesses and unchecked slices (the old
verifier never parsed the ELF sections or .eh_frame -- the
FDE bound came from records constants -- assumed the
va - 0x1000 mapping, compared the packet hex as a stripped
string so an upper-case, spaced or re-wrapped spelling was
aliased outright -- the recorded spelling here is one line
of lowercase unspaced hex with one trailing newline,
preserved exactly -- ran objdump on the binary and counted
whatever lines its regex matched, never read the stored
objdump exhibit at all, so its addresses, byte columns and
tiling were checked against nothing, agreed records.json
only on the three fields it happened to read, resolved GOT
slots by regex over readelf text dropping unmatched lines
and substring-checking the import names, and opened every
file by path following symlinks).  The claimed FDE is wait
0x5bb1a60..0x5bb210a (1706 bytes, 426 strict instructions,
417 excluding the 9 nop paddings, single ret 0x5bb20a2),
required to be an .eh_frame FDE exactly.  Exhibited call
sites (20: 5 direct E8, 14 GOT-indirect, the register-
indirect untimed-syscall call r13 at 0x5bb1de7), jumps
(81), the ret and the nop sites are read from tiled objdump
rows whose byte columns match the exhibit bytes and whose
call/jump operand targets agree with their displacements;
the census is recomputed over .text (0 direct E8 callers,
127 GOT-indirect sites through slot 0x64e0fd8, 0
register-indirect slot loads), .rela.dyn is read in-process
(60723 entries, duplicate offset refused) with the recorded
addends naming wait/the context slots/the panic Location
structs and the syscall/sched_yield import slots resolved
through .dynsym, and records.json is validated exactly
(float/null/bool spellings refused; this packet records no
such fact).  fail() keeps its exact merged shape, run()
keeps its shape over an exact command list, and main()
keeps its --binary/--hex/--records arguments, prints the
same success line, and exits 1 through fail() naming the
failing check, the eight-entry MANIFEST included.
"""

import argparse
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



TOOL = Path(__file__).resolve()
ROOT = TOOL.parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-rwlock-read-wait"
PACKET_DIR = str(PACKET)
BINARY = str(ROOT / "artifacts" / "node" / "115" / "hl-node")

TARGET_SIZE = 105896032
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
W_START, W_END = 0x5BB1A60, 0x5BB210A
W_RET = 0x5BB20A2
W_SHA = "95d9b142970398a722b871c66eb3d77a3b06ae45a55333dc5c668b3773f96aac"
GOLDEN = 0x9E3779B97F4A7C15
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
SELF_SLOT = 0x64E0FD8
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
CENSUS_GOT = 127
EXHIBIT_NAMES = ("wait",)
EXHIBITS = {'wait': (96148064,
          96149770,
          426,
          '95d9b142970398a722b871c66eb3d77a3b06ae45a55333dc5c668b3773f96aac')}
FDES = {"wait": (0x5BB1A60, 0x5BB210A)}
CALL_SITES = {'wait': (96148585,
          96148596,
          96148624,
          96148843,
          96148967,
          96149109,
          96149131,
          96149199,
          96149257,
          96149374,
          96149491,
          96149509,
          96149560,
          96149622,
          96149636,
          96149686,
          96149699,
          96149714,
          96149729,
          96149765)}
DIRECT_CALLS = {'wait': ((96149131, 97010400),
          (96149199, 97010192),
          (96149257, 96156832),
          (96149509, 96162096),
          (96149765, 104794704))}
JUMPS = {'wait': ((96148166, 96148272),
          (96148179, 96148368),
          (96148196, 96149667),
          (96148211, 96149647),
          (96148250, 96148240),
          (96148266, 96148192),
          (96148268, 96148368),
          (96148274, 96148368),
          (96148292, 96149667),
          (96148307, 96149647),
          (96148346, 96148336),
          (96148353, 96148288),
          (96148387, 96148711),
          (96148395, 96148415),
          (96148409, 96148161),
          (96148446, 96149502),
          (96148471, 96148596),
          (96148482, 96149692),
          (96148491, 96149707),
          (96148510, 96149722),
          (96148541, 96148621),
          (96148550, 96148632),
          (96148580, 96148464),
          (96148591, 96148464),
          (96148614, 96148488),
          (96148616, 96149692),
          (96148630, 96148543),
          (96148639, 96148795),
          (96148692, 96148854),
          (96148706, 96148858),
          (96148717, 96148840),
          (96148739, 96148781),
          (96148771, 96148752),
          (96148775, 96149332),
          (96148788, 96148784),
          (96148790, 96149241),
          (96148829, 96149619),
          (96148835, 96148993),
          (96148849, 96149241),
          (96148890, 96149633),
          (96148915, 96149118),
          (96148930, 96148977),
          (96148975, 96148944),
          (96148999, 96149012),
          (96149017, 96149224),
          (96149027, 96149649),
          (96149041, 96149241),
          (96149120, 96148977),
          (96149163, 96149252),
          (96149209, 96149056),
          (96149219, 96149065),
          (96149235, 96149647),
          (96149247, 96148161),
          (96149267, 96149337),
          (96149276, 96149448),
          (96149287, 96149385),
          (96149304, 96149448),
          (96149328, 96149291),
          (96149330, 96149392),
          (96149335, 96149241),
          (96149365, 96148977),
          (96149380, 96148977),
          (96149409, 96149435),
          (96149414, 96149439),
          (96149422, 96149448),
          (96149431, 96149416),
          (96149433, 96149439),
          (96149441, 96149448),
          (96149482, 96148835),
          (96149497, 96148993),
          (96149525, 96148452),
          (96149549, 96148452),
          (96149614, 96148452),
          (96149628, 96148993),
          (96149642, 96148896),
          (96149705, 96149735),
          (96149720, 96149735),
          (96149737, 96149743),
          (96149739, 96149743),
          (96149741, 96149743),
          (96149749, 96149762))}
RET_SITES = {'wait': (96149666,)}
NOP_SITES = (96148187,
 96148231,
 96148278,
 96148327,
 96148355,
 96148457,
 96148744,
 96148932,
 96149046)
GOT_CALLS = {'wait': ((96148585, 105824592),
          (96148596, 105824600),
          (96148624, 105824608),
          (96148843, 105780568),
          (96149109, 105776824),
          (96149374, 105824592),
          (96149491, 105824592),
          (96149560, 105824624),
          (96149622, 105824592),
          (96149636, 105824592),
          (96149686, 105772912),
          (96149699, 105773128),
          (96149714, 105777184),
          (96149729, 105772576))}
BYTE_CHECKS = [
    (0x5BB1A98, "48 bb 15 7c 4a 7f b9 79 37 9e"),
    (0x5BB1AEE, "f0 49 0f b1 37"),
    (0x5BB1B4E, "f0 49 0f b1 37"),
    (0x5BB1BB4, "f0 49 0f b1 0f"),
    (0x5BB1C37, "f0 48 0f b1 14 39"),
    (0x5BB1C4F, "f0 49 0f c1 06"),
    (0x5BB1D42, "f0 49 0f c1 06"),
    (0x5BB1D85, "f0 49 0f c1 06"),
    (0x5BB1F60, "f0 48 0f c1 02"),
    (0x5BB1FCF, "f0 48 0f c1 02"),
    (0x5BB1FC3, "f0 49 83 27 fe"),
    (0x5BB1DD0, "bf ca 00 00 00"),
    (0x5BB1E5C, "bf ca 00 00 00"),
    (0x5BB1DE7, "41 ff d5"),
    (0x5BB1E10, "f0 48 ff 08"),
    (0x5BB20FE, "f0 48 ff 09"),
    (0x5BB20A2, "c3"),
]
GOT_ADDENDS = {
    0x64E0FD8: 0x5BB1A60, 0x64EC148: 0x64FFF28, 0x64EC150: 0x5BB66B0,
    0x64EC158: 0x5BB6400, 0x64EC160: 0x5BB6790, 0x64EC168: 0x64FFF20,
    0x64EC170: 0x5BB6070, 0x64BD230: 0x43BDAE, 0x64BD260: 0x44F892,
    0x64BD278: 0x44F892, 0x64BD290: 0x44F892,
}
GOT_IMPORTS = {0x64E06B8: "syscall", 0x64E1558: "sched_yield"}
LOCATION_RECORDS = (
    (0x64BD230, 0x43BDAE, 67, 707, 30,
     "/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot/src/raw_rwlock.rs"),
    (0x64BD260, 0x44F892, 73, 352, 45,
     "/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core/src/parking_lot.rs"),
    (0x64BD278, 0x44F892, 73, 352, 5,
     "/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core/src/parking_lot.rs"),
    (0x64BD290, 0x44F892, 73, 363, 23,
     "/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core/src/parking_lot.rs"),
)
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json", "fde1a60.hex",
    "fde1a60.objdump.txt",
    "../../../tools/node115_lu_rwlock_read_wait.py",
    "../../../tests/test_node115_lu_rwlock_read_wait.py",
    "../../../tests/test_node115_lu_rwlock_read_wait_identity.py",
]

EXPECTED_RECORDS = {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
 'bodies': {'wait': {'body_proper_bytes': 1603,
                     'bytes': 1706,
                     'instructions': 426,
                     'instructions_excluding_nop_padding': 417,
                     'next_function': '0x5bb2110',
                     'panic_tail_bytes': 103,
                     'range': '0x5bb1a60..0x5bb210a',
                     'ret': '0x5bb20a2',
                     'sha256': '95d9b142970398a722b871c66eb3d77a3b06ae45a55333dc5c668b3773f96aac'}},
 'caller_sites': {'e8_total': 0,
                  'got_total': 127,
                  'self_got_slot': '0x64e0fd8'},
 'census': {'internal_calls': {'cleanup_got_64ec150': 5,
                               'clock_gettime_wrapper_e8_5c842e0': 1,
                               'constructor_got_64ec170': 1,
                               'handler_e8_5bb3ca0': 1,
                               'helper_got_64ec160': 1,
                               'panic_wrappers': 4,
                               'remaining_time_e8_5c84210': 1,
                               'sched_yield_got_64e1558': 1,
                               'syscall_got_64e06b8': 2,
                               'table_create_got_64ec158': 1,
                               'tls_check_e8_5bb5130': 1,
                               'unwind_resume_e8_63f0a50': 1},
            'lock_dec_refcount_sites': 2},
 'component': 'base/src/lu.rs conversion context, family wait FDE '
              '0x5bb1a60 (RwLock read acquisition with a deadline)',
 'got_resolutions': {'0x64e06b8': 'syscall@GLIBC_2.2.5',
                     '0x64e0fd8': '0x5bb1a60',
                     '0x64e1558': 'sched_yield@GLIBC_2.2.5',
                     '0x64ec148': '0x64fff28',
                     '0x64ec150': '0x5bb66b0',
                     '0x64ec158': '0x5bb6400',
                     '0x64ec160': '0x5bb6790',
                     '0x64ec168': '0x64fff20',
                     '0x64ec170': '0x5bb6070'},
 'inviting_prior': {'packet': 191, 'pr': 2226},
 'panic_paths': {'bounds': {'helper': '0x64df620',
                            'location': 'parking_lot.rs:363:23',
                            'location_struct': '0x64bd290',
                            'site': '0x5bb20da',
                            'trigger': 'bucket index >= [table+0x8]'},
                 'overflow': {'location': 'raw_rwlock.rs:707:30',
                              'location_struct': '0x64bd230',
                              'message': 'RwLock reader count overflow',
                              'message_addr': '0x93fcd4',
                              'message_len': 28,
                              'site': '0x5bb20a3',
                              'trigger': 'adding 0x10 to a word greater '
                                         'than u64::MAX-16',
                              'wrapper': '0x64df770'},
                 'shift': {'location': 'parking_lot.rs:352:5',
                           'location_struct': '0x64bd278',
                           'site': '0x5bb20cb',
                           'trigger': 'shift amount >= 64 ([table+0x18] == '
                                      '0)',
                           'wrapper': '0x64e0820'},
                 'subtract': {'location': 'parking_lot.rs:352:45',
                              'location_struct': '0x64bd260',
                              'site': '0x5bb20bc',
                              'trigger': 'shift subtraction borrows '
                                         '([table+0x18] > 64)',
                              'wrapper': '0x64df848'}},
 'panic_source_files': {'parking_lot': '/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core/src/parking_lot.rs',
                        'raw_rwlock': '/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot/src/raw_rwlock.rs'},
 'signature': {'args': 'rdi = slot pointer, esi = mode byte (low byte '
                       'only), rdx = deadline seconds, rcx = deadline '
                       'nanoseconds',
               'returns': 'u8: 1 = reader count incremented (fast path) or '
                          'woken (node +0x10 == 1); 0 = timeout unlink '
                          'completed; anything else loops internally, it '
                          'does not return'},
 'sites': {'acquire_cmpxchg': '0x5bb1bb4',
           'bucket_claim_cmpxchg': '0x5bb1c37',
           'bucket_release_xadd': ['0x5bb1c4f',
                                   '0x5bb1d42',
                                   '0x5bb1d85',
                                   '0x5bb1f60',
                                   '0x5bb1fcf'],
           'constructor_call': '0x5bb2038',
           'fast_path_cmpxchg': ['0x5bb1aee', '0x5bb1b4e'],
           'futex_nr_sites': ['0x5bb1dd0', '0x5bb1e5c'],
           'golden_ratio': '0x9e3779b97f4a7c15',
           'handler_call': '0x5bb1f09',
           'remaining_time_call': '0x5bb1ecf',
           'slot_bit0_clear': '0x5bb1fc3',
           'tls_check_call': '0x5bb2005'},
 'table_layout': {'base': '[table] qword',
                  'bucket_bits': '[table+0x18] dword',
                  'bucket_count': '[table+0x8] qword',
                  'entry_stride': 64},
 'target': {'node': 115,
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032},
 'waiter_node_layout': {'+0x0': 'key: slot pointer',
                        '+0x10': 'status word, 1 = woken/granted (writer '
                                 'unknown)',
                        '+0x18': '0x10 at enqueue',
                        '+0x20': 'futex word, 1 while waiting',
                        '+0x24': 'has-deadline byte (deadline nanos != '
                                 '10^9)',
                        '+0x8': 'list link, 0 at enqueue'}}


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
        # an FDE byte count, 1706.0 is not a wait byte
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








def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)



def run(cmd):
    # Exact command identity: a str command was split by the OS
    # shell conventions of subprocess unchecked, and a non-str
    # element died deep inside subprocess; the shape (stdout of
    # a checked command, fail() on error) is unchanged.
    if type(cmd) is not list and type(cmd) is not tuple:
        raise ValueError("run requires exact list/tuple command")
    if not cmd or any(type(part) is not str or not part for part in cmd):
        raise ValueError("run requires exact non-empty str command parts")
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        fail(f"command failed: {' '.join(cmd)} ({exc})")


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
    """MANIFEST.sha256 identity: the eight recorded entries in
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
        start, end = EXHIBITS["wait"][0], EXHIBITS["wait"][1]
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
    _path(str(ROOT), "repo path"); _path(BINARY, "binary path")
    _path(PACKET_DIR, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", TARGET_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(TARGET_SIZE, "expected binary size", 1, _U64)
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8, 60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if (W_START, W_END, W_RET) != (0x5BB1A60, 0x5BB210A, 0x5BB20A2):
        raise ValueError("wait FDE table is not exact")
    if GOLDEN != 0x9E3779B97F4A7C15 or SELF_SLOT != 0x64E0FD8:
        raise ValueError("golden/self-slot table is not exact")
    if CENSUS_GOT != 127:
        raise ValueError("census table is not exact")
    _exact_keys(FDES, ["wait"], "FDES")
    if FDES != {"wait": (0x5BB1A60, 0x5BB210A)}:
        raise ValueError("FDES table is not exact")
    _exact_keys(EXHIBITS, list(EXHIBIT_NAMES), "EXHIBITS")
    for name in EXHIBIT_NAMES:
        row = EXHIBITS[name]
        if type(row) is not tuple or len(row) != 4:
            raise ValueError("EXHIBITS table is not exact")
        start, end, strict, sha = row
        _range_pair(start, end, "exhibit range")
        _int(strict, "exhibit strict count", 1, _U64)
        if type(sha) is not str or not _DIGEST_RE.match(sha):
            raise ValueError("exhibit digest is not exact")
        if (start, end) != FDES[name] or sha != W_SHA:
            raise ValueError("exhibit is not its recorded FDE: %s" % name)
    if sum(EXHIBITS[name][1] - EXHIBITS[name][0]
           for name in EXHIBIT_NAMES) != 1706:
        raise ValueError("exhibit byte total is not exact")
    if sum(EXHIBITS[name][2] for name in EXHIBIT_NAMES) != 426:
        raise ValueError("exhibit strict total is not exact")
    for table, what, counts in (
            (CALL_SITES, "call site", [20]),
            (DIRECT_CALLS, "direct call", [5]),
            (GOT_CALLS, "GOT call", [14]),
            (JUMPS, "jump", [81]),
            (RET_SITES, "ret", [1])):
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
    if RET_SITES != {"wait": (W_RET,)}:
        raise ValueError("ret table is not exact")
    if type(NOP_SITES) is not tuple or len(NOP_SITES) != 9:
        raise ValueError("nop table is not exact")
    for site in NOP_SITES:
        _va(site, "nop site")
        if not W_START <= site < W_END:
            raise ValueError("nop site is outside the exhibit")
    if 426 - len(NOP_SITES) != 417:
        raise ValueError("nop table is not exact")
    if type(BYTE_CHECKS) is not list or len(BYTE_CHECKS) != 17:
        raise ValueError("BYTE_CHECKS table is not exact")
    for addr, hexs in BYTE_CHECKS:
        _va(addr, "pinned site")
        if type(hexs) is not str or not re.fullmatch(
                r"[0-9a-f]{2}(?: [0-9a-f]{2})*", hexs):
            raise ValueError("BYTE_CHECKS table is not exact")
    if GOT_ADDENDS != {
            0x64E0FD8: 0x5BB1A60, 0x64EC148: 0x64FFF28,
            0x64EC150: 0x5BB66B0, 0x64EC158: 0x5BB6400,
            0x64EC160: 0x5BB6790, 0x64EC168: 0x64FFF20,
            0x64EC170: 0x5BB6070, 0x64BD230: 0x43BDAE,
            0x64BD260: 0x44F892, 0x64BD278: 0x44F892,
            0x64BD290: 0x44F892}:
        raise ValueError("GOT addend table is not exact")
    if GOT_IMPORTS != {0x64E06B8: "syscall",
                       0x64E1558: "sched_yield"}:
        raise ValueError("GOT import table is not exact")
    if type(LOCATION_RECORDS) is not tuple \
            or len(LOCATION_RECORDS) != 4:
        raise ValueError("LOCATION_RECORDS table is not exact")
    for slot, addend, length, line, col, path in LOCATION_RECORDS:
        _va(slot, "Location slot"); _va(addend, "Location addend")
        _int(length, "Location length", 1, _U64)
        _int(line, "Location line", 1, _U64)
        _int(col, "Location col", 1, _U64)
        _text(path, "Location path")
        if len(path) != length or GOT_ADDENDS.get(slot) != addend:
            raise ValueError("LOCATION_RECORDS table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 8
            or len(set(MANIFEST_NAMES)) != 8 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _objdump_bytes(lines, start, end):
    """Exhibit bytes from the tiled objdump byte columns; the
    tiling is then re-validated against these bytes by
    _exhibit_tuples."""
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


def _check_packet(packet, hex_path=None, records_path=None):
    """Packet exhibits/records identity, without the binary:
    {name: (exhibit bytes, objdump lines)} after exact
    validation, needle checks first so each corruption fails
    at its own check rather than at the equality check."""
    _validate_tables()
    records = _read_records(_read_file(
        packet / "records.json" if records_path is None
        else records_path, "records.json"))
    wait_rec = records.get("bodies", {}).get("wait", {}) \
        if type(records.get("bodies")) is dict else {}
    if type(wait_rec) is not dict or wait_rec.get("bytes") != 1706:
        raise ValueError("records wait byte count != 1706")
    if wait_rec.get("sha256") != W_SHA:
        raise ValueError("records wait sha mismatch")
    records = _validate_records(records)
    exhibits = {}
    for name in EXHIBIT_NAMES:
        start, end, strict, sha = EXHIBITS[name]
        lines = _decode_text(
            _read_file(packet / "fde1a60.objdump.txt",
                       "objdump exhibit"),
            "objdump exhibit").splitlines()
        shown = _objdump_bytes(lines, start, end)
        claimed = _hex_bytes(_read_file(
            packet / "fde1a60.hex" if hex_path is None else hex_path,
            "hex exhibit"), "fde1a60.hex")
        for site in (0x5BB1DD0, 0x5BB1E5C):
            if claimed[site - start:site - start + 5] \
                    != b"\xbf\xca\x00\x00\x00":
                raise ValueError(
                    "futex nr 202 (mov edi,0xca) missing at %#x" % site)
        if claimed[0x5BB1A98 - start:0x5BB1A98 - start + 10] \
                != b"\x48\xbb" + GOLDEN.to_bytes(8, "little"):
            raise ValueError("golden ratio constant missing")
        if claimed != shown:
            raise ValueError("fde1a60.hex != objdump body")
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
        nop_sites = tuple(int(row[0], 16) for row in rows
                          if "nop" in (row[2] + " " + row[3]).split()[:5])
        _require(nop_sites == NOP_SITES,
                 "%s nop sites are not exact" % name)
        _require(strict - len(nop_sites) == 417,
                 "%s count excluding nop padding is not exact" % name)
        lock_counts = {}
        for row in rows:
            if row[2] == "lock":
                verb = row[3].split(" ", 1)[0]
                lock_counts[verb] = lock_counts.get(verb, 0) + 1
        _require(lock_counts == {"cmpxchg": 4, "xadd": 5, "and": 1,
                                 "dec": 2},
                 "%s lock sites are not exact: %s" % (name, lock_counts))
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
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(ROOT / "artifacts" / "node" / "115" / "hl-node"))
    ap.add_argument("--hex", default=str(PACKET / "fde1a60.hex"))
    ap.add_argument("--records", default=str(PACKET / "records.json"))
    args = ap.parse_args()
    try:
        packet = _packet()
        records, exhibits = _check_packet(packet, args.hex,
                                          args.records)
        if check_manifest(packet) != 8:
            raise ValueError("MANIFEST entry count is not exact")
        data = _read_file(args.binary, "binary")
        if len(data) != TARGET_SIZE:
            raise ValueError("binary size %d != %d"
                             % (len(data), TARGET_SIZE))
        if hashlib.sha256(data).hexdigest() != TARGET_SHA:
            raise ValueError("binary digest mismatch")
        sections = _sections(data)
        if sections[".text"][:3] != (TEXT_VA, TEXT_OFF, TEXT_SIZE):
            raise ValueError(".text slice is not exact")
        if sections[".rela.dyn"][1:3] != (RELA_OFF, RELA_SIZE):
            raise ValueError(".rela.dyn slice is not exact")
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fdes = _parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
        if FDES["wait"] not in fdes:
            raise ValueError("wait is not an .eh_frame FDE")
        claimed = exhibits["wait"][0]
        if data[W_START - 0x1000:W_END - 0x1000] != claimed:
            raise ValueError("wait bytes != binary body")
        if data[W_RET - 0x1000] != 0xC3:
            raise ValueError("no ret at 0x5bb20a2")
        for site, tgt in DIRECT_CALLS["wait"]:
            off = site - 0x1000
            if data[off] != 0xE8:
                raise ValueError("no E8 at %s" % hex(site))
            disp = struct.unpack_from("<i", data, off + 1)[0]
            if site + 5 + disp != tgt:
                raise ValueError(
                    "E8 at %s targets %s, not %s"
                    % (hex(site), hex(site + 5 + disp), hex(tgt)))
        msg = data[0x93FCD4:0x93FCD4 + 28]
        if msg != b"RwLock reader count overflow":
            raise ValueError("overflow message mismatch: %r" % msg)
        if ".data.rel.ro" not in sections:
            raise ValueError("ELF image has no .data.rel.ro section")
        rel_addr, rel_off, rel_size, _rele = sections[".data.rel.ro"]
        if rel_addr - rel_off != 0x2000:
            raise ValueError(".data.rel.ro mapping is not exact")
        for slot, addend, length, line, col, path in LOCATION_RECORDS:
            if not rel_addr <= slot < rel_addr + rel_size:
                raise ValueError(
                    "Location slot %#x escapes .data.rel.ro" % slot)
            ptr, ln, ln_no, col_no = struct.unpack_from(
                "<QQII", data, slot - 0x2000)
            if ptr != 0 or ln != length or ln_no != line \
                    or col_no != col:
                raise ValueError("Location struct %#x mismatch" % slot)
            if data[addend:addend + length] != path.encode():
                raise ValueError(
                    "Location file string %#x mismatch" % slot)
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
        ff15 = 0
        pos = text.find(b"\xff\x15")
        while pos >= 0:
            if pos + 6 <= len(text):
                disp = struct.unpack_from("<i", text, pos + 2)[0]
                if TEXT_VA + pos + 6 + disp == SELF_SLOT:
                    ff15 += 1
            pos = text.find(b"\xff\x15", pos + 1)
        if ff15 != CENSUS_GOT:
            raise ValueError("GOT-indirect caller count %d != 127" % ff15)
        loads = 0
        for rex in (0x48, 0x49, 0x4C, 0x4D):
            pat = bytes([rex, 0x8B])
            pos = text.find(pat)
            while pos >= 0:
                if pos + 7 <= len(text) \
                        and (text[pos + 2] & 0xC7) == 0x05:
                    disp = struct.unpack_from("<i", text, pos + 3)[0]
                    if TEXT_VA + pos + 7 + disp == SELF_SLOT:
                        loads += 1
                pos = text.find(pat, pos + 1)
        if loads != 0:
            raise ValueError(
                "register-indirect slot loads %d != 0" % loads)
        e8 = 0
        pos = text.find(b"\xe8")
        while pos >= 0:
            if pos + 5 <= len(text):
                disp = struct.unpack_from("<i", text, pos + 1)[0]
                if TEXT_VA + pos + 5 + disp == W_START:
                    e8 += 1
            pos = text.find(b"\xe8", pos + 1)
        if e8 != 0:
            raise ValueError("direct E8 caller count %d != 0" % e8)
        if records["caller_sites"] != {"e8_total": 0, "got_total": 127,
                                       "self_got_slot": "0x64e0fd8"}:
            raise ValueError("records census mismatch")
    except ValueError as exc:
        fail("identity reader: %s" % exc)
    print(f"Verified node #115 lu RwLock read-wait packet: wait "
          f"0x{W_START:x}..0x{W_END:x} ({W_END - W_START}B, "
          f"426 instructions, single ret), "
          f"futex wait x2, RwLock overflow panic, "
          f"0 direct callers, 127 GOT sites")


if __name__ == "__main__":
    main()
