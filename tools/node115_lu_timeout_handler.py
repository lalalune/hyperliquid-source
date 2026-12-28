#!/usr/bin/env python3
"""Static verifier for the node #115 lu timeout-handler packet (RE-001).

Checks the handler body at 0x5bb3ca0 against the node #115 binary without
executing anything: target digest, body hash, FDE range, single ret,
claim/helper/cleanup/table-create/release sites, shift and bounds checks,
GOT resolutions, panic Location file/lines and message prefixes, the
whole-.text caller census, and that no instruction writes to the node.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and unchecked
spellings (the old verifier opened the binary, hex and records by
path following symlinks, assumed the va - 0x1000 / va - 0x2000 /
.rodata mappings and the .text slice without checking any of them
against the ELF, agreed records.json only on the body byte count,
range, ret and a non-null sha, accepted the hex exhibit in any
case/spacing/wrapping bytes.fromhex would take, shelled out to
objdump/readelf and regex-counted their text, never read the
stored objdump exhibit or the MANIFEST at all, and let a
lone-surrogate fail() message through unchecked).  The single
exhibit is the handler FDE 0x5bb3ca0..0x5bb3e41 (417 bytes, 105
strict instructions plus 2 continuation byte lines -- the 107
recorded instruction lines -- 1 nop row, 6 calls -- 3
register-indirect helper/cleanup/table-create calls and 3
GOT-indirect panic-wrapper calls -- 15 jumps all contained, one
ret at 0x5bb3e23): its stored objdump rows tile the range
exactly, their byte columns match the single-line lowercase hex
exhibit, and direct jump targets and GOT comment slots agree
with their own displacements.  .rela.dyn is read in-process
(60723 entries, duplicate offsets refused; every recorded GOT
resolution and panic Location relocation resolves exactly, and
no relocation addend resolves to the handler), the body is
required to be an .eh_frame FDE exactly, and the panic Location
structs and message strings are read through section mappings
validated against the ELF.  The GOT opcode-scan census inside
the body (2 slots; the bounds-helper call ends exactly at the
body end, so it is not a scan start) and the whole-.text caller
census (3 direct E8 sites, 0 GOT sites) keep the old opcode-scan
semantics over the recorded .text slice.  fail() and the nested
at() keep their exact merged shapes (at() still refuses
bool/float/str and below-0x1000 addresses; fail() now also
refuses lone-surrogate messages), the --binary/--hex/--records
overrides keep working through the same reader, main() prints
the same FAIL: lines (stderr) and success line and fails closed
when the binary is absent, and the eight-entry MANIFEST (count
updated 7 -> 8 for the appended identity test) is checked
exactly.  Importing this module mutates nothing and reads
nothing.
"""

import argparse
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



SLUG = 'RE-001-node115-lu-timeout-handler'
TOOL = Path(__file__).resolve()
ROOT = TOOL.parents[1]
PACKET = ROOT / "research" / "work-items" / SLUG
PACKET_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "research", "work-items", SLUG)
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
RECORDS = PACKET / "records.json"

TARGET_SIZE = 105896032
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_SIZE = TARGET_SIZE
BIN_SHA256 = TARGET_SHA
BODY_LO, BODY_HI = 0x5BB3CA0, 0x5BB3E41
BODY_SHA = "861103e78cc356cb3a41a673b24a1dd995c0dc3f4cd7669c434d9c55985b547d"
RET_SITE = 0x5BB3E23
GOLDEN = 0x9E3779B97F4A7C15
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
GOT_TABLE, GOT_CLEANUP = 0x64EC148, 0x64EC150
GOT_CREATE, GOT_HELPER = 0x64EC158, 0x64EC160
GOT_SUBTRACT, GOT_SHIFT, GOT_BOUNDS = 0x64DF848, 0x64E0820, 0x64DF620
EXPECT_GOT = {
    0x64EC148: 0x64FFF28, 0x64EC150: 0x5BB66B0,
    0x64EC158: 0x5BB6400, 0x64EC160: 0x5BB6790,
    0x64DF848: 0x1681E40, 0x64E0820: 0x1681E20,
    0x64DF620: 0x1680CBF,
}
LOCATION_STRUCTS = (
    (0x64BD260, 352, 45), (0x64BD278, 352, 5), (0x64BD2A8, 390, 23),
)
PANIC_FILE_VA = 0x44F892
PANIC_FILE = (b"/home/ubuntu/hl/code_Mainnet/z_vendor/"
              b"parking_lot_core/src/parking_lot.rs")
PANIC_STRINGS = (
    (0x46EB5C, b"attempt to shift right with overflow"),
    (0x46EB80, b"attempt to subtract with overflow"),
    (0x4400EF, b" index out of bounds: the len is "),
)

STRICT_COUNT = 105
CONTINUATION_COUNT = 2
NOP_COUNT = 1
REG_INDIRECT_CALLS = (0x5BB3D8A, 0x5BB3DC1, 0x5BB3DE1)
NEEDLES = [
    (0x5BB3CA0, "554157415641554154534883ec", "body prologue"),
    (0x5BB3CBC, "49bd157c4a7fb979379e", "golden-ratio movabs"),
    (0x5BB3CF7, "f0480fc102", "release xadd"),
    (0x5BB3D5C, "f04a0fb12c01", "claim cmpxchg"),
    (0x5BB3D8A, "41ffd4", "helper call r12"),
    (0x5BB3DC1, "41ffd2", "cleanup call r10"),
    (0x5BB3DE1, "41ffd1", "table-create call r9"),
    (0x5BB3E05, "488d3d54949000", "subtract Location lea"),
    (0x5BB3E0C, "ff1536ba9200", "subtract wrapper GOT call"),
    (0x5BB3E23, "c3", "single ret"),
    (0x5BB3E24, "488d3d4d949000", "shift Location lea"),
    (0x5BB3E2B, "ff15efc99200", "shift wrapper GOT call"),
    (0x5BB3E31, "488d1570949000", "bounds Location lea"),
    (0x5BB3E3B, "ff15dfb79200", "bounds helper GOT call"),
]
# Site fragments the old objdump need() checks required, now
# checked against the stored exhibit rows exactly.
NEED_FRAGS = [
    (0x5BB3D5C, ("lock cmpxchg", "rbp")),
    (0x5BB3D8A, ("call", "r12")),
    (0x5BB3DC1, ("call", "r10")),
    (0x5BB3DE1, ("call", "r9")),
    (0x5BB3CF7, ("lock xadd", "rdx")),
    (0x5BB3D21, ("mov", "0x40")),
    (0x5BB3D26, ("sub",)),
    (0x5BB3D29, ("jb",)),
    (0x5BB3D32, ("jae",)),
    (0x5BB3D46, ("cmp", "rsi")),
    (0x5BB3D49, ("jae",)),
    (0x5BB3E05, ("lea", "64bd260")),
    (0x5BB3E0C, ("call", "64df848")),
    (0x5BB3E24, ("lea", "64bd278")),
    (0x5BB3E2B, ("call", "64e0820")),
    (0x5BB3E31, ("lea", "64bd2a8")),
    (0x5BB3E3B, ("call", "64df620")),
]
STORE_DESTINATIONS = ("rsp+0x8", "rsp+0x10", "rcx+r8*1", "rdx")
# Opcode-scan census inside the body, old semantics exactly: starts
# in [BODY_LO, BODY_HI - 6), so the bounds-helper GOT call at
# 0x5bb3e3b (ending exactly at BODY_HI) is not a scan start.
GOT_SCAN = {0x64DF848: 1, 0x64E0820: 1}
E8_SCAN = {}
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "handler.hex", "handler.objdump.txt",
    "../../../tools/node115_lu_timeout_handler.py",
    "../../../tests/test_node115_lu_timeout_handler.py",
    "../../../tests/test_node115_lu_timeout_handler_identity.py",
]

CALL_SITES = (96157066, 96157121, 96157153, 96157196, 96157227, 96157243)
JUMPS = ((96156895, 96156958),
 (96156897, 96157147),
 (96156940, 96157107),
 (96156952, 96157147),
 (96156969, 96157189),
 (96156978, 96157220),
 (96157001, 96157233),
 (96157026, 96157053),
 (96157034, 96156912),
 (96157042, 96156912),
 (96157048, 96157202),
 (96157099, 96156912),
 (96157105, 96157036),
 (96157141, 96156958),
 (96157183, 96156975))

EXPECTED_RECORDS = {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
 'bodies': {'handler': {'body_proper_bytes': 388,
                        'bytes': 417,
                        'instructions': 107,
                        'instructions_excluding_nop_padding': 106,
                        'next_function': '0x5bb3e50',
                        'panic_tail_bytes': 29,
                        'range': '0x5bb3ca0..0x5bb3e41',
                        'ret': '0x5bb3e23',
                        'sha256': '861103e78cc356cb3a41a673b24a1dd995c0dc3f4cd7669c434d9c55985b547d'}},
 'caller_sites': {'e8_total': 3,
                  'got_total': 0,
                  'sites': {'0x5bb1f09': 'family FDE 0x5bb1a60, '
                                         'rdi=[rsp+0x10] node, post-call '
                                         'walk/unlink/release on rdx',
                            '0x5bb264d': 'timed wait first-phase timeout, '
                                         'rdi=r15 stack node, post-call '
                                         'walk/unlink/release on rdx',
                            '0x5bb2df2': 'timed wait second-phase timeout, '
                                         'rdi=[rsp+0x28] TLS node, rdx '
                                         'kept in r12, post-call '
                                         'walk/unlink/release'}},
 'census': {'e8_handler_callers': ['0x5bb1f09', '0x5bb264d', '0x5bb2df2'],
            'got_handler_callers': []},
 'component': 'base/src/lu.rs conversion context, timeout handler '
              '0x5bb3ca0',
 'got_resolutions': {'0x64ec148': '0x64fff28',
                     '0x64ec150': '0x5bb66b0',
                     '0x64ec158': '0x5bb6400',
                     '0x64ec160': '0x5bb6790'},
 'inviting_prior': {'packet': 190, 'pr': 2206},
 'panic_paths': {'bounds': {'format': ' index out of bounds: the len is {} '
                                      'but the index is {}',
                            'format_addr': '0x4400ef',
                            'helper': '0x1680cbf',
                            'location': 'parking_lot.rs:390:23',
                            'location_struct': '0x64bd2a8',
                            'site': '0x5bb3e31',
                            'trigger': 'bucket index >= [table+0x8]'},
                 'shift': {'location': 'parking_lot.rs:352:5',
                           'location_struct': '0x64bd278',
                           'message_len_passed': 73,
                           'message_prefix': 'attempt to shift right with '
                                             'overflow',
                           'message_ptr': '0x46eb5c',
                           'site': '0x5bb3e24',
                           'trigger': 'shift amount >= 64 ([table+0x18] == '
                                      '0)',
                           'wrapper': '0x1681e20'},
                 'subtract': {'location': 'parking_lot.rs:352:45',
                              'location_struct': '0x64bd260',
                              'message_len_passed': 67,
                              'message_prefix': 'attempt to subtract with '
                                                'overflow',
                              'message_ptr': '0x46eb80',
                              'site': '0x5bb3e05',
                              'trigger': 'shift subtraction borrows '
                                         '([table+0x18] > 64)',
                              'wrapper': '0x1681e40'}},
 'panic_runtime': '0x1680e80',
 'panic_source_file': '/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core/src/parking_lot.rs',
 'signature': {'args': 'rdi = waiter node pointer',
               'returns': 'rax = slot key ([rdi]), rdx = claimed bucket '
                          'entry'},
 'sites': {'bounds_check': '0x5bb3d49',
           'claim_cmpxchg': '0x5bb3d5c',
           'cleanup_call': '0x5bb3dc1',
           'golden_ratio': '0x9e3779b97f4a7c15',
           'helper_call': '0x5bb3d8a',
           'release_xadd': '0x5bb3cf7',
           'shift_borrow_jump': '0x5bb3d29',
           'shift_check': '0x5bb3d32',
           'table_create_call': '0x5bb3de1'},
 'table_layout': {'base': '[table] qword',
                  'bucket_bits': '[table+0x18] dword',
                  'bucket_count': '[table+0x8] qword',
                  'entry_stride': 64},
 'target': {'node': 115,
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032}}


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








def _hex_exhibit(raw, what="handler.hex"):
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
    if SLUG != 'RE-001-node115-lu-timeout-handler':
        raise ValueError("SLUG table is not exact")
    if (TARGET_SIZE, BIN_SIZE) != (105896032, 105896032):
        raise ValueError("expected binary size is not exact")
    if TARGET_SHA != BIN_SHA256 or not re.fullmatch(
            r"[0-9a-f]{64}", TARGET_SHA):
        raise ValueError("expected binary digest is not exact")
    if (BODY_LO, BODY_HI, RET_SITE) != (0x5BB3CA0, 0x5BB3E41,
                                        0x5BB3E23):
        raise ValueError("body range table is not exact")
    _range_pair(BODY_LO, BODY_HI, "body range")
    if BODY_HI - BODY_LO != 417 or not re.fullmatch(
            r"[0-9a-f]{64}", BODY_SHA):
        raise ValueError("body identity table is not exact")
    if GOLDEN != 0x9E3779B97F4A7C15:
        raise ValueError("golden-ratio table is not exact")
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
    if (GOT_TABLE, GOT_CLEANUP, GOT_CREATE, GOT_HELPER,
            GOT_SUBTRACT, GOT_SHIFT, GOT_BOUNDS) != (
            0x64EC148, 0x64EC150, 0x64EC158, 0x64EC160,
            0x64DF848, 0x64E0820, 0x64DF620):
        raise ValueError("GOT slot table is not exact")
    if EXPECT_GOT != {
            0x64EC148: 0x64FFF28, 0x64EC150: 0x5BB66B0,
            0x64EC158: 0x5BB6400, 0x64EC160: 0x5BB6790,
            0x64DF848: 0x1681E40, 0x64E0820: 0x1681E20,
            0x64DF620: 0x1680CBF}:
        raise ValueError("GOT resolution table is not exact")
    if LOCATION_STRUCTS != ((0x64BD260, 352, 45),
                            (0x64BD278, 352, 5),
                            (0x64BD2A8, 390, 23)):
        raise ValueError("panic Location table is not exact")
    if PANIC_FILE_VA != 0x44F892 or len(PANIC_FILE) != 73:
        raise ValueError("panic file table is not exact")
    if PANIC_STRINGS != (
            (0x46EB5C, b"attempt to shift right with overflow"),
            (0x46EB80, b"attempt to subtract with overflow"),
            (0x4400EF, b" index out of bounds: the len is ")):
        raise ValueError("panic string table is not exact")
    if (STRICT_COUNT, CONTINUATION_COUNT, NOP_COUNT) != (105, 2, 1):
        raise ValueError("exhibit count table is not exact")
    if REG_INDIRECT_CALLS != (0x5BB3D8A, 0x5BB3DC1, 0x5BB3DE1):
        raise ValueError("register-indirect call table is not exact")
    if type(NEEDLES) is not list or len(NEEDLES) != 14:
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
    if type(NEED_FRAGS) is not list or len(NEED_FRAGS) != 17:
        raise ValueError("NEED_FRAGS table is not exact")
    for va, frags in NEED_FRAGS:
        _va(va, "need site")
        if not BODY_LO <= va < BODY_HI or type(frags) is not tuple \
                or not frags or any(type(f) is not str or not f
                                     for f in frags):
            raise ValueError("NEED_FRAGS table is not exact")
    if STORE_DESTINATIONS != ("rsp+0x8", "rsp+0x10",
                               "rcx+r8*1", "rdx"):
        raise ValueError("store destination table is not exact")
    for table, what, count in ((CALL_SITES, "call", 6),
                               (JUMPS, "jump", 15)):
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
    for table, what, total in ((GOT_SCAN, "GOT census", 2),
                               (E8_SCAN, "E8 census", 0)):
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
    string is refused instead of agreed on the body byte count,
    range, ret and non-null sha the old verifier happened to
    read."""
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
        _read_file(packet / "handler.objdump.txt",
                   "handler.objdump.txt"),
        "handler.objdump.txt")
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("handler.objdump.txt ending is not exact")
    return text[:-1].split("\n")


def _check_packet(packet, hex_path=None, records_path=None):
    """Packet exhibit/records identity, without the binary:
    (records, pinned body bytes, objdump lines) after exact
    validation.  The --hex/--records overrides read through the
    same reader.  Needles are checked on the pinned bytes first,
    so each corruption control fails at its own check."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(_read_file(
        packet / "records.json" if records_path is None
        else records_path, "records.json")))
    _require(records["target"] == {"node": 115, "sha256": TARGET_SHA,
                                    "size": TARGET_SIZE},
             "records target identity is not exact")
    _require(records["bodies"]["handler"]["bytes"]
             == BODY_HI - BODY_LO
             and records["bodies"]["handler"]["sha256"] == BODY_SHA
             and records["bodies"]["handler"]["range"]
             == "0x5bb3ca0..0x5bb3e41"
             and records["bodies"]["handler"]["ret"] == "0x5bb3e23",
             "records body identity is not exact")
    claimed = _hex_exhibit(_read_file(
        packet / "handler.hex" if hex_path is None else hex_path,
        "handler.hex"))
    for va, needle, name in NEEDLES:
        off = va - BODY_LO
        _require(claimed[off:off + len(needle) // 2]
                 == bytes.fromhex(needle),
                 "handler.hex missing %s at body offset %s"
                 % (name, hex(off)))
    _require(hashlib.sha256(claimed).hexdigest() == BODY_SHA,
             "handler.hex sha mismatch")
    _require(claimed[RET_SITE - BODY_LO] == 0xC3,
             "ret misplaced (expected c3 at body offset %s)"
             % hex(RET_SITE - BODY_LO))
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
    _require(sum(1 for row in rows
                 if row[2] == "nop" or row[3].startswith("nop "))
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
    by_va = {int(row[0], 16): row[2] + " " + row[3] for row in rows}
    for va, frags in NEED_FRAGS:
        text = by_va.get(va, "")
        for frag in frags:
            _require(frag in text,
                     "site %s: %r lacks %r" % (hex(va), text, frag))
    # No node writes: every memory-destination store must target
    # the stack spills, the bucket cmpxchg, or the bucket xadd.
    for addr_text, _byte_text, mnemonic, operands in rows:
        match = re.search(r"PTR \[([^\]]+)\],",
                          mnemonic + " " + operands)
        if match:
            _require(match.group(1) in STORE_DESTINATIONS,
                     "unexpected memory store at %#x: %r"
                     % (int(addr_text, 16),
                        mnemonic + " " + operands))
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


def _caller_sites(text):
    """Direct E8 caller sites (hex strings) over one exact .text
    slice, old opcode-scan semantics exactly."""
    text = _data(text, ".text slice")
    if len(text) != TEXT_SIZE:
        raise ValueError(".text slice length is not exact")
    sites = []
    pos = 0
    while True:
        pos = text.find(b"\xe8", pos)
        if pos < 0 or pos + 5 > len(text):
            break
        va = TEXT_VA + pos
        if va + 5 + struct.unpack_from("<i", text, pos + 1)[0] \
                == BODY_LO:
            sites.append(hex(va))
        pos += 1
    return sites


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


def _va_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the
    old verifier assumed va - 0x2000 / va without checking."""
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
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(ROOT / "artifacts" / "node" / "115" / "hl-node"))
    ap.add_argument("--hex", default=str(PACKET / "handler.hex"))
    ap.add_argument("--records", default=str(PACKET / "records.json"))
    args = ap.parse_args()

    try:
        _validate_tables()
        records, pinned, _lines = _check_packet(
            PACKET, args.hex, args.records)
        body_rec = records["bodies"]["handler"]
        if body_rec["bytes"] != BODY_HI - BODY_LO \
                or body_rec["range"] != "0x5bb3ca0..0x5bb3e41":
            fail("records body range/bytes mismatch")
        if body_rec["ret"] != "0x5bb3e23" \
                or body_rec["sha256"] != BODY_SHA:
            fail("records ret/sha mismatch")

        data = _read_file(args.binary, "binary")
        if len(data) != TARGET_SIZE:
            fail(f"binary size {len(data)} != {TARGET_SIZE}")
        if hashlib.sha256(data).hexdigest() != TARGET_SHA:
            fail("binary digest mismatch")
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
        for slot, want in EXPECT_GOT.items():
            entry = rela.get(slot)
            if entry is None or entry[0] != 8 or entry[1] != want:
                fail(f"GOT {hex(slot)} -> "
                     f"{entry[1] if entry else None} != {hex(want)}")
        for slot_text, target_text in \
                records["got_resolutions"].items():
            slot = int(slot_text, 16)
            entry = rela.get(slot)
            if entry is None or entry[0] != 8 \
                    or entry[1] != int(target_text, 16):
                fail("GOT resolution %s is not exact" % slot_text)
        if any(addend == BODY_LO for _info, addend in rela.values()):
            fail("a GOT slot resolves to the handler")
        for va, _line, _col in LOCATION_STRUCTS:
            entry = rela.get(va)
            if entry is None or entry[0] != 8 \
                    or entry[1] != PANIC_FILE_VA:
                fail(f"panic Location {hex(va)} does not point at "
                     f"the file string")

        body = data[BODY_LO - 0x1000:BODY_HI - 0x1000]
        if len(body) != BODY_HI - BODY_LO:
            fail("body length mismatch")
        if pinned != body:
            fail("handler.hex does not match binary slice")
        if hashlib.sha256(body).hexdigest() != body_rec["sha256"]:
            fail("handler body hash mismatch")

        # Byte-level transition sites.
        def at(va, n):
            # bool/float va or va below 0x1000 sliced from the binary
            # tail; bool/negative n read 1 byte / nothing, unchecked.
            if type(va) is not int or type(n) is not int:
                raise TypeError('at requires exact int va and n')
            if va < 0x1000 or n < 0:
                raise ValueError('at va below 0x1000 or n negative')
            return data[va - 0x1000:va - 0x1000 + n]

        if at(0x5BB3CBC, 10) != bytes.fromhex("49bd157c4a7fb979379e"):
            fail("golden-ratio movabs immediate mismatch")
        if struct.unpack("<Q", at(0x5BB3CBE, 8))[0] != GOLDEN:
            fail("golden-ratio value mismatch")
        if at(0x5BB3CF7, 5) != bytes.fromhex("f0480fc102"):
            fail("release xadd bytes mismatch")
        if at(0x5BB3D5C, 6) != bytes.fromhex("f04a0fb12c01"):
            fail("claim cmpxchg bytes mismatch")
        if at(RET_SITE, 1) != b"\xc3":
            fail("ret byte mismatch")
        if at(BODY_HI, 15) != b"\xcc" * 15:
            fail("int3 padding after FDE mismatch")
        if at(0x5BB3E50, 1) != b"\x55":
            fail("next function does not start with push rbp")

        # Panic Location structs (file offset = VA - 0x2000,
        # validated against the section table above).
        for va, line, col in LOCATION_STRUCTS:
            off = _va_offset(sections, va, 24, 0x2000,
                             "panic Location")
            _ptr, length = struct.unpack_from("<QQ", data, off)
            ln, cl = struct.unpack_from("<II", data, off + 16)
            if (length, ln, cl) != (73, line, col):
                fail(f"Location {hex(va)} = ({length}, {ln}, {cl}) "
                     f"!= (73, {line}, {col})")
        file_off = _va_offset(sections, PANIC_FILE_VA,
                              len(PANIC_FILE), 0, "panic file string")
        if data[file_off:file_off + len(PANIC_FILE)] != PANIC_FILE:
            fail("panic source file string mismatch")
        for va, prefix in PANIC_STRINGS:
            off = _va_offset(sections, va, len(prefix), 0,
                             "panic message")
            if data[off:off + len(prefix)] != prefix:
                fail("panic message prefix mismatch at %s" % hex(va))

        counts, e8_counts = _body_census(body)
        if counts != GOT_SCAN:
            fail("GOT census inside the body is not exact")
        if e8_counts != E8_SCAN:
            fail("E8 census inside the body is not exact")

        # Whole-.text caller census for direct E8 calls to the
        # handler; GOT callers are the relocation check above.
        text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
        sites = _caller_sites(text)
        want_sites = records["census"]["e8_handler_callers"]
        if sites != want_sites:
            fail(f"E8 caller census {sites} != {want_sites}")
        if records["census"]["got_handler_callers"] != []:
            fail("records GOT census mismatch")
        if _check_manifest(PACKET) != 8:
            fail("MANIFEST entry count is not exact")
    except ValueError as exc:
        fail("identity reader: %s" % exc)
    print(f"Verified node #115 lu timeout-handler packet: handler "
          f"0x5bb3ca0..0x5bb3e41 (417B, 107 instructions, single ret), "
          f"census 3 E8 / 0 GOT caller sites, no node writes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
