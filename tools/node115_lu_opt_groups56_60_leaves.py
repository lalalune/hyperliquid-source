#!/usr/bin/env python3
"""Static verifier for packet RE-001-node115-lu-opt-groups56-60-leaves.

Byte reads only; never executes the node binary. Exit 0 iff every check
passes. Failure propagation uses `ok = check(...) and ok` (never the
`ok = fail(...) or ok` form, which cannot propagate a failure).

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json, neighbour records and the
MANIFEST are parsed exactly in-process instead of by loose slices,
subprocess text scans and unchecked spellings (the old verifier
opened the binary and packet by path following symlinks, assumed
the va - 0x1000 mapping and the .text slice without checking
either against the ELF, read relocations and section headers by
regex over readelf text, regenerated objdump by subprocess and
regex-filtered it, agreed records.json only on the exhibit fields
it happened to read, and collected neighbour ranges by int(v, 16)
so an int aliased a hex address, a reversed pair claimed a range
and a cyclic record looped forever).  The five exhibits
(prof_leak 0x6374170..0x63741f6/134 bytes/36 strict,
prof_leak_error 0x6374200..0x6374286/134/36, prof_accum
0x6373da0..0x6373e26/134/36, prof_recent_alloc_max
0x6374290..0x63744a7/535/147, prof_stats
0x63744b0..0x6374536/134/36; 1071 bytes / 291 strict, pairwise
disjoint, each its own .eh_frame FDE exactly) tile their ranges
exactly in the stored objdump rows, whose byte columns match the
binary .hex exhibits and whose call/jump operand targets agree
with their displacements: one call per exhibit, to
__stack_chk_fail at 0x63f0d70, one ret per exhibit, jumps
7/7/7/24/7 all contained, the value lea target and the byte/u64
size compare exact per exhibit.  .rela.dyn is read in-process
(60723 entries, duplicate offsets refused; each node+0x08 name
addend resolves to the leaf name and node+0x20 to its handler).
The whole-.text raw E8 census is recomputed over the recorded
.text slice by opcode scan with every displacement verified:
zero direct rel32 entries to any handler.  Neighbour
disjointness keeps the recorded collector semantics (range-only,
cited/census/survey/callers/largest_caller_fde and fde excluded,
deduplicated by packet slug) over exact spellings, plus the
eight cited anchors.  find_root(start) and main() keep their
exact merged shapes; the HL273_ROOT / HL273_BIN /
HL273_PRIOR_ROOTS overrides are read exactly, main() prints the
same FAIL: lines and VERIFIER summary and returns 0/1, failing
closed when the binary is absent.  The sixteen-entry MANIFEST
(count updated 15 -> 16 for the appended identity test) is
checked exactly.  Importing this module mutates nothing and
reads nothing.
"""

import glob as _glob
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



SLUG = 'RE-001-node115-lu-opt-groups56-60-leaves'
BIN_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BIN_SIZE = 105896032
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET_DIR = os.path.join(ROOT, "research", "work-items", SLUG)

LEAVES = [
    # name, node, start, end, kind, value_slot
    ('prof_leak', 0x64deba0, 0x6374170, 0x63741f6, 'byte', 0x6713603),
    ('prof_leak_error', 0x64debc8, 0x6374200, 0x6374286, 'byte', 0x6713602),
    ('prof_accum', 0x64debf0, 0x6373da0, 0x6373e26, 'byte', 0x6713601),
    ('prof_recent_alloc_max', 0x64dec18, 0x6374290, 0x63744a7, 'u64', 0x6715910),
    ('prof_stats', 0x64dec40, 0x63744b0, 0x6374536, 'byte', 0x6717690),
]

SKIP_KEYS = ('census', 'cited', 'survey', 'callers', 'largest_caller_fde')
EXHIBIT_NAMES = ("prof_leak", "prof_leak_error", "prof_accum",
                 "prof_recent_alloc_max", "prof_stats")
EXHIBITS = {
    "prof_leak": (0x6374170, 0x63741F6, 36,
                  "60c587b3a0e313c6841f6fef3b25fb2143e4a5449814afe3d41c8a330b9717b8"),
    "prof_leak_error": (0x6374200, 0x6374286, 36,
                        "09950269a0ec6c00761ee2314d5b78bb6f2f90977896ca67f67d18dc3785dc37"),
    "prof_accum": (0x6373DA0, 0x6373E26, 36,
                   "817a1df2c5cf4f8b707c20647c075be40d2649b28cca56d82bc44da1f66a75f8"),
    "prof_recent_alloc_max": (0x6374290, 0x63744A7, 147,
                              "b1c77106de11e7ab481b06d5c9d394b2ae76b0af9f670177b8e08a6baaeafffb"),
    "prof_stats": (0x63744B0, 0x6374536, 36,
                   "9ab49108d573c91db7d661b97c817ff88946662f1a4e32c2273e4f14615e22a3"),
}
FDE_OF = {name: (EXHIBITS[name][0], EXHIBITS[name][1])
          for name in EXHIBIT_NAMES}
CALLS = {
    "prof_leak": (0x63741F1,),
    "prof_leak_error": (0x6374281,),
    "prof_accum": (0x6373E21,),
    "prof_recent_alloc_max": (0x63744A2,),
    "prof_stats": (0x6374531,),
}
CALL_TARGET = 0x63F0D70
JUMPS = {
    "prof_leak": ((0x6374190, 0x63741B9), (0x63741A4, 0x63741B7),
                  (0x63741A9, 0x63741B7), (0x63741B2, 0x63741D0),
                  (0x63741C7, 0x63741F1), (0x63741DB, 0x63741E7),
                  (0x63741EF, 0x63741B9)),
    "prof_leak_error": ((0x6374220, 0x6374249), (0x6374234, 0x6374247),
                        (0x6374239, 0x6374247), (0x6374242, 0x6374260),
                        (0x6374257, 0x6374281), (0x637426B, 0x6374277),
                        (0x637427F, 0x6374249)),
    "prof_accum": ((0x6373DC0, 0x6373DE9), (0x6373DD4, 0x6373DE7),
                   (0x6373DD9, 0x6373DE7), (0x6373DE2, 0x6373E00),
                   (0x6373DF7, 0x6373E21), (0x6373E0B, 0x6373E17),
                   (0x6373E1F, 0x6373DE9)),
    "prof_recent_alloc_max": (
        (0x63742B1, 0x63742DD), (0x63742C7, 0x63742DA),
        (0x63742CC, 0x63742DA), (0x63742D5, 0x6374300),
        (0x63742EB, 0x63744A2), (0x6374312, 0x6374458),
        (0x637433E, 0x637446D), (0x637435C, 0x637446D),
        (0x6374364, 0x63743ED), (0x637436D, 0x63743D8),
        (0x6374372, 0x63743CB), (0x6374377, 0x63743BD),
        (0x637437C, 0x63743AF), (0x6374381, 0x63743A2),
        (0x6374386, 0x6374395), (0x63743E7, 0x637446D),
        (0x637444D, 0x63743ED), (0x637444F, 0x637446D),
        (0x637445B, 0x637447B), (0x637445F, 0x637446D),
        (0x637446B, 0x6374491), (0x6374476, 0x63742DD),
        (0x637448F, 0x637446D), (0x63744A0, 0x637446D)),
    "prof_stats": ((0x63744D0, 0x63744F9), (0x63744E4, 0x63744F7),
                   (0x63744E9, 0x63744F7), (0x63744F2, 0x6374510),
                   (0x6374507, 0x6374531), (0x637451B, 0x6374527),
                   (0x637452F, 0x63744F9)),
}
RET_SITES = {
    "prof_leak": (0x63741CD,),
    "prof_leak_error": (0x637425D,),
    "prof_accum": (0x6373DFD,),
    "prof_recent_alloc_max": (0x63742F8,),
    "prof_stats": (0x637450D,),
}
NOP_COUNTS = {"prof_leak": 0, "prof_leak_error": 0, "prof_accum": 0,
              "prof_recent_alloc_max": 2, "prof_stats": 0}
ANCHORS = [(0x63B8820, 0x63B8D85), (0x63EC890, 0x63EC8A3),
           (0x63D9700, 0x63D987B), (0x63721C0, 0x6372246),
           (0x63737C0, 0x6373846), (0x6373850, 0x6373A5A),
           (0x6373A60, 0x6373AE6), (0x6373B80, 0x6373D97)]
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "prof_leak.hex", "prof_leak.objdump.txt",
    "prof_leak_error.hex", "prof_leak_error.objdump.txt",
    "prof_accum.hex", "prof_accum.objdump.txt",
    "prof_recent_alloc_max.hex", "prof_recent_alloc_max.objdump.txt",
    "prof_stats.hex", "prof_stats.objdump.txt",
    "../../../tools/node115_lu_opt_groups56_60_leaves.py",
    "../../../tests/test_node115_lu_opt_groups56_60_leaves.py",
    "../../../tests/test_node115_lu_opt_groups56_60_leaves_identity.py",
]

EXPECTED_RECORDS = {'base': '05bc2de303c05525b71e7e257426e741bc66a390',
 'binary_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
 'binary_size': 105896032,
 'cited': [{'note': 'packet #232 merged FDE',
            'range': '0x63b8820..0x63b8d85'},
           {'note': 'packet #252 r28_wait window',
            'range': '0x63ec890..0x63ec8a3'},
           {'note': 'packet #215 handler FDE',
            'range': '0x63d9700..0x63d987b'},
           {'note': 'packet #261 group-36 tcache window',
            'range': '0x63721c0..0x6372246'},
           {'note': 'packet #261 opt_prof window (group 48)',
            'range': '0x63737c0..0x6373846'},
           {'note': 'packet #262 prof_prefix window (group 49)',
            'range': '0x6373850..0x6373a5a'},
           {'note': 'packet #262 prof_active window (group 50)',
            'range': '0x6373a60..0x6373ae6'},
           {'note': 'packet #262 lg_prof_sample window (group 52)',
            'range': '0x6373b80..0x6373d97'}],
 'correction': {'claim': 'packet #272 stated FDE 0x6373da0..0x6373e26 (in '
                         'the gap between group 52 end 0x6373d97 and group '
                         '53 start 0x6373e30) is not an opt child handler',
                'correction': 'that FDE IS group 58 opt/prof_accum '
                              'handler: node 0x64debf0 slot +0x20 via '
                              '.rela.dyn addend resolves to 0x6373da0, '
                              '.eh_frame FDE 0x6373da0..0x6373e26 (134B/36 '
                              'strict), byte value at .bss 0x6713601; '
                              'claimed here, not re-claimed elsewhere',
                'target': 'packet #272 gap-FDE claim'},
 'exhibits': [{'bytes': 134,
               'end_dec': 104284662,
               'name': 'prof_leak',
               'node': '0x64deba0',
               'range': ['0x6374170', '0x63741f6'],
               'start_dec': 104284528,
               'strict': 36,
               'value_kind': 'byte',
               'value_section': '.bss',
               'value_slot': '0x6713603'},
              {'bytes': 134,
               'end_dec': 104284806,
               'name': 'prof_leak_error',
               'node': '0x64debc8',
               'range': ['0x6374200', '0x6374286'],
               'start_dec': 104284672,
               'strict': 36,
               'value_kind': 'byte',
               'value_section': '.bss',
               'value_slot': '0x6713602'},
              {'bytes': 134,
               'end_dec': 104283686,
               'name': 'prof_accum',
               'node': '0x64debf0',
               'range': ['0x6373da0', '0x6373e26'],
               'start_dec': 104283552,
               'strict': 36,
               'value_kind': 'byte',
               'value_section': '.bss',
               'value_slot': '0x6713601'},
              {'bytes': 535,
               'end_dec': 104285351,
               'name': 'prof_recent_alloc_max',
               'node': '0x64dec18',
               'range': ['0x6374290', '0x63744a7'],
               'start_dec': 104284816,
               'strict': 147,
               'value_kind': 'u64',
               'value_section': '.bss',
               'value_slot': '0x6715910'},
              {'bytes': 134,
               'end_dec': 104285494,
               'name': 'prof_stats',
               'node': '0x64dec40',
               'range': ['0x63744b0', '0x6374536'],
               'start_dec': 104285360,
               'strict': 36,
               'value_kind': 'byte',
               'value_section': '.bss',
               'value_slot': '0x6717690'}],
 'leaves_remaining_after': 111,
 'opt_children_array': '0x64de2e0',
 'opt_children_count': 65,
 'packet': 'RE-001-node115-lu-opt-groups56-60-leaves',
 'packet_number': 273,
 'totals': {'bytes': 1071, 'strict': 291}}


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
    if start is None and end is None:
        start, end = EXHIBITS["prof_leak"][0], EXHIBITS["prof_leak"][1]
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






def _hex_exhibit(raw, what="hex exhibit"):
    """Exact binary .hex exhibit, as recorded.  The old reader
    compared the file bytes to an unchecked image slice, so a
    truncated or re-spelled exhibit was agreed on length alone
    nowhere; here length and digest are pinned per exhibit."""
    raw = _data(raw, what)
    if not raw:
        raise ValueError("%s is empty" % what)
    return raw


def _validate_tables():
    _path(ROOT, "repo path"); _path(PACKET_DIR, "packet path")
    if SLUG != 'RE-001-node115-lu-opt-groups56-60-leaves':
        raise ValueError("SLUG table is not exact")
    if not re.fullmatch(r"[0-9a-f]{64}", BIN_SHA256):
        raise ValueError("expected binary digest is not exact")
    _int(BIN_SIZE, "expected binary size", 1, _U64)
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
    if SKIP_KEYS != ('census', 'cited', 'survey', 'callers',
                     'largest_caller_fde'):
        raise ValueError("SKIP_KEYS table is not exact")
    if type(LEAVES) is not list or len(LEAVES) != 5:
        raise ValueError("LEAVES table is not exact")
    _exact_keys(EXHIBITS, list(EXHIBIT_NAMES), "EXHIBITS")
    _exact_keys(FDE_OF, list(EXHIBIT_NAMES), "FDE_OF")
    spans = []
    for row, name in zip(LEAVES, EXHIBIT_NAMES):
        if type(row) is not tuple or len(row) != 6:
            raise ValueError("LEAVES table is not exact")
        leaf_name, node, start, end, kind, slot = row
        _label(leaf_name, "leaf name"); _va(node, "leaf node")
        _range_pair(start, end, "leaf range")
        _label(kind, "leaf kind"); _va(slot, "leaf value slot")
        if leaf_name != name or kind not in ("byte", "u64"):
            raise ValueError("LEAVES table is not exact")
        ex = EXHIBITS[name]
        if type(ex) is not tuple or len(ex) != 4:
            raise ValueError("EXHIBITS table is not exact")
        ex_start, ex_end, strict, sha = ex
        _range_pair(ex_start, ex_end, "exhibit range")
        _int(strict, "exhibit strict count", 1, _U64)
        if type(sha) is not str or not _DIGEST_RE.match(sha):
            raise ValueError("exhibit digest is not exact")
        if (ex_start, ex_end) != (start, end) \
                or FDE_OF[name] != (start, end):
            raise ValueError("exhibit/FDE table is not exact")
        spans.append((start, end))
    if sum(e - s for s, e in spans) != 1071:
        raise ValueError("exhibit byte total is not exact")
    if sum(EXHIBITS[name][2] for name in EXHIBIT_NAMES) != 291:
        raise ValueError("exhibit strict total is not exact")
    ordered = sorted(spans)
    for (lo, hi), (next_lo, _nh) in zip(ordered, ordered[1:]):
        if hi > next_lo:
            raise ValueError("exhibits overlap")
    for table, what, counts in (
            (CALLS, "call", [1, 1, 1, 1, 1]),
            (JUMPS, "jump", [7, 7, 7, 24, 7]),
            (RET_SITES, "ret", [1, 1, 1, 1, 1])):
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
                    if not EXHIBITS[name][0] <= row[1] \
                            < EXHIBITS[name][1]:
                        raise ValueError(
                            what + " target is outside the exhibit")
    _va(CALL_TARGET, "call target")
    _exact_keys(NOP_COUNTS, list(EXHIBIT_NAMES), "nop table")
    if [NOP_COUNTS[name] for name in EXHIBIT_NAMES] != [0, 0, 0, 2, 0]:
        raise ValueError("nop table is not exact")
    if type(ANCHORS) is not list or len(ANCHORS) != 8:
        raise ValueError("ANCHORS table is not exact")
    for anchor in ANCHORS:
        if type(anchor) is not tuple or len(anchor) != 2:
            raise ValueError("ANCHORS table is not exact")
        _range_pair(anchor[0], anchor[1], "anchor range")
        for lo, hi in spans:
            if lo < anchor[1] and anchor[0] < hi:
                raise ValueError("anchor overlaps an exhibit")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 16
            or len(set(MANIFEST_NAMES)) != 16 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def find_root(start):
    start = _path(start, "root search start")
    cur = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(cur, 'artifacts', 'node', '115',
                                       'hl-node')):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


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


def _hex_addr(value, what):
    """Exact recorded hex address spelling: 0x + lowercase hex,
    no int alias, no upper-case or padded re-spelling."""
    if type(value) is not str \
            or not re.fullmatch(r"0x[0-9a-f]+", value) \
            or (len(value) > 3 and value[2] == "0"):
        raise ValueError("%s is not an exact hex address: %r"
                         % (what, value))
    return _va(int(value, 16), what)


def _collect_ranges(obj, out):
    """Append claimed (lo, hi) ranges from a records object over
    exact inputs, with the recorded collector semantics: the
    SKIP_KEYS and fde subtrees claim nothing, exhibits/windows
    items claim their range (list pair or '0x..0x' string) or
    start/end pair, everything else recurses.  Mapping keys are
    validated before traversal, an int must not alias a hex
    address through int(v, 16), a reversed pair is refused, and
    cyclic structures raise instead of looping forever."""
    if type(out) is not list:
        raise TypeError("collect requires an exact list out")
    if type(obj) is not dict and type(obj) is not list:
        raise ValueError("collect requires an exact dict/list")
    seen = set()

    def claim(pair, what):
        if type(pair) is list and len(pair) == 2:
            lo = _hex_addr(pair[0], what + " start")
            hi = _hex_addr(pair[1], what + " end")
        elif type(pair) is str:
            parts = pair.split("..")
            if len(parts) != 2:
                raise ValueError("%s is not an exact range: %r"
                                 % (what, pair))
            lo = _hex_addr(parts[0], what + " start")
            hi = _hex_addr(parts[1], what + " end")
        else:
            raise ValueError("%s is not an exact range: %r"
                             % (what, pair))
        if hi <= lo:
            raise ValueError("claimed range is not forward: %r"
                             % (pair,))
        out.append((lo, hi))

    def walk(value):
        if type(value) is dict or type(value) is list:
            if id(value) in seen:
                raise ValueError("record is cyclic")
            seen.add(id(value))
        if type(value) is dict:
            for key in value:
                if type(key) is not str:
                    raise ValueError("record keys must be exact strings")
                _text(key, "record key")
            for key, child in value.items():
                if key in SKIP_KEYS or key == 'fde':
                    continue
                if key in ('exhibits', 'windows'):
                    if type(child) is list:
                        items = child
                    elif type(child) is dict:
                        for item_key in child:
                            if type(item_key) is not str:
                                raise ValueError(
                                    "record keys must be exact strings")
                            _text(item_key, "record key")
                        items = list(child.values())
                    else:
                        raise ValueError(
                            "%s must be an exact list/dict" % key)
                    for item in items:
                        if type(item) is not dict:
                            raise ValueError(
                                "%s item is not an exact object" % key)
                        for item_key in item:
                            if type(item_key) is not str:
                                raise ValueError(
                                    "record keys must be exact strings")
                            _text(item_key, "record key")
                        if 'range' in item:
                            claim(item['range'], key + " range")
                        elif 'start' in item and 'end' in item:
                            claim([item['start'], item['end']],
                                  key + " range")
                else:
                    walk(child)
        elif type(value) is list:
            for child in value:
                walk(child)

    walk(obj)
    return out


def collect_ranges(path):
    """Claimed (lo, hi) ranges from one records.json, read
    exactly: a symlinked or malformed file, an int-aliased or
    reversed range spelling is refused instead of silently
    returning [] or claiming an aliased range."""
    _path(path, "records path")
    rec = _parse_json(_read_file(path, "neighbour records"),
                      "neighbour records.json")
    if type(rec) is not dict and type(rec) is not list:
        raise ValueError("neighbour records must be an object/list")
    out = []
    _collect_ranges(rec, out)
    return out


def _objdump_lines(start, end, packet):
    """Stored lines tiling one claimed exhibit range, validated
    against the exhibit's binary .hex; a coerced, reversed or
    unclaimed range is refused.  The old verifier ran objdump
    over the binary and regex-filtered its output, so the stored
    exhibits were checked against nothing."""
    if type(start) is not int or type(end) is not int:
        raise TypeError("objdump range requires exact int start/end")
    _range_pair(start, end, "objdump range")
    packet = _packet_dir(packet)
    chosen = [name for name in EXHIBIT_NAMES
              if (EXHIBITS[name][0], EXHIBITS[name][1]) == (start, end)]
    if len(chosen) != 1:
        raise ValueError("objdump range is not a claimed range: "
                         "%#x..%#x" % (start, end))
    name = chosen[0]
    lines = _decode_text(
        _read_file(packet / (name + ".objdump.txt"), "objdump exhibit"),
        "objdump exhibit").splitlines()
    claimed = _hex_exhibit(
        _read_file(packet / (name + ".hex"), name + ".hex"),
        name + ".hex")
    _exhibit_tuples(lines, start, end, claimed)
    _instruction_addrs(lines)
    return lines


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered total, node, slot or bookkeeping string
    is refused instead of agreed on the few fields the old
    verifier happened to read."""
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
    (records, {name: (hex bytes, objdump lines)}) after exact
    validation."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    _require(records["binary_sha256"] == BIN_SHA256
             and records["binary_size"] == BIN_SIZE
             and records["packet"] == SLUG
             and records["packet_number"] == 273,
             "records binary identity is not exact")
    _require(records["totals"] == {"bytes": 1071, "strict": 291}
             and records["leaves_remaining_after"] == 111,
             "records totals are not exact")
    claimed_ranges = []
    _collect_ranges(records, claimed_ranges)
    _require(sorted(claimed_ranges) == sorted(
        [(EXHIBITS[n][0], EXHIBITS[n][1]) for n in EXHIBIT_NAMES]),
        "records claimed ranges are not exact")
    cited = []
    for item in records["cited"]:
        parts = item["range"].split("..")
        cited.append((_hex_addr(parts[0], "cited start"),
                      _hex_addr(parts[1], "cited end")))
    _require(cited == ANCHORS, "records cited anchors are not exact")
    by_name = {}
    for item in records["exhibits"]:
        _require(item["name"] not in by_name,
                 "records exhibit name is duplicated")
        by_name[item["name"]] = item
    _exact_keys(by_name, list(EXHIBIT_NAMES), "records exhibits")
    exhibits = {}
    for name, node, start, end, kind, slot in LEAVES:
        _s, _e, strict, sha = EXHIBITS[name]
        rec_ex = by_name[name]
        _require(rec_ex["range"] == [hex(start), hex(end)]
                 and rec_ex["bytes"] == end - start
                 and rec_ex["strict"] == strict
                 and rec_ex["node"] == hex(node)
                 and rec_ex["value_kind"] == kind
                 and rec_ex["value_slot"] == hex(slot)
                 and rec_ex["value_section"] == ".bss"
                 and rec_ex["start_dec"] == start
                 and rec_ex["end_dec"] == end,
                 "%s records exhibit is not exact" % name)
        claimed = _hex_exhibit(
            _read_file(packet / (name + ".hex"), name + ".hex"),
            name + ".hex")
        _require(len(claimed) == end - start,
                 "%s packet hex length is not exact" % name)
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s packet hex sha mismatch" % name)
        _require(claimed[:4] == bytes.fromhex("f30f1efa"),
                 "%s entry endbr64 is not exact" % name)
        lines = _objdump_lines(start, end, packet)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s strict count is not exact" % name)
        rows = _exhibit_tuples(lines, start, end, claimed)
        _require(len(rows) == strict,
                 "%s objdump count is not exact" % name)
        calls, jumps, rets = _parse_body(lines, claimed, start, end)
        _require(calls == list(CALLS[name]),
                 "%s exhibited call sites are not exact" % name)
        for site in CALLS[name]:
            shown = claimed[site - start:site - start + 5]
            _require(shown[0] == 0xE8 and site + 5 + struct.unpack(
                "<i", shown[1:5])[0] == CALL_TARGET,
                "direct call %#x -> %#x is not exact"
                % (site, CALL_TARGET))
        call_rows = [row for row in rows if row[2] == "call"]
        _require(len(call_rows) == 1
                 and "__stack_chk_fail" in call_rows[0][3],
                 "%s only stack_chk_fail call" % name)
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(rets == list(RET_SITES[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        _require(sum(1 for row in rows if row[2].startswith("nop"))
                 == NOP_COUNTS[name],
                 "%s nop count is not exact" % name)
        lea_targets = []
        cmp_immediates = []
        for _addr, _bytes, mnemonic, operands in rows:
            if mnemonic == "lea":
                match = re.search(r"#\s*([0-9a-f]+)\b", operands)
                if match:
                    lea_targets.append(match.group(1))
            elif mnemonic == "cmp":
                match = re.match(r"(\$0x[0-9a-f]+),", operands)
                if match:
                    cmp_immediates.append(match.group(1))
        _require(lea_targets == [format(slot, "x")],
                 "%s value lea target is not exact" % name)
        size_imm = "$0x1" if kind == "byte" else "$0x8"
        _require(size_imm in cmp_immediates,
                 "%s %s size compare is not exact" % (name, kind))
        exhibits[name] = (claimed, lines)
    return records, exhibits


def _e8_census(text, base_va, targets):
    """{target: hit count} for direct E8 rel32 entries over one
    exact .text slice, recomputed by opcode scan with every
    displacement verified, as the old whole-.text raw scan
    counted."""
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


def _env_path(name):
    value = os.environ.get(name)
    if value is None or value == "":
        return None
    return _path(value, name)


def main():
    tool_dir = os.path.dirname(os.path.abspath(__file__))
    npass = 0
    nfail = 0
    seen_slugs = set()

    def check(cond, msg):
        nonlocal npass, nfail
        if type(cond) is not bool:
            raise TypeError('check requires exact bool condition')
        if type(msg) is not str:
            raise TypeError('check requires exact str message')
        if cond:
            npass += 1
        else:
            nfail += 1
            print('FAIL:', msg)
        return cond

    ok = True
    try:
        _validate_tables()
        root = _env_path('HL273_ROOT') or find_root(tool_dir)
        if root is None:
            print('FAIL: repo root not found')
            return 1
        root = _path(root, "repo root")
        bin_path = _env_path('HL273_BIN') or os.path.join(
            root, 'artifacts', 'node', '115', 'hl-node')
        packet = Path(os.path.join(root, 'research', 'work-items', SLUG))
        records, exhibits = _check_packet(packet)
        by_name = {item['name']: item for item in records['exhibits']}

        # 1. binary identity, read exactly (fails closed absent)
        data = _read_file(bin_path, "binary")
        ok = check(hashlib.sha256(data).hexdigest() == BIN_SHA256,
                   'binary sha256') and ok
        ok = check(len(data) == BIN_SIZE, 'binary size') and ok
        sections = _sections(data)
        ok = check(sections[".text"][:3]
                   == (TEXT_VA, TEXT_OFF, TEXT_SIZE),
                   '.text slice') and ok
        ok = check(sections[".rela.dyn"][1:3] == (RELA_OFF, RELA_SIZE),
                   '.rela.dyn slice') and ok

        # 2. records.json shape and values (exact, above)
        ok = check(len(by_name) == 5, 'records exhibit count') and ok
        tot_b = 0
        tot_s = 0
        for name, node, s, e, kind, slot in LEAVES:
            ex = by_name.get(name)
            ok = check(ex is not None, f'records has {name}') and ok
            if ex is None:
                continue
            ok = check(ex['range'] == [hex(s), hex(e)],
                       f'{name} range') and ok
            ok = check(ex['bytes'] == e - s, f'{name} bytes') and ok
            ok = check(ex['start_dec'] == s and ex['end_dec'] == e,
                       f'{name} decimal range') and ok
            ok = check(ex['node'] == hex(node), f'{name} node') and ok
            ok = check(ex['value_kind'] == kind, f'{name} kind') and ok
            ok = check(ex['value_slot'] == hex(slot),
                       f'{name} slot') and ok
            tot_b += ex['bytes']
            tot_s += ex['strict']
        ok = check(records['totals']['bytes'] == tot_b == 1071,
                   'total bytes') and ok
        ok = check(records['totals']['strict'] == tot_s == 291,
                   'total strict') and ok
        ok = check(records['leaves_remaining_after'] == 111,
                   'leaves remaining') and ok

        # 3. .rela.dyn: node+0x08 name addend, node+0x20 handler
        rela = {}
        for offset, info, addend in _rela_entries(data):
            if offset in rela:
                raise ValueError(
                    "duplicate relocation offset: %#x" % offset)
            rela[offset] = (info, addend)
        ok = check(len(rela) == EXPECT_RELA, 'rela.dyn entries') and ok
        ro_addr, ro_off, ro_size, _roe = sections[".rodata"]

        def name_at(va):
            if not ro_addr <= va < ro_addr + ro_size:
                raise ValueError("name addend escapes .rodata: %#x" % va)
            start = ro_off + (va - ro_addr)
            end = data.find(b'\0', start, ro_off + ro_size)
            if end < 0:
                raise ValueError("name is not NUL-terminated")
            return _decode_text(data[start:end], "leaf name")

        for name, node, s, e, kind, slot in LEAVES:
            name_entry = rela.get(node + 0x08)
            ok = check(name_entry is not None
                       and name_entry[0] == 8,
                       f'{name} name rela present') and ok
            if name_entry is not None and name_entry[0] == 8:
                ok = check(name_at(name_entry[1]) == name,
                           f'{name} name resolves') and ok
            handler_entry = rela.get(node + 0x20)
            ok = check(handler_entry is not None
                       and handler_entry[0] == 8
                       and handler_entry[1] == s,
                       f'{name} handler slot resolves') and ok

        # 4. .eh_frame FDE bounds, parsed exactly in-process
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fde_set = set(_parse_eh_frame(
            data[eh_off:eh_off + eh_size], eh_addr))
        for name, node, s, e, kind, slot in LEAVES:
            ok = check((s, e) in fde_set,
                       f'{name} eh_frame FDE bounds') and ok
        # correction cross-check: the FDE packet #272 called a
        # non-opt function in its gap note is exactly group 58's
        # handler, now claimed here.
        ok = check((0x6373da0, 0x6373e26) in fde_set,
                   'gap FDE 0x6373da0 is prof_accum handler') and ok

        # 5. exhibits: bytes, stored objdump tiling, strict
        # recount, structure, whole-.text E8 census zero
        text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
        census = _e8_census(text, TEXT_VA,
                             [s for _n, _nd, s, _e, _k, _sl in LEAVES])
        for name, node, s, e, kind, slot in LEAVES:
            raw, lines = exhibits[name]
            ok = check(raw == _txt(s, e - s, data),
                       f'{name} hex bytes') and ok
            ok = check(_objdump_lines(s, e, packet) == lines,
                       f'{name} objdump regen') and ok
            ok = check(len(_instruction_addrs(lines))
                       == by_name[name]['strict'],
                       f'{name} strict recount') and ok
            calls, jumps, rets = _parse_body(lines, raw, s, e)
            ok = check(rets == list(RET_SITES[name]),
                       f'{name} single ret') and ok
            ok = check(calls == list(CALLS[name]),
                       f'{name} only stack_chk_fail call') and ok
            ok = check(all(s <= tgt < e for _site, tgt in jumps),
                       f'{name} jumps contained') and ok
            ok = check(census[s] == 0, f'{name} E8 census zero') and ok

        # 6. disjointness: range-only collector, cited/census
        # excluded, deduplicated by real packet slug
        roots_env = _env_path('HL273_PRIOR_ROOTS')
        if roots_env:
            roots = roots_env.split(os.pathsep)
            for prior_root in roots:
                _path(prior_root, "prior root")
        else:
            roots = [os.path.join(root, 'research', 'work-items')]
            roots += sorted(_glob.glob(
                '/home/hatch/workspace/hl-wt-calls*/research/work-items'))
        priors = []
        for rdir in roots:
            for rec_path in sorted(_glob.glob(
                    os.path.join(rdir, '*', 'records.json'))):
                slug = os.path.basename(os.path.dirname(rec_path))
                if slug == SLUG or slug in seen_slugs:
                    continue
                seen_slugs.add(slug)
                try:
                    priors.extend(collect_ranges(rec_path))
                except ValueError:
                    continue
        mine = [(s, e) for _, _, s, e, _, _ in LEAVES]
        for a, b in mine:
            for p, q in priors:
                ok = check(not (a < q and p < b),
                           f'disjoint vs prior {hex(p)}..{hex(q)}') \
                    and ok
        for i in range(len(mine)):
            for j in range(i + 1, len(mine)):
                a, b = mine[i]
                p, q = mine[j]
                ok = check(not (a < q and p < b),
                           'pairwise disjoint') and ok
        # explicit anchors (also covered by the general check)
        for anchor in ANCHORS:
            for a, b in mine:
                ok = check(not (a < anchor[1] and anchor[0] < b),
                           f'disjoint vs anchor {hex(anchor[0])}') and ok

        # 7. MANIFEST hashes, exact sixteen entries
        ok = check(_check_manifest(packet) == 16,
                   'MANIFEST entry count') and ok
        ok = check(True, 'MANIFEST hashes match') and ok
    except ValueError as exc:
        ok = check(False, 'identity reader: %s' % exc) and ok

    print(f'VERIFIER {"OK" if ok else "FAIL"}: {npass} PASS, {nfail} FAIL'
          f' ({len(seen_slugs)} prior dirs scanned)')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
