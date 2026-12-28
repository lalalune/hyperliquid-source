#!/usr/bin/env python3
"""Static verifier for packet #243: node #115 lu give-back (FDE 0x63d8e70).

Byte reads only; the node binary is never executed. Checks SHA/size,
exhibit bytes, strict instruction counts, objdump regeneration, FDE
bounds, the single ret, the two internal calls (rel32), key stores and
dispatch bytes, the 0x200 arm's .rodata constant, jump-target closure
(except the one stated external tail jump), the full census for the
FDE entry, neighbour disjointness, and MANIFEST coverage.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the hex
and objdump exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and whitespace
splits (the old verifier ran at import time, opened the binary,
packet and MANIFEST by path following symlinks, assumed the
va - 0x1000 mapping and the census slice without checking them
against the ELF, accepted the hex exhibits in any case/spacing/
wrapping split() would take, dropped objdump lines its regex
missed, never read records.json, parsed readelf text for the
GOT census, split MANIFEST lines on whitespace skipping
blanks/duplicates with paths free to escape the packet via
normpath, and let a missing binary die with a traceback).  The
exhibits are the six give-back excerpts (gb_entry 45B/12 strict,
gb_size 104B/25, gb_slot 80B/18, gb_tail 68B/16, gb_call 34B/11,
gb_zero 56B/11; 387 bytes, 93 strict, 2 exhibited calls, 8 jumps,
1 ret): their stored objdump rows tile each range exactly and
their byte columns match the single-line lowercase hex exhibits.
.rela.dyn is read in-process (60723 entries, duplicate offsets
refused; no addend names the give-back entry), the give-back FDE
(0x63d8e70..0x63d906b, 507B) and the thirteen cited neighbour FDE
starts are required in .eh_frame exactly, and the recorded-slice
census keeps the old every-position scan semantics bounds-safe
with the recorded lists pinned exactly (8 objdump-confirmed E8
sites, E9/LEA/GOT none).  check(), off(), objdump_lines(),
rel32() and main() keep their exact merged shapes and verdicts
(including the merged exact-str/lone-surrogate/exact-bool
check() guards; main() fails closed when the binary is absent),
and the eighteen-entry MANIFEST (count updated 17 -> 18 for the
appended identity test) is checked exactly.  Importing this
module mutates nothing and reads nothing.
"""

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



SLUG = "RE-001-node115-lu-giveback"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
PACKET_DIR = Path(PACKET)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
_SHA_EXACT = SHA
SIZE = 105896032
FDE_START, FDE_END = 0x63D8E70, 0x63D906B
TEXT_VA, TEXT_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8
EXPECT_RELA = 60723
CENSUS_LO, CENSUS_LEN = 0x1419300, 0x4FD88A0
data = None
DATA = None
FAILURES = []

EXHIBITS = {'gb_entry': (104697456, 104697501, 45, 12),
 'gb_size': (104697501, 104697605, 104, 25),
 'gb_slot': (104697605, 104697685, 80, 18),
 'gb_tail': (104697685, 104697753, 68, 16),
 'gb_call': (104697850, 104697884, 34, 11),
 'gb_zero': (104697888, 104697944, 56, 11)}

# Neighbour FDE ranges this packet cites but does not claim (all disjoint).
NEIGHBOURS = {'driver #234': (104566160, 104566737),
 'gate #235': (104564208, 104564768),
 'consume #236': (104572416, 104572530),
 'register #237': (104699056, 104699611),
 'handoff #238': (104695696, 104696004),
 'insert #239': (104569296, 104570124),
 'probe #240': (104568448, 104568460),
 'remove #241': (104570128, 104572413),
 'remove-entry #242': (104695344, 104695696),
 'tail target': (104695008, 104695330),
 'caller FDE A': (104560896, 104562406),
 'caller FDE B': (104562416, 104563031),
 'caller FDE C': (104564768, 104566149)}

# (site, opcode, expected target) for E8/E9 checks.
CALLS = [(104697509, 232, 104762352, 'call 0x63d8ea5'),
 (104697856, 232, 104695344, 'call 0x63d9000'),
 (104697879, 233, 104695008, 'tail jmp 0x63d9017'),
 (104697958, 233, 104697605, 'overflow stub jmp 0x63d9066'),
 (104697939, 233, 104697727, 'zero jmp 0x63d9053')]

# (site, expected bytes) for fixed-opcode key sites.
KEY_BYTES = [(104697476, b'\xc6F#\x01', 'flag [block+0x23] := 1'),
 (104697952, b'A\xbap)\x00\x00', 'overflow stub r10d = 0x2970'),
 (104697778, b'H\x8d\xb4= \x10\x00\x00', '0x200 slot base lea 0x1020'),
 (104697905, b'L\x8d\x84\x0fP\x10\x00\x00', 'zero slot base lea 0x1050'),
 (104697727, b'\x80{\x12\x00', 'tail cmpb [block+0x12]'),
 (104697731, b'H\x89\x85\x18\x04\x00\x00', 'tail store [first-arg+0x418]'),
 (104697740, b'\x80{\x13\x00', 'tail cmpb [block+0x13]'),
 (104697753, b'\x0f\x1f', 'nopl gap at 0x63d8f99'),
 (104697884, b'\x0f\x1f', 'nopl gap at 0x63d901c'),
 (104697944, b'\x0f\x1f', 'nopl gap at 0x63d9058'),
 (104697456, b'\xf3\x0f\x1e\xfa', 'FDE entry endbr64')]

CENSUS_E8 = (104561399,
 104561712,
 104561903,
 104562059,
 104562186,
 104562830,
 104563350,
 104565039)
CENSUS_E9 = ()
CENSUS_LEA = ()

MANIFEST_FILES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'gb_entry.hex',
 'gb_entry.objdump.txt',
 'gb_size.hex',
 'gb_size.objdump.txt',
 'gb_slot.hex',
 'gb_slot.objdump.txt',
 'gb_tail.hex',
 'gb_tail.objdump.txt',
 'gb_call.hex',
 'gb_call.objdump.txt',
 'gb_zero.hex',
 'gb_zero.objdump.txt',
 '../../../tools/node115_lu_giveback.py',
 '../../../tests/test_node115_lu_giveback.py',
 '../../../tests/test_node115_lu_giveback_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)

_EXHIBITS_EXACT = {'gb_entry': (104697456, 104697501, 45, 12),
 'gb_size': (104697501, 104697605, 104, 25),
 'gb_slot': (104697605, 104697685, 80, 18),
 'gb_tail': (104697685, 104697753, 68, 16),
 'gb_call': (104697850, 104697884, 34, 11),
 'gb_zero': (104697888, 104697944, 56, 11)}
_NEIGHBOURS_EXACT = {'driver #234': (104566160, 104566737),
 'gate #235': (104564208, 104564768),
 'consume #236': (104572416, 104572530),
 'register #237': (104699056, 104699611),
 'handoff #238': (104695696, 104696004),
 'insert #239': (104569296, 104570124),
 'probe #240': (104568448, 104568460),
 'remove #241': (104570128, 104572413),
 'remove-entry #242': (104695344, 104695696),
 'tail target': (104695008, 104695330),
 'caller FDE A': (104560896, 104562406),
 'caller FDE B': (104562416, 104563031),
 'caller FDE C': (104564768, 104566149)}
_CALLS_EXACT = [(104697509, 232, 104762352, 'call 0x63d8ea5'),
 (104697856, 232, 104695344, 'call 0x63d9000'),
 (104697879, 233, 104695008, 'tail jmp 0x63d9017'),
 (104697958, 233, 104697605, 'overflow stub jmp 0x63d9066'),
 (104697939, 233, 104697727, 'zero jmp 0x63d9053')]
_KEY_BYTES_EXACT = [(104697476, b'\xc6F#\x01', 'flag [block+0x23] := 1'),
 (104697952, b'A\xbap)\x00\x00', 'overflow stub r10d = 0x2970'),
 (104697778, b'H\x8d\xb4= \x10\x00\x00', '0x200 slot base lea 0x1020'),
 (104697905, b'L\x8d\x84\x0fP\x10\x00\x00', 'zero slot base lea 0x1050'),
 (104697727, b'\x80{\x12\x00', 'tail cmpb [block+0x12]'),
 (104697731, b'H\x89\x85\x18\x04\x00\x00', 'tail store [first-arg+0x418]'),
 (104697740, b'\x80{\x13\x00', 'tail cmpb [block+0x13]'),
 (104697753, b'\x0f\x1f', 'nopl gap at 0x63d8f99'),
 (104697884, b'\x0f\x1f', 'nopl gap at 0x63d901c'),
 (104697944, b'\x0f\x1f', 'nopl gap at 0x63d9058'),
 (104697456, b'\xf3\x0f\x1e\xfa', 'FDE entry endbr64')]
_CENSUS_E8_EXACT = (104561399,
 104561712,
 104561903,
 104562059,
 104562186,
 104562830,
 104563350,
 104565039)
_MANIFEST_FILES_EXACT = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'gb_entry.hex',
 'gb_entry.objdump.txt',
 'gb_size.hex',
 'gb_size.objdump.txt',
 'gb_slot.hex',
 'gb_slot.objdump.txt',
 'gb_tail.hex',
 'gb_tail.objdump.txt',
 'gb_call.hex',
 'gb_call.objdump.txt',
 'gb_zero.hex',
 'gb_zero.objdump.txt',
 '../../../tools/node115_lu_giveback.py',
 '../../../tests/test_node115_lu_giveback.py',
 '../../../tests/test_node115_lu_giveback_identity.py']
CALL_SITES = {'gb_entry': (),
 'gb_size': (104697509,),
 'gb_slot': (),
 'gb_tail': (),
 'gb_call': (104697856,),
 'gb_zero': ()}
JUMPS = {'gb_entry': ((104697483, 104697888), (104697495, 104697760)),
 'gb_size': ((104697530, 104697952),),
 'gb_slot': (),
 'gb_tail': ((104697738, 104697850), (104697744, 104697867)),
 'gb_call': ((104697865, 104697746), (104697879, 104695008)),
 'gb_zero': ((104697939, 104697727),)}
RETS = {'gb_entry': (),
 'gb_size': (),
 'gb_slot': (),
 'gb_tail': (104697752,),
 'gb_call': (),
 'gb_zero': ()}

EXPECTED_RECORDS = {'exhibits': {'gb_call': {'bytes': 34,
                          'range': ['0x63d8ffa', '0x63d901c'],
                          'shows': 'Removal call, [block+0x13] test, pops, '
                                   'tail jump to 0x63d84e0',
                          'strict': 11},
              'gb_entry': {'bytes': 45,
                           'range': ['0x63d8e70', '0x63d8e9d'],
                           'shows': 'Entry, arg saves, [block+0x68] load, '
                                    '[block+0x23] := 1, dispatch',
                           'strict': 12},
              'gb_size': {'bytes': 104,
                          'range': ['0x63d8e9d', '0x63d8f05'],
                          'shows': 'Size call, overflow test, size-class '
                                   'index, 48*index + 0x420',
                          'strict': 25},
              'gb_slot': {'bytes': 80,
                          'range': ['0x63d8f05', '0x63d8f55'],
                          'shows': 'Slot pair update, slot+0x10 adjust',
                          'strict': 18},
              'gb_tail': {'bytes': 68,
                          'range': ['0x63d8f55', '0x63d8f99'],
                          'shows': 'Global pair update, [block+0x12] test, '
                                   '[first-arg+0x418] store, [block+0x13] '
                                   'test, ret',
                          'strict': 16},
              'gb_zero': {'bytes': 56,
                          'range': ['0x63d9020', '0x63d9058'],
                          'shows': 'Zero arm: slot at +0x1050, global low '
                                   'decrement, jmp to tail test',
                          'strict': 11}},
 'fde': ['0x63d8e70', '0x63d906b'],
 'unexhibited': {'gb_200': '0x200 arm 0x63d8fa0..0x63d8ff8, verified by '
                           'key-byte checks: movdqa target 0x451800, '
                           'constant (-1, -512), lea 0x1020, je 0x63d8f8c',
                 'gb_overflow': 'overflow stub 0x63d9060..0x63d906b, '
                                'verified by key-byte checks: r10d = '
                                '0x2970 = 48*199 + 0x420, jmp 0x63d8f05'}}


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
        # an FDE byte count, 45.0 is not a gb_entry byte total).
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
    """Section name -> (name offset, type, addr, offset, size,
    entsize), whole -- the merged elf_sections() shape."""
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
        secs[name] = (nm, typ, addr, offset, size, entsize)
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
    for needed in (".text", ".eh_frame", ".rela.dyn"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    _nm, _tt, text_addr, text_off, text_size, _e = sections[".text"]
    # The old verifier hard-coded the va - 0x1000 mapping and
    # never checked it; main() additionally requires .text and
    # .rela.dyn to be the recorded slices exactly.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, exact."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _nm, _typ, _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]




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













def _validate_tables():
    _path(ROOT, "repo path"); _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if not str(PACKET).endswith(os.path.join(
            "research", "work-items", SLUG)):
        raise ValueError("PACKET table is not exact")
    if SLUG != "RE-001-node115-lu-giveback":
        raise ValueError("SLUG table is not exact")
    if SHA != _SHA_EXACT or not _DIGEST_RE.match(SHA):
        raise ValueError("SHA table is not exact")
    if SIZE != 105896032:
        raise ValueError("SIZE table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_LEN) != (0x1419300, 0x1418300,
                                         0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8,
                                              60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if (CENSUS_LO, CENSUS_LEN) != (0x1419300, 0x4FD88A0):
        raise ValueError("census slice table is not exact")
    if EXHIBITS != _EXHIBITS_EXACT:
        raise ValueError("EXHIBITS table is not exact")
    if NEIGHBOURS != _NEIGHBOURS_EXACT:
        raise ValueError("NEIGHBOURS table is not exact")
    if (FDE_START, FDE_END) != (0x63D8E70, 0x63D906B):
        raise ValueError("FDE table is not exact")
    if CALLS != _CALLS_EXACT:
        raise ValueError("CALLS table is not exact")
    if KEY_BYTES != _KEY_BYTES_EXACT:
        raise ValueError("KEY_BYTES table is not exact")
    if CENSUS_E8 != _CENSUS_E8_EXACT or CENSUS_E9 != () \
            or CENSUS_LEA != ():
        raise ValueError("census table is not exact")
    if MANIFEST_FILES != _MANIFEST_FILES_EXACT:
        raise ValueError("MANIFEST_FILES table is not exact")
    if MANIFEST_NAMES != MANIFEST_FILES:
        raise ValueError("MANIFEST_NAMES table is not exact")
    names = list(EXHIBITS)
    if names != ["gb_entry", "gb_size", "gb_slot", "gb_tail",
                 "gb_call", "gb_zero"]:
        raise ValueError("EXHIBITS names are not exact")
    for name, (lo, hi, nbytes, nstrict) in EXHIBITS.items():
        _label(name, "exhibit name"); _range_pair(lo, hi, name)
        if nbytes != hi - lo:
            raise ValueError("exhibit byte count is not exact: %s" % name)
        _int(nstrict, name + " strict count", 1, hi - lo)
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("exhibit is outside .text: %s" % name)
        if not FDE_START <= lo and hi <= FDE_END:
            raise ValueError("exhibit is outside the give-back FDE: %s"
                             % name)
    spans = sorted((lo, hi) for lo, hi, _nb, _ns in EXHIBITS.values())
    for (_lo, hi), (lo2, _hi2) in zip(spans, spans[1:]):
        if hi > lo2:
            raise ValueError("exhibits overlap each other")
    if sum(nb for _lo, _hi, nb, _s in EXHIBITS.values()) != 387:
        raise ValueError("exhibit byte total is not exact")
    if sum(s for _lo, _hi, _nb, s in EXHIBITS.values()) != 93:
        raise ValueError("exhibit strict total is not exact")
    _range_pair(FDE_START, FDE_END, "give-back FDE")
    if FDE_END - FDE_START != 507:
        raise ValueError("FDE size is not exact")
    for label, (lo, hi) in NEIGHBOURS.items():
        _label(label, "neighbour label"); _range_pair(lo, hi, label)
        for elo, ehi, _nb, _ns in EXHIBITS.values():
            if elo < hi and lo < ehi:
                raise ValueError("neighbour overlaps an exhibit: %s"
                                 % label)
    if len(CALLS) != 5:
        raise ValueError("CALLS table is not exact")
    for site, opcode, target, label in CALLS:
        _va(site, "call site"); _va(target, "call target")
        _label(label, "call label")
        if opcode not in (0xE8, 0xE9):
            raise ValueError("call opcode is not exact: %s" % label)
        if not FDE_START <= site < FDE_END:
            raise ValueError("call site is outside the FDE: %s" % label)
    if len(KEY_BYTES) != 11:
        raise ValueError("KEY_BYTES table is not exact")
    for site, expected, label in KEY_BYTES:
        _va(site, "key-byte site"); _label(label, "key-byte label")
        if type(expected) is not bytes or not expected:
            raise ValueError("key bytes are not exact: %s" % label)
        if not TEXT_VA <= site < TEXT_VA + TEXT_LEN:
            raise ValueError("key-byte site is outside .text: %s" % label)
    if len(CENSUS_E8) != 8 or list(CENSUS_E8) != sorted(CENSUS_E8) \
            or len(set(CENSUS_E8)) != 8:
        raise ValueError("census table is not exact")
    for site in CENSUS_E8:
        _va(site, "census site")
        if not TEXT_VA <= site < TEXT_VA + TEXT_LEN:
            raise ValueError("census site is outside .text")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump"),
                        (RETS, "ret")):
        if type(table) is not dict or set(table) != set(names):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi = EXHIBITS[name][0], EXHIBITS[name][1]
            if type(rows) is not tuple:
                raise ValueError(what + " table is not exact")
            sites = []
            for row in rows:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not lo <= site < hi:
                    raise ValueError(what + " site is outside its "
                                     "exhibit")
                if type(row) is tuple:
                    if len(row) != 2:
                        raise ValueError(what + " table is not exact")
                    _va(row[1], what + " target")
                sites.append(site)
            if sites != sorted(sites) or len(set(sites)) != len(sites):
                raise ValueError(what + " table is not exact")
    if {n: len(r) for n, r in CALL_SITES.items()} != {
            "gb_entry": 0, "gb_size": 1, "gb_slot": 0,
            "gb_tail": 0, "gb_call": 1, "gb_zero": 0}:
        raise ValueError("call table is not exact")
    if {n: len(r) for n, r in JUMPS.items()} != {
            "gb_entry": 2, "gb_size": 1, "gb_slot": 0,
            "gb_tail": 2, "gb_call": 2, "gb_zero": 1}:
        raise ValueError("jump table is not exact")
    if {n: len(r) for n, r in RETS.items()} != {
            "gb_entry": 0, "gb_size": 0, "gb_slot": 0,
            "gb_tail": 1, "gb_call": 0, "gb_zero": 0}:
        raise ValueError("ret table is not exact")
    if (type(MANIFEST_FILES) is not list or len(MANIFEST_FILES) != 18
            or len(set(MANIFEST_FILES)) != 18 or any(
                type(name) is not str or not name
                for name in MANIFEST_FILES)):
        raise ValueError("MANIFEST_FILES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered exhibit range, FDE fact, total or
    unexhibited-arm note is refused instead of the old verifier
    never reading records.json at all."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    _require(rec["fde"] == [hex(FDE_START), hex(FDE_END)],
             "records FDE is not exact")
    _exact_keys(rec["exhibits"], list(EXHIBITS), "records exhibits")
    for name, (lo, hi, nbytes, nstrict) in EXHIBITS.items():
        entry = rec["exhibits"][name]
        _require(entry["range"] == [hex(lo), hex(hi)]
                 and entry["bytes"] == nbytes
                 and entry["strict"] == nstrict,
                 "records exhibit %s is not exact" % name)
    _require(sum(e["bytes"] for e in rec["exhibits"].values()) == 387
             and sum(e["strict"] for e in rec["exhibits"].values()) == 93,
             "records totals are not exact")
    return rec


def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: one lowercase unspaced
    hex line plus one newline, pinned length.  The old reader
    joined split() of a path-followed read, so upper case,
    embedded spaces, wrapping and extra blank lines all aliased
    the recorded spelling."""
    what = "%s.hex" % name
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not re.fullmatch(r"[0-9a-f]+\n", text):
        raise ValueError(
            "%s is not one lowercase unspaced hex line" % what)
    claimed = bytes.fromhex(text[:-1])
    if len(claimed) != hi - lo:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _stored_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier regex-matched a path-followed read and
    silently dropped every line the regex missed."""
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
    exact validation."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    pinned, all_lines = {}, {}
    for name, (lo, hi, _nbytes, strict) in EXHIBITS.items():
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        lines = _stored_lines(packet, name)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s.objdump.txt strict count is not exact" % name)
        _require(sum(1 for line in lines if _CONT_RE.match(line)) == 0,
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
        _require(rets == list(RETS[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        for addr_text, byte_text, _mn, operands in rows:
            match = re.search(r"# ([0-9a-f]+) <", operands)
            if match:
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                _require(len(shown) >= 4
                         and int(addr_text, 16) + len(shown)
                         + struct.unpack("<i", shown[-4:])[0]
                         == int(match.group(1), 16),
                         "%s comment target is not exact at %s"
                         % (name, addr_text))
        pinned[name] = claimed
        all_lines[name] = lines
    return records, pinned, all_lines


def _va_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the
    old verifier assumed the mapping without checking it against
    the ELF."""
    _va(va, what + " address")
    _int(size, what + " size", 1, _U64)
    hits = []
    for name, (_nm, _typ, addr, off, sec_size, _entsize) \
            in sections.items():
        if addr - off == delta and addr <= va \
                and va + size <= addr + sec_size:
            hits.append((name, va - delta))
    if len(hits) != 1:
        raise ValueError("%s address is not in exactly one section "
                         "with the recorded mapping: %#x" % (what, va))
    return hits[0][1]


def check(name, cond, detail=""):
    # Merged exact-str/lone-surrogate and exact-bool guards,
    # preserved: a non-str or surrogate name/detail and a
    # non-bool condition refuse instead of printing a malformed
    # failure record.
    if type(name) is not str or type(detail) is not str:
        raise TypeError('check requires exact str name and detail')
    try:
        name.encode('utf-8')
        detail.encode('utf-8')
    except UnicodeEncodeError:
        raise TypeError('check requires UTF-8 text name and detail') from None
    if type(cond) is not bool:
        raise TypeError('check requires exact bool condition')
    print(("ok: " if cond else "FAIL: ") + name + ("" if cond else " " + detail))
    if not cond:
        FAILURES.append(name)


def off(va):
    # Exact-int guard: a bool/float/str va used to alias or die
    # deep inside a slice instead of refusing at the reader.
    if type(va) is not int:
        raise TypeError("off requires exact int va")
    return va - 0x1000


def _read_from(image, va, n):
    """Exact bytes at [va, va+n) of an exact-bytes image through
    the recorded va - 0x1000 mapping, bounds-checked."""
    image = _data(image, "binary image")
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read requires exact int va and positive int n")
    offset = va - 0x1000
    if offset < 0 or offset + n > len(image):
        raise ValueError("read range out of bounds")
    return image[offset:offset + n]


def objdump_lines(start, stop):
    """Regenerated objdump rows (addr, byte text, mnemonic text)
    for [start, stop), exact range, output parsed exactly: a
    malformed instruction-like line raises instead of being
    dropped by the old regex."""
    _range_pair(start, stop, "objdump range")
    _path(BIN, "binary path")
    out = subprocess.run(
        ["objdump", "-d", "--start-address=%s" % hex(start),
         "--stop-address=%s" % hex(stop), BIN],
        capture_output=True, text=True, check=True).stdout
    lines = []
    for ln in out.splitlines():
        if _is_header(ln):
            continue
        cont = _CONT_RE.match(ln)
        if cont:
            if not lines:
                raise ValueError("objdump continuation has no "
                                 "instruction: %r" % (ln,))
            addr, byte_text, mnemonic = lines[-1]
            cont_bytes = _strip_strict(ln.split("\t")[1])
            if int(cont.group(1), 16) != addr + len(byte_text.split(" ")):
                raise ValueError("objdump continuation does not tile: %r"
                                 % (ln,))
            lines[-1] = (addr, byte_text + " " + cont_bytes, mnemonic)
            continue
        parsed = _parse_line(ln)
        if parsed is None:
            raise ValueError("objdump line is not an instruction: %r"
                             % (ln,))
        addr_text, byte_text, mnemonic, operands = parsed
        addr = int(addr_text, 16)
        if not start <= addr < stop:
            raise ValueError("objdump instruction outside the range: %r"
                             % (ln,))
        lines.append((addr, byte_text,
                      mnemonic + (" " + operands if operands else "")))
    if not lines:
        raise ValueError("objdump output has no instruction")
    return lines


def rel32(site, opcode):
    # Exact guards: the old assert died bare (or vanished under
    # -O) and a bool/float site aliased a wrong offset.
    if type(site) is not int or type(opcode) is not int:
        raise TypeError("rel32 requires exact int site and opcode")
    if data is None:
        raise ValueError("binary image is not loaded")
    image = _data(data, "binary image")
    shown = _read_from(image, site, 5)
    if shown[0] != opcode:
        raise ValueError("rel32 opcode at %#x is %#x, not %#x"
                         % (site, shown[0], opcode))
    return site + 5 + struct.unpack("<i", shown[1:5])[0]


def _census_scan(text_bytes, text_va, target):
    """Recorded-slice census scan, bounds-safe: every-position
    E8/E9/LEA scans, exactly the old every-position semantics
    over the recorded census slice (the old scan read past the
    slice end through struct.unpack on a short tail)."""
    text_bytes = _data(text_bytes, "census bytes")
    _va(text_va, "census address"); _va(target, "census target")
    e8, e9, lea = [], [], []
    for i in range(max(len(text_bytes) - 4, 0)):
        opcode = text_bytes[i]
        if opcode in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
            if text_va + i + 5 + rel == target:
                (e8 if opcode == 0xE8 else e9).append(text_va + i)
    for i in range(max(len(text_bytes) - 6, 0)):
        if text_bytes[i] in (0x48, 0x4C) \
                and text_bytes[i + 1] == 0x8D \
                and (text_bytes[i + 2] & 0xC7) == 0x05:
            rel = struct.unpack_from("<i", text_bytes, i + 3)[0]
            if text_va + i + 7 + rel == target:
                lea.append(text_va + i)
    return e8, e9, lea


def _census(image, sections):
    """Recorded-slice census: raw E8/E9/LEA lists plus the
    .rela.dyn addend census with duplicate offsets refused.
    The old verifier parsed readelf text for the GOT check and
    counted any line containing the target hex."""
    _nm, _typ, text_addr, text_off, text_size, _e = sections[".text"]
    if (text_addr, text_off, text_size) != (TEXT_VA, TEXT_OFF,
                                            TEXT_LEN):
        raise ValueError(".text slice is not the recorded slice")
    start = CENSUS_LO - 0x1000
    census_bytes = image[start:start + CENSUS_LEN]
    if len(census_bytes) != CENSUS_LEN:
        raise ValueError("census slice is truncated")
    e8, e9, lea = _census_scan(census_bytes, CENSUS_LO, FDE_START)
    entries = _rela_entries(image)
    offsets = [entry[0] for entry in entries]
    if len(set(offsets)) != len(offsets):
        raise ValueError(".rela.dyn has duplicate offsets")
    hits = sum(1 for _off, _info, addend in entries
               if addend == FDE_START)
    return e8, e9, lea, len(entries), hits


def main():
    global data, DATA
    FAILURES.clear()
    try:
        _validate_tables()
        image = _read_file(BIN, "binary")
        data = DATA = image
        check("binary sha", hashlib.sha256(image).hexdigest() == SHA)
        check("binary size %d" % SIZE, len(image) == SIZE)
        _records, pinned, stored_lines = _check_packet(PACKET)
        sections = _sections(image)
        text = sections[".text"]
        if (text[2], text[3], text[4]) != (TEXT_VA, TEXT_OFF,
                                           TEXT_LEN):
            raise ValueError(".text slice is not the recorded slice")
        rela = sections[".rela.dyn"]
        if (rela[3], rela[4], rela[5]) != (RELA_OFF, RELA_SIZE, 24):
            raise ValueError(".rela.dyn slice is not exact")
        # FDE bounds from .eh_frame itself, not just the constants:
        # the give-back FDE exactly, and every cited neighbour
        # range starting at a recorded FDE.
        fde_map = {}
        eh = sections[".eh_frame"]
        for lo, hi in _parse_eh_frame(
                image[eh[3]:eh[3] + eh[4]], eh[2]):
            if lo in fde_map:
                raise ValueError("duplicate FDE start: %#x" % lo)
            fde_map[lo] = hi - lo
        check("FDE bounds in .eh_frame",
              fde_map.get(FDE_START) == FDE_END - FDE_START)
        for label, (lo, _hi) in NEIGHBOURS.items():
            check("neighbour FDE start %s" % label, lo in fde_map)
        # Exhibits: pinned packet bytes equal the image bytes, and
        # the stored objdump regenerates exactly from the binary.
        total_bytes = 0
        total_strict = 0
        for name, (s, e, nbytes, nstrict) in sorted(EXHIBITS.items()):
            raw = pinned[name]
            check("%s length" % name, len(raw) == nbytes,
                  "%d != %d" % (len(raw), nbytes))
            offset = _va_offset(sections, s, e - s, 0x1000, name)
            check("%s bytes" % name, image[offset:offset + (e - s)] == raw)
            stored = [(int(a, 16), b.split(),
                       (mn + (" " + op if op else "")))
                      for a, b, mn, op in _exhibit_tuples(
                          stored_lines[name], s, e, raw)]
            regen = [(a, b.split(), m) for a, b, m in objdump_lines(s, e)]
            check("%s objdump regeneration" % name, stored == regen)
            check("%s strict %d" % (name, nstrict), len(regen) == nstrict,
                  "%d lines" % len(regen))
            total_bytes += nbytes
            total_strict += nstrict
        check("exhibits total 387 bytes", total_bytes == 387,
              str(total_bytes))
        check("exhibits total 93 strict", total_strict == 93,
              str(total_strict))
        # FDE bounds and entry.
        check("FDE entry endbr64",
              _read_from(image, FDE_START, 4) == bytes.fromhex("f30f1efa"))
        check("FDE size 507", FDE_END - FDE_START == 507)
        check("int3 padding before FDE",
              _read_from(image, 0x63D8E67, 9) == b"\xcc" * 9)
        check("int3 padding after FDE",
              _read_from(image, 0x63D906B, 5) == b"\xcc" * 5)
        # Ret / jump / call inventory over the whole FDE.
        lines = objdump_lines(FDE_START, FDE_END)
        for addr, byte_text, _mn in lines:
            shown = bytes.fromhex(byte_text.replace(" ", ""))
            if _read_from(image, addr, len(shown)) != shown:
                raise ValueError("objdump bytes != binary at %#x" % addr)
        rets = [a for a, _, m in lines if m == "ret"]
        check("single ret at 0x63d8f98", rets == [0x63D8F98],
              str([hex(r) for r in rets]))
        calls = [(a, m) for a, _, m in lines if m.startswith("call")]
        check("two internal calls",
              [a for a, _ in calls] == [0x63D8EA5, 0x63D9000],
              str([(hex(a), m) for a, m in calls]))
        for site, opcode, target, label in CALLS:
            check("%s rel32 -> %#x" % (label, target),
                  rel32(site, opcode) == target)
        jmps = [(a, m) for a, _, m in lines
                if m.split()[0] in ("jmp", "je", "jne", "jb")]
        bad = []
        for a, m in jmps:
            parts = m.split()
            tgt = int(parts[1], 16) if len(parts) > 1 and \
                re.fullmatch(r"[0-9a-f]+", parts[1]) else None
            if tgt is None:
                bad.append((hex(a), m))
            elif not (FDE_START <= tgt < FDE_END) and tgt != 0x63D84E0:
                bad.append((hex(a), m))
        check("jump targets internal except stated tail jmp",
              not bad, str(bad))
        # Key dispatch / store bytes.
        for site, expected, label in KEY_BYTES:
            check(label, _read_from(image, site, len(expected)) == expected)
        # je is 0f 84 rel32 (6 bytes); verify targets directly.
        for site, nxt, target, label in (
                (0x63D8E8B, 0x63D8E91, 0x63D9020, "zero dispatch target"),
                (0x63D8E97, 0x63D8E9D, 0x63D8FA0, "0x200 dispatch target")):
            shown = _read_from(image, site, 6)
            check(label, shown[0] == 0x0F and shown[1] == 0x84 and
                  nxt + struct.unpack("<i", shown[2:6])[0] == target)
        # 0x200 arm: movdqa rip-relative target 0x451800,
        # constant (-1, -512) at that recorded file offset.
        shown = _read_from(image, 0x63D8FA4, 8)
        disp = struct.unpack("<i", shown[4:8])[0]
        check("0x200 movdqa target 0x451800",
              0x63D8FAC + disp == 0x451800, hex(0x63D8FAC + disp))
        if 0x451800 + 16 > len(image):
            raise ValueError("0x200 constant is outside the image")
        lo_q, hi_q = struct.unpack("<qq", image[0x451800:0x451800 + 16])
        check("0x200 constant (-1, -512)", (lo_q, hi_q) == (-1, -512),
              str((lo_q, hi_q)))
        shown = _read_from(image, 0x63D8FF8, 2)
        check("0x200 je to tail test 0x63d8f8c",
              shown[0] == 0x74 and
              0x63D8FFA + struct.unpack("<b", shown[1:2])[0] == 0x63D8F8C)
        # Exhibits inside FDE, pairwise disjoint, neighbour-disjoint.
        for name, (s, e, _nb, _ns) in EXHIBITS.items():
            check("%s inside FDE" % name, FDE_START <= s and e <= FDE_END)
        items = sorted(EXHIBITS.items(), key=lambda kv: kv[1][0])
        overlap = []
        for (n1, (s1, e1, _a, _b)), (n2, (s2, e2, _c, _d)) \
                in zip(items, items[1:]):
            if s2 < e1:
                overlap.append((n1, n2))
        check("exhibits pairwise disjoint", not overlap, str(overlap))
        noverlap = []
        for name, (s, e, _nb, _ns) in EXHIBITS.items():
            for nb, (ns, ne) in NEIGHBOURS.items():
                if s < ne and ns < e:
                    noverlap.append((name, nb))
        check("no neighbour overlap", not noverlap, str(noverlap))
        # Census for the FDE entry address: raw scan, then the
        # old objdump confirmation of every raw E8 site.
        raw_e8, raw_e9, raw_lea, n_rela, got_hits = _census(
            image, sections)
        confirmed = []
        for va in raw_e8:
            ls = objdump_lines(va, va + 5)
            if ls and ls[0][2].startswith("call") and ls[0][0] == va:
                confirmed.append(va)
        check("census E8 %s" % [hex(v) for v in confirmed],
              confirmed == list(CENSUS_E8),
              str([hex(v) for v in confirmed]))
        check("census E9 empty", raw_e9 == [], str(raw_e9))
        check("census LEA empty", raw_lea == [], str(raw_lea))
        check("rela.dyn 60723 entries", n_rela == EXPECT_RELA,
              str(n_rela))
        check("census GOT empty", got_hits == 0, str(got_hits))
        # MANIFEST coverage (18 entries; MANIFEST excludes itself).
        count = _check_manifest(PACKET)
        check("MANIFEST 18 entries", count == 18, str(count))
        check("MANIFEST hashes match", count == 18)
    except ValueError as exc:
        check("identity reader", False, str(exc))
    if FAILURES:
        print("verifier: FAILED (%d)" % len(FAILURES))
        sys.exit(1)
    print("verifier: all checks passed (6 exhibits, 387 bytes, 93 strict, "
          "census 8 E8 sites, MANIFEST 18 entries)")


if __name__ == "__main__":
    main()
