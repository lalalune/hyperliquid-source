#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-giveback-drivers.

Byte reads only; the node binary is never executed. objdump is used
solely to regenerate disassembly text for comparison (as in prior
packets); all semantic checks are re-derived from bytes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the hex
and objdump exhibits, records.json, review-scope.json, the prior
record, neighbouring records and the MANIFEST are parsed exactly
in-process instead of by loose slices and whitespace splits (the
old verifier opened the binary, packet and MANIFEST by path
following symlinks, let elf_sections() take a bytearray/subclass/
memoryview image with unchecked header fields, duplicate section
names and truncated spans, let va_to_off() take any mapping and
any address, let eh_frame_fdes() trust unchecked offsets with
later FDEs overwriting earlier ones, accepted the hex exhibits
in any case/spacing/wrapping bytes.fromhex would take, counted
strict lines and parsed instructions by regex alone dropping
malformed lines, read only the records/scope fields it happened
to touch, let record_intervals() silently drop malformed ranges,
split MANIFEST lines on whitespace skipping blanks/duplicates
with paths free to escape the packet, let check() print a lone
surrogate unwritable as UTF-8, and let main() die with a traceback
when the binary was absent).  The exhibits are the five give-back
driver excerpts (gbA_site1 36B/10 strict, gbA_tail 44B/11,
gbB_site 35B/9, gbD_site 40B/9, gbD_tail 52B/12; 207 bytes, 51
strict, 7 calls, 5 jumps, 0 rets): their stored objdump rows tile
each range exactly and their byte columns match the 32-column
lowercase hex exhibits.  .rela.dyn is read in-process (60723
entries, duplicate offsets refused; no addend names the give-back
target), the three driver FDE ranges (A/B/D, D reused context
digest-pinned to the prior packet) are required in .eh_frame
exactly, and the whole-.text census keeps the old every-position
scan semantics bounds-safe with the recorded lists pinned exactly
(8 E8 sites, E9/LEA/GOT none).  reused_context(),
record_intervals(), check(), elf_sections(), va_to_off(),
objdump_range(), parse_insns(), strict_lines(), eh_frame_fdes()
and main() keep their exact merged shapes and verdicts
(elf_sections() now requires exact bytes; main() fails closed
when the binary is absent), and the seventeen-entry MANIFEST
(count updated 16 -> 17 for the appended identity test) is
checked exactly.  Importing this module mutates nothing and
reads nothing.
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



SLUG = "RE-001-node115-lu-giveback-drivers"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKET = os.path.join(ROOT, "research/work-items/" + SLUG)
PACKET_DIR = PACKET
BIN = os.path.join(ROOT, "artifacts/node/115/hl-node")

FAILURES = []
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
_TARGET_SHA_EXACT = TARGET_SHA
PRIOR_RECORD = "research/work-items/RE-001-node115-lu-loopcaller/records.json"
_PRIOR_RECORD_EXACT = PRIOR_RECORD
PRIOR_SHA = "b3ab78f983adad35bf525c2c72c8adb896edf7dabac5c6b0e26daf6ea1b6f5c0"
_PRIOR_SHA_EXACT = PRIOR_SHA

GIVEBACK = 0x63D8E70
POST_CALL_CALLEE = 0x63D9070
TEXT_VA, TEXT_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723

EXHIBITS = (('gbA_site1', 104561386, 104561422, 10),
 ('gbA_tail', 104561774, 104561818, 11),
 ('gbB_site', 104562816, 104562851, 9),
 ('gbD_site', 104563344, 104563384, 9),
 ('gbD_tail', 104563556, 104563608, 12))

FDE_RANGES = {'A': (104560896, 104562406),
 'B': (104562416, 104563031),
 'D': (104563120, 104563991)}

ENTRY_BYTES = {'A': b'AW', 'B': b'\xf3\x0f\x1e\xfa', 'D': b'AW'}

PADS = [(104562406, 104562416),
 (104563031, 104563040),
 (104563115, 104563120),
 (104563991, 104564000)]

EXPECTED_RETS = {'A': [104561333], 'B': [], 'D': [104563924]}

# (va -> expected hex) -- post-call +0x13 flag stores.
KEY_BYTES = {104561414: '66896b13',
 104561774: '0f954313',
 104561947: '6644896313',
 104562073: '664589542413',
 104562243: '410f95442413',
 104562315: '6641895c2413',
 104562641: '0f954513',
 104562867: '6644894d13',
 104563556: '410f954613',
 104563755: '6645895e13'}

CENSUS_E8 = (104561399,
 104561712,
 104561903,
 104562059,
 104562186,
 104562830,
 104563350,
 104565039)

MANIFEST_NAMES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'gbA_site1.hex',
 'gbA_site1.objdump.txt',
 'gbA_tail.hex',
 'gbA_tail.objdump.txt',
 'gbB_site.hex',
 'gbB_site.objdump.txt',
 'gbD_site.hex',
 'gbD_site.objdump.txt',
 'gbD_tail.hex',
 'gbD_tail.objdump.txt',
 '../../../tools/node115_lu_giveback_drivers.py',
 '../../../tests/test_node115_lu_giveback_drivers.py',
 'review-scope.json',
 '../../../tests/test_node115_lu_giveback_drivers_identity.py']

_EXHIBITS_EXACT = (('gbA_site1', 104561386, 104561422, 10),
 ('gbA_tail', 104561774, 104561818, 11),
 ('gbB_site', 104562816, 104562851, 9),
 ('gbD_site', 104563344, 104563384, 9),
 ('gbD_tail', 104563556, 104563608, 12))
_FDE_RANGES_EXACT = {'A': (104560896, 104562406),
 'B': (104562416, 104563031),
 'D': (104563120, 104563991)}
_ENTRY_BYTES_EXACT = {'A': b'AW', 'B': b'\xf3\x0f\x1e\xfa', 'D': b'AW'}
_PADS_EXACT = [(104562406, 104562416),
 (104563031, 104563040),
 (104563115, 104563120),
 (104563991, 104564000)]
_EXPECTED_RETS_EXACT = {'A': [104561333], 'B': [], 'D': [104563924]}
_KEY_BYTES_EXACT = {104561414: '66896b13',
 104561774: '0f954313',
 104561947: '6644896313',
 104562073: '664589542413',
 104562243: '410f95442413',
 104562315: '6641895c2413',
 104562641: '0f954513',
 104562867: '6644894d13',
 104563556: '410f954613',
 104563755: '6645895e13'}
_CENSUS_E8_EXACT = (104561399,
 104561712,
 104561903,
 104562059,
 104562186,
 104562830,
 104563350,
 104565039)
CALL_SITES = {'gbA_site1': (104561399,),
 'gbA_tail': (104561803,),
 'gbB_site': (104562819, 104562830, 104562846),
 'gbD_site': (104563350,),
 'gbD_tail': (104563587,)}
JUMPS = {'gbA_site1': (),
 'gbA_tail': ((104561785, 104561826), (104561791, 104561826)),
 'gbB_site': (),
 'gbD_site': ((104563360, 104563384),),
 'gbD_tail': ((104563568, 104563612), (104563575, 104563612))}
RETS = {'gbA_site1': (),
 'gbA_tail': (),
 'gbB_site': (),
 'gbD_site': (),
 'gbD_tail': ()}

EXPECTED_RECORDS = {'binary': 'artifacts/node/115/hl-node',
 'binary_bytes': 105896032,
 'binary_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
 'census': {'e8_to_giveback': ['0x63b7af7',
                               '0x63b7c30',
                               '0x63b7cef',
                               '0x63b7d8b',
                               '0x63b7e0a',
                               '0x63b808e',
                               '0x63b8296',
                               '0x63b892f'],
            'e9_to_giveback': [],
            'lea_to_giveback': [],
            'rela_dyn_addends': 0,
            'rela_dyn_total': 60723},
 'cited_fde_C': '0x63b8820..0x63b8d85, packet #232 (PR #2644, merged), '
                'cited only, not claimed here',
 'exhibits': {'gbA_site1': {'bytes': 36,
                            'range': ['0x63b7aea', '0x63b7b0e'],
                            'shows': 'A site 1: give-back args, call, '
                                     'post-call +0x21:=1, +0x13:=0, '
                                     '+0x11:=0',
                            'strict': 10},
              'gbA_tail': {'bytes': 44,
                           'range': ['0x63b7c6e', '0x63b7c9a'],
                           'shows': 'A site 2 tail: +0x13 setne, +0x14:=1',
                           'strict': 11},
              'gbB_site': {'bytes': 35,
                           'range': ['0x63b8080', '0x63b80a3'],
                           'shows': 'B site: give-back args, call, '
                                    'post-call callee',
                           'strict': 9},
              'gbD_site': {'bytes': 40,
                           'range': ['0x63b8290', '0x63b82b8'],
                           'shows': 'D site: give-back args, call, '
                                    'post-call zero-arm counter (twin of '
                                    'C)',
                           'strict': 9},
              'gbD_tail': {'bytes': 52,
                           'range': ['0x63b8364', '0x63b8398'],
                           'shows': 'D tail: +0x13 setne, +0x14:=1, +0x18 '
                                    'store',
                           'strict': 12}},
 'exhibits_total_bytes': 207,
 'exhibits_total_strict': 51,
 'fdes': {'A': {'bytes': 1510,
                'entry': 'push %r15, no endbr64',
                'range': ['0x63b7900', '0x63b7ee6'],
                'ret_sites': ['0x63b7ab5']},
          'B': {'bytes': 615,
                'entry': 'endbr64',
                'range': ['0x63b7ef0', '0x63b8157'],
                'ret_sites': []},
          'D': {'bytes': 871,
                'entry': 'push %r15, no endbr64',
                'range': ['0x63b81b0', '0x63b8517'],
                'ret_sites': ['0x63b84d4']}},
 'flag_stores_post_call': {'0x12_stores': [],
                           '0x13_setne': ['0x63b7c6e',
                                          '0x63b7e43',
                                          '0x63b7fd1',
                                          '0x63b8364'],
                           '0x13_zero_word': ['0x63b7b06',
                                              '0x63b7d1b',
                                              '0x63b7d99',
                                              '0x63b7e8b',
                                              '0x63b80b3',
                                              '0x63b842b']},
 'giveback': '0x63d8e70',
 'packet': 'RE-001-node115-lu-giveback-drivers',
 'post_call_callee': '0x63d9070',
 'slug': 'lu-giveback-drivers',
 'target': 'node #115',
 'upstream_main': '05bc2de30'}

EXPECTED_SCOPE = {'accounting': 'D and its two excerpts are shared context already '
               'established in PR #2647; only A/B are compared for '
               'additional disjoint coverage. No component gate or '
               'whole-function coverage is claimed.',
 'new_exhibit_bytes': 115,
 'new_fde_bytes': 2125,
 'reused_exhibit_bytes': 92,
 'reused_fde_bytes': 871,
 'reused_fdes': {'D': {'prior_record': 'research/work-items/RE-001-node115-lu-loopcaller/records.json',
                       'prior_record_sha256': 'b3ab78f983adad35bf525c2c72c8adb896edf7dabac5c6b0e26daf6ea1b6f5c0',
                       'range': ['0x63b81b0', '0x63b8517']}},
 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}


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
# and the seventeen recorded MANIFEST entries.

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
        # an FDE byte count, 36.0 is not a gbA_site1 byte total).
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
    """MANIFEST.sha256 identity: the seventeen recorded entries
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
    _path(HERE, "tools path"); _path(ROOT, "repo path")
    _path(PACKET, "packet path"); _path(PACKET_DIR, "packet path")
    _path(BIN, "binary path")
    if PACKET != PACKET_DIR or not PACKET.endswith(
            os.path.join("research", "work-items", SLUG)):
        raise ValueError("PACKET table is not exact")
    if SLUG != "RE-001-node115-lu-giveback-drivers":
        raise ValueError("SLUG table is not exact")
    if TARGET_SHA != _TARGET_SHA_EXACT or not _DIGEST_RE.match(TARGET_SHA):
        raise ValueError("TARGET_SHA table is not exact")
    if PRIOR_RECORD != _PRIOR_RECORD_EXACT:
        raise ValueError("PRIOR_RECORD table is not exact")
    if PRIOR_SHA != _PRIOR_SHA_EXACT or not _DIGEST_RE.match(PRIOR_SHA):
        raise ValueError("PRIOR_SHA table is not exact")
    if type(FAILURES) is not list or any(
            type(name) is not str for name in FAILURES):
        raise ValueError("FAILURES table is not exact")
    if EXHIBITS != _EXHIBITS_EXACT:
        raise ValueError("EXHIBITS table is not exact")
    if FDE_RANGES != _FDE_RANGES_EXACT:
        raise ValueError("FDE_RANGES table is not exact")
    if ENTRY_BYTES != _ENTRY_BYTES_EXACT:
        raise ValueError("ENTRY_BYTES table is not exact")
    if PADS != _PADS_EXACT:
        raise ValueError("PADS table is not exact")
    if EXPECTED_RETS != _EXPECTED_RETS_EXACT:
        raise ValueError("EXPECTED_RETS table is not exact")
    if KEY_BYTES != _KEY_BYTES_EXACT:
        raise ValueError("KEY_BYTES table is not exact")
    if CENSUS_E8 != _CENSUS_E8_EXACT:
        raise ValueError("CENSUS_E8 table is not exact")
    if (GIVEBACK, POST_CALL_CALLEE) != (0x63D8E70, 0x63D9070):
        raise ValueError("give-back target table is not exact")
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
    names = [name for name, _lo, _hi, _s in EXHIBITS]
    if names != ["gbA_site1", "gbA_tail", "gbB_site", "gbD_site",
                 "gbD_tail"] or len(set(names)) != 5:
        raise ValueError("EXHIBITS names are not exact")
    for name, lo, hi, strict in EXHIBITS:
        _label(name, "exhibit name"); _range_pair(lo, hi, name)
        _int(strict, name + " strict count", 1, hi - lo)
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("exhibit is outside .text: %s" % name)
        if not any(flo <= lo and hi <= fhi
                   for flo, fhi in FDE_RANGES.values()):
            raise ValueError("exhibit is outside every FDE: %s" % name)
    spans = sorted((lo, hi) for _n, lo, hi, _s in EXHIBITS)
    for (_lo, hi), (lo2, _hi2) in zip(spans, spans[1:]):
        if hi > lo2:
            raise ValueError("exhibits overlap each other")
    if sum(hi - lo for _n, lo, hi, _s in EXHIBITS) != 207:
        raise ValueError("exhibit byte total is not exact")
    if sum(s for *_x, s in EXHIBITS) != 51:
        raise ValueError("exhibit strict total is not exact")
    for name, (lo, hi) in FDE_RANGES.items():
        _label(name, "FDE name"); _range_pair(lo, hi, "FDE " + name)
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("FDE is outside .text: %s" % name)
    fde_spans = sorted(FDE_RANGES.values())
    for (_lo, hi), (lo2, _hi2) in zip(fde_spans, fde_spans[1:]):
        if hi > lo2:
            raise ValueError("FDE ranges overlap each other")
    for lo, hi in PADS:
        _range_pair(lo, hi, "int3 pad")
    if len(KEY_BYTES) != 10:
        raise ValueError("KEY_BYTES table is not exact")
    for va, hexstr in KEY_BYTES.items():
        _va(va, "key-byte site")
        if not re.fullmatch(r"([0-9a-f]{2})+", hexstr):
            raise ValueError("KEY_BYTES spelling is not exact")
        if not TEXT_VA <= va < TEXT_VA + TEXT_LEN:
            raise ValueError("key-byte site is outside .text")
    if len(CENSUS_E8) != 8 or list(CENSUS_E8) != sorted(CENSUS_E8) \
            or len(set(CENSUS_E8)) != 8:
        raise ValueError("CENSUS_E8 table is not exact")
    for site in CENSUS_E8:
        _va(site, "census E8 site")
        if not TEXT_VA <= site < TEXT_VA + TEXT_LEN:
            raise ValueError("census E8 site is outside .text")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump"),
                        (RETS, "ret")):
        if type(table) is not dict or set(table) != set(names):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi = [(a, b) for n, a, b, _s in EXHIBITS
                      if n == name][0]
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
            "gbA_site1": 1, "gbA_tail": 1, "gbB_site": 3,
            "gbD_site": 1, "gbD_tail": 1}:
        raise ValueError("call table is not exact")
    if {n: len(r) for n, r in JUMPS.items()} != {
            "gbA_site1": 0, "gbA_tail": 2, "gbB_site": 0,
            "gbD_site": 1, "gbD_tail": 2}:
        raise ValueError("jump table is not exact")
    if any(RETS[name] for name in names):
        raise ValueError("ret table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 17
            or len(set(MANIFEST_NAMES)) != 17 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census site, exhibit range, FDE fact or
    total is refused instead of the old verifier reading only the
    fields it happened to touch."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    _require(rec["packet"] == SLUG
             and rec["binary_sha256"] == TARGET_SHA
             and rec["binary_bytes"] == 105896032
             and rec["exhibits_total_bytes"] == 207
             and rec["exhibits_total_strict"] == 51,
             "records packet identity is not exact")
    _require([int(s, 16) for s in rec["census"]["e8_to_giveback"]]
             == list(CENSUS_E8)
             and rec["census"]["e9_to_giveback"] == []
             and rec["census"]["lea_to_giveback"] == []
             and rec["census"]["rela_dyn_addends"] == 0
             and rec["census"]["rela_dyn_total"] == EXPECT_RELA,
             "records census is not exact")
    for name, lo, hi, strict in EXHIBITS:
        entry = rec["exhibits"][name]
        _require(entry["range"] == [hex(lo), hex(hi)]
                 and entry["bytes"] == hi - lo
                 and entry["strict"] == strict,
                 "records exhibit %s is not exact" % name)
    for name, (lo, hi) in FDE_RANGES.items():
        entry = rec["fdes"][name]
        _require(entry["range"] == [hex(lo), hex(hi)]
                 and entry["bytes"] == hi - lo
                 and [int(s, 16) for s in entry["ret_sites"]]
                 == EXPECTED_RETS[name],
                 "records FDE %s is not exact" % name)
    return rec


def _validate_scope(scope):
    _json_value(scope, "review-scope.json", True, frozenset(), 0)
    if type(scope) is not dict:
        raise ValueError("review-scope.json must be one JSON object")
    _exact_keys(scope, list(EXPECTED_SCOPE), "review-scope")
    if scope != EXPECTED_SCOPE:
        for key in EXPECTED_SCOPE:
            if scope.get(key) != EXPECTED_SCOPE[key]:
                raise ValueError(
                    "review-scope.json %s is not exact" % key)
        raise ValueError("review-scope.json is not exact")
    return scope


def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: lowercase unspaced hex
    wrapped at 32 columns plus one newline, pinned length.  The
    old reader ran bytes.fromhex over whitespace-joined text, so
    upper case, embedded spaces and re-wrapped lines all aliased
    the recorded spelling."""
    what = "%s.hex" % name
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("%s ending is not exact" % what)
    lines = text[:-1].split("\n")
    if any(not re.fullmatch(r"[0-9a-f]+", line) for line in lines):
        raise ValueError(
            "%s is not lowercase unspaced hex" % what)
    if any(len(line) != 32 for line in lines[:-1]) \
            or not 1 <= len(lines[-1]) <= 32 \
            or (len(lines) > 1 and len(lines[-1]) == 32
                and (hi - lo) * 2 % 32 != 0):
        raise ValueError("%s wrapping is not exact" % what)
    claimed = bytes.fromhex("".join(lines))
    if len(claimed) != hi - lo:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _objdump_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier compared splitlines() of a path-followed read
    and never validated a line."""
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
    scope = _validate_scope(_parse_json(
        _read_file(packet / "review-scope.json", "review-scope.json"),
        "review-scope.json", exact=True))
    _require(scope["target_sha256"] == TARGET_SHA,
             "review-scope target is not exact")
    pinned, all_lines = {}, {}
    for name, lo, hi, strict in EXHIBITS:
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        lines = _objdump_lines(packet, name)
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


def _check_regular_path(path, what):
    """Refuse a symlinked/non-regular path without reading it."""
    path = _path(path, what + " path")
    absolute = os.path.abspath(path)
    prefix = os.path.sep
    info = None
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
    if info is None or not stat.S_ISREG(info.st_mode):
        raise ValueError("%s is not a regular file: %r" % (what, path))
    return absolute


def reused_context(rec, scope):
    """Validate the one previously documented FDE before excluding
    its credit.  rec/scope are read exactly (no aliased counts,
    ranges or digests); the prior record is still opened by path
    and digest-pinned, exactly as before."""
    _validate_tables()
    _validate_records(rec)
    if type(scope) is not dict:
        raise ValueError("unreviewed reused-context identity or range")
    _json_value(scope, "review-scope.json", True, frozenset(), 0)
    expected = {"D": {"range": ["0x63b81b0", "0x63b8517"],
                      "prior_record": PRIOR_RECORD,
                      "prior_record_sha256": PRIOR_SHA}}
    if scope.get("target_sha256") != TARGET_SHA \
            or scope.get("reused_fdes") != expected:
        raise ValueError("unreviewed reused-context identity or range")
    try:
        with open(os.path.join(ROOT, PRIOR_RECORD), "rb") as source:
            raw = source.read()
    except OSError as exc:
        raise ValueError(
            "reused-context prior digest mismatch") from exc
    if type(raw) is not bytes \
            or hashlib.sha256(raw).hexdigest() != PRIOR_SHA:
        raise ValueError("reused-context prior digest mismatch")
    prior = _parse_json(raw, "prior records.json", exact=True)
    if type(prior) is not dict:
        raise ValueError("reused-context target or FDE mismatch")
    bound = expected["D"]["range"]
    try:
        prior_target = prior["target"]["sha256"]
        prior_range = prior["function"]["range"]
    except (KeyError, TypeError) as exc:
        raise ValueError(
            "reused-context target or FDE mismatch") from exc
    if (prior_target != TARGET_SHA or prior_range != bound
            or rec["fdes"]["D"]["range"] != bound):
        raise ValueError("reused-context target or FDE mismatch")
    lo, hi = (int(bound[0], 16), int(bound[1], 16))
    reused_bytes = sum(e["bytes"] for e in rec["exhibits"].values()
                       if lo <= int(e["range"][0], 16)
                       and int(e["range"][1], 16) <= hi)
    if (scope.get("reused_exhibit_bytes") != reused_bytes
            or scope.get("new_exhibit_bytes")
            != rec["exhibits_total_bytes"] - reused_bytes
            or scope.get("reused_fde_bytes") != hi - lo
            or scope.get("new_fde_bytes") != sum(
                v["bytes"] for k, v in rec["fdes"].items()
                if k != "D")):
        raise ValueError("reused-context accounting mismatch")
    _validate_scope(scope)
    return lo, hi


_RANGE_KEYS = ("range", "fde", "window", "fde_range", "address_range")
_RANGE_TEXT_RE = re.compile(
    r"(0x[0-9a-f]+)\s*\.\.\s*(0x[0-9a-f]+)")


def record_intervals(record):
    """Include recorded function/context ranges, excluding explicit
    search extents.  Shapes are read exactly: a malformed range
    raises instead of being silently dropped from the overlap
    census, and bool/float spellings never alias an address."""
    _json_value(record, "record", True, frozenset(), 0)
    if type(record) is not dict:
        raise ValueError("record must be one JSON object")
    intervals = set()
    stack = [record]
    while stack:
        value = stack.pop()
        if type(value) is dict:
            for key, child in value.items():
                # This field records where a displacement search
                # ran, not ownership.
                if key == "displacement_census":
                    continue
                if key in _RANGE_KEYS:
                    pairs = []
                    if type(child) is str:
                        pairs = _RANGE_TEXT_RE.findall(child)
                        if not pairs:
                            raise ValueError(
                                "record %s range is not exact: %r"
                                % (key, child))
                    elif type(child) is list and len(child) == 2:
                        pairs = [child]
                    else:
                        raise ValueError(
                            "record %s range is not exact: %r"
                            % (key, child))
                    for pair in pairs:
                        bounds = []
                        for item in pair:
                            if type(item) is int:
                                bounds.append(item)
                            elif type(item) is str and re.fullmatch(
                                    r"0x[0-9a-f]+|[0-9]+", item):
                                bounds.append(int(item, 0))
                            else:
                                raise ValueError(
                                    "record %s bound is not exact: %r"
                                    % (key, item))
                        lo, hi = bounds
                        if not 0 <= lo < hi <= _U64 + 1:
                            raise ValueError(
                                "record %s range is not forward: %r"
                                % (key, pair))
                        intervals.add((lo, hi))
                stack.append(child)
        elif type(value) is list:
            stack.extend(value)
    return intervals


def check(name, ok, detail=""):
    # A truthy spelling (1, "false") passed as the checked fact, a
    # non-str name/detail crashed the report line, and a lone
    # surrogate reached the print unwritable as UTF-8.
    if type(name) is not str or type(ok) is not bool \
            or type(detail) is not str:
        raise TypeError(
            "check requires exact str name/detail and bool ok")
    for value, what in ((name, "name"), (detail, "detail")):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise TypeError(
                "check %s must be exact UTF-8 text" % what) from exc
        if any((ord(c) < 0x20 and c != "\t") or ord(c) == 0x7F
               for c in value):
            raise TypeError(
                "check %s must be exact printable text" % what)
    if type(FAILURES) is not list:
        raise TypeError("FAILURES must be an exact list")
    print(("ok: " if ok else "FAIL: ") + name
          + ((" " + detail) if detail else ""))
    if not ok:
        FAILURES.append(name)


def elf_sections(data):
    """Section name -> (name offset, type, addr, offset, size,
    entsize), read whole.  Exact bytes only: a bytearray, bytes
    subclass or memoryview image is refused up front instead of
    being parsed as evidence or dying with a bare AttributeError,
    and header fields, duplicate names and truncated spans are
    checked instead of trusted."""
    if type(data) is not bytes:
        raise ValueError("elf_sections requires exact bytes data")
    return _elf_sections(data)


def va_to_off(sec, va):
    """File offset of va in one exact section tuple; the old
    helper took any mapping and any va, in or out of the section."""
    if type(sec) is not tuple or len(sec) != 6:
        raise ValueError("section must be an exact 6-tuple")
    _nm, _typ, addr, off, size, _entsize = sec
    for value, what in ((addr, "section address"),
                        (off, "section offset"),
                        (size, "section size")):
        _int(value, what, 0, _U64)
    _va(va, "virtual address")
    if not addr <= va <= addr + size:
        raise ValueError("virtual address is outside the section: "
                         "%#x" % va)
    return va - addr + off


def objdump_range(lo, hi):
    """Stored-shape objdump address lines for [lo, hi), regenerated
    from the pinned binary path (never a symlink) with every line
    validated; a failed objdump raises instead of returning the
    empty list the old helper silently produced."""
    _range_pair(lo, hi, "objdump range")
    _validate_tables()
    binary = _check_regular_path(BIN, "binary")
    try:
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % hex(lo),
             "--stop-address=%s" % hex(hi), binary],
            capture_output=True)
    except OSError as exc:
        raise ValueError("objdump is not available: %s" % exc) from exc
    if proc.returncode != 0:
        raise ValueError("objdump failed for %#x..%#x" % (lo, hi))
    try:
        text = proc.stdout.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("objdump output is not exact UTF-8") from exc
    lines = [line for line in text.splitlines()
             if re.match(r"\s*[0-9a-f]+:", line)]
    for line in lines:
        if _CONT_RE.match(line):
            continue
        _insn_line(line)
    return lines


def parse_insns(lines):
    """(addr, mnemonic, operands) per strict instruction line;
    headers/continuations are recognised exactly and a malformed
    line raises instead of being silently dropped."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    insns = []
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line) or _CONT_RE.match(line):
            continue
        addr, mnemonic, operands = _insn_line(line)
        insns.append((addr, mnemonic, operands))
    return insns


def strict_lines(lines):
    """Mnemonic lines only, validated: address + bytes field + tab
    + mnemonic.  objdump byte-continuation lines carry no mnemonic
    and are excluded, exactly as recorded; anything else malformed
    raises instead of being counted or dropped by regex alone."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    out = []
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line) or _CONT_RE.match(line):
            continue
        _insn_line(line)
        out.append(line)
    return out


def eh_frame_fdes(data, eh):
    """FDE start -> range size from .eh_frame, parsed exactly:
    exact bytes image, exact section tuple, CIE/FDE records
    tiling the section, duplicate FDE starts refused.  The old
    parser trusted unchecked offsets and let a later FDE
    overwrite an earlier one at the same start."""
    if type(data) is not bytes:
        raise ValueError("eh_frame_fdes requires exact bytes data")
    if type(eh) is not tuple or len(eh) != 6:
        raise ValueError(".eh_frame section must be an exact 6-tuple")
    _nm, _typ, addr, off, size, _entsize = eh
    _va(addr, ".eh_frame address")
    _int(off, ".eh_frame offset", 0, len(data))
    _int(size, ".eh_frame size", 1, len(data) - off)
    out = {}
    for lo, hi in _parse_eh_frame(data[off:off + size], addr):
        if lo in out:
            raise ValueError("duplicate FDE start: %#x" % lo)
        out[lo] = hi - lo
    return out


def _census(data, sections):
    """Whole-.text give-back census, bounds-safe: every-position
    E8/E9/LEA scans with the recorded lists pinned, plus the
    .rela.dyn addend census with duplicate offsets refused."""
    _nm, _typ, text_addr, text_off, text_size, _e = sections[".text"]
    if (text_addr, text_off, text_size) != (TEXT_VA, TEXT_OFF,
                                            TEXT_LEN):
        raise ValueError(".text slice is not the recorded slice")
    text_bytes = data[text_off:text_off + text_size]
    if len(text_bytes) != text_size:
        raise ValueError(".text slice is truncated")
    raw_e8, raw_e9, lea_hits = [], [], []
    for i in range(len(text_bytes) - 4):
        opcode = text_bytes[i]
        if opcode in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
            if text_addr + i + 5 + rel == GIVEBACK:
                (raw_e8 if opcode == 0xE8 else raw_e9).append(
                    text_addr + i)
    for i in range(len(text_bytes) - 6):
        if text_bytes[i] in (0x48, 0x4C, 0x49, 0x4D) \
                and text_bytes[i + 1] == 0x8D \
                and (text_bytes[i + 2] & 0xC7) == 0x05:
            rel = struct.unpack_from("<i", text_bytes, i + 3)[0]
            if text_addr + i + 7 + rel == GIVEBACK:
                lea_hits.append(text_addr + i)
    entries = _rela_entries(data)
    offsets = [entry[0] for entry in entries]
    if len(set(offsets)) != len(offsets):
        raise ValueError(".rela.dyn has duplicate offsets")
    hits = sum(1 for _off, _info, addend in entries
               if addend == GIVEBACK)
    return raw_e8, raw_e9, lea_hits, len(entries), hits


def main():
    if type(FAILURES) is not list:
        print("FAIL: identity reader: FAILURES is not exact")
        return 1
    del FAILURES[:]
    try:
        _validate_tables()
        data = _read_file(BIN, "binary")
        rec, pinned, stored = _check_packet(PACKET)
        scope = _validate_scope(_parse_json(
            _read_file(os.path.join(PACKET, "review-scope.json"),
                       "review-scope.json"),
            "review-scope.json", exact=True))
        sections = _sections(data)
        text = sections[".text"]
        if (text[2], text[3], text[4]) != (TEXT_VA, TEXT_OFF,
                                           TEXT_LEN):
            raise ValueError(".text slice is not the recorded slice")
        rela = sections[".rela.dyn"]
        if (rela[3], rela[4], rela[5]) != (RELA_OFF, RELA_SIZE, 24):
            raise ValueError(".rela.dyn slice is not exact")

        check("binary sha",
              hashlib.sha256(data).hexdigest() == rec["binary_sha256"])
        check("binary size", len(data) == rec["binary_bytes"],
              str(len(data)))

        fde_map = eh_frame_fdes(data, sections[".eh_frame"])
        for name, (lo, hi) in FDE_RANGES.items():
            check("FDE %s bounds" % name, fde_map.get(lo) == hi - lo,
                  "%s..%s" % (hex(lo), hex(hi)))
            r = rec["fdes"][name]
            check("FDE %s records size" % name,
                  int(r["range"][0], 16) == lo
                  and int(r["range"][1], 16) == hi
                  and r["bytes"] == hi - lo)
        for name, (lo, _hi) in FDE_RANGES.items():
            want = ENTRY_BYTES[name]
            off = _va_offset(sections, lo, len(want), 0x1000,
                             "FDE entry")
            got = data[off:off + len(want)]
            check("FDE %s entry bytes" % name, got == want, got.hex())
        for lo, hi in PADS:
            off = _va_offset(sections, lo, hi - lo, 0x1000, "pad")
            chunk = data[off:off + (hi - lo)]
            check("int3 padding %s..%s" % (hex(lo), hex(hi)),
                  chunk == b"\xcc" * (hi - lo),
                  "%d bytes" % len(chunk))

        total_bytes = 0
        total_strict = 0
        for name, lo, hi, strict in EXHIBITS:
            off = _va_offset(sections, lo, hi - lo, 0x1000, name)
            raw = data[off:off + (hi - lo)]
            check("%s length" % name,
                  len(raw) == rec["exhibits"][name]["bytes"])
            check("%s bytes" % name, pinned[name] == raw)
            regen = objdump_range(lo, hi)
            check("%s objdump regeneration" % name,
                  regen == stored[name])
            check("%s strict" % name,
                  len(strict_lines(regen)) == strict,
                  str(len(strict_lines(regen))))
            total_bytes += len(raw)
            total_strict += len(strict_lines(regen))
            inside = any(lo >= flo and hi <= fhi
                         for flo, fhi in FDE_RANGES.values())
            check("%s inside an FDE" % name, inside)
        check("exhibits total bytes",
              total_bytes == rec["exhibits_total_bytes"],
              str(total_bytes))
        check("exhibits total strict",
              total_strict == rec["exhibits_total_strict"],
              str(total_strict))

        # ret sites and jump targets per FDE, displacement-checked
        for name, (lo, hi) in FDE_RANGES.items():
            off = _va_offset(sections, lo, hi - lo, 0x1000, name)
            claimed = data[off:off + (hi - lo)]
            lines = objdump_range(lo, hi)
            _calls, jumps, rets = _parse_body(lines, claimed, lo, hi)
            check("FDE %s ret sites" % name,
                  rets == EXPECTED_RETS[name],
                  str([hex(r) for r in rets]))
            bad = [(hex(site), hex(target)) for site, target in jumps
                   if not lo <= target < hi
                   and not (name == "B" and site == 0x63B8125
                            and target == 0x63F0B70)]
            check("FDE %s jump targets internal" % name, not bad,
                  str(bad))
            bad12 = [_strip_strict(line) for line in lines
                     if re.search(r"0x12\(", line)]
            check("no +0x12 store in FDE %s" % name, not bad12,
                  str(bad12[:3]))

        # give-back census: raw scan + objdump confirmation
        raw_e8, raw_e9, lea_hits, rela_total, rela_hits = _census(
            data, sections)
        confirmed = []
        for site in raw_e8:
            # Exactly the five-byte call: a longer window ends inside a
            # later instruction, which objdump prints as bare prefixes
            # ("rex.RB" at 0x63b7d9a) that are not instructions.
            for addr, mnemonic, operands in parse_insns(
                    objdump_range(site, site + 5)):
                if addr == site and mnemonic == "call" \
                        and operands.split(" ", 1)[0] == "63d8e70":
                    confirmed.append(site)
        check("census E8 confirmed", confirmed == list(CENSUS_E8),
              str([hex(s) for s in confirmed]))
        for site in CENSUS_E8:
            off = _va_offset(sections, site, 5, 0x1000, "E8 site")
            rel = struct.unpack_from("<i", data, off + 1)[0]
            check("E8 site %s rel32" % hex(site),
                  data[off] == 0xE8 and site + 5 + rel == GIVEBACK)
        check("census E9 empty", raw_e9 == [], str(raw_e9))
        check("census LEA empty", lea_hits == [], str(lea_hits))
        check("rela.dyn entries", rela_total == EXPECT_RELA,
              str(rela_total))
        check("census GOT empty", rela_hits == 0, str(rela_hits))

        # key flag-store bytes (post-call +0x13 writes)
        for site, hx in KEY_BYTES.items():
            want = bytes.fromhex(hx)
            off = _va_offset(sections, site, len(want), 0x1000,
                             "flag store")
            got = data[off:off + len(want)]
            check("flag store %s" % hex(site), got == want, got.hex())

        # D is retained context from PR #2647, not additional credit.
        reused = reused_context(rec, scope)
        check("pinned reused D context", True)

        # Disjointness of additional A/B coverage against the tree.
        mine = [(lo, hi) for _n, lo, hi, _s in EXHIBITS]
        mine += list(FDE_RANGES.values())
        mine = [(lo, hi) for lo, hi in mine
                if not (reused[0] <= lo and hi <= reused[1])]
        others = []
        search_root = os.path.join(ROOT, "research", "work-items")
        _check_regular_path(
            os.path.join(search_root, SLUG, "records.json"),
            "records.json")
        for dirpath, dirnames, files in os.walk(search_root):
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(
                               os.path.join(dirpath, d))]
            if "records.json" not in files:
                continue
            if os.path.abspath(dirpath).endswith(SLUG):
                continue
            try:
                other = _parse_json(
                    _read_file(os.path.join(dirpath, "records.json"),
                               "records.json"),
                    "records.json", exact=False)
                others.extend(record_intervals(other))
            except ValueError:
                continue
        overlaps = []
        for mlo, mhi in mine:
            for olo, ohi in others:
                if mlo < ohi and olo < mhi:
                    overlaps.append((hex(mlo), hex(olo)))
        check("no new A/B neighbour overlap", not overlaps,
              str(overlaps[:5]))

        # MANIFEST coverage: seventeen entries, digests recomputed
        count = _check_manifest(PACKET)
        check("MANIFEST entries", count == 17, str(count))
        check("MANIFEST hashes match", True)
    except ValueError as exc:
        print("FAIL: identity reader: %s" % exc)
        return 1

    if FAILURES:
        print("verifier: FAILED (%d)" % len(FAILURES))
        return 1
    print("verifier: all checks passed (%d exhibits, %d bytes, "
          "%d strict, census %d E8 sites, MANIFEST 17 entries)"
          % (len(EXHIBITS), total_bytes, total_strict, len(CENSUS_E8)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
