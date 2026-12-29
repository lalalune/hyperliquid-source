#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-central-flush.

Byte reads only; the node binary is never executed.
Checks: binary SHA-256/size, 4 exhibit regenerations (412 bytes,
92 strict), FDE entry bytes (endbr64) and main ret bytes for all
four targets (small flush 0x63ead50, large flush 0x63eb870,
push-small 0x63612b0, push-large 0x63bd640), key instruction
bytes, the whole-.text census for all four targets (54 direct E8
sites, 0 E9, 0 rip-relative LEA), the RELATIVE .rela.dyn census
(no GOT slot naming a target; per-class array base slot
0x64ee138 -> 0x6711b40), exhibits disjoint from the twelve prior
packets' claimed ranges, records.json and MANIFEST coverage
(14 entries).  Exit 0 only when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose regex/split readers (the
old section walk never checked the section table bounds, the
name string table, duplicate section names, the .rela.dyn entry
size or a trailing partial entry, the old strict counter counted
any line matching its loose regex with no tiling against the
exhibit range or its hex bytes, and the old MANIFEST check
skipped blank/comment lines, followed symlinks through
resolve(), and compared only the entry count, never the recorded
order or set), the va - 0x1000 mapping is checked against .text
instead of assumed, and symlinked exhibit/binary/records/
manifest paths are refused.  text_bytes(va, n) and fail(msg)
keep their exact merged shapes (exact int va/n with va below
0x1000 refused; exact str message), records.json is validated
exactly instead of never being read by the verifier at all
(float/null/bool spellings are refused; this packet records no
such fact), and extra CLI arguments are refused instead of
ignored.  Census semantics are the original verifier's,
preserved exactly: one .text loop bounded by i < len(text) - 7,
so E8/E9/LEA sites in the last seven .text bytes are excluded
exactly as the original loop excluded them, LEA forms are any
REX 0x40..0x4f with mod=00 r/m=101, and the GOT census counts
RELATIVE .rela.dyn addends only (the per-class array base slot
included), with no absolute-reference or FF 15 census claimed.
The exhibits tile their ranges exactly against their hex bytes;
they are excerpts of the four FDEs, not whole-FDE disassembly,
so no whole-FDE instruction identity is claimed.  Disjointness
is the original twelve prior claimed ranges against the four
exhibits, validated exactly as an explicit neighbours table.

Usage: python3 tools/node115_lu_central_flush.py
(exit 0 = all pass)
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



REPO = Path(os.path.abspath(__file__)).parents[1]
ROOT = REPO
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
BINARY = BIN
NODE = BIN
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-central-flush"

EXPECT_SIZE = 105896032
TARGET_SIZE = EXPECT_SIZE
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA = EXPECT_SHA
SMALL = 0x63EAD50
LARGE = 0x63EB870
PUSH_SMALL = 0x63612B0
PUSH_LARGE = 0x63BD640
BIN_SIZE = EXPECT_SIZE
BIN_SHA256 = EXPECT_SHA
# name -> (FDE start, FDE end, main ret site), as recorded.
FDES = {
    "small_flush": (0x63EAD50, 0x63EB79F, 0x63EB586),
    "large_flush": (0x63EB870, 0x63EC1D8, 0x63EC0AE),
    "push_small": (0x63612B0, 0x636131A, 0x6361303),
    "push_large": (0x63BD640, 0x63BD6BA, 0x63BD6A4),
}
RET_SITES = (0x63EB586, 0x63EC0AE, 0x6361303, 0x63BD6A4)
# Calls inside the exhibits (trylock, central push, memmove).
INTERNAL_CALLS = {0x63EAF51: 0x63F17B0, 0x63BD682: 0x63C0340,
                  0x63EC055: 0x63F0A70}
# Jump sites inside the exhibits and their recorded targets.
EXHIBIT_JUMPS = {0x63EAF5C: 0x63EB298, 0x63EAF71: 0x63EAF7E,
                 0x63EB9EE: 0x63EB865, 0x63EBA04: 0x63EBEA8,
                 0x63EBA1C: 0x63EBA4C}
# The twelve prior packets' claimed FDE/excerpt ranges; the
# exhibits must not overlap them (original PRIOR_RANGES).
NEIGHBOURS = {
    "prior_0": (0x4fac710, 0x4fac7e0),
    "prior_1": (0x4fb52e0, 0x4fb5440),
    "prior_2": (0x4da86a0, 0x4da8860),
    "prior_3": (0x4da6c80, 0x4da6d70),
    "prior_4": (0x2ac0f60, 0x2ac0fb0),
    "prior_5": (0x2ace08b, 0x2ace0ec),
    "prior_6": (0x2aceb52, 0x2aceba0),
    "prior_7": (0x5a8e3c0, 0x5a8e493),
    "prior_8": (0x5a8c9f0, 0x5a8ca2c),
    "prior_9": (0x5a8c110, 0x5a8c14c),
    "prior_10": (0x635de30, 0x635dec6),
    "prior_11": (0x635c6d0, 0x635de25),
}
PRIOR_RANGES = list(NEIGHBOURS.values())

# name, start VA, end VA, strict mnemonic lines (original order)
EXCERPTS = [
    ("small_lock", 0x63eaef0, 0x63eaf7e, 33),
    ("large_gate", 0x63eb9d0, 0x63eba48, 25),
    ("push_large", 0x63bd640, 0x63bd687, 16),
    ("large_tail", 0x63ec019, 0x63ec068, 18),
]
EXHIBITS = {name: (start, stop, stop - start, strict)
            for name, start, stop, strict in EXCERPTS}

# address, expected bytes (hex), label: FDE entries, main rets,
# lock/counter/push key sites and census-site calls (original).
KEY_BYTES = [
    (0x63ead50, 'f30f1efa', 'small endbr64'),
    (0x63eb870, 'f30f1efa', 'large endbr64'),
    (0x63612b0, 'f30f1efa', 'push-small endbr64'),
    (0x63bd640, 'f30f1efa', 'push-large endbr64'),
    (0x63eb586, 'c3', 'small main ret'),
    (0x63ec0ae, 'c3', 'large main ret'),
    (0x6361303, 'c3', 'push-small ret'),
    (0x63bd6a4, 'c3', 'push-large ret'),
    (0x63eaef3, '488d1dc6e71100', 'small seg-table lea'),
    (0x63eaf1c, '4c8d255d681200', 'small class-table lea'),
    (0x63eaf48, '498d7c2440', 'small mutex arg C+0x40'),
    (0x63eaf51, 'e85a680000', 'small trylock call'),
    (0x63eaf62, '498344243801', 'small C+0x38'),
    (0x63eaf73, '498344242801', 'small C+0x28'),
    (0x63eaf79, '4d894c2430', 'small C+0x30'),
    (0x63eb238, '4d015c2478', 'small C+0x78'),
    (0x63eb23d, '4d299c2488000000', 'small C+0x88'),
    (0x63eb245, '41c644246800', 'small flag clear'),
    (0x63eb24f, 'e81c590000', 'small unlock call'),
    (0x63eb538, 'e833550000', 'small memmove call'),
    (0x63eb9f4, '488d35a1dc1100', 'large threshold lea'),
    (0x63eb9fd, '41398050340100', 'large seg+0x13450 cmp'),
    (0x63eba30, 'f0480111', 'large lock add'),
    (0x63eba3b, 'f049830101', 'large lock addq'),
    (0x63eba40, '49c7430800000000', 'large slot zero'),
    (0x63ebea8, '498db868290000', 'large mutex arg seg+0x2968'),
    (0x63ebeba, 'e8f1580000', 'large trylock call'),
    (0x63ebecb, '4983806029000001', 'large C+0x38'),
    (0x63ebee0, '4983805029000001', 'large C+0x28'),
    (0x63ebee8, '4d89a058290000', 'large C+0x30'),
    (0x63ec0bc, '41c6809029000001', 'large flag set'),
    (0x63ebc6a, 'e8014f0000', 'large unlock call'),
    (0x63ec055, 'e8164a0000', 'large memmove call'),
    (0x63612b8, '4881c698290000', 'push-small seg+0x2998'),
    (0x63612e1, 'e85af00500', 'push-small inner call'),
    (0x636130e, 'e8fdf2ffff', 'push-small fallback call'),
    (0x63bd650, '488d0d69c01400', 'push-large seg-table lea'),
    (0x63bd67b, '488db598290000', 'push-large seg+0x2998'),
    (0x63bd682, 'e8b92c0000', 'push-large inner call'),
    (0x63bd6ae, 'e85d2ffaff', 'push-large fallback call'),
    (0x6363435, 'e836840800', 'seg-drain large call'),
    (0x635d3c0, 'e88bd90800', 'small second slow-FDE call'),
    (0x635c111, 'e85af70800', 'large slow-FDE call'),
    (0x635ce27, 'e824df0800', 'small slow-FDE call'),
    (0x635c97e, 'e8edee0800', 'large slow-FDE call'),
    (0x63ebd6c, 'e8cf18fdff', 'push-large flush call'),
]

# (site, opcode, expected target, label) rel32 call sites
# among the key bytes.
KEY_CALLS = [
    (0x63eaf51, 0xe8, 0x63f17b0, 'small trylock call'),
    (0x63eb24f, 0xe8, 0x63f0b70, 'small unlock call'),
    (0x63eb538, 0xe8, 0x63f0a70, 'small memmove call'),
    (0x63ebeba, 0xe8, 0x63f17b0, 'large trylock call'),
    (0x63ebc6a, 0xe8, 0x63f0b70, 'large unlock call'),
    (0x63ec055, 0xe8, 0x63f0a70, 'large memmove call'),
    (0x63612e1, 0xe8, 0x63c0340, 'push-small inner call'),
    (0x636130e, 0xe8, 0x6360610, 'push-small fallback call'),
    (0x63bd682, 0xe8, 0x63c0340, 'push-large inner call'),
    (0x63bd6ae, 0xe8, 0x6360610, 'push-large fallback call'),
    (0x6363435, 0xe8, 0x63eb870, 'seg-drain large call'),
    (0x635d3c0, 0xe8, 0x63ead50, 'small second slow-FDE call'),
    (0x635c111, 0xe8, 0x63eb870, 'large slow-FDE call'),
    (0x635ce27, 0xe8, 0x63ead50, 'small slow-FDE call'),
    (0x635c97e, 0xe8, 0x63eb870, 'large slow-FDE call'),
    (0x63ebd6c, 0xe8, 0x63bd640, 'push-large flush call'),
]

# target VA -> (expected E8 sites, expected E9 sites)
CENSUS = {
    0x63ead50: ([104142117, 104142233, 104145163, 104145307, 104182694, 104189479, 104190912, 104226785, 104586613, 104773691, 104777283, 104778071], []),
    0x63eb870: ([104141325, 104145400, 104146678, 104147940, 104186129, 104188286, 104188973, 104215605, 104228702, 104587575, 104776503, 104776871, 104777320, 104778464], []),
    0x63612b0: ([104769523, 104769565, 104769607, 104769669, 104769706, 104769742, 104769778, 104772593, 104772636, 104772678, 104772722, 104772755, 104772788, 104772821], []),
    0x63bd640: ([104768822, 104768873, 104768922, 104768970, 104769024, 104769074, 104769117, 104774847, 104774900, 104774956, 104775020, 104775060, 104775096, 104775135], []),
}
CENSUS_E9 = []
CENSUS_LEA = []

MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "small_lock.hex", "small_lock.objdump.txt",
    "large_gate.hex", "large_gate.objdump.txt",
    "push_large.hex", "push_large.objdump.txt",
    "large_tail.hex", "large_tail.objdump.txt",
    "../../../tools/node115_lu_central_flush.py",
    "../../../tests/test_node115_lu_central_flush.py",
    "../../../tests/test_node115_lu_central_flush_identity.py",
]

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
# iterable into bytes(value).  Spellings the packet and the
# packet actually uses are preserved: bytearray image data in the
# checked ELF readers, objdump continuation byte lines and headers,
# and the fourteen recorded MANIFEST entries.

_U64 = (1 << 64) - 1
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(\S(?:.*\S)?))?\Z")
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
        # census rela_dyn_entries, 104.0 is not an exhibit byte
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
    r"([a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(.*))?$")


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



def _validate_tables():
    _path(REPO, "repo path")
    _path(BIN, "binary path")
    _path(PACKET, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECT_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(EXPECT_SIZE, "expected binary size", 1, _U64)
    if (SMALL, LARGE, PUSH_SMALL, PUSH_LARGE) != \
            (0x63EAD50, 0x63EB870, 0x63612B0, 0x63BD640):
        raise ValueError("target table is not exact")
    if FDES != {"small_flush": (0x63EAD50, 0x63EB79F, 0x63EB586),
                "large_flush": (0x63EB870, 0x63EC1D8, 0x63EC0AE),
                "push_small": (0x63612B0, 0x636131A, 0x6361303),
                "push_large": (0x63BD640, 0x63BD6BA, 0x63BD6A4)}:
        raise ValueError("FDES table is not exact")
    for _name, (start, stop, ret) in FDES.items():
        _range_pair(start, stop, "FDE range")
        _va(ret, "ret site")
        if not start <= ret < stop:
            raise ValueError("ret site is outside its FDE")
    if RET_SITES != (0x63EB586, 0x63EC0AE, 0x6361303, 0x63BD6A4):
        raise ValueError("RET_SITES table is not exact")
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 4 or any(
            type(row) is not tuple or len(row) != 4
            for row in EXCERPTS)):
        raise ValueError("EXCERPTS table is not exact")
    names = []
    for name, start, stop, strict in EXCERPTS:
        _label(name, "excerpt name")
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name) \
                or name in names:
            raise ValueError("EXCERPTS table is not exact")
        names.append(name)
        _range_pair(start, stop, "excerpt range")
        _int(strict, "excerpt strict count", 1, stop - start)
        if not any(lo <= start and stop <= hi
                   for lo, hi, _ret in FDES.values()):
            raise ValueError("exhibit is outside every FDE")
    if names != ["small_lock", "large_gate", "push_large",
                 "large_tail"]:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop - start for _n, start, stop, _s in EXCERPTS) != 412:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n, _a, _b, strict in EXCERPTS) != 92:
        raise ValueError("EXCERPTS strict total is not exact")
    if {name: (start, stop) for name, start, stop, _s in EXCERPTS} != {
            "small_lock": (0x63EAEF0, 0x63EAF7E),
            "large_gate": (0x63EB9D0, 0x63EBA48),
            "push_large": (0x63BD640, 0x63BD687),
            "large_tail": (0x63EC019, 0x63EC068)}:
        raise ValueError("EXCERPTS ranges are not the claimed exhibits")
    spans = sorted((start, stop) for _n, start, stop, _s in EXCERPTS)
    for (a0, a1), (b0, _b1) in zip(spans, spans[1:]):
        if a1 > b0:
            raise ValueError("exhibits overlap")
    if EXHIBITS != {name: (start, stop, stop - start, strict)
                    for name, start, stop, strict in EXCERPTS}:
        raise ValueError("EXHIBITS table is not exact")
    if (type(KEY_BYTES) is not list
            or len(KEY_BYTES) != 46 or any(
            type(row) is not tuple or len(row) != 3
            for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx, label in KEY_BYTES:
        _va(va, "key byte address")
        _label(label, "key byte label")
        if (type(hx) is not str or not hx or len(hx) % 2
                or not re.fullmatch(r"[0-9a-f]+", hx)):
            raise ValueError("KEY_BYTES table is not exact")
    if len({va for va, _hx, _l in KEY_BYTES}) != len(KEY_BYTES):
        raise ValueError("KEY_BYTES table is not exact")
    for entry in (SMALL, LARGE, PUSH_SMALL, PUSH_LARGE):
        if not any(va == entry and hx == "f30f1efa"
                   for va, hx, _l in KEY_BYTES):
            raise ValueError("KEY_BYTES entry is not exact")
    for site in RET_SITES:
        if not any(va == site and hx == "c3"
                   for va, hx, _l in KEY_BYTES):
            raise ValueError("KEY_BYTES ret site is not exact")
    if KEY_BYTES != [(104770896, 'f30f1efa', 'small endbr64'), (104773744, 'f30f1efa', 'large endbr64'), (104207024, 'f30f1efa', 'push-small endbr64'), (104584768, 'f30f1efa', 'push-large endbr64'), (104772998, 'c3', 'small main ret'), (104775854, 'c3', 'large main ret'), (104207107, 'c3', 'push-small ret'), (104584868, 'c3', 'push-large ret'), (104771315, '488d1dc6e71100', 'small seg-table lea'), (104771356, '4c8d255d681200', 'small class-table lea'), (104771400, '498d7c2440', 'small mutex arg C+0x40'), (104771409, 'e85a680000', 'small trylock call'), (104771426, '498344243801', 'small C+0x38'), (104771443, '498344242801', 'small C+0x28'), (104771449, '4d894c2430', 'small C+0x30'), (104772152, '4d015c2478', 'small C+0x78'), (104772157, '4d299c2488000000', 'small C+0x88'), (104772165, '41c644246800', 'small flag clear'), (104772175, 'e81c590000', 'small unlock call'), (104772920, 'e833550000', 'small memmove call'), (104774132, '488d35a1dc1100', 'large threshold lea'), (104774141, '41398050340100', 'large seg+0x13450 cmp'), (104774192, 'f0480111', 'large lock add'), (104774203, 'f049830101', 'large lock addq'), (104774208, '49c7430800000000', 'large slot zero'), (104775336, '498db868290000', 'large mutex arg seg+0x2968'), (104775354, 'e8f1580000', 'large trylock call'), (104775371, '4983806029000001', 'large C+0x38'), (104775392, '4983805029000001', 'large C+0x28'), (104775400, '4d89a058290000', 'large C+0x30'), (104775868, '41c6809029000001', 'large flag set'), (104774762, 'e8014f0000', 'large unlock call'), (104775765, 'e8164a0000', 'large memmove call'), (104207032, '4881c698290000', 'push-small seg+0x2998'), (104207073, 'e85af00500', 'push-small inner call'), (104207118, 'e8fdf2ffff', 'push-small fallback call'), (104584784, '488d0d69c01400', 'push-large seg-table lea'), (104584827, '488db598290000', 'push-large seg+0x2998'), (104584834, 'e8b92c0000', 'push-large inner call'), (104584878, 'e85d2ffaff', 'push-large fallback call'), (104215605, 'e836840800', 'seg-drain large call'), (104190912, 'e88bd90800', 'small second slow-FDE call'), (104186129, 'e85af70800', 'large slow-FDE call'), (104189479, 'e824df0800', 'small slow-FDE call'), (104188286, 'e8edee0800', 'large slow-FDE call'), (104775020, 'e8cf18fdff', 'push-large flush call')]:
        raise ValueError("KEY_BYTES table is not exact")
    if type(CENSUS) is not dict or len(CENSUS) != 4:
        raise ValueError("CENSUS table is not exact")
    for target, pair in CENSUS.items():
        _va(target, "census target")
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("CENSUS table is not exact")
        for sites in pair:
            if type(sites) is not list or any(
                    type(site) is not int for site in sites):
                raise ValueError("CENSUS table is not exact")
            for site in sites:
                _va(site, "census site")
            if sites != sorted(set(sites)):
                raise ValueError("CENSUS sites are not sorted/unique")
    if CENSUS != {104770896: ([104142117, 104142233, 104145163, 104145307, 104182694, 104189479, 104190912, 104226785, 104586613, 104773691, 104777283, 104778071], []), 104773744: ([104141325, 104145400, 104146678, 104147940, 104186129, 104188286, 104188973, 104215605, 104228702, 104587575, 104776503, 104776871, 104777320, 104778464], []), 104207024: ([104769523, 104769565, 104769607, 104769669, 104769706, 104769742, 104769778, 104772593, 104772636, 104772678, 104772722, 104772755, 104772788, 104772821], []), 104584768: ([104768822, 104768873, 104768922, 104768970, 104769024, 104769074, 104769117, 104774847, 104774900, 104774956, 104775020, 104775060, 104775096, 104775135], [])} or CENSUS_E9 != [] or CENSUS_LEA != []:
        raise ValueError("CENSUS table is not exact")
    if (type(KEY_CALLS) is not list
            or len(KEY_CALLS) != 16 or any(
            type(row) is not tuple or len(row) != 4
            for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target")
        _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
    if KEY_CALLS != [(104771409, 232, 104798128, 'small trylock call'), (104772175, 232, 104794992, 'small unlock call'), (104772920, 232, 104794736, 'small memmove call'), (104775354, 232, 104798128, 'large trylock call'), (104774762, 232, 104794992, 'large unlock call'), (104775765, 232, 104794736, 'large memmove call'), (104207073, 232, 104596288, 'push-small inner call'), (104207118, 232, 104203792, 'push-small fallback call'), (104584834, 232, 104596288, 'push-large inner call'), (104584878, 232, 104203792, 'push-large fallback call'), (104215605, 232, 104773744, 'seg-drain large call'), (104190912, 232, 104770896, 'small second slow-FDE call'), (104186129, 232, 104773744, 'large slow-FDE call'), (104189479, 232, 104770896, 'small slow-FDE call'), (104188286, 232, 104773744, 'large slow-FDE call'), (104775020, 232, 104584768, 'push-large flush call')]:
        raise ValueError("KEY_CALLS table is not exact")
    if INTERNAL_CALLS != {0x63EAF51: 0x63F17B0,
                          0x63BD682: 0x63C0340,
                          0x63EC055: 0x63F0A70} \
            or EXHIBIT_JUMPS != {0x63EAF5C: 0x63EB298,
                                0x63EAF71: 0x63EAF7E,
                                0x63EB9EE: 0x63EB865,
                                0x63EBA04: 0x63EBEA8,
                                0x63EBA1C: 0x63EBA4C}:
        raise ValueError("exhibit shape table is not exact")
    if type(NEIGHBOURS) is not dict or len(NEIGHBOURS) != 12:
        raise ValueError("NEIGHBOURS table is not exact")
    for label, span in NEIGHBOURS.items():
        _label(label, "neighbour label")
        if type(span) is not tuple or len(span) != 2:
            raise ValueError("NEIGHBOURS table is not exact")
        _range_pair(span[0], span[1], "neighbour range")
    if sorted(NEIGHBOURS.values()) != sorted([(83543824, 83544032), (83579616, 83579968), (81430176, 81430624), (81423488, 81423728), (44830560, 44830640), (44884107, 44884204), (44886866, 44886944), (94954432, 94954643), (94947824, 94947884), (94945552, 94945612), (104193584, 104193734), (104187600, 104193573)]):
        raise ValueError("NEIGHBOURS table is not exact")
    if PRIOR_RANGES != list(NEIGHBOURS.values()):
        raise ValueError("PRIOR_RANGES table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 14
            or len(set(MANIFEST_NAMES)) != 14 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")












def _require(cond, msg):
    """One verdict identity: exact bool condition, exact str message."""
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "verdict requires exact bool condition and str message")
    if not cond:
        fail(msg)




failures = []
FAILURES = failures
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")


def check(cond, msg):
    # A truthy non-bool (1, "false") recorded a pass and a
    # non-str message was printed/recorded unchecked, so the
    # verdict record itself was malformed.
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "check requires exact bool condition and str message")
    if cond:
        print("ok:", msg)
    else:
        print("FAIL:", msg)
        failures.append(msg)
    return cond


def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    print("FAIL:", msg)
    sys.exit(1)


def _sections(data):
    """ELF sections plus the header identity the mapping relies on."""
    data = _data(data, "ELF image")
    sections = _elf_sections(data)
    machine, version = struct.unpack_from("<HI", data, 18)
    if machine != 62 or version != 1:
        raise ValueError("ELF image is not x86-64 v1")
    for needed in (".text", ".eh_frame", ".rela.dyn"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    # The old census hard-coded TEXT_VA/TEXT_OFF/TEXT_SIZE and the
    # old section walk never checked the va - 0x1000 mapping its
    # exhibits assume, nor that .text is non-empty/forward.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


def parse_sections(data):
    """{name: (addr, offset, size)} for .text and .rela.dyn, with
    the whole section table validated first: the old walk in
    parse_rela_relative sliced it unchecked, so a truncated
    header, duplicate section names overwriting each other, or a
    name decoded past the string table were never refused."""
    sections = _sections(data)
    return {name: sections[name][:3]
            for name in (".text", ".rela.dyn")}


def _va_offset(data, va, n):
    """File offset of an exact VA range inside .text."""
    _va(va, "virtual address")
    _int(n, "byte count", 1, _U64)
    sections = _sections(data)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    if va < text_addr or va + n > text_addr + text_size:
        raise ValueError("virtual address range is outside .text: "
                         "%#x+%d" % (va, n))
    return text_off + (va - text_addr)


def _read_va_from(data, va, n):
    data = _data(data, "ELF image")
    off = _va_offset(data, va, n)
    raw = data[off:off + n]
    if len(raw) != n:
        raise ValueError("read_va range out of bounds")
    return raw


def read_va(va, n):
    # Slicing with unchecked va/n let a bool or float alias, a
    # negative offset wrap to the file tail, and a short read past
    # EOF return truncated bytes silently.  The binary was also
    # opened by path, following any symlink.
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read_va requires exact int va and positive int n")
    _va(va, "virtual address")
    return _read_va_from(_read_file(BIN, "binary"), va, n)






def parse_rela_relative(data):
    """{r_offset: r_addend} for R_X86_64_RELATIVE entries, exact:
    the old walk sliced the section table unchecked, decoded names
    past the string table, let a duplicate r_offset silently
    overwrite an earlier entry, and never checked the entry size
    or a trailing partial entry."""
    data = _data(data, "ELF image")
    out = {}
    for offset, info, addend in _rela_entries(data):
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            if offset in out:
                raise ValueError(
                    "duplicate RELATIVE r_offset: %#x" % offset)
            out[offset] = addend
    return out









def off(va):
    # va below 0x1000 gave a negative offset (tail slice) and
    # bool va aliased 1: wrong bytes, no error.
    if type(va) is not int:
        raise TypeError('off requires exact int va')
    if va < 0x1000:
        raise ValueError('off va below 0x1000')
    return va - 0x1000


def text_bytes(data, va, n):
    # .text file offset = VA - 0x1000; va below 0x1000 sliced
    # from the tail, n<=0 returned empty/long bytes, bool va/n
    # aliased 1 (merged exact shape, kept standalone).
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("text_bytes requires exact int va and positive int n")
    off = va - 0x1000
    if off < 0 or off + n > len(data):
        raise ValueError("text_bytes range out of bounds")
    return data[off:off + n]


def sections(data):
    """{name: (sh_type, offset, size)} through the exact reader:
    the old walk sliced the section table unchecked, decoded
    names past the string table, and let duplicate section
    names silently overwrite each other.  Exact bytes only:
    a bytearray (mutable mid-parse) or bytes subclass is
    refused, as in the open smaller slice for this entry
    point."""
    if type(data) is not bytes:
        raise ValueError("sections requires exact bytes data")
    data = _data(data, "ELF image")
    out = {}
    for name, (addr, off, size, _entsize) in _sections(data).items():
        out[name] = (4 if name == ".rela.dyn" else 1, off, size)
    return out


def elf_sections(data):
    """{name: (addr, offset, size)} for every section, exact: the
    old walk sliced the section table unchecked, decoded names
    past the string table, and let duplicate section names
    silently overwrite each other."""
    if type(data) is not bytes:
        raise ValueError("elf_sections requires exact bytes data")
    return {name: sec[:3]
            for name, sec in _sections(data).items()}


def read_node():
    """Binary bytes through the exact reader (no symlinks)."""
    return _read_file(BIN, "binary")


def read_at(data, va, n):
    """Bytes at VA in an exact image, exact: bool/float va/n,
    n <= 0, out-of-bounds ranges and a non-bytes image (str/list
    slicing into a plausible-looking result) are refused."""
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read_at requires exact int va and positive int n")
    data = _data(data, "ELF image")
    off = va - 0x1000
    if off < 0 or off + n > len(data):
        raise ValueError("read_at range out of bounds")
    return data[off:off + n]


def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: contiguous lowercase hex, one trailing
    newline, no extra token.  The old reader strip()ed the file
    and bytes.fromhex accepted upper case and embedded spaces, so
    re-wrapped or re-spelled exhibits aliased the recorded
    bytes."""
    text = _decode_text(raw, what)
    if not re.fullmatch(r"[0-9a-f]+\n", text) or len(text) % 2 == 0:
        raise ValueError("%s is not exact lowercase hex" % what)
    return bytes.fromhex(text[:-1])


def _excerpt(name):
    _label(name, "excerpt name")
    for row in EXCERPTS:
        if row[0] == name:
            return row
    raise ValueError("unknown excerpt: %r" % (name,))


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


def _objdump_exhibit(name):
    _name, start, stop, strict_count = _excerpt(name)
    lines = _decode_text(
        _read_file(PACKET / (name + ".objdump.txt"), "objdump exhibit"),
        "objdump exhibit").splitlines()
    claimed = _hex_bytes(
        _read_file(PACKET / (name + ".hex"), "hex exhibit"),
        name + ".hex")
    strict = _exhibit_tuples(lines, start, stop, claimed)
    _require(len(strict) == strict_count,
             "%s: strict %d != %d" % (name, len(strict), strict_count))
    return lines, strict


def objdump_lines(start, stop):
    # Only the four claimed exhibits have an objdump identity; a
    # coerced, reversed or unclaimed range is refused.  Exhibits
    # return their stored lines (the old reader counted them with
    # a loose STRICT_RE, with no tiling against the exhibit range
    # or its hex bytes); the exhibits are excerpts of the four
    # FDEs, so no whole-FDE disassembly identity is claimed.
    if type(start) is not int or type(stop) is not int:
        raise TypeError("objdump_lines requires exact int start/stop")
    _range_pair(start, stop, "objdump range")
    for name, lo, hi, _strict in EXCERPTS:
        if (lo, hi) == (start, stop):
            lines, strict = _objdump_exhibit(name)
            return lines, len(strict)
    raise ValueError("objdump range is not a claimed exhibit: "
                     "%#x..%#x" % (start, stop))


def strict_count(objdump_path):
    """Strict mnemonic lines in one exhibit: every
    line must be an exact instruction/continuation tiling its
    neighbours and the path is read without following symlinks:
    the old STRICT_RE counter counted any line matching its loose
    pattern and silently ignored the rest, with no tiling against
    the excerpt range or its hex bytes."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    lines = text.splitlines()
    if not lines:
        raise ValueError("objdump exhibit is empty")
    # Tile against the exhibit's own first/last addresses using the
    # merged tuples; claimed-range tiling is _objdump_exhibit's job.
    first = None
    for line in lines:
        first = parse_line(line)
        if first is not None:
            break
        if not _is_header(line):
            break
    if first is None:
        raise ValueError("objdump exhibit has no instruction")
    start = int(first[0], 16)
    # Recover the end from the last instruction/continuation line.
    end = None
    for line in lines:
        cont = _CONT_RE.match(line)
        if cont:
            end = int(cont.group(1), 16) + len(
                _strip_strict(line.split("\t")[1]).split(" "))
            continue
        parsed = parse_line(line)
        if parsed is None:
            if _is_header(line) and end is None:
                continue
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        end = int(parsed[0], 16) + len(parsed[1].split(" "))
    # The claimed hex exhibit is not known from the path alone, so
    # tile the tuples against a zero claim of the right length by
    # checking addresses/lengths through _strict_tuples instead.
    tuples = _strict_tuples(lines)
    if end is None or end <= start:
        raise ValueError("objdump exhibit range is not exact")
    return len(tuples)


def check_binary():
    _validate_tables()
    data = _read_file(BIN, "binary")
    _sections(data)
    sha = hashlib.sha256(data).hexdigest()
    _require(sha == EXPECT_SHA,
             "binary sha %s != %s" % (sha, EXPECT_SHA))
    _require(len(data) == EXPECT_SIZE,
             "binary size %d != %d" % (len(data), EXPECT_SIZE))
    print("binary sha ok (%d bytes)" % EXPECT_SIZE)
    return data


def check_excerpts(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    total_bytes = 0
    total_strict = 0
    for name, start, stop, strict in EXCERPTS:
        raw = _read_va_from(data, start, stop - start)
        claimed = _hex_bytes(
            _read_file(PACKET / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(raw == claimed,
                 "%s: binary bytes != %s.hex" % (name, name))
        lines, got_strict = objdump_lines(start, stop)
        stored = _decode_text(
            _read_file(PACKET / (name + ".objdump.txt"),
                       "objdump exhibit"),
            "objdump exhibit").splitlines()
        _require(lines == stored,
                 "%s: objdump lines != %s.objdump.txt" % (name, name))
        _require(got_strict == strict,
                 "%s: strict %d != %d" % (name, got_strict, strict))
        _require(strict_count(PACKET / (name + ".objdump.txt"))
                 == strict, "%s: strict_count mismatch" % name)
        total_bytes += stop - start
        total_strict += strict
    print("exhibits ok: %d excerpts, %d bytes, %d strict"
          % (len(EXCERPTS), total_bytes, total_strict))
    return total_bytes, total_strict


def check_key_bytes(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    for va, hx, _label in KEY_BYTES:
        want = bytes.fromhex(hx)
        got = _read_va_from(data, va, len(want))
        _require(got == want,
                 "key bytes at %#x: %s != %s" % (va, got.hex(), hx))
    for site, opcode, target, label in KEY_CALLS:
        b = _read_va_from(data, site, 5)
        _require(b[0] == opcode,
                 "%s at %#x: opcode %#x != %#x"
                 % (label, site, b[0], opcode))
        got = site + 5 + struct.unpack("<i", b[1:5])[0]
        _require(got == target,
                 "%s at %#x: target %#x != %#x"
                 % (label, site, got, target))
    print("key bytes ok: %d key sites, %d rel32 sites"
          % (len(KEY_BYTES), len(KEY_CALLS)))


def scan_targets(text, text_addr, op, target):
    """Whole-.text rel32 census for one target, with the
    image/opcode/target identities exact and a candidate opcode
    in the last four bytes treated as truncated input, not a
    struct.error or a silently wrapped slice."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    if type(op) is not int or (op != 0xE8 and op != 0xE9):
        raise ValueError("census opcode must be exact 0xe8/0xe9: %r"
                         % (op,))
    hits = []
    i = text.find(bytes([op]))
    while i != -1:
        if i + 5 <= len(text):
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            if text_addr + i + 5 + rel == target:
                hits.append(text_addr + i)
        i = text.find(bytes([op]), i + 1)
    return hits


def _scan_lea(text, text_addr, target):
    """RIP-relative LEA forms naming target: any REX
    0x40..0x4f, 8d, modrm with mod=00 r/m=101, exact 7-byte
    instruction identity.  The any-REX form is the original
    verifier's census semantics, preserved exactly; the scan
    runs over .text as the original did, with exact
    identities."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    lea = []
    for rex in range(0x40, 0x50):
        for modrm in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
            pat = bytes([rex, 0x8D, modrm])
            i = text.find(pat)
            while i != -1:
                if i + 7 <= len(text):
                    disp = struct.unpack("<i", text[i + 3:i + 7])[0]
                    if text_addr + i + 7 + disp == target:
                        lea.append(text_addr + i)
                i = text.find(pat, i + 1)
    return sorted(lea)






def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn.  The old
    check regex-parsed readelf output and silently skipped lines
    whose addend field did not parse, never checking the entry
    size or a trailing partial entry."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]


def _site_list(values, what):
    if type(values) is not list:
        raise ValueError("%s is not exact" % what)
    out = []
    for site in values:
        if (type(site) is not str
                or not re.fullmatch(r"0x[1-9a-f][0-9a-f]*", site)):
            raise ValueError("%s site spelling is not exact: %r"
                             % (what, site))
        out.append(int(site, 16))
    if out != sorted(set(out)):
        raise ValueError("%s is not sorted/unique" % what)
    return out


def _validate_records(rec):
    """The records identity every check below relies on: exact key
    sets (keys validated as exact text before any sorting, so a
    mixed-key mapping raises ValueError, never a bare TypeError
    from comparing int with str) and exact counts and spellings.
    The old verifier never read records.json at all, so a
    re-spelled census/excerpt record aliased the packet it
    claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['arguments', 'base_commit', 'binary', 'census', 'central_structure', 'coordinate_system', 'corrections_to_earlier_packets', 'excerpts', 'fdes', 'inviting_prior', 'locking', 'next_question', 'open_items', 'push_helpers', 'relocations_relative', 'unresolved'], 'records.json')
    _exact_keys(rec['arguments'], ['call_sites', 'entry_count', 'shape'], "records.json['arguments']")
    _exact_keys(rec['arguments']['call_sites'], ['large_seg_drain', 'large_slow_1', 'large_slow_2', 'large_slow_3', 'small_slow_1', 'small_slow_2'], "records.json['arguments']['call_sites']")
    _exact_keys(rec['arguments']['call_sites']['large_seg_drain'], ['args', 'site'], "records.json['arguments']['call_sites']['large_seg_drain']")
    if rec['arguments']['call_sites']['large_seg_drain']['args'] != 'rdi=seg-drain arg1, rsi=seg-drain arg3, rdx=arg3+0x368, rcx=0x24, r8d=u16 table sar 1':
        raise ValueError("records.json['arguments']['call_sites']['large_seg_drain']['args'] is not exact")
    if rec['arguments']['call_sites']['large_seg_drain']['site'] != '0x6363435':
        raise ValueError("records.json['arguments']['call_sites']['large_seg_drain']['site'] is not exact")
    _exact_keys(rec['arguments']['call_sites']['large_slow_1'], ['args', 'site'], "records.json['arguments']['call_sites']['large_slow_1']")
    if rec['arguments']['call_sites']['large_slow_1']['args'] != 'rdi=rbx, rsi=r15, rdx=slot+8, rcx=class r14d, r8d=u16 table sar *(0x64ffdc8)':
        raise ValueError("records.json['arguments']['call_sites']['large_slow_1']['args'] is not exact")
    if rec['arguments']['call_sites']['large_slow_1']['site'] != '0x635c97e':
        raise ValueError("records.json['arguments']['call_sites']['large_slow_1']['site'] is not exact")
    _exact_keys(rec['arguments']['call_sites']['large_slow_2'], ['args', 'site'], "records.json['arguments']['call_sites']['large_slow_2']")
    if rec['arguments']['call_sites']['large_slow_2']['args'] != 'rdi=rbx, rsi=r15, rdx=slot+8, rcx=class r13d, r8d=u16 table sar *(0x64ffdc8)':
        raise ValueError("records.json['arguments']['call_sites']['large_slow_2']['args'] is not exact")
    if rec['arguments']['call_sites']['large_slow_2']['site'] != '0x635cc2d':
        raise ValueError("records.json['arguments']['call_sites']['large_slow_2']['site'] is not exact")
    _exact_keys(rec['arguments']['call_sites']['large_slow_3'], ['args', 'site'], "records.json['arguments']['call_sites']['large_slow_3']")
    if rec['arguments']['call_sites']['large_slow_3']['args'] != 'rdi=rbx, rsi=r15, rdx=slot+8, rcx=class':
        raise ValueError("records.json['arguments']['call_sites']['large_slow_3']['args'] is not exact")
    if rec['arguments']['call_sites']['large_slow_3']['site'] != '0x635c111':
        raise ValueError("records.json['arguments']['call_sites']['large_slow_3']['site'] is not exact")
    _exact_keys(rec['arguments']['call_sites']['small_slow_1'], ['args', 'site'], "records.json['arguments']['call_sites']['small_slow_1']")
    if rec['arguments']['call_sites']['small_slow_1']['args'] != 'rdi=rbx, rsi=r15, rdx=slot+8, rcx=class r14d, r8d=u16 table sar *(0x64ffdcc)':
        raise ValueError("records.json['arguments']['call_sites']['small_slow_1']['args'] is not exact")
    if rec['arguments']['call_sites']['small_slow_1']['site'] != '0x635ce27':
        raise ValueError("records.json['arguments']['call_sites']['small_slow_1']['site'] is not exact")
    _exact_keys(rec['arguments']['call_sites']['small_slow_2'], ['args', 'site'], "records.json['arguments']['call_sites']['small_slow_2']")
    if rec['arguments']['call_sites']['small_slow_2']['args'] != 'rdi=rbx, rsi=r15, rdx=slot+8, rcx=class r13d, r8d=u16 table sar *(0x64ffdcc)':
        raise ValueError("records.json['arguments']['call_sites']['small_slow_2']['args'] is not exact")
    if rec['arguments']['call_sites']['small_slow_2']['site'] != '0x635d3c0':
        raise ValueError("records.json['arguments']['call_sites']['small_slow_2']['site'] is not exact")
    if rec['arguments']['entry_count'] != '(total u16 >> 3) - r8d':
        raise ValueError("records.json['arguments']['entry_count'] is not exact")
    if rec['arguments']['shape'] != '(rdi, rsi, rdx, rcx, r8d) = (thread object, class-list base TLS+0x358, slot head-field address slot+8, class, count)':
        raise ValueError("records.json['arguments']['shape'] is not exact")
    if rec['base_commit'] != '8fd8db680ec4bfef40996e5616bce3d5156d0b86':
        raise ValueError("records.json['base_commit'] is not exact")
    _exact_keys(rec['binary'], ['path', 'sha256', 'size'], "records.json['binary']")
    if rec['binary']['path'] != 'artifacts/node/115/hl-node':
        raise ValueError("records.json['binary']['path'] is not exact")
    if rec['binary']['sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("records.json['binary']['sha256'] is not exact")
    if type(rec['binary']['size']) is not int or rec['binary']['size'] != 105896032:
        raise ValueError("records.json['binary']['size'] is not exact")
    _exact_keys(rec['census'], ['large_flush', 'push_large', 'push_small', 'small_flush'], "records.json['census']")
    _exact_keys(rec['census']['large_flush'], ['direct_e8', 'e9', 'got_slots', 'lea_sites'], "records.json['census']['large_flush']")
    if type(rec['census']['large_flush']['direct_e8']) is not list or len(rec['census']['large_flush']['direct_e8']) != 14:
        raise ValueError("records.json['census']['large_flush']['direct_e8'] is not exact")
    if rec['census']['large_flush']['direct_e8'][0] != '0x635120d':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][0] is not exact")
    if rec['census']['large_flush']['direct_e8'][1] != '0x63521f8':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][1] is not exact")
    if rec['census']['large_flush']['direct_e8'][2] != '0x63526f6':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][2] is not exact")
    if rec['census']['large_flush']['direct_e8'][3] != '0x6352be4':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][3] is not exact")
    if rec['census']['large_flush']['direct_e8'][4] != '0x635c111':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][4] is not exact")
    if rec['census']['large_flush']['direct_e8'][5] != '0x635c97e':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][5] is not exact")
    if rec['census']['large_flush']['direct_e8'][6] != '0x635cc2d':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][6] is not exact")
    if rec['census']['large_flush']['direct_e8'][7] != '0x6363435':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][7] is not exact")
    if rec['census']['large_flush']['direct_e8'][8] != '0x636675e':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][8] is not exact")
    if rec['census']['large_flush']['direct_e8'][9] != '0x63be137':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][9] is not exact")
    if rec['census']['large_flush']['direct_e8'][10] != '0x63ec337':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][10] is not exact")
    if rec['census']['large_flush']['direct_e8'][11] != '0x63ec4a7':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][11] is not exact")
    if rec['census']['large_flush']['direct_e8'][12] != '0x63ec668':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][12] is not exact")
    if rec['census']['large_flush']['direct_e8'][13] != '0x63ecae0':
        raise ValueError("records.json['census']['large_flush']['direct_e8'][13] is not exact")
    if type(rec['census']['large_flush']['e9']) is not list or len(rec['census']['large_flush']['e9']) != 0:
        raise ValueError("records.json['census']['large_flush']['e9'] is not exact")
    if type(rec['census']['large_flush']['got_slots']) is not list or len(rec['census']['large_flush']['got_slots']) != 0:
        raise ValueError("records.json['census']['large_flush']['got_slots'] is not exact")
    if type(rec['census']['large_flush']['lea_sites']) is not list or len(rec['census']['large_flush']['lea_sites']) != 0:
        raise ValueError("records.json['census']['large_flush']['lea_sites'] is not exact")
    _exact_keys(rec['census']['push_large'], ['direct_e8', 'e9', 'got_slots', 'lea_sites'], "records.json['census']['push_large']")
    if type(rec['census']['push_large']['direct_e8']) is not list or len(rec['census']['push_large']['direct_e8']) != 14:
        raise ValueError("records.json['census']['push_large']['direct_e8'] is not exact")
    if rec['census']['push_large']['direct_e8'][0] != '0x63ea536':
        raise ValueError("records.json['census']['push_large']['direct_e8'][0] is not exact")
    if rec['census']['push_large']['direct_e8'][1] != '0x63ea569':
        raise ValueError("records.json['census']['push_large']['direct_e8'][1] is not exact")
    if rec['census']['push_large']['direct_e8'][2] != '0x63ea59a':
        raise ValueError("records.json['census']['push_large']['direct_e8'][2] is not exact")
    if rec['census']['push_large']['direct_e8'][3] != '0x63ea5ca':
        raise ValueError("records.json['census']['push_large']['direct_e8'][3] is not exact")
    if rec['census']['push_large']['direct_e8'][4] != '0x63ea600':
        raise ValueError("records.json['census']['push_large']['direct_e8'][4] is not exact")
    if rec['census']['push_large']['direct_e8'][5] != '0x63ea632':
        raise ValueError("records.json['census']['push_large']['direct_e8'][5] is not exact")
    if rec['census']['push_large']['direct_e8'][6] != '0x63ea65d':
        raise ValueError("records.json['census']['push_large']['direct_e8'][6] is not exact")
    if rec['census']['push_large']['direct_e8'][7] != '0x63ebcbf':
        raise ValueError("records.json['census']['push_large']['direct_e8'][7] is not exact")
    if rec['census']['push_large']['direct_e8'][8] != '0x63ebcf4':
        raise ValueError("records.json['census']['push_large']['direct_e8'][8] is not exact")
    if rec['census']['push_large']['direct_e8'][9] != '0x63ebd2c':
        raise ValueError("records.json['census']['push_large']['direct_e8'][9] is not exact")
    if rec['census']['push_large']['direct_e8'][10] != '0x63ebd6c':
        raise ValueError("records.json['census']['push_large']['direct_e8'][10] is not exact")
    if rec['census']['push_large']['direct_e8'][11] != '0x63ebd94':
        raise ValueError("records.json['census']['push_large']['direct_e8'][11] is not exact")
    if rec['census']['push_large']['direct_e8'][12] != '0x63ebdb8':
        raise ValueError("records.json['census']['push_large']['direct_e8'][12] is not exact")
    if rec['census']['push_large']['direct_e8'][13] != '0x63ebddf':
        raise ValueError("records.json['census']['push_large']['direct_e8'][13] is not exact")
    if type(rec['census']['push_large']['e9']) is not list or len(rec['census']['push_large']['e9']) != 0:
        raise ValueError("records.json['census']['push_large']['e9'] is not exact")
    if type(rec['census']['push_large']['got_slots']) is not list or len(rec['census']['push_large']['got_slots']) != 0:
        raise ValueError("records.json['census']['push_large']['got_slots'] is not exact")
    if type(rec['census']['push_large']['lea_sites']) is not list or len(rec['census']['push_large']['lea_sites']) != 0:
        raise ValueError("records.json['census']['push_large']['lea_sites'] is not exact")
    _exact_keys(rec['census']['push_small'], ['direct_e8', 'e9', 'got_slots', 'lea_sites'], "records.json['census']['push_small']")
    if type(rec['census']['push_small']['direct_e8']) is not list or len(rec['census']['push_small']['direct_e8']) != 14:
        raise ValueError("records.json['census']['push_small']['direct_e8'] is not exact")
    if rec['census']['push_small']['direct_e8'][0] != '0x63ea7f3':
        raise ValueError("records.json['census']['push_small']['direct_e8'][0] is not exact")
    if rec['census']['push_small']['direct_e8'][1] != '0x63ea81d':
        raise ValueError("records.json['census']['push_small']['direct_e8'][1] is not exact")
    if rec['census']['push_small']['direct_e8'][2] != '0x63ea847':
        raise ValueError("records.json['census']['push_small']['direct_e8'][2] is not exact")
    if rec['census']['push_small']['direct_e8'][3] != '0x63ea885':
        raise ValueError("records.json['census']['push_small']['direct_e8'][3] is not exact")
    if rec['census']['push_small']['direct_e8'][4] != '0x63ea8aa':
        raise ValueError("records.json['census']['push_small']['direct_e8'][4] is not exact")
    if rec['census']['push_small']['direct_e8'][5] != '0x63ea8ce':
        raise ValueError("records.json['census']['push_small']['direct_e8'][5] is not exact")
    if rec['census']['push_small']['direct_e8'][6] != '0x63ea8f2':
        raise ValueError("records.json['census']['push_small']['direct_e8'][6] is not exact")
    if rec['census']['push_small']['direct_e8'][7] != '0x63eb3f1':
        raise ValueError("records.json['census']['push_small']['direct_e8'][7] is not exact")
    if rec['census']['push_small']['direct_e8'][8] != '0x63eb41c':
        raise ValueError("records.json['census']['push_small']['direct_e8'][8] is not exact")
    if rec['census']['push_small']['direct_e8'][9] != '0x63eb446':
        raise ValueError("records.json['census']['push_small']['direct_e8'][9] is not exact")
    if rec['census']['push_small']['direct_e8'][10] != '0x63eb472':
        raise ValueError("records.json['census']['push_small']['direct_e8'][10] is not exact")
    if rec['census']['push_small']['direct_e8'][11] != '0x63eb493':
        raise ValueError("records.json['census']['push_small']['direct_e8'][11] is not exact")
    if rec['census']['push_small']['direct_e8'][12] != '0x63eb4b4':
        raise ValueError("records.json['census']['push_small']['direct_e8'][12] is not exact")
    if rec['census']['push_small']['direct_e8'][13] != '0x63eb4d5':
        raise ValueError("records.json['census']['push_small']['direct_e8'][13] is not exact")
    if type(rec['census']['push_small']['e9']) is not list or len(rec['census']['push_small']['e9']) != 0:
        raise ValueError("records.json['census']['push_small']['e9'] is not exact")
    if type(rec['census']['push_small']['got_slots']) is not list or len(rec['census']['push_small']['got_slots']) != 0:
        raise ValueError("records.json['census']['push_small']['got_slots'] is not exact")
    if type(rec['census']['push_small']['lea_sites']) is not list or len(rec['census']['push_small']['lea_sites']) != 0:
        raise ValueError("records.json['census']['push_small']['lea_sites'] is not exact")
    _exact_keys(rec['census']['small_flush'], ['direct_e8', 'e9', 'got_slots', 'lea_sites'], "records.json['census']['small_flush']")
    if type(rec['census']['small_flush']['direct_e8']) is not list or len(rec['census']['small_flush']['direct_e8']) != 12:
        raise ValueError("records.json['census']['small_flush']['direct_e8'] is not exact")
    if rec['census']['small_flush']['direct_e8'][0] != '0x6351525':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][0] is not exact")
    if rec['census']['small_flush']['direct_e8'][1] != '0x6351599':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][1] is not exact")
    if rec['census']['small_flush']['direct_e8'][2] != '0x635210b':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][2] is not exact")
    if rec['census']['small_flush']['direct_e8'][3] != '0x635219b':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][3] is not exact")
    if rec['census']['small_flush']['direct_e8'][4] != '0x635b3a6':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][4] is not exact")
    if rec['census']['small_flush']['direct_e8'][5] != '0x635ce27':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][5] is not exact")
    if rec['census']['small_flush']['direct_e8'][6] != '0x635d3c0':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][6] is not exact")
    if rec['census']['small_flush']['direct_e8'][7] != '0x6365fe1':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][7] is not exact")
    if rec['census']['small_flush']['direct_e8'][8] != '0x63bdd75':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][8] is not exact")
    if rec['census']['small_flush']['direct_e8'][9] != '0x63eb83b':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][9] is not exact")
    if rec['census']['small_flush']['direct_e8'][10] != '0x63ec643':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][10] is not exact")
    if rec['census']['small_flush']['direct_e8'][11] != '0x63ec957':
        raise ValueError("records.json['census']['small_flush']['direct_e8'][11] is not exact")
    if type(rec['census']['small_flush']['e9']) is not list or len(rec['census']['small_flush']['e9']) != 0:
        raise ValueError("records.json['census']['small_flush']['e9'] is not exact")
    if type(rec['census']['small_flush']['got_slots']) is not list or len(rec['census']['small_flush']['got_slots']) != 0:
        raise ValueError("records.json['census']['small_flush']['got_slots'] is not exact")
    if type(rec['census']['small_flush']['lea_sites']) is not list or len(rec['census']['small_flush']['lea_sites']) != 0:
        raise ValueError("records.json['census']['small_flush']['lea_sites'] is not exact")
    _exact_keys(rec['central_structure'], ['atomic_pair_large', 'class_u32_table_small', 'per_class_array_small', 'record_c', 'segment_fields', 'segment_table'], "records.json['central_structure']")
    _exact_keys(rec['central_structure']['atomic_pair_large'], ['bytes_target', 'count_target', 'p', 'unresolved_bias'], "records.json['central_structure']['atomic_pair_large']")
    if rec['central_structure']['atomic_pair_large']['bytes_target'] != 'P + 48*class - 760':
        raise ValueError("records.json['central_structure']['atomic_pair_large']['bytes_target'] is not exact")
    if rec['central_structure']['atomic_pair_large']['count_target'] != 'P + 48*class - 744':
        raise ValueError("records.json['central_structure']['atomic_pair_large']['count_target'] is not exact")
    if rec['central_structure']['atomic_pair_large']['p'] != '(*(*arg2 + 0x28)) + 0x18':
        raise ValueError("records.json['central_structure']['atomic_pair_large']['p'] is not exact")
    if rec['central_structure']['atomic_pair_large']['unresolved_bias'] != 'what object P points 760 bytes into':
        raise ValueError("records.json['central_structure']['atomic_pair_large']['unresolved_bias'] is not exact")
    if rec['central_structure']['class_u32_table_small'] != '0x6511780 (.bss, runtime-populated)':
        raise ValueError("records.json['central_structure']['class_u32_table_small'] is not exact")
    _exact_keys(rec['central_structure']['per_class_array_small'], ['base', 'field_plus_0x10', 'stride'], "records.json['central_structure']['per_class_array_small']")
    if rec['central_structure']['per_class_array_small']['base'] != '0x6711b40 via GOT slot 0x64ee138 (RELATIVE addend)':
        raise ValueError("records.json['central_structure']['per_class_array_small']['base'] is not exact")
    if rec['central_structure']['per_class_array_small']['field_plus_0x10'] != 'compared against (block_header >> 28) & 0x3ff; what it counts unresolved':
        raise ValueError("records.json['central_structure']['per_class_array_small']['field_plus_0x10'] is not exact")
    if type(rec['central_structure']['per_class_array_small']['stride']) is not int or rec['central_structure']['per_class_array_small']['stride'] != 40:
        raise ValueError("records.json['central_structure']['per_class_array_small']['stride'] is not exact")
    _exact_keys(rec['central_structure']['record_c'], ['large_base', 'offsets', 'small_base'], "records.json['central_structure']['record_c']")
    if rec['central_structure']['record_c']['large_base'] != 'seg + 0x2928':
        raise ValueError("records.json['central_structure']['record_c']['large_base'] is not exact")
    _exact_keys(rec['central_structure']['record_c']['offsets'], ['+0x28', '+0x30', '+0x38', '+0x40', '+0x68', '+0x78', '+0x80', '+0x88', '+0x98', '+0xc0'], "records.json['central_structure']['record_c']['offsets']")
    if rec['central_structure']['record_c']['offsets']['+0x28'] != 'owner-change count':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x28'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x30'] != 'last-owner pointer':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x30'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x38'] != 'total update count':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x38'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x40'] != 'pthread mutex (40 bytes)':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x40'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x68'] != 'contention flag byte':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x68'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x78'] != 'batch in-count':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x78'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x80'] != 'bytes moved (once per home segment)':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x80'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x88'] != 'batch out-count':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x88'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0x98'] != 'home-segment visit count':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0x98'] is not exact")
    if rec['central_structure']['record_c']['offsets']['+0xc0'] != 'block-identity check field (purpose unknown)':
        raise ValueError("records.json['central_structure']['record_c']['offsets']['+0xc0'] is not exact")
    if rec['central_structure']['record_c']['small_base'] != 'seg_table[hdr & 0xfff] + class_u32_table[class] + sub_index * 224':
        raise ValueError("records.json['central_structure']['record_c']['small_base'] is not exact")
    _exact_keys(rec['central_structure']['segment_fields'], ['+0x13450', '+0x2920', '+0x2928', '+0x2998'], "records.json['central_structure']['segment_fields']")
    if rec['central_structure']['segment_fields']['+0x13450'] != 'segment counter vs .bss threshold u32 at 0x650969c':
        raise ValueError("records.json['central_structure']['segment_fields']['+0x13450'] is not exact")
    if rec['central_structure']['segment_fields']['+0x2920'] != 'block-list head pointer':
        raise ValueError("records.json['central_structure']['segment_fields']['+0x2920'] is not exact")
    if rec['central_structure']['segment_fields']['+0x2928'] != 'C_large base':
        raise ValueError("records.json['central_structure']['segment_fields']['+0x2928'] is not exact")
    if rec['central_structure']['segment_fields']['+0x2998'] != 'push-list object fed to 0x63c0340':
        raise ValueError("records.json['central_structure']['segment_fields']['+0x2998'] is not exact")
    if rec['central_structure']['segment_table'] != '0x65096c0 (.bss, runtime-populated), index = (*block) & 0xfff; small sub-index = ((*block) >> 38) & 0x3f':
        raise ValueError("records.json['central_structure']['segment_table'] is not exact")
    _exact_keys(rec['coordinate_system'], ['data_rel_ro_got_file_offset', 'rodata', 'text_file_offset'], "records.json['coordinate_system']")
    if rec['coordinate_system']['data_rel_ro_got_file_offset'] != 'VA - 0x2000':
        raise ValueError("records.json['coordinate_system']['data_rel_ro_got_file_offset'] is not exact")
    if rec['coordinate_system']['rodata'] != 'VA as-is':
        raise ValueError("records.json['coordinate_system']['rodata'] is not exact")
    if rec['coordinate_system']['text_file_offset'] != 'VA - 0x1000':
        raise ValueError("records.json['coordinate_system']['text_file_offset'] is not exact")
    if rec['corrections_to_earlier_packets'] != '#203 ordering shorthand corrected: both flush helpers unlock C BEFORE the push phase (small unlock 0x63eb24f before push sites from 0x63eb3f1; large unlock 0x63ebc6a before push sites from 0x63ebcbf), not after. #203 census extended with slow-FDE sites 0x635d3c0 (small) and 0x635c111 (large). #203 guard list, slot arithmetic, and listed call sites otherwise confirmed.':
        raise ValueError("records.json['corrections_to_earlier_packets'] is not exact")
    if type(rec['excerpts']) is not list or len(rec['excerpts']) != 4:
        raise ValueError("records.json['excerpts'] is not exact")
    _exact_keys(rec['excerpts'][0], ['bytes', 'end', 'file', 'objdump', 'start', 'strict_mnemonic_lines'], "records.json['excerpts'][0]")
    if type(rec['excerpts'][0]['bytes']) is not int or rec['excerpts'][0]['bytes'] != 142:
        raise ValueError("records.json['excerpts'][0]['bytes'] is not exact")
    if rec['excerpts'][0]['end'] != '0x63eaf7e':
        raise ValueError("records.json['excerpts'][0]['end'] is not exact")
    if rec['excerpts'][0]['file'] != 'small_lock.hex':
        raise ValueError("records.json['excerpts'][0]['file'] is not exact")
    if rec['excerpts'][0]['objdump'] != 'small_lock.objdump.txt':
        raise ValueError("records.json['excerpts'][0]['objdump'] is not exact")
    if rec['excerpts'][0]['start'] != '0x63eaef0':
        raise ValueError("records.json['excerpts'][0]['start'] is not exact")
    if type(rec['excerpts'][0]['strict_mnemonic_lines']) is not int or rec['excerpts'][0]['strict_mnemonic_lines'] != 33:
        raise ValueError("records.json['excerpts'][0]['strict_mnemonic_lines'] is not exact")
    _exact_keys(rec['excerpts'][1], ['bytes', 'end', 'file', 'objdump', 'start', 'strict_mnemonic_lines'], "records.json['excerpts'][1]")
    if type(rec['excerpts'][1]['bytes']) is not int or rec['excerpts'][1]['bytes'] != 120:
        raise ValueError("records.json['excerpts'][1]['bytes'] is not exact")
    if rec['excerpts'][1]['end'] != '0x63eba48':
        raise ValueError("records.json['excerpts'][1]['end'] is not exact")
    if rec['excerpts'][1]['file'] != 'large_gate.hex':
        raise ValueError("records.json['excerpts'][1]['file'] is not exact")
    if rec['excerpts'][1]['objdump'] != 'large_gate.objdump.txt':
        raise ValueError("records.json['excerpts'][1]['objdump'] is not exact")
    if rec['excerpts'][1]['start'] != '0x63eb9d0':
        raise ValueError("records.json['excerpts'][1]['start'] is not exact")
    if type(rec['excerpts'][1]['strict_mnemonic_lines']) is not int or rec['excerpts'][1]['strict_mnemonic_lines'] != 25:
        raise ValueError("records.json['excerpts'][1]['strict_mnemonic_lines'] is not exact")
    _exact_keys(rec['excerpts'][2], ['bytes', 'end', 'file', 'objdump', 'start', 'strict_mnemonic_lines'], "records.json['excerpts'][2]")
    if type(rec['excerpts'][2]['bytes']) is not int or rec['excerpts'][2]['bytes'] != 71:
        raise ValueError("records.json['excerpts'][2]['bytes'] is not exact")
    if rec['excerpts'][2]['end'] != '0x63bd687':
        raise ValueError("records.json['excerpts'][2]['end'] is not exact")
    if rec['excerpts'][2]['file'] != 'push_large.hex':
        raise ValueError("records.json['excerpts'][2]['file'] is not exact")
    if rec['excerpts'][2]['objdump'] != 'push_large.objdump.txt':
        raise ValueError("records.json['excerpts'][2]['objdump'] is not exact")
    if rec['excerpts'][2]['start'] != '0x63bd640':
        raise ValueError("records.json['excerpts'][2]['start'] is not exact")
    if type(rec['excerpts'][2]['strict_mnemonic_lines']) is not int or rec['excerpts'][2]['strict_mnemonic_lines'] != 16:
        raise ValueError("records.json['excerpts'][2]['strict_mnemonic_lines'] is not exact")
    _exact_keys(rec['excerpts'][3], ['bytes', 'end', 'file', 'objdump', 'start', 'strict_mnemonic_lines'], "records.json['excerpts'][3]")
    if type(rec['excerpts'][3]['bytes']) is not int or rec['excerpts'][3]['bytes'] != 79:
        raise ValueError("records.json['excerpts'][3]['bytes'] is not exact")
    if rec['excerpts'][3]['end'] != '0x63ec068':
        raise ValueError("records.json['excerpts'][3]['end'] is not exact")
    if rec['excerpts'][3]['file'] != 'large_tail.hex':
        raise ValueError("records.json['excerpts'][3]['file'] is not exact")
    if rec['excerpts'][3]['objdump'] != 'large_tail.objdump.txt':
        raise ValueError("records.json['excerpts'][3]['objdump'] is not exact")
    if rec['excerpts'][3]['start'] != '0x63ec019':
        raise ValueError("records.json['excerpts'][3]['start'] is not exact")
    if type(rec['excerpts'][3]['strict_mnemonic_lines']) is not int or rec['excerpts'][3]['strict_mnemonic_lines'] != 18:
        raise ValueError("records.json['excerpts'][3]['strict_mnemonic_lines'] is not exact")
    _exact_keys(rec['fdes'], ['large_flush', 'push_large', 'push_small', 'small_flush'], "records.json['fdes']")
    _exact_keys(rec['fdes']['large_flush'], ['end', 'main_ret', 'size_bytes', 'start', 'strict_mnemonic_lines'], "records.json['fdes']['large_flush']")
    if rec['fdes']['large_flush']['end'] != '0x63ec1d8':
        raise ValueError("records.json['fdes']['large_flush']['end'] is not exact")
    if rec['fdes']['large_flush']['main_ret'] != '0x63ec0ae':
        raise ValueError("records.json['fdes']['large_flush']['main_ret'] is not exact")
    if type(rec['fdes']['large_flush']['size_bytes']) is not int or rec['fdes']['large_flush']['size_bytes'] != 2408:
        raise ValueError("records.json['fdes']['large_flush']['size_bytes'] is not exact")
    if rec['fdes']['large_flush']['start'] != '0x63eb870':
        raise ValueError("records.json['fdes']['large_flush']['start'] is not exact")
    if type(rec['fdes']['large_flush']['strict_mnemonic_lines']) is not int or rec['fdes']['large_flush']['strict_mnemonic_lines'] != 566:
        raise ValueError("records.json['fdes']['large_flush']['strict_mnemonic_lines'] is not exact")
    _exact_keys(rec['fdes']['push_large'], ['end', 'main_ret', 'size_bytes', 'start', 'strict_mnemonic_lines'], "records.json['fdes']['push_large']")
    if rec['fdes']['push_large']['end'] != '0x63bd6ba':
        raise ValueError("records.json['fdes']['push_large']['end'] is not exact")
    if rec['fdes']['push_large']['main_ret'] != '0x63bd6a4':
        raise ValueError("records.json['fdes']['push_large']['main_ret'] is not exact")
    if type(rec['fdes']['push_large']['size_bytes']) is not int or rec['fdes']['push_large']['size_bytes'] != 122:
        raise ValueError("records.json['fdes']['push_large']['size_bytes'] is not exact")
    if rec['fdes']['push_large']['start'] != '0x63bd640':
        raise ValueError("records.json['fdes']['push_large']['start'] is not exact")
    if type(rec['fdes']['push_large']['strict_mnemonic_lines']) is not int or rec['fdes']['push_large']['strict_mnemonic_lines'] != 31:
        raise ValueError("records.json['fdes']['push_large']['strict_mnemonic_lines'] is not exact")
    _exact_keys(rec['fdes']['push_small'], ['end', 'main_ret', 'size_bytes', 'start', 'strict_mnemonic_lines'], "records.json['fdes']['push_small']")
    if rec['fdes']['push_small']['end'] != '0x636131a':
        raise ValueError("records.json['fdes']['push_small']['end'] is not exact")
    if rec['fdes']['push_small']['main_ret'] != '0x6361303':
        raise ValueError("records.json['fdes']['push_small']['main_ret'] is not exact")
    if type(rec['fdes']['push_small']['size_bytes']) is not int or rec['fdes']['push_small']['size_bytes'] != 106:
        raise ValueError("records.json['fdes']['push_small']['size_bytes'] is not exact")
    if rec['fdes']['push_small']['start'] != '0x63612b0':
        raise ValueError("records.json['fdes']['push_small']['start'] is not exact")
    if type(rec['fdes']['push_small']['strict_mnemonic_lines']) is not int or rec['fdes']['push_small']['strict_mnemonic_lines'] != 28:
        raise ValueError("records.json['fdes']['push_small']['strict_mnemonic_lines'] is not exact")
    _exact_keys(rec['fdes']['small_flush'], ['end', 'main_ret', 'size_bytes', 'start', 'strict_mnemonic_lines'], "records.json['fdes']['small_flush']")
    if rec['fdes']['small_flush']['end'] != '0x63eb79f':
        raise ValueError("records.json['fdes']['small_flush']['end'] is not exact")
    if rec['fdes']['small_flush']['main_ret'] != '0x63eb586':
        raise ValueError("records.json['fdes']['small_flush']['main_ret'] is not exact")
    if type(rec['fdes']['small_flush']['size_bytes']) is not int or rec['fdes']['small_flush']['size_bytes'] != 2639:
        raise ValueError("records.json['fdes']['small_flush']['size_bytes'] is not exact")
    if rec['fdes']['small_flush']['start'] != '0x63ead50':
        raise ValueError("records.json['fdes']['small_flush']['start'] is not exact")
    if type(rec['fdes']['small_flush']['strict_mnemonic_lines']) is not int or rec['fdes']['small_flush']['strict_mnemonic_lines'] != 579:
        raise ValueError("records.json['fdes']['small_flush']['strict_mnemonic_lines'] is not exact")
    if rec['inviting_prior'] != '#203 (RE-001-node115-lu-slow-dealloc): decode the central-flush helpers 0x63ead50 / 0x63eb870':
        raise ValueError("records.json['inviting_prior'] is not exact")
    _exact_keys(rec['locking'], ['large', 'plt', 'small', 'unlock_before_push'], "records.json['locking']")
    if rec['locking']['large'] != 'threshold-gated trylock of seg+0x2968 at 0x63ebeba; on failure lock-wait 0x63bf680(C_large) + flag seg+0x2990 = 1 at 0x63ec0bc; conditional unlock at 0x63ebc6a (skipped if threshold drops on re-check; invariant unresolved)':
        raise ValueError("records.json['locking']['large'] is not exact")
    _exact_keys(rec['locking']['plt'], ['lock', 'trylock', 'unlock'], "records.json['locking']['plt']")
    if rec['locking']['plt']['lock'] != '0x63f0b60 (inside 0x63bf680 only)':
        raise ValueError("records.json['locking']['plt']['lock'] is not exact")
    if rec['locking']['plt']['trylock'] != '0x63f17b0':
        raise ValueError("records.json['locking']['plt']['trylock'] is not exact")
    if rec['locking']['plt']['unlock'] != '0x63f0b70':
        raise ValueError("records.json['locking']['plt']['unlock'] is not exact")
    if rec['locking']['small'] != 'unconditional trylock of C+0x40 at 0x63eaf51; on failure lock-wait 0x63bf680(C) + flag C+0x68 = 1; unlock at 0x63eb24f after batch counts and flag clear':
        raise ValueError("records.json['locking']['small'] is not exact")
    if rec['locking']['unlock_before_push'] != "both helpers unlock C before the 7 push sites (correction to #203's ordering shorthand)":
        raise ValueError("records.json['locking']['unlock_before_push'] is not exact")
    if rec['next_question'] != 'Decode the actual central push 0x63c0340: what is the seg+0x2998 push-list object, what are its two virtual methods (obj+0x18 vs obj+0xf338, selected by block-header bit 0x4000), and what does the &flag out-parameter mean (nonzero = fallback to 0x6360610)?':
        raise ValueError("records.json['next_question'] is not exact")
    if type(rec['open_items']) is not list or len(rec['open_items']) != 4:
        raise ValueError("records.json['open_items'] is not exact")
    if rec['open_items'][0] != 'drain helper 0x51e8720':
        raise ValueError("records.json['open_items'][0] is not exact")
    if rec['open_items'][1] != 'field-drop callees 0x5a50a10 / 0x5a4d200':
        raise ValueError("records.json['open_items'][1] is not exact")
    if rec['open_items'][2] != '#200 delegates 0x51f3e20 / 0x57ec1b0':
        raise ValueError("records.json['open_items'][2] is not exact")
    if rec['open_items'][3] != '#200 unwind callee 0x1680cab':
        raise ValueError("records.json['open_items'][3] is not exact")
    _exact_keys(rec['push_helpers'], ['inner', 'push_large', 'push_small'], "records.json['push_helpers']")
    if rec['push_helpers']['inner'] != '0x63c0340(alloc, seg+0x2998, block, &flag_byte); flag nonzero -> fallback 0x6360610(alloc, seg)':
        raise ValueError("records.json['push_helpers']['inner'] is not exact")
    if rec['push_helpers']['push_large'] != 'segment resolved inside wrapper (0x63bd650-0x63bd67b); call 0x63c0340 at 0x63bd682; fallback call at 0x63bd6ae':
        raise ValueError("records.json['push_helpers']['push_large'] is not exact")
    if rec['push_helpers']['push_small'] != 'segment pre-resolved at call site; add seg+0x2998 at 0x63612b8; call 0x63c0340 at 0x63612e1; fallback call at 0x636130e':
        raise ValueError("records.json['push_helpers']['push_small'] is not exact")
    _exact_keys(rec['relocations_relative'], ['0x64ee138'], "records.json['relocations_relative']")
    if rec['relocations_relative']['0x64ee138'] != '0x6711b40':
        raise ValueError("records.json['relocations_relative']['0x64ee138'] is not exact")
    if type(rec['unresolved']) is not list or len(rec['unresolved']) != 8:
        raise ValueError("records.json['unresolved'] is not exact")
    if rec['unresolved'][0] != 'All .bss contents: segment table 0x65096c0, class tables 0x6511780/0x6511820, threshold 0x650969c, per-class array 0x6711b40, global u16 table at *(0x6728868)':
        raise ValueError("records.json['unresolved'][0] is not exact")
    if rec['unresolved'][1] != 'Atomic-pair base P object chain and -760/-744 bias; home-segment pointer S object chain':
        raise ValueError("records.json['unresolved'][1] is not exact")
    if rec['unresolved'][2] != 'C+0x00..+0x17, C+0x70..+0x77 (small), +0x88 direction semantics, +0xc0 purpose':
        raise ValueError("records.json['unresolved'][2] is not exact")
    if rec['unresolved'][3] != 'r8d count table and sar 1; 1-vs-0 r8d difference in 0x63e9cd0 prepare calls':
        raise ValueError("records.json['unresolved'][3] is not exact")
    if rec['unresolved'][4] != 'Full decodes of 0x63e9cd0, 0x63e94a0 (sort key), 0x6363660/0x6363560, 0x63bd5a0 link direction, 0x63c0340 virtual methods and &flag meaning':
        raise ValueError("records.json['unresolved'][4] is not exact")
    if rec['unresolved'][5] != 'Large conditional-unlock invariant when threshold drops on re-check':
        raise ValueError("records.json['unresolved'][5] is not exact")
    if rec['unresolved'][6] != 'Slot+0x18 vs #203 slot+0x1a bound reconciliation':
        raise ValueError("records.json['unresolved'][6] is not exact")
    if rec['unresolved'][7] != 'No live .bss bytes, segment-table entries, or mutex states claimed':
        raise ValueError("records.json['unresolved'][7] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    # Original census semantics: scan .text only (the mapping
    # _sections just checked against .text instead of the
    # mapping the old census assumed) in one loop bounded by
    # i < len(text) - 7, so E8/E9/LEA sites in the last seven
    # .text bytes are excluded exactly as the original loop
    # excluded them.
    text_addr, text_off, text_size, _entsize = sections_map[".text"]
    text = data[text_off:text_off + text_size]
    census_stop = text_addr + text_size - 7
    rec = _validate_records(
        _read_records(_read_file(PACKET / "records.json",
                                 "records.json")))
    for target, (want_e8, want_e9) in CENSUS.items():
        e8 = [site for site in
              scan_targets(text, text_addr, 0xE8, target)
              if site < census_stop]
        _require(e8 == want_e8,
                 "census E8 %#x: %s" % (target, [hex(x) for x in e8]))
        e9 = [site for site in
              scan_targets(text, text_addr, 0xE9, target)
              if site < census_stop]
        _require(e9 == want_e9,
                 "census E9 %#x: %s" % (target, [hex(x) for x in e9]))
        lea = [site for site in _scan_lea(text, text_addr, target)
               if site < census_stop]
        _require(lea == CENSUS_LEA,
                 "census LEA %#x: %s" % (target, [hex(x) for x in lea]))
    _require(rec["census"]["small_flush"]["direct_e8"] ==
             [hex(s) for s in CENSUS[SMALL][0]],
             "records census is not exact")
    entries = _rela_entries(data)
    _require(len(entries) == 60723,
             ".rela.dyn entry count is not exact")
    # GOT census, original semantics: RELATIVE .rela.dyn
    # addends only (RELATIVE .got slots are zero-filled in the
    # file), no slot naming a target, and the small per-class
    # array base slot resolving to 0x6711b40.  The old walk
    # read the section with no entry-size or trailing-partial
    # check and let a duplicate r_offset silently overwrite.
    got = parse_rela_relative(data)
    for target in CENSUS:
        hits = [k for k, v in got.items() if v == target]
        _require(not hits,
                 "census GOT slots naming %#x: %s"
                 % (target, [hex(x) for x in hits]))
    _require(got.get(0x64EE138) == 0x6711B40,
             "per-class array GOT slot 0x64ee138 addend mismatch")
    print("census ok: %d E8 sites over four targets, E9 empty, "
          "LEA empty, GOT empty, %d rela entries"
          % (sum(len(v[0]) for v in CENSUS.values()), len(entries)))




def _exhibit_rows():
    """(ret sites, call sites, jump targets) from the tiled
    exhibit lines, in exhibit order."""
    rets, calls, jumps = [], [], []
    for name, start, stop, _strict in EXCERPTS:
        lines, _got = objdump_lines(start, stop)
        claimed = _hex_bytes(
            _read_file(PACKET / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        for addr_text, _bytes, mnemonic, operands in \
                _exhibit_tuples(lines, start, stop, claimed):
            addr = int(addr_text, 16)
            if mnemonic == "ret":
                rets.append(addr)
            elif mnemonic in ("call", "callq"):
                calls.append(addr)
            elif mnemonic.startswith("j"):
                target_text = operands.split(" ", 1)[0]
                if not re.fullmatch(r"[0-9a-f]+", target_text):
                    raise ValueError("jump target is not exact: %r"
                                     % operands)
                jumps.append((addr, int(target_text, 16)))
    return rets, calls, jumps


def check_fde(data):
    """Exhibited shape over the four FDEs: exhibits inside an
    FDE, the three exhibited calls and five exhibited jumps at
    their recorded sites/targets, entry/ret key bytes present.

    The old verifier never read the exhibited call/jump shape
    at all and counted strict lines with a loose regex, with
    no tiling against the exhibit ranges or their hex bytes.
    The exhibits are excerpts, so no whole-FDE instruction
    identity is claimed.
    """
    data = _data(data, "ELF image")
    _sections(data)
    for name, start, stop, _strict in EXCERPTS:
        _require(any(lo <= start and stop <= hi
                     for lo, hi, _ret in FDES.values()),
                 "exhibit %s outside every FDE" % name)
    _rets, calls, jumps = _exhibit_rows()
    # Exhibit order is not address order (push_large precedes).
    _require(sorted(calls) == sorted(INTERNAL_CALLS),
             "exhibited call sites: %s" % [hex(x) for x in calls])
    _require(dict(jumps) == EXHIBIT_JUMPS,
             "exhibited jumps: %s" % (jumps,))
    print("FDE ok: four targets, %d exhibited calls, "
          "%d exhibited jumps" % (len(calls), len(jumps)))




def check_neighbours(neighbours=None):
    """No neighbouring claimed range overlaps an exhibit.

    The original claimed the twelve prior packets' FDE/excerpt
    ranges (PRIOR_RANGES) against the four exhibits, read as
    bare tuples with no exactness check.  That identity is
    preserved exactly as the NEIGHBOURS table; an explicit
    neighbours dict is checked against the exhibits exactly as
    spelled (a re-spelled bool/float/str bound or a reversed
    range is refused instead of aliasing a disjoint verdict).
    """
    if neighbours is None:
        neighbours = NEIGHBOURS
    if type(neighbours) is not dict:
        raise ValueError("neighbours must be an exact dict")
    checked = 0
    for label, span in neighbours.items():
        _label(label, "neighbour label")
        if type(span) is not tuple or len(span) != 2:
            raise ValueError("neighbour %r range is not exact"
                             % (label,))
        lo, hi = span
        _range_pair(lo, hi, "neighbour range")
        checked += 1
        for _name, start, stop, _s in EXCERPTS:
            _require(hi <= start or lo >= stop,
                     "exhibit overlaps %s" % label)
    print("neighbours ok: %d claimed ranges disjoint" % checked)
    return checked


def check_manifest():
    # Read and recompute the MANIFEST ourselves: the old check
    # split each line on two spaces unchecked (bare ValueError on
    # a malformed one), followed symlinks, let paths escape the
    # packet, and compared only the entry count, never the
    # recorded order or set.
    entries = _manifest_entries(_decode_text(
        _read_file(PACKET / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    _require([name for _d, name in entries] == MANIFEST_NAMES,
             "MANIFEST entries are not the recorded fourteen")
    for digest, name in entries:
        path = Path(os.path.normpath(PACKET / name))
        if os.path.commonpath([str(REPO), str(path)]) != str(REPO):
            raise ValueError("MANIFEST entry escapes the repo: %r"
                             % (name,))
        got = hashlib.sha256(
            _read_file(path, "MANIFEST entry")).hexdigest()
        _require(got == digest, "MANIFEST digest mismatch: %s" % name)
    print("MANIFEST ok: %d/%d entries"
          % (len(entries), len(MANIFEST_NAMES)))


def main(argv=()):
    if (type(argv) is not list and type(argv) is not tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    try:
        _validate_tables()
        data = check_binary()
        nbytes, nstrict = check_excerpts(data)
        check_key_bytes(data)
        check_fde(data)
        check_census(data)
        check_neighbours()
        check_manifest()
    except ValueError as exc:
        print("FAIL: %s" % exc)
        return 1
    print("verifier: all checks passed "
          "(%d excerpts, %d bytes, %d strict, census 54 E8 sites, "
          "MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
