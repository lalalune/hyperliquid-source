#!/usr/bin/env python3
"""Static verifier for the node #115 lu slot-find packet
(RE-001-node115-lu-slotfind). Byte reads only; the node binary
is never executed.

Checks: binary SHA-256/size, 5 exhibit regenerations (327 bytes,
91 strict), FDE bounds (0x63b0980..0x63b15e9, 3177 bytes) parsed
from .eh_frame, entry endbr64, ret opcode, range-check mov,
eight internal E8 rel32 targets plus the single caller, three
exhibited calls and nine exhibited jumps, whole-FDE objdump
disassembly tiled against the binary bytes (exactly the eight
internal calls, all jump targets inside the FDE), census
(E8 [0x63b49a3],
E9/LEA/GOT empty over 60,723 .rela.dyn entries), disjointness
from the two neighbouring claimed ranges, records.json and
MANIFEST coverage (16 entries). Exit 0 only when every check
passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by subprocess readelf output or
loose regexes (the FDE disassembly still comes from objdump, but
every line is parsed and tiled against the binary bytes; the old section walk never
checked the section table bounds, the name string table,
duplicate section names, the .rela.dyn entry size or a trailing
partial entry, the old strict counter counted any line matching
its loose regex with no tiling against the exhibit range or its
hex bytes, and the old MANIFEST check compared only the entry
count, never digests, order or set), the va - 0x1000 mapping is
checked against .text instead of assumed, and symlinked
exhibit/binary/records/manifest paths are refused.
text_off(va) and fail(msg) keep their exact merged shapes
(exact int va with va below 0x1000 refused; exact str message),
sections(data) requires exact bytes, records.json is validated
exactly instead of never being read by the verifier at all
(float/null/bool spellings are refused; this packet records no
such fact), and extra CLI arguments are refused instead of
ignored. Census semantics are the original verifier's,
preserved exactly: E8/E9 are found by scanning all of .text
for the opcode byte (a candidate in the last four bytes is
truncated input, not a hit), LEA forms are REX 0x48 only with
modrm mod=00 r/m=101, and the GOT census counts every
.rela.dyn addend naming the FDE start, any relocation type,
with no absolute-reference or FF 15 census claimed.

Usage: python3 tools/node115_lu_slotfind.py
(exit 0 = all pass)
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



REPO = Path(os.path.abspath(__file__)).parents[1]
ROOT = REPO
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
BINARY = BIN
NODE = BIN
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-slotfind"

EXPECT_SIZE = 105896032
TARGET_SIZE = EXPECT_SIZE
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA = EXPECT_SHA
FDE_START = 0x63b0980
FDE_END = 0x63b15e9
TARGET = FDE_START
RET_SITES = (0x63b132b,)
RET_SITE = RET_SITES[0]
CALLER = 0x63b49a3
CALLERS = (CALLER,)
EXPECTED_E8 = [CALLER]
CENSUS_E8 = EXPECTED_E8
INTERNAL_CALLS = {0x63b09cb: 0x63e8c80, 0x63b0bbb: 0x63abcf0, 0x63b0bc7: 0x63abd00, 0x63b0f62: 0x63e8c80, 0x63b0fbc: 0x63e8c80, 0x63b1131: 0x63abd00, 0x63b1490: 0x63abd00, 0x63b14ed: 0x63abd00}
EXHIBIT_CALLS = {0x63b09cb: 0x63e8c80, 0x63b0bbb: 0x63abcf0, 0x63b0bc7: 0x63abd00}
EXHIBIT_JUMPS = {0x63b09b5: 0x63b1318, 0x63b0bc2: 0x63b0ba0, 0x63b0c26: 0x63b0f40, 0x63b0c2f: 0x63b14d8, 0x63b0c51: 0x63b0c65, 0x63b0c68: 0x63b14d8, 0x63b1156: 0x63b1172, 0x63b1164: 0x63b1172, 0x63b116c: 0x63b131a}
NEIGHBOURS = {'release (#224)': (0x63b0780, 0x63b0980), 'chain helper (#213)': (0x63b1b60, 0x63b1d35)}
EXCERPTS = [('fe_entry', 0x63b0980, 0x63b09d0, 21), ('fe_index', 0x63b09ea, 0x63b0a22, 16), ('fe_flag', 0x63b0bac, 0x63b0bd6, 12), ('fe_scan', 0x63b0c15, 0x63b0c6e, 26), ('fe_range', 0x63b1136, 0x63b1172, 16)]
EXHIBITS = {name: (start, stop, stop - start, strict)
            for name, start, stop, strict in EXCERPTS}
KEY_BYTES = [(0x63b0980, 'f30f1efa'), (0x63b132b, 'c3'), (0x63b1136, '488b0c24')]
KEY_CALLS = [(0x63b09cb, 0xe8, 0x63e8c80, 'internal call 0x63b09cb'), (0x63b0bbb, 0xe8, 0x63abcf0, 'internal call 0x63b0bbb'), (0x63b0bc7, 0xe8, 0x63abd00, 'internal call 0x63b0bc7'), (0x63b0f62, 0xe8, 0x63e8c80, 'internal call 0x63b0f62'), (0x63b0fbc, 0xe8, 0x63e8c80, 'internal call 0x63b0fbc'), (0x63b1131, 0xe8, 0x63abd00, 'internal call 0x63b1131'), (0x63b1490, 0xe8, 0x63abd00, 'internal call 0x63b1490'), (0x63b14ed, 0xe8, 0x63abd00, 'internal call 0x63b14ed'), (0x63b49a3, 0xe8, 0x63b0980, 'caller call')]
CENSUS = {0x63b0980: ([0x63b49a3], [])}
CENSUS_E9 = []
CENSUS_LEA = []
MANIFEST_NAMES = ['README.md', 'EVIDENCE.md', 'records.json', 'fe_entry.hex', 'fe_entry.objdump.txt', 'fe_index.hex', 'fe_index.objdump.txt', 'fe_flag.hex', 'fe_flag.objdump.txt', 'fe_scan.hex', 'fe_scan.objdump.txt', 'fe_range.hex', 'fe_range.objdump.txt', '../../../tools/node115_lu_slotfind.py', '../../../tests/test_node115_lu_slotfind.py', '../../../tests/test_node115_lu_slotfind_identity.py']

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
    _path(REPO, "repo path"); _path(BIN, "binary path"); _path(PACKET, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECT_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(EXPECT_SIZE, "expected binary size", 1, _U64)
    if (FDE_START, FDE_END, TARGET) != (0x63b0980, 0x63b15e9, 0x63b0980):
        raise ValueError("FDE bounds are not exact")
    _range_pair(FDE_START, FDE_END, "FDE range")
    if FDE_END - FDE_START != 3177:
        raise ValueError("FDE size is not exact")
    if RET_SITES != (0x63b132b,) or RET_SITE != 0x63b132b:
        raise ValueError("RET_SITES table is not exact")
    for site in RET_SITES:
        _va(site, "ret site")
        if not FDE_START <= site < FDE_END:
            raise ValueError("ret site is outside the FDE")
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 5 or any(
            type(row) is not tuple or len(row) != 4 for row in EXCERPTS)):
        raise ValueError("EXCERPTS table is not exact")
    names=[]
    for name, start, stop, strict in EXCERPTS:
        _label(name, "excerpt name")
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name) or name in names:
            raise ValueError("EXCERPTS table is not exact")
        names.append(name); _range_pair(start, stop, "excerpt range")
        _int(strict, "excerpt strict count", 1, stop-start)
        if not FDE_START <= start or stop > FDE_END:
            raise ValueError("exhibit is outside the FDE")
    if names != ['fe_entry', 'fe_index', 'fe_flag', 'fe_scan', 'fe_range']:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop-start for _n,start,stop,_s in EXCERPTS) != 327:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n,_a,_b,strict in EXCERPTS) != 91:
        raise ValueError("EXCERPTS strict total is not exact")
    if {name:(start,stop) for name,start,stop,_s in EXCERPTS} != {name:(start,stop) for name,start,stop,_s in [('fe_entry', 0x63b0980, 0x63b09d0, 21), ('fe_index', 0x63b09ea, 0x63b0a22, 16), ('fe_flag', 0x63b0bac, 0x63b0bd6, 12), ('fe_scan', 0x63b0c15, 0x63b0c6e, 26), ('fe_range', 0x63b1136, 0x63b1172, 16)]}:
        raise ValueError("EXCERPTS ranges are not the claimed exhibits")
    spans=sorted((start,stop) for _n,start,stop,_s in EXCERPTS)
    for (a0,a1),(b0,_b1) in zip(spans, spans[1:]):
        if a1 > b0: raise ValueError("exhibits overlap")
    if EXHIBITS != {name:(start,stop,stop-start,strict) for name,start,stop,strict in EXCERPTS}:
        raise ValueError("EXHIBITS table is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 3 or any(
            type(row) is not tuple or len(row) != 2 for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx in KEY_BYTES:
        _va(va, "key byte address")
        if type(hx) is not str or not hx or len(hx)%2 or not re.fullmatch(r"[0-9a-f]+", hx):
            raise ValueError("KEY_BYTES table is not exact")
    if KEY_BYTES != [(0x63b0980, 'f30f1efa'), (0x63b132b, 'c3'), (0x63b1136, '488b0c24')]:
        raise ValueError("KEY_BYTES table is not exact")
    if type(CENSUS) is not dict or CENSUS != {0x63b0980: ([0x63b49a3], [])} or CENSUS_E9 != [] or CENSUS_LEA != []:
        raise ValueError("CENSUS table is not exact")
    if (type(KEY_CALLS) is not list or len(KEY_CALLS) != 9 or any(
            type(row) is not tuple or len(row) != 4 for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target"); _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
    if KEY_CALLS != [(0x63b09cb, 0xe8, 0x63e8c80, 'internal call 0x63b09cb'), (0x63b0bbb, 0xe8, 0x63abcf0, 'internal call 0x63b0bbb'), (0x63b0bc7, 0xe8, 0x63abd00, 'internal call 0x63b0bc7'), (0x63b0f62, 0xe8, 0x63e8c80, 'internal call 0x63b0f62'), (0x63b0fbc, 0xe8, 0x63e8c80, 'internal call 0x63b0fbc'), (0x63b1131, 0xe8, 0x63abd00, 'internal call 0x63b1131'), (0x63b1490, 0xe8, 0x63abd00, 'internal call 0x63b1490'), (0x63b14ed, 0xe8, 0x63abd00, 'internal call 0x63b14ed'), (0x63b49a3, 0xe8, 0x63b0980, 'caller call')]:
        raise ValueError("KEY_CALLS table is not exact")
    if INTERNAL_CALLS != {0x63b09cb: 0x63e8c80, 0x63b0bbb: 0x63abcf0, 0x63b0bc7: 0x63abd00, 0x63b0f62: 0x63e8c80, 0x63b0fbc: 0x63e8c80, 0x63b1131: 0x63abd00, 0x63b1490: 0x63abd00, 0x63b14ed: 0x63abd00} or EXHIBIT_CALLS != {0x63b09cb: 0x63e8c80, 0x63b0bbb: 0x63abcf0, 0x63b0bc7: 0x63abd00} or EXHIBIT_JUMPS != {0x63b09b5: 0x63b1318, 0x63b0bc2: 0x63b0ba0, 0x63b0c26: 0x63b0f40, 0x63b0c2f: 0x63b14d8, 0x63b0c51: 0x63b0c65, 0x63b0c68: 0x63b14d8, 0x63b1156: 0x63b1172, 0x63b1164: 0x63b1172, 0x63b116c: 0x63b131a} or CALLER != 0x63b49a3 or CALLERS != (0x63b49a3,) or EXPECTED_E8 != [0x63b49a3] or CENSUS_E8 != [0x63b49a3]:
        raise ValueError("call/jump table is not exact")
    if type(NEIGHBOURS) is not dict or NEIGHBOURS != {'release (#224)': (0x63b0780, 0x63b0980), 'chain helper (#213)': (0x63b1b60, 0x63b1d35)}:
        raise ValueError("NEIGHBOURS table is not exact")
    for label, span in NEIGHBOURS.items():
        _label(label, "neighbour label")
        if type(span) is not tuple or len(span) != 2:
            raise ValueError("NEIGHBOURS table is not exact")
        _range_pair(span[0], span[1], "neighbour range")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 16
            or len(set(MANIFEST_NAMES)) != 16 or any(type(name) is not str or not name for name in MANIFEST_NAMES)):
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
INSN_RE = re.compile(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(\S+)")
JUMP_RE = re.compile(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(j\w+)\s+([0-9a-f]+)")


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


def text_off(va):
    # bool/float/str va or va below 0x1000 gave a negative offset
    # indexing the binary from its tail instead of erroring
    # (merged exact shape, kept standalone).
    if type(va) is not int:
        raise TypeError('text_off requires exact int va')
    if va < 0x1000:
        raise ValueError('text_off va below 0x1000')
    return va - 0x1000


def sections(data):
    """{name: (name_index, type, addr, offset, size)} through
    the exact reader, preserving the original tuple shape: the
    old walk sliced the section table unchecked, decoded names
    past the string table, and let duplicate section names
    silently overwrite each other. Exact bytes only: a
    bytearray (mutable mid-parse) or bytes subclass is refused,
    as in the open smaller slice for this entry point."""
    if type(data) is not bytes:
        raise ValueError("sections requires exact bytes data")
    validated = _sections(data)
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        "<HHH", data, 0x3A)
    if e_shnum == 0:
        e_shnum = struct.unpack_from(
            "<Q", data, e_shoff + 32)[0]
    raw = []
    for i in range(e_shnum):
        raw.append(struct.unpack_from(
            "<IIQQQQ", data, e_shoff + i * e_shentsize))
    # Names were validated (ASCII, NUL-terminated, unique) by
    # _sections; recover each name from the string table.
    shstr_off = raw[e_shstrndx][4] if e_shstrndx < len(raw) else 0
    out = {}
    for name_idx, typ, _flags, addr, offset, size in raw:
        end = data.index(b"\x00", shstr_off + name_idx)
        name = data[shstr_off + name_idx:end].decode("ascii")
        if name not in validated:
            raise ValueError("section name is not exact: %r" % name)
        out[name] = (name_idx, typ, addr, offset, size)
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
    # Only the five claimed exhibits have an objdump identity; a
    # coerced, reversed or unclaimed range is refused.  Exhibits
    # return their stored lines (the old reader counted them with
    # a loose STRICT_RE, with no tiling against the exhibit range
    # or its hex bytes); the whole-FDE disassembly is checked by
    # _fde_rows instead.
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
    for va, hx in KEY_BYTES:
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
    """RIP-relative LEA forms naming target: REX 0x48 only,
    8d, modrm with mod=00 r/m=101, exact 7-byte instruction
    identity. The single REX form is the original verifier's
    census semantics, preserved exactly; the scan runs over
    .text as the original did, with exact identities."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    lea = []
    for rex in (0x48,):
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
    """Exact records identity: exact key sets (keys validated
    as exact text before any sorting, so a mixed-key mapping
    raises ValueError, never a bare TypeError) and exact counts
    and spellings. The old verifier never read records.json at
    all, so a re-spelled census/exhibit record aliased the
    packet it claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['arg_convention', 'base_commit', 'binary_sha256', 'binary_size', 'census', 'corrections_to_earlier_packets', 'exhibits', 'finder_fde', 'internal_calls', 'paths', 'phases', 'record_layout', 'return_contract', 'slot_relation', 'threshold', 'unresolved'], 'records.json')
    if rec['arg_convention'] != '(record, length, align, flag, shift) = (rdi, rsi, rdx, ecx low byte, r8d); returns node pointer or NULL; single ret 0x63b132b':
        raise ValueError("records.json['arg_convention'] is not exact")
    if rec['base_commit'] != '8fd8db680ec4bfef40996e5616bce3d5156d0b86':
        raise ValueError("records.json['base_commit'] is not exact")
    if rec['binary_sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("records.json['binary_sha256'] is not exact")
    if type(rec['binary_size']) is not int or rec['binary_size'] != 105896032:
        raise ValueError("records.json['binary_size'] is not exact")
    _exact_keys(rec['census'], ['e8', 'e9', 'got', 'lea', 'rela_entries'], "records.json['census']")
    if type(rec['census']['e8']) is not list or len(rec['census']['e8']) != 1:
        raise ValueError("records.json['census']['e8'] is not exact")
    if rec['census']['e8'][0] != '0x63b49a3':
        raise ValueError("records.json['census']['e8'][0] is not exact")
    if type(rec['census']['e9']) is not list or len(rec['census']['e9']) != 0:
        raise ValueError("records.json['census']['e9'] is not exact")
    if type(rec['census']['got']) is not int or rec['census']['got'] != 0:
        raise ValueError("records.json['census']['got'] is not exact")
    if type(rec['census']['lea']) is not list or len(rec['census']['lea']) != 0:
        raise ValueError("records.json['census']['lea'] is not exact")
    if type(rec['census']['rela_entries']) is not int or rec['census']['rela_entries'] != 60723:
        raise ValueError("records.json['census']['rela_entries'] is not exact")
    if type(rec['corrections_to_earlier_packets']) is not list or len(rec['corrections_to_earlier_packets']) != 4:
        raise ValueError("records.json['corrections_to_earlier_packets'] is not exact")
    if rec['corrections_to_earlier_packets'][0] != "#225 confirmed: the four slot-head call sites (0x63b0bc7, 0x63b1131, 0x63b1490, 0x63b14ed) are exactly this function's calls, and FDE 0x63b0980..0x63b15e9 is one function with one ret and 8 calls.":
        raise ValueError("records.json['corrections_to_earlier_packets'][0] is not exact")
    if rec['corrections_to_earlier_packets'][1] != "#225 refined: replace sites 0x63b1490 and 0x63b14ed are the same best-replacement step in the compiler's duplicated loop heads, not two different operations.":
        raise ValueError("records.json['corrections_to_earlier_packets'][1] is not exact")
    if rec['corrections_to_earlier_packets'][2] != "#224 confirmed: record layout (bitmap, 32-byte slots, cached key at [T+0x10]/[T+0x18]) matches exactly, and the .bss table at 0x6728180 is the same table #224 cited; the size helper here (0x63e8c80) is a distinct sibling of #224's 0x63e8bf0.":
        raise ValueError("records.json['corrections_to_earlier_packets'][2] is not exact")
    if rec['corrections_to_earlier_packets'][3] != "#216/#218 refined: the allocator pool's slot array uses a 16-byte stride and is a different table from the record's 32-byte class slots; the slot-entry prefix and the chain helpers operating on it are shared.":
        raise ValueError("records.json['corrections_to_earlier_packets'][3] is not exact")
    _exact_keys(rec['exhibits'], ['fe_entry', 'fe_flag', 'fe_index', 'fe_range', 'fe_scan'], "records.json['exhibits']")
    _exact_keys(rec['exhibits']['fe_entry'], ['bytes', 'range', 'strict'], "records.json['exhibits']['fe_entry']")
    if type(rec['exhibits']['fe_entry']['bytes']) is not int or rec['exhibits']['fe_entry']['bytes'] != 80:
        raise ValueError("records.json['exhibits']['fe_entry']['bytes'] is not exact")
    if type(rec['exhibits']['fe_entry']['range']) is not list or len(rec['exhibits']['fe_entry']['range']) != 2:
        raise ValueError("records.json['exhibits']['fe_entry']['range'] is not exact")
    if rec['exhibits']['fe_entry']['range'][0] != '0x63b0980':
        raise ValueError("records.json['exhibits']['fe_entry']['range'][0] is not exact")
    if rec['exhibits']['fe_entry']['range'][1] != '0x63b09d0':
        raise ValueError("records.json['exhibits']['fe_entry']['range'][1] is not exact")
    if type(rec['exhibits']['fe_entry']['strict']) is not int or rec['exhibits']['fe_entry']['strict'] != 21:
        raise ValueError("records.json['exhibits']['fe_entry']['strict'] is not exact")
    _exact_keys(rec['exhibits']['fe_flag'], ['bytes', 'range', 'strict'], "records.json['exhibits']['fe_flag']")
    if type(rec['exhibits']['fe_flag']['bytes']) is not int or rec['exhibits']['fe_flag']['bytes'] != 42:
        raise ValueError("records.json['exhibits']['fe_flag']['bytes'] is not exact")
    if type(rec['exhibits']['fe_flag']['range']) is not list or len(rec['exhibits']['fe_flag']['range']) != 2:
        raise ValueError("records.json['exhibits']['fe_flag']['range'] is not exact")
    if rec['exhibits']['fe_flag']['range'][0] != '0x63b0bac':
        raise ValueError("records.json['exhibits']['fe_flag']['range'][0] is not exact")
    if rec['exhibits']['fe_flag']['range'][1] != '0x63b0bd6':
        raise ValueError("records.json['exhibits']['fe_flag']['range'][1] is not exact")
    if type(rec['exhibits']['fe_flag']['strict']) is not int or rec['exhibits']['fe_flag']['strict'] != 12:
        raise ValueError("records.json['exhibits']['fe_flag']['strict'] is not exact")
    _exact_keys(rec['exhibits']['fe_index'], ['bytes', 'range', 'strict'], "records.json['exhibits']['fe_index']")
    if type(rec['exhibits']['fe_index']['bytes']) is not int or rec['exhibits']['fe_index']['bytes'] != 56:
        raise ValueError("records.json['exhibits']['fe_index']['bytes'] is not exact")
    if type(rec['exhibits']['fe_index']['range']) is not list or len(rec['exhibits']['fe_index']['range']) != 2:
        raise ValueError("records.json['exhibits']['fe_index']['range'] is not exact")
    if rec['exhibits']['fe_index']['range'][0] != '0x63b09ea':
        raise ValueError("records.json['exhibits']['fe_index']['range'][0] is not exact")
    if rec['exhibits']['fe_index']['range'][1] != '0x63b0a22':
        raise ValueError("records.json['exhibits']['fe_index']['range'][1] is not exact")
    if type(rec['exhibits']['fe_index']['strict']) is not int or rec['exhibits']['fe_index']['strict'] != 16:
        raise ValueError("records.json['exhibits']['fe_index']['strict'] is not exact")
    _exact_keys(rec['exhibits']['fe_range'], ['bytes', 'range', 'strict'], "records.json['exhibits']['fe_range']")
    if type(rec['exhibits']['fe_range']['bytes']) is not int or rec['exhibits']['fe_range']['bytes'] != 60:
        raise ValueError("records.json['exhibits']['fe_range']['bytes'] is not exact")
    if type(rec['exhibits']['fe_range']['range']) is not list or len(rec['exhibits']['fe_range']['range']) != 2:
        raise ValueError("records.json['exhibits']['fe_range']['range'] is not exact")
    if rec['exhibits']['fe_range']['range'][0] != '0x63b1136':
        raise ValueError("records.json['exhibits']['fe_range']['range'][0] is not exact")
    if rec['exhibits']['fe_range']['range'][1] != '0x63b1172':
        raise ValueError("records.json['exhibits']['fe_range']['range'][1] is not exact")
    if type(rec['exhibits']['fe_range']['strict']) is not int or rec['exhibits']['fe_range']['strict'] != 16:
        raise ValueError("records.json['exhibits']['fe_range']['strict'] is not exact")
    _exact_keys(rec['exhibits']['fe_scan'], ['bytes', 'range', 'strict'], "records.json['exhibits']['fe_scan']")
    if type(rec['exhibits']['fe_scan']['bytes']) is not int or rec['exhibits']['fe_scan']['bytes'] != 89:
        raise ValueError("records.json['exhibits']['fe_scan']['bytes'] is not exact")
    if type(rec['exhibits']['fe_scan']['range']) is not list or len(rec['exhibits']['fe_scan']['range']) != 2:
        raise ValueError("records.json['exhibits']['fe_scan']['range'] is not exact")
    if rec['exhibits']['fe_scan']['range'][0] != '0x63b0c15':
        raise ValueError("records.json['exhibits']['fe_scan']['range'][0] is not exact")
    if rec['exhibits']['fe_scan']['range'][1] != '0x63b0c6e':
        raise ValueError("records.json['exhibits']['fe_scan']['range'][1] is not exact")
    if type(rec['exhibits']['fe_scan']['strict']) is not int or rec['exhibits']['fe_scan']['strict'] != 26:
        raise ValueError("records.json['exhibits']['fe_scan']['strict'] is not exact")
    _exact_keys(rec['finder_fde'], ['bytes', 'calls', 'range', 'ret_sites'], "records.json['finder_fde']")
    if type(rec['finder_fde']['bytes']) is not int or rec['finder_fde']['bytes'] != 3177:
        raise ValueError("records.json['finder_fde']['bytes'] is not exact")
    if type(rec['finder_fde']['calls']) is not int or rec['finder_fde']['calls'] != 8:
        raise ValueError("records.json['finder_fde']['calls'] is not exact")
    if type(rec['finder_fde']['range']) is not list or len(rec['finder_fde']['range']) != 2:
        raise ValueError("records.json['finder_fde']['range'] is not exact")
    if rec['finder_fde']['range'][0] != '0x63b0980':
        raise ValueError("records.json['finder_fde']['range'][0] is not exact")
    if rec['finder_fde']['range'][1] != '0x63b15e9':
        raise ValueError("records.json['finder_fde']['range'][1] is not exact")
    if type(rec['finder_fde']['ret_sites']) is not list or len(rec['finder_fde']['ret_sites']) != 1:
        raise ValueError("records.json['finder_fde']['ret_sites'] is not exact")
    if rec['finder_fde']['ret_sites'][0] != '0x63b132b':
        raise ValueError("records.json['finder_fde']['ret_sites'][0] is not exact")
    _exact_keys(rec['internal_calls'], ['0x63b09cb', '0x63b0bbb', '0x63b0bc7', '0x63b0f62', '0x63b0fbc', '0x63b1131', '0x63b1490', '0x63b14ed'], "records.json['internal_calls']")
    if rec['internal_calls']['0x63b09cb'] != '0x63e8c80':
        raise ValueError("records.json['internal_calls']['0x63b09cb'] is not exact")
    if rec['internal_calls']['0x63b0bbb'] != '0x63abcf0':
        raise ValueError("records.json['internal_calls']['0x63b0bbb'] is not exact")
    if rec['internal_calls']['0x63b0bc7'] != '0x63abd00':
        raise ValueError("records.json['internal_calls']['0x63b0bc7'] is not exact")
    if rec['internal_calls']['0x63b0f62'] != '0x63e8c80':
        raise ValueError("records.json['internal_calls']['0x63b0f62'] is not exact")
    if rec['internal_calls']['0x63b0fbc'] != '0x63e8c80':
        raise ValueError("records.json['internal_calls']['0x63b0fbc'] is not exact")
    if rec['internal_calls']['0x63b1131'] != '0x63abd00':
        raise ValueError("records.json['internal_calls']['0x63b1131'] is not exact")
    if rec['internal_calls']['0x63b1490'] != '0x63abd00':
        raise ValueError("records.json['internal_calls']['0x63b1490'] is not exact")
    if rec['internal_calls']['0x63b14ed'] != '0x63abd00':
        raise ValueError("records.json['internal_calls']['0x63b14ed'] is not exact")
    _exact_keys(rec['paths'], ['packet', 'tests', 'tools'], "records.json['paths']")
    if rec['paths']['packet'] != 'research/work-items/RE-001-node115-lu-slotfind':
        raise ValueError("records.json['paths']['packet'] is not exact")
    if rec['paths']['tests'] != 'tests/test_node115_lu_slotfind.py':
        raise ValueError("records.json['paths']['tests'] is not exact")
    if rec['paths']['tools'] != 'tools/node115_lu_slotfind.py':
        raise ValueError("records.json['paths']['tools'] is not exact")
    _exact_keys(rec['phases'], ['phase1_exact', 'phase1_scan', 'phase2'], "records.json['phases']")
    if rec['phases']['phase1_exact'] != 'flag nonzero: slot T = P + (index+1)*32; empty test 0x63abcf0(T); else slot-head 0x63abd00(T) returns head':
        raise ValueError("records.json['phases']['phase1_exact'] is not exact")
    if rec['phases']['phase1_scan'] != 'flag zero: bitmap scan for first set class >= index; iterate set classes, table[c]>>shift <= A+L-0x1000 required, keep smallest stored cached key, slot-head on each new best':
        raise ValueError("records.json['phases']['phase1_scan'] is not exact")
    if rec['phases']['phase2'] != 'rdx > 0x1000 and phase 1 found nothing: scan set classes in [idx(L), idx(A+L-0x1000)); slot-head each; return first head whose range covers (aligned base within [base, base+size), remainder >= L)':
        raise ValueError("records.json['phases']['phase2'] is not exact")
    _exact_keys(rec['record_layout'], ['bitmap', 'cached_key', 'slot'], "records.json['record_layout']")
    if rec['record_layout']['bitmap'] != 'P+0x00..P+0x20, one bit per class, 4 words cover 200 classes':
        raise ValueError("records.json['record_layout']['bitmap'] is not exact")
    if rec['record_layout']['cached_key'] != '[T+0x10]/[T+0x18] = (head+0x20, head+0x8) per #224':
        raise ValueError("records.json['record_layout']['cached_key'] is not exact")
    if rec['record_layout']['slot'] != 'T = P + (i+1)*32, 32 bytes per class; [T] head, [T+8] second word':
        raise ValueError("records.json['record_layout']['slot'] is not exact")
    if rec['return_contract'] != 'node pointer or NULL; NULL iff no eligible class (phase 1) and no covering head (phase 2); single ret 0x63b132b with rax = rsi':
        raise ValueError("records.json['return_contract'] is not exact")
    if rec['slot_relation'] != 'record 32-byte class slots (this function, #224) vs allocator pool 16-byte slots (#216: pool+0xa8..0xf28, stride 16); shared [slot]/[slot+8] prefix; only record entries carry the cached-key words':
        raise ValueError("records.json['slot_relation'] is not exact")
    if rec['threshold'] != 'r13 = A + L - 0x1000 with A = (rdx + 0xfff) & ~0xfff; classes >= idx(r13) are certainly big enough (max alignment slack for page-aligned bases is A - 0x1000)':
        raise ValueError("records.json['threshold'] is not exact")
    if type(rec['unresolved']) is not list or len(rec['unresolved']) != 6:
        raise ValueError("records.json['unresolved'] is not exact")
    if rec['unresolved'][0] != 'Semantic identity and units of table[0x6728180][c].':
        raise ValueError("records.json['unresolved'][0] is not exact")
    if rec['unresolved'][1] != 'What representative value the size helper 0x63e8c80 returns for an input; its table lives in .bss, not in the file.':
        raise ValueError("records.json['unresolved'][1] is not exact")
    if rec['unresolved'][2] != 'Semantic identity of node +0x20 (first cached-key word) and of [slot+8].':
        raise ValueError("records.json['unresolved'][2] is not exact")
    if rec['unresolved'][3] != 'Why phase 1 keeps the smallest cached key; a best-fit reading is conjecture until +0x20 is identified.':
        raise ValueError("records.json['unresolved'][3] is not exact")
    if rec['unresolved'][4] != 'Purpose of the single caller FDE (starting 0x63b4630) beyond its argument setup and non-NULL success path.':
        raise ValueError("records.json['unresolved'][4] is not exact")
    if rec['unresolved'][5] != 'Whether record chains and pool chains share nodes.':
        raise ValueError("records.json['unresolved'][5] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    # Original census semantics: E8/E9 found by scanning all of
    # .text for the opcode byte, LEA REX 0x48 only, GOT every
    # .rela.dyn addend naming the FDE start.
    text_addr, text_off, text_size, _entsize = sections_map[".text"]
    text = data[text_off:text_off + text_size]
    rec = _validate_records(
        _read_records(_read_file(PACKET / "records.json",
                                 "records.json")))
    for target, (want_e8, want_e9) in CENSUS.items():
        e8 = scan_targets(text, text_addr, 0xE8, target)
        _require(e8 == want_e8,
                 "census E8 %#x: %s" % (target, [hex(x) for x in e8]))
        e9 = scan_targets(text, text_addr, 0xE9, target)
        _require(e9 == want_e9,
                 "census E9 %#x: %s" % (target, [hex(x) for x in e9]))
        lea = _scan_lea(text, text_addr, target)
        _require(lea == CENSUS_LEA,
                 "census LEA %#x: %s" % (target, [hex(x) for x in lea]))
    _require(rec["census"] == {"e8": ["0x63b49a3"], "e9": [],
             "got": 0, "lea": [], "rela_entries": 60723},
             "records census is not exact")
    entries = _rela_entries(data)
    _require(len(entries) == 60723,
             ".rela.dyn entry count is not exact")
    hits = [offset for offset, _info, addend in entries
            if addend == FDE_START]
    _require(not hits,
             "census GOT addends naming %#x: %s"
             % (FDE_START, [hex(x) for x in hits]))
    parse_rela_relative(data)
    print("census ok: finder 1 E8, 0 E9, 0 LEA, 0 GOT, "
          "%d rela entries" % len(entries))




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


def _fde_rows(data):
    """(call sites, jump targets) of the whole FDE: objdump output
    parsed and tiled exactly against the binary bytes."""
    claimed = _read_va_from(data, FDE_START, FDE_END - FDE_START)
    try:
        out = subprocess.run(
            ["objdump", "-d",
             "--start-address=%s" % hex(FDE_START),
             "--stop-address=%s" % hex(FDE_END), str(BIN)],
            capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("objdump FDE disassembly failed: %s"
                         % exc) from exc
    calls, jumps = [], []
    for addr_text, _bytes, mnemonic, operands in _exhibit_tuples(
            out.splitlines(), FDE_START, FDE_END, claimed):
        addr = int(addr_text, 16)
        if mnemonic in ("call", "callq"):
            calls.append(addr)
        elif mnemonic.startswith("j"):
            target_text = operands.split(" ", 1)[0]
            if not re.fullmatch(r"[0-9a-f]+", target_text):
                raise ValueError("jump target is not exact: %r"
                                 % operands)
            jumps.append((addr, int(target_text, 16)))
    return calls, jumps


def check_fde(data):
    """FDE bounds from .eh_frame, whole-FDE calls/jumps, plus
    exhibited shape: exhibits inside the FDE, three exhibited
    calls, nine exhibited jumps, no ret inside the excerpts.

    The old verifier counted calls/jumps over a whole-FDE
    subprocess objdump run and read FDE bounds from readelf
    text, with no tiling against the FDE range or its bytes.
    Its whole-FDE identity is kept: exactly the eight internal
    call sites, every jump target inside the FDE."""
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    eh_addr, eh_off, eh_size, _entsize = sections_map[".eh_frame"]
    fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
    _require((FDE_START, FDE_END) in fdes,
             "FDE bounds %#x..%#x not in .eh_frame"
             % (FDE_START, FDE_END))
    for name, start, stop, _strict in EXCERPTS:
        _require(FDE_START <= start and stop <= FDE_END,
                 "exhibit %s outside the FDE" % name)
    fde_calls, fde_jumps = _fde_rows(data)
    _require(fde_calls == sorted(INTERNAL_CALLS),
             "FDE call sites: %s" % [hex(x) for x in fde_calls])
    for site, target in fde_jumps:
        _require(FDE_START <= target < FDE_END,
                 "jump at %#x targets %#x outside the FDE"
                 % (site, target))
    rets, calls, jumps = _exhibit_rows()
    _require(rets == [],
             "exhibited ret sites: %s" % [hex(x) for x in rets])
    _require(calls == sorted(EXHIBIT_CALLS),
             "exhibited call sites: %s" % [hex(x) for x in calls])
    _require(dict(jumps) == EXHIBIT_JUMPS,
             "exhibited jumps: %s" % (jumps,))
    print("FDE ok: finder %dB, %d calls, %d internal jumps, "
          "%d exhibited calls, %d exhibited jumps"
          % (FDE_END - FDE_START, len(fde_calls), len(fde_jumps),
             len(calls), len(jumps)))




def check_neighbours(neighbours=None):
    """No neighbouring claimed range overlaps the FDE/exhibits.

    The original claimed the two adjacent ranges (release,
    chain helper) against the whole FDE, read as bare tuples
    with no exactness check. That identity is preserved exactly
    as the NEIGHBOURS table; an explicit neighbours dict is
    checked against the exhibits exactly as spelled."""
    if neighbours is None:
        neighbours = NEIGHBOURS
        for label, (lo, hi) in neighbours.items():
            _require(hi <= FDE_START or lo >= FDE_END,
                     "FDE overlaps %s" % label)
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
             "MANIFEST entries are not the recorded sixteen")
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
          "(%d excerpts, %d bytes, %d strict, census 1 E8 site, "
          "MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
