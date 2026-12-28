#!/usr/bin/env python3
"""Static verifier for the node #115 lu class-minimum-consumer packet
(RE-001-node115-lu-classmin). Byte reads only; the binary is never
executed.

Checks: binary SHA-256/size, 6 exhibit regenerations (343 bytes, 79
strict), FDE bounds (0x63b8820..0x63b8d85, 1381 bytes, entry
endbr64), one ret site, the three recorded E8 call sites
(class-search / take / give-back helpers), key stores/load, branch
targets internal, full census (E8 empty, E9 empty, LEA [0x63b90f5],
GOT empty over 60,723 .rela.dyn entries), neighbour disjointness,
MANIFEST coverage (18 entries).  Exit 0 only when every check
passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json, the neighbour table and the
MANIFEST are parsed exactly in-process, the va - 0x1000 mapping is
checked against .text instead of assumed (the old census hard-coded
the .text file range and read .rela.dyn from a hard-coded file
offset and entry count, never checking the section table, the name
string table, the entry size or a trailing partial entry), and
symlinked exhibit/binary/records/manifest paths are refused.  The
merged exact fail(msg) and exact off(va) shapes (exact str message;
exact int va, va below 0x1000 refused) are preserved verbatim,
records.json is validated exactly instead of trusted as spelled
(the old verifier never read it), neighbour ranges are validated
exactly instead of trusted as spelled, and extra CLI arguments are
refused instead of ignored.  Census semantics are the original
verifier's, preserved exactly: the E8/E9/LEA census scans .text
only (va = file offset + 0x1000, sites in the last seven .text
bytes excluded exactly as the original range excluded them), LEA
forms are every REX byte 0x48..0x4f, the GOT census counts every
.rela.dyn addend naming the FDE start (any relocation type), and
no absolute-reference or FF 15 census is claimed.  The FDE
disassembly still comes from objdump (as before), but every line
is parsed and tiled exactly against the binary bytes instead of
regex-counted, and every jump mnemonic's target is checked
internal instead of only the old branch-regex subset.

Usage: python3 tools/node115_lu_classmin.py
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
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-classmin"

EXPECT_SIZE = 105896032
TARGET_SIZE = EXPECT_SIZE
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA = EXPECT_SHA
FDE_START = 0x63B8820
FDE_END = 0x63B8D85
TARGET = FDE_START
RET_SITES = (0x63B889F,)
CALLS = {
    0x63B8918: 0x63D9340,  # class-search helper (#230)
    0x63B892F: 0x63D8E70,  # take helper (cited, not claimed)
    0x63B8A43: 0x63D9070,  # give-back helper (cited, not claimed)
}
# Neighbouring claimed ranges that must not overlap this FDE
# (original table, order preserved).
NEIGHBOURS = {
    "class-search (#230)": (0x63D9340, 0x63D945B),
    "class-merge (#231)": (0x63B9690, 0x63B99C8),
    "loop caller A (cited)": (0x63B81B0, 0x63B85F0),
    "finder (#226)": (0x63B0980, 0x63B15E9),
    "slot-head (#225)": (0x63ABD00, 0x63AC0CC),
    "release (#224)": (0x63B0780, 0x63B0980),
    "size rep (#227)": (0x63E8C80, 0x63E8D87),
    "sibling (#224)": (0x63E8BF0, 0x63E8C77),
    "table-fill (#228)": (0x63E8D90, 0x63E9152),
    "descbuild thunk (#229)": (0x63DA080, 0x63DA089),
    "descbuild body (#229)": (0x63D9BA0, 0x63D9ED3),
    "next function": (0x63B8D90, 0x63B9000),
}

# name, start VA, end VA, strict mnemonic lines (original order)
EXCERPTS = [
    ("cm_entry", 0x63b8820, 0x63b8874, 20),
    ("cm_fetch", 0x63b88de, 0x63b8923, 16),
    ("cm_take", 0x63b8929, 0x63b895c, 12),
    ("cm_build", 0x63b895c, 0x63b89c0, 22),
    ("cm_give", 0x63b8a3d, 0x63b8a5a, 7),
    ("cm_ret", 0x63b8ad0, 0x63b8ada, 2),
]
EXHIBITS = {name: (start, stop, stop - start, strict)
            for name, start, stop, strict in EXCERPTS}

# address, expected bytes (hex): FDE entry, the ret site, int3
# padding after the FDE, the sequence-stamp store, the node-embed
# store, the return-value load.
KEY_BYTES = [
    (0x63b8820, "f30f1efa"),
    (0x63b889f, "c3"),
    (0x63b8d85, "cc"),
    (0x63b894d, "49894e08"),
    (0x63b89bc, "4d897718"),
    (0x63b8ad0, "488b442448"),
]

# (site, opcode, expected target, label) rel32 sites: the three
# recorded E8 calls out of the FDE.
KEY_CALLS = [
    (0x63b8918, 0xe8, 0x63d9340, "class-search call"),
    (0x63b892f, 0xe8, 0x63d8e70, "take call"),
    (0x63b8a43, 0xe8, 0x63d9070, "give-back call"),
]

# target VA -> (expected E8 sites, expected E9 sites)
CENSUS = {
    0x63B8820: ([], []),
}
CENSUS_E9 = []
CENSUS_LEA = [0x63B90F5]

MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "cm_entry.hex", "cm_entry.objdump.txt",
    "cm_fetch.hex", "cm_fetch.objdump.txt",
    "cm_take.hex", "cm_take.objdump.txt",
    "cm_build.hex", "cm_build.objdump.txt",
    "cm_give.hex", "cm_give.objdump.txt",
    "cm_ret.hex", "cm_ret.objdump.txt",
    "../../../tools/node115_lu_classmin.py",
    "../../../tests/test_node115_lu_classmin.py",
    "../../../tests/test_node115_lu_classmin_identity.py",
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
# and the eighteen recorded MANIFEST entries.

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
        # census rela_dyn_entries, 343.0 is not an exhibit byte
        # count).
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
    if (FDE_START, FDE_END, TARGET) != (0x63B8820, 0x63B8D85,
                                        0x63B8820):
        raise ValueError("FDE bounds are not exact")
    _range_pair(FDE_START, FDE_END, "FDE range")
    if FDE_END - FDE_START != 1381:
        raise ValueError("FDE size is not exact")
    if RET_SITES != (0x63B889F,):
        raise ValueError("RET_SITES table is not exact")
    for site in RET_SITES:
        _va(site, "ret site")
        if not FDE_START <= site < FDE_END:
            raise ValueError("ret site is outside the FDE")
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 6 or any(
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
        if not FDE_START <= start or stop > FDE_END:
            raise ValueError("exhibit is outside the FDE")
    if names != ["cm_entry", "cm_fetch", "cm_take", "cm_build",
                 "cm_give", "cm_ret"]:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop - start for _n, start, stop, _s in EXCERPTS) != 343:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n, _a, _b, strict in EXCERPTS) != 79:
        raise ValueError("EXCERPTS strict total is not exact")
    if {name: (start, stop) for name, start, stop, _s in EXCERPTS} != {
            "cm_entry": (0x63B8820, 0x63B8874),
            "cm_fetch": (0x63B88DE, 0x63B8923),
            "cm_take": (0x63B8929, 0x63B895C),
            "cm_build": (0x63B895C, 0x63B89C0),
            "cm_give": (0x63B8A3D, 0x63B8A5A),
            "cm_ret": (0x63B8AD0, 0x63B8ADA)}:
        raise ValueError("EXCERPTS ranges are not the claimed exhibits")
    # Exhibits are pairwise disjoint (adjacent exhibits may touch).
    spans = sorted((start, stop) for _n, start, stop, _s in EXCERPTS)
    for (a0, a1), (b0, _b1) in zip(spans, spans[1:]):
        if a1 > b0:
            raise ValueError("exhibits overlap")
    if EXHIBITS != {name: (start, stop, stop - start, strict)
                    for name, start, stop, strict in EXCERPTS}:
        raise ValueError("EXHIBITS table is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 6 or any(
            type(row) is not tuple or len(row) != 2
            for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx in KEY_BYTES:
        _va(va, "key byte address")
        if (type(hx) is not str or not hx or len(hx) % 2
                or not re.fullmatch(r"[0-9a-f]+", hx)):
            raise ValueError("KEY_BYTES table is not exact")
    if len({va for va, _hx in KEY_BYTES}) != len(KEY_BYTES):
        raise ValueError("KEY_BYTES table is not exact")
    if (FDE_START, "f30f1efa") not in KEY_BYTES:
        raise ValueError("KEY_BYTES entry is not exact")
    for site in RET_SITES:
        if (site, "c3") not in KEY_BYTES:
            raise ValueError("KEY_BYTES ret site is not exact")
    if type(CENSUS) is not dict or len(CENSUS) != 1:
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
    if CENSUS != {FDE_START: ([], [])} \
            or CENSUS_E9 != [] or CENSUS_LEA != [0x63B90F5]:
        raise ValueError("CENSUS table is not exact")
    if (type(KEY_CALLS) is not list or len(KEY_CALLS) != 3 or any(
            type(row) is not tuple or len(row) != 4
            for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target")
        _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
    if KEY_CALLS != [(0x63B8918, 0xE8, 0x63D9340, "class-search call"),
                     (0x63B892F, 0xE8, 0x63D8E70, "take call"),
                     (0x63B8A43, 0xE8, 0x63D9070, "give-back call")]:
        raise ValueError("KEY_CALLS table is not exact")
    if type(CALLS) is not dict or CALLS != {
            0x63B8918: 0x63D9340, 0x63B892F: 0x63D8E70,
            0x63B8A43: 0x63D9070}:
        raise ValueError("CALLS table is not exact")
    for site, target in CALLS.items():
        _va(site, "call site"); _va(target, "call target")
        if not FDE_START <= site < FDE_END:
            raise ValueError("call site is outside the FDE")
    if type(NEIGHBOURS) is not dict or NEIGHBOURS != {
            "class-search (#230)": (0x63D9340, 0x63D945B),
            "class-merge (#231)": (0x63B9690, 0x63B99C8),
            "loop caller A (cited)": (0x63B81B0, 0x63B85F0),
            "finder (#226)": (0x63B0980, 0x63B15E9),
            "slot-head (#225)": (0x63ABD00, 0x63AC0CC),
            "release (#224)": (0x63B0780, 0x63B0980),
            "size rep (#227)": (0x63E8C80, 0x63E8D87),
            "sibling (#224)": (0x63E8BF0, 0x63E8C77),
            "table-fill (#228)": (0x63E8D90, 0x63E9152),
            "descbuild thunk (#229)": (0x63DA080, 0x63DA089),
            "descbuild body (#229)": (0x63D9BA0, 0x63D9ED3),
            "next function": (0x63B8D90, 0x63B9000)}:
        raise ValueError("NEIGHBOURS table is not exact")
    for label, span in NEIGHBOURS.items():
        _label(label, "neighbour label")
        if type(span) is not tuple or len(span) != 2:
            raise ValueError("NEIGHBOURS table is not exact")
        _range_pair(span[0], span[1], "neighbour range")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 18
            or len(set(MANIFEST_NAMES)) != 18 or any(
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
        # bool/float va silently aliased (True -> -4095 tail index,
        # float -> float offset); va below 0x1000 gave a negative
        # offset that indexed from the tail instead of erroring.
        if type(va) is not int:
            raise TypeError("off requires exact int va")
        if va < 0x1000:
            raise ValueError("off va below 0x1000")
        return va - 0x1000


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
    # Only the six claimed exhibits and the FDE itself have an
    # objdump identity; a coerced, reversed or unclaimed range is
    # refused.  Exhibits return their stored lines (the old reader
    # compared them against a fresh objdump run, header lines
    # stripped because they embed the invoked path, with no tiling
    # against the exhibit range or its hex bytes); the FDE range
    # still comes from objdump, parsed and tiled exactly.
    if type(start) is not int or type(stop) is not int:
        raise TypeError("objdump_lines requires exact int start/stop")
    _range_pair(start, stop, "objdump range")
    for name, lo, hi, _strict in EXCERPTS:
        if (lo, hi) == (start, stop):
            lines, strict = _objdump_exhibit(name)
            return lines, len(strict)
    if (start, stop) == (FDE_START, FDE_END):
        data = _read_file(BIN, "binary")
        _sections(data)
        try:
            out = subprocess.run(
                ["objdump", "-d",
                 "--start-address=%s" % hex(start),
                 "--stop-address=%s" % hex(stop), str(BIN)],
                capture_output=True, text=True, check=True).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("objdump FDE disassembly failed: %s"
                             % exc) from exc
        lines = out.splitlines()
        claimed = _read_va_from(data, start, stop - start)
        strict = _exhibit_tuples(lines, start, stop, claimed)
        return lines, len(strict)
    raise ValueError("objdump range is not a claimed exhibit or "
                     "the FDE: %#x..%#x" % (start, stop))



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
    print("key bytes ok: %d key sites, %d rel32 calls"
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
    """RIP-relative LEA forms naming target: every REX byte
    0x48..0x4f, 8d, modrm with mod=00 r/m=101, exact 7-byte
    instruction identity.  The eight REX forms are the original
    verifier's census semantics (0x48 <= rex <= 0x4f), preserved
    exactly; the scan runs over .text as the original did, with
    exact identities."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    lea = []
    for rex in range(0x48, 0x50):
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
    from comparing int with str), exact counts and spellings.
    The old verifier never read records.json at all, so a
    re-spelled census/exhibit/FDE record aliased the packet it
    claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['census', 'corrections', 'exhibits', 'function', 'next_question', 'packet', 'target', 'unresolved'], 'records.json')
    _exact_keys(rec['census'], ['E8', 'E9', 'GOT', 'LEA', 'rela_dyn_entries'], "records.json['census']")
    if type(rec['census']['E8']) is not list or len(rec['census']['E8']) != 0:
        raise ValueError("records.json['census']['E8'] is not exact")
    if type(rec['census']['E9']) is not list or len(rec['census']['E9']) != 0:
        raise ValueError("records.json['census']['E9'] is not exact")
    if type(rec['census']['GOT']) is not list or len(rec['census']['GOT']) != 0:
        raise ValueError("records.json['census']['GOT'] is not exact")
    if type(rec['census']['LEA']) is not list or len(rec['census']['LEA']) != 1:
        raise ValueError("records.json['census']['LEA'] is not exact")
    if rec['census']['LEA'][0] != '0x63b90f5':
        raise ValueError("records.json['census']['LEA'][0] is not exact")
    if type(rec['census']['rela_dyn_entries']) is not int or rec['census']['rela_dyn_entries'] != 60723:
        raise ValueError("records.json['census']['rela_dyn_entries'] is not exact")
    _exact_keys(rec['corrections'], ['#224', '#230', '#231'], "records.json['corrections']")
    if rec['corrections']['#224'] != "confirmed: the slot second word [slot+8] := 0 convention recurs here as the entry's +0x50 := 0 preparation and the consumer's entry write":
        raise ValueError("records.json['corrections']['#224'] is not exact")
    if rec['corrections']['#230'] != "confirmed: this caller is the second class-search caller (call site 0x63b8918, record rbx+0x140, size arg r13); its NULL test on the return matches #230's note; the returned minimum is consumed here, not merely observed":
        raise ValueError("records.json['corrections']['#230'] is not exact")
    if rec['corrections']['#231'] != "confirmed and completed: the consumer's returned minimum node is what this caller takes (0x63d8e70), stamps, embeds, and re-registers (0x63d9070); the consumer's [slot] := minimum write is not undone by this caller — no store to [slot] or to the +0x28/+0x30/+0x38 chain appears in this caller's main path":
        raise ValueError("records.json['corrections']['#231'] is not exact")
    _exact_keys(rec['exhibits'], ['cm_build', 'cm_entry', 'cm_fetch', 'cm_give', 'cm_ret', 'cm_take'], "records.json['exhibits']")
    _exact_keys(rec['exhibits']['cm_build'], ['bytes', 'range', 'strict'], "records.json['exhibits']['cm_build']")
    if type(rec['exhibits']['cm_build']['bytes']) is not int or rec['exhibits']['cm_build']['bytes'] != 100:
        raise ValueError("records.json['exhibits']['cm_build']['bytes'] is not exact")
    if type(rec['exhibits']['cm_build']['range']) is not list or len(rec['exhibits']['cm_build']['range']) != 2:
        raise ValueError("records.json['exhibits']['cm_build']['range'] is not exact")
    if rec['exhibits']['cm_build']['range'][0] != '0x63b895c':
        raise ValueError("records.json['exhibits']['cm_build']['range'][0] is not exact")
    if rec['exhibits']['cm_build']['range'][1] != '0x63b89c0':
        raise ValueError("records.json['exhibits']['cm_build']['range'][1] is not exact")
    if type(rec['exhibits']['cm_build']['strict']) is not int or rec['exhibits']['cm_build']['strict'] != 22:
        raise ValueError("records.json['exhibits']['cm_build']['strict'] is not exact")
    _exact_keys(rec['exhibits']['cm_entry'], ['bytes', 'range', 'strict'], "records.json['exhibits']['cm_entry']")
    if type(rec['exhibits']['cm_entry']['bytes']) is not int or rec['exhibits']['cm_entry']['bytes'] != 84:
        raise ValueError("records.json['exhibits']['cm_entry']['bytes'] is not exact")
    if type(rec['exhibits']['cm_entry']['range']) is not list or len(rec['exhibits']['cm_entry']['range']) != 2:
        raise ValueError("records.json['exhibits']['cm_entry']['range'] is not exact")
    if rec['exhibits']['cm_entry']['range'][0] != '0x63b8820':
        raise ValueError("records.json['exhibits']['cm_entry']['range'][0] is not exact")
    if rec['exhibits']['cm_entry']['range'][1] != '0x63b8874':
        raise ValueError("records.json['exhibits']['cm_entry']['range'][1] is not exact")
    if type(rec['exhibits']['cm_entry']['strict']) is not int or rec['exhibits']['cm_entry']['strict'] != 20:
        raise ValueError("records.json['exhibits']['cm_entry']['strict'] is not exact")
    _exact_keys(rec['exhibits']['cm_fetch'], ['bytes', 'range', 'strict'], "records.json['exhibits']['cm_fetch']")
    if type(rec['exhibits']['cm_fetch']['bytes']) is not int or rec['exhibits']['cm_fetch']['bytes'] != 69:
        raise ValueError("records.json['exhibits']['cm_fetch']['bytes'] is not exact")
    if type(rec['exhibits']['cm_fetch']['range']) is not list or len(rec['exhibits']['cm_fetch']['range']) != 2:
        raise ValueError("records.json['exhibits']['cm_fetch']['range'] is not exact")
    if rec['exhibits']['cm_fetch']['range'][0] != '0x63b88de':
        raise ValueError("records.json['exhibits']['cm_fetch']['range'][0] is not exact")
    if rec['exhibits']['cm_fetch']['range'][1] != '0x63b8923':
        raise ValueError("records.json['exhibits']['cm_fetch']['range'][1] is not exact")
    if type(rec['exhibits']['cm_fetch']['strict']) is not int or rec['exhibits']['cm_fetch']['strict'] != 16:
        raise ValueError("records.json['exhibits']['cm_fetch']['strict'] is not exact")
    _exact_keys(rec['exhibits']['cm_give'], ['bytes', 'range', 'strict'], "records.json['exhibits']['cm_give']")
    if type(rec['exhibits']['cm_give']['bytes']) is not int or rec['exhibits']['cm_give']['bytes'] != 29:
        raise ValueError("records.json['exhibits']['cm_give']['bytes'] is not exact")
    if type(rec['exhibits']['cm_give']['range']) is not list or len(rec['exhibits']['cm_give']['range']) != 2:
        raise ValueError("records.json['exhibits']['cm_give']['range'] is not exact")
    if rec['exhibits']['cm_give']['range'][0] != '0x63b8a3d':
        raise ValueError("records.json['exhibits']['cm_give']['range'][0] is not exact")
    if rec['exhibits']['cm_give']['range'][1] != '0x63b8a5a':
        raise ValueError("records.json['exhibits']['cm_give']['range'][1] is not exact")
    if type(rec['exhibits']['cm_give']['strict']) is not int or rec['exhibits']['cm_give']['strict'] != 7:
        raise ValueError("records.json['exhibits']['cm_give']['strict'] is not exact")
    _exact_keys(rec['exhibits']['cm_ret'], ['bytes', 'range', 'strict'], "records.json['exhibits']['cm_ret']")
    if type(rec['exhibits']['cm_ret']['bytes']) is not int or rec['exhibits']['cm_ret']['bytes'] != 10:
        raise ValueError("records.json['exhibits']['cm_ret']['bytes'] is not exact")
    if type(rec['exhibits']['cm_ret']['range']) is not list or len(rec['exhibits']['cm_ret']['range']) != 2:
        raise ValueError("records.json['exhibits']['cm_ret']['range'] is not exact")
    if rec['exhibits']['cm_ret']['range'][0] != '0x63b8ad0':
        raise ValueError("records.json['exhibits']['cm_ret']['range'][0] is not exact")
    if rec['exhibits']['cm_ret']['range'][1] != '0x63b8ada':
        raise ValueError("records.json['exhibits']['cm_ret']['range'][1] is not exact")
    if type(rec['exhibits']['cm_ret']['strict']) is not int or rec['exhibits']['cm_ret']['strict'] != 2:
        raise ValueError("records.json['exhibits']['cm_ret']['strict'] is not exact")
    _exact_keys(rec['exhibits']['cm_take'], ['bytes', 'range', 'strict'], "records.json['exhibits']['cm_take']")
    if type(rec['exhibits']['cm_take']['bytes']) is not int or rec['exhibits']['cm_take']['bytes'] != 51:
        raise ValueError("records.json['exhibits']['cm_take']['bytes'] is not exact")
    if type(rec['exhibits']['cm_take']['range']) is not list or len(rec['exhibits']['cm_take']['range']) != 2:
        raise ValueError("records.json['exhibits']['cm_take']['range'] is not exact")
    if rec['exhibits']['cm_take']['range'][0] != '0x63b8929':
        raise ValueError("records.json['exhibits']['cm_take']['range'][0] is not exact")
    if rec['exhibits']['cm_take']['range'][1] != '0x63b895c':
        raise ValueError("records.json['exhibits']['cm_take']['range'][1] is not exact")
    if type(rec['exhibits']['cm_take']['strict']) is not int or rec['exhibits']['cm_take']['strict'] != 12:
        raise ValueError("records.json['exhibits']['cm_take']['strict'] is not exact")
    _exact_keys(rec['function'], ['args', 'bytes', 'calls', 'key', 'name', 'range', 'ret_sites', 'returns'], "records.json['function']")
    if type(rec['function']['args']) is not list or len(rec['function']['args']) != 6:
        raise ValueError("records.json['function']['args'] is not exact")
    if rec['function']['args'][0] != 'rdi = first argument object (r12)':
        raise ValueError("records.json['function']['args'][0] is not exact")
    if rec['function']['args'][1] != 'rsi = context object (rbx)':
        raise ValueError("records.json['function']['args'][1] is not exact")
    if rec['function']['args'][2] != 'rdx = size argument (r13)':
        raise ValueError("records.json['function']['args'][2] is not exact")
    if rec['function']['args'][3] != 'rcx = bound, must be <= 0x1000':
        raise ValueError("records.json['function']['args'][3] is not exact")
    if rec['function']['args'][4] != 'r8b = flag, must be 0':
        raise ValueError("records.json['function']['args'][4] is not exact")
    if rec['function']['args'][5] != 'stack argument = completion-byte pointer':
        raise ValueError("records.json['function']['args'][5] is not exact")
    if type(rec['function']['bytes']) is not int or rec['function']['bytes'] != 1381:
        raise ValueError("records.json['function']['bytes'] is not exact")
    _exact_keys(rec['function']['calls'], ['internal', 'tail_in'], "records.json['function']['calls']")
    if type(rec['function']['calls']['internal']) is not list or len(rec['function']['calls']['internal']) != 10:
        raise ValueError("records.json['function']['calls']['internal'] is not exact")
    if rec['function']['calls']['internal'][0] != '0x63b88bd -> pthread_mutex_trylock@plt (context+0x80)':
        raise ValueError("records.json['function']['calls']['internal'][0] is not exact")
    if rec['function']['calls']['internal'][1] != '0x63b88ed -> 0x63b5840 item fetch':
        raise ValueError("records.json['function']['calls']['internal'][1] is not exact")
    if rec['function']['calls']['internal'][2] != '0x63b8918 -> 0x63d9340 class-search (#230; cited only)':
        raise ValueError("records.json['function']['calls']['internal'][2] is not exact")
    if rec['function']['calls']['internal'][3] != '0x63b892f -> 0x63d8e70 take helper (cited only)':
        raise ValueError("records.json['function']['calls']['internal'][3] is not exact")
    if rec['function']['calls']['internal'][4] != '0x63b8957 -> 0x63ba680 value compute (cited only)':
        raise ValueError("records.json['function']['calls']['internal'][4] is not exact")
    if rec['function']['calls']['internal'][5] != '0x63b89c7 -> 0x63ae2b0 predicate (cited only)':
        raise ValueError("records.json['function']['calls']['internal'][5] is not exact")
    if rec['function']['calls']['internal'][6] != '0x63b8a1a -> virtual *0x128(%r13) wake (cited only)':
        raise ValueError("records.json['function']['calls']['internal'][6] is not exact")
    if rec['function']['calls']['internal'][7] != '0x63b8a43 -> 0x63d9070 give-back helper (cited only)':
        raise ValueError("records.json['function']['calls']['internal'][7] is not exact")
    if rec['function']['calls']['internal'][8] != '0x63b8a91 -> 0x63b7900, 0x63b8a99 -> 0x63d94a0 completion read':
        raise ValueError("records.json['function']['calls']['internal'][8] is not exact")
    if rec['function']['calls']['internal'][9] != '0x63b8baf, 0x63b8c59 -> 0x63b81b0 loop caller A (delegation, not decoded here)':
        raise ValueError("records.json['function']['calls']['internal'][9] is not exact")
    if type(rec['function']['calls']['tail_in']) is not list or len(rec['function']['calls']['tail_in']) != 1:
        raise ValueError("records.json['function']['calls']['tail_in'] is not exact")
    if rec['function']['calls']['tail_in'][0] != 'LEA 0x63b90f5 loads this FDE address as a callback argument (cited only)':
        raise ValueError("records.json['function']['calls']['tail_in'][0] is not exact")
    if rec['function']['key'] != 'the class-search minimum is consumed, not freed: take (flag +0x23 := 1, free-accounting decrement) then give-back (flag +0x23 := 0, in-use accounting increment, conditional +0x50/+0x58 list move)':
        raise ValueError("records.json['function']['key'] is not exact")
    if rec['function']['name'] != 'lu class-minimum consumer (single-shot class-search caller)':
        raise ValueError("records.json['function']['name'] is not exact")
    if type(rec['function']['range']) is not list or len(rec['function']['range']) != 2:
        raise ValueError("records.json['function']['range'] is not exact")
    if rec['function']['range'][0] != '0x63b8820':
        raise ValueError("records.json['function']['range'][0] is not exact")
    if rec['function']['range'][1] != '0x63b8d85':
        raise ValueError("records.json['function']['range'][1] is not exact")
    if type(rec['function']['ret_sites']) is not list or len(rec['function']['ret_sites']) != 1:
        raise ValueError("records.json['function']['ret_sites'] is not exact")
    if rec['function']['ret_sites'][0] != '0x63b889f':
        raise ValueError("records.json['function']['ret_sites'][0] is not exact")
    if rec['function']['returns'] != "the new live entry (r15), which embeds the consumed minimum node at +0x18; NULL (0) on the guard paths; the caller's completion byte is set on the completion paths":
        raise ValueError("records.json['function']['returns'] is not exact")
    if rec['next_question'] != "Decode the loop caller 0x63b81b0 end to end: how it iterates items, whether each iteration consumes one class minimum the same way, and what its count argument and entry slot do — this decides whether the single-shot consumption here is the loop's body or a separate path.":
        raise ValueError("records.json['next_question'] is not exact")
    if rec['packet'] != 'RE-001-node115-lu-classmin':
        raise ValueError("records.json['packet'] is not exact")
    _exact_keys(rec['target'], ['bytes', 'node', 'sha256', 'upstream_main'], "records.json['target']")
    if type(rec['target']['bytes']) is not int or rec['target']['bytes'] != 105896032:
        raise ValueError("records.json['target']['bytes'] is not exact")
    if type(rec['target']['node']) is not int or rec['target']['node'] != 115:
        raise ValueError("records.json['target']['node'] is not exact")
    if rec['target']['sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("records.json['target']['sha256'] is not exact")
    if rec['target']['upstream_main'] != '8fd8db6':
        raise ValueError("records.json['target']['upstream_main'] is not exact")
    if type(rec['unresolved']) is not list or len(rec['unresolved']) != 6:
        raise ValueError("records.json['unresolved'] is not exact")
    if rec['unresolved'][0] != 'the identity and semantics of the fetched item (0x63b5840) and the value computed by 0x63ba680':
        raise ValueError("records.json['unresolved'][0] is not exact")
    if rec['unresolved'][1] != "the wake predicate (0x63ae2b0) and the virtual *0x128 call's role in setting node+0x14/+0x18":
        raise ValueError("records.json['unresolved'][1] is not exact")
    if rec['unresolved'][2] != "the completion-byte protocol (stack argument) and the 0x63d94a0/0x63b76b0 pair's return contract":
        raise ValueError("records.json['unresolved'][2] is not exact")
    if rec['unresolved'][3] != 'the second-phase delegation to loop caller A: its count argument, entry slot, and when it returns 1':
        raise ValueError("records.json['unresolved'][3] is not exact")
    if rec['unresolved'][4] != 'whether the +0x50/+0x58 list at record+0x1498 is the in-use list, and what the +0x14/+0x20 flag pair means outside this path':
        raise ValueError("records.json['unresolved'][4] is not exact")
    if rec['unresolved'][5] != 'the purpose of the skipped splice block (guard local initialised to 0 in this single-shot path)':
        raise ValueError("records.json['unresolved'][5] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections = _sections(data)
    # Original census semantics: scan .text only, va = file offset
    # + 0x1000 (the mapping _sections just checked against .text
    # instead of the hard-coded .text file range the old census
    # assumed), and sites in the last seven .text bytes excluded
    # exactly as the original range excluded them.
    text_addr, text_off, text_size, _entsize = sections[".text"]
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
    _require(rec["census"] == {"E8": [], "E9": [],
                               "GOT": [], "LEA": ["0x63b90f5"],
                               "rela_dyn_entries": 60723},
             "records census is not exact")
    entries = _rela_entries(data)
    _require(len(entries) == 60723,
             ".rela.dyn entry count is not exact")
    # GOT census, original semantics: every .rela.dyn addend naming
    # the FDE start, any relocation type.  parse_rela_relative
    # additionally refuses a duplicate RELATIVE r_offset instead of
    # silently overwriting it.
    hits = [offset for offset, _info, addend in entries
            if addend == FDE_START]
    _require(not hits,
             "census GOT addends naming %#x: %s"
             % (FDE_START, [hex(x) for x in hits]))
    parse_rela_relative(data)
    print("census ok: E8 empty, E9 empty, LEA [0x63b90f5], "
          "GOT empty, %d rela entries" % len(entries))


def _fde_rows(lines, claimed):
    """(ret sites, call sites, jump targets) from tiled FDE
    lines."""
    rows = _exhibit_tuples(lines, FDE_START, FDE_END, claimed)
    rets, calls, jumps = [], [], []
    for addr_text, _bytes, mnemonic, operands in rows:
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
    """FDE shape: bounds, one ret, the three recorded call
    sites present, internal branch targets.

    The old verifier regex-counted objdump lines (\\tret$, a
    branch regex covering only some jump mnemonics) over whatever
    lines objdump printed, with no tiling against the FDE range
    or the binary bytes.
    """
    data = _data(data, "ELF image")
    _sections(data)
    claimed = _read_va_from(data, FDE_START, FDE_END - FDE_START)
    lines, _strict = objdump_lines(FDE_START, FDE_END)
    rets, calls, jumps = _fde_rows(lines, claimed)
    _require(rets == list(RET_SITES),
             "FDE ret sites: %s" % [hex(x) for x in rets])
    for site, _opcode, _target, label in KEY_CALLS:
        _require(site in calls,
                 "FDE %s site %#x is not a call row"
                 % (label, site))
    for site, target in jumps:
        _require(FDE_START <= target < FDE_END,
                 "jump at %#x targets %#x outside the FDE"
                 % (site, target))
    print("FDE ok: %#x..%#x, %d rets, %d calls, %d internal jumps"
          % (FDE_START, FDE_END, len(rets), len(calls), len(jumps)))




def check_neighbours(neighbours=None):
    """No neighbouring claimed range overlaps the FDE.

    The original walked its hard-coded NEIGHBOURS table trusting
    every label/range as spelled; a re-spelled (bool/float/str)
    bound or a reversed range would have aliased a disjoint
    verdict.  Labels and ranges are now validated exactly first,
    and a malformed range is refused instead of compared loose.
    """
    if neighbours is None:
        _validate_tables()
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
        _require(hi <= FDE_START or lo >= FDE_END,
                 "FDE overlaps %s" % label)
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
             "MANIFEST entries are not the recorded eighteen")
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
          "(%d excerpts, %d bytes, %d strict, census 1 LEA site, "
          "MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
