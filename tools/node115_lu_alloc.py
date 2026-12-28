#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-alloc.

Reads only bytes of artifacts/node/115/hl-node. Never executes the node.
Checks: binary size + SHA-256, 5 excerpt regenerations (233 bytes,
61 strict), key-byte/call/lea sites, whole-.text census
(thunk 19 E8 / 0 E9, worker 1 E8 / 1 E9, 0 LEA / 0 GOT for the
thunk 0x636b370..0x636b37c and worker 0x636a680..0x636aad8),
exhibit disjointness/containment, FDE bounds from .eh_frame,
records agreement, MANIFEST hashes.

Exit 0 only when every check passes.  Every entry point reads
through one validated identity reader (below): the ELF section
table, .eh_frame, .rela.dyn, the objdump/hex exhibits, records.json
and the MANIFEST are parsed exactly in-process, the va - 0x1000
mapping is checked against .text instead of assumed (the old
hard-coded TEXT_VA/TEXT_OFF geometry and subprocess objdump /
sha256sum verdicts are gone), FDE bounds are read from .eh_frame
(not an objdump substring), census GOT sites are parsed from
.rela.dyn entries, and symlinked exhibit/binary/manifest paths
are refused.  The merged exact-str fail() and exact-int
read_at(data, va, n) shapes are preserved; extra CLI arguments
are refused instead of ignored.

Usage: python3 tools/node115_lu_alloc.py   (exit 0 = all pass)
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
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-alloc"

EXPECT_SIZE = 105896032
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# name, start VA, end VA, strict mnemonic lines
EXCERPTS = [
    ("al_thunk", 0x636B370, 0x636B37C, 3),
    ("al_head", 0x636A680, 0x636A6B5, 18),
    ("al_scan", 0x636A737, 0x636A75D, 8),
    ("al_fresh", 0x636A8B4, 0x636A8E4, 11),
    ("al_found", 0x636A97E, 0x636A9D0, 21),
]

# address, expected bytes (hex): the four fixed-opcode key sites and
# the nine rel32 call/jump sites (opcode + displacement, exact bytes).
KEY_BYTES = [
    (0x636aa0b, "c3"),
    (0x636a9e7, "49894d00"),
    (0x636aa7d, "4d0fbdc8"),
    (0x636a6ff, "488d35bad03b00"),
    (0x636b377, "e904f3ffff"),
    (0x636a6d0, "e8db700800"),
    (0x63d9803, "e8681bf9ff"),
    (0x636b3a5, "e8d6f2ffff"),
    (0x636a8e4, "e857f8ffff"),
    (0x636a9d0, "e80bf6ffff"),
    (0x636aa15, "e8664c0500"),
    (0x636aab5, "e8c64b0500"),
    (0x636a8be, "e8ad620800"),
]

# (site, opcode, expected target, label) rel32 call/jump sites.
KEY_CALLS = [
    (0x636b377, 0xe9, 0x636a680, "thunk tail jump"),
    (0x636a6d0, 0xe8, 0x63f17b0, "trylock call"),
    (0x63d9803, 0xe8, 0x636b370, "miss-handler thunk call"),
    (0x636b3a5, 0xe8, 0x636a680, "direct worker call"),
    (0x636a8e4, 0xe8, 0x636a140, "fresh helper call"),
    (0x636a9d0, 0xe8, 0x6369fe0, "split helper call"),
    (0x636aa15, 0xe8, 0x63bf680, "contention call 1"),
    (0x636aab5, 0xe8, 0x63bf680, "contention call 2"),
    (0x636a8be, 0xe8, 0x63f0b70, "unlock call"),
]

RIP_TARGETS = []

LEAS = [
    (0x636A6FF, 0x67277C0, ".bss table lea"),
]

# target VA -> (expected E8 sites, expected E9 sites)
CENSUS = {
    0x636B370: ([0x636448f, 0x636454b, 0x6369ec6, 0x63a5625, 0x63a8335, 0x63a83f5, 0x63a8442, 0x63a848d, 0x63a84c5, 0x63b868c, 0x63b8763, 0x63b8790, 0x63c43e9, 0x63c4445, 0x63d7f1b, 0x63d9803, 0x63dafea, 0x63ee1a0, 0x63ee411], []),
    0x636A680: ([0x636B3A5], [0x636B377]),
}

# (start VA, end VA) FDE bounds from .eh_frame: worker and thunk.
FDES = [
    (0x636A680, 0x636AAD8),
    (0x636B370, 0x636B37C),
]

MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "al_thunk.hex", "al_thunk.objdump.txt",
    "al_head.hex", "al_head.objdump.txt",
    "al_scan.hex", "al_scan.objdump.txt",
    "al_fresh.hex", "al_fresh.objdump.txt",
    "al_found.hex", "al_found.objdump.txt",
    "../../../tools/node115_lu_alloc.py",
    "../../../tests/test_node115_lu_alloc.py",
    "../../../tests/test_node115_lu_alloc_identity.py",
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
# and the sixteen recorded MANIFEST entries.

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
        # This packet records exactly one bool fact (large_path);
        # null/float spellings must not alias a recorded fact
        # (19.0 is not thunk_e8_count 19), and the validator pins
        # the bool's exact value and every count's exact int type.
        if type(value) is bool:
            return value
        raise ValueError("%s must carry exact dict/list/str/int/bool "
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
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 5 or any(
            type(row) is not tuple or len(row) != 4
            for row in EXCERPTS)):
        raise ValueError("EXCERPTS table is not exact")
    names = []
    for name, start, stop, strict in EXCERPTS:
        _label(name, "excerpt name")
        if not re.fullmatch(r"al_[a-z]+", name) \
                or name in names:
            raise ValueError("EXCERPTS table is not exact")
        names.append(name)
        _range_pair(start, stop, "excerpt range")
        _int(strict, "excerpt strict count", 1, stop - start)
    if names != ["al_thunk", "al_head", "al_scan",
                 "al_fresh", "al_found"]:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop - start for _n, start, stop, _s in EXCERPTS) != 233:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n, _a, _b, strict in EXCERPTS) != 61:
        raise ValueError("EXCERPTS strict total is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 13 or any(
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
    if type(CENSUS) is not dict or len(CENSUS) != 2:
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
    if sorted(CENSUS) != [0x636A680, 0x636B370]:
        raise ValueError("CENSUS targets are not exact")
    if sum(len(pair[0]) for pair in CENSUS.values()) != 20 \
            or sum(len(pair[1]) for pair in CENSUS.values()) != 1:
        raise ValueError("CENSUS totals are not exact")
    for table, want, what in ((KEY_CALLS, 9, "KEY_CALLS"),
                              (RIP_TARGETS, 0, "RIP_TARGETS"),
                              (LEAS, 1, "LEAS")):
        if (type(table) is not list or len(table) != want or any(
                type(row) is not tuple for row in table)):
            raise ValueError("%s table is not exact" % what)
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target")
        _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
        want = (bytes([opcode])
                + struct.pack("<i", target - site - 5)).hex()
        if (site, want) not in KEY_BYTES:
            raise ValueError("KEY_CALLS/KEY_BYTES disagree")
    if len({row[0] for row in KEY_CALLS}) != len(KEY_CALLS):
        raise ValueError("KEY_CALLS table is not exact")
    for site, length, target, label in RIP_TARGETS:
        _va(site, "rip site"); _va(target, "rip target")
        _label(label, "rip label")
        _int(length, "rip instruction length", 5, 15)
    for site, target, label in LEAS:
        _va(site, "lea site"); _va(target, "lea target")
        _label(label, "lea label")
    # Exhibits are pairwise disjoint and contained in the worker/thunk
    # FDE (the old verifier checked this only inside main(), after
    # trusting every exhibit spelling it had already read).
    spans = sorted((start, stop) for _n, start, stop, _s in EXCERPTS)
    for (a0, a1), (b0, _b1) in zip(spans, spans[1:]):
        if a1 > b0:
            raise ValueError("exhibits overlap")
    for start, stop in spans:
        if not ((0x636A680 <= start and stop <= 0x636AAD8)
                or (0x636B370 <= start and stop <= 0x636B37C)):
            raise ValueError("exhibit outside worker/thunk FDE")
    if (type(FDES) is not list or len(FDES) != 2 or any(
            type(row) is not tuple or len(row) != 2 for row in FDES)):
        raise ValueError("FDES table is not exact")
    for lo, hi in FDES:
        _range_pair(lo, hi, "FDE range")
    if sorted(FDES) != [(0x636A680, 0x636AAD8), (0x636B370, 0x636B37C)]:
        raise ValueError("FDES table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 16
            or len(set(MANIFEST_NAMES)) != 16 or any(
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
    if type(msg) is not str:
        raise ValueError("fail requires exact str message")
    print("verifier: FAIL: %s" % msg)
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
    # The old reader derived offsets from the section table but never
    # checked the va - 0x1000 mapping its exhibits assume, nor that
    # .text is non-empty/forward.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


def parse_sections(data):
    """{name: (addr, offset, size)} for .text and .rela.dyn, as before,
    but the whole section table is validated first: the old reader
    asserted only the ELF magic, unpacked truncated headers into bare
    struct.error, let duplicate section names overwrite each other,
    and decoded names past the string table."""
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
    # The old va_bytes closure sliced with unchecked va/n: a bool or
    # float aliased, a negative offset wrapped to the file tail, and
    # a short read past EOF returned truncated bytes silently.  The
    # binary was also opened by path, following any symlink.
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read_va requires exact int va and positive int n")
    _va(va, "virtual address")
    return _read_va_from(_read_file(BIN, "binary"), va, n)


def read(va, n):
    """Bytes at VA, as before, but exact: the merged slice refused
    bool/float va/n and out-of-bounds ranges; the image itself is
    now read symlink-free and the range must lie inside .text
    (a va below .text no longer slices from the file tail)."""
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read requires exact int va and positive int n")
    _va(va, "virtual address")
    return _read_va_from(_read_file(BIN, "binary"), va, n)


def read_at(data, va, n):
    """Bytes at VA in an exact image, as before, but exact: the
    merged slice refused bool/float va/n and out-of-bounds ranges;
    the image itself must now be exact bytes/bytearray (a str or
    list no longer slices into a plausible-looking result)."""
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read_at requires exact int va and positive int n")
    data = _data(data, "ELF image")
    off = va - 0x1000
    if off < 0 or off + n > len(data):
        raise ValueError("read_at range out of bounds")
    return data[off:off + n]


def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: space-separated lowercase byte pairs, one
    trailing newline, no extra token.  The old reader joined every
    whitespace-separated token and bytes.fromhex accepted upper
    case, so trailing or re-spelled exhibits aliased the recorded
    bytes."""
    text = _decode_text(raw, what)
    if not re.fullmatch(r"[0-9a-f]{2}(?: [0-9a-f]{2})*\n", text):
        raise ValueError("%s is not exact lowercase hex" % what)
    return bytes.fromhex(text[:-1].replace(" ", ""))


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
    # Only the five claimed excerpts have an objdump identity; a
    # coerced, reversed or unclaimed range is refused.
    if type(start) is not int or type(stop) is not int:
        raise TypeError("objdump_lines requires exact int start/stop")
    _range_pair(start, stop, "objdump range")
    for name, lo, hi, _strict in EXCERPTS:
        if (lo, hi) == (start, stop):
            lines, strict = _objdump_exhibit(name)
            return lines, len(strict)
    raise ValueError("objdump range is not a claimed excerpt: "
                     "%#x..%#x" % (start, stop))


def strict_count(objdump_path):
    """Strict mnemonic lines in one exhibit, as before, but every
    line must be an exact instruction/continuation tiling its
    neighbours and the path is read without following symlinks:
    the old counter split on tabs, counted any line whose third
    field started with a letter, and silently ignored the rest."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    lines = text.splitlines()
    if not lines:
        raise ValueError("objdump exhibit is empty")
    # Tile against the exhibit's own first/last addresses using the
    # merged tuples; claimed-range tiling is _objdump_exhibit's job.
    first = parse_line(lines[0])
    if first is None:
        raise ValueError("objdump exhibit does not start with an "
                         "instruction")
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
        got = _read_va_from(data, va, len(hx) // 2).hex()
        _require(got == hx,
                 "key bytes at %#x: %s != %s" % (va, got, hx))
    for site, opcode, target, label in KEY_CALLS:
        b = _read_va_from(data, site, 5)
        _require(b[0] == opcode,
                 "%s at %#x: opcode %#x != %#x"
                 % (label, site, b[0], opcode))
        got = site + 5 + struct.unpack("<i", b[1:5])[0]
        _require(got == target,
                 "%s at %#x: target %#x != %#x"
                 % (label, site, got, target))
    for site, length, target, label in RIP_TARGETS:
        b = _read_va_from(data, site, length)
        disp = struct.unpack("<i", b[length - 4:length])[0]
        _require(site + length + disp == target,
                 "%s at %#x: rip target mismatch" % (label, site))
    for site, target, label in LEAS:
        b = _read_va_from(data, site, 7)
        _require(b[1] == 0x8D and b[2] & 0xC7 == 0x05,
                 "%s at %#x: not a rip-relative lea" % (label, site))
        disp = struct.unpack("<i", b[3:7])[0]
        _require(site + 7 + disp == target,
                 "%s at %#x: lea target mismatch" % (label, site))
    print("key bytes ok: %d calls, %d opcodes, %d leas"
          % (len(KEY_CALLS), 4, len(LEAS)))

def scan_targets(text, text_addr, op, target):
    """Whole-.text rel32 census for one target, as before, but the
    image/opcode/target identities are exact and a candidate opcode
    in the last four bytes is truncated input, not a struct.error
    or a silently wrapped slice."""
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
    """RIP-relative LEA forms naming target: REX 48/49/4c/4d, 8d,
    modrm with mod=00 r/m=101, exact 7-byte instruction identity
    (the old scan's four-REX shape, preserved)."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    lea = []
    for rex in (0x48, 0x49, 0x4C, 0x4D):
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
    """(r_offset, r_info, r_addend) rows of .rela.dyn.  The old loop
    stepped range(0, len-23, 24), silently ignoring a trailing
    partial entry and never checking the entry size."""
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
    The old verifier never read records.json at all."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['arg_convention', 'base_commit', 'binary_sha256', 'census', 'corrections_to_earlier_packets', 'exhibits', 'lock_protocol', 'miss_handler_call', 'mode_out', 'next_question', 'return_contract', 'size_class', 'thunk_fde', 'worker_fde'], "records.json")
    if type(rec['arg_convention']) is not list or len(rec['arg_convention']) != 4:
        raise ValueError("records['arg_convention'] is not exact")
    if rec['arg_convention'][0] != 'thunk: (thread, pool, size, align_arg, _) -> worker (thread, pool, size, align_arg, 0)':
        raise ValueError("records['arg_convention'][0] is not exact")
    if rec['arg_convention'][1] != 'worker: (thread, pool, size, align_arg, mode_ptr)':
        raise ValueError("records['arg_convention'][1] is not exact")
    if rec['arg_convention'][2] != 'miss-handler call: (thread, *record, 0x200000, 0x40) via thunk, mode forced 0':
        raise ValueError("records['arg_convention'][2] is not exact")
    if rec['arg_convention'][3] != 'direct call: (thread, pool, 0x80, 0x80, stack_out_ptr) at 0x636b3a5':
        raise ValueError("records['arg_convention'][3] is not exact")
    if rec['base_commit'] != '8fd8db6':
        raise ValueError("records['base_commit'] is not exact")
    if rec['binary_sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("records['binary_sha256'] is not exact")
    _exact_keys(rec['census'], ['rela_dyn_entries', 'thunk_e8', 'thunk_e8_count', 'thunk_e9', 'thunk_got', 'thunk_lea', 'worker_e8', 'worker_e8_count', 'worker_e9', 'worker_e9_note', 'worker_got', 'worker_lea'], "records['census']")
    if type(rec['census']['rela_dyn_entries']) is not int or rec['census']['rela_dyn_entries'] != 60723:
        raise ValueError("records['census']['rela_dyn_entries'] is not exact")
    if type(rec['census']['thunk_e8']) is not list or len(rec['census']['thunk_e8']) != 19:
        raise ValueError("records['census']['thunk_e8'] is not exact")
    if rec['census']['thunk_e8'][0] != '0x636448f':
        raise ValueError("records['census']['thunk_e8'][0] is not exact")
    if rec['census']['thunk_e8'][1] != '0x636454b':
        raise ValueError("records['census']['thunk_e8'][1] is not exact")
    if rec['census']['thunk_e8'][2] != '0x6369ec6':
        raise ValueError("records['census']['thunk_e8'][2] is not exact")
    if rec['census']['thunk_e8'][3] != '0x63a5625':
        raise ValueError("records['census']['thunk_e8'][3] is not exact")
    if rec['census']['thunk_e8'][4] != '0x63a8335':
        raise ValueError("records['census']['thunk_e8'][4] is not exact")
    if rec['census']['thunk_e8'][5] != '0x63a83f5':
        raise ValueError("records['census']['thunk_e8'][5] is not exact")
    if rec['census']['thunk_e8'][6] != '0x63a8442':
        raise ValueError("records['census']['thunk_e8'][6] is not exact")
    if rec['census']['thunk_e8'][7] != '0x63a848d':
        raise ValueError("records['census']['thunk_e8'][7] is not exact")
    if rec['census']['thunk_e8'][8] != '0x63a84c5':
        raise ValueError("records['census']['thunk_e8'][8] is not exact")
    if rec['census']['thunk_e8'][9] != '0x63b868c':
        raise ValueError("records['census']['thunk_e8'][9] is not exact")
    if rec['census']['thunk_e8'][10] != '0x63b8763':
        raise ValueError("records['census']['thunk_e8'][10] is not exact")
    if rec['census']['thunk_e8'][11] != '0x63b8790':
        raise ValueError("records['census']['thunk_e8'][11] is not exact")
    if rec['census']['thunk_e8'][12] != '0x63c43e9':
        raise ValueError("records['census']['thunk_e8'][12] is not exact")
    if rec['census']['thunk_e8'][13] != '0x63c4445':
        raise ValueError("records['census']['thunk_e8'][13] is not exact")
    if rec['census']['thunk_e8'][14] != '0x63d7f1b':
        raise ValueError("records['census']['thunk_e8'][14] is not exact")
    if rec['census']['thunk_e8'][15] != '0x63d9803':
        raise ValueError("records['census']['thunk_e8'][15] is not exact")
    if rec['census']['thunk_e8'][16] != '0x63dafea':
        raise ValueError("records['census']['thunk_e8'][16] is not exact")
    if rec['census']['thunk_e8'][17] != '0x63ee1a0':
        raise ValueError("records['census']['thunk_e8'][17] is not exact")
    if rec['census']['thunk_e8'][18] != '0x63ee411':
        raise ValueError("records['census']['thunk_e8'][18] is not exact")
    if type(rec['census']['thunk_e8_count']) is not int or rec['census']['thunk_e8_count'] != 19:
        raise ValueError("records['census']['thunk_e8_count'] is not exact")
    if type(rec['census']['thunk_e9']) is not list or len(rec['census']['thunk_e9']) != 0:
        raise ValueError("records['census']['thunk_e9'] is not exact")
    if type(rec['census']['thunk_got']) is not list or len(rec['census']['thunk_got']) != 0:
        raise ValueError("records['census']['thunk_got'] is not exact")
    if type(rec['census']['thunk_lea']) is not list or len(rec['census']['thunk_lea']) != 0:
        raise ValueError("records['census']['thunk_lea'] is not exact")
    if type(rec['census']['worker_e8']) is not list or len(rec['census']['worker_e8']) != 1:
        raise ValueError("records['census']['worker_e8'] is not exact")
    if rec['census']['worker_e8'][0] != '0x636b3a5':
        raise ValueError("records['census']['worker_e8'][0] is not exact")
    if type(rec['census']['worker_e8_count']) is not int or rec['census']['worker_e8_count'] != 1:
        raise ValueError("records['census']['worker_e8_count'] is not exact")
    if type(rec['census']['worker_e9']) is not list or len(rec['census']['worker_e9']) != 1:
        raise ValueError("records['census']['worker_e9'] is not exact")
    if rec['census']['worker_e9'][0] != '0x636b377':
        raise ValueError("records['census']['worker_e9'][0] is not exact")
    if rec['census']['worker_e9_note'] != "the thunk's own tail jump; not a separate caller":
        raise ValueError("records['census']['worker_e9_note'] is not exact")
    if type(rec['census']['worker_got']) is not list or len(rec['census']['worker_got']) != 0:
        raise ValueError("records['census']['worker_got'] is not exact")
    if type(rec['census']['worker_lea']) is not list or len(rec['census']['worker_lea']) != 0:
        raise ValueError("records['census']['worker_lea'] is not exact")
    if type(rec['corrections_to_earlier_packets']) is not list or len(rec['corrections_to_earlier_packets']) != 3:
        raise ValueError("records['corrections_to_earlier_packets'] is not exact")
    if rec['corrections_to_earlier_packets'][0] != "#215 extended: the 0x636b370 call target is a 12B thunk, not the allocator body; it forces the worker's 5th argument to 0 and tail-jumps to 0x636a680":
        raise ValueError("records['corrections_to_earlier_packets'][0] is not exact")
    if rec['corrections_to_earlier_packets'][1] != "#215 refined: the allocator's pool object fields (+0x20 contention arg, +0x60 mutex, +0x88 contended byte, +0x48/+0x50/+0x58 accounting) differ from the miss-handler record's (+0x30/+0x38/+0x40); the allocator operates on the pool object (*record), not the record itself":
        raise ValueError("records['corrections_to_earlier_packets'][1] is not exact")
    if rec['corrections_to_earlier_packets'][2] != '#215 confirmed: miss-handler call passes (thread, *record, 0x200000, 0x40); worker returns a block pointer stored into the directory slot':
        raise ValueError("records['corrections_to_earlier_packets'][2] is not exact")
    _exact_keys(rec['exhibits'], ['al_found', 'al_fresh', 'al_head', 'al_scan', 'al_thunk'], "records['exhibits']")
    _exact_keys(rec['exhibits']['al_found'], ['bytes', 'range', 'strict'], "records['exhibits']['al_found']")
    if type(rec['exhibits']['al_found']['bytes']) is not int or rec['exhibits']['al_found']['bytes'] != 82:
        raise ValueError("records['exhibits']['al_found']['bytes'] is not exact")
    if type(rec['exhibits']['al_found']['range']) is not list or len(rec['exhibits']['al_found']['range']) != 2:
        raise ValueError("records['exhibits']['al_found']['range'] is not exact")
    if rec['exhibits']['al_found']['range'][0] != '0x636a97e':
        raise ValueError("records['exhibits']['al_found']['range'][0] is not exact")
    if rec['exhibits']['al_found']['range'][1] != '0x636a9d0':
        raise ValueError("records['exhibits']['al_found']['range'][1] is not exact")
    if type(rec['exhibits']['al_found']['strict']) is not int or rec['exhibits']['al_found']['strict'] != 21:
        raise ValueError("records['exhibits']['al_found']['strict'] is not exact")
    _exact_keys(rec['exhibits']['al_fresh'], ['bytes', 'range', 'strict'], "records['exhibits']['al_fresh']")
    if type(rec['exhibits']['al_fresh']['bytes']) is not int or rec['exhibits']['al_fresh']['bytes'] != 48:
        raise ValueError("records['exhibits']['al_fresh']['bytes'] is not exact")
    if type(rec['exhibits']['al_fresh']['range']) is not list or len(rec['exhibits']['al_fresh']['range']) != 2:
        raise ValueError("records['exhibits']['al_fresh']['range'] is not exact")
    if rec['exhibits']['al_fresh']['range'][0] != '0x636a8b4':
        raise ValueError("records['exhibits']['al_fresh']['range'][0] is not exact")
    if rec['exhibits']['al_fresh']['range'][1] != '0x636a8e4':
        raise ValueError("records['exhibits']['al_fresh']['range'][1] is not exact")
    if type(rec['exhibits']['al_fresh']['strict']) is not int or rec['exhibits']['al_fresh']['strict'] != 11:
        raise ValueError("records['exhibits']['al_fresh']['strict'] is not exact")
    _exact_keys(rec['exhibits']['al_head'], ['bytes', 'range', 'strict'], "records['exhibits']['al_head']")
    if type(rec['exhibits']['al_head']['bytes']) is not int or rec['exhibits']['al_head']['bytes'] != 53:
        raise ValueError("records['exhibits']['al_head']['bytes'] is not exact")
    if type(rec['exhibits']['al_head']['range']) is not list or len(rec['exhibits']['al_head']['range']) != 2:
        raise ValueError("records['exhibits']['al_head']['range'] is not exact")
    if rec['exhibits']['al_head']['range'][0] != '0x636a680':
        raise ValueError("records['exhibits']['al_head']['range'][0] is not exact")
    if rec['exhibits']['al_head']['range'][1] != '0x636a6b5':
        raise ValueError("records['exhibits']['al_head']['range'][1] is not exact")
    if type(rec['exhibits']['al_head']['strict']) is not int or rec['exhibits']['al_head']['strict'] != 18:
        raise ValueError("records['exhibits']['al_head']['strict'] is not exact")
    _exact_keys(rec['exhibits']['al_scan'], ['bytes', 'range', 'strict'], "records['exhibits']['al_scan']")
    if type(rec['exhibits']['al_scan']['bytes']) is not int or rec['exhibits']['al_scan']['bytes'] != 38:
        raise ValueError("records['exhibits']['al_scan']['bytes'] is not exact")
    if type(rec['exhibits']['al_scan']['range']) is not list or len(rec['exhibits']['al_scan']['range']) != 2:
        raise ValueError("records['exhibits']['al_scan']['range'] is not exact")
    if rec['exhibits']['al_scan']['range'][0] != '0x636a737':
        raise ValueError("records['exhibits']['al_scan']['range'][0] is not exact")
    if rec['exhibits']['al_scan']['range'][1] != '0x636a75d':
        raise ValueError("records['exhibits']['al_scan']['range'][1] is not exact")
    if type(rec['exhibits']['al_scan']['strict']) is not int or rec['exhibits']['al_scan']['strict'] != 8:
        raise ValueError("records['exhibits']['al_scan']['strict'] is not exact")
    _exact_keys(rec['exhibits']['al_thunk'], ['bytes', 'range', 'strict'], "records['exhibits']['al_thunk']")
    if type(rec['exhibits']['al_thunk']['bytes']) is not int or rec['exhibits']['al_thunk']['bytes'] != 12:
        raise ValueError("records['exhibits']['al_thunk']['bytes'] is not exact")
    if type(rec['exhibits']['al_thunk']['range']) is not list or len(rec['exhibits']['al_thunk']['range']) != 2:
        raise ValueError("records['exhibits']['al_thunk']['range'] is not exact")
    if rec['exhibits']['al_thunk']['range'][0] != '0x636b370':
        raise ValueError("records['exhibits']['al_thunk']['range'][0] is not exact")
    if rec['exhibits']['al_thunk']['range'][1] != '0x636b37c':
        raise ValueError("records['exhibits']['al_thunk']['range'][1] is not exact")
    if type(rec['exhibits']['al_thunk']['strict']) is not int or rec['exhibits']['al_thunk']['strict'] != 3:
        raise ValueError("records['exhibits']['al_thunk']['strict'] is not exact")
    _exact_keys(rec['lock_protocol'], ['accounting', 'contention', 'mutex', 'unlock_clears'], "records['lock_protocol']")
    if rec['lock_protocol']['accounting'] != '[pool+0x58]++ on every hold; if thread != [pool+0x50] then [pool+0x48]++ and [pool+0x50] = thread':
        raise ValueError("records['lock_protocol']['accounting'] is not exact")
    if rec['lock_protocol']['contention'] != 'trylock fail -> contention helper 0x63bf680(pool+0x20), set [pool+0x88] = 1, proceed as if locked':
        raise ValueError("records['lock_protocol']['contention'] is not exact")
    if rec['lock_protocol']['mutex'] != 'pool+0x60':
        raise ValueError("records['lock_protocol']['mutex'] is not exact")
    if rec['lock_protocol']['unlock_clears'] != '[pool+0x88] = 0 before every unlock':
        raise ValueError("records['lock_protocol']['unlock_clears'] is not exact")
    _exact_keys(rec['miss_handler_call'], ['align', 'index', 'large_path', 'rounded_size', 'scan_range', 'site', 'size', 'total', 'total_minus_16'], "records['miss_handler_call']")
    if rec['miss_handler_call']['align'] != '0x40':
        raise ValueError("records['miss_handler_call']['align'] is not exact")
    if type(rec['miss_handler_call']['index']) is not int or rec['miss_handler_call']['index'] != 65:
        raise ValueError("records['miss_handler_call']['index'] is not exact")
    if type(rec['miss_handler_call']['large_path']) is not bool or rec['miss_handler_call']['large_path'] is not True:
        raise ValueError("records['miss_handler_call']['large_path'] is not exact")
    if rec['miss_handler_call']['rounded_size'] != '0x200000':
        raise ValueError("records['miss_handler_call']['rounded_size'] is not exact")
    if type(rec['miss_handler_call']['scan_range']) is not list or len(rec['miss_handler_call']['scan_range']) != 2:
        raise ValueError("records['miss_handler_call']['scan_range'] is not exact")
    if rec['miss_handler_call']['scan_range'][0] != 'pool+0x4b8':
        raise ValueError("records['miss_handler_call']['scan_range'][0] is not exact")
    if rec['miss_handler_call']['scan_range'][1] != 'pool+0xf28':
        raise ValueError("records['miss_handler_call']['scan_range'][1] is not exact")
    if rec['miss_handler_call']['site'] != '0x63d9803':
        raise ValueError("records['miss_handler_call']['site'] is not exact")
    if rec['miss_handler_call']['size'] != '0x200000':
        raise ValueError("records['miss_handler_call']['size'] is not exact")
    if rec['miss_handler_call']['total'] != '0x200040':
        raise ValueError("records['miss_handler_call']['total'] is not exact")
    if rec['miss_handler_call']['total_minus_16'] != '0x200030':
        raise ValueError("records['miss_handler_call']['total_minus_16'] is not exact")
    _exact_keys(rec['mode_out'], ['when', 'witness'], "records['mode_out']")
    if rec['mode_out']['when'] != 'worker arg5 != 0: [arg5] = [block+0x20]; skipped when 0 (all thunk callers)':
        raise ValueError("records['mode_out']['when'] is not exact")
    if rec['mode_out']['witness'] != 'direct caller 0x636b380 reads its stack out-slot and splices low 12 bits into [ret+0x10]':
        raise ValueError("records['mode_out']['witness'] is not exact")
    if rec['next_question'] != 'Decode the 0x63ac480 slot-claim helper end to end: what it does with a pool slot pointer, what its nonzero return is, and how it detaches the block it returns.':
        raise ValueError("records['next_question'] is not exact")
    _exact_keys(rec['return_contract'], ['fresh_null', 'non_null'], "records['return_contract']")
    if rec['return_contract']['fresh_null'] != '0x636a140 returns NULL -> worker unlocks and returns NULL':
        raise ValueError("records['return_contract']['fresh_null'] is not exact")
    if rec['return_contract']['non_null'] != "aligned value derived from the block's +0x8 word, rounded up to the arg4 alignment":
        raise ValueError("records['return_contract']['non_null'] is not exact")
    _exact_keys(rec['size_class'], ['array', 'end', 'index_large', 'index_limit', 'index_small', 'split'], "records['size_class']")
    if rec['size_class']['array'] != 'pool+0xa8..pool+0xf28, 16B entries':
        raise ValueError("records['size_class']['array'] is not exact")
    if rec['size_class']['end'] != 'pool+0xf28':
        raise ValueError("records['size_class']['end'] is not exact")
    if rec['size_class']['index_large'] != 'bsr path: edx = (masked bits) + 4*bsr - 23; miss-handler call -> 65':
        raise ValueError("records['size_class']['index_large'] is not exact")
    if rec['size_class']['index_limit'] != 'index > 0xe7 skips the scan and goes to the fresh path':
        raise ValueError("records['size_class']['index_limit'] is not exact")
    if rec['size_class']['index_small'] != 'byte from .bss table 0x67277c0 at index (total-9)>>3':
        raise ValueError("records['size_class']['index_small'] is not exact")
    if rec['size_class']['split'] != 'total-16 > 0x1000 -> large path, else small path':
        raise ValueError("records['size_class']['split'] is not exact")
    _exact_keys(rec['thunk_fde'], ['end', 'size_bytes', 'start'], "records['thunk_fde']")
    if rec['thunk_fde']['end'] != '0x636b37c':
        raise ValueError("records['thunk_fde']['end'] is not exact")
    if type(rec['thunk_fde']['size_bytes']) is not int or rec['thunk_fde']['size_bytes'] != 12:
        raise ValueError("records['thunk_fde']['size_bytes'] is not exact")
    if rec['thunk_fde']['start'] != '0x636b370':
        raise ValueError("records['thunk_fde']['start'] is not exact")
    _exact_keys(rec['worker_fde'], ['end', 'ret', 'size_bytes', 'start'], "records['worker_fde']")
    if rec['worker_fde']['end'] != '0x636aad8':
        raise ValueError("records['worker_fde']['end'] is not exact")
    if rec['worker_fde']['ret'] != '0x636aa0b':
        raise ValueError("records['worker_fde']['ret'] is not exact")
    if type(rec['worker_fde']['size_bytes']) is not int or rec['worker_fde']['size_bytes'] != 1112:
        raise ValueError("records['worker_fde']['size_bytes'] is not exact")
    if rec['worker_fde']['start'] != '0x636a680':
        raise ValueError("records['worker_fde']['start'] is not exact")
    return rec

def check_census(data):
    data = _data(data, "ELF image")
    sections = _sections(data)
    text_addr, text_off, text_size, _entsize = sections[".text"]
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
        _require(not lea,
                 "census LEA %#x: %s" % (target, [hex(x) for x in lea]))
    entries = _rela_entries(data)
    _require(all(addend not in CENSUS
                 for _offset, _info, addend in entries),
             ".rela.dyn GOT addend names a census target")
    _require(len(entries) == 60723
             and rec["census"]["rela_dyn_entries"] == 60723,
             ".rela.dyn entry count is not exact")
    print("census ok: thunk 19 E8, worker 1 E8 + 1 E9, 0 LEA/GOT, %d rela entries"
          % len(entries))


def check_fde(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    sections = _sections(data)
    eh_addr, eh_off, eh_size, _entsize = sections[".eh_frame"]
    fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
    for lo, hi in FDES:
        _require([fde for fde in fdes if fde[0] == lo] == [(lo, hi)],
                 "FDE bounds %#x..%#x not found exactly once"
                 % (lo, hi))
    print("FDE bounds ok: %d FDEs" % len(FDES))


def check_manifest():
    # Read and recompute the MANIFEST ourselves: the old check
    # skipped blank lines, split each remaining line unchecked
    # (bare ValueError on a malformed one), followed symlinks, let
    # paths escape the packet, and never checked that the entry
    # set was the recorded one.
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
        check_census(data)
        check_fde(data)
        check_manifest()
    except ValueError as exc:
        print("FAIL: %s" % exc)
        return 1
    print("verifier: all checks passed (%d excerpts, %d bytes, "
          "%d strict, census 20/1 E8/E9 sites, MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
