#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-descbuild.

Byte reads only; the node binary is never executed. Checks:
binary SHA/size, exhibit bytes, strict counts, thunk/body FDE
bounds from .eh_frame plus endbr64 at both entries, thunk jmp
to the body, RIP-relative .rodata constant loads and values,
first-loop/main-loop constants, single ret site, zero calls
inside the body with every body jump target internal (objdump
of the whole 819-byte body), census (thunk 1 direct E8 caller,
body 1 direct E8 caller + 1 E9 jumper, GOT empty for both
starts over 60,723 .rela.dyn entries), the arithmetic
simulation of the decoded loop structure (pure integer
arithmetic over the disassembled branch bounds, reproducing
header counters [34, 39, 232, 8], 198 flagged, 172 eligible,
tail 2^62), disjointness from neighbouring claimed ranges,
records.json and MANIFEST coverage (16 entries). Exit 0 only
when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by readelf output and loose
regexes (the old verifier trusted its section walk with no
section-table bounds, name-string-table, duplicate-section-
name, .rela.dyn entry-size or trailing-partial-entry check,
whitespace-joined the hex exhibits so upper-case/spaced/
re-wrapped spellings aliased the recorded bytes, counted
strict lines by regex with no tiling against the exhibit
range or its hex bytes, regex-counted body calls/jumps over
objdump output with no address, byte-column or rel32
identity, trusted records.json not at all, and checked the
MANIFEST by entry count and names only, never digests or
order, with lines split unchecked and paths able to escape
the packet), the va - 0x1000 mapping is checked against
.text instead of assumed, the .rodata VA-as-file-offset reads
are checked against the section table instead of assumed,
and symlinked exhibit/binary/records/manifest paths are
refused. text_off(va) and fail(msg) keep their exact merged
shapes (exact int va / va-below-0x1000 gate, exact str
message), records.json is validated exactly (float/null/bool
spellings are refused; this packet records no such fact), a
str PACKET assignment is accepted exactly as before, and
main() takes no argv, exactly as the original. Census
semantics are the original verifier's, preserved exactly:
E8/E9 sites are found by scanning the hard-coded .text slice
(file offset 0x1418300, size 0x4fd7700, VA base 0x1419300,
now required to match the ELF .text section exactly) for the
opcode byte with the original pos + 5 <= len(text) bound (a
candidate in the last four bytes is not scanned; one ending
exactly at the slice end is), the GOT census counts every
.rela.dyn addend naming the thunk or body start, any
relocation type, and no LEA census is claimed (records.json
records LEA [] for both starts; the original verifier never
scanned for LEA sites and neither does this one). The five
exhibits are excerpts (429 bytes: the whole 9-byte thunk plus
four body excerpts), so no whole-body exhibit tiling is
claimed; the exhibited jumps are read from tiled exhibit
rows and the single ret at 0x63d9ed2, outside the exhibits,
is pinned by key bytes.

Usage: python3 tools/node115_lu_descbuild.py
(exit 0 = all pass)
"""

import hashlib
import json
import math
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
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-descbuild"
HERE = os.path.dirname(os.path.abspath(__file__))

EXPECT_SIZE = 105896032
TARGET_SIZE = EXPECT_SIZE
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA = EXPECT_SHA
THUNK_START = 0x63DA080
THUNK_END = 0x63DA089
BODY_START = 0x63D9BA0
BODY_END = 0x63D9ED3
FDE_START = BODY_START
FDE_END = BODY_END
TARGET = BODY_START
RET_SITES = (0x63D9ED2,)
RET_SITE = RET_SITES[0]
THUNK_CALLERS = (0x634ED44,)
BODY_CALLERS = (0x634C2A5,)
BODY_JUMPERS = (0x63DA084,)
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
EXPECT_RELA = 60723
NEIGHBOURS = {
    "table-fill (#228)": (0x63E8D90, 0x63E9152),
    "size rep (#227)": (0x63E8C80, 0x63E8D87),
    "sibling (#224)": (0x63E8BF0, 0x63E8C77),
    "finder (#226)": (0x63B0980, 0x63B15E9),
    "slot-head (#225)": (0x63ABD00, 0x63AC0CC),
    "table-fill caller": (0x634ECE0, 0x634F09D),
    "second body caller": (0x6349BE0, 0x634EB7C),
}
EXCERPTS = [('db_thunk', 0x63DA080, 0x63DA089, 2), ('db_entry', 0x63D9BA0, 0x63D9C08, 23), ('db_first', 0x63D9C08, 0x63D9C78, 28), ('db_main', 0x63D9D10, 0x63D9D53, 15), ('db_final', 0x63D9E3F, 0x63D9EC8, 30)]
EXHIBITS = {name: (start, stop, stop - start, strict)
            for name, start, stop, strict in EXCERPTS}
KEY_BYTES = [(0x63DA080, 'f30f1efa'), (0x63D9BA0, 'f30f1efa'), (0x63D9BB4, '41ba02000000'), (0x63D9C83, '41bb05000000'), (0x63D9C89, 'be06000000'), (0x63D9CBB, '83fe3e'), (0x63D9DEF, '4183fc3f'), (0x63D9ED2, 'c3')]
KEY_CALLS = [(0x63DA084, 233, 0x63D9BA0, 'thunk jmp to body')]
RIP_LOADS = [(0x63D9BA6, 7, '488b05', 0x4595A0, 'rax base constant load'), (0x63D9BCB, 8, '660f6f05', 0x452980, 'xmm0 constant load'), (0x63D9BD5, 8, '660f6f0d', 0x451510, 'xmm1 constant load'), (0x63D9BE2, 7, '0fb71d', 0x96DC38, 'bx constant load')]
RODATA = [(0x4595A0, '<Q', (0x100000003,)), (0x451510, '<4I', (1, 3, 1, 3)), (0x452980, '<4I', (0, 3, 3, 0)), (0x96DC38, '<H', (0x0100,))]
EXHIBIT_CALLS = {}
EXHIBIT_JUMPS = {0x63DA084: 0x63D9BA0, 0x63D9C58: 0x63D9C3C, 0x63D9C76: 0x63D9C08, 0x63D9D4D: 0x63D9E00}
MANIFEST_NAMES = ['README.md', 'EVIDENCE.md', 'records.json', 'db_thunk.hex', 'db_thunk.objdump.txt', 'db_entry.hex', 'db_entry.objdump.txt', 'db_first.hex', 'db_first.objdump.txt', 'db_main.hex', 'db_main.objdump.txt', 'db_final.hex', 'db_final.objdump.txt', '../../../tools/node115_lu_descbuild.py', '../../../tests/test_node115_lu_descbuild.py', '../../../tests/test_node115_lu_descbuild_identity.py']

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
        # census rela_dyn_entries, 429.0 is not an exhibit byte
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






def _validate_tables():
    _path(REPO, "repo path"); _path(BIN, "binary path"); _path(PACKET, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECT_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(EXPECT_SIZE, "expected binary size", 1, _U64)
    if (THUNK_START, THUNK_END, BODY_START, BODY_END) != (0x63DA080, 0x63DA089, 0x63D9BA0, 0x63D9ED3):
        raise ValueError("thunk/body bounds are not exact")
    _range_pair(THUNK_START, THUNK_END, "thunk range")
    _range_pair(BODY_START, BODY_END, "body range")
    if THUNK_END - THUNK_START != 9 or BODY_END - BODY_START != 819:
        raise ValueError("thunk/body size is not exact")
    if (FDE_START, FDE_END, TARGET) != (BODY_START, BODY_END, BODY_START):
        raise ValueError("FDE alias table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300, 0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if EXPECT_RELA != 60723:
        raise ValueError("census count table is not exact")
    _int(EXPECT_RELA, "rela count", 0, _U64)
    if RET_SITES != (0x63D9ED2,) or RET_SITE != 0x63D9ED2:
        raise ValueError("RET_SITES table is not exact")
    for site in RET_SITES:
        _va(site, "ret site")
        if not BODY_START <= site < BODY_END:
            raise ValueError("ret site is outside the body")
    if THUNK_CALLERS != (0x634ED44,) or BODY_CALLERS != (0x634C2A5,) or BODY_JUMPERS != (0x63DA084,):
        raise ValueError("census site table is not exact")
    for site in THUNK_CALLERS + BODY_CALLERS + BODY_JUMPERS:
        _va(site, "census site")
    if BODY_JUMPERS[0] != THUNK_START + 4:
        raise ValueError("body jumper is not the thunk jmp")
    if type(NEIGHBOURS) is not dict or NEIGHBOURS != {
            "table-fill (#228)": (0x63E8D90, 0x63E9152),
            "size rep (#227)": (0x63E8C80, 0x63E8D87),
            "sibling (#224)": (0x63E8BF0, 0x63E8C77),
            "finder (#226)": (0x63B0980, 0x63B15E9),
            "slot-head (#225)": (0x63ABD00, 0x63AC0CC),
            "table-fill caller": (0x634ECE0, 0x634F09D),
            "second body caller": (0x6349BE0, 0x634EB7C)}:
        raise ValueError("NEIGHBOURS table is not exact")
    for label, span in NEIGHBOURS.items():
        _label(label, "neighbour label")
        if type(span) is not tuple or len(span) != 2:
            raise ValueError("NEIGHBOURS table is not exact")
        _range_pair(span[0], span[1], "neighbour range")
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
        if not ((THUNK_START <= start and stop <= THUNK_END)
                or (BODY_START <= start and stop <= BODY_END)):
            raise ValueError("exhibit is outside the thunk/body FDEs")
    if names != ['db_thunk', 'db_entry', 'db_first', 'db_main', 'db_final']:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop-start for _n,start,stop,_s in EXCERPTS) != 429:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n,_a,_b,strict in EXCERPTS) != 98:
        raise ValueError("EXCERPTS strict total is not exact")
    if EXCERPTS != [('db_thunk', 0x63DA080, 0x63DA089, 2), ('db_entry', 0x63D9BA0, 0x63D9C08, 23), ('db_first', 0x63D9C08, 0x63D9C78, 28), ('db_main', 0x63D9D10, 0x63D9D53, 15), ('db_final', 0x63D9E3F, 0x63D9EC8, 30)]:
        raise ValueError("EXCERPTS ranges are not the claimed exhibits")
    spans=sorted((start,stop) for _n,start,stop,_s in EXCERPTS)
    for (a0,a1),(b0,_b1) in zip(spans, spans[1:]):
        if a1 > b0: raise ValueError("exhibits overlap")
    if EXHIBITS != {name:(start,stop,stop-start,strict) for name,start,stop,strict in EXCERPTS}:
        raise ValueError("EXHIBITS table is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 8 or any(
            type(row) is not tuple or len(row) != 2 for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx in KEY_BYTES:
        _va(va, "key byte address")
        if type(hx) is not str or not hx or len(hx)%2 or not re.fullmatch(r"[0-9a-f]+", hx):
            raise ValueError("KEY_BYTES table is not exact")
        if not ((THUNK_START <= va and va + len(hx)//2 <= THUNK_END)
                or (BODY_START <= va and va + len(hx)//2 <= BODY_END)):
            raise ValueError("key byte site is outside the thunk/body")
    if KEY_BYTES != [(0x63DA080, 'f30f1efa'), (0x63D9BA0, 'f30f1efa'), (0x63D9BB4, '41ba02000000'), (0x63D9C83, '41bb05000000'), (0x63D9C89, 'be06000000'), (0x63D9CBB, '83fe3e'), (0x63D9DEF, '4183fc3f'), (0x63D9ED2, 'c3')]:
        raise ValueError("KEY_BYTES table is not exact")
    if (type(KEY_CALLS) is not list or len(KEY_CALLS) != 1 or any(
            type(row) is not tuple or len(row) != 4 for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target"); _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
        if not THUNK_START <= site < THUNK_END:
            raise ValueError("key call site is outside the thunk")
    if KEY_CALLS != [(0x63DA084, 233, 0x63D9BA0, 'thunk jmp to body')]:
        raise ValueError("KEY_CALLS table is not exact")
    if (type(RIP_LOADS) is not list or len(RIP_LOADS) != 4 or any(
            type(row) is not tuple or len(row) != 5 for row in RIP_LOADS)):
        raise ValueError("RIP_LOADS table is not exact")
    for site, ln, opc, tgt, label in RIP_LOADS:
        _va(site, "rip load site"); _va(tgt, "rip load target")
        _label(label, "rip load label")
        _int(ln, "rip load length", 5, 15)
        if type(opc) is not str or not re.fullmatch(r"[0-9a-f]+", opc) or len(opc) % 2 or ln != len(opc)//2 + 4:
            raise ValueError("RIP_LOADS table is not exact")
        if not BODY_START <= site and site + ln <= BODY_END:
            raise ValueError("rip load site is outside the body")
    if RIP_LOADS != [(0x63D9BA6, 7, '488b05', 0x4595A0, 'rax base constant load'), (0x63D9BCB, 8, '660f6f05', 0x452980, 'xmm0 constant load'), (0x63D9BD5, 8, '660f6f0d', 0x451510, 'xmm1 constant load'), (0x63D9BE2, 7, '0fb71d', 0x96DC38, 'bx constant load')]:
        raise ValueError("RIP_LOADS table is not exact")
    if (type(RODATA) is not list or len(RODATA) != 4 or any(
            type(row) is not tuple or len(row) != 3 for row in RODATA)):
        raise ValueError("RODATA table is not exact")
    for va, fmt, want in RODATA:
        _va(va, "rodata address")
        if type(fmt) is not str or fmt not in ('<Q', '<4I', '<H'):
            raise ValueError("RODATA table is not exact")
        if type(want) is not tuple or any(type(v) is not int for v in want):
            raise ValueError("RODATA table is not exact")
    if RODATA != [(0x4595A0, '<Q', (0x100000003,)), (0x451510, '<4I', (1, 3, 1, 3)), (0x452980, '<4I', (0, 3, 3, 0)), (0x96DC38, '<H', (0x0100,))]:
        raise ValueError("RODATA table is not exact")
    if EXHIBIT_CALLS != {} or EXHIBIT_JUMPS != {0x63DA084: 0x63D9BA0, 0x63D9C58: 0x63D9C3C, 0x63D9C76: 0x63D9C08, 0x63D9D4D: 0x63D9E00}:
        raise ValueError("exhibit call/jump table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 16
            or len(set(MANIFEST_NAMES)) != 16 or any(type(name) is not str or not name for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _require(cond, msg):
    """One verdict identity: exact bool condition, exact str message."""
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "verdict requires exact bool condition and str message")
    if not cond:
        raise ValueError(msg)




failures = []
FAILURES = failures
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")
INSN_RE = re.compile(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(\S+)")
JUMP_RE = re.compile(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(j\w+)\s+([0-9a-f]+)")


def check(name, ok, detail=""):
    # Merged exact shape: exact str name, exact bool condition,
    # heterogeneous detail; failures recorded by name.
    if type(name) is not str:
        raise TypeError('check requires exact str name')
    if type(ok) is not bool:
        raise TypeError('check requires exact bool condition')
    print(("ok: " if ok else "FAIL: ") + name
          + ((" " + str(detail)) if detail else ""))
    if not ok:
        FAILURES.append(name)


def mnemonic(line):
    """Mnemonic of one exact objdump instruction line (the old
    tab-split returned None or a fragment for malformed lines)."""
    parsed = parse_line(line)
    if parsed is None:
        raise ValueError("objdump line is not an instruction: %r"
                         % (line,))
    return parsed[2]


def jump_target(line):
    """Exact branch target of one objdump instruction line, or
    None when the operands name no hex target (the old regex
    took the first 6+ hex run anywhere in the operands)."""
    parsed = parse_line(line)
    if parsed is None:
        raise ValueError("objdump line is not an instruction: %r"
                         % (line,))
    target = parsed[3].split(" ", 1)[0]
    if re.fullmatch(r"[0-9a-f]+", target):
        return int(target, 16)
    return None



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










def text_off(va):
    # va below 0x1000 gave a negative offset (tail slice) and
    # bool va aliased 1: wrong bytes, no error.
    if type(va) is not int:
        raise TypeError('text_off requires exact int va')
    if va < 0x1000:
        raise ValueError('text_off va below 0x1000')
    return va - 0x1000


va_to_off = text_off
off = text_off


def rip_target(site, insn_len, disp):
    """RIP-relative target of one exact instruction: the old
    helper added unchecked operands, so a bool/float site,
    length or displacement silently aliased a real load."""
    _va(site, "rip load site")
    _int(insn_len, "rip load length", 1, 15)
    _int(disp, "rip displacement", -(1 << 31), (1 << 31) - 1)
    return site + insn_len + disp


def sections(data):
    """{name: (name_index, type, addr, offset, size)} through
    the exact reader, preserving the original tuple shape: the
    old walk sliced the section table unchecked, decoded names
    past the string table, and let duplicate section names
    silently overwrite each other. Exact bytes only: a
    bytearray (mutable mid-parse) or bytes subclass is refused,
    refused."""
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
    """Exact hex exhibit: lowercase unspaced hex on one line,
    one trailing newline, no extra token, exactly as recorded.
    The old reader joined whitespace and bytes.fromhex accepted
    upper case, spaced hex and any re-wrapping, so re-spelled
    exhibits aliased the recorded bytes."""
    text = _decode_text(raw, what)
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("%s is not exact unspaced hex" % what)
    body = text[:-1]
    if not re.fullmatch(r"(?:[0-9a-f]{2})+", body):
        raise ValueError("%s is not exact unspaced hex" % what)
    return bytes.fromhex(body)



def _packet():
    """Packet directory as a Path: a str assignment (the
    original tamper test copies the packet and rebinds PACKET
    to a str) is accepted exactly, anything else refused."""
    _path(PACKET, "packet path")
    return Path(PACKET)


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
        _read_file(_packet() / (name + ".objdump.txt"), "objdump exhibit"),
        "objdump exhibit").splitlines()
    claimed = _hex_bytes(
        _read_file(_packet() / (name + ".hex"), "hex exhibit"),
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
    # or its hex bytes); the exhibits do not tile the whole body,
    # so no whole-body disassembly identity is claimed.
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
            _read_file(_packet() / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(raw == claimed,
                 "%s: binary bytes != %s.hex" % (name, name))
        lines, got_strict = objdump_lines(start, stop)
        stored = _decode_text(
            _read_file(_packet() / (name + ".objdump.txt"),
                       "objdump exhibit"),
            "objdump exhibit").splitlines()
        _require(lines == stored,
                 "%s: objdump lines != %s.objdump.txt" % (name, name))
        _require(got_strict == strict,
                 "%s: strict %d != %d" % (name, got_strict, strict))
        _require(strict_count(_packet() / (name + ".objdump.txt"))
                 == strict, "%s: strict_count mismatch" % name)
        total_bytes += stop - start
        total_strict += strict
    print("exhibits ok: %d excerpts, %d bytes, %d strict"
          % (len(EXCERPTS), total_bytes, total_strict))
    return total_bytes, total_strict



def _read_rodata(data, va, n):
    """Bytes at a .rodata VA read as VA-as-file-offset, exactly
    as the original sliced data[va:va+n], but only after the
    section table proves a file-backed section maps that VA
    to itself; otherwise the slice would read unrelated bytes
    with no error."""
    data = _data(data, "ELF image")
    _va(va, "rodata address")
    _int(n, "byte count", 1, _U64)
    for addr, offset, size, _entsize in _sections(data).values():
        if addr == offset and addr <= va and va + n <= addr + size:
            raw = data[va:va + n]
            if len(raw) != n:
                raise ValueError("rodata range out of bounds")
            return raw
    raise ValueError("rodata address is not VA-as-file-offset: %#x" % va)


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
    for site, ln, opc, tgt, label in RIP_LOADS:
        b = _read_va_from(data, site, ln)
        _require(b[:len(opc) // 2] == bytes.fromhex(opc),
                 "%s opcode mismatch" % label)
        disp = struct.unpack("<i", b[len(opc) // 2:len(opc) // 2 + 4])[0]
        _require(rip_target(site, ln, disp) == tgt,
                 "%s target mismatch" % label)
    for va, fmt, want in RODATA:
        raw = _read_rodata(data, va, struct.calcsize(fmt))
        _require(struct.unpack(fmt, raw) == want,
                 "rodata constant at %#x mismatch" % va)
    print("key bytes ok: thunk jmp, body endbr64, constant loads + "
          "values, loop constants, ret")



def scan_targets(text, text_addr, op, target):
    """Whole-.text rel32 census for one target, with the
    image/opcode/target identities exact and the original
    verifier's bound pos + 5 <= len(text) preserved (a
    candidate ending exactly at the slice end is scanned;
    one in the last four bytes is not, never a struct.error
    or a silently wrapped slice)."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    if type(op) is not int or (op != 0xE8 and op != 0xE9):
        raise ValueError("census opcode must be exact 0xe8/0xe9: %r"
                         % (op,))
    hits = []
    pos = text.find(bytes([op]))
    while pos >= 0:
        if pos + 5 <= len(text):
            rel = struct.unpack("<i", text[pos + 1:pos + 5])[0]
            if text_addr + pos + 5 + rel == target:
                hits.append(text_addr + pos)
        pos = text.find(bytes([op]), pos + 1)
    return hits


def rel_targets(text, target):
    """(E8 sites, E9 sites) naming target, the original
    census shape over the hard-coded .text slice."""
    return (scan_targets(text, TEXT_VA, 0xE8, target),
            scan_targets(text, TEXT_VA, 0xE9, target))



def _parse_body(lines, claimed=None):
    """(call sites, jump (site, target) pairs, bare ret sites)
    from whole-body objdump lines, parsed exactly.

    The old check regex-counted `call` mnemonics and jump
    targets over subprocess objdump output, so a line with a
    re-spelled address, bytes that do not match the binary,
    or an operand target disagreeing with the rel8/rel32 in
    its own byte column was counted unchecked. Here every
    line must be a header/label, a continuation tiling the
    previous instruction, or a strict instruction line inside
    the body at a strictly increasing address whose shown
    bytes match the claimed body bytes (when given); a direct
    call/jump target must agree with its own displacement.
    Census semantics are preserved: every `call` mnemonic
    line is a call site and every j* line with a hex operand
    target is a jump, exactly as the old regexes counted."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    if claimed is not None:
        claimed = _data(claimed, "body bytes")
        if len(claimed) != BODY_END - BODY_START:
            raise ValueError("body bytes length is not exact")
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
            if not BODY_START <= addr < BODY_END or (
                    prev_addr is not None and addr <= prev_addr):
                raise ValueError("objdump (bad) line is not exact: %r"
                                 % (line,))
            shown = bytes.fromhex(bad.group(2).replace(" ", ""))
            if claimed is not None and claimed[
                    addr - BODY_START:
                    addr - BODY_START + len(shown)] != shown:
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
                    cont_addr - BODY_START:
                    cont_addr - BODY_START + len(cont_bytes)] != cont_bytes:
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
        if not BODY_START <= addr < BODY_END:
            raise ValueError("objdump instruction outside the body: %r"
                             % (line,))
        if prev_addr is not None and addr <= prev_addr:
            raise ValueError("objdump addresses do not increase: %r"
                             % (line,))
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if claimed is not None and claimed[
                addr - BODY_START:addr - BODY_START + len(shown)] != shown:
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


def check_body_objdump(data):
    """Zero calls inside the body and every body jump target
    internal, from objdump of the whole body exactly as the
    original (immediates cannot fake a call), with every line
    parsed through the identity reader."""
    data = _data(data, "ELF image")
    _validate_tables()
    binary = _path(BIN, "binary path")
    try:
        result = subprocess.run(
            ["objdump", "-d",
             "--start-address=%s" % hex(BODY_START),
             "--stop-address=%s" % hex(BODY_END), binary],
            capture_output=True, text=True)
    except OSError as exc:
        raise ValueError("objdump failed on body range: %s" % exc)
    if result.returncode != 0:
        raise ValueError("objdump failed on body range")
    claimed = _read_va_from(data, BODY_START, BODY_END - BODY_START)
    calls, jumps, _rets = _parse_body(
        result.stdout.splitlines(), claimed)
    _require(calls == [],
             "unexpected call inside body: %s"
             % [hex(x) for x in calls])
    for site, target in jumps:
        _require(BODY_START <= target < BODY_END,
                 "body jump target %#x outside body" % target)
    print("FDE bounds ok: body 819B, 0 calls, jumps internal")
    return calls, jumps


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn.  The old
    check hard-coded the .rela.dyn file offset and entry count,
    never checking the entry size or a trailing partial entry."""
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
    raises ValueError, never a bare TypeError), exact counts
    and spellings. The old verifier never read records.json,
    so a re-spelled census/descriptor/exhibit record aliased
    the packet it claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['census', 'constants', 'corrections', 'descriptor', 'exhibits', 'function', 'next_question', 'packet', 'target', 'unresolved'], 'rec')
    _exact_keys(rec['census'], ['body', 'rela_dyn_entries', 'thunk'], "rec['census']")
    _exact_keys(rec['census']['body'], ['E8', 'E9', 'GOT', 'LEA'], "rec['census']['body']")
    if type(rec['census']['body']['E8']) is not list or len(rec['census']['body']['E8']) != 1:
        raise ValueError("rec['census']['body']['E8'] is not exact")
    if rec['census']['body']['E8'][0] != '0x634c2a5':
        raise ValueError("rec['census']['body']['E8'][0] is not exact")
    if type(rec['census']['body']['E9']) is not list or len(rec['census']['body']['E9']) != 1:
        raise ValueError("rec['census']['body']['E9'] is not exact")
    if rec['census']['body']['E9'][0] != '0x63da084':
        raise ValueError("rec['census']['body']['E9'][0] is not exact")
    if type(rec['census']['body']['GOT']) is not list or len(rec['census']['body']['GOT']) != 0:
        raise ValueError("rec['census']['body']['GOT'] is not exact")
    if type(rec['census']['body']['LEA']) is not list or len(rec['census']['body']['LEA']) != 0:
        raise ValueError("rec['census']['body']['LEA'] is not exact")
    if type(rec['census']['rela_dyn_entries']) is not int or rec['census']['rela_dyn_entries'] != 60723:
        raise ValueError("rec['census']['rela_dyn_entries'] is not exact")
    _exact_keys(rec['census']['thunk'], ['E8', 'E9', 'GOT', 'LEA'], "rec['census']['thunk']")
    if type(rec['census']['thunk']['E8']) is not list or len(rec['census']['thunk']['E8']) != 1:
        raise ValueError("rec['census']['thunk']['E8'] is not exact")
    if rec['census']['thunk']['E8'][0] != '0x634ed44':
        raise ValueError("rec['census']['thunk']['E8'][0] is not exact")
    if type(rec['census']['thunk']['E9']) is not list or len(rec['census']['thunk']['E9']) != 0:
        raise ValueError("rec['census']['thunk']['E9'] is not exact")
    if type(rec['census']['thunk']['GOT']) is not list or len(rec['census']['thunk']['GOT']) != 0:
        raise ValueError("rec['census']['thunk']['GOT'] is not exact")
    if type(rec['census']['thunk']['LEA']) is not list or len(rec['census']['thunk']['LEA']) != 0:
        raise ValueError("rec['census']['thunk']['LEA'] is not exact")
    _exact_keys(rec['constants'], ['.rodata_0x451510', '.rodata_0x452980', '.rodata_0x4595a0', '.rodata_0x96dc38_u16'], "rec['constants']")
    if type(rec['constants']['.rodata_0x451510']) is not list or len(rec['constants']['.rodata_0x451510']) != 4:
        raise ValueError("rec['constants']['.rodata_0x451510'] is not exact")
    if type(rec['constants']['.rodata_0x451510'][0]) is not int or rec['constants']['.rodata_0x451510'][0] != 1:
        raise ValueError("rec['constants']['.rodata_0x451510'][0] is not exact")
    if type(rec['constants']['.rodata_0x451510'][1]) is not int or rec['constants']['.rodata_0x451510'][1] != 3:
        raise ValueError("rec['constants']['.rodata_0x451510'][1] is not exact")
    if type(rec['constants']['.rodata_0x451510'][2]) is not int or rec['constants']['.rodata_0x451510'][2] != 1:
        raise ValueError("rec['constants']['.rodata_0x451510'][2] is not exact")
    if type(rec['constants']['.rodata_0x451510'][3]) is not int or rec['constants']['.rodata_0x451510'][3] != 3:
        raise ValueError("rec['constants']['.rodata_0x451510'][3] is not exact")
    if type(rec['constants']['.rodata_0x452980']) is not list or len(rec['constants']['.rodata_0x452980']) != 4:
        raise ValueError("rec['constants']['.rodata_0x452980'] is not exact")
    if type(rec['constants']['.rodata_0x452980'][0]) is not int or rec['constants']['.rodata_0x452980'][0] != 0:
        raise ValueError("rec['constants']['.rodata_0x452980'][0] is not exact")
    if type(rec['constants']['.rodata_0x452980'][1]) is not int or rec['constants']['.rodata_0x452980'][1] != 3:
        raise ValueError("rec['constants']['.rodata_0x452980'][1] is not exact")
    if type(rec['constants']['.rodata_0x452980'][2]) is not int or rec['constants']['.rodata_0x452980'][2] != 3:
        raise ValueError("rec['constants']['.rodata_0x452980'][2] is not exact")
    if type(rec['constants']['.rodata_0x452980'][3]) is not int or rec['constants']['.rodata_0x452980'][3] != 0:
        raise ValueError("rec['constants']['.rodata_0x452980'][3] is not exact")
    if rec['constants']['.rodata_0x4595a0'] != '0x100000003':
        raise ValueError("rec['constants']['.rodata_0x4595a0'] is not exact")
    if rec['constants']['.rodata_0x96dc38_u16'] != '0x0100':
        raise ValueError("rec['constants']['.rodata_0x96dc38_u16'] is not exact")
    _exact_keys(rec['corrections'], ['#227', '#228'], "rec['corrections']")
    if rec['corrections']['#227'] != 'confirmed: every sub-block field the table-fill writer reads is written here; no other descriptor writer known':
        raise ValueError("rec['corrections']['#227'] is not exact")
    if rec['corrections']['#228'] != 'confirmed and refined: builder is a thunk plus an 819-byte body; records sit 4 bytes before the reader grid; sub-blocks 0..4 are all flag 0; filtered table holds 173 entries (172 flagged eligible + tail), not 199':
        raise ValueError("rec['corrections']['#228'] is not exact")
    _exact_keys(rec['descriptor'], ['entries', 'entry_stride', 'first_loop_pages', 'flagged_eligible', 'flagged_skipped_8th', 'flagged_total', 'header', 'main_loop', 'record_shift', 'subblock_fields', 'subblock_stride', 'subblocks_0_to_4', 'table_T_entries', 'tail_entry', 'total_subblocks'], "rec['descriptor']")
    if type(rec['descriptor']['entries']) is not int or rec['descriptor']['entries'] != 29:
        raise ValueError("rec['descriptor']['entries'] is not exact")
    if rec['descriptor']['entry_stride'] != '0xe0':
        raise ValueError("rec['descriptor']['entry_stride'] is not exact")
    if type(rec['descriptor']['first_loop_pages']) is not list or len(rec['descriptor']['first_loop_pages']) != 3:
        raise ValueError("rec['descriptor']['first_loop_pages'] is not exact")
    if type(rec['descriptor']['first_loop_pages'][0]) is not int or rec['descriptor']['first_loop_pages'][0] != 1:
        raise ValueError("rec['descriptor']['first_loop_pages'][0] is not exact")
    if type(rec['descriptor']['first_loop_pages'][1]) is not int or rec['descriptor']['first_loop_pages'][1] != 3:
        raise ValueError("rec['descriptor']['first_loop_pages'][1] is not exact")
    if type(rec['descriptor']['first_loop_pages'][2]) is not int or rec['descriptor']['first_loop_pages'][2] != 1:
        raise ValueError("rec['descriptor']['first_loop_pages'][2] is not exact")
    if type(rec['descriptor']['flagged_eligible']) is not int or rec['descriptor']['flagged_eligible'] != 172:
        raise ValueError("rec['descriptor']['flagged_eligible'] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th']) is not list or len(rec['descriptor']['flagged_skipped_8th']) != 26:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][0]) is not int or rec['descriptor']['flagged_skipped_8th'][0] != 31:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][0] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][1]) is not int or rec['descriptor']['flagged_skipped_8th'][1] != 39:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][1] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][2]) is not int or rec['descriptor']['flagged_skipped_8th'][2] != 47:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][2] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][3]) is not int or rec['descriptor']['flagged_skipped_8th'][3] != 55:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][3] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][4]) is not int or rec['descriptor']['flagged_skipped_8th'][4] != 63:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][4] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][5]) is not int or rec['descriptor']['flagged_skipped_8th'][5] != 71:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][5] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][6]) is not int or rec['descriptor']['flagged_skipped_8th'][6] != 79:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][6] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][7]) is not int or rec['descriptor']['flagged_skipped_8th'][7] != 87:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][7] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][8]) is not int or rec['descriptor']['flagged_skipped_8th'][8] != 95:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][8] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][9]) is not int or rec['descriptor']['flagged_skipped_8th'][9] != 103:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][9] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][10]) is not int or rec['descriptor']['flagged_skipped_8th'][10] != 111:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][10] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][11]) is not int or rec['descriptor']['flagged_skipped_8th'][11] != 119:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][11] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][12]) is not int or rec['descriptor']['flagged_skipped_8th'][12] != 127:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][12] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][13]) is not int or rec['descriptor']['flagged_skipped_8th'][13] != 135:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][13] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][14]) is not int or rec['descriptor']['flagged_skipped_8th'][14] != 143:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][14] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][15]) is not int or rec['descriptor']['flagged_skipped_8th'][15] != 151:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][15] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][16]) is not int or rec['descriptor']['flagged_skipped_8th'][16] != 159:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][16] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][17]) is not int or rec['descriptor']['flagged_skipped_8th'][17] != 167:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][17] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][18]) is not int or rec['descriptor']['flagged_skipped_8th'][18] != 175:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][18] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][19]) is not int or rec['descriptor']['flagged_skipped_8th'][19] != 183:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][19] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][20]) is not int or rec['descriptor']['flagged_skipped_8th'][20] != 191:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][20] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][21]) is not int or rec['descriptor']['flagged_skipped_8th'][21] != 199:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][21] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][22]) is not int or rec['descriptor']['flagged_skipped_8th'][22] != 207:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][22] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][23]) is not int or rec['descriptor']['flagged_skipped_8th'][23] != 215:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][23] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][24]) is not int or rec['descriptor']['flagged_skipped_8th'][24] != 223:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][24] is not exact")
    if type(rec['descriptor']['flagged_skipped_8th'][25]) is not int or rec['descriptor']['flagged_skipped_8th'][25] != 231:
        raise ValueError("rec['descriptor']['flagged_skipped_8th'][25] is not exact")
    if type(rec['descriptor']['flagged_total']) is not int or rec['descriptor']['flagged_total'] != 198:
        raise ValueError("rec['descriptor']['flagged_total'] is not exact")
    _exact_keys(rec['descriptor']['header'], ['+0x00', '+0x04', '+0x14', '+0x18', '+0x20', '+0x28', '+0x30', '+0x38', '+0x40', '+0x48'], "rec['descriptor']['header']")
    if type(rec['descriptor']['header']['+0x00']) is not int or rec['descriptor']['header']['+0x00'] != 1:
        raise ValueError("rec['descriptor']['header']['+0x00'] is not exact")
    if type(rec['descriptor']['header']['+0x04']) is not list or len(rec['descriptor']['header']['+0x04']) != 4:
        raise ValueError("rec['descriptor']['header']['+0x04'] is not exact")
    if type(rec['descriptor']['header']['+0x04'][0]) is not int or rec['descriptor']['header']['+0x04'][0] != 34:
        raise ValueError("rec['descriptor']['header']['+0x04'][0] is not exact")
    if type(rec['descriptor']['header']['+0x04'][1]) is not int or rec['descriptor']['header']['+0x04'][1] != 39:
        raise ValueError("rec['descriptor']['header']['+0x04'][1] is not exact")
    if type(rec['descriptor']['header']['+0x04'][2]) is not int or rec['descriptor']['header']['+0x04'][2] != 232:
        raise ValueError("rec['descriptor']['header']['+0x04'][2] is not exact")
    if type(rec['descriptor']['header']['+0x04'][3]) is not int or rec['descriptor']['header']['+0x04'][3] != 8:
        raise ValueError("rec['descriptor']['header']['+0x04'][3] is not exact")
    if type(rec['descriptor']['header']['+0x14']) is not int or rec['descriptor']['header']['+0x14'] != 198:
        raise ValueError("rec['descriptor']['header']['+0x14'] is not exact")
    if type(rec['descriptor']['header']['+0x18']) is not int or rec['descriptor']['header']['+0x18'] != 3:
        raise ValueError("rec['descriptor']['header']['+0x18'] is not exact")
    if rec['descriptor']['header']['+0x20'] != '0x1000':
        raise ValueError("rec['descriptor']['header']['+0x20'] is not exact")
    if type(rec['descriptor']['header']['+0x28']) is not int or rec['descriptor']['header']['+0x28'] != 12288:
        raise ValueError("rec['descriptor']['header']['+0x28'] is not exact")
    if type(rec['descriptor']['header']['+0x30']) is not int or rec['descriptor']['header']['+0x30'] != 15:
        raise ValueError("rec['descriptor']['header']['+0x30'] is not exact")
    if type(rec['descriptor']['header']['+0x38']) is not int or rec['descriptor']['header']['+0x38'] != 32768:
        raise ValueError("rec['descriptor']['header']['+0x38'] is not exact")
    if rec['descriptor']['header']['+0x40'] != '2^62':
        raise ValueError("rec['descriptor']['header']['+0x40'] is not exact")
    if type(rec['descriptor']['header']['+0x48']) is not int or rec['descriptor']['header']['+0x48'] != 1:
        raise ValueError("rec['descriptor']['header']['+0x48'] is not exact")
    _exact_keys(rec['descriptor']['main_loop'], ['inner', 'outer', 'subblocks'], "rec['descriptor']['main_loop']")
    if rec['descriptor']['main_loop']['inner'] != 'r8 = 1..4 (1..3 when esi == 62)':
        raise ValueError("rec['descriptor']['main_loop']['inner'] is not exact")
    if rec['descriptor']['main_loop']['outer'] != 'esi = 6..62':
        raise ValueError("rec['descriptor']['main_loop']['outer'] is not exact")
    if rec['descriptor']['main_loop']['subblocks'] != '5..231':
        raise ValueError("rec['descriptor']['main_loop']['subblocks'] is not exact")
    if rec['descriptor']['record_shift'] != 'records at +0x4c + n*0x1c, reader grid at +0x50 + n*0x1c':
        raise ValueError("rec['descriptor']['record_shift'] is not exact")
    _exact_keys(rec['descriptor']['subblock_fields'], ['flag', 'shift1', 'shift2', 'unread', 'value'], "rec['descriptor']['subblock_fields']")
    if rec['descriptor']['subblock_fields']['flag'] != '+0x0c byte':
        raise ValueError("rec['descriptor']['subblock_fields']['flag'] is not exact")
    if rec['descriptor']['subblock_fields']['shift1'] != '+0x04 u32':
        raise ValueError("rec['descriptor']['subblock_fields']['shift1'] is not exact")
    if rec['descriptor']['subblock_fields']['shift2'] != '+0x00 u32':
        raise ValueError("rec['descriptor']['subblock_fields']['shift2'] is not exact")
    if rec['descriptor']['subblock_fields']['unread'] != '+0x0d..+0x1b':
        raise ValueError("rec['descriptor']['subblock_fields']['unread'] is not exact")
    if rec['descriptor']['subblock_fields']['value'] != '+0x08 i32':
        raise ValueError("rec['descriptor']['subblock_fields']['value'] is not exact")
    if rec['descriptor']['subblock_stride'] != '0x1c':
        raise ValueError("rec['descriptor']['subblock_stride'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4']) is not list or len(rec['descriptor']['subblocks_0_to_4']) != 5:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'] is not exact")
    _exact_keys(rec['descriptor']['subblocks_0_to_4'][0], ['expanded', 'flag', 'shift1', 'shift2', 'value'], "rec['descriptor']['subblocks_0_to_4'][0]")
    if type(rec['descriptor']['subblocks_0_to_4'][0]['expanded']) is not int or rec['descriptor']['subblocks_0_to_4'][0]['expanded'] != 8:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][0]['expanded'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][0]['flag']) is not int or rec['descriptor']['subblocks_0_to_4'][0]['flag'] != 0:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][0]['flag'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][0]['shift1']) is not int or rec['descriptor']['subblocks_0_to_4'][0]['shift1'] != 3:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][0]['shift1'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][0]['shift2']) is not int or rec['descriptor']['subblocks_0_to_4'][0]['shift2'] != 3:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][0]['shift2'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][0]['value']) is not int or rec['descriptor']['subblocks_0_to_4'][0]['value'] != 0:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][0]['value'] is not exact")
    _exact_keys(rec['descriptor']['subblocks_0_to_4'][1], ['expanded', 'flag', 'shift1', 'shift2', 'value'], "rec['descriptor']['subblocks_0_to_4'][1]")
    if type(rec['descriptor']['subblocks_0_to_4'][1]['expanded']) is not int or rec['descriptor']['subblocks_0_to_4'][1]['expanded'] != 16:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][1]['expanded'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][1]['flag']) is not int or rec['descriptor']['subblocks_0_to_4'][1]['flag'] != 0:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][1]['flag'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][1]['shift1']) is not int or rec['descriptor']['subblocks_0_to_4'][1]['shift1'] != 3:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][1]['shift1'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][1]['shift2']) is not int or rec['descriptor']['subblocks_0_to_4'][1]['shift2'] != 3:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][1]['shift2'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][1]['value']) is not int or rec['descriptor']['subblocks_0_to_4'][1]['value'] != 1:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][1]['value'] is not exact")
    _exact_keys(rec['descriptor']['subblocks_0_to_4'][2], ['expanded', 'flag', 'shift1', 'shift2', 'value'], "rec['descriptor']['subblocks_0_to_4'][2]")
    if type(rec['descriptor']['subblocks_0_to_4'][2]['expanded']) is not int or rec['descriptor']['subblocks_0_to_4'][2]['expanded'] != 32:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][2]['expanded'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][2]['flag']) is not int or rec['descriptor']['subblocks_0_to_4'][2]['flag'] != 0:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][2]['flag'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][2]['shift1']) is not int or rec['descriptor']['subblocks_0_to_4'][2]['shift1'] != 4:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][2]['shift1'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][2]['shift2']) is not int or rec['descriptor']['subblocks_0_to_4'][2]['shift2'] != 4:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][2]['shift2'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][2]['value']) is not int or rec['descriptor']['subblocks_0_to_4'][2]['value'] != 1:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][2]['value'] is not exact")
    _exact_keys(rec['descriptor']['subblocks_0_to_4'][3], ['expanded', 'flag', 'shift1', 'shift2', 'value'], "rec['descriptor']['subblocks_0_to_4'][3]")
    if type(rec['descriptor']['subblocks_0_to_4'][3]['expanded']) is not int or rec['descriptor']['subblocks_0_to_4'][3]['expanded'] != 48:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][3]['expanded'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][3]['flag']) is not int or rec['descriptor']['subblocks_0_to_4'][3]['flag'] != 0:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][3]['flag'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][3]['shift1']) is not int or rec['descriptor']['subblocks_0_to_4'][3]['shift1'] != 4:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][3]['shift1'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][3]['shift2']) is not int or rec['descriptor']['subblocks_0_to_4'][3]['shift2'] != 4:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][3]['shift2'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][3]['value']) is not int or rec['descriptor']['subblocks_0_to_4'][3]['value'] != 2:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][3]['value'] is not exact")
    _exact_keys(rec['descriptor']['subblocks_0_to_4'][4], ['expanded', 'flag', 'shift1', 'shift2', 'value'], "rec['descriptor']['subblocks_0_to_4'][4]")
    if type(rec['descriptor']['subblocks_0_to_4'][4]['expanded']) is not int or rec['descriptor']['subblocks_0_to_4'][4]['expanded'] != 64:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][4]['expanded'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][4]['flag']) is not int or rec['descriptor']['subblocks_0_to_4'][4]['flag'] != 0:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][4]['flag'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][4]['shift1']) is not int or rec['descriptor']['subblocks_0_to_4'][4]['shift1'] != 4:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][4]['shift1'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][4]['shift2']) is not int or rec['descriptor']['subblocks_0_to_4'][4]['shift2'] != 4:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][4]['shift2'] is not exact")
    if type(rec['descriptor']['subblocks_0_to_4'][4]['value']) is not int or rec['descriptor']['subblocks_0_to_4'][4]['value'] != 3:
        raise ValueError("rec['descriptor']['subblocks_0_to_4'][4]['value'] is not exact")
    if type(rec['descriptor']['table_T_entries']) is not int or rec['descriptor']['table_T_entries'] != 173:
        raise ValueError("rec['descriptor']['table_T_entries'] is not exact")
    if rec['descriptor']['tail_entry'] != '2^62 + 0x1000':
        raise ValueError("rec['descriptor']['tail_entry'] is not exact")
    if type(rec['descriptor']['total_subblocks']) is not int or rec['descriptor']['total_subblocks'] != 232:
        raise ValueError("rec['descriptor']['total_subblocks'] is not exact")
    _exact_keys(rec['exhibits'], ['db_entry', 'db_final', 'db_first', 'db_main', 'db_thunk'], "rec['exhibits']")
    _exact_keys(rec['exhibits']['db_entry'], ['bytes', 'range', 'strict'], "rec['exhibits']['db_entry']")
    if type(rec['exhibits']['db_entry']['bytes']) is not int or rec['exhibits']['db_entry']['bytes'] != 104:
        raise ValueError("rec['exhibits']['db_entry']['bytes'] is not exact")
    if type(rec['exhibits']['db_entry']['range']) is not list or len(rec['exhibits']['db_entry']['range']) != 2:
        raise ValueError("rec['exhibits']['db_entry']['range'] is not exact")
    if rec['exhibits']['db_entry']['range'][0] != '0x63d9ba0':
        raise ValueError("rec['exhibits']['db_entry']['range'][0] is not exact")
    if rec['exhibits']['db_entry']['range'][1] != '0x63d9c08':
        raise ValueError("rec['exhibits']['db_entry']['range'][1] is not exact")
    if type(rec['exhibits']['db_entry']['strict']) is not int or rec['exhibits']['db_entry']['strict'] != 23:
        raise ValueError("rec['exhibits']['db_entry']['strict'] is not exact")
    _exact_keys(rec['exhibits']['db_final'], ['bytes', 'range', 'strict'], "rec['exhibits']['db_final']")
    if type(rec['exhibits']['db_final']['bytes']) is not int or rec['exhibits']['db_final']['bytes'] != 137:
        raise ValueError("rec['exhibits']['db_final']['bytes'] is not exact")
    if type(rec['exhibits']['db_final']['range']) is not list or len(rec['exhibits']['db_final']['range']) != 2:
        raise ValueError("rec['exhibits']['db_final']['range'] is not exact")
    if rec['exhibits']['db_final']['range'][0] != '0x63d9e3f':
        raise ValueError("rec['exhibits']['db_final']['range'][0] is not exact")
    if rec['exhibits']['db_final']['range'][1] != '0x63d9ec8':
        raise ValueError("rec['exhibits']['db_final']['range'][1] is not exact")
    if type(rec['exhibits']['db_final']['strict']) is not int or rec['exhibits']['db_final']['strict'] != 30:
        raise ValueError("rec['exhibits']['db_final']['strict'] is not exact")
    _exact_keys(rec['exhibits']['db_first'], ['bytes', 'range', 'strict'], "rec['exhibits']['db_first']")
    if type(rec['exhibits']['db_first']['bytes']) is not int or rec['exhibits']['db_first']['bytes'] != 112:
        raise ValueError("rec['exhibits']['db_first']['bytes'] is not exact")
    if type(rec['exhibits']['db_first']['range']) is not list or len(rec['exhibits']['db_first']['range']) != 2:
        raise ValueError("rec['exhibits']['db_first']['range'] is not exact")
    if rec['exhibits']['db_first']['range'][0] != '0x63d9c08':
        raise ValueError("rec['exhibits']['db_first']['range'][0] is not exact")
    if rec['exhibits']['db_first']['range'][1] != '0x63d9c78':
        raise ValueError("rec['exhibits']['db_first']['range'][1] is not exact")
    if type(rec['exhibits']['db_first']['strict']) is not int or rec['exhibits']['db_first']['strict'] != 28:
        raise ValueError("rec['exhibits']['db_first']['strict'] is not exact")
    _exact_keys(rec['exhibits']['db_main'], ['bytes', 'range', 'strict'], "rec['exhibits']['db_main']")
    if type(rec['exhibits']['db_main']['bytes']) is not int or rec['exhibits']['db_main']['bytes'] != 67:
        raise ValueError("rec['exhibits']['db_main']['bytes'] is not exact")
    if type(rec['exhibits']['db_main']['range']) is not list or len(rec['exhibits']['db_main']['range']) != 2:
        raise ValueError("rec['exhibits']['db_main']['range'] is not exact")
    if rec['exhibits']['db_main']['range'][0] != '0x63d9d10':
        raise ValueError("rec['exhibits']['db_main']['range'][0] is not exact")
    if rec['exhibits']['db_main']['range'][1] != '0x63d9d53':
        raise ValueError("rec['exhibits']['db_main']['range'][1] is not exact")
    if type(rec['exhibits']['db_main']['strict']) is not int or rec['exhibits']['db_main']['strict'] != 15:
        raise ValueError("rec['exhibits']['db_main']['strict'] is not exact")
    _exact_keys(rec['exhibits']['db_thunk'], ['bytes', 'range', 'strict'], "rec['exhibits']['db_thunk']")
    if type(rec['exhibits']['db_thunk']['bytes']) is not int or rec['exhibits']['db_thunk']['bytes'] != 9:
        raise ValueError("rec['exhibits']['db_thunk']['bytes'] is not exact")
    if type(rec['exhibits']['db_thunk']['range']) is not list or len(rec['exhibits']['db_thunk']['range']) != 2:
        raise ValueError("rec['exhibits']['db_thunk']['range'] is not exact")
    if rec['exhibits']['db_thunk']['range'][0] != '0x63da080':
        raise ValueError("rec['exhibits']['db_thunk']['range'][0] is not exact")
    if rec['exhibits']['db_thunk']['range'][1] != '0x63da089':
        raise ValueError("rec['exhibits']['db_thunk']['range'][1] is not exact")
    if type(rec['exhibits']['db_thunk']['strict']) is not int or rec['exhibits']['db_thunk']['strict'] != 2:
        raise ValueError("rec['exhibits']['db_thunk']['strict'] is not exact")
    _exact_keys(rec['function'], ['args', 'body_bytes', 'body_range', 'calls', 'name', 'ret_sites', 'thunk_bytes', 'thunk_range'], "rec['function']")
    if type(rec['function']['args']) is not list or len(rec['function']['args']) != 1:
        raise ValueError("rec['function']['args'] is not exact")
    if rec['function']['args'][0] != 'descriptor base (rdi)':
        raise ValueError("rec['function']['args'][0] is not exact")
    if type(rec['function']['body_bytes']) is not int or rec['function']['body_bytes'] != 819:
        raise ValueError("rec['function']['body_bytes'] is not exact")
    if type(rec['function']['body_range']) is not list or len(rec['function']['body_range']) != 2:
        raise ValueError("rec['function']['body_range'] is not exact")
    if rec['function']['body_range'][0] != '0x63d9ba0':
        raise ValueError("rec['function']['body_range'][0] is not exact")
    if rec['function']['body_range'][1] != '0x63d9ed3':
        raise ValueError("rec['function']['body_range'][1] is not exact")
    if type(rec['function']['calls']) is not int or rec['function']['calls'] != 0:
        raise ValueError("rec['function']['calls'] is not exact")
    if rec['function']['name'] != 'lu descriptor builder':
        raise ValueError("rec['function']['name'] is not exact")
    if type(rec['function']['ret_sites']) is not list or len(rec['function']['ret_sites']) != 1:
        raise ValueError("rec['function']['ret_sites'] is not exact")
    if rec['function']['ret_sites'][0] != '0x63d9ed2':
        raise ValueError("rec['function']['ret_sites'][0] is not exact")
    if type(rec['function']['thunk_bytes']) is not int or rec['function']['thunk_bytes'] != 9:
        raise ValueError("rec['function']['thunk_bytes'] is not exact")
    if type(rec['function']['thunk_range']) is not list or len(rec['function']['thunk_range']) != 2:
        raise ValueError("rec['function']['thunk_range'] is not exact")
    if rec['function']['thunk_range'][0] != '0x63da080':
        raise ValueError("rec['function']['thunk_range'][0] is not exact")
    if rec['function']['thunk_range'][1] != '0x63da089':
        raise ValueError("rec['function']['thunk_range'][1] is not exact")
    if rec['next_question'] != 'Decode the FDE starting at 0x63d9340 end to end: class-index derivation from the size helper return and the bitmap-bit clear at record +0x400.':
        raise ValueError("rec['next_question'] is not exact")
    if rec['packet'] != 'RE-001-node115-lu-descbuild':
        raise ValueError("rec['packet'] is not exact")
    _exact_keys(rec['target'], ['bytes', 'node', 'sha256', 'upstream_main'], "rec['target']")
    if type(rec['target']['bytes']) is not int or rec['target']['bytes'] != 105896032:
        raise ValueError("rec['target']['bytes'] is not exact")
    if type(rec['target']['node']) is not int or rec['target']['node'] != 115:
        raise ValueError("rec['target']['node'] is not exact")
    if rec['target']['sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("rec['target']['sha256'] is not exact")
    if rec['target']['upstream_main'] != '8fd8db6':
        raise ValueError("rec['target']['upstream_main'] is not exact")
    if type(rec['unresolved']) is not list or len(rec['unresolved']) != 5:
        raise ValueError("rec['unresolved'] is not exact")
    if rec['unresolved'][0] != 'semantic identity of the header words beyond counter derivations':
        raise ValueError("rec['unresolved'][0] is not exact")
    if rec['unresolved'][1] != 'purpose of the second body caller (FDE 0x6349be0..0x634eb7c)':
        raise ValueError("rec['unresolved'][1] is not exact")
    if rec['unresolved'][2] != 'consumers of the unread sub-block tails (+0x0d..+0x1b)':
        raise ValueError("rec['unresolved'][2] is not exact")
    if rec['unresolved'][3] != 'reason for the 4-byte record shift vs the reader grid':
        raise ValueError("rec['unresolved'][3] is not exact")
    if rec['unresolved'][4] != 'what the +0x40 tail value 2^62 represents in the allocator address space':
        raise ValueError("rec['unresolved'][4] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    # Original census semantics: E8/E9 sites found by scanning
    # the hard-coded .text slice for the opcode byte with the
    # original pos + 5 <= len(text) bound; the slice must now
    # match the ELF .text section exactly instead of being
    # assumed. GOT: every .rela.dyn addend naming the thunk or
    # body start, any relocation type. No LEA scan is claimed
    # (the original never scanned for LEA sites).
    text_addr, text_off, text_size, _entsize = sections_map[".text"]
    _require((text_addr, text_off, text_size)
             == (TEXT_VA, TEXT_OFF, TEXT_SIZE),
             ".text section != census slice: %#x/%#x/%#x"
             % (text_addr, text_off, text_size))
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    _require(len(text) == TEXT_SIZE, ".text slice is truncated")
    rec = _validate_records(
        _read_records(_read_file(_packet() / "records.json",
                                 "records.json")))
    t_e8, t_e9 = rel_targets(text, THUNK_START)
    _require(t_e8 == list(THUNK_CALLERS) and t_e9 == [],
             "thunk census E8 %s E9 %s"
             % ([hex(x) for x in t_e8], [hex(x) for x in t_e9]))
    b_e8, b_e9 = rel_targets(text, BODY_START)
    _require(b_e8 == list(BODY_CALLERS)
             and b_e9 == list(BODY_JUMPERS),
             "body census E8 %s E9 %s"
             % ([hex(x) for x in b_e8], [hex(x) for x in b_e9]))
    _require(rec["census"]["thunk"]["E8"] == [hex(s) for s in THUNK_CALLERS]
             and rec["census"]["thunk"]["E9"] == []
             and rec["census"]["body"]["E8"] == [hex(s) for s in BODY_CALLERS]
             and rec["census"]["body"]["E9"] == [hex(s) for s in BODY_JUMPERS]
             and rec["census"]["thunk"]["GOT"] == []
             and rec["census"]["body"]["GOT"] == []
             and rec["census"]["rela_dyn_entries"] == 60723,
             "records census is not exact")
    entries = _rela_entries(data)
    _require(len(entries) == EXPECT_RELA,
             ".rela.dyn entry count is not exact")
    hits = [offset for offset, _info, addend in entries
            if addend in (THUNK_START, BODY_START)]
    _require(not hits,
             "census GOT addends naming thunk/body: %s"
             % [hex(x) for x in hits])
    parse_rela_relative(data)
    print("census ok: thunk %d E8, body %d E8 + %d E9, 0 GOT, "
          "60723 rela entries"
          % (len(THUNK_CALLERS), len(BODY_CALLERS), len(BODY_JUMPERS)))


def pages_of(s):
    """First-loop page count for one exact stride, the
    original simulation helper with exact int identity (a
    bool/float stride silently aliased a real one)."""
    _int(s, "simulation stride", 1, _U64)
    return (4096 * s // math.gcd(4096, s)) // 4096


def simulate():
    """Arithmetic simulation of the decoded loop structure
    (integer arithmetic only, not binary execution), exactly
    the original loop: first-loop pages, main-loop counters,
    flag totals and tail values."""
    first_pages = [pages_of(r10 * 16) for r10 in (2, 3, 4)]
    r11 = 5
    cnt_2c, cnt_30, r15 = 5, 1, 0
    last_small_20 = last_counted_rsi = last_counted_18 = None
    final_rsi = None
    flags = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
    for esi in range(6, 63):
        inner = 4 if esi != 62 else 3
        r9 = r11
        for k in range(1, inner + 1):
            s = (k + 1) << (esi - 2)
            final_rsi = s
            if (s & 0xFFF) == 0:
                r15 += 1
            flags[r11] = 1 if (s & 0xFFF) == 0 else 0
            if s <= 0x1000:
                r9 += 1
                cnt_30 = r9
                last_small_20 = 0x1000 if (s & 0xFFF) == 0 else s
            elif s <= 0x3FFF:
                r9 += 1
            else:
                r9 += 1
            if s <= 0x3FFF:
                cnt_2c += 1
                last_counted_rsi = s
                last_counted_18 = esi + 1
            r11 += 1
    eligible = sum(flags[n] for n in range(232) if n % 8 < 7)
    return {
        "first_loop_pages": first_pages,
        "r11": r11, "r15": r15,
        "cnt_30": cnt_30, "cnt_2c": cnt_2c,
        "last_small_20": last_small_20,
        "last_counted_rsi": last_counted_rsi,
        "last_counted_18": last_counted_18,
        "final_rsi": final_rsi,
        "eligible": eligible,
        "flagged_total": sum(flags.values()),
        "flags": flags,
    }


def check_simulation():
    sim = simulate()
    _require(sim["first_loop_pages"] == [1, 3, 1],
             "first-loop pages simulation mismatch")
    _require(sim["r11"] == 232 and sim["r15"] == 198,
             "simulation count mismatch r11=%d r15=%d"
             % (sim["r11"], sim["r15"]))
    _require((sim["cnt_30"], sim["cnt_2c"]) == (34, 39),
             "simulation counters mismatch %d %d"
             % (sim["cnt_30"], sim["cnt_2c"]))
    _require(sim["last_small_20"] == 0x1000
             and sim["last_counted_rsi"] == 12288
             and sim["last_counted_18"] == 15,
             "simulation tail values mismatch")
    _require(sim["final_rsi"] == 1 << 62,
             "simulation final rsi mismatch")
    _require(sim["eligible"] == 172 and sim["flagged_total"] == 198,
             "simulation flag totals mismatch")
    print("simulation ok: header [34, 39, 232, 8], flags 198, "
          "eligible 172, tail 2^62")
    return sim


def check_disjoint():
    """Exhibits inside the thunk/body FDEs and no neighbour
    overlap, with the original touching-allowed comparison
    (BODY_END <= a or BODY_START >= b) preserved exactly."""
    _validate_tables()
    for label, (a, b) in NEIGHBOURS.items():
        _require(BODY_END <= a or BODY_START >= b,
                 "body overlaps %s" % label)
        _require(THUNK_END <= a or THUNK_START >= b,
                 "thunk overlaps %s" % label)
    for name, (start, end, _n, _s) in EXHIBITS.items():
        _require((THUNK_START <= start and end <= THUNK_END)
                 or (BODY_START <= start and end <= BODY_END),
                 "exhibit %s outside thunk/body FDEs" % name)
    print("disjoint ok: exhibits inside thunk/body FDEs, "
          "no neighbour overlap")


def _exhibit_rows():
    """(ret sites, call sites, jump targets) from the tiled
    exhibit lines, in exhibit order."""
    rets, calls, jumps = [], [], []
    for name, start, stop, _strict in EXCERPTS:
        lines, _got = objdump_lines(start, stop)
        claimed = _hex_bytes(
            _read_file(_packet() / (name + ".hex"), "hex exhibit"),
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
    """Thunk/body FDE bounds from .eh_frame plus exhibited
    shape: exhibits inside the thunk/body, no exhibited call
    or ret (the single ret site 0x63d9ed2 is outside the
    exhibits and is pinned by KEY_BYTES), four exhibited
    jumps read from tiled exhibit rows.

    The old verifier checked FDE bounds only by readelf
    frames text and the endbr64 bytes, with strict counts by
    loose regex and no tiling against the exhibit ranges or
    their hex bytes. The exhibits are excerpts, so no
    whole-body exhibit tiling is claimed."""
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    eh_addr, eh_off, eh_size, _entsize = sections_map[".eh_frame"]
    fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
    _require((THUNK_START, THUNK_END) in fdes,
             "thunk FDE bounds %#x..%#x not in .eh_frame"
             % (THUNK_START, THUNK_END))
    _require((BODY_START, BODY_END) in fdes,
             "body FDE bounds %#x..%#x not in .eh_frame"
             % (BODY_START, BODY_END))
    for name, start, stop, _strict in EXCERPTS:
        _require((THUNK_START <= start and stop <= THUNK_END)
                 or (BODY_START <= start and stop <= BODY_END),
                 "exhibit %s outside the thunk/body FDEs" % name)
    rets, calls, jumps = _exhibit_rows()
    _require(rets == [],
             "exhibited ret sites: %s" % [hex(x) for x in rets])
    _require(calls == sorted(EXHIBIT_CALLS),
             "exhibited call sites: %s" % [hex(x) for x in calls])
    _require(dict(jumps) == EXHIBIT_JUMPS,
             "exhibited jumps: %s" % (jumps,))
    print("FDE bounds ok: thunk %#x..%#x (9B), body %#x..%#x "
          "(819B), %d exhibited jumps"
          % (THUNK_START, THUNK_END, BODY_START, BODY_END,
             len(jumps)))


def check_manifest():
    # Read and recompute the MANIFEST ourselves: the old check
    # split each line unchecked (bare ValueError on a malformed
    # one), followed symlinks, let paths escape the packet, and
    # compared only the entry count and digests, never the
    # recorded names or order.
    entries = _manifest_entries(_decode_text(
        _read_file(_packet() / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    _require([name for _d, name in entries] == MANIFEST_NAMES,
             "MANIFEST entries are not the recorded sixteen")
    for digest, name in entries:
        path = Path(os.path.normpath(_packet() / name))
        if os.path.commonpath([str(REPO), str(path)]) != str(REPO):
            raise ValueError("MANIFEST entry escapes the repo: %r"
                             % (name,))
        got = hashlib.sha256(
            _read_file(path, "MANIFEST entry")).hexdigest()
        _require(got == digest, "MANIFEST digest mismatch: %s" % name)
    print("MANIFEST ok: %d/%d entries"
          % (len(entries), len(MANIFEST_NAMES)))



def main():
    # No argv, exactly as the original.
    try:
        _validate_tables()
        data = check_binary()
        nbytes, nstrict = check_excerpts(data)
        check_key_bytes(data)
        check_body_objdump(data)
        check_fde(data)
        check_census(data)
        check_simulation()
        check_disjoint()
        check_manifest()
    except ValueError as exc:
        print("FAIL: %s" % exc)
        return 1
    if FAILURES:
        print("verifier: FAILED (%d checks)" % len(FAILURES))
        return 1
    print("verifier: all checks passed "
          "(%d excerpts, %d bytes, %d strict, "
          "thunk census %d E8, body census %d E8 + %d E9, "
          "MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(THUNK_CALLERS),
             len(BODY_CALLERS), len(BODY_JUMPERS),
             len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
