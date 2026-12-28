#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-ctxfeed.

Byte reads only; the node binary is never executed. Checks:
binary SHA/size, exhibit bytes, strict counts, FDE bounds from
.eh_frame plus the entry endbr64 and the int3 padding up to the
next endbr64, gate jne, single ret,
generation-dispatch bytes, three feed calls to 0x6363660 and
three collect calls to 0x6363560, outgoing census (exactly 50
direct E8 calls in the FDE with the recorded per-target
breakdown, parsed from objdump so immediates cannot fake a
call), incoming census (56 direct E8 callers of 0x63e9cd0
across .text), GOT census (0 .rela.dyn addends equal to
0x63e9cd0 over 60,723 entries), records.json and MANIFEST
coverage (16 entries). Exit 0 only when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by readelf output and loose
regexes (the old verifier trusted the readelf .text/.rela.dyn
walk with no section-table bounds, name-string-table,
duplicate-section-name, .rela.dyn entry-size or
trailing-partial-entry check, whitespace-joined the hex
exhibits so upper-case/spaced/re-wrapped spellings aliased the
recorded bytes, counted strict lines by regex with no tiling
against the exhibit range or its hex bytes, counted outgoing
calls/rets by regex over objdump output with no address,
byte-column or rel32 identity, trusted records.json field by
field, and checked the MANIFEST by entry count and digests
only, never names or order, with lines split unchecked and
paths able to escape the packet), the va - 0x1000 mapping is
checked against .text instead of assumed, and symlinked
exhibit/binary/records/manifest paths are refused.
va_to_off(va) and fail(msg) keep their exact merged shapes
(exact int va / va-below-0x1000 gate, exact str message),
records.json is validated exactly instead of being trusted
field by field (float/null/bool spellings are refused; this
packet records no such fact), a str PACKET assignment is
accepted exactly as before, and main() takes no argv, exactly
as the original. Census semantics are the original verifier's,
preserved exactly: outgoing calls/rets come from objdump of
the whole FDE (direct hex-target `call` lines and bare `ret`
lines only, now each parsed exactly with its address inside
the FDE, its shown bytes matching the binary, and a direct
call's rel32 agreeing with its operand target), incoming
callers are found by scanning .text for the E8 opcode byte
with the original loop bound range(text_size - 5) (a
candidate in the last five bytes is not scanned) and only
the recorded count 56 is claimed, and the GOT census counts
every .rela.dyn addend naming the FDE start, any relocation
type, with no E9/LEA/absolute-reference census claimed. The
five exhibits are excerpts inside the FDE (205 of 4220
bytes), so no whole-FDE exhibit tiling is claimed; the two
exhibited feed calls and two exhibited generation jumps are
read from tiled exhibit rows.

Usage: python3 tools/node115_lu_ctxfeed.py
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
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-ctxfeed"
HERE = os.path.dirname(os.path.abspath(__file__))

EXPECT_SIZE = 105896032
TARGET_SIZE = EXPECT_SIZE
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA = EXPECT_SHA
FDE_START = 0x63e9cd0
FDE_END = 0x63ead4c
TARGET = FDE_START
FEED = 0x6363660
COLLECT = 0x6363560
EXPECT_FEED = [0x63ea135, 0x63ea495, 0x63eaad3]
EXPECT_COLLECT = [0x63eab9e, 0x63eac11, 0x63eacf9]
EXPECT_OUTGOING = {0x6360ed0: 1, 0x63612b0: 7, 0x6362130: 1, 0x6363560: 3, 0x6363660: 3, 0x63b6c50: 1, 0x63bd5a0: 15, 0x63bd640: 7, 0x63bf680: 3, 0x63e9160: 1, 0x63e94a0: 1, 0x63f0b70: 3, 0x63f0d70: 1, 0x63f17b0: 3}
EXPECT_INCOMING = 56
EXPECT_RELA = 60723
RET_SITES = (0x63e9d5a,)
RET_SITE = RET_SITES[0]
INTERNAL_CALLS = {site: target for site, _op, target, _label in [(0x63ea135, 232, 0x6363660, 'feed call 1'), (0x63ea495, 232, 0x6363660, 'feed call 2'), (0x63eaad3, 232, 0x6363660, 'feed call 3'), (0x63eab9e, 232, 0x6363560, 'collect call 1'), (0x63eac11, 232, 0x6363560, 'collect call 2'), (0x63eacf9, 232, 0x6363560, 'collect call 3')]}
EXHIBIT_CALLS = {0x63ea135: 0x6363660, 0x63eaad3: 0x6363660}
EXHIBIT_JUMPS = {0x63ea0f2: 0x63eabe3, 0x63ea0fb: 0x63ea03e}
EXCERPTS = [('ctx_entry', 0x63e9cd0, 0x63e9ceb, 10), ('ctx_gate', 0x63e9cf2, 0x63e9d37, 15), ('ctx_gen', 0x63ea0e5, 0x63ea101, 6), ('ctx_site1', 0x63ea10e, 0x63ea13a, 8), ('ctx_site3', 0x63eaab3, 0x63eaad8, 7)]
EXHIBITS = {name: (start, stop, stop - start, strict)
            for name, start, stop, strict in EXCERPTS}
KEY_BYTES = [(0x63e9cd0, 'f30f1efa'), (0x63ead4c, 'ccccccccf30f1efa'), (0x63e9d37, '75'), (0x63e9d5a, 'c3'), (0x63ea0e5, '48c1ef1c')]
KEY_CALLS = [(0x63ea135, 232, 0x6363660, 'feed call 1'), (0x63ea495, 232, 0x6363660, 'feed call 2'), (0x63eaad3, 232, 0x6363660, 'feed call 3'), (0x63eab9e, 232, 0x6363560, 'collect call 1'), (0x63eac11, 232, 0x6363560, 'collect call 2'), (0x63eacf9, 232, 0x6363560, 'collect call 3')]
MANIFEST_NAMES = ['README.md', 'EVIDENCE.md', 'records.json', 'ctx_entry.hex', 'ctx_entry.objdump.txt', 'ctx_gate.hex', 'ctx_gate.objdump.txt', 'ctx_gen.hex', 'ctx_gen.objdump.txt', 'ctx_site1.hex', 'ctx_site1.objdump.txt', 'ctx_site3.hex', 'ctx_site3.objdump.txt', '../../../tools/node115_lu_ctxfeed.py', '../../../tests/test_node115_lu_ctxfeed.py', '../../../tests/test_node115_lu_ctxfeed_identity.py']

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
        # census rela_dyn_entries, 205.0 is not an exhibit byte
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
    if (FDE_START, FDE_END, TARGET) != (0x63e9cd0, 0x63ead4c, 0x63e9cd0):
        raise ValueError("FDE bounds are not exact")
    _range_pair(FDE_START, FDE_END, "FDE range")
    if FDE_END - FDE_START != 4220:
        raise ValueError("FDE size is not exact")
    if FEED != 0x6363660 or COLLECT != 0x6363560:
        raise ValueError("feed/collect table is not exact")
    _va(FEED, "feed target"); _va(COLLECT, "collect target")
    if EXPECT_FEED != [0x63ea135, 0x63ea495, 0x63eaad3] or EXPECT_COLLECT != [0x63eab9e, 0x63eac11, 0x63eacf9]:
        raise ValueError("feed/collect site table is not exact")
    for site in EXPECT_FEED + EXPECT_COLLECT:
        _va(site, "feed/collect site")
        if not FDE_START <= site < FDE_END:
            raise ValueError("feed/collect site is outside the FDE")
    if type(EXPECT_OUTGOING) is not dict or EXPECT_OUTGOING != {0x6360ed0: 1, 0x63612b0: 7, 0x6362130: 1, 0x6363560: 3, 0x6363660: 3, 0x63b6c50: 1, 0x63bd5a0: 15, 0x63bd640: 7, 0x63bf680: 3, 0x63e9160: 1, 0x63e94a0: 1, 0x63f0b70: 3, 0x63f0d70: 1, 0x63f17b0: 3}:
        raise ValueError("EXPECT_OUTGOING table is not exact")
    if sum(EXPECT_OUTGOING.values()) != 50:
        raise ValueError("EXPECT_OUTGOING total is not exact")
    for target, count in EXPECT_OUTGOING.items():
        _va(target, "outgoing target"); _int(count, "outgoing count", 1, 50)
    if EXPECT_OUTGOING.get(FEED) != 3 or EXPECT_OUTGOING.get(COLLECT) != 3:
        raise ValueError("EXPECT_OUTGOING feed/collect counts are not exact")
    if EXPECT_INCOMING != 56 or EXPECT_RELA != 60723:
        raise ValueError("census count table is not exact")
    _int(EXPECT_INCOMING, "incoming count", 0, _U64)
    _int(EXPECT_RELA, "rela count", 0, _U64)
    if RET_SITES != (0x63e9d5a,) or RET_SITE != 0x63e9d5a:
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
    if names != ['ctx_entry', 'ctx_gate', 'ctx_gen', 'ctx_site1', 'ctx_site3']:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop-start for _n,start,stop,_s in EXCERPTS) != 205:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n,_a,_b,strict in EXCERPTS) != 46:
        raise ValueError("EXCERPTS strict total is not exact")
    if EXCERPTS != [('ctx_entry', 0x63e9cd0, 0x63e9ceb, 10), ('ctx_gate', 0x63e9cf2, 0x63e9d37, 15), ('ctx_gen', 0x63ea0e5, 0x63ea101, 6), ('ctx_site1', 0x63ea10e, 0x63ea13a, 8), ('ctx_site3', 0x63eaab3, 0x63eaad8, 7)]:
        raise ValueError("EXCERPTS ranges are not the claimed exhibits")
    spans=sorted((start,stop) for _n,start,stop,_s in EXCERPTS)
    for (a0,a1),(b0,_b1) in zip(spans, spans[1:]):
        if a1 > b0: raise ValueError("exhibits overlap")
    if EXHIBITS != {name:(start,stop,stop-start,strict) for name,start,stop,strict in EXCERPTS}:
        raise ValueError("EXHIBITS table is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 5 or any(
            type(row) is not tuple or len(row) != 2 for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx in KEY_BYTES:
        _va(va, "key byte address")
        if type(hx) is not str or not hx or len(hx)%2 or not re.fullmatch(r"[0-9a-f]+", hx):
            raise ValueError("KEY_BYTES table is not exact")
    if KEY_BYTES != [(0x63e9cd0, 'f30f1efa'), (0x63ead4c, 'ccccccccf30f1efa'), (0x63e9d37, '75'), (0x63e9d5a, 'c3'), (0x63ea0e5, '48c1ef1c')]:
        raise ValueError("KEY_BYTES table is not exact")
    if (type(KEY_CALLS) is not list or len(KEY_CALLS) != 6 or any(
            type(row) is not tuple or len(row) != 4 for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target"); _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
        if not FDE_START <= site < FDE_END:
            raise ValueError("key call site is outside the FDE")
    if KEY_CALLS != [(0x63ea135, 232, 0x6363660, 'feed call 1'), (0x63ea495, 232, 0x6363660, 'feed call 2'), (0x63eaad3, 232, 0x6363660, 'feed call 3'), (0x63eab9e, 232, 0x6363560, 'collect call 1'), (0x63eac11, 232, 0x6363560, 'collect call 2'), (0x63eacf9, 232, 0x6363560, 'collect call 3')]:
        raise ValueError("KEY_CALLS table is not exact")
    if INTERNAL_CALLS != {site: target for site, _op, target, _l in KEY_CALLS} or EXHIBIT_CALLS != {0x63ea135: 0x6363660, 0x63eaad3: 0x6363660} or EXHIBIT_JUMPS != {0x63ea0f2: 0x63eabe3, 0x63ea0fb: 0x63ea03e}:
        raise ValueError("call/jump table is not exact")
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









def va_to_off(va):
    # va below 0x1000 gave a negative offset (tail slice) and
    # bool va aliased 1: wrong bytes, no error.
    if type(va) is not int:
        raise TypeError('va_to_off requires exact int va')
    if va < 0x1000:
        raise ValueError('va_to_off va below 0x1000')
    return va - 0x1000


off = va_to_off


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
    # or its hex bytes); the exhibits do not tile the whole FDE,
    # so no whole-FDE disassembly identity is claimed.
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
    image/opcode/target identities exact and the original
    verifier's loop bound range(text_size - 5) preserved (a
    candidate in the last five bytes is not scanned, never a
    struct.error or a silently wrapped slice)."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    if type(op) is not int or (op != 0xE8 and op != 0xE9):
        raise ValueError("census opcode must be exact 0xe8/0xe9: %r"
                         % (op,))
    hits = []
    i = text.find(bytes([op]))
    while i != -1:
        if i + 6 <= len(text):
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            if text_addr + i + 5 + rel == target:
                hits.append(text_addr + i)
        i = text.find(bytes([op]), i + 1)
    return hits


def _parse_outgoing(lines, claimed=None):
    """(outgoing by target, ret sites, direct call sites) from
    whole-FDE objdump lines, parsed exactly.

    The old census regex-counted `call <hex>` and bare `ret`
    lines over subprocess objdump output, so a line with a
    re-spelled address, bytes that do not match the binary, or
    an operand target disagreeing with the rel32 in its own
    byte column was counted unchecked. Here every line must be
    a header/label, a continuation tiling the previous
    instruction, or a strict instruction line inside the FDE
    at a strictly increasing address whose shown bytes match
    the claimed FDE bytes (when given); a direct call's rel32
    must agree with its operand target. Census semantics are
    preserved: only direct hex-target `call` lines and bare
    `ret` lines are counted, exactly as the old regexes did,
    so immediates still cannot fake a call."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    if claimed is not None:
        claimed = _data(claimed, "FDE bytes")
        if len(claimed) != FDE_END - FDE_START:
            raise ValueError("FDE bytes length is not exact")
    outgoing = {}
    rets = []
    calls = []
    prev_addr = None
    expect = None
    seen_insn = False
    for line in lines:
        _text(line, "objdump line")
        if line == "...":
            # objdump elision of repeated bytes: carries no
            # call/ret, skipped exactly as the old regexes did.
            expect = None
            continue
        bad = re.match(
            r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *"
            r"\t\(bad\)\Z", line)
        if bad:
            # Undecodable byte(s): no call/ret identity, but the
            # address and shown bytes still must be exact.
            addr = int(bad.group(1), 16)
            if not FDE_START <= addr < FDE_END or (
                    prev_addr is not None and addr <= prev_addr):
                raise ValueError("objdump (bad) line is not exact: %r"
                                 % (line,))
            shown = bytes.fromhex(bad.group(2).replace(" ", ""))
            if claimed is not None and claimed[
                    addr - FDE_START:
                    addr - FDE_START + len(shown)] != shown:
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
                    cont_addr - FDE_START:
                    cont_addr - FDE_START + len(cont_bytes)] != cont_bytes:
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
        if not FDE_START <= addr < FDE_END:
            raise ValueError("objdump instruction outside the FDE: %r"
                             % (line,))
        if prev_addr is not None and addr <= prev_addr:
            raise ValueError("objdump addresses do not increase: %r"
                             % (line,))
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if claimed is not None and claimed[
                addr - FDE_START:addr - FDE_START + len(shown)] != shown:
            raise ValueError("objdump bytes != binary at %#x" % addr)
        seen_insn = True
        prev_addr = addr
        expect = addr + len(shown)
        if mnemonic == "call":
            target_text = operands.split(" ", 1)[0]
            if re.fullmatch(r"[0-9a-f]+", target_text):
                target = int(target_text, 16)
                if len(shown) < 5 or shown[0] != 0xE8:
                    raise ValueError(
                        "direct call byte column is not E8 rel32: %r"
                        % (line,))
                rel = struct.unpack("<i", shown[1:5])[0]
                if addr + 5 + rel != target:
                    raise ValueError(
                        "direct call rel32 != operand target: %r"
                        % (line,))
                outgoing[target] = outgoing.get(target, 0) + 1
                calls.append(addr)
        elif mnemonic == "ret" and not operands:
            rets.append(addr)
    if not seen_insn:
        raise ValueError("objdump output has no instruction")
    return outgoing, rets, calls


def check_outgoing(data):
    """Outgoing census from objdump of the whole FDE, exactly
    as the original (immediates cannot fake a call), with
    every line parsed through the identity reader."""
    data = _data(data, "ELF image")
    _validate_tables()
    binary = _path(BIN, "binary path")
    try:
        result = subprocess.run(
            ["objdump", "-d",
             "--start-address=%s" % hex(FDE_START),
             "--stop-address=%s" % hex(FDE_END), binary],
            capture_output=True, text=True)
    except OSError as exc:
        raise ValueError("objdump failed on FDE range: %s" % exc)
    if result.returncode != 0:
        raise ValueError("objdump failed on FDE range")
    claimed = _read_va_from(data, FDE_START, FDE_END - FDE_START)
    outgoing, rets, calls = _parse_outgoing(
        result.stdout.splitlines(), claimed)
    _require(outgoing == EXPECT_OUTGOING,
             "outgoing census differs: %s"
             % {hex(k): v for k, v in sorted(outgoing.items())})
    _require(len(calls) == 50,
             "outgoing census total differs: %d" % len(calls))
    _require(rets == list(RET_SITES),
             "ret sites differ: %s" % [hex(x) for x in rets])
    print("census ok: outgoing 50 E8, ret 1 site")
    return outgoing, rets, calls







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
    and spellings. The old verifier trusted records.json field
    by field, so a re-spelled census/exhibit record aliased the
    packet it claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['arg_convention', 'base_commit', 'binary_sha256', 'binary_size', 'census', 'collect_sites', 'corrections_to_earlier_packets', 'entry_gate', 'exhibits', 'fde', 'feed_sites', 'feed_tuple', 'generation_dispatch', 'generation_per_index', 'match_rule', 'obj_gate', 'obj_mutex', 'paths', 'shard_ctx'], 'records.json')
    if rec['arg_convention'] != '0x63e9cd0(ctx, src, obj, index, lock_flag) = (rdi, rsi, rdx, rcx, r8b); ctx saved at -0x58(%rbp) and passed through as the first argument of every downstream call':
        raise ValueError("records.json['arg_convention'] is not exact")
    if rec['base_commit'] != '8fd8db680ec4bfef40996e5616bce3d5156d0b86':
        raise ValueError("records.json['base_commit'] is not exact")
    if rec['binary_sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("records.json['binary_sha256'] is not exact")
    if type(rec['binary_size']) is not int or rec['binary_size'] != 105896032:
        raise ValueError("records.json['binary_size'] is not exact")
    _exact_keys(rec['census'], ['got', 'incoming_e8_to_fde', 'jmp_lines_internal', 'outgoing_by_target', 'outgoing_e8', 'rela_dyn_entries', 'ret_sites'], "records.json['census']")
    if type(rec['census']['got']) is not int or rec['census']['got'] != 0:
        raise ValueError("records.json['census']['got'] is not exact")
    if type(rec['census']['incoming_e8_to_fde']) is not int or rec['census']['incoming_e8_to_fde'] != 56:
        raise ValueError("records.json['census']['incoming_e8_to_fde'] is not exact")
    if type(rec['census']['jmp_lines_internal']) is not int or rec['census']['jmp_lines_internal'] != 39:
        raise ValueError("records.json['census']['jmp_lines_internal'] is not exact")
    _exact_keys(rec['census']['outgoing_by_target'], ['0x6360ed0', '0x63612b0', '0x6362130', '0x6363560', '0x6363660', '0x63b6c50', '0x63bd5a0', '0x63bd640', '0x63bf680', '0x63e9160', '0x63e94a0', '__stack_chk_fail', 'pthread_mutex_trylock', 'pthread_mutex_unlock'], "records.json['census']['outgoing_by_target']")
    if type(rec['census']['outgoing_by_target']['0x6360ed0']) is not int or rec['census']['outgoing_by_target']['0x6360ed0'] != 1:
        raise ValueError("records.json['census']['outgoing_by_target']['0x6360ed0'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x63612b0']) is not int or rec['census']['outgoing_by_target']['0x63612b0'] != 7:
        raise ValueError("records.json['census']['outgoing_by_target']['0x63612b0'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x6362130']) is not int or rec['census']['outgoing_by_target']['0x6362130'] != 1:
        raise ValueError("records.json['census']['outgoing_by_target']['0x6362130'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x6363560']) is not int or rec['census']['outgoing_by_target']['0x6363560'] != 3:
        raise ValueError("records.json['census']['outgoing_by_target']['0x6363560'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x6363660']) is not int or rec['census']['outgoing_by_target']['0x6363660'] != 3:
        raise ValueError("records.json['census']['outgoing_by_target']['0x6363660'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x63b6c50']) is not int or rec['census']['outgoing_by_target']['0x63b6c50'] != 1:
        raise ValueError("records.json['census']['outgoing_by_target']['0x63b6c50'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x63bd5a0']) is not int or rec['census']['outgoing_by_target']['0x63bd5a0'] != 15:
        raise ValueError("records.json['census']['outgoing_by_target']['0x63bd5a0'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x63bd640']) is not int or rec['census']['outgoing_by_target']['0x63bd640'] != 7:
        raise ValueError("records.json['census']['outgoing_by_target']['0x63bd640'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x63bf680']) is not int or rec['census']['outgoing_by_target']['0x63bf680'] != 3:
        raise ValueError("records.json['census']['outgoing_by_target']['0x63bf680'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x63e9160']) is not int or rec['census']['outgoing_by_target']['0x63e9160'] != 1:
        raise ValueError("records.json['census']['outgoing_by_target']['0x63e9160'] is not exact")
    if type(rec['census']['outgoing_by_target']['0x63e94a0']) is not int or rec['census']['outgoing_by_target']['0x63e94a0'] != 1:
        raise ValueError("records.json['census']['outgoing_by_target']['0x63e94a0'] is not exact")
    if type(rec['census']['outgoing_by_target']['__stack_chk_fail']) is not int or rec['census']['outgoing_by_target']['__stack_chk_fail'] != 1:
        raise ValueError("records.json['census']['outgoing_by_target']['__stack_chk_fail'] is not exact")
    if type(rec['census']['outgoing_by_target']['pthread_mutex_trylock']) is not int or rec['census']['outgoing_by_target']['pthread_mutex_trylock'] != 3:
        raise ValueError("records.json['census']['outgoing_by_target']['pthread_mutex_trylock'] is not exact")
    if type(rec['census']['outgoing_by_target']['pthread_mutex_unlock']) is not int or rec['census']['outgoing_by_target']['pthread_mutex_unlock'] != 3:
        raise ValueError("records.json['census']['outgoing_by_target']['pthread_mutex_unlock'] is not exact")
    if type(rec['census']['outgoing_e8']) is not int or rec['census']['outgoing_e8'] != 50:
        raise ValueError("records.json['census']['outgoing_e8'] is not exact")
    if type(rec['census']['rela_dyn_entries']) is not int or rec['census']['rela_dyn_entries'] != 60723:
        raise ValueError("records.json['census']['rela_dyn_entries'] is not exact")
    if type(rec['census']['ret_sites']) is not list or len(rec['census']['ret_sites']) != 1:
        raise ValueError("records.json['census']['ret_sites'] is not exact")
    if rec['census']['ret_sites'][0] != '0x63e9d5a':
        raise ValueError("records.json['census']['ret_sites'][0] is not exact")
    if type(rec['collect_sites']) is not list or len(rec['collect_sites']) != 3:
        raise ValueError("records.json['collect_sites'] is not exact")
    if rec['collect_sites'][0] != '0x63eab9e':
        raise ValueError("records.json['collect_sites'][0] is not exact")
    if rec['collect_sites'][1] != '0x63eac11':
        raise ValueError("records.json['collect_sites'][1] is not exact")
    if rec['collect_sites'][2] != '0x63eacf9':
        raise ValueError("records.json['collect_sites'][2] is not exact")
    _exact_keys(rec['corrections_to_earlier_packets'], ['#219', '#220'], "records.json['corrections_to_earlier_packets']")
    if rec['corrections_to_earlier_packets']['#219'] != "confirmed by address only: the slot-insert helper is not called from this FDE; it is reached only through #220's callee":
        raise ValueError("records.json['corrections_to_earlier_packets']['#219'] is not exact")
    if rec['corrections_to_earlier_packets']['#220'] != "confirmed: three call sites pass (unused=outer rdi, obj=0x65096c0 table value, node=scanned item, ctx=shard object), return ignored at all three; shard +0xc0 compared against the item before each call, matching #220's head field; obj gate [obj+0x13450] vs .bss 0x650969c reappears at 0x63ea4c9 with the same direction":
        raise ValueError("records.json['corrections_to_earlier_packets']['#220'] is not exact")
    if rec['entry_gate'] != '((u16[obj+0x12] - u16[obj+0x14]) + table16[0x6728868 + index*2]*8) >> 3 (16-bit) == 0 -> early return via shared epilogue':
        raise ValueError("records.json['entry_gate'] is not exact")
    _exact_keys(rec['exhibits'], ['ctx_entry', 'ctx_gate', 'ctx_gen', 'ctx_site1', 'ctx_site3'], "records.json['exhibits']")
    _exact_keys(rec['exhibits']['ctx_entry'], ['bytes', 'range', 'strict'], "records.json['exhibits']['ctx_entry']")
    if type(rec['exhibits']['ctx_entry']['bytes']) is not int or rec['exhibits']['ctx_entry']['bytes'] != 27:
        raise ValueError("records.json['exhibits']['ctx_entry']['bytes'] is not exact")
    if type(rec['exhibits']['ctx_entry']['range']) is not list or len(rec['exhibits']['ctx_entry']['range']) != 2:
        raise ValueError("records.json['exhibits']['ctx_entry']['range'] is not exact")
    if rec['exhibits']['ctx_entry']['range'][0] != '0x63e9cd0':
        raise ValueError("records.json['exhibits']['ctx_entry']['range'][0] is not exact")
    if rec['exhibits']['ctx_entry']['range'][1] != '0x63e9ceb':
        raise ValueError("records.json['exhibits']['ctx_entry']['range'][1] is not exact")
    if type(rec['exhibits']['ctx_entry']['strict']) is not int or rec['exhibits']['ctx_entry']['strict'] != 10:
        raise ValueError("records.json['exhibits']['ctx_entry']['strict'] is not exact")
    _exact_keys(rec['exhibits']['ctx_gate'], ['bytes', 'range', 'strict'], "records.json['exhibits']['ctx_gate']")
    if type(rec['exhibits']['ctx_gate']['bytes']) is not int or rec['exhibits']['ctx_gate']['bytes'] != 69:
        raise ValueError("records.json['exhibits']['ctx_gate']['bytes'] is not exact")
    if type(rec['exhibits']['ctx_gate']['range']) is not list or len(rec['exhibits']['ctx_gate']['range']) != 2:
        raise ValueError("records.json['exhibits']['ctx_gate']['range'] is not exact")
    if rec['exhibits']['ctx_gate']['range'][0] != '0x63e9cf2':
        raise ValueError("records.json['exhibits']['ctx_gate']['range'][0] is not exact")
    if rec['exhibits']['ctx_gate']['range'][1] != '0x63e9d37':
        raise ValueError("records.json['exhibits']['ctx_gate']['range'][1] is not exact")
    if type(rec['exhibits']['ctx_gate']['strict']) is not int or rec['exhibits']['ctx_gate']['strict'] != 15:
        raise ValueError("records.json['exhibits']['ctx_gate']['strict'] is not exact")
    _exact_keys(rec['exhibits']['ctx_gen'], ['bytes', 'range', 'strict'], "records.json['exhibits']['ctx_gen']")
    if type(rec['exhibits']['ctx_gen']['bytes']) is not int or rec['exhibits']['ctx_gen']['bytes'] != 28:
        raise ValueError("records.json['exhibits']['ctx_gen']['bytes'] is not exact")
    if type(rec['exhibits']['ctx_gen']['range']) is not list or len(rec['exhibits']['ctx_gen']['range']) != 2:
        raise ValueError("records.json['exhibits']['ctx_gen']['range'] is not exact")
    if rec['exhibits']['ctx_gen']['range'][0] != '0x63ea0e5':
        raise ValueError("records.json['exhibits']['ctx_gen']['range'][0] is not exact")
    if rec['exhibits']['ctx_gen']['range'][1] != '0x63ea101':
        raise ValueError("records.json['exhibits']['ctx_gen']['range'][1] is not exact")
    if type(rec['exhibits']['ctx_gen']['strict']) is not int or rec['exhibits']['ctx_gen']['strict'] != 6:
        raise ValueError("records.json['exhibits']['ctx_gen']['strict'] is not exact")
    _exact_keys(rec['exhibits']['ctx_site1'], ['bytes', 'range', 'strict'], "records.json['exhibits']['ctx_site1']")
    if type(rec['exhibits']['ctx_site1']['bytes']) is not int or rec['exhibits']['ctx_site1']['bytes'] != 44:
        raise ValueError("records.json['exhibits']['ctx_site1']['bytes'] is not exact")
    if type(rec['exhibits']['ctx_site1']['range']) is not list or len(rec['exhibits']['ctx_site1']['range']) != 2:
        raise ValueError("records.json['exhibits']['ctx_site1']['range'] is not exact")
    if rec['exhibits']['ctx_site1']['range'][0] != '0x63ea10e':
        raise ValueError("records.json['exhibits']['ctx_site1']['range'][0] is not exact")
    if rec['exhibits']['ctx_site1']['range'][1] != '0x63ea13a':
        raise ValueError("records.json['exhibits']['ctx_site1']['range'][1] is not exact")
    if type(rec['exhibits']['ctx_site1']['strict']) is not int or rec['exhibits']['ctx_site1']['strict'] != 8:
        raise ValueError("records.json['exhibits']['ctx_site1']['strict'] is not exact")
    _exact_keys(rec['exhibits']['ctx_site3'], ['bytes', 'range', 'strict'], "records.json['exhibits']['ctx_site3']")
    if type(rec['exhibits']['ctx_site3']['bytes']) is not int or rec['exhibits']['ctx_site3']['bytes'] != 37:
        raise ValueError("records.json['exhibits']['ctx_site3']['bytes'] is not exact")
    if type(rec['exhibits']['ctx_site3']['range']) is not list or len(rec['exhibits']['ctx_site3']['range']) != 2:
        raise ValueError("records.json['exhibits']['ctx_site3']['range'] is not exact")
    if rec['exhibits']['ctx_site3']['range'][0] != '0x63eaab3':
        raise ValueError("records.json['exhibits']['ctx_site3']['range'][0] is not exact")
    if rec['exhibits']['ctx_site3']['range'][1] != '0x63eaad8':
        raise ValueError("records.json['exhibits']['ctx_site3']['range'][1] is not exact")
    if type(rec['exhibits']['ctx_site3']['strict']) is not int or rec['exhibits']['ctx_site3']['strict'] != 7:
        raise ValueError("records.json['exhibits']['ctx_site3']['strict'] is not exact")
    _exact_keys(rec['fde'], ['end', 'size', 'start'], "records.json['fde']")
    if rec['fde']['end'] != '0x63ead4c':
        raise ValueError("records.json['fde']['end'] is not exact")
    if type(rec['fde']['size']) is not int or rec['fde']['size'] != 4220:
        raise ValueError("records.json['fde']['size'] is not exact")
    if rec['fde']['start'] != '0x63e9cd0':
        raise ValueError("records.json['fde']['start'] is not exact")
    if type(rec['feed_sites']) is not list or len(rec['feed_sites']) != 3:
        raise ValueError("records.json['feed_sites'] is not exact")
    if rec['feed_sites'][0] != '0x63ea135':
        raise ValueError("records.json['feed_sites'][0] is not exact")
    if rec['feed_sites'][1] != '0x63ea495':
        raise ValueError("records.json['feed_sites'][1] is not exact")
    if rec['feed_sites'][2] != '0x63eaad3':
        raise ValueError("records.json['feed_sites'][2] is not exact")
    if rec['feed_tuple'] != 'rdi = ctx (-0x58(%rbp)), rsi = obj value (-0x68(%rbp), 0x65096c0 table value for the item key), rdx = scanned item, rcx = shard ctx (r14)':
        raise ValueError("records.json['feed_tuple'] is not exact")
    if rec['generation_dispatch'] != 'generation = ([item] >> 0x1c) & 0x3ff after [item] += 0x10000000; == [per-index+0x10] -> collect via 0x6363560 + output-array append; == 1 and item != [shard+0xc0] -> feed via 0x6363660; otherwise dropped silently':
        raise ValueError("records.json['generation_dispatch'] is not exact")
    if rec['generation_per_index'] != 'per-index struct = 40*index + [0x64ee138]; expected generation at +0x10':
        raise ValueError("records.json['generation_per_index'] is not exact")
    if rec['match_rule'] != 'key [item] & 0xfff == r12d AND shard tag ([item] >> 0x26) & 0x3f == [rbp-0x80]; non-matching items are compacted (kept), matching items are dropped from the buffer and dispatched':
        raise ValueError("records.json['match_rule'] is not exact")
    if rec['obj_gate'] != '[obj+0x13450] >= [.bss 0x650969c] (unsigned) passes; below skips the obj unlock at 0x63ea4c9':
        raise ValueError("records.json['obj_gate'] is not exact")
    _exact_keys(rec['obj_mutex'], ['flag_byte', 'mutex'], "records.json['obj_mutex']")
    if rec['obj_mutex']['flag_byte'] != '+0x2990':
        raise ValueError("records.json['obj_mutex']['flag_byte'] is not exact")
    if rec['obj_mutex']['mutex'] != '+0x2968':
        raise ValueError("records.json['obj_mutex']['mutex'] is not exact")
    _exact_keys(rec['paths'], ['evidence', 'manifest', 'readme', 'records', 'tests', 'verifier'], "records.json['paths']")
    if rec['paths']['evidence'] != 'EVIDENCE.md':
        raise ValueError("records.json['paths']['evidence'] is not exact")
    if rec['paths']['manifest'] != 'MANIFEST.sha256':
        raise ValueError("records.json['paths']['manifest'] is not exact")
    if rec['paths']['readme'] != 'README.md':
        raise ValueError("records.json['paths']['readme'] is not exact")
    if rec['paths']['records'] != 'records.json':
        raise ValueError("records.json['paths']['records'] is not exact")
    if rec['paths']['tests'] != '../../../tests/test_node115_lu_ctxfeed.py':
        raise ValueError("records.json['paths']['tests'] is not exact")
    if rec['paths']['verifier'] != '../../../tools/node115_lu_ctxfeed.py':
        raise ValueError("records.json['paths']['verifier'] is not exact")
    _exact_keys(rec['shard_ctx'], ['derive', 'fields'], "records.json['shard_ctx']")
    if rec['shard_ctx']['derive'] != 'table32[0x6511780 + index*4] + obj-value + shard*224, where shard = ([item] >> 0x26) & 0x3f':
        raise ValueError("records.json['shard_ctx']['derive'] is not exact")
    _exact_keys(rec['shard_ctx']['fields'], ['+0x28', '+0x30', '+0x38', '+0x40', '+0x68', '+0x78', '+0x80', '+0x88', '+0x98', '+0xc0', '+0xc8', '+0xd8'], "records.json['shard_ctx']['fields']")
    if rec['shard_ctx']['fields']['+0x28'] != 'distinct-ctx count':
        raise ValueError("records.json['shard_ctx']['fields']['+0x28'] is not exact")
    if rec['shard_ctx']['fields']['+0x30'] != 'last ctx':
        raise ValueError("records.json['shard_ctx']['fields']['+0x30'] is not exact")
    if rec['shard_ctx']['fields']['+0x38'] != 'visit count':
        raise ValueError("records.json['shard_ctx']['fields']['+0x38'] is not exact")
    if rec['shard_ctx']['fields']['+0x40'] != 'mutex (pthread_mutex_trylock)':
        raise ValueError("records.json['shard_ctx']['fields']['+0x40'] is not exact")
    if rec['shard_ctx']['fields']['+0x68'] != 'flag byte':
        raise ValueError("records.json['shard_ctx']['fields']['+0x68'] is not exact")
    if rec['shard_ctx']['fields']['+0x78'] != 'transfer addend (latch += r10)':
        raise ValueError("records.json['shard_ctx']['fields']['+0x78'] is not exact")
    if rec['shard_ctx']['fields']['+0x80'] != 'drain accumulator':
        raise ValueError("records.json['shard_ctx']['fields']['+0x80'] is not exact")
    if rec['shard_ctx']['fields']['+0x88'] != 'transfer subtrahend (latch -= r10)':
        raise ValueError("records.json['shard_ctx']['fields']['+0x88'] is not exact")
    if rec['shard_ctx']['fields']['+0x98'] != 'drain counter':
        raise ValueError("records.json['shard_ctx']['fields']['+0x98'] is not exact")
    if rec['shard_ctx']['fields']['+0xc0'] != 'head (per #220)':
        raise ValueError("records.json['shard_ctx']['fields']['+0xc0'] is not exact")
    if rec['shard_ctx']['fields']['+0xc8'] != 'slot (per #220)':
        raise ValueError("records.json['shard_ctx']['fields']['+0xc8'] is not exact")
    if rec['shard_ctx']['fields']['+0xd8'] != 'anchor (per #220)':
        raise ValueError("records.json['shard_ctx']['fields']['+0xd8'] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    # Original census semantics: incoming callers found by
    # scanning .text for the E8 opcode byte with the original
    # loop bound range(text_size - 5), only the recorded count
    # claimed; GOT every .rela.dyn addend naming the FDE start
    # (the old verifier read both ranges from readelf output).
    text_addr, text_off, text_size, _entsize = sections_map[".text"]
    text = data[text_off:text_off + text_size]
    rec = _validate_records(
        _read_records(_read_file(_packet() / "records.json",
                                 "records.json")))
    incoming = scan_targets(text, text_addr, 0xE8, FDE_START)
    _require(len(incoming) == EXPECT_INCOMING,
             "incoming callers %d != %d"
             % (len(incoming), EXPECT_INCOMING))
    print("incoming ok: %d E8 callers" % len(incoming))
    _require(rec["census"]["incoming_e8_to_fde"] == 56
             and rec["census"]["outgoing_e8"] == 50
             and rec["census"]["got"] == 0
             and rec["census"]["rela_dyn_entries"] == 60723
             and rec["feed_sites"] == [hex(s) for s in EXPECT_FEED]
             and rec["collect_sites"]
             == [hex(s) for s in EXPECT_COLLECT],
             "records census is not exact")
    entries = _rela_entries(data)
    _require(len(entries) == EXPECT_RELA,
             ".rela.dyn entry count is not exact")
    hits = [offset for offset, _info, addend in entries
            if addend == FDE_START]
    _require(not hits,
             "census GOT addends naming %#x: %s"
             % (FDE_START, [hex(x) for x in hits]))
    parse_rela_relative(data)
    print("got ok: 0 references, %d rela entries" % len(entries))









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
    """FDE bounds from .eh_frame plus exhibited shape: exhibits
    inside the FDE, two exhibited feed calls, two exhibited
    generation jumps, no exhibited ret (the single ret site
    0x63e9d5a is outside the exhibits and is pinned by
    KEY_BYTES plus the whole-FDE objdump census instead).

    The old verifier checked FDE bounds only by the endbr64
    bytes at both ends and never parsed .eh_frame, with strict
    counts by loose regex and no tiling against the exhibit
    ranges or their hex bytes. The exhibits are excerpts, so
    no whole-FDE exhibit tiling is claimed."""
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
    rets, calls, jumps = _exhibit_rows()
    _require(rets == [],
             "exhibited ret sites: %s" % [hex(x) for x in rets])
    _require(calls == sorted(EXHIBIT_CALLS),
             "exhibited call sites: %s" % [hex(x) for x in calls])
    _require(dict(jumps) == EXHIBIT_JUMPS,
             "exhibited jumps: %s" % (jumps,))
    print("FDE bounds ok: %#x..%#x (%dB), %d exhibited calls, "
          "%d exhibited jumps"
          % (FDE_START, FDE_END, FDE_END - FDE_START,
             len(calls), len(jumps)))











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
        check_fde(data)
        check_outgoing(data)
        check_census(data)
        check_manifest()
    except ValueError as exc:
        print("FAIL: %s" % exc)
        return 1
    if FAILURES:
        print("verifier: FAILED (%d checks)" % len(FAILURES))
        return 1
    print("verifier: all checks passed "
          "(%d excerpts, %d bytes, %d strict, "
          "outgoing 50 E8, incoming %d, MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, EXPECT_INCOMING,
             len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
