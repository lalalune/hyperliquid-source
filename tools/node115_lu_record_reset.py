#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-record-reset (packet #254).

Byte reads only; the node binary is never executed. Checks:
binary SHA/size, exhibit bytes, objdump regeneration, strict counts,
FDE bounds/entry/padding, one ret site, no jump mnemonics, both
copy-call rel32s, zero-constant qword, copy-helper bytes (cited only),
tag-clobber order, full census (E8/E9/LEA/rela.dyn), neighbour
disjointness, MANIFEST coverage. Exit 0 only when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by subprocess objdump output
re-parsed with loose regexes (the old verifier hard-coded the
.text/.rela.dyn file ranges with no section-table bounds,
name-string-table, duplicate-section-name, .rela.dyn
entry-size or trailing-partial-entry check, trusted
records.json field by field, whitespace-joined the hex
exhibits so upper-case/spaced/re-wrapped spellings aliased the
recorded bytes, counted strict lines by regex with no tiling
against the exhibit range or its hex bytes, and checked the
MANIFEST by entry count and digests only, never names or
order, with lines split unchecked and paths able to escape
the packet), the va - 0x1000 mapping is checked against
.text instead of assumed, and symlinked exhibit/binary/
records/manifest paths are refused. check(name, cond,
detail) keeps its exact merged shape (exact str name and
detail, exact bool condition, failures recorded by name);
off_text(va) gains the exact-int / va-below-0x1000 gate the
old plain subtraction lacked (every internal site is a valid
VA, so no checked fact changes), records.json is validated
exactly instead of being trusted field by field (the two
recorded boolean facts stay exact booleans; float/null
spellings and bool-for-int counts are refused), and a str
PACKET assignment is accepted exactly as before. Census
semantics are the original verifier's, preserved exactly:
E8/E9 are found by scanning .text for the opcode byte with
the original loop bound range(text_size - 5) (a candidate in
the last five bytes is not scanned), LEA forms are REX
0x48/0x4c only with opcode 0x8d and modrm mod=00 r/m=101
under range(text_size - 7), and the GOT census counts every
.rela.dyn addend naming the FDE start, any relocation type,
with no absolute-reference or FF 15 census claimed. The
four exhibits tile the whole 77-byte FDE gaplessly, so the
one-ret / no-jump / two-copy-call shape is read from tiled
exhibit rows, not a loose whole-FDE regex. Neighbour
disjointness includes code ranges decoded from stored FDEs
(authenticated corpus paths, own slug excluded,
real-path dedup, census/cited-only metadata subtrees
excluded, malformed neighbour records skipped as before);
an explicit neighbours dict is checked exactly as spelled.
main() takes no argv, exactly as the original (its runpy
prior-corpus test harness passes its own argv).

Usage: python3 tools/node115_lu_record_reset.py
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
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-record-reset"

import node115_prior_corpus as prior_corpus

EXPECT_SIZE = 105896032
TARGET_SIZE = EXPECT_SIZE
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA = EXPECT_SHA
FDE_START = 0x63bf7f0
FDE_END = 0x63bf83d
TARGET = FDE_START
COPY_HELPER = 0x63bfbf0
ZERO_CONST = 0xb9e830
CALLER_FDE = (0x63a5bf0, 0x63a6470)
RET_SITES = (0x63bf83c,)
RET_SITE = RET_SITES[0]
EXPECTED_E8 = [0x63a5c46, 0x63a5c91, 0x63a5d39, 0x63a5d9b, 0x63a5dfd, 0x63a5e60, 0x63a5ec2, 0x63a5f25, 0x63a5f8b, 0x63a5fee, 0x63a6051, 0x63a60cc, 0x63a6283, 0x63a62c8, 0x63a630d, 0x63a6351, 0x63a639a, 0x63a63dd]
CENSUS_E8 = EXPECTED_E8
INTERNAL_CALLS = {0x63bf81e: 0x63bfbf0, 0x63bf829: 0x63bfbf0}
EXHIBIT_CALLS = dict(INTERNAL_CALLS)
EXHIBIT_JUMPS = {}
EXCERPTS = [('wk_entry', 0x63bf7f0, 0x63bf80c, 8), ('wk_zero', 0x63bf80c, 0x63bf81b, 4), ('wk_copy', 0x63bf81b, 0x63bf82e, 5), ('wk_tail', 0x63bf82e, 0x63bf83d, 5)]
EXHIBITS = {name: (start, stop, stop - start, strict)
            for name, start, stop, strict in EXCERPTS}
KEY_BYTES = [(0x63bf7f0, 'f30f1efa'), (0x63bf7ee, 'cccc'), (0x63bf83d, 'cccccc'), (0x63bf840, 'f30f1efa'), (0x63bf83c, 'c3'), (0x63bf7f0, 'f30f1efa55660fefc0488d2d30f07dfa'), (0x63bfbf0, 'f30f1efa488b06488907c3')]
KEY_CALLS = [(0x63bf81e, 232, 0x63bfbf0, 'copy call record+8'), (0x63bf829, 232, 0x63bfbf0, 'copy call record+0')]
CENSUS = {FDE_START: (list(EXPECTED_E8), [])}
CENSUS_E9 = []
CENSUS_LEA = []
MANIFEST_NAMES = ['README.md', 'EVIDENCE.md', 'records.json', 'wk_entry.hex', 'wk_entry.objdump.txt', 'wk_zero.hex', 'wk_zero.objdump.txt', 'wk_copy.hex', 'wk_copy.objdump.txt', 'wk_tail.hex', 'wk_tail.objdump.txt', '../../../tools/node115_lu_record_reset.py', '../../../tests/test_node115_lu_record_reset.py', '../../../tests/test_node115_lu_record_reset_identity.py']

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
# and the fourteen recorded MANIFEST entries.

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
    elif type(value) is bool and exact:
        # This packet records two boolean facts
        # (entry_ignores_tag, mutex_and_flag_untouched); they
        # stay exact booleans and _validate_records pins their
        # values, so a bool still cannot alias an int count.
        pass
    elif exact:
        # This packet records no null/float fact; those
        # spellings must not alias a recorded fact (null is not
        # a census count, 77.0 is not the FDE byte total).
        raise ValueError("%s must carry exact dict/list/str/int/"
                         "bool values, not %s"
                         % (what, type(value).__name__))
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
    if (FDE_START, FDE_END, TARGET) != (0x63bf7f0, 0x63bf83d, 0x63bf7f0):
        raise ValueError("FDE bounds are not exact")
    _range_pair(FDE_START, FDE_END, "FDE range")
    if FDE_END - FDE_START != 77:
        raise ValueError("FDE size is not exact")
    if COPY_HELPER != 0x63bfbf0 or ZERO_CONST != 0xb9e830 or CALLER_FDE != (0x63a5bf0, 0x63a6470):
        raise ValueError("cited-address table is not exact")
    _va(COPY_HELPER, "copy helper"); _va(ZERO_CONST, "zero constant")
    _range_pair(CALLER_FDE[0], CALLER_FDE[1], "caller FDE range")
    if RET_SITES != (0x63bf83c,) or RET_SITE != 0x63bf83c:
        raise ValueError("RET_SITES table is not exact")
    for site in RET_SITES:
        _va(site, "ret site")
        if not FDE_START <= site < FDE_END:
            raise ValueError("ret site is outside the FDE")
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 4 or any(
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
    if names != ['wk_entry', 'wk_zero', 'wk_copy', 'wk_tail']:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop-start for _n,start,stop,_s in EXCERPTS) != 77:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n,_a,_b,strict in EXCERPTS) != 22:
        raise ValueError("EXCERPTS strict total is not exact")
    if EXCERPTS != [('wk_entry', 0x63bf7f0, 0x63bf80c, 8), ('wk_zero', 0x63bf80c, 0x63bf81b, 4), ('wk_copy', 0x63bf81b, 0x63bf82e, 5), ('wk_tail', 0x63bf82e, 0x63bf83d, 5)]:
        raise ValueError("EXCERPTS ranges are not the claimed exhibits")
    spans=sorted((start,stop) for _n,start,stop,_s in EXCERPTS)
    if spans[0][0] != FDE_START or spans[-1][1] != FDE_END or any(
            a1 != b0 for (_a0,a1),(b0,_b1) in zip(spans, spans[1:])):
        raise ValueError("exhibits do not tile the whole FDE gaplessly")
    if EXHIBITS != {name:(start,stop,stop-start,strict) for name,start,stop,strict in EXCERPTS}:
        raise ValueError("EXHIBITS table is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 7 or any(
            type(row) is not tuple or len(row) != 2 for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx in KEY_BYTES:
        _va(va, "key byte address")
        if type(hx) is not str or not hx or len(hx)%2 or not re.fullmatch(r"[0-9a-f]+", hx):
            raise ValueError("KEY_BYTES table is not exact")
    if KEY_BYTES != [(0x63bf7f0, 'f30f1efa'), (0x63bf7ee, 'cccc'), (0x63bf83d, 'cccccc'), (0x63bf840, 'f30f1efa'), (0x63bf83c, 'c3'), (0x63bf7f0, 'f30f1efa55660fefc0488d2d30f07dfa'), (0x63bfbf0, 'f30f1efa488b06488907c3')]:
        raise ValueError("KEY_BYTES table is not exact")
    if type(CENSUS) is not dict or CENSUS != {FDE_START: ([0x63a5c46, 0x63a5c91, 0x63a5d39, 0x63a5d9b, 0x63a5dfd, 0x63a5e60, 0x63a5ec2, 0x63a5f25, 0x63a5f8b, 0x63a5fee, 0x63a6051, 0x63a60cc, 0x63a6283, 0x63a62c8, 0x63a630d, 0x63a6351, 0x63a639a, 0x63a63dd], [])} or CENSUS_E9 != [] or CENSUS_LEA != []:
        raise ValueError("CENSUS table is not exact")
    if (type(KEY_CALLS) is not list or len(KEY_CALLS) != 2 or any(
            type(row) is not tuple or len(row) != 4 for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target"); _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
    if KEY_CALLS != [(0x63bf81e, 232, 0x63bfbf0, 'copy call record+8'), (0x63bf829, 232, 0x63bfbf0, 'copy call record+0')]:
        raise ValueError("KEY_CALLS table is not exact")
    if INTERNAL_CALLS != {0x63bf81e: 0x63bfbf0, 0x63bf829: 0x63bfbf0} or EXHIBIT_CALLS != INTERNAL_CALLS or EXHIBIT_JUMPS != {} or EXPECTED_E8 != [0x63a5c46, 0x63a5c91, 0x63a5d39, 0x63a5d9b, 0x63a5dfd, 0x63a5e60, 0x63a5ec2, 0x63a5f25, 0x63a5f8b, 0x63a5fee, 0x63a6051, 0x63a60cc, 0x63a6283, 0x63a62c8, 0x63a630d, 0x63a6351, 0x63a639a, 0x63a63dd] or CENSUS_E8 != EXPECTED_E8:
        raise ValueError("call/jump table is not exact")
    for site in EXPECTED_E8:
        _va(site, "census E8 site")
        if not CALLER_FDE[0] <= site < CALLER_FDE[1]:
            raise ValueError("census E8 site is outside the caller FDE")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 14
            or len(set(MANIFEST_NAMES)) != 14 or any(type(name) is not str or not name for name in MANIFEST_NAMES)):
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


def check(name, cond, detail=""):
    # Merged exact shape: exact str name and detail, exact
    # bool condition, failures recorded by name; the detail
    # is printed only on failure, exactly as the original.
    if type(name) is not str or type(detail) is not str:
        raise TypeError('check requires exact str name and detail')
    if type(cond) is not bool:
        raise TypeError('check requires exact bool condition')
    print(("ok: " if cond else "FAIL: ") + name
          + ("" if cond else " " + detail))
    if not cond:
        failures.append(name)  # exact-test namespace name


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









def off_text(va):
    # va below 0x1000 gave a negative offset (tail slice) and
    # bool va aliased 1: wrong bytes, no error.
    if type(va) is not int:
        raise TypeError('off_text requires exact int va')
    if va < 0x1000:
        raise ValueError('off_text va below 0x1000')
    return va - 0x1000


off = off_text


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
    # Only the four claimed exhibits have an objdump identity; a
    # coerced, reversed or unclaimed range is refused.  Exhibits
    # return their stored lines (the old reader counted them with
    # a loose STRICT_RE, with no tiling against the exhibit range
    # or its hex bytes); the exhibits tile the whole FDE
    # gaplessly, but no single exhibit range spans it.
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


def _scan_lea(text, text_addr, target):
    """RIP-relative LEA forms naming target: REX 0x48/0x4c
    only, 8d, modrm with mod=00 r/m=101, exact 7-byte
    instruction identity. The REX set and the original loop
    bound range(text_size - 7) (a candidate in the last
    seven bytes is not scanned) are the original verifier's
    census semantics, preserved exactly; the scan runs over
    .text as the original did, with exact identities."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    lea = []
    for rex in (0x48, 0x4C):
        for modrm in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
            pat = bytes([rex, 0x8D, modrm])
            i = text.find(pat)
            while i != -1:
                if i + 8 <= len(text):
                    disp = struct.unpack("<i", text[i + 3:i + 7])[0]
                    if text_addr + i + 7 + disp == target:
                        lea.append(text_addr + i)
                i = text.find(pat, i + 1)
    return sorted(lea)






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
    and spellings, and the two recorded boolean facts pinned
    as exact booleans. The old verifier trusted records.json
    field by field, so a re-spelled census/exhibit record
    aliased the packet it claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['binary', 'binary_bytes', 'binary_sha256', 'census', 'cited_only_not_claimed', 'exhibits', 'function'], 'records.json')
    if rec['binary'] != 'artifacts/node/115/hl-node':
        raise ValueError("records.json['binary'] is not exact")
    if type(rec['binary_bytes']) is not int or rec['binary_bytes'] != 105896032:
        raise ValueError("records.json['binary_bytes'] is not exact")
    if rec['binary_sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("records.json['binary_sha256'] is not exact")
    _exact_keys(rec['census'], ['caller_fde', 'caller_fde_sites', 'e8_to_work_function', 'e9_to_work_function', 'method', 'rela_dyn_addends_equal_work_function', 'rela_dyn_entries', 'rip_lea_to_work_function', 'sites'], "records.json['census']")
    if type(rec['census']['caller_fde']) is not list or len(rec['census']['caller_fde']) != 2:
        raise ValueError("records.json['census']['caller_fde'] is not exact")
    if rec['census']['caller_fde'][0] != '0x63a5bf0':
        raise ValueError("records.json['census']['caller_fde'][0] is not exact")
    if rec['census']['caller_fde'][1] != '0x63a6470':
        raise ValueError("records.json['census']['caller_fde'][1] is not exact")
    if type(rec['census']['caller_fde_sites']) is not int or rec['census']['caller_fde_sites'] != 18:
        raise ValueError("records.json['census']['caller_fde_sites'] is not exact")
    if type(rec['census']['e8_to_work_function']) is not int or rec['census']['e8_to_work_function'] != 18:
        raise ValueError("records.json['census']['e8_to_work_function'] is not exact")
    if type(rec['census']['e9_to_work_function']) is not int or rec['census']['e9_to_work_function'] != 0:
        raise ValueError("records.json['census']['e9_to_work_function'] is not exact")
    if rec['census']['method'] != 'raw E8/E9 scan over .text file offsets 0x1418300..0x63f0ba0, every E8 site rel32-verified to 0x63bf7f0; grouped by .eh_frame FDE; rip-relative LEA scan and .rela.dyn addend scan (see verifier)':
        raise ValueError("records.json['census']['method'] is not exact")
    if type(rec['census']['rela_dyn_addends_equal_work_function']) is not int or rec['census']['rela_dyn_addends_equal_work_function'] != 0:
        raise ValueError("records.json['census']['rela_dyn_addends_equal_work_function'] is not exact")
    if type(rec['census']['rela_dyn_entries']) is not int or rec['census']['rela_dyn_entries'] != 60723:
        raise ValueError("records.json['census']['rela_dyn_entries'] is not exact")
    if type(rec['census']['rip_lea_to_work_function']) is not int or rec['census']['rip_lea_to_work_function'] != 0:
        raise ValueError("records.json['census']['rip_lea_to_work_function'] is not exact")
    if type(rec['census']['sites']) is not list or len(rec['census']['sites']) != 18:
        raise ValueError("records.json['census']['sites'] is not exact")
    if rec['census']['sites'][0] != '0x63a5c46':
        raise ValueError("records.json['census']['sites'][0] is not exact")
    if rec['census']['sites'][1] != '0x63a5c91':
        raise ValueError("records.json['census']['sites'][1] is not exact")
    if rec['census']['sites'][2] != '0x63a5d39':
        raise ValueError("records.json['census']['sites'][2] is not exact")
    if rec['census']['sites'][3] != '0x63a5d9b':
        raise ValueError("records.json['census']['sites'][3] is not exact")
    if rec['census']['sites'][4] != '0x63a5dfd':
        raise ValueError("records.json['census']['sites'][4] is not exact")
    if rec['census']['sites'][5] != '0x63a5e60':
        raise ValueError("records.json['census']['sites'][5] is not exact")
    if rec['census']['sites'][6] != '0x63a5ec2':
        raise ValueError("records.json['census']['sites'][6] is not exact")
    if rec['census']['sites'][7] != '0x63a5f25':
        raise ValueError("records.json['census']['sites'][7] is not exact")
    if rec['census']['sites'][8] != '0x63a5f8b':
        raise ValueError("records.json['census']['sites'][8] is not exact")
    if rec['census']['sites'][9] != '0x63a5fee':
        raise ValueError("records.json['census']['sites'][9] is not exact")
    if rec['census']['sites'][10] != '0x63a6051':
        raise ValueError("records.json['census']['sites'][10] is not exact")
    if rec['census']['sites'][11] != '0x63a60cc':
        raise ValueError("records.json['census']['sites'][11] is not exact")
    if rec['census']['sites'][12] != '0x63a6283':
        raise ValueError("records.json['census']['sites'][12] is not exact")
    if rec['census']['sites'][13] != '0x63a62c8':
        raise ValueError("records.json['census']['sites'][13] is not exact")
    if rec['census']['sites'][14] != '0x63a630d':
        raise ValueError("records.json['census']['sites'][14] is not exact")
    if rec['census']['sites'][15] != '0x63a6351':
        raise ValueError("records.json['census']['sites'][15] is not exact")
    if rec['census']['sites'][16] != '0x63a639a':
        raise ValueError("records.json['census']['sites'][16] is not exact")
    if rec['census']['sites'][17] != '0x63a63dd':
        raise ValueError("records.json['census']['sites'][17] is not exact")
    _exact_keys(rec['cited_only_not_claimed'], ['copy_helper', 'packet_251_helper', 'packet_252_census', 'packet_253_caller_fde', 'zero_constant'], "records.json['cited_only_not_claimed']")
    _exact_keys(rec['cited_only_not_claimed']['copy_helper'], ['fde', 'note'], "records.json['cited_only_not_claimed']['copy_helper']")
    if type(rec['cited_only_not_claimed']['copy_helper']['fde']) is not list or len(rec['cited_only_not_claimed']['copy_helper']['fde']) != 2:
        raise ValueError("records.json['cited_only_not_claimed']['copy_helper']['fde'] is not exact")
    if rec['cited_only_not_claimed']['copy_helper']['fde'][0] != '0x63bfbf0':
        raise ValueError("records.json['cited_only_not_claimed']['copy_helper']['fde'][0] is not exact")
    if rec['cited_only_not_claimed']['copy_helper']['fde'][1] != '0x63bfbfb':
        raise ValueError("records.json['cited_only_not_claimed']['copy_helper']['fde'][1] is not exact")
    if rec['cited_only_not_claimed']['copy_helper']['note'] != 'small qword-copy helper (mov (%rsi),%rax; mov %rax,(%rdi); ret), called twice from this function; decoded for semantics, cited only, not claimed':
        raise ValueError("records.json['cited_only_not_claimed']['copy_helper']['note'] is not exact")
    _exact_keys(rec['cited_only_not_claimed']['packet_251_helper'], ['fde', 'note'], "records.json['cited_only_not_claimed']['packet_251_helper']")
    if type(rec['cited_only_not_claimed']['packet_251_helper']['fde']) is not list or len(rec['cited_only_not_claimed']['packet_251_helper']['fde']) != 2:
        raise ValueError("records.json['cited_only_not_claimed']['packet_251_helper']['fde'] is not exact")
    if rec['cited_only_not_claimed']['packet_251_helper']['fde'][0] != '0x63bf680':
        raise ValueError("records.json['cited_only_not_claimed']['packet_251_helper']['fde'][0] is not exact")
    if rec['cited_only_not_claimed']['packet_251_helper']['fde'][1] != '0x63bf7ee':
        raise ValueError("records.json['cited_only_not_claimed']['packet_251_helper']['fde'][1] is not exact")
    if rec['cited_only_not_claimed']['packet_251_helper']['note'] != 'the wait helper itself; cited, not claimed here':
        raise ValueError("records.json['cited_only_not_claimed']['packet_251_helper']['note'] is not exact")
    _exact_keys(rec['cited_only_not_claimed']['packet_252_census'], ['note'], "records.json['cited_only_not_claimed']['packet_252_census']")
    if rec['cited_only_not_claimed']['packet_252_census']['note'] != 'packet #252 surveyed all 474 wait-helper sites and counted the 18 work-function call sites inside 0x63a5bf0..0x63a6470, but claimed no byte of either FDE':
        raise ValueError("records.json['cited_only_not_claimed']['packet_252_census']['note'] is not exact")
    _exact_keys(rec['cited_only_not_claimed']['packet_253_caller_fde'], ['fde', 'note'], "records.json['cited_only_not_claimed']['packet_253_caller_fde']")
    if type(rec['cited_only_not_claimed']['packet_253_caller_fde']['fde']) is not list or len(rec['cited_only_not_claimed']['packet_253_caller_fde']['fde']) != 2:
        raise ValueError("records.json['cited_only_not_claimed']['packet_253_caller_fde']['fde'] is not exact")
    if rec['cited_only_not_claimed']['packet_253_caller_fde']['fde'][0] != '0x63a5bf0':
        raise ValueError("records.json['cited_only_not_claimed']['packet_253_caller_fde']['fde'][0] is not exact")
    if rec['cited_only_not_claimed']['packet_253_caller_fde']['fde'][1] != '0x63a6470':
        raise ValueError("records.json['cited_only_not_claimed']['packet_253_caller_fde']['fde'][1] is not exact")
    if rec['cited_only_not_claimed']['packet_253_caller_fde']['note'] != "the sole caller of this function (all 18 sites); its exhibits are packet #253's, cited here, not claimed":
        raise ValueError("records.json['cited_only_not_claimed']['packet_253_caller_fde']['note'] is not exact")
    _exact_keys(rec['cited_only_not_claimed']['zero_constant'], ['address', 'note'], "records.json['cited_only_not_claimed']['zero_constant']")
    if rec['cited_only_not_claimed']['zero_constant']['address'] != '0xb9e830':
        raise ValueError("records.json['cited_only_not_claimed']['zero_constant']['address'] is not exact")
    if rec['cited_only_not_claimed']['zero_constant']['note'] != 'qword in .rodata read as 0; the source operand of both copy calls; cited, not claimed':
        raise ValueError("records.json['cited_only_not_claimed']['zero_constant']['note'] is not exact")
    _exact_keys(rec['exhibits'], ['wk_copy', 'wk_entry', 'wk_tail', 'wk_zero'], "records.json['exhibits']")
    _exact_keys(rec['exhibits']['wk_copy'], ['bytes', 'range', 'shows', 'strict'], "records.json['exhibits']['wk_copy']")
    if type(rec['exhibits']['wk_copy']['bytes']) is not int or rec['exhibits']['wk_copy']['bytes'] != 19:
        raise ValueError("records.json['exhibits']['wk_copy']['bytes'] is not exact")
    if type(rec['exhibits']['wk_copy']['range']) is not list or len(rec['exhibits']['wk_copy']['range']) != 2:
        raise ValueError("records.json['exhibits']['wk_copy']['range'] is not exact")
    if rec['exhibits']['wk_copy']['range'][0] != '0x63bf81b':
        raise ValueError("records.json['exhibits']['wk_copy']['range'][0] is not exact")
    if rec['exhibits']['wk_copy']['range'][1] != '0x63bf82e':
        raise ValueError("records.json['exhibits']['wk_copy']['range'][1] is not exact")
    if rec['exhibits']['wk_copy']['shows'] != 'Two qword copies from the zero constant: mov %rbp,%rsi; call 0x63bfbf0 (dst record+8); mov %rbp,%rsi; mov %rbx,%rdi; call 0x63bfbf0 (dst record+0)':
        raise ValueError("records.json['exhibits']['wk_copy']['shows'] is not exact")
    if type(rec['exhibits']['wk_copy']['strict']) is not int or rec['exhibits']['wk_copy']['strict'] != 5:
        raise ValueError("records.json['exhibits']['wk_copy']['strict'] is not exact")
    _exact_keys(rec['exhibits']['wk_entry'], ['bytes', 'range', 'shows', 'strict'], "records.json['exhibits']['wk_entry']")
    if type(rec['exhibits']['wk_entry']['bytes']) is not int or rec['exhibits']['wk_entry']['bytes'] != 28:
        raise ValueError("records.json['exhibits']['wk_entry']['bytes'] is not exact")
    if type(rec['exhibits']['wk_entry']['range']) is not list or len(rec['exhibits']['wk_entry']['range']) != 2:
        raise ValueError("records.json['exhibits']['wk_entry']['range'] is not exact")
    if rec['exhibits']['wk_entry']['range'][0] != '0x63bf7f0':
        raise ValueError("records.json['exhibits']['wk_entry']['range'][0] is not exact")
    if rec['exhibits']['wk_entry']['range'][1] != '0x63bf80c':
        raise ValueError("records.json['exhibits']['wk_entry']['range'][1] is not exact")
    if rec['exhibits']['wk_entry']['shows'] != 'Entry: endbr64, push %rbp, pxor %xmm0, lea 0xb9e830 into %rbp (zero-constant address), lea record+8 into %rdi, push %rbx, mov record into %rbx, sub $0x8; the tag argument in %rdi is never read before being clobbered':
        raise ValueError("records.json['exhibits']['wk_entry']['shows'] is not exact")
    if type(rec['exhibits']['wk_entry']['strict']) is not int or rec['exhibits']['wk_entry']['strict'] != 8:
        raise ValueError("records.json['exhibits']['wk_entry']['strict'] is not exact")
    _exact_keys(rec['exhibits']['wk_tail'], ['bytes', 'range', 'shows', 'strict'], "records.json['exhibits']['wk_tail']")
    if type(rec['exhibits']['wk_tail']['bytes']) is not int or rec['exhibits']['wk_tail']['bytes'] != 15:
        raise ValueError("records.json['exhibits']['wk_tail']['bytes'] is not exact")
    if type(rec['exhibits']['wk_tail']['range']) is not list or len(rec['exhibits']['wk_tail']['range']) != 2:
        raise ValueError("records.json['exhibits']['wk_tail']['range'] is not exact")
    if rec['exhibits']['wk_tail']['range'][0] != '0x63bf82e':
        raise ValueError("records.json['exhibits']['wk_tail']['range'][0] is not exact")
    if rec['exhibits']['wk_tail']['range'][1] != '0x63bf83d':
        raise ValueError("records.json['exhibits']['wk_tail']['range'][1] is not exact")
    if rec['exhibits']['wk_tail']['shows'] != 'Tail: movq $0, 0x30(%rbx) (last-tag slot := 0), add $0x8, pop %rbx, pop %rbp, ret at 0x63bf83c':
        raise ValueError("records.json['exhibits']['wk_tail']['shows'] is not exact")
    if type(rec['exhibits']['wk_tail']['strict']) is not int or rec['exhibits']['wk_tail']['strict'] != 5:
        raise ValueError("records.json['exhibits']['wk_tail']['strict'] is not exact")
    _exact_keys(rec['exhibits']['wk_zero'], ['bytes', 'range', 'shows', 'strict'], "records.json['exhibits']['wk_zero']")
    if type(rec['exhibits']['wk_zero']['bytes']) is not int or rec['exhibits']['wk_zero']['bytes'] != 15:
        raise ValueError("records.json['exhibits']['wk_zero']['bytes'] is not exact")
    if type(rec['exhibits']['wk_zero']['range']) is not list or len(rec['exhibits']['wk_zero']['range']) != 2:
        raise ValueError("records.json['exhibits']['wk_zero']['range'] is not exact")
    if rec['exhibits']['wk_zero']['range'][0] != '0x63bf80c':
        raise ValueError("records.json['exhibits']['wk_zero']['range'][0] is not exact")
    if rec['exhibits']['wk_zero']['range'][1] != '0x63bf81b':
        raise ValueError("records.json['exhibits']['wk_zero']['range'][1] is not exact")
    if rec['exhibits']['wk_zero']['shows'] != 'Zeroing: movups %xmm0 to record+0x00, +0x10, +0x20, +0x30 — record+0x00..+0x40 := 0 (helper stats +0x00..+0x24 and caller triple +0x28/+0x30/+0x38)':
        raise ValueError("records.json['exhibits']['wk_zero']['shows'] is not exact")
    if type(rec['exhibits']['wk_zero']['strict']) is not int or rec['exhibits']['wk_zero']['strict'] != 4:
        raise ValueError("records.json['exhibits']['wk_zero']['strict'] is not exact")
    _exact_keys(rec['function'], ['entry_ignores_tag', 'fde', 'fde_bytes', 'mutex_and_flag_untouched', 'net_effect', 'padding_after_bytes', 'padding_after_range', 'padding_before_bytes', 'padding_before_range', 'ret_site', 'zero_constant_address', 'zero_constant_qword'], "records.json['function']")
    if type(rec['function']['entry_ignores_tag']) is not bool or rec['function']['entry_ignores_tag'] is not True:
        raise ValueError("records.json['function']['entry_ignores_tag'] is not exact")
    if type(rec['function']['fde']) is not list or len(rec['function']['fde']) != 2:
        raise ValueError("records.json['function']['fde'] is not exact")
    if rec['function']['fde'][0] != '0x63bf7f0':
        raise ValueError("records.json['function']['fde'][0] is not exact")
    if rec['function']['fde'][1] != '0x63bf83d':
        raise ValueError("records.json['function']['fde'][1] is not exact")
    if type(rec['function']['fde_bytes']) is not int or rec['function']['fde_bytes'] != 77:
        raise ValueError("records.json['function']['fde_bytes'] is not exact")
    if type(rec['function']['mutex_and_flag_untouched']) is not bool or rec['function']['mutex_and_flag_untouched'] is not True:
        raise ValueError("records.json['function']['mutex_and_flag_untouched'] is not exact")
    if rec['function']['net_effect'] != 'record+0x00..+0x40 := 0; mutex at +0x40 and flag at +0x68 untouched; tag argument ignored':
        raise ValueError("records.json['function']['net_effect'] is not exact")
    if type(rec['function']['padding_after_bytes']) is not int or rec['function']['padding_after_bytes'] != 3:
        raise ValueError("records.json['function']['padding_after_bytes'] is not exact")
    if type(rec['function']['padding_after_range']) is not list or len(rec['function']['padding_after_range']) != 2:
        raise ValueError("records.json['function']['padding_after_range'] is not exact")
    if rec['function']['padding_after_range'][0] != '0x63bf83d':
        raise ValueError("records.json['function']['padding_after_range'][0] is not exact")
    if rec['function']['padding_after_range'][1] != '0x63bf840':
        raise ValueError("records.json['function']['padding_after_range'][1] is not exact")
    if type(rec['function']['padding_before_bytes']) is not int or rec['function']['padding_before_bytes'] != 2:
        raise ValueError("records.json['function']['padding_before_bytes'] is not exact")
    if type(rec['function']['padding_before_range']) is not list or len(rec['function']['padding_before_range']) != 2:
        raise ValueError("records.json['function']['padding_before_range'] is not exact")
    if rec['function']['padding_before_range'][0] != '0x63bf7ee':
        raise ValueError("records.json['function']['padding_before_range'][0] is not exact")
    if rec['function']['padding_before_range'][1] != '0x63bf7f0':
        raise ValueError("records.json['function']['padding_before_range'][1] is not exact")
    if rec['function']['ret_site'] != '0x63bf83c':
        raise ValueError("records.json['function']['ret_site'] is not exact")
    if rec['function']['zero_constant_address'] != '0xb9e830':
        raise ValueError("records.json['function']['zero_constant_address'] is not exact")
    if type(rec['function']['zero_constant_qword']) is not int or rec['function']['zero_constant_qword'] != 0:
        raise ValueError("records.json['function']['zero_constant_qword'] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    # Original census semantics: E8/E9 found by scanning .text
    # for the opcode byte with the original loop bound
    # range(text_size - 5), LEA REX 0x48/0x4c only with opcode
    # 0x8d and modrm mod=00 r/m=101 under range(text_size - 7),
    # GOT every .rela.dyn addend naming the FDE start (the old
    # verifier hard-coded the .text/.rela.dyn file ranges).
    text_addr, text_off, text_size, _entsize = sections_map[".text"]
    text = data[text_off:text_off + text_size]
    rec = _validate_records(
        _read_records(_read_file(_packet() / "records.json",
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
    _require(rec["census"]["sites"] == [hex(s) for s in EXPECTED_E8]
             and rec["census"]["e8_to_work_function"] == 18
             and rec["census"]["e9_to_work_function"] == 0
             and rec["census"]["rip_lea_to_work_function"] == 0
             and rec["census"]["rela_dyn_addends_equal_work_function"] == 0
             and rec["census"]["rela_dyn_entries"] == 60723,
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
    print("census ok: record-reset 18 E8, 0 E9, 0 LEA, 0 GOT, "
          "%d rela entries" % len(entries))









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
    """FDE bounds from .eh_frame plus exhibited shape: the four
    exhibits tile the whole FDE gaplessly, two exhibited copy
    calls, no exhibited jumps, the single exhibited ret.

    The old verifier counted ret/jump shape by loose regex
    over the stored objdump text and never parsed .eh_frame,
    with no tiling against the exhibit ranges or their hex
    bytes; because the exhibits tile the whole FDE, the tiled
    rows carry the whole-FDE shape exactly."""
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    eh_addr, eh_off, eh_size, _entsize = sections_map[".eh_frame"]
    fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
    _require((FDE_START, FDE_END) in fdes,
             "FDE bounds %#x..%#x not in .eh_frame"
             % (FDE_START, FDE_END))
    spans = sorted((start, stop) for _n, start, stop, _s in EXCERPTS)
    _require(spans[0][0] == FDE_START and spans[-1][1] == FDE_END
             and all(a1 == b0 for (_a0, a1), (b0, _b1)
                     in zip(spans, spans[1:])),
             "exhibits do not tile the whole FDE gaplessly")
    rets, calls, jumps = _exhibit_rows()
    _require(rets == list(RET_SITES),
             "exhibited ret sites: %s" % [hex(x) for x in rets])
    _require(calls == sorted(EXHIBIT_CALLS),
             "exhibited call sites: %s" % [hex(x) for x in calls])
    _require(dict(jumps) == EXHIBIT_JUMPS,
             "exhibited jumps: %s" % (jumps,))
    print("FDE ok: record-reset %dB, %d exhibited calls, "
          "%d exhibited jumps"
          % (FDE_END - FDE_START, len(calls), len(jumps)))


def check_zero_constant(data):
    """Zero-constant qword at 0xb9e830, read at its file offset
    exactly as the original (.rodata VA as-is), bounds-checked
    instead of a possibly truncated tail slice."""
    data = _data(data, "ELF image")
    _require(ZERO_CONST + 8 <= len(data),
             "zero constant range is out of bounds")
    _require(data[ZERO_CONST:ZERO_CONST + 8] == b"\x00" * 8,
             "zero constant qword at 0xb9e830 is not 0")
    print("zero constant ok: qword at 0xb9e830 is 0")









def _stored_frame_range(row, data):
    """Recover the code range from an [FDE address, frame bytes] exhibit."""
    if data is None:
        data = check_binary()
    va, off, size, _ = _sections(data)[".eh_frame"]
    address, encoded = row["fde"]
    _require(type(address) is str and re.fullmatch(r"0x[0-9a-f]+", address) is not None,
             "stored FDE address is not hexadecimal")
    at = int(address, 16)
    raw = bytes.fromhex(encoded)
    _require(len(raw) >= 16 and raw.hex() == encoded and va <= at
             and at + len(raw) <= va + size, "invalid stored FDE extent")
    pos = off + at - va
    _require(raw == data[pos:pos + len(raw)], "stored FDE differs from .eh_frame")
    # #115 CIEs use PC-relative signed dword starts (parse_eh_frame).
    length, cie, displacement, span = struct.unpack_from("<IIiI", raw)
    _require(length + 4 == len(raw) and 0 < cie <= at + 4 - va,
             "invalid stored FDE header")
    start = at + 8 + displacement
    end = start + span
    _require((row.get("start"), row.get("end")) == (hex(start), hex(end)),
             "stored FDE disagrees with declared code range")
    return _range_pair(start, end, "stored FDE")


def _ranges_from(obj, out, meta=False, *, data=None):
    """Claimed ranges from one neighbour records object, with
    the original metadata-subtree exclusions preserved exactly
    (census/cited-only subtrees cite ranges they do not claim,
    so counting a citation as a claim would falsely block the
    follow-up the citing packet invited)."""
    META_KEYS = ("census", "cited_only_not_claimed",
                 "largest_caller_fde", "arg_shape_census",
                 "displacement_census")
    if isinstance(obj, dict):
        if not meta:
            for key in ("range", "fde"):
                v = obj.get(key)
                if isinstance(v, list) and len(v) == 2:
                    # Unwind exhibits also use "fde" for [VA, raw hex].
                    # A 64-bit address needs at most 16 bare hex digits.
                    if (key == "fde" and "start" in obj and "end" in obj
                            and type(v[1]) is str and len(v[1]) > 16
                            and not v[1].lower().startswith("0x")):
                        out.append(_stored_frame_range(obj, data))
                        continue
                    try:
                        out.append((int(v[0], 16), int(v[1], 16)))
                    except (ValueError, TypeError):
                        pass
        for k, v in obj.items():
            _ranges_from(v, out, meta or k in META_KEYS, data=data)
    elif isinstance(obj, list):
        for v in obj:
            _ranges_from(v, out, meta, data=data)


def check_neighbours(neighbours=None, *, data=None):
    """No neighbouring claimed range overlaps the FDE/exhibits.

    The pinned prior-corpus scan checks interval claims and
    byte-backed FDEs against #115. It uses authenticated paths, own
    slug excluded, real-path dedup, census/cited-only
    metadata subtrees excluded, malformed neighbour records
    skipped, and the verdict recorded through check() by name
    ("pinned public prior corpus", "no neighbour overlap").
    An explicit neighbours dict is instead checked exactly as
    spelled (exact labels, exact int bounds, reversed or
    malformed ranges refused)."""
    if neighbours is None:
        seen_paths = set()
        claimed = set()
        for path in prior_corpus.paths(ROOT):
            if Path(path).parent.name == "RE-001-node115-lu-record-reset":
                continue
            real = os.path.realpath(path)
            if real in seen_paths:
                continue
            seen_paths.add(real)
            try:
                with open(real) as source:
                    rec = json.load(source)
            except Exception:
                continue
            tmp = []
            _ranges_from(rec, tmp, data=data)
            claimed.update(tmp)
        check("pinned public prior corpus",
              prior_corpus.is_verified(ROOT))
        overlaps = [(a, b) for (a, b) in claimed
                    if a < FDE_END and FDE_START < b]
        print("note: disjointness inputs: %d record files, "
              "%d unique claimed ranges"
              % (len(seen_paths), len(claimed)))
        check("no neighbour overlap", not overlaps,
              str(overlaps[:5]))
        return len(seen_paths)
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
        for _name, start, stop, _s in EXCERPTS:
            _require(hi <= start or lo >= stop,
                     "exhibit overlaps %s" % label)
    print("neighbours ok: %d claimed ranges disjoint" % checked)
    return checked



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
             "MANIFEST entries are not the recorded fourteen")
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
    # No argv, exactly as the original: its runpy prior-corpus
    # test harness passes its own argv to the script.
    try:
        _validate_tables()
        data = check_binary()
        nbytes, nstrict = check_excerpts(data)
        check_key_bytes(data)
        check_zero_constant(data)
        check_fde(data)
        check_census(data)
        check_neighbours(data=data)
        check_manifest()
    except ValueError as exc:
        print("FAIL: %s" % exc)
        return 1
    if FAILURES:
        print("verifier: FAILED (%d checks)" % len(FAILURES))
        return 1
    print("verifier: all checks passed "
          "(%d excerpts, %d bytes, %d strict, "
          "census 18 E8 sites, MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
