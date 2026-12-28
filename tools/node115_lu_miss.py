#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-miss (packet #215).

Checks, against node #115 only (never executes the binary):
  - binary SHA-256 / size
  - the 5 claimed excerpts (hex bytes + objdump lines + strict counts)
  - exact key bytes for claims outside the excerpts
  - call targets for the census spot sites and key callees
  - whole-file census for the miss handler
    (E8/E9 byte scan + records.json site list, LEA forms, .rela.dyn addends)
  - FDE bounds from .eh_frame
  - MANIFEST.sha256 coverage

Exit 0 only when every check passes.  Every entry point reads
through one validated identity reader (below): the ELF section
table, .eh_frame, .rela.dyn, the objdump/hex exhibits, records.json
and the MANIFEST are parsed exactly in-process instead of being
scraped from objdump/readelf/sha256sum subprocess text, the
va - 0x1000 mapping is checked against .text instead of assumed,
and symlinked exhibit/binary/manifest paths are refused.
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
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-miss"

EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032

# (name, start VA, end VA, strict mnemonics)
EXCERPTS = [
    ("mh_head", 0x63D9700, 0x63D9739, 18),
    ("mh_fast", 0x63D9830, 0x63D984F, 8),
    ("mh_insert", 0x63D9745, 0x63D97A1, 18),
    ("mh_lock", 0x63D97B5, 0x63D97D7, 9),
    ("mh_alloc", 0x63D97F3, 0x63D9813, 9),
]

# Exact bytes for claims outside the excerpts: (VA, hex).
KEY_BYTES = [
    (0x63D97AF, "c3"),                # handler: ret
    (0x63D97D7, "4983464001"),        # addq $1,0x40(%r14) (acquisitions)
    (0x63D97DC, "4d3b4638"),          # cmp 0x38(%r14),%r8 (last thread)
    (0x63D97E2, "4983463001"),        # addq $1,0x30(%r14) (switches)
    (0x63D97E7, "4d894638"),          # mov %r8,0x38(%r14)
    (0x63D97EB, "4d8b2f"),            # mov (%r15),%r13 (slot re-read)
    (0x63D9810, "498907"),            # mov %rax,(%r15) (slot install)
    (0x63D9813, "41c6467000"),        # movb $0x0,0x70(%r14) (success exit)
    (0x63D9848, "31c0"),              # xor %eax,%eax (strict NULL)
    (0x63D9857, "41c6467001"),        # movb $0x1,0x70(%r14) (contended)
    (0x63D9866, "41c6467000"),        # movb $0x0,0x70(%r14) (alloc-fail exit)
    (0x63D9874, "31c0"),              # xor %eax,%eax (alloc-fail NULL)
    (0x63AE248, "e9a0fdffff"),        # worker: jmp 0x63adfed (re-entry)
]

# (call site VA, expected target VA)
KEY_CALLS = [
    (0x63D9761, 0x63F0A70),   # handler -> memmove@plt
    (0x63D97C9, 0x63F17B0),   # handler -> pthread_mutex_trylock@plt
    (0x63D981C, 0x63F0B70),   # handler -> pthread_mutex_unlock@plt
    (0x63D986F, 0x63F0B70),   # handler -> pthread_mutex_unlock@plt
    (0x63D9852, 0x63BF680),   # handler -> contention helper
    (0x63D9803, 0x636B370),   # handler -> allocator
    (0x63AE239, 0x63D9700),   # worker -> miss handler
    (0x63ADE8D, 0x63D9700),   # census spot: sibling lookup
    (0x63AE627, 0x63D9700),   # census spot: alloc-mode site
    (0x634976B, 0x63D9700),   # census spot: insert-mode site
    (0x63EDEF6, 0x63D9700),   # census spot: insert-mode site
]

TARGET = 0x63D9700
EXPECT_E8 = 168
HANDLER_FDE = (0x63D9700, 0x63D987B)
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "mh_head.hex", "mh_head.objdump.txt",
    "mh_fast.hex", "mh_fast.objdump.txt",
    "mh_insert.hex", "mh_insert.objdump.txt",
    "mh_lock.hex", "mh_lock.objdump.txt",
    "mh_alloc.hex", "mh_alloc.objdump.txt",
    "../../../tools/node115_lu_miss.py",
    "../../../tests/test_node115_lu_miss.py",
    "../../../tests/test_node115_lu_miss_identity.py",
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
        # This packet records no null/bool/float fact; those spellings
        # must not alias a recorded fact (false is not handler_e9 0,
        # 168.0 is not handler_e8 168).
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
        if expect is not None and addr != expect:
            raise ValueError("instruction addresses do not tile: %r" % line)
        expect = addr + len(parsed[1].split(" "))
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


def parse_sections(data):
    return _elf_sections(data)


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
    _va(TARGET, "handler target")
    _int(EXPECT_E8, "expected E8 census", 1, _U64)
    _range_pair(HANDLER_FDE[0], HANDLER_FDE[1], "handler FDE")
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 5 or any(
            type(row) is not tuple or len(row) != 4
            for row in EXCERPTS)):
        raise ValueError("EXCERPTS table is not exact")
    names = []
    for name, start, stop, strict in EXCERPTS:
        _label(name, "excerpt name")
        if not re.fullmatch(r"mh_[a-z]+", name) or name in names:
            raise ValueError("EXCERPTS table is not exact")
        names.append(name)
        _range_pair(start, stop, "excerpt range")
        _int(strict, "excerpt strict count", 1, stop - start)
    if names != ["mh_head", "mh_fast", "mh_insert", "mh_lock",
                 "mh_alloc"]:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop - start for _n, start, stop, _s in EXCERPTS) != 246:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n, _a, _b, strict in EXCERPTS) != 62:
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
    if (type(KEY_CALLS) is not list or len(KEY_CALLS) != 11 or any(
            type(row) is not tuple or len(row) != 2
            for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, target in KEY_CALLS:
        _va(site, "key call site")
        _va(target, "key call target")
    if len({site for site, _t in KEY_CALLS}) != len(KEY_CALLS):
        raise ValueError("KEY_CALLS table is not exact")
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
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError("fail requires exact str message")
    print("FAIL: %s" % msg)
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
    # The old reader assumed va - 0x1000; the mapping is now checked
    # against the section table, never assumed.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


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
    # n<0 read to EOF and n==0 returned empty, bool n aliased 1,
    # and a short read past EOF returned truncated bytes silently.
    # The VA mapping was a hardcoded va - 0x1000 and the binary was
    # opened by path, following any symlink.
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read_va requires exact int va and positive int n")
    _va(va, "virtual address")
    return _read_va_from(_read_file(BIN, "binary"), va, n)


def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: lowercase hex, one trailing newline, no
    extra token riding along after the first whitespace (the old
    reader took split()[0] and ignored the rest)."""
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


def _objdump_exhibit(name):
    """(lines, strict tuples) for one excerpt, tiling its range and
    matching its hex exhibit byte for byte.  This replaces the old
    subprocess objdump scrape, whose regex silently dropped lines
    that did not match and counted whatever survived."""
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


def _exhibit_tuples(lines, start, stop, claimed):
    """Strict tuples tiling one excerpt.  This packet's objdump
    byte column is truncated at seven bytes (four mh_insert
    instructions show 7 of 8 bytes, with no continuation line), so
    a shown byte column must be an exact prefix of the hex exhibit
    at its address and the next address (or the excerpt end) fixes
    the true length; a gap after a shorter column is refused."""
    _range_pair(start, stop, "excerpt range")
    claimed = _data(claimed, "hex exhibit")
    if len(claimed) != stop - start:
        raise ValueError("hex exhibit length is not exact")
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    strict = []
    for line in lines:
        parsed = parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        strict.append(parsed)
    expect = start
    for i, (addr_text, byte_text, _mn, _op) in enumerate(strict):
        addr = int(addr_text, 16)
        if addr != expect:
            raise ValueError("instruction addresses do not tile: "
                             "%#x != %#x" % (addr, expect))
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        nxt = (int(strict[i + 1][0], 16) if i + 1 < len(strict)
               else stop)
        if nxt <= addr or nxt > stop:
            raise ValueError("instruction range escapes the excerpt")
        if nxt - addr > len(shown) and len(shown) != 7:
            raise ValueError("objdump byte column gap is not the "
                             "seven-byte truncation: %r" % (addr_text,))
        if claimed[addr - start:addr - start + len(shown)] != shown:
            raise ValueError("objdump bytes != hex exhibit at %#x"
                             % addr)
        expect = nxt
    if expect != stop:
        raise ValueError("objdump exhibit does not tile its range")
    return strict


def objdump_lines(start, stop):
    # Only the five claimed excerpts have an objdump identity; a
    # coerced, reversed or unclaimed range is refused instead of
    # being handed to an external objdump and regex-scraped.
    if type(start) is not int or type(stop) is not int:
        raise TypeError("objdump_lines requires exact int start/stop")
    _range_pair(start, stop, "objdump range")
    for name, lo, hi, _strict in EXCERPTS:
        if (lo, hi) == (start, stop):
            lines, strict = _objdump_exhibit(name)
            return lines, len(strict)
    raise ValueError("objdump range is not a claimed excerpt: "
                     "%#x..%#x" % (start, stop))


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
    print("key bytes ok: %d sites" % len(KEY_BYTES))


def _call_target(data, site):
    raw = _read_va_from(data, site, 5)
    _require(raw[0] == 0xE8, "call at %#x is not E8" % site)
    return site + 5 + struct.unpack("<i", raw[1:5])[0]


def check_key_calls(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    for site, target in KEY_CALLS:
        got = _call_target(data, site)
        _require(got == target,
                 "call at %#x -> %#x != %#x" % (site, got, target))
    print("key calls ok: %d calls" % len(KEY_CALLS))


def scan_targets(data, op):
    """Whole-file rel32 census for TARGET, as before, but the image
    and opcode identities are exact and a candidate opcode in the
    last four bytes is truncated input, not a struct.error."""
    data = _data(data, "census image")
    if type(op) is not int or (op != 0xE8 and op != 0xE9):
        raise ValueError("census opcode must be exact 0xe8/0xe9: %r"
                         % (op,))
    t_off = TARGET - 0x1000
    hits = []
    i = data.find(bytes([op]))
    while i != -1:
        if i + 5 <= len(data):
            rel = struct.unpack("<i", data[i + 1:i + 5])[0]
            if i + 5 + rel == t_off:
                hits.append(i + 0x1000)
        i = data.find(bytes([op]), i + 1)
    return hits


def _scan_lea(data):
    """RIP-relative LEA forms naming TARGET: REX 48/4c, 8d, modrm
    05/0d/15/1d/25/2d/35/3d, exact 7-byte instruction identity."""
    data = _data(data, "census image")
    lea = []
    t_off = TARGET - 0x1000
    for rex in (0x48, 0x4C):
        for modrm in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
            pat = bytes([rex, 0x8D, modrm])
            i = data.find(pat)
            while i != -1:
                if i + 7 <= len(data):
                    disp = struct.unpack("<i", data[i + 3:i + 7])[0]
                    if i + 7 + disp == t_off:
                        lea.append(i + 0x1000)
                i = data.find(pat, i + 1)
    return sorted(lea)


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, read from
    the section table instead of scraping readelf text for a
    substring that could match any field."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]


def _validate_records(rec):
    """The records identity every check below relies on: exact key
    sets (keys validated as exact text before any sorting, so a
    mixed-key mapping raises ValueError, never a bare TypeError
    from comparing int with str), exact counts and spellings."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ["answers", "args", "base_commit", "binary_bytes",
                      "binary_sha256", "census", "census_e8_sites",
                      "corrections_to_earlier_packets", "directory",
                      "exhibit_bytes", "exhibit_strict", "exhibits",
                      "handler_fde", "insert", "modes", "null_cases",
                      "record_layout", "worker_reentry"],
                "records.json")
    if rec["binary_sha256"] != EXPECT_SHA:
        raise ValueError("records binary_sha256 is not exact")
    if rec["binary_bytes"] != EXPECT_SIZE:
        raise ValueError("records binary_bytes is not exact")
    if rec["exhibit_bytes"] != 246 or rec["exhibit_strict"] != 62:
        raise ValueError("records exhibit totals are not exact")
    _exact_keys(rec["exhibits"],
                [name for name, _a, _b, _s in EXCERPTS],
                "records exhibits")
    for name, start, stop, strict in EXCERPTS:
        row = rec["exhibits"][name]
        _exact_keys(row, ["bytes", "range", "strict"],
                    "records exhibit " + name)
        if (row["bytes"] != stop - start or row["strict"] != strict
                or row["range"] != ["0x%x" % start, "0x%x" % stop]):
            raise ValueError("records exhibit %s is not exact" % name)
    _exact_keys(rec["handler_fde"],
                ["end", "ret", "size_bytes", "start"],
                "records handler_fde")
    if (rec["handler_fde"]["start"] != "0x%x" % HANDLER_FDE[0]
            or rec["handler_fde"]["end"] != "0x%x" % HANDLER_FDE[1]
            or rec["handler_fde"]["size_bytes"]
            != HANDLER_FDE[1] - HANDLER_FDE[0]
            or rec["handler_fde"]["ret"] != "0x63d97af"):
        raise ValueError("records handler_fde is not exact")
    _exact_keys(rec["census"],
                ["handler_e8", "handler_e8_modes", "handler_e9",
                 "handler_got", "handler_lea", "rela_dyn_entries"],
                "records census")
    census = rec["census"]
    if (census["handler_e8"] != EXPECT_E8
            or census["handler_e9"] != 0
            or census["handler_lea"] != 0
            or census["handler_got"] != 0):
        raise ValueError("records census is not exact")
    _int(census["rela_dyn_entries"], "rela_dyn_entries", 1, _U64)
    _exact_keys(census["handler_e8_modes"],
                ["(0, 0)", "(0, 1)", "(1, 0)"],
                "records census modes")
    if sum(census["handler_e8_modes"].values()) != EXPECT_E8:
        raise ValueError("records census modes do not sum to the census")
    sites = rec["census_e8_sites"]
    if type(sites) is not list or len(sites) != EXPECT_E8:
        raise ValueError("records census_e8_sites is not exact")
    values = []
    for site in sites:
        if (type(site) is not str
                or not re.fullmatch(r"0x[1-9a-f][0-9a-f]*", site)):
            raise ValueError("records census site spelling is not "
                             "exact: %r" % (site,))
        values.append(int(site, 16))
    if values != sorted(values) or len(set(values)) != len(values):
        raise ValueError("records census_e8_sites is not sorted/unique")
    return rec


def check_census(data):
    data = _data(data, "ELF image")
    _sections(data)  # the va - 0x1000 census mapping, checked
    e8 = scan_targets(data, 0xE8)
    _require(len(e8) == EXPECT_E8,
             "census E8 %d != %d" % (len(e8), EXPECT_E8))
    e9 = scan_targets(data, 0xE9)
    _require(not e9,
             "census E9 nonzero: %s" % [hex(h) for h in e9])
    lea = _scan_lea(data)
    _require(not lea,
             "census LEA nonzero: %s" % [hex(h) for h in lea])
    # records.json site list must match the scan exactly.
    rec = _validate_records(
        _read_records(_read_file(PACKET / "records.json",
                                 "records.json")))
    listed = [int(s, 16) for s in rec["census_e8_sites"]]
    _require(listed == sorted(e8),
             "records.json census_e8_sites != byte-scan sites")
    # .rela.dyn addends: no entry may name the handler.
    entries = _rela_entries(data)
    _require(len(entries) == rec["census"]["rela_dyn_entries"],
             ".rela.dyn entry count mismatch")
    _require(all(addend != TARGET and offset != TARGET
                 for offset, _info, addend in entries),
             ".rela.dyn mentions handler address")
    print("census ok: handler %d E8, 0 E9/LEA/GOT, %d rela entries"
          % (EXPECT_E8, len(entries)))


def check_fde(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    sections = _sections(data)
    eh_addr, eh_off, eh_size, _entsize = sections[".eh_frame"]
    fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
    starts = [lo for lo, _hi in fdes if lo == HANDLER_FDE[0]]
    _require(starts == [HANDLER_FDE[0]]
             and HANDLER_FDE in fdes,
             "FDE bounds %#x..%#x not found exactly once"
             % HANDLER_FDE)
    print("FDE bounds ok: handler %dB"
          % (HANDLER_FDE[1] - HANDLER_FDE[0]))


def check_manifest():
    # Read and recompute the MANIFEST ourselves: the old check
    # shelled out to sha256sum -c (following symlinks, trusting its
    # text output) and only counted lines.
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
        check_key_calls(data)
        check_census(data)
        check_fde(data)
        check_manifest()
    except ValueError as exc:
        print("FAIL: %s" % exc)
        return 1
    print("verifier: all checks passed (%d excerpts, %d bytes, "
          "%d strict, census %d E8 sites, MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, EXPECT_E8,
             len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
