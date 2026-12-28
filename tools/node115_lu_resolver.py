#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-resolver.

Reads only bytes of artifacts/node/115/hl-node. Never executes the node.
Checks: binary size + SHA-256, the 1 excerpt regeneration (644 bytes,
134 strict, 106 body / 28 tail, 4 nops, rets at 0x4d35d68/0x4d35de3,
17 key sites), key bytes/calls (2 leaf-op calls, sole direct caller,
completion setup), whole-.text census (E8/E9/LEA + .rela.dyn GOT)
for the resolver FDE 0x4d35b60..0x4d35de4, FDE bounds from .eh_frame,
records agreement, MANIFEST hashes.

Exit 0 only when every check passes.  Every entry point reads
through one validated identity reader (below): the ELF section
table, .eh_frame, .rela.dyn, the objdump/hex exhibits, records.json
and the MANIFEST are parsed exactly in-process, the va - 0x1000
mapping is checked against .text instead of assumed, FDE bounds
are read from .eh_frame (not a readelf text scrape), census GOT
sites are parsed from .rela.dyn entries (not a readelf substring
search), and symlinked exhibit/binary/manifest paths are refused.
The merged exact-str fail() shape and the verify()/parse_objdump()/
text_range() entry points are preserved.

Usage: python3 tools/node115_lu_resolver.py   (exit 0 = all pass)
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
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-resolver"

EXPECT_SIZE = 105896032
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RESOLVER_SHA256 = "49457f6b0159d558b0f70375d1bdd6862c47d0d665c54c3ed2e763d65013fed7"
RESOLVER_FIRST16 = "534883ec604889fb488b06488b7e0848"
RESOLVER_LAST16 = "0000004c8943284889d84883c4605bc3"
BODY_INSTRS = 106
TAIL_INSTRS = 28
NOPS = 4
RETS = [0x4D35D68, 0x4D35DE3]

# (name, start VA, end VA, strict mnemonics)
EXCERPTS = [
    ("resolver", 0x4D35B60, 0x4D35DE4, 134),
]

# Exact bytes for claims outside/inside the excerpt: (VA, hex).
KEY_BYTES = [
    (0x4D35C75, "e816ebfeff"),   # leaf-op call, rightmost path
    (0x4D35D5B, "e830eafeff"),   # leaf-op call, levels-zero path
    (0x4DA86C9, "e892d4f8ff"),   # sole direct caller
    (0x4DA86BC, "488d7c2448"),   # completion setup lea
    (0x4DA86C1, "488d542407"),   # completion setup lea
]

# (call site VA, expected target VA)
KEY_CALLS = [
    (0x4D35C75, 0x4D24790),   # resolver -> leaf op
    (0x4D35D5B, 0x4D24790),   # resolver -> leaf op
    (0x4DA86C9, 0x4D35B60),   # completion helper -> resolver
]

# Expected census: target -> (E8 sites, E9 sites)
CENSUS = {
    0x4D35B60: ([0x4DA86C9], []),
}

# Expected FDE bounds: (start VA, end VA) -- resolver 644B.
FDES = [
    (0x4D35B60, 0x4D35DE4),
]

# (address, mnemonic) that must appear in the packet objdump.
KEY_SITES = [
    (0x4D35B7C, "mov"), (0x4D35BA0, "movzx"), (0x4D35BD0, "movzx"),
    (0x4D35C4E, "movzx"), (0x4D35C75, "call"), (0x4D35C99, "movzx"),
    (0x4D35CB0, "movzx"), (0x4D35CCC, "mov"), (0x4D35CD3, "mov"),
    (0x4D35CDB, "mov"), (0x4D35CF1, "and"), (0x4D35D20, "mov"),
    (0x4D35D69, "inc"), (0x4D35D80, "mov"), (0x4D35DC1, "mov"),
    (0x4D35D68, "ret"), (0x4D35DE3, "ret"),
]

MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "resolver.hex", "resolver.objdump.txt",
    "../../../tools/node115_lu_resolver.py",
    "../../../tests/test_node115_lu_resolver.py",
    "../../../tests/test_node115_lu_resolver_identity.py",
]


# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# struct.error / KeyError deep inside a check.  Exact-type checks
# use identity (type(value) is bytes), never equality membership
# (type(value) in (bytes, bytearray)): a metaclass __eq__ returning
# True would otherwise bypass the membership test and leak a foreign
# iterable into bytes(value).  Spellings the packet actually uses
# are preserved: bytearray image data in the checked ELF readers,
# objdump continuation byte lines and headers, and the eight
# recorded MANIFEST entries.

_U64 = (1 << 64) - 1
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(\S(?:.*\S)?))?\Z")
_CONT_RE = re.compile(r" *([0-9a-f]+):\t[0-9a-f]{2}(?: [0-9a-f]{2})* ?\Z")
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
        # got_sites 0, 644.0 is not resolver bytes 644).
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
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 1 or any(
            type(row) is not tuple or len(row) != 4
            for row in EXCERPTS)):
        raise ValueError("EXCERPTS table is not exact")
    names = []
    for name, start, stop, strict in EXCERPTS:
        _label(name, "excerpt name")
        if not re.fullmatch(r"[a-z_]+", name) \
                or name in names:
            raise ValueError("EXCERPTS table is not exact")
        names.append(name)
        _range_pair(start, stop, "excerpt range")
        _int(strict, "excerpt strict count", 1, stop - start)
    if names != ["resolver"]:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop - start for _n, start, stop, _s in EXCERPTS) != 644:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n, _a, _b, strict in EXCERPTS) != 134:
        raise ValueError("EXCERPTS strict total is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 5 or any(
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
    if sorted(CENSUS) != [0x4D35B60]:
        raise ValueError("CENSUS targets are not exact")
    if sum(len(pair[0]) for pair in CENSUS.values()) != 1 \
            or sum(len(pair[1]) for pair in CENSUS.values()) != 0:
        raise ValueError("CENSUS totals are not exact")
    if (type(KEY_CALLS) is not list or len(KEY_CALLS) != 3 or any(
            type(row) is not tuple or len(row) != 2
            for row in KEY_CALLS)):
        raise ValueError("KEY_CALLS table is not exact")
    for site, target in KEY_CALLS:
        _va(site, "key call site")
        _va(target, "key call target")
    if len({site for site, _t in KEY_CALLS}) != len(KEY_CALLS):
        raise ValueError("KEY_CALLS table is not exact")
    if (type(KEY_SITES) is not list or len(KEY_SITES) != 17 or any(
            type(row) is not tuple or len(row) != 2
            for row in KEY_SITES)):
        raise ValueError("KEY_SITES table is not exact")
    for va, mnemonic in KEY_SITES:
        _va(va, "key site address")
        _label(mnemonic, "key site mnemonic")
    if len({va for va, _m in KEY_SITES}) != len(KEY_SITES):
        raise ValueError("KEY_SITES table is not exact")
    if not re.fullmatch(r"[0-9a-f]{64}", RESOLVER_SHA256):
        raise ValueError("resolver digest is not exact")
    _int(BODY_INSTRS, "body instructions", 1, 134)
    _int(TAIL_INSTRS, "tail instructions", 1, 134)
    _int(NOPS, "nops", 0, 134)
    if BODY_INSTRS + TAIL_INSTRS != 134 or RETS != [0x4D35D68, 0x4D35DE3]:
        raise ValueError("resolver split/rets are not exact")
    if (type(FDES) is not list or len(FDES) != 1 or any(
            type(row) is not tuple or len(row) != 2 for row in FDES)):
        raise ValueError("FDES table is not exact")
    for lo, hi in FDES:
        _range_pair(lo, hi, "FDE range")
    if sorted(FDES) != [(0x4D35B60, 0x4D35DE4)]:
        raise ValueError("FDES table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 8
            or len(set(MANIFEST_NAMES)) != 8 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def fail(msg):
    # Exact str message (the merged slice's shape, preserved): a
    # non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError("fail requires exact str message")
    raise AssertionError(msg)


def _require(cond, msg):
    """One verdict identity: exact bool condition, exact str message."""
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "verdict requires exact bool condition and str message")
    if not cond:
        fail(msg)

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


def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: lowercase hex, one trailing newline, no
    extra token.  The old reader joined every whitespace-separated
    token and bytes.fromhex accepted upper case, so trailing or
    re-spelled exhibits aliased the recorded bytes."""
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
    """Strict tuples tiling one excerpt exactly.  Continuation
    byte lines merge into their instruction and must tile its
    address; any other gap, reordering, duplicate or
    malformed line is refused instead of being silently dropped by
    the old strict_count regex, which counted whatever survived."""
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
            # The recorded exhibit carries its objdump header block
            # (blank/file-format/section/label) before the first
            # instruction; a header after instructions start is
            # not the recorded spelling.
            if strict or not _is_header(line):
                raise ValueError("objdump exhibit line is not an "
                                 "instruction: %r" % (line,))
            continue
        strict.append(parsed)
    expect = start
    for addr_text, byte_text, _mn, _op in strict:
        addr = int(addr_text, 16)
        if addr != expect:
            raise ValueError("instruction addresses do not tile: "
                             "%#x != %#x" % (addr, expect))
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if addr + len(shown) > stop:
            raise ValueError("instruction range escapes the excerpt")
        if claimed[addr - start:addr - start + len(shown)] != shown:
            raise ValueError("objdump bytes != hex exhibit at %#x"
                             % addr)
        expect = addr + len(shown)
    if expect != stop:
        raise ValueError("objdump exhibit does not tile its range")
    return strict


def _objdump_exhibit(name, packet=PACKET):
    _name, start, stop, strict_count = _excerpt(name)
    packet = Path(_path(packet, "packet path"))
    lines = _decode_text(
        _read_file(packet / (name + ".objdump.txt"), "objdump exhibit"),
        "objdump exhibit").splitlines()
    claimed = _hex_bytes(
        _read_file(packet / (name + ".hex"), "hex exhibit"),
        name + ".hex")
    strict = _exhibit_tuples(lines, start, stop, claimed)
    _require(len(strict) == strict_count,
             "%s: strict %d != %d" % (name, len(strict), strict_count))
    return lines, strict


def objdump_lines(start, stop, packet=PACKET):
    # Only the one claimed excerpt has an objdump identity; a
    # coerced, reversed or unclaimed range is refused.
    if type(start) is not int or type(stop) is not int:
        raise TypeError("objdump_lines requires exact int start/stop")
    _range_pair(start, stop, "objdump range")
    for name, lo, hi, _strict in EXCERPTS:
        if (lo, hi) == (start, stop):
            lines, strict = _objdump_exhibit(name, packet)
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
    first = None
    for line in lines:
        first = parse_line(line)
        if first is not None:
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
            if end is not None or not _is_header(line):
                raise ValueError("objdump exhibit line is not an "
                                 "instruction: %r" % (line,))
            continue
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


def check_excerpts(data=None, packet=PACKET):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    packet = Path(_path(packet, "packet path"))
    total_bytes = 0
    total_strict = 0
    for name, start, stop, strict in EXCERPTS:
        raw = _read_va_from(data, start, stop - start)
        claimed = _hex_bytes(
            _read_file(packet / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(raw == claimed,
                 "%s: binary bytes != %s.hex" % (name, name))
        lines, got_strict = objdump_lines(start, stop, packet)
        stored = _decode_text(
            _read_file(packet / (name + ".objdump.txt"),
                       "objdump exhibit"),
            "objdump exhibit").splitlines()
        _require(lines == stored,
                 "%s: objdump lines != %s.objdump.txt" % (name, name))
        _require(got_strict == strict,
                 "%s: strict %d != %d" % (name, got_strict, strict))
        _require(strict_count(packet / (name + ".objdump.txt"))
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
    print("key bytes ok: %d sites" % len(KEY_BYTES))


def check_key_calls(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    for site, want in KEY_CALLS:
        raw = _read_va_from(data, site, 5)
        _require(raw[0] == 0xE8,
                 "call at %#x is not E8 (got %#x)" % (site, raw[0]))
        target = site + 5 + struct.unpack("<i", raw[1:5])[0]
        _require(target == want,
                 "call at %#x targets %#x want %#x"
                 % (site, target, want))
    print("key calls ok: %d calls" % len(KEY_CALLS))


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


def _rec_int(value, what, want):
    # Exact int identity: False/0.0 must not alias a recorded count
    # (this packet records no bool/float fact at all).
    if type(value) is not int or value != want:
        raise ValueError("records %s is not exact" % what)


def _validate_records(rec):
    """The records identity every check below relies on: exact key
    sets (keys validated as exact text before any sorting, so a
    mixed-key mapping raises ValueError, never a bare TypeError
    from comparing int with str), exact counts and spellings.
    The old verifier read records.json with bare json.load and
    trusted a handful of values unchecked (float/bool counts,
    duplicate keys and extra keys all aliased; most recorded
    facts were never checked at all)."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['census', 'completion_consumption', 'correction_to_198', 'key_sites', 'leaf_op_call_sites', 'node_layout_328', 'resolver'], "records.json")
    _exact_keys(rec['census'], ['direct_caller_bytes', 'direct_callers', 'got_sites'], "records['census']")
    _exact_keys(rec['census']['direct_caller_bytes'], ['0x4da86c9'], "records['census']['direct_caller_bytes']")
    if rec['census']['direct_caller_bytes']['0x4da86c9'] != 'e892d4f8ff':
        raise ValueError("records['census']['direct_caller_bytes']['0x4da86c9'] is not exact")
    if rec['census']['direct_callers'] != ['0x4da86c9']:
        raise ValueError("records['census']['direct_callers'] is not exact")
    _rec_int(rec['census']['got_sites'], "records['census']['got_sites']", 0)
    _exact_keys(rec['completion_consumption'], ['call_site', 'caller', 'ignores', 'reads'], "records['completion_consumption']")
    if rec['completion_consumption']['call_site'] != '0x4da86c9':
        raise ValueError("records['completion_consumption']['call_site'] is not exact")
    if rec['completion_consumption']['caller'] != '0x4da86a0':
        raise ValueError("records['completion_consumption']['caller'] is not exact")
    if rec['completion_consumption']['ignores'] != ['out+0x18 node', 'out+0x20 levels', 'out+0x28 edge']:
        raise ValueError("records['completion_consumption']['ignores'] is not exact")
    if rec['completion_consumption']['reads'] != ['out+0x0..0x10 key+value at 0x4da86d8', 'out+0x10 flag qword at 0x4da86ce']:
        raise ValueError("records['completion_consumption']['reads'] is not exact")
    _exact_keys(rec['correction_to_198'], ['merge_claimed', 'merge_instructions', 'method', 'redistribute_left_claimed', 'redistribute_left_instructions', 'redistribute_right_claimed', 'redistribute_right_instructions'], "records['correction_to_198']")
    _rec_int(rec['correction_to_198']['merge_claimed'], "records['correction_to_198']['merge_claimed']", 225)
    _rec_int(rec['correction_to_198']['merge_instructions'], "records['correction_to_198']['merge_instructions']", 223)
    if rec['correction_to_198']['method'] != 'strict mnemonic-line count (address + byte field + tab + mnemonic; byte-continuation lines excluded)':
        raise ValueError("records['correction_to_198']['method'] is not exact")
    _rec_int(rec['correction_to_198']['redistribute_left_claimed'], "records['correction_to_198']['redistribute_left_claimed']", 161)
    _rec_int(rec['correction_to_198']['redistribute_left_instructions'], "records['correction_to_198']['redistribute_left_instructions']", 160)
    _rec_int(rec['correction_to_198']['redistribute_right_claimed'], "records['correction_to_198']['redistribute_right_claimed']", 175)
    _rec_int(rec['correction_to_198']['redistribute_right_instructions'], "records['correction_to_198']['redistribute_right_instructions']", 174)
    _exact_keys(rec['key_sites'], ['climb_loop', 'first_descent_children_index', 'flag_mask', 'leaf_loc_build', 'post_swap_remainder_loop', 'post_swap_unrolled_loop', 'rightmost_remainder_loop', 'rightmost_unrolled_loop', 'shared_output_write', 'swap'], "records['key_sites']")
    if rec['key_sites']['climb_loop'] != '0x4d35cb0':
        raise ValueError("records['key_sites']['climb_loop'] is not exact")
    if rec['key_sites']['first_descent_children_index'] != '0x4d35b7c':
        raise ValueError("records['key_sites']['first_descent_children_index'] is not exact")
    if rec['key_sites']['flag_mask'] != '0x4d35cf1':
        raise ValueError("records['key_sites']['flag_mask'] is not exact")
    if rec['key_sites']['leaf_loc_build'] != '0x4d35c4e':
        raise ValueError("records['key_sites']['leaf_loc_build'] is not exact")
    if rec['key_sites']['post_swap_remainder_loop'] != '0x4d35d20':
        raise ValueError("records['key_sites']['post_swap_remainder_loop'] is not exact")
    if rec['key_sites']['post_swap_unrolled_loop'] != '0x4d35d80':
        raise ValueError("records['key_sites']['post_swap_unrolled_loop'] is not exact")
    if rec['key_sites']['rightmost_remainder_loop'] != '0x4d35ba0':
        raise ValueError("records['key_sites']['rightmost_remainder_loop'] is not exact")
    if rec['key_sites']['rightmost_unrolled_loop'] != '0x4d35bd0':
        raise ValueError("records['key_sites']['rightmost_unrolled_loop'] is not exact")
    if rec['key_sites']['shared_output_write'] != '0x4d35dc1':
        raise ValueError("records['key_sites']['shared_output_write'] is not exact")
    if rec['key_sites']['swap'] != '0x4d35ccc':
        raise ValueError("records['key_sites']['swap'] is not exact")
    _exact_keys(rec['leaf_op_call_sites'], ['levels_zero_path', 'rightmost_path'], "records['leaf_op_call_sites']")
    _exact_keys(rec['leaf_op_call_sites']['levels_zero_path'], ['bytes', 'loc', 'site', 'target'], "records['leaf_op_call_sites']['levels_zero_path']")
    if rec['leaf_op_call_sites']['levels_zero_path']['bytes'] != 'e830eafeff':
        raise ValueError("records['leaf_op_call_sites']['levels_zero_path']['bytes'] is not exact")
    if rec['leaf_op_call_sites']['levels_zero_path']['loc'] != 'node, levels 0, index (forwarded)':
        raise ValueError("records['leaf_op_call_sites']['levels_zero_path']['loc'] is not exact")
    if rec['leaf_op_call_sites']['levels_zero_path']['site'] != '0x4d35d5b':
        raise ValueError("records['leaf_op_call_sites']['levels_zero_path']['site'] is not exact")
    if rec['leaf_op_call_sites']['levels_zero_path']['target'] != '0x4d24790':
        raise ValueError("records['leaf_op_call_sites']['levels_zero_path']['target'] is not exact")
    _exact_keys(rec['leaf_op_call_sites']['rightmost_path'], ['bytes', 'loc', 'site', 'target'], "records['leaf_op_call_sites']['rightmost_path']")
    if rec['leaf_op_call_sites']['rightmost_path']['bytes'] != 'e816ebfeff':
        raise ValueError("records['leaf_op_call_sites']['rightmost_path']['bytes'] is not exact")
    if rec['leaf_op_call_sites']['rightmost_path']['loc'] != 'rightmost leaf, levels 0, index count-1':
        raise ValueError("records['leaf_op_call_sites']['rightmost_path']['loc'] is not exact")
    if rec['leaf_op_call_sites']['rightmost_path']['site'] != '0x4d35c75':
        raise ValueError("records['leaf_op_call_sites']['rightmost_path']['site'] is not exact")
    if rec['leaf_op_call_sites']['rightmost_path']['target'] != '0x4d24790':
        raise ValueError("records['leaf_op_call_sites']['rightmost_path']['target'] is not exact")
    _exact_keys(rec['node_layout_328'], ['capacity_keys', 'child_index_u16', 'children', 'key_array', 'key_count_u16', 'leaf_size', 'parent', 'value_slots'], "records['node_layout_328']")
    _rec_int(rec['node_layout_328']['capacity_keys'], "records['node_layout_328']['capacity_keys']", 11)
    if rec['node_layout_328']['child_index_u16'] != '+0xe4':
        raise ValueError("records['node_layout_328']['child_index_u16'] is not exact")
    if rec['node_layout_328']['children'] != 'pointers at +0xe8 + 8*i (12 slots, [232,328))':
        raise ValueError("records['node_layout_328']['children'] is not exact")
    if rec['node_layout_328']['key_array'] != 'u32 keys at +0xb8 + 4*i':
        raise ValueError("records['node_layout_328']['key_array'] is not exact")
    if rec['node_layout_328']['key_count_u16'] != '+0xe6':
        raise ValueError("records['node_layout_328']['key_count_u16'] is not exact")
    _rec_int(rec['node_layout_328']['leaf_size'], "records['node_layout_328']['leaf_size']", 232)
    if rec['node_layout_328']['parent'] != '+0xb0':
        raise ValueError("records['node_layout_328']['parent'] is not exact")
    if rec['node_layout_328']['value_slots'] != '16 bytes each at +16*i: [0] u64 value, [8] flag byte':
        raise ValueError("records['node_layout_328']['value_slots'] is not exact")
    _exact_keys(rec['resolver'], ['body_instructions', 'bytes', 'end', 'first16', 'full_sha256', 'last16', 'loc_layout', 'nops', 'out48_layout', 'rets', 'signature', 'start', 'tail_instructions', 'total_instructions'], "records['resolver']")
    _rec_int(rec['resolver']['body_instructions'], "records['resolver']['body_instructions']", 106)
    _rec_int(rec['resolver']['bytes'], "records['resolver']['bytes']", 644)
    if rec['resolver']['end'] != '0x4d35de4':
        raise ValueError("records['resolver']['end'] is not exact")
    if rec['resolver']['first16'] != '534883ec604889fb488b06488b7e0848':
        raise ValueError("records['resolver']['first16'] is not exact")
    if rec['resolver']['full_sha256'] != '49457f6b0159d558b0f70375d1bdd6862c47d0d665c54c3ed2e763d65013fed7':
        raise ValueError("records['resolver']['full_sha256'] is not exact")
    if rec['resolver']['last16'] != '0000004c8943284889d84883c4605bc3':
        raise ValueError("records['resolver']['last16'] is not exact")
    if rec['resolver']['loc_layout'] != ['node @+0', 'levels @+0x8', 'index @+0x10']:
        raise ValueError("records['resolver']['loc_layout'] is not exact")
    _rec_int(rec['resolver']['nops'], "records['resolver']['nops']", 4)
    if rec['resolver']['out48_layout'] != ['key @+0', 'value @+0x8', 'flag @+0x10', 'node @+0x18', 'levels @+0x20', 'edge @+0x28']:
        raise ValueError("records['resolver']['out48_layout'] is not exact")
    if rec['resolver']['rets'] != ['0x4d35d68', '0x4d35de3']:
        raise ValueError("records['resolver']['rets'] is not exact")
    if rec['resolver']['signature'] != 'f(out: *mut [u8; 48], loc: *const Loc, flag: *mut u8)':
        raise ValueError("records['resolver']['signature'] is not exact")
    if rec['resolver']['start'] != '0x4d35b60':
        raise ValueError("records['resolver']['start'] is not exact")
    _rec_int(rec['resolver']['tail_instructions'], "records['resolver']['tail_instructions']", 28)
    _rec_int(rec['resolver']['total_instructions'], "records['resolver']['total_instructions']", 134)
    return rec

def check_census(data, packet=PACKET):
    data = _data(data, "ELF image")
    sections = _sections(data)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    text = data[text_off:text_off + text_size]
    rec = _validate_records(
        _read_records(_read_file(Path(_path(packet, "packet path")) / "records.json",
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
             ".rela.dyn addend names a census target")
    _require(len(entries) == 60723,
             ".rela.dyn entry count %d != 60723" % len(entries))
    _require(rec["census"]["got_sites"] == 0,
             "records census GOT is not exact")
    print("census ok: resolver 1 E8, 0 E9/LEA/GOT, %d rela entries"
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


def check_resolver_bytes(data=None, packet=PACKET):
    """Resolver identity: digest, first/last 16, body/tail split,
    nops, rets and the 17 key-site mnemonics, recomputed from the
    hex/objdump exhibits (and the binary slice when given).  The
    old verifier counted whatever its regex survived, split on
    tabs, and never tiled the exhibit against the hex bytes."""
    packet = Path(_path(packet, "packet path"))
    claimed = _hex_bytes(
        _read_file(packet / "resolver.hex", "hex exhibit"),
        "resolver.hex")
    _require(len(claimed) == 644, "resolver hex length is not exact")
    _require(hashlib.sha256(claimed).hexdigest() == RESOLVER_SHA256,
             "resolver sha256 mismatch")
    _require(claimed[:16].hex() == RESOLVER_FIRST16
             and claimed[-16:].hex() == RESOLVER_LAST16,
             "resolver first/last 16 bytes mismatch")
    if data is not None:
        _require(_read_va_from(_data(data, "ELF image"),
                               0x4D35B60, 644) == claimed,
                 "resolver hex does not match binary bytes")
    lines, strict = objdump_lines(0x4D35B60, 0x4D35DE4, packet)
    rows = _exhibit_tuples(lines, 0x4D35B60, 0x4D35DE4, claimed)
    _require(strict == 134 and len(rows) == 134,
             "resolver strict count is not exact")
    addrs = [int(row[0], 16) for row in rows]
    _require(addrs[0] == 0x4D35B60 and addrs[-1] == RETS[1],
             "objdump does not span the resolver FDE")
    body = [a for a in addrs if a <= RETS[0]]
    tail = [a for a in addrs if a > RETS[0]]
    _require(len(body) == BODY_INSTRS and len(tail) == TAIL_INSTRS,
             "body/tail %d/%d is not exact" % (len(body), len(tail)))
    _require(sum(1 for row in rows
                 if re.search(r"\bnop\b", row[2] + " " + row[3]))
             == NOPS,
             "nop count is not exact")
    _require([a for a, row in zip(addrs, rows)
              if row[2] == "ret"] == RETS,
             "ret sites are not exact")
    by_addr = {a: row[2] for a, row in zip(addrs, rows)}
    for addr, mnemonic in KEY_SITES:
        _require(by_addr.get(addr) == mnemonic,
                 "key site %#x mnemonic is not exact" % addr)
    print("resolver bytes ok: 644B, 106/28 body/tail, 4 nops, "
          "2 rets, 17 key sites")


def text_range(binary_path):
    """(.text addr, offset, size) from the ELF section table, as
    before, but parsed exactly in-process: the old reader scraped
    readelf -S text with a regex over the next line, so a respelled
    section table aliased the mapping every census relied on."""
    data = _read_file(binary_path, "binary")
    sections = _sections(data)
    return sections[".text"][:3]


def parse_objdump(path):
    """[(addr, mnemonic+operands, stripped line)] for strict lines,
    as before, but every line must tile exactly (headers and
    continuations recognised, malformed lines refused instead of
    silently dropped from the count)."""
    text = _decode_text(_read_file(path, "objdump exhibit"),
                        "objdump exhibit")
    lines = text.splitlines()
    _strict_tuples(lines)
    instrs = []
    for line in lines:
        parsed = parse_line(line)
        if parsed is not None:
            addr_text, _bytes, mnemonic, operands = parsed
            field = mnemonic + ((" " + operands) if operands else "")
            instrs.append((int(addr_text, 16), field, _strip_strict(line)))
    return instrs


def verify(root, packet_dir, binary_path):
    """Whole-packet verification, as before (True on success,
    AssertionError via fail() on a checked fact).  Paths are exact
    and symlink-free; reader refusals surface as fail(), never as
    a bare KeyError/struct.error/subprocess scrape."""
    root = Path(_path(root, "root path"))
    packet_dir = Path(_path(packet_dir, "packet path"))
    binary_path = Path(_path(binary_path, "binary path"))
    _validate_tables()
    try:
        data = _read_file(binary_path, "binary")
        _sections(data)
        _require(len(data) == EXPECT_SIZE,
                 "binary size %d != %d" % (len(data), EXPECT_SIZE))
        _require(hashlib.sha256(data).hexdigest() == EXPECT_SHA,
                 "binary sha256 mismatch")
        check_excerpts(data, packet_dir)
        check_key_bytes(data)
        check_key_calls(data)
        check_census(data, packet_dir)
        check_fde(data)
        check_resolver_bytes(data, packet_dir)
        _validate_records(_read_records(
            _read_file(packet_dir / "records.json", "records.json")))
    except ValueError as exc:
        fail(str(exc))
    return True

def check_manifest(packet=PACKET, repo=REPO):
    # Read and recompute the MANIFEST ourselves: the old check
    # skipped blank lines, split each remaining line unchecked
    # (bare ValueError on a malformed one), followed symlinks, let
    # paths escape the packet, and never checked that the entry
    # set was the recorded one.
    entries = _manifest_entries(_decode_text(
        _read_file(Path(_path(packet, "packet path")) / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    _require([name for _d, name in entries] == MANIFEST_NAMES,
             "MANIFEST entries are not the recorded eight")
    for digest, name in entries:
        path = Path(os.path.normpath(
            Path(_path(packet, "packet path")) / name))
        repo = Path(_path(repo, "repo path"))
        if os.path.commonpath([str(repo), str(path)]) != str(repo):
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
        check_resolver_bytes(data)
        check_manifest()
    except (ValueError, AssertionError) as exc:
        print("FAIL: %s" % exc)
        return 1
    print("node115_lu_resolver: PASS (%d excerpts, %d bytes, "
          "%d strict, census 1 E8 site, MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
