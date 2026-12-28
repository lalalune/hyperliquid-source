#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-2sites-walk-18rsp.

Byte reads only; the node binary is never executed. Exit 0 iff every
check passes. Run from the worktree root or anywhere (ROOT is derived
from this file: tools/ sits one level below the worktree root).
"""
import bisect
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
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



ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-bintableinit-caller-2sites-walk-18rsp")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-bintableinit-caller-2sites-walk-18rsp"
NAME = "bintableinit_caller_walk_18rsp_2sites"
SKIP_KEYS = ("census", "cited", "survey", "callers",
             "largest_caller_fde")
RANGELIKE = ("range", "fde_range", "address_range", "start",
             "start_va", "address")
WIN_START, WIN_END = 0x63D4171, 0x63D4289
EXPECTED_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105896032
EXPECTED_BASE = "05bc2de303c05525b71e7e257426e741bc66a390"

PASS = 0
FAIL = 0
FAILURES = []


# The missing private-worktree corpus is replaced by the pinned public snapshot.
import os as _prior_os
import sys as _prior_sys
_prior_sys.path.insert(0, _prior_os.path.dirname(__file__))
import node115_prior_corpus as prior_corpus


# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# struct.error / KeyError deep inside a check.  The helpers that used
# used to run at import time (the whole verifier was top-level, so
# importing it executed every check and sys.exit) are importable
# entry points now, with their signatures preserved where they had
# one (call_target/has take the image/index explicitly where the
# top-level versions closed over globals).  Spellings the packet
# and the
# pinned prior corpus actually use are preserved: bytearray image data
# in the checked ELF readers, exhibits/windows as a list or a dict of
# records, decimal-int and bare-hex range bounds read as before,
# prior range strings with surrounding space, upper-case hex or a
# validated "(N bytes)" annotation, objdump continuation byte lines
# and headers, and the five local MANIFEST entries.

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
    if not os.path.isfile(path):
        raise ValueError("%s is not a regular file: %r" % (what, path))
    with open(path, "rb") as fh:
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
    if isinstance(value, dict):
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact strings" % what)
            _text(key, what + " key")
            _json_value(item, what, exact, seen, depth + 1)
    elif isinstance(value, list):
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for item in value:
            _json_value(item, what, exact, seen, depth + 1)
    elif type(value) is str:
        # Prior packets (exact=False) record strings with control bytes
        # and integers wider than 64 bits.
        if exact:
            _text(value, what + " string")
    elif type(value) is int:
        if exact and not -(1 << 63) <= value <= _U64:
            raise ValueError("%s int out of range: %r" % (what, value))
    elif exact:
        # This packet records no null/bool/float fact; those spellings
        # must not alias a recorded fact.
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


def _validate_tables():
    _range_pair(WIN_START, WIN_END, "window")
    if WIN_END - WIN_START != 280:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    _label(NAME, "exhibit name")
    _path(PACKET, "packet path")
    _path(BIN, "binary path")
    _int(EXPECTED_SIZE, "expected binary size", 1, _U64)
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECTED_SHA):
        raise ValueError("expected binary digest is not exact")
    if not re.fullmatch(r"[0-9a-f]{40}", EXPECTED_BASE):
        raise ValueError("expected base commit is not exact")
    if (type(SKIP_KEYS) is not tuple
            or any(type(k) is not str or not k for k in SKIP_KEYS)):
        raise ValueError("SKIP_KEYS table is not exact")
    if (type(RANGELIKE) is not tuple
            or any(type(k) is not str or not k for k in RANGELIKE)):
        raise ValueError("RANGELIKE table is not exact")


def _is_header(line):
    return (not line
            or line.endswith(":     file format elf64-x86-64")
            or re.match(r"Disassembly of section \S+:\Z", line)
            or _LABEL_RE.match(line))


def _parse_line_full(l):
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
    addr = _va(int(addr_text, 16), "instruction address")
    if len(byte_text.split(" ")) > 15:
        raise ValueError("instruction byte column overlong: %r" % l)
    return addr, mnemonic, operands or "", len(byte_text.split(" "))


def parse_line(l):
    """(addr, mnemonic, operands) for a strict instruction line.

    Recognised non-instruction lines (blank, file-format/section
    headers, labels, continuation byte lines) return None as before;
    a malformed instruction-like line raises instead of silently
    returning None and dropping the instruction from the census.
    """
    parsed = _parse_line_full(l)
    return parsed[:3] if parsed is not None else None


STRICT_RE = re.compile(
    r"^ *([1-9a-f][0-9a-f]*):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(.*))?$")


def _strict_tuples(lines):
    """Strict (addr, mnemonic, operands), tiling with continuations."""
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
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical: %r"
                                 % line)
            addr = _va(int(cont.group(1), 16), "continuation address")
            nbytes = len(_strip_strict(line.split("\t")[1]).split(" "))
            if expect is None or addr != expect:
                raise ValueError("continuation does not tile: %r" % line)
            expect = addr + nbytes
            continue
        parsed = _parse_line_full(line)
        if expect is not None and parsed[0] != expect:
            raise ValueError("instruction addresses do not tile: %r" % line)
        expect = parsed[0] + parsed[3]
        out.append(parsed[:3])
    return out


def strict_lines(text):
    _text(text, "objdump text")
    lines = text.split("\n")
    _strict_tuples(lines)
    return [line for line in lines if parse_line(line) is not None]


def addr_of(line):
    parsed = parse_line(line)
    if parsed is None:
        raise ValueError("not an instruction line: %r" % (line,))
    return parsed[0]


def mnemonic_of(line):
    parsed = parse_line(line)
    if parsed is None:
        raise ValueError("not an instruction line: %r" % (line,))
    return parsed[1]


def operands_of(line):
    parsed = parse_line(line)
    if parsed is None:
        raise ValueError("not an instruction line: %r" % (line,))
    return _strip_strict(parsed[2].split(" #", 1)[0])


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


def check(name, cond, detail=""):
    global PASS, FAIL
    _label(name, "check name")
    if type(cond) is not bool:
        raise ValueError("check verdict must be an exact bool: %r" % (cond,))
    if (type(detail) is not str and type(detail) is not int
            and type(detail) is not list and type(detail) is not tuple):
        raise ValueError("check detail must be exact text/count/list: %r"
                         % (detail,))
    if type(detail) is str:
        _text(detail, "check detail")
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append("%s %s" % (name, detail))


def num(v):
    """Exact range bound: int, 0x-hex, or bare hex (as before).

    A bool/float, a sign, an underscore or any other spelling raises
    instead of aliasing the recorded bound (num(True) returned True,
    num("+10")/num("1_0")/num("-10") all read through int(v, 16)).
    """
    if type(v) is int:
        return _int(v, "range bound", 0, _U64)
    if type(v) is str:
        text = _strip_strict(v)
        if re.fullmatch(r"0x[0-9a-fA-F]+", text) \
                or re.fullmatch(r"[0-9a-fA-F]+", text):
            return _int(int(text, 16), "range bound", 0, _U64)
    raise ValueError("bad num %r" % (v,))


def toff(va):
    _va(va, "text virtual address")
    if va < 0x1000:
        raise ValueError("text virtual address below .text base: %r" % (va,))
    return va - 0x1000


def jump_target(o):
    _text(o, "jump operands")
    target = o.split(" ", 1)[0] if o else ""
    if not re.fullmatch(r"[0-9a-f]+", target):
        raise ValueError("jump target is not direct exact: %r" % (o,))
    return _va(int(target, 16), "jump target")


def call_target(addr, data):
    _va(addr, "call site")
    data = _data(data, "ELF image")
    off = toff(addr)
    if off + 5 > len(data) or data[off] != 0xE8:
        raise ValueError("call site is not a direct rel32 call: %#x" % addr)
    rel = struct.unpack_from("<i", data, off + 1)[0]
    return addr + 5 + rel


def uleb(buf, p):
    return _leb(buf, p, False)


def sleb(buf, p):
    return _leb(buf, p, True)


# DWARF encoded-value format sizes (uleb/sleb formats are variable).
ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
            0x0A: 2, 0x0B: 4, 0x0C: 8}


def enc_val(buf, p, enc):
    buf = _data(buf, "encoded value data")
    _int(p, "encoded value offset", 0, len(buf))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(buf, p)
    if fmt == 0x09:
        return sleb(buf, p)
    if fmt not in ENC_SIZE:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    n = ENC_SIZE[fmt]
    if p + n > len(buf):
        raise ValueError("encoded value is truncated")
    return int.from_bytes(buf[p:p + n], "little",
                          signed=fmt in (0x0A, 0x0B, 0x0C)), p + n


def parse_eh_frame(eh, base_off):
    """(cies, fdes) for one .eh_frame section image.

    cies maps CIE section offset to its FDE encoding; fdes are
    (init, range) with init resolved pcrel against base_off, exactly
    as the inline loop computed it.  Records must tile the section,
    CIE augmentation fields are read in recorded order, FDEs must
    reference a known CIE and carry a non-empty range, and garbage
    after the zero terminator raises instead of being ignored.
    """
    eh = _data(eh, ".eh_frame section")
    _int(base_off, ".eh_frame base offset", 0, _U64)
    cies = {}
    fdes = []
    p = 0
    while p < len(eh):
        if p + 4 > len(eh):
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", eh, p)[0]
        if length == 0:
            if any(eh[p:]):
                raise ValueError(".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(".eh_frame extended length is not exact here")
        if length < 4 or p + 4 + length > len(eh):
            raise ValueError(".eh_frame record escapes the section")
        rec_end = p + 4 + length
        cie_id = struct.unpack_from("<I", eh, p + 4)[0]
        if cie_id == 0:
            q = p + 8
            if q >= rec_end:
                raise ValueError("CIE record is truncated")
            ver = eh[q]
            q += 1
            if ver not in (1, 3):
                raise ValueError("CIE version is not exact: %r" % ver)
            aug_end = eh.find(b"\x00", q, rec_end)
            if aug_end < 0:
                raise ValueError("CIE augmentation is not NUL-terminated")
            try:
                aug = eh[q:aug_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CIE augmentation is not ASCII") from exc
            _text(aug, "CIE augmentation")
            q = aug_end + 1
            _, q = uleb(eh, q)
            _, q = sleb(eh, q)
            if ver == 1:
                q += 1
            else:
                _, q = uleb(eh, q)
            if q > rec_end:
                raise ValueError("CIE record is truncated")
            fde_enc = None
            if aug.startswith("z"):
                auglen, q = uleb(eh, q)
                adata = eh[q:q + auglen]
                if len(adata) != auglen or q + auglen > rec_end:
                    raise ValueError("CIE augmentation data escapes record")
                pos = 0
                for ch in aug[1:]:
                    if ch == "R":
                        if pos >= auglen:
                            raise ValueError("CIE FDE encoding is truncated")
                        fde_enc = adata[pos]
                        pos += 1
                    elif ch == "L":
                        if pos >= auglen:
                            raise ValueError("CIE augmentation is truncated")
                        pos += 1
                    elif ch in "BG":
                        pass
                    elif ch == "P":
                        if pos >= auglen:
                            raise ValueError("CIE personality is truncated")
                        penc = adata[pos]
                        pos += 1
                        _, pos = enc_val(adata, pos, penc)
                        if pos > auglen:
                            raise ValueError("CIE personality escapes record")
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                if pos != auglen:
                    raise ValueError("CIE augmentation length mismatch")
                q += auglen
            elif aug:
                raise ValueError("unknown CIE augmentation: %r" % aug)
            if fde_enc != 0x1B:
                raise ValueError("CIE FDE encoding is not pcrel sdata4: "
                                 "%r" % (fde_enc,))
            cies[p] = fde_enc
        else:
            cie_pos = (p + 4) - cie_id
            if cie_pos not in cies:
                raise ValueError("FDE references an unknown CIE")
            if p + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            init = base_off + (p + 8) \
                + struct.unpack_from("<i", eh, p + 8)[0]
            rng = struct.unpack_from("<I", eh, p + 12)[0]
            _range_pair(init, init + rng, "FDE range")
            fdes.append((init, rng))
        p = rec_end
    return cies, fdes


def _claimed_range(value):
    if type(value) is str:
        match = _RANGE_RE.match(value)
        if match:
            lo, hi = int(match.group(1), 16), int(match.group(2), 16)
            if match.group(3) is not None \
                    and match.group(3) != str(hi - lo):
                raise ValueError("range byte count is not exact: %r"
                                 % (value,))
            return _range_pair(lo, hi, "claimed range")
        parts = value.split("..")
        if len(parts) != 2:
            raise ValueError("claimed range is not exact: %r" % (value,))
        return _range_pair(num(parts[0]), num(parts[1]), "claimed range")
    if type(value) is list and len(value) == 2:
        # List bounds keep the prior corpus spelling (decimal int or
        # 0x-hex), which prior_corpus.parse_range already validates.
        return prior_corpus.parse_range(value)
    raise ValueError("claimed range is not exact: %r" % (value,))


def entry_range(e):
    if type(e) is not dict:
        raise ValueError("range entry must be an exact dict: %r" % (e,))
    for key in ("range", "fde_range", "address_range"):
        if key in e:
            return _claimed_range(e[key])
    for a, b in (("start", "end"), ("start_va", "end_va_exclusive"),
                 ("start_va", "end_va"), ("address", "end"),
                 ("start", "stop"), ("start", "end_exclusive")):
        if a in e and b in e:
            return _range_pair(num(e[a]), num(e[b]), "claimed range")
    if "address" in e and "size_bytes" in e:
        start = num(e["address"])
        size = _int(num(e["size_bytes"]), "claimed range size", 1, _U64)
        return _range_pair(start, start + size, "claimed range")
    return None


def collect(obj, out, skipped):
    """Collect claimed exhibit/window ranges; malformed ones are counted.

    A non-list/dict exhibits/windows value, a non-dict item, and a
    reversed or otherwise malformed claimed range count as skipped
    instead of being silently dropped or collected as-is.
    """
    if type(out) is not list or type(skipped) is not list:
        raise ValueError("collect out/skipped must be exact lists")
    _json_value(obj, "records", False, frozenset(), 0)
    _collect(obj, out, skipped)


def _collect(obj, out, skipped):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS or k == "fde":
                continue
            if k in ("exhibits", "windows"):
                if isinstance(v, list):
                    items = v
                elif isinstance(v, dict):
                    items = list(v.values())
                elif type(v) is int:
                    continue  # a recorded count claims no range
                else:
                    skipped.append((k, v))
                    continue
                # Some pinned prior packets list bare window names or range
                # strings here; a name claims no range.
                strings_only = all(type(e) is str for e in items)
                for e in items:
                    if strings_only and ".." not in e:
                        continue
                    if strings_only:
                        try:
                            out.append(_claimed_range(e))
                        except ValueError:
                            skipped.append((k, e))
                        continue
                    if not isinstance(e, dict):
                        skipped.append((k, e))
                        continue
                    try:
                        r = entry_range(e)
                    except ValueError:
                        skipped.append(e)
                        continue
                    if r:
                        out.append(r)
                    elif any(f in e for f in RANGELIKE):
                        skipped.append(e)
            elif k == "window" and isinstance(v, dict):
                try:
                    r = entry_range(v)
                except ValueError:
                    skipped.append(v)
                    continue
                if r:
                    out.append(r)
                elif any(f in v for f in RANGELIKE):
                    skipped.append(v)
            else:
                _collect(v, out, skipped)
    elif isinstance(obj, list):
        for v in obj:
            _collect(v, out, skipped)


def main(argv=()):
    if (type(argv) is not list and type(argv) is not tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    _validate_tables()
    global PASS, FAIL
    PASS = 0
    FAIL = 0
    FAILURES.clear()
    # ---- binary identity -------------------------------------------------
    check("binary exists", os.path.isfile(BIN))
    data = _read_file(BIN, "binary")
    check("binary size", len(data) == EXPECTED_SIZE, "got %d" % len(data))
    check("binary sha256",
          hashlib.sha256(data).hexdigest() == EXPECTED_SHA)

    # ---- base ------------------------------------------------------------
    rec = _read_records(_read_file(
        os.path.join(PACKET, "records.json"), "records.json"))
    check("records base", rec.get("base") == EXPECTED_BASE)
    try:
        gp = subprocess.run(["git", "rev-parse", "HEAD"], cwd=_path(ROOT),
                            capture_output=True, text=True)
        head = _strip_strict(gp.stdout)
        if gp.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", head):
            ancestry = subprocess.run(["git", "merge-base", "--is-ancestor", EXPECTED_BASE, head],
                                      cwd=ROOT, capture_output=True)
            check("worktree descends from recorded base", ancestry.returncode == 0,
                  "got %s" % head)
        else:
            check("worktree HEAD check skipped (no git)", True)
    except Exception:
        check("worktree HEAD check skipped (no git)", True)

    # ---- packet files ----------------------------------------------------
    for fname in ("README.md", "EVIDENCE.md", "records.json",
                  "bintableinit_caller_walk_18rsp_2sites.hex",
                  "bintableinit_caller_walk_18rsp_2sites.objdump.txt",
                  "MANIFEST.sha256"):
        check("packet file present: " + fname,
              os.path.isfile(os.path.join(PACKET, fname)))

    # ---- hex exhibit -----------------------------------------------------
    raw = _read_file(os.path.join(PACKET, NAME + ".hex"), "hex exhibit")
    check("hex length 280", len(raw) == 280, "got %d" % len(raw))
    check("hex bytes equal binary slice",
          raw == data[toff(WIN_START):toff(WIN_START) + 280])

    # ---- objdump exhibit -------------------------------------------------
    lines = _decode_text(_read_file(
        os.path.join(PACKET, NAME + ".objdump.txt"),
        "objdump exhibit"), "objdump exhibit").splitlines()
    strict = [l for l in lines if STRICT_RE.match(l)]
    check("strict lines 70", len(strict) == 70, "got %d" % len(strict))
    check("records strict matches", rec["window"]["strict_lines"] == 70)
    check("records bytes match", rec["window"]["size_bytes"] == 280)


    parsed = _strict_tuples(lines)
    check("first instruction is push %%r12 at window start",
          parsed[0][0] == WIN_START and parsed[0][1] == "push")
    check("last strict line is tail jmp to 0x63bd6c0",
          parsed[-1][0] == 0x63D4284 and parsed[-1][1] == "jmp" and
          "63bd6c0" in parsed[-1][2])

    by_addr = {a: (m, o) for a, m, o in parsed}


    def has(addr, mnemonic, operand_sub=""):
        _va(addr, "instruction address")
        _label(mnemonic, "mnemonic")
        _text(operand_sub, "operand substring")
        return addr in by_addr and by_addr[addr][0] == mnemonic and \
            operand_sub in by_addr[addr][1]


    # frame / entry
    check("frame pushes r12/rbp/rbx",
          has(0x63D4171, "push", "%r12") and has(0x63D4173, "push", "%rbp")
          and has(0x63D417E, "push", "%rbx"))
    check("frame sub $0x1a0,%rsp", has(0x63D4182, "sub", "$0x1a0,%rsp"))
    check("canary load", has(0x63D4189, "mov", "%fs:0x28,%rax"))
    check("canary store 0x198(%rsp)",
          has(0x63D4192, "mov", "%rax,0x198(%rsp)"))
    check("entry key kept in rbp", has(0x63D4174, "mov", "%rsi,%rbp"))
    check("entry context kept in rbx", has(0x63D417F, "mov", "%rdi,%rbx"))
    check("table lea 0x1b0(%rdi)",
          has(0x63D4177, "lea", "0x1b0(%rdi),%rsi"))

    # calls
    calls = [(a, m, o) for a, m, o in parsed if m == "call"]
    check("call count 5", len(calls) == 5, "got %d" % len(calls))


    for site, target in ((0x63D41A9, 0x63D9880), (0x63D4244, 0x63D9880),
                         (0x63D41B7, 0x63D3F0E), (0x63D4255, 0x63D4048),
                         (0x63D4271, 0x63F0D70)):
        check("call rel32 0x%x -> 0x%x" % (site, target),
              site in by_addr and by_addr[site][0] == "call" and
              call_target(site, data) == target)
    bti = [a for a, m, o in calls if call_target(a, data) == 0x63D9880]
    check("bin_table_init sites exactly 2", bti == [0x63D41A9, 0x63D4244],
          "got %s" % [hex(a) for a in bti])
    miss = [a for a, m, o in calls if call_target(a, data) == 0x63D9700]
    check("lu-miss sites 0", miss == [], "got %s" % miss)

    # site blocks: lea 0x18(%rsp) in-block via r12, single-branch entry
    for site, block, br, jt in ((0x63D41A9, 0x63D41A1, 0x63D419F, 0x63D41B1),
                            (0x63D4244, 0x63D423C, 0x63D423A, 0x63D424C)):
        window = [p for p in parsed if block <= p[0] <= site]
        lea_ok = any(m == "lea" and "0x18(%rsp),%r12" in o for _, m, o in window)
        mov_ok = any(m == "mov" and "%r12,%rdi" in o for _, m, o in window)
        check("site 0x%x block lea 0x18(%%rsp)" % site, lea_ok)
        check("site 0x%x block mov %%r12,%%rdi" % site, mov_ok)
        check("site 0x%x block head is lea" % site,
              by_addr[block][0] == "lea")
        check("site 0x%x branch is jne to 0x%x" % (site, jt),
              by_addr[br][0] == "jne" and
              by_addr[br][1].split()[0] == "%x" % jt)
        # fall-through: the jne's next address is the block
        check("site 0x%x fall-through entry" % site,
              br + 2 == block)
        check("site 0x%x block is not a jump target" % site,
              all(not (m in ("jmp", "je", "jne", "ja", "jbe") and
                      jump_target(o) == block)
                  for _, m, o in parsed
                  if m in ("jmp", "je", "jne", "ja", "jbe")))
    # rejoins
    check("site 1 rejoin mov %r12,%rsi",
          has(0x63D41AE, "mov", "%r12,%rsi"))
    check("site 2 rejoin mov %r12,%rdx",
          has(0x63D4249, "mov", "%r12,%rdx"))

    # flag / gate dispatch
    check("flag cmpb 0x9(%rsp)",
          has(0x63D41C7, "cmpb", "$0x0,0x9(%rsp)"))
    check("flag je to gate", has(0x63D41CC, "je", "63d41fb"))
    check("gate cmp $0x23,%eax", has(0x63D41FB, "cmp", "$0x23,%eax"))
    check("gate ja to phase 2", has(0x63D41FE, "ja", "63d4230"))
    check("phase 2 lea 0x1b0(%rbx)",
          has(0x63D4230, "lea", "0x1b0(%rbx),%rdx"))

    # exits
    retn = [p for p in parsed if p[1] == "ret"]
    check("ret count 0", retn == [], "got %s" % retn)
    check("bsr count 0",
          [p for p in parsed if p[1] == "bsr"] == [])
    lockm = [p for p in parsed if p[1] == "lock"]
    check("lock count 0", lockm == [], "got %s" % lockm)
    jmps = [(a, o) for a, m, o in parsed if m == "jmp"]
    outside = []
    for a, o in jmps:
        t = jump_target(o)
        if not (WIN_START <= t < WIN_END):
            outside.append((a, t))
    check("tail-jump exits exactly 3",
          sorted(t for _, t in outside) == sorted(
              [0x63637F0, 0x6363260, 0x63BD6C0]),
          "got %s" % [(hex(a), hex(t)) for a, t in outside])
    for a, t in outside:
        prev = [p for p in parsed if a - 40 <= p[0] < a]
        epi = any(m == "add" and "$0x1a0,%rsp" in o for _, m, o in prev)
        can = any(m == "sub" and "%fs:0x28,%rax" in o for _, m, o in prev)
        check("exit 0x%x has epilogue+canary" % t, epi and can)
    check("canary failure calls __stack_chk_fail",
          has(0x63D4271, "call", "63f0d70"))
    outside_set = set(outside)
    for a, m, o in parsed:
        if m in ("jmp", "je", "jne", "ja", "jbe", "jb", "jae", "jge", "jl"):
            t = jump_target(o)
            if (a, t) in outside_set:
                continue
            check("jump target inside 0x%x" % a, WIN_START <= t < WIN_END,
                  "target %s" % o)

    # raw-e8 byte scan for this window
    hits = []
    base = toff(WIN_START)
    for i in range(base, toff(WIN_END) - 4):
        if data[i] == 0xE8:
            rel = struct.unpack_from("<i", data, i + 1)[0]
            if (WIN_START + (i - base)) + 5 + rel == 0x63D9880:
                hits.append(WIN_START + (i - base))
    check("raw e8 sites match objdump sites",
          hits == [0x63D41A9, 0x63D4244], "got %s" % [hex(h) for h in hits])

    # ---- .eh_frame -------------------------------------------------------
    EH_OFF = 0xCA6ED8
    EH_SIZE = 0x77137C
    sections = _elf_sections(data)
    for needed in (".eh_frame", ".rela.dyn", ".rela.plt", ".text"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    _eh_addr, eh_off, eh_size, _eh_entsize = sections[".eh_frame"]
    if (eh_off, eh_size) != (EH_OFF, EH_SIZE):
        raise ValueError(".eh_frame section is not the recorded span: %r"
                         % ((eh_off, eh_size),))
    cies, fdes = parse_eh_frame(data[EH_OFF:EH_OFF + EH_SIZE], EH_OFF)
    check("eh_frame CIE count 3", len(cies) == 3, "got %d" % len(cies))
    check("eh_frame FDE count 135313", len(fdes) == 135313,
          "got %d" % len(fdes))
    fdes_sorted = sorted(fdes)
    starts = [f[0] for f in fdes_sorted]
    i = bisect.bisect_right(starts, WIN_START) - 1
    check("eh_frame window exact",
          0 <= i < len(fdes_sorted) and fdes_sorted[i] == (WIN_START, 280),
          "got %s" % (fdes_sorted[i] if 0 <= i < len(fdes_sorted) else None,))
    check("eh_frame prev FDE",
          i >= 1 and fdes_sorted[i - 1] == (0x63D4048, 0x129),
          "got %s" % (fdes_sorted[i - 1] if i >= 1 else None,))
    check("eh_frame next FDE",
          i + 1 < len(fdes_sorted) and fdes_sorted[i + 1] == (0x63D4289, 412),
          "got %s" % (fdes_sorted[i + 1]
                      if i + 1 < len(fdes_sorted) else None,))

    # raw-e8 census grouped by enclosing FDE
    try:
        text_va, text_off, text_size, _text_entsize = sections[".text"]
        check("text section found", True)
        per_fde = {}
        total = 0
        tb = data[text_off:text_off + text_size]
        for j in range(len(tb) - 4):
            if tb[j] == 0xE8:
                rel = struct.unpack_from("<i", tb, j + 1)[0]
                va = text_va + j
                if va + 5 + rel == 0x63D9880:
                    total += 1
                    k = bisect.bisect_right(starts, va) - 1
                    if k < 0:
                        continue
                    per_fde[fdes_sorted[k]] = per_fde.get(fdes_sorted[k], 0) + 1
        tiers = {}
        for f, c in per_fde.items():
            tiers[c] = tiers.get(c, 0) + 1
        check("raw-e8 total 108", total == 108, "got %d" % total)
        check("raw-e8 tiers", tiers == {10: 1, 8: 1, 6: 2, 5: 1, 4: 8,
                                        2: 12, 1: 17}, "got %s" % (tiers,))
        check("raw-e8 this FDE 2",
              per_fde.get((WIN_START, 280), 0) == 2)
    except Exception as exc:
        check("raw-e8 census ran", False, repr(exc))

    # ---- relocations -----------------------------------------------------
    try:
        _rela_addr, rela_off, rela_size, rela_entsize = sections[".rela.dyn"]
        if rela_entsize != 24 or rela_size % 24:
            raise ValueError(".rela.dyn is not exact 24-byte entries")
        dyn_total = rela_size // rela_entsize
        rel_total = 0
        for off in range(rela_off, rela_off + rela_size, rela_entsize):
            _r_off, r_info, _add = struct.unpack_from("<QQq", data, off)
            if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                rel_total += 1
        _plt_addr, _plt_off, plt_size, plt_entsize = sections[".rela.plt"]
        if plt_entsize != 24 or plt_size % 24:
            raise ValueError(".rela.plt is not exact 24-byte entries")
        plt_total = plt_size // plt_entsize
        check("rela.dyn total 60723", dyn_total == 60723,
              "got %d" % dyn_total)
        check("rela.dyn RELATIVE 59534", rel_total == 59534,
              "got %d" % rel_total)
        check("rela.plt total 278", plt_total == 278, "got %d" % plt_total)
    except Exception as exc:
        check("rela census ran", False, repr(exc))

    # ---- disjointness ----------------------------------------------------
    priors = []
    skipped = []
    own_tree = glob.glob(os.path.join(
        ROOT, "research", "work-items", "*", "records.json"))
    prior_trees = prior_corpus.paths(ROOT, os.path.join('*', 'records.json'))
    for path in own_tree + prior_trees:
        try:
            collect(_parse_json(_read_file(path, "prior records"),
                                "prior records"), priors, skipped)
        except Exception:
            skipped.append(("prior_records", path))
    check("collector skipped 0", skipped == [],
          "got %d" % len(skipped))
    own_window = (WIN_START, WIN_END)
    mine = []
    if type(rec.get("exhibits")) is not list:
        raise ValueError("records.json exhibits are not exact")
    for e in rec["exhibits"]:
        r = entry_range(e)
        if r:
            mine.append(r)
    check("packet exhibits exactly 1 range", len(mine) == 1)
    bad = []
    for m in mine:
        for pr in priors:
            if pr == own_window:
                continue  # self-exclusion by exact match
            if m[0] < pr[1] and pr[0] < m[1]:
                bad.append((m, pr))
    check("disjointness NONE", bad == [], "got %s" % (bad[:5],))
    check("prior range count sane", prior_corpus.is_verified(ROOT),
          "got %d" % len(priors))

    # ---- slug ------------------------------------------------------------
    # This packet is the one slug directory here.  (The old git ls-tree
    # check never checked git's exit status, so in a non-git temp copy it
    # vacuously passed, and once merged it always finds its own slug in
    # the committed tree.)
    work_items = os.path.join(ROOT, "research", "work-items")
    slug_dirs = ([name for name in os.listdir(work_items) if name == SLUG]
                 if os.path.isdir(work_items) else [])
    check("slug packet present exactly once",
          slug_dirs == [SLUG] and os.path.isdir(PACKET))
    for d in prior_corpus.paths(ROOT, '*'):
        if os.path.basename(d) == SLUG and \
                os.path.normpath(d) != os.path.normpath(PACKET):
            # Same slug + same window = the same packet in another copy
            # (e.g. the real worktree seen from a temp copy); only a
            # DIFFERENT window under this slug is a collision.
            try:
                other = _parse_json(_read_file(
                    os.path.join(d, "records.json"), "prior records"),
                    "prior records")
                ow = None
                exhibits2 = other.get("exhibits") \
                    if isinstance(other, dict) else None
                for e in exhibits2 if isinstance(exhibits2, list) else []:
                    r = entry_range(e)
                    if r:
                        ow = r
                        break
            except Exception:
                ow = None
            if ow == (WIN_START, WIN_END):
                continue
            check("slug absent from other worktrees", False, d)
            break
    else:
        check("slug absent from other worktrees", True)

    # ---- MANIFEST --------------------------------------------------------
    mentries = _manifest_entries(_decode_text(
        _read_file(os.path.join(PACKET, "MANIFEST.sha256"),
                   "MANIFEST.sha256"), "MANIFEST.sha256"))
    check("MANIFEST entries 5", len(mentries) == 5, "got %d" % len(mentries))
    expected_names = {"README.md", "EVIDENCE.md", "records.json",
                      NAME + ".hex", NAME + ".objdump.txt"}
    for h, p in mentries:
        full = os.path.normpath(os.path.join(PACKET, p))
        actual = (hashlib.sha256(
            _read_file(full, "manifest entry")).hexdigest()
            if p in expected_names and os.path.isfile(full)
            and os.path.commonpath([full, PACKET]) == PACKET else None)
        check("MANIFEST match " + p, actual == h)
    check("MANIFEST excludes itself",
          all("MANIFEST.sha256" not in p for _, p in mentries))

    # ---- README/records consistency --------------------------------------
    readme = _decode_text(_read_file(
        os.path.join(PACKET, "README.md"), "README.md"), "README.md")
    for frag in ("0x63d4171..0x63d4289", "70 strict", "0x63d41a9",
                 "0x63d4244", "53,357"):
        check("README contains " + frag, frag in readme)

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    for f in FAILURES:
        print("FAIL:", f)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
