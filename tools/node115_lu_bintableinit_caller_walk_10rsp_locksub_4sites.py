#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk-10rsp-locksub.

Byte reads only; never executes the target binary. Run from the worktree root.
Exit 0 only when every check passes; each failure is printed with FAIL.
"""
import bisect
import glob
import hashlib
import json
import os
import re
import struct
import sys
from bisect import bisect_right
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



ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-10rsp-locksub"
NAME = "bintableinit_caller_walk_10rsp_locksub_4sites"
PACKET_DIR = os.path.join(ROOT, "research", "work-items", SLUG)
PACKET = PACKET_DIR
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
WINDOW = (0x63EC900, 0x63ED06D)
PREV_FDE = (0x63EC7A0, 0x63EC900)
NEXT_FDE = (0x63ED070, 0x63ED089)
EXPECTED_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105896032
EXPECTED = {"strict": 407, "calls": 17, "bti": 4, "miss": 4, "ret": 0,
            "bsr": 0, "locksub": 1}
BTI_SITES = ["63ecb28", "63ecb8d", "63ecc05", "63ece23"]
MISS_SITES = ["63eceb9", "63ecf4e", "63ecfe9", "63ed063"]
MISS_REJOINS = {"63eceb9": "63eca65", "63ecf4e": "63eca0c",
                "63ecfe9": "63ec9c9", "63ed063": "63ecca7"}
SITE_BLOCKS = {"63ecb28": "63ecb20", "63ecb8d": "63ecb80",
               "63ecc05": "63ecbf8", "63ece23": "63ece16"}
SITE_JE = {"63ecb28": "63ec98c", "63ecb8d": "63ec9e6",
           "63ecc05": "63eca3f", "63ece23": "63ecc81"}
SITE_REJOIN = {"63ecb28": ("jmp", "63ec992"),
               "63ecb8d": ("fall", "63ecb92"),
               "63ecc05": ("fall", "63ecc0a"),
               "63ece23": ("jmp", "63ecc87")}
CANARY = ["63ecab1", "63ecb08"]
SKIP_KEYS = {"census", "cited", "survey", "callers",
             "largest_caller_fde", "fde"}

fails = []
passes = []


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
# to be nested inside main() (toff, line_at, idx_at, tgt_of,
# collect) are importable entry points now (the strict-tuple list
# and the skipped counter are explicit where the nested versions
# closed over them, and window_lines/lines_after/num are their
# companions).  Exact-type checks
# use identity (type(value) is bytes), never equality membership
# (type(value) in (bytes, bytearray)): a metaclass __eq__ returning
# True would otherwise bypass the membership test and leak a foreign
# iterable into bytes(value).  Spellings the packet and the
# pinned prior corpus actually use are preserved: bytearray image data
# in the checked ELF readers, exhibits/windows as a list or a dict of
# records, decimal-int and bare-hex range bounds read as before,
# prior range strings with surrounding space, upper-case hex or a
# validated "(N bytes)" annotation, objdump continuation byte lines
# and headers, and the seven recorded MANIFEST entries.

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
        # Prior records quote terminal output and 128-bit constants; only
        # this packet's own records are held to printable text and u64.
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
    if WINDOW[1] - WINDOW[0] != 1901:
        raise ValueError("window constants are not exact")
    _range_pair(WINDOW[0], WINDOW[1], "window")
    _range_pair(PREV_FDE[0], PREV_FDE[1], "prev FDE")
    _range_pair(NEXT_FDE[0], NEXT_FDE[1], "next FDE")
    _label(SLUG, "slug")
    _label(NAME, "exhibit name")
    _path(PACKET_DIR, "packet path")
    _path(BIN, "binary path")
    _int(EXPECTED_SIZE, "expected binary size", 1, _U64)
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECTED_SHA):
        raise ValueError("expected binary digest is not exact")
    if (type(EXPECTED) is not dict or EXPECTED != {
            "strict": 407, "calls": 17, "bti": 4, "miss": 4, "ret": 0,
            "bsr": 0, "locksub": 1}):
        raise ValueError("EXPECTED table is not exact")
    addr = r"[1-9a-f][0-9a-f]*"
    for sites, want, what in ((BTI_SITES, 4, "bin_table_init sites"),
                              (MISS_SITES, 4, "lu-miss sites"),
                              (CANARY, 2, "canary sites")):
        if (type(sites) is not list or len(sites) != want or any(
                type(s) is not str or not re.fullmatch(addr, s)
                for s in sites)):
            raise ValueError("%s table is not exact" % what)
    for table, what in ((SITE_BLOCKS, "SITE_BLOCKS"),
                        (SITE_JE, "SITE_JE")):
        if (type(table) is not dict
                or sorted(table) != sorted(BTI_SITES)
                or any(type(v) is not str or not re.fullmatch(addr, v)
                       for v in table.values())):
            raise ValueError("%s table is not exact" % what)
    if (type(MISS_REJOINS) is not dict
            or sorted(MISS_REJOINS) != sorted(MISS_SITES)
            or any(type(v) is not str or not re.fullmatch(addr, v)
                   for v in MISS_REJOINS.values())):
        raise ValueError("MISS_REJOINS table is not exact")
    if (type(SITE_REJOIN) is not dict
            or sorted(SITE_REJOIN) != sorted(BTI_SITES)
            or any(type(v) is not tuple or len(v) != 2
                   or (v[0] != "jmp" and v[0] != "fall")
                   or type(v[1]) is not str
                   or not re.fullmatch(addr, v[1])
                   for v in SITE_REJOIN.values())):
        raise ValueError("SITE_REJOIN table is not exact")
    if (type(SKIP_KEYS) is not set
            or any(type(k) is not str or not k for k in SKIP_KEYS)):
        raise ValueError("SKIP_KEYS table is not exact")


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


def check(name, ok, detail=""):
    _label(name, "check name")
    if type(ok) is not bool:
        raise ValueError("check verdict must be an exact bool: %r" % (ok,))
    if (type(detail) is not str and type(detail) is not int
            and type(detail) is not list and type(detail) is not tuple):
        raise ValueError("check detail must be exact text/count/list: %r"
                         % (detail,))
    if type(detail) is str:
        _text(detail, "check detail")
    elif type(detail) is list or type(detail) is tuple:
        for item in detail:
            if (type(item) is not str and type(item) is not int
                    and type(item) is not tuple) or (
                    type(item) is tuple and any(
                        type(part) is not str and type(part) is not int
                        for part in item)):
                raise ValueError(
                    "check detail items must be exact text/count: %r"
                    % (detail,))
    (passes if ok else fails).append(name)
    print(("PASS " if ok else "FAIL ") + name
          + ((" -- " + str(detail)) if detail else ""))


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


def toff(va):
    _va(va, "text virtual address")
    if va < 0x1000:
        raise ValueError("text virtual address below .text base: %r" % (va,))
    return va - 0x1000


def tgt_of(line):
    parsed = parse_line(line)
    if parsed is None:
        raise ValueError("call target line is not an instruction: %r"
                         % (line,))
    addr = int(parsed[0], 16)
    byts = bytes.fromhex(parsed[1].replace(" ", ""))
    if len(byts) != 5 or byts[0] != 0xE8:
        return None
    return addr + 5 + struct.unpack("<i", byts[1:5])[0]


def _strict_index(strict, addr):
    if type(strict) is not list and type(strict) is not tuple:
        raise ValueError("strict tuples must be an exact list/tuple")
    if type(addr) is not str or not re.fullmatch(r"[1-9a-f][0-9a-f]*", addr):
        raise ValueError("instruction address is not exact: %r" % (addr,))
    for i, parsed in enumerate(strict):
        if (type(parsed) is not tuple or len(parsed) != 4
                or any(type(part) is not str for part in parsed)):
            raise ValueError("strict tuple is not exact: %r" % (parsed,))
        if parsed[0] == addr:
            return i
    return None


def line_at(strict, addr):
    i = _strict_index(strict, addr)
    return strict[i] if i is not None else None


def idx_at(strict, addr):
    return _strict_index(strict, addr)


def window_lines(strict, addr, n):
    _int(n, "window line count", 0, 1 << 20)
    i = _strict_index(strict, addr)
    if i is None:
        raise ValueError("instruction address not in strict tuples: %r"
                         % (addr,))
    return list(strict[max(0, i - n):i + 1])


def lines_after(strict, addr, n):
    _int(n, "following line count", 0, 1 << 20)
    i = _strict_index(strict, addr)
    if i is None:
        raise ValueError("instruction address not in strict tuples: %r"
                         % (addr,))
    return list(strict[i + 1:i + 1 + n])


def num(x):
    """Exact range bound: decimal int, 0x-hex, or bare hex (as before).

    A bool/float, a sign, an underscore or any other spelling raises
    instead of aliasing the recorded bound.
    """
    if type(x) is int:
        return _int(x, "range bound", 0, _U64)
    if type(x) is str:
        text = _strip_strict(x)
        if re.fullmatch(r"0x[0-9a-fA-F]+", text) \
                or re.fullmatch(r"[0-9a-fA-F]+", text):
            return _int(int(text, 16), "range bound", 0, _U64)
    raise ValueError("bad num %r" % (x,))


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
        return _range_pair(num(value[0]), num(value[1]), "claimed range")
    raise ValueError("claimed range is not exact: %r" % (value,))


def collect(obj, out, skipped):
    """Collect claimed exhibit/window ranges; malformed ones are counted.

    ``skipped`` is the one-element counter list the nested version
    used.  Committed priors also write a count under exhibits/windows
    and list range strings, bare addresses, function names or indices
    there: a range string is collected, the others claim no range.  Any
    other exhibits/windows value or item, a reversed or otherwise
    malformed claimed range, and a cyclic or non-JSON record all count
    as skipped instead of being silently dropped or collected as-is.
    """
    if type(out) is not list:
        raise ValueError("collect out must be an exact list")
    if type(skipped) is not list or len(skipped) != 1 \
            or type(skipped[0]) is not int or skipped[0] < 0:
        raise ValueError("collect skipped must be a one-element counter")
    _json_value(obj, "records", False, frozenset(), 0)
    _collect(obj, out, skipped)


def _collect(obj, out, skipped):
    if type(obj) is dict:
        for k, v in obj.items():
            if k in SKIP_KEYS:
                continue
            if k in ("exhibits", "windows"):
                if type(v) is list:
                    items = v
                elif type(v) is dict:
                    items = list(v.values())
                elif type(v) is int:
                    continue
                else:
                    skipped[0] += 1
                    continue
                for e in items:
                    if type(e) is int or type(e) is str and ".." not in e:
                        continue
                    if type(e) is not dict and type(e) is not str:
                        skipped[0] += 1
                        continue
                    try:
                        if type(e) is str:
                            out.append(_claimed_range(e))
                        elif "range" in e:
                            out.append(_claimed_range(e["range"]))
                        elif "start" in e and "end" in e:
                            out.append(_range_pair(num(e["start"]),
                                                   num(e["end"]),
                                                   "claimed range"))
                    except ValueError:
                        skipped[0] += 1
            else:
                _collect(v, out, skipped)
    elif type(obj) is list:
        for v in obj:
            _collect(v, out, skipped)



def scan_priors(paths):
    """Scan prior records.json paths for claimed ranges.

    Returns ``(priors, skipped)`` where ``skipped`` is the one-element
    counter ``collect`` uses.  An unreadable file, malformed JSON, or
    a malformed claimed range all increment ``skipped``; nothing is
    silently excluded, and ``check_priors_skipped`` turns any such
    skip into a failing check so disjointness cannot pass on a
    partial prior corpus.
    """
    if type(paths) is not list and type(paths) is not tuple:
        raise ValueError("scan_priors paths must be an exact list/tuple")
    priors, skipped = [], [0]
    for d in paths:
        try:
            collect(_parse_json(_read_file(d, "prior records"),
                                "prior records"), priors, skipped)
        except Exception:
            skipped[0] += 1
    return priors, skipped


def check_priors_skipped(skipped):
    """Fail unless every prior record was read and collected."""
    if type(skipped) is not list or len(skipped) != 1 \
            or type(skipped[0]) is not int or skipped[0] < 0:
        raise ValueError("priors skipped must be a one-element counter")
    check("collector skipped 0", skipped[0] == 0, str(skipped[0]))


def main(argv=()):
    if (type(argv) is not list and type(argv) is not tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    _validate_tables()
    passes.clear()
    fails.clear()
    blob = _read_file(BIN, "binary")
    check("binary size", len(blob) == EXPECTED_SIZE, str(len(blob)))
    check("binary sha256",
          hashlib.sha256(blob).hexdigest() == EXPECTED_SHA)

    sections = _elf_sections(blob)
    for needed in (".eh_frame", ".rela.dyn", ".rela.plt", ".text"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    eh_addr, eh_off, eh_size, _eh_entsize = sections[".eh_frame"]
    fdes = sorted(parse_eh_frame(blob[eh_off:eh_off + eh_size], eh_addr))
    check("window FDE present", WINDOW in fdes)
    check("prev FDE bounds", PREV_FDE in fdes)
    check("next FDE bounds", NEXT_FDE in fdes)
    check("gap before 0", WINDOW[0] - PREV_FDE[1] == 0)
    check("padding after 3", NEXT_FDE[0] - WINDOW[1] == 3)

    pad = blob[toff(WINDOW[1]):toff(NEXT_FDE[0])]
    check("padding int3", pad == b"\xcc" * 3, pad.hex())

    raw = _read_file(os.path.join(PACKET_DIR, NAME + ".hex"),
                     "hex exhibit")
    check("exhibit bytes",
          raw == blob[toff(WINDOW[0]):toff(WINDOW[1])]
          and len(raw) == 1901)

    txt = _decode_text(
        _read_file(os.path.join(PACKET_DIR, NAME + ".objdump.txt"),
                   "objdump exhibit"),
        "objdump exhibit").splitlines()
    strict = _strict_tuples(txt)
    by_addr = {a: (mn, op) for a, _b, mn, op in strict}

    def jump_target(op):
        target = op.split(" ", 1)[0] if op else ""
        if not re.fullmatch(r"[0-9a-f]+", target):
            raise ValueError("jump target is not direct exact: %r" % (op,))
        return target

    def call_target(parsed):
        byts = bytes.fromhex(parsed[1].replace(" ", ""))
        if len(byts) != 5 or byts[0] != 0xE8:
            raise ValueError("call is not a direct rel32 call: %r"
                             % (parsed,))
        return int(parsed[0], 16) + 5 + struct.unpack("<i", byts[1:5])[0]

    calls = [p for p in strict if p[2] == "call"]
    rets = [p for p in strict if p[2] == "ret"]
    bti = [p for p in calls if call_target(p) == 0x63D9880]
    miss = [p for p in calls if call_target(p) == 0x63D9700]
    bsr = [p for p in strict if p[2] == "bsr"]
    locksub = [p for p in strict
               if p[2] == "lock" and p[3].startswith("sub ")]
    check("strict count", len(strict) == EXPECTED["strict"],
          str(len(strict)))
    check("call census", len(calls) == EXPECTED["calls"], str(len(calls)))
    check("ret count", len(rets) == EXPECTED["ret"], str(len(rets)))
    check("bti sites", [p[0] for p in bti] == BTI_SITES)
    check("miss sites", [p[0] for p in miss] == MISS_SITES)
    check("bsr count", len(bsr) == EXPECTED["bsr"], str(len(bsr)))
    check("lock sub count", len(locksub) == EXPECTED["locksub"],
          str(len(locksub)))
    check("lock sub operands",
          len(locksub) == 1 and locksub[0][3] == "sub %r9,0x38(%r8)"
          and locksub[0][0] == "63eca2f")

    for site, block in SITE_BLOCKS.items():
        bi = idx_at(strict, block)
        si = idx_at(strict, site)
        block_lines = strict[bi:si + 1] \
            if bi is not None and si is not None else []
        check("site %s lea 0x10(rsp)" % site,
              any(mn == "lea" and "0x10(%rsp)" in op
                  for _a, _b, mn, op in block_lines))
        je = SITE_JE[site]
        ji = idx_at(strict, je)
        tgt_ok = False
        test_ok = False
        if ji is not None:
            tgt_ok = (strict[ji][2] == "je"
                      and jump_target(strict[ji][3]) == block)
            test_ok = any(mn == "test" and op == "%r12,%r12"
                          for _a, _b, mn, op
                          in strict[max(0, ji - 3):ji])
        check("site %s je target" % site, tgt_ok)
        check("site %s test r12" % site, test_ok)
        n_je = sum(1 for _a, _b, mn, op in strict
                   if mn == "je" and jump_target(op) == block)
        check("site %s single je" % site, n_je == 1, str(n_je))
        kind, addr = SITE_REJOIN[site]
        if si is not None:
            following = strict[si + 1:si + 3]
            if kind == "jmp":
                ok = any(mn == "jmp" and jump_target(op) == addr
                         for _a, _b, mn, op in following)
            else:
                ok = bool(following) and following[0][0] == addr
            check("site %s rejoin" % site, ok,
                  following[0][0] if following else "none")

    for ca in CANARY:
        ci = idx_at(strict, ca)
        ok = False
        if ci is not None:
            ok = any(mn == "jne" and jump_target(op) == "63ed03e"
                     for _a, _b, mn, op in strict[ci:ci + 4])
        check("canary check %s" % ca, ok)
    fail_idx = idx_at(strict, "63ed03e")
    check("stack_chk_fail call",
          fail_idx is not None
          and call_target(strict[fail_idx]) == 0x63F0D70)

    leaving = [(a, jump_target(op)) for a, _b, mn, op in strict
               if mn == "jmp"
               and not (WINDOW[0] <= int(jump_target(op), 16) < WINDOW[1])]
    check("single tail-jump exit",
          leaving == [("63ecadb", "6360ed0")], str(leaving))

    rec = _read_records(_read_file(
        os.path.join(PACKET_DIR, "records.json"), "records.json"))
    check("records window", rec.get("window") == "0x63ec900..0x63ed06d")
    check("records strict", rec.get("strict_count") == EXPECTED["strict"])
    check("records calls", rec.get("calls_total") == EXPECTED["calls"])
    check("records bsr", rec.get("bsr_count") == EXPECTED["bsr"])
    check("records ret", rec.get("ret_count") == EXPECTED["ret"])
    check("records slug", rec.get("slug") == SLUG)
    for key in ("bin_table_init_sites", "lu_miss_sites"):
        if type(rec.get(key)) is not list or any(
                type(s) is not dict for s in rec[key]):
            raise ValueError("records.json %s is not exact" % key)
    check("records bti sites",
          [s.get("site") for s in rec["bin_table_init_sites"]]
          == ["0x63ecb28", "0x63ecb8d", "0x63ecc05", "0x63ece23"])
    check("records miss sites",
          [s.get("site") for s in rec["lu_miss_sites"]]
          == ["0x63eceb9", "0x63ecf4e", "0x63ecfe9", "0x63ed063"])

    # .rela census from section headers (24-byte entries; type 8 =
    # RELATIVE in the low half of r_info), with exact entry size and
    # span identity.
    for sec, want_total, want_rel in ((".rela.dyn", 60723, 59534),
                                      (".rela.plt", 278, 0)):
        _a, off, size, entsize = sections[sec]
        if entsize != 24 or size % 24:
            raise ValueError("%s is not exact 24-byte entries" % sec)
        nent = size // entsize
        rel = sum(1 for j in range(nent)
                  if (struct.unpack_from("<Q", blob,
                                         off + j * entsize + 8)[0]
                      & 0xFFFFFFFF) == 8)
        check(sec + " census", nent == want_total and rel == want_rel,
              "%d/%d" % (nent, rel))

    # Disjointness: range-only collector.  An unreadable or malformed
    # prior record counts as skipped instead of being silently
    # swallowed.
    paths = set(glob.glob(os.path.join(
        ROOT, "research", "work-items", "*", "records.json")))
    paths |= set(prior_corpus.paths(ROOT, "*/records.json"))
    priors, skipped = scan_priors(sorted(paths))
    priors = [p for p in priors if p != WINDOW]
    bad = [p for p in priors if WINDOW[0] < p[1] and p[0] < WINDOW[1]]
    check("disjointness NONE", not bad, str(bad[:3]))
    check_priors_skipped(skipped)
    check("priors scanned", prior_corpus.is_verified(ROOT),
          str(len(priors)))
    print("INFO priors scanned:", len(priors),
          "skipped:", skipped[0])

    # Slug check: this packet is the one slug directory here, and any
    # same-slug prior-corpus dir must carry the same window.  (The old
    # git ls-tree check never checked git's exit status, so in a
    # non-git temp copy it vacuously passed, and once merged it
    # always finds its own slug in the committed tree.)
    work_items = os.path.join(ROOT, "research", "work-items")
    slug_dirs = ([name for name in os.listdir(work_items) if name == SLUG]
                 if os.path.isdir(work_items) else [])
    check("slug packet present exactly once",
          slug_dirs == [SLUG] and os.path.isdir(PACKET_DIR))
    for d in prior_corpus.paths(ROOT, SLUG):
        if os.path.abspath(d) == os.path.abspath(PACKET_DIR):
            continue
        try:
            r2 = _parse_json(_read_file(
                os.path.join(d, "records.json"), "prior records"),
                "prior records")
            w = r2.get("window") if type(r2) is dict else None
            if w != "0x63ec900..0x63ed06d":
                check("slug dir-scan no clash", False, d)
                break
        except Exception:
            check("slug dir-scan no clash", False, d)
            break
    else:
        check("slug dir-scan no clash", True)

    # Raw-e8 census grouped by own parsed FDEs.
    t_addr, t_off, t_size, _ = sections[".text"]
    starts = [s for s, _ in fdes]
    cnt = {}
    pos = 0
    text = blob[t_off:t_off + t_size]
    while True:
        pos = text.find(b"\xe8", pos)
        if pos < 0:
            break
        if pos + 5 <= len(text):
            rel = struct.unpack_from("<i", text, pos + 1)[0]
            if t_addr + pos + 5 + rel == 0x63D9880:
                va = t_addr + pos
                i = bisect.bisect_right(starts, va) - 1
                if i >= 0 and fdes[i][0] <= va < fdes[i][1]:
                    cnt[fdes[i]] = cnt.get(fdes[i], 0) + 1
        pos += 1
    check("raw total 108", sum(cnt.values()) == 108,
          str(sum(cnt.values())))
    check("raw this FDE 4", cnt.get(WINDOW) == 4, str(cnt.get(WINDOW)))
    tiers = {}
    for v in cnt.values():
        tiers[v] = tiers.get(v, 0) + 1
    check("raw tiers",
          tiers == {10: 1, 8: 1, 6: 2, 5: 1, 4: 8, 2: 12, 1: 17},
          str(tiers))

    # MANIFEST digests through the reader: exact "<digest>  <name>"
    # lines, the seven recorded names (five packet files plus this
    # tool and its test under ../../../tools and ../../../tests)
    # resolved inside the repository.
    entries = _manifest_entries(_decode_text(
        _read_file(os.path.join(PACKET_DIR, "MANIFEST.sha256"),
                   "MANIFEST.sha256"), "MANIFEST.sha256"))
    expected_names = {"README.md", "EVIDENCE.md", "records.json",
                      NAME + ".hex", NAME + ".objdump.txt",
                      "../../../tools/node115_lu_bintableinit_caller_"
                      "walk_10rsp_locksub_4sites.py",
                      "../../../tests/test_node115_lu_bintableinit_"
                      "caller_walk_10rsp_locksub_4sites.py"}
    man_ok = {name for _digest, name in entries} == expected_names
    for digest, name in entries:
        full = os.path.normpath(os.path.join(PACKET_DIR, name))
        if (os.path.commonpath([full, ROOT]) != ROOT
                or not os.path.isfile(full)
                or hashlib.sha256(
                    _read_file(full, "manifest entry")).hexdigest()
                != digest):
            man_ok = False
    check("MANIFEST digests", man_ok, "%d entries" % len(entries))

    print("PASS count: %d, FAIL count: %d" % (len(passes), len(fails)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
