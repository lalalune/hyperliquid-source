#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-5sites-walk.

Byte reads only. Never executes the target binary. Checks the target
binary identity, the .eh_frame bounds of FDE 0x63bd8c0..0x63be4ce,
the raw-byte exhibit, the objdump exhibit census (661 strict lines,
23 calls, 5 bin_table_init sites, 5 lu-miss sites, 1 ret), the
null-context branch shape at every bin_table_init site, records.json
consistency, the .rela.dyn census, disjointness against prior
packets, the slug collision check, and the raw-e8 census ranking.

Environment overrides (used by the unit tests):
  HL279_ROOT: worktree root (default: parent of this file's dir).
  HL279_PRIOR_ROOTS: colon-separated dirs holding prior records.json
    files (default: this worktree's research/work-items plus every
    ~/workspace/hl-wt-calls*/research/work-items directory).
"""

import bisect
import glob
import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter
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



SLUG = "RE-001-node115-lu-bintableinit-caller-5sites-walk"
ROOT = os.environ.get("HL279_ROOT") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
EXPECTED_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105896032
FDE_START = 0x63BD8C0
FDE_END = 0x63BE4CE
BTI = 0x63D9880
LU_MISS = 0x63D9700
EXPECTED_STRICT = 661
EXPECTED_CALLS = 23
EXPECTED_SITES = [0x63BDBCD, 0x63BDEA5, 0x63BDF68, 0x63BE099, 0x63BE24A]
EXPECTED_BLOCKS = [0x63BDBC0, 0x63BDE98, 0x63BDF5C, 0x63BE08D, 0x63BE23E]
EXPECTED_JE = [0x63BD91C, 0x63BDAE2, 0x63BDCDA, 0x63BDDB3, 0x63BDC67]
EXPECTED_REJOINS = [0x63BD922, 0x63BDAE8, 0x63BDCE0, 0x63BDDB9, 0x63BDC6D]
EXPECTED_MISS = [0x63BE1EE, 0x63BE362, 0x63BE44E, 0x63BE487, 0x63BE4C0]
EXPECTED_MISS_REJOINS = [0x63BD959, 0x63BDB21, 0x63BDCA8, 0x63BDD16, 0x63BDCA8]
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
CALL_RE = re.compile(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tcall\s+([0-9a-f]+)")
RET_RE = re.compile(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tret\s*$")

FAILURES = []
PASSES = []

# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# struct.error / KeyError deep inside a check.  Spellings the packet
# and the pinned prior corpus actually use are preserved: bytearray
# image data in the checked ELF readers, exact lower-case
# "0x... ..0x..." range strings and [start, end] pairs collected
# wherever they appear outside skipped subtrees, dict start/end pairs
# only inside exhibits/windows containers or a dict named "window",
# objdump continuation byte lines and headers, and the MANIFEST
# entries for this tool and its test under ../../../tools and
# ../../../tests.

_U64 = (1 << 64) - 1
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+\Z")
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*)(?: +(\S(?:.*\S)?))?\Z")
_CONT_RE = re.compile(r" *([0-9a-f]+):\t[0-9a-f]{2}(?: [0-9a-f]{2})* \Z")
_LABEL_RE = re.compile(r"[0-9a-f]+ <.+>:\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_ENC_SIZE = {0x00: 8, 0x01: 2, 0x02: 2, 0x03: 4, 0x04: 8,
             0x09: 2, 0x0A: 2, 0x0B: 4, 0x0C: 8}


def _int(value, what, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("%s must be an exact int in [%d, %d]: %r"
                         % (what, low, high, value))
    return value


def _va(value, what="virtual address"):
    return _int(value, what, 1, _U64)


def _data(value, what="data"):
    if type(value) not in (bytes, bytearray):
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
        _text(value, what + " string")
    elif type(value) is int:
        if not -(1 << 63) <= value <= _U64:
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
    if not (0 < FDE_START < FDE_END <= _U64) or FDE_END - FDE_START != 3086:
        raise ValueError("FDE window constants are not exact")
    _label(SLUG, "slug")
    _path(PACKET, "packet path")
    _path(BINARY, "binary path")
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECTED_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(EXPECTED_SIZE, "expected binary size", 1, _U64)
    for table in (EXPECTED_SITES, EXPECTED_BLOCKS, EXPECTED_JE,
                  EXPECTED_REJOINS, EXPECTED_MISS, EXPECTED_MISS_REJOINS):
        if type(table) is not list or len(table) != 5:
            raise ValueError("site table is not exact")
        for addr in table:
            _va(addr, "site table address")
            if not FDE_START <= addr < FDE_END:
                raise ValueError("site table address outside the FDE")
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


def strict_lines(text):
    _text(text, "objdump text")
    out = []
    last_addr = 0
    for line in text.split("\n"):
        if not line:
            continue
        if line.endswith(":     file format elf64-x86-64") \
                or re.match(r"Disassembly of section \S+:\Z", line) \
                or _LABEL_RE.match(line):
            continue
        cont = _CONT_RE.match(line)
        if cont:
            addr = _va(int(cont.group(1), 16), "continuation address")
            if addr <= last_addr:
                raise ValueError("objdump addresses are not increasing")
            last_addr = addr
            continue
        addr, _mnemonic, _operands = _insn_line(line)
        if addr <= last_addr:
            raise ValueError("objdump addresses are not increasing")
        last_addr = addr
        out.append(line)
    return out


def addr_of(line):
    return _insn_line(line)[0]


def mnemonic_of(line):
    return _insn_line(line)[1]


def operands_of(line):
    # Strip the trailing "# target <symbol>" annotation from operands:
    # it is annotation, not part of the last operand.
    return _strip_strict(_insn_line(line)[2].split(" #", 1)[0])


def _elf_sections(data):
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
    for nm, typ, flags, addr, offset, size, _link, _info, _align, _entsize \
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
        secs[name] = (addr, offset, size)
    return secs


def _elf_span(data, sec, what):
    offset, size = sec[4], sec[5]
    if offset > len(data) or size > len(data) - offset:
        raise ValueError("%s span is outside the image" % what)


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
    _text(detail, "check detail")
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + detail) if detail else ""))
    if ok:
        PASSES.append(name)
    else:
        FAILURES.append(name)


def uleb(buf, p):
    return _leb(buf, p, False)


def sleb(buf, p):
    return _leb(buf, p, True)


FSIZE = {0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8, 0x00: 8}


def read_enc(buf, p, enc):
    buf = _data(buf, "encoded value data")
    _int(p, "encoded value offset", 0, len(buf))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(buf, p)
    if fmt == 0x09:
        return sleb(buf, p)
    if fmt not in FSIZE:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    n = FSIZE[fmt]
    if p + n > len(buf):
        raise ValueError("encoded value is truncated")
    signed = fmt in (0x0A, 0x0B, 0x0C)
    return int.from_bytes(buf[p:p + n], "little", signed=signed), p + n


def parse_sections(data):
    return _elf_sections(data)


def parse_fdes(data, secs):
    data = _data(data, "ELF image")
    if type(secs) is not dict:
        raise ValueError("sections must be an exact dict: %r" % (secs,))
    for sec_name, sec in secs.items():
        _text(sec_name, "section name")
        if type(sec) not in (list, tuple) or len(sec) != 3:
            raise ValueError("section %r must be an exact "
                             "(addr, offset, size) record: %r"
                             % (sec_name, sec))
        addr, off, size = sec
        _int(addr, "section address", 0, _U64)
        _int(off, "section offset", 0, _U64)
        _int(size, "section size", 0, _U64)
        if addr + size > _U64 + 1:
            raise ValueError("section %r span wraps past u64" % sec_name)
    if ".eh_frame" not in secs:
        raise ValueError("ELF image has no .eh_frame section")
    eh_addr, eh_off, eh_size = secs[".eh_frame"]
    _int(eh_off, ".eh_frame offset", 0, len(data))
    _int(eh_size, ".eh_frame size", 0, len(data) - eh_off)
    cies = {}
    fdes = []
    p = eh_off
    end = eh_off + eh_size
    while p < end:
        entry_off = p
        if p + 4 > end:
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", data, p)[0]
        if length == 0:
            if any(data[p:end]):
                raise ValueError(".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(".eh_frame extended length is not exact here")
        if length < 4 or entry_off + 4 + length > end:
            raise ValueError(".eh_frame record escapes the section")
        rec_end = entry_off + 4 + length
        cie_id = struct.unpack_from("<I", data, p + 4)[0]
        if cie_id == 0:
            q = p + 8
            if q >= rec_end:
                raise ValueError("CIE record is truncated")
            ver = data[q]
            q += 1
            if ver not in (1, 3):
                raise ValueError("CIE version is not exact: %r" % ver)
            aug_end = data.find(b"\x00", q, rec_end)
            if aug_end < 0:
                raise ValueError("CIE augmentation is not NUL-terminated")
            try:
                aug = data[q:aug_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CIE augmentation is not ASCII") from exc
            _text(aug, "CIE augmentation")
            q = aug_end + 1
            _, q = uleb(data, q)
            _, q = sleb(data, q)
            if q > rec_end:
                raise ValueError("CIE record is truncated")
            if ver == 1:
                q += 1
            else:
                _, q = uleb(data, q)
            if q > rec_end:
                raise ValueError("CIE record is truncated")
            enc = None
            if aug.startswith("z"):
                alen, q = uleb(data, q)
                adata = data[q:q + alen]
                if len(adata) != alen or q + alen > rec_end:
                    raise ValueError("CIE augmentation data escapes record")
                pos = 0
                for ch in aug[1:]:
                    if ch == "R":
                        if pos >= alen:
                            raise ValueError("CIE FDE encoding is truncated")
                        enc = adata[pos]
                        pos += 1
                    elif ch in "LB":
                        if pos >= alen:
                            raise ValueError("CIE augmentation is truncated")
                        pos += 1
                    elif ch == "P":
                        if pos >= alen:
                            raise ValueError("CIE personality is truncated")
                        penc = adata[pos]
                        pos += 1
                        _, pos = read_enc(adata, pos, penc)
                        if pos > alen:
                            raise ValueError("CIE personality escapes record")
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                if pos != alen:
                    raise ValueError("CIE augmentation length mismatch")
                q += alen
            elif aug:
                raise ValueError("unknown CIE augmentation: %r" % aug)
            if enc != 0x1B:
                raise ValueError("CIE FDE encoding is not pcrel sdata4: "
                                 "%r" % (enc,))
            cies[entry_off] = enc
        else:
            cie_off = (entry_off + 4) - cie_id
            if cie_off not in cies:
                raise ValueError("FDE references an unknown CIE")
            if entry_off + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field_va = eh_addr + (p + 8 - eh_off)
            init = struct.unpack_from("<i", data, p + 8)[0] + field_va
            rng = struct.unpack_from("<I", data, p + 12)[0]
            _range_pair(init, init + rng, "FDE range")
            fdes.append((init, init + rng))
        p = rec_end
    fdes.sort()
    return fdes


# ------------------------------------------------------- prior-range collector
# Range-only collection (packets #253/#259 lessons): string range fields
# and [start, end] lists are collected wherever they appear outside
# skipped subtrees; dict start/end pairs are collected ONLY inside
# exhibits/windows containers or a dict literally named "window".
# Enclosing-fde annotations, census/cited-only metadata, next-caller
# pointers, and scan descriptors (direct_reference_scan, text_scan)
# are never claims and are never collected.
SKIP_KEYS = {"cited_not_claimed", "cited", "census", "raw_e8_census_top",
             "next_caller", "next_question", "fde",
             "direct_reference_scan", "text_scan", "cfg_edges"}
RANGE_RE = re.compile(r"^0x[0-9a-f]+\.\.0x[0-9a-f]+$")


def is_addr(v):
    if type(v) is int:
        return 0x100000 < v <= _U64
    if type(v) is str and re.fullmatch(r"0x[0-9a-fA-F]+", v):
        return 0x100000 < int(v, 16) <= _U64
    return False


def _addr_value(v):
    if not is_addr(v):
        raise ValueError("not an exact recorded address: %r" % (v,))
    return int(v, 16) if type(v) is str else v


def _pair(s, e):
    return _range_pair(_addr_value(s), _addr_value(e), "claimed range")


def collect_ranges(node, path="", in_window=False, parent_key="",
                   skipped=None):
    _text(path, "collect_ranges path")
    if type(in_window) is not bool:
        raise ValueError("collect_ranges in_window must be an exact bool")
    _text(parent_key, "collect_ranges parent key")
    if skipped is not None and type(skipped) is not list:
        raise ValueError("collect_ranges skipped must be an exact list")
    _json_value(node, "records", False, frozenset(), 0)
    return _collect_ranges(node, path, in_window, parent_key, skipped)


def _collect_ranges(node, path, in_window, parent_key, skipped):
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k in SKIP_KEYS:
                continue
            out += _collect_ranges(
                v, path + "/" + k,
                in_window or k in ("exhibits", "windows"), k, skipped)
        if "start" in node and "end" in node \
                and (in_window or parent_key == "window"):
            try:
                out.append(_pair(node["start"], node["end"]) + (path,))
            except ValueError:
                if skipped is None:
                    raise
                skipped.append((path, "bad-range"))
    elif isinstance(node, list):
        if len(node) == 2 and (is_addr(node[0]) or is_addr(node[1])):
            try:
                out.append(_pair(node[0], node[1]) + (path,))
            except ValueError:
                if skipped is None:
                    raise
                skipped.append((path, "bad-range"))
        for item in node:
            out += _collect_ranges(item, path, in_window, parent_key,
                                   skipped)
    elif type(node) is str and RANGE_RE.match(node):
        s, e = node.split("..")
        try:
            out.append(_pair(s, e) + (path,))
        except ValueError:
            if skipped is None:
                raise
            skipped.append((path, "bad-range"))
    return out


def prior_records():
    roots = os.environ.get("HL279_PRIOR_ROOTS")
    if roots:
        _text(roots, "HL279_PRIOR_ROOTS")
        dirs = roots.split(os.pathsep)
        for d in dirs:
            _path(d, "prior root")
    else:
        dirs = [os.path.join(ROOT, "research", "work-items")]
        dirs += glob.glob(os.path.join(os.path.expanduser("~"), "workspace",
                                       "hl-wt-calls*", "research",
                                       "work-items"))
    found = []
    for d in dirs:
        for path in glob.glob(os.path.join(d, "*", "records.json")):
            if os.path.isfile(path):
                found.append(path)
    return sorted(found)


def main(argv=()):
    if type(argv) not in (list, tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    _validate_tables()
    data = _read_file(BINARY, "binary")
    check("binary size", len(data) == EXPECTED_SIZE, str(len(data)))
    check("binary sha256",
          hashlib.sha256(data).hexdigest() == EXPECTED_SHA)

    secs = parse_sections(data)
    fdes = parse_fdes(data, secs)
    check("fde count sane", len(fdes) > 100000, str(len(fdes)))
    check("target fde present", (FDE_START, FDE_END) in fdes)
    idx = bisect.bisect_left([f[0] for f in fdes], FDE_START)
    if idx > 0:
        prev = fdes[idx - 1]
        gap = data[prev[1] - 0x1000:FDE_START - 0x1000]
        check("gap before fde", prev[1] == 0x63BD8B5
              and len(gap) == 11 and set(gap) == {0xCC},
              "prev ends %s gap %d" % (hex(prev[1]), len(gap)))
    if idx + 1 < len(fdes):
        nxt = fdes[idx + 1]
        pad = data[FDE_END - 0x1000:nxt[0] - 0x1000]
        check("padding after fde", nxt[0] == 0x63BE4D0
              and len(pad) == 2 and set(pad) == {0xCC},
              "next starts %s pad %d" % (hex(nxt[0]), len(pad)))
    check("fde byte size", FDE_END - FDE_START == 3086,
          str(FDE_END - FDE_START))

    hex_path = os.path.join(PACKET, "bintableinit_caller_walk_5sites.hex")
    exhibit = _read_file(hex_path, "hex exhibit")
    expect = data[FDE_START - 0x1000:FDE_START - 0x1000 + 3086]
    check("hex exhibit bytes", exhibit == expect,
          "len %d vs %d" % (len(exhibit), len(expect)))
    check("hex exhibit length", len(exhibit) == 3086)

    obj_path = os.path.join(PACKET, "bintableinit_caller_walk_5sites.objdump.txt")
    obj_text = _decode_text(_read_file(obj_path, "objdump exhibit"),
                            "objdump exhibit")
    obj_lines = strict_lines(obj_text)
    strict = obj_lines
    check("strict count", len(strict) == EXPECTED_STRICT, str(len(strict)))
    calls = []
    for ln in obj_lines:
        m = CALL_RE.match(ln)
        if m:
            calls.append((int(m.group(1), 16), int(m.group(2), 16)))
    check("call count", len(calls) == EXPECTED_CALLS, str(len(calls)))
    bti = sorted(a for a, t in calls if t == BTI)
    check("bin_table_init sites", bti == EXPECTED_SITES,
          ",".join(hex(a) for a in bti))
    miss = [a for a, t in calls if t == LU_MISS]
    check("lu-miss sites", miss == EXPECTED_MISS,
          ",".join(hex(a) for a in miss))
    rets = [int(m.group(1), 16) for ln in obj_lines
            for m in [RET_RE.match(ln)] if m]
    check("ret count and address", rets == [0x63BDAD2],
          ",".join(hex(r) for r in rets))
    check("stack_chk_fail call present",
          any(t == 0x63F0D70 for _a, t in calls))
    check("canary check present",
          any("0x1a8(%rsp)" in ln for ln in obj_lines))
    # Null-context branch shape: each site block is the target of a
    # je whose preceding test is rdi (entry) or r15 (variants),
    # and each site passes lea 0x20(%rsp) in rdi.
    by_addr = {}
    for i, ln in enumerate(obj_lines):
        m = re.match(r"^\s*([0-9a-f]+):", ln)
        if m:
            by_addr[int(m.group(1), 16)] = i
    for site, block, je_addr, rejoin in zip(
            EXPECTED_SITES, EXPECTED_BLOCKS, EXPECTED_JE, EXPECTED_REJOINS):
        si = by_addr.get(site)
        bi = by_addr.get(block)
        ji = by_addr.get(je_addr)
        ok = si is not None and bi is not None and ji is not None
        if ok:
            block_lines = obj_lines[bi:si + 1]
            ok = any("lea    0x20(%rsp)" in ln for ln in block_lines) \
                and any("mov    %rbx,%rdi" in ln or "mov    %rbp,%rdi" in ln
                        or "mov    %r13,%rdi" in ln for ln in block_lines)
            je_line = obj_lines[ji]
            ok = ok and ("\tje" in je_line) \
                and (("%x" % block) in je_line)
            test_lines = obj_lines[max(0, ji - 2):ji]
            ok = ok and any("test   %rdi,%rdi" in ln
                            or "test   %r15,%r15" in ln for ln in test_lines)
            # rejoin: the instruction after the call jumps to it.
            after = obj_lines[si + 1:si + 4]
            ok = ok and any(("%x" % rejoin) in ln and "\tjmp" in ln
                            for ln in after)
        check("null-context branch at %s" % hex(site), ok)
    # Lu-miss rejoin shape: the instruction after each miss call
    # restores r11d and jumps to the recorded rejoin.
    for site, rejoin in zip(EXPECTED_MISS, EXPECTED_MISS_REJOINS):
        si = by_addr.get(site)
        ok = si is not None and any(
            ("%x" % rejoin) in ln and "\tjmp" in ln
            for ln in obj_lines[si + 1:si + 4])
        check("lu-miss rejoin at %s" % hex(site), ok)

    rec = _read_records(_read_file(
        os.path.join(PACKET, "records.json"), "records.json"))
    check("records fde", rec["fde"]["start"] == "0x63bd8c0"
          and rec["fde"]["end"] == "0x63be4ce"
          and rec["fde"]["bytes"] == 3086
          and rec["fde"]["strict"] == 661
          and rec["fde"]["calls"] == 23
          and rec["fde"]["rets"] == 1)
    check("records sites",
          [s["site"] for s in rec["bin_table_init_sites"]] ==
          ["0x63bdbcd", "0x63bdea5", "0x63bdf68",
           "0x63be099", "0x63be24a"])
    check("records miss sites",
          [s["site"] for s in rec["lu_miss_sites"]] ==
          ["0x63be1ee", "0x63be362", "0x63be44e",
           "0x63be487", "0x63be4c0"])
    check("records target sha", rec["target"]["sha256"] == EXPECTED_SHA)
    check("records prior pointer verified",
          rec["prior_pointer_verified"]["claimed_bytes"] == 3086
          and rec["prior_pointer_verified"]["verified_bytes"] == 3086)

    rela_addr, rela_off, rela_size = secs[".rela.dyn"]
    if rela_size % 24:
        raise ValueError(".rela.dyn is not exact 24-byte entries")
    total = rela_size // 24
    rel_count = 0
    for i in range(total):
        info = struct.unpack("<Q", data[rela_off + i * 24 + 8:
                                        rela_off + i * 24 + 16])[0]
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            rel_count += 1
    check("rela.dyn total", total == 60723, str(total))
    check("rela.dyn relative", rel_count == 59534, str(rel_count))

    # Disjointness: own records excluded by identical bytes.
    own_bytes = _read_file(os.path.join(PACKET, "records.json"),
                           "records.json")
    overlaps = []
    prior_skipped = []
    for path in prior_records():
        try:
            raw = _read_file(path, "prior records")
        except ValueError:
            continue
        if raw == own_bytes:
            continue
        try:
            prior = _parse_json(raw, "prior records")
        except ValueError:
            continue
        for (s, e, pth) in collect_ranges(prior, skipped=prior_skipped):
            if s < FDE_END and FDE_START < e:
                overlaps.append((path, hex(s), hex(e), pth))
    check("disjoint from priors", not overlaps, str(overlaps[:3]))

    # Slug collision: another directory with this slug but different bytes.
    collision = False
    roots = os.environ.get("HL279_PRIOR_ROOTS")
    dirs = roots.split(os.pathsep) if roots else [
        os.path.join(ROOT, "research", "work-items")] + glob.glob(
        os.path.join(os.path.expanduser("~"), "workspace",
                      "hl-wt-calls*", "research", "work-items"))
    for d in dirs:
        cand = os.path.join(d, SLUG, "records.json")
        if os.path.isfile(cand):
            if _read_file(cand, "slug records") != own_bytes:
                collision = True
    check("slug no collision", not collision)

    # Raw-e8 census for bin_table_init, grouped by enclosing FDE.
    text_addr, text_off, text_size = secs[".text"]
    text = data[text_off:text_off + text_size]
    starts = [f[0] for f in fdes]
    cnt = Counter()
    i = -1
    while True:
        i = text.find(b"\xe8", i + 1)
        if i < 0:
            break
        if i + 5 > len(text):
            break
        va = text_addr + i
        rel = struct.unpack("<i", text[i + 1:i + 5])[0]
        if va + 5 + rel == BTI:
            j = bisect.bisect_right(starts, va) - 1
            if j >= 0 and fdes[j][0] <= va < fdes[j][1]:
                cnt[fdes[j]] += 1
    check("raw-e8 this fde", cnt[(FDE_START, FDE_END)] == 5,
          str(cnt[(FDE_START, FDE_END)]))
    expect_rank = {(0x63CBA10, 0x63CCD22): 10, (0x63C9C80, 0x63CB146): 8,
                   (0x63CE8C0, 0x63CF8BC): 6, (0x63D4BBE, 0x63D5428): 6,
                   (FDE_START, FDE_END): 5,
                   (0x63CB150, 0x63CBA04): 4}
    check("raw-e8 ranking",
          all(cnt[k] == v for k, v in expect_rank.items()),
          str({hex(k[0]): cnt[k] for k in expect_rank}))

    # MANIFEST entries resolve and hash-match; MANIFEST excludes itself.
    entries = _manifest_entries(_decode_text(
        _read_file(os.path.join(PACKET, "MANIFEST.sha256"),
                   "MANIFEST.sha256"), "MANIFEST.sha256"))
    check("manifest entry count", len(entries) == 7, str(len(entries)))
    check("manifest entry names",
          sorted(name for _d, name in entries) == sorted([
              "EVIDENCE.md", "README.md", "records.json",
              "bintableinit_caller_walk_5sites.hex",
              "bintableinit_caller_walk_5sites.objdump.txt",
              "../../../tools/node115_lu_bintableinit_caller_walk_5sites.py",
              "../../../tests/test_node115_lu_bintableinit_caller_walk_5sites.py"]),
          str(sorted(name for _d, name in entries)))
    ok = True
    for digest, rel in entries:
        target = os.path.normpath(os.path.join(PACKET, rel))
        if not os.path.commonpath([target, ROOT]) == ROOT \
                or not os.path.isfile(target) \
                or hashlib.sha256(
                    _read_file(target, "manifest entry")).hexdigest() != digest:
            ok = False
            break
    check("manifest digests", ok)
    check("manifest excludes itself",
          not any("MANIFEST.sha256" in rel for _d, rel in entries))

    print("PASS count: %d, FAIL count: %d" % (len(PASSES), len(FAILURES)))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
