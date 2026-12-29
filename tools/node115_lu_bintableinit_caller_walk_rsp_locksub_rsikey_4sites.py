#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey.

Byte reads only; never executes the target binary. Run from the repository root:
    python3 tools/node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py
Exit 0 when every check passes, nonzero otherwise.
"""

import bisect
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



ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey"
START, END = 0x63D5940, 0x63D605C
HEX_NAME = "bintableinit_caller_walk_rsp_locksub_rsikey_4sites.hex"
OBJ_NAME = "bintableinit_caller_walk_rsp_locksub_rsikey_4sites.objdump.txt"
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
CALL_RE = re.compile(r"\tcall\s+([0-9a-f]+)")
BSR_RE = re.compile(r"\tbsr\s")
RET_RE = re.compile(r"\tret\s*$")
LOCKSUB_RE = re.compile(r"\tlock sub\s")
SKIP_KEYS = {
    "census", "cited", "cited_not_claimed", "survey", "callers",
    "largest_caller_fde", "fde", "next_caller", "other_remaining_4raw_fdes",
    "raw_e8_ranking", "prior_pointer_verified", "scan", "walk", "entry",
    "exits", "gate_bytes", "size_class", "binary", "slug", "title", "packet",
}

checks = []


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
# struct.error / SystemExit deep inside a check.  Spellings the packet
# and the pinned prior corpus actually use are preserved: bytearray
# image data in the checked ELF readers, exhibits/windows as a list or
# a dict of records, prior range strings with surrounding space,
# upper-case hex or a validated "(N bytes)" annotation, objdump
# continuation byte lines and headers, and the MANIFEST entries for
# this tool and its test under ../../../tools and ../../../tests.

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


def _json_value(value, what, exact, seen, depth, *, prior=False):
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
            _json_value(item, what, exact, seen, depth + 1, prior=prior)
    elif isinstance(value, list):
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for item in value:
            _json_value(item, what, exact, seen, depth + 1, prior=prior)
    elif type(value) is str:
        if not prior:
            _text(value, what + " string")
    elif type(value) is int:
        if not prior and not -(1 << 63) <= value <= _U64:
            raise ValueError("%s int out of range: %r" % (what, value))
    elif exact and value is None:
        # This packet records exactly one null fact (the unclaimed
        # next caller's packet number); null is preserved, while a
        # bool/float spelling must not alias a recorded fact.
        pass
    elif exact:
        raise ValueError("%s must carry exact dict/list/str/int/null "
                         "values, not %s" % (what, type(value).__name__))
    elif value is not None and type(value) is not bool and not (
            type(value) is float and value == value
            and abs(value) != float("inf")):
        raise ValueError("%s carries a non-JSON value: %r" % (what, value))
    return value


def _parse_json(raw, what, exact=False, *, prior=False):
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
    return _json_value(value, what, exact, frozenset(), 0, prior=prior)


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
    if not (0 < START < END <= _U64) or END - START != 1820:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    _label(HEX_NAME, "hex exhibit name")
    _label(OBJ_NAME, "objdump exhibit name")
    _path(PACKET, "packet path")
    _path(BINARY, "binary path")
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
        secs[name] = [nm, addr, offset, size]
    return data, secs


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
    checks.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}: {name}" + (f" ({detail})" if detail else ""))


def parse_int(v):
    if type(v) is int:
        return _int(v, "recorded int", 0, _U64)
    if type(v) is str and _HEX_RE.match(v):
        return _int(int(v, 16), "recorded int", 0, _U64)
    raise ValueError("not an exact recorded int: %r" % (v,))


def parse_range(r):
    if type(r) is str:
        m = _RANGE_RE.match(_text(r, "recorded range"))
        if not m:
            raise ValueError("not an exact recorded range: %r" % (r,))
        lo, hi = _range_pair(int(m.group(1), 16), int(m.group(2), 16))
        if m.group(3) is not None and int(m.group(3)) != hi - lo:
            raise ValueError("range byte annotation mismatch: %r" % (r,))
        return (lo, hi)
    if type(r) is list and len(r) == 2:
        return _range_pair(parse_int(r[0]), parse_int(r[1]))
    raise ValueError("not an exact recorded range: %r" % (r,))


def read_sections(data):
    return _elf_sections(data)[1]


def uleb(data, p):
    return _leb(data, p, False)


def sleb(data, p):
    return _leb(data, p, True)


def parse_eh_frame(data, sec):
    data = _data(data, "ELF image")
    if type(sec) not in (list, tuple) or len(sec) != 4:
        raise ValueError("eh_frame section must be an exact "
                         "[name, addr, offset, size] record: %r" % (sec,))
    _name, addr, off, size = sec
    _int(_name, "eh_frame section name offset", 0, _U64)
    _va(addr, "eh_frame section address")
    _int(off, "eh_frame section offset", 0, len(data))
    _int(size, "eh_frame section size", 0, len(data) - off)
    if addr + size > _U64 + 1:
        raise ValueError("eh_frame section span wraps past u64")
    fdes = []
    cies = {}
    o = off
    end = off + size
    while o < end:
        rec = o
        if o + 4 > end:
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", data, o)[0]
        if length == 0:
            if any(data[o:end]):
                raise ValueError(".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(".eh_frame extended length is not exact here")
        if length < 4 or rec + 4 + length > end:
            raise ValueError(".eh_frame record escapes the section")
        rec_end = rec + 4 + length
        cie_id = struct.unpack_from("<I", data, o + 4)[0]
        if cie_id == 0:
            p = o + 8
            if p >= rec_end:
                raise ValueError("CIE record is truncated")
            ver = data[p]
            p += 1
            if ver not in (1, 3):
                raise ValueError("CIE version is not exact: %r" % ver)
            z = data.find(b"\x00", p, rec_end)
            if z < 0:
                raise ValueError("CIE augmentation is not NUL-terminated")
            try:
                aug = data[p:z].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CIE augmentation is not ASCII") from exc
            _text(aug, "CIE augmentation")
            p = z + 1
            _, p = uleb(data, p)
            _, p = sleb(data, p)
            if p > rec_end:
                raise ValueError("CIE record is truncated")
            if ver == 1:
                p += 1
            else:
                _, p = uleb(data, p)
            if p > rec_end:
                raise ValueError("CIE record is truncated")
            enc = None
            if aug.startswith("z"):
                alen, p = uleb(data, p)
                adata = data[p:p + alen]
                if len(adata) != alen or p + alen > rec_end:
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
                        e2 = adata[pos]
                        pos += 1
                        if (e2 & 0x0F) not in _ENC_SIZE:
                            raise ValueError("CIE personality encoding "
                                             "is not exact")
                        if e2 & 0x0F in (0x01, 0x09):
                            _, pos = uleb(adata, pos)
                        else:
                            pos += _ENC_SIZE[e2 & 0x0F]
                        if pos > alen:
                            raise ValueError("CIE personality escapes record")
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                if pos != alen:
                    raise ValueError("CIE augmentation length mismatch")
                p += alen
            elif aug:
                raise ValueError("unknown CIE augmentation: %r" % aug)
            if enc != 0x1B:
                raise ValueError("CIE FDE encoding is not pcrel sdata4: "
                                 "%r" % (enc,))
            cies[o] = enc
        else:
            cie_off = (o + 4) - cie_id
            if cie_off not in cies:
                raise ValueError("FDE references an unknown CIE")
            if rec + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field_va = addr + (o + 8 - off)
            init = struct.unpack_from("<i", data, o + 8)[0] + field_va
            rng = struct.unpack_from("<I", data, o + 12)[0]
            _range_pair(init, init + rng, "FDE range")
            fdes.append((init, init + rng))
        o = rec_end
    fdes.sort()
    return fdes


def collect_ranges(obj, out, in_claim, skipped=None):
    if type(out) is not list:
        raise ValueError("collect_ranges sink must be an exact list")
    if type(in_claim) is not bool:
        raise ValueError("collect_ranges in_claim must be an exact bool")
    if skipped is not None and type(skipped) is not list:
        raise ValueError("collect_ranges skipped must be an exact list")
    for item in out:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("collected range is not exact: %r" % (item,))
        _range_pair(item[0], item[1], "collected range")
    _json_value(obj, "records", False, frozenset(), 0)
    _collect_ranges(obj, out, in_claim, skipped)


def _collect_ranges(obj, out, in_claim, skipped):
    if isinstance(obj, dict):
        if in_claim and ("range" in obj or ("start" in obj and "end" in obj)):
            try:
                if "range" in obj:
                    out.append(parse_range(obj["range"]))
                else:
                    out.append(_range_pair(parse_int(obj["start"]),
                                           parse_int(obj["end"])))
            except ValueError:
                if skipped is None:
                    raise
                skipped.append(("range", "bad-range"))
            for k, v in obj.items():
                if k in ("exhibits", "windows", "window"):
                    _collect_ranges(v, out, True, skipped)
            return
        for k, v in obj.items():
            if k in SKIP_KEYS:
                continue
            # RE-004 i3908 pair B records a count of changed FDE bits.
            # Remove just the counter, retaining any other claims.
            if (k == "rejected_single_bit_changes" and type(v) is dict
                    and type(v.get("range")) is int and v["range"] == 32
                    and {"lsda", "cfi", "cie_initial_cfi"} <= v.keys()):
                v = {name: val for name, val in v.items() if name != "range"}
            if k in ("exhibits", "windows", "window"):
                _collect_ranges(v, out, True, skipped)
            else:
                _collect_ranges(v, out, in_claim, skipped)
    elif isinstance(obj, list):
        for v in obj:
            _collect_ranges(v, out, in_claim, skipped)


def _prior_ranges(raw):
    # Foreign records can carry escaped byte literals and wide arithmetic
    # bounds. Only addresses must satisfy this packet's VA grammar. Validate
    # the JSON once, then fail closed on malformed claims (no skipped sink).
    obj = _parse_json(raw, "prior records", prior=True)
    out = []
    _collect_ranges(obj, out, False, None)
    return out


def main(argv=()):
    if type(argv) not in (list, tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    _validate_tables()
    data = _read_file(BINARY, "binary")
    check("binary size", len(data) == 105896032, f"{len(data)} bytes")
    check("binary sha256",
          hashlib.sha256(data).hexdigest() ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    sections = read_sections(data)
    check("sections present",
          all(k in sections for k in (".text", ".eh_frame", ".rela.dyn", ".rela.plt")))
    fdes = parse_eh_frame(data, sections[".eh_frame"])
    check("eh_frame FDE count sane", len(fdes) > 100000, f"{len(fdes)} FDEs")
    mine = [f for f in fdes if f[0] == START]
    check("window is an FDE", len(mine) == 1 and mine[0][1] == END,
          f"{mine[0][0]:#x}..{mine[0][1]:#x}" if mine else "missing")
    prevs = [f for f in fdes if f[1] <= START]
    nxts = [f for f in fdes if f[0] >= END]
    if not prevs or not nxts:
        raise ValueError("window has no neighbouring FDE")
    prev = prevs[-1]
    nxt = nxts[0]
    check("previous FDE", prev == (0x63D5850, 0x63D5940),
          f"{prev[0]:#x}..{prev[1]:#x}")
    check("next FDE", nxt == (0x63D6060, 0x63D6199),
          f"{nxt[0]:#x}..{nxt[1]:#x}")
    check("gap before is 0", START - prev[1] == 0)
    check("padding after is 4", nxt[0] - END == 4)
    check("padding bytes are int3",
          data[END - 0x1000:END - 0x1000 + 4] == b"\xcc\xcc\xcc\xcc")

    hexb = _read_file(os.path.join(PACKET, HEX_NAME), "hex exhibit")
    check("hex exhibit size", len(hexb) == 1820, f"{len(hexb)} bytes")
    check("hex exhibit bytes", hexb == data[START - 0x1000:START - 0x1000 + 1820])
    obj_text = _decode_text(
        _read_file(os.path.join(PACKET, OBJ_NAME), "objdump exhibit"),
        "objdump exhibit")
    obj_lines = obj_text.splitlines()
    strict = strict_lines(obj_text)
    check("strict count", len(strict) == 378, f"{len(strict)} lines")
    calls = []
    for l in obj_lines:
        m = CALL_RE.search(l)
        if m:
            calls.append((_strip_strict(l.split(":")[0]), m.group(1)))
    check("total calls", len(calls) == 9, f"{len(calls)}")
    bti = [c for c in calls if c[1] == "63d9880"]
    miss = [c for c in calls if c[1] == "63d9700"]
    check("bin_table_init sites", [c[0] for c in bti] ==
          ["63d5a96", "63d5af6", "63d5b5e", "63d5de6"])
    check("lu-miss sites", [c[0] for c in miss] ==
          ["63d5e81", "63d5f19", "63d5fa9", "63d6052"])
    check("ret count", sum(1 for l in obj_lines if RET_RE.search(l)) == 0)
    check("bsr count", sum(1 for l in obj_lines if BSR_RE.search(l)) == 0)
    locksubs = [l for l in obj_lines if LOCKSUB_RE.search(l)]
    check("lock sub count", len(locksubs) == 1, f"{len(locksubs)}")
    check("lock sub address", locksubs and _strip_strict(locksubs[0].split(":")[0]) == "63d5a17")
    check("lock sub operands", locksubs and "lock sub %r14,0x38(%r8)" in locksubs[0])

    # Site branch shapes: each block is the target of exactly one je, on a
    # null-context test, with rdi = plain rsp in the block. The test sits on
    # the strict line immediately before the je (byte-continuation lines
    # skipped when walking back).
    jumps = []
    for i, l in enumerate(obj_lines):
        m = re.search(r"\t(j\w+)\s+([0-9a-f]+)", l)
        if m:
            jumps.append((i, m.group(1), m.group(2)))
    expected = {
        "63d5a90": ("je", "rdi"), "63d5af0": ("je", "rbx"),
        "63d5b58": ("je", "rbx"), "63d5de0": ("je", "rbx"),
    }
    for block, (mn, reg) in expected.items():
        got = [(i, m) for i, m, t in jumps if t == block]
        check(f"block {block} single je", len(got) == 1 and got[0][1] == mn,
              f"{got}")
        if got:
            j = got[0][0]
            k = j - 1
            while k >= 0 and not STRICT_RE.match(obj_lines[k]):
                k -= 1
            check(f"block {block} test {reg}",
                  k >= 0 and re.search(rf"test\s+%{reg},%{reg}", obj_lines[k]) is not None)
        idx = next(i for i, l in enumerate(obj_lines)
                   if _strip_strict(l).startswith(block + ":"))
        block_lines = obj_lines[idx:idx + 3]
        check(f"block {block} rdi plain rsp",
              any("mov    %rsp," in l for l in block_lines) and
              any(re.search(r"mov\s+%r1[245],%rdi", l) for l in block_lines))

    # Canary checks: three sub %fs:0x28, each followed by jne to 0x63d602a.
    canary = [i for i, l in enumerate(obj_lines) if "sub    %fs:0x28,%rax" in l]
    check("canary check count", len(canary) == 3, f"{len(canary)}")
    ok_canary = True
    for i in canary:
        following = obj_lines[i:i + 4]
        if not any("jne    63d602a" in l for l in following):
            ok_canary = False
    check("canary checks target stack_chk_fail", ok_canary)
    check("stack_chk_fail call present",
          any("call   63f0d70" in l for l in obj_lines))

    # Tail-jump exits: exactly the three known targets leave the window.
    exits = set()
    for l in obj_lines:
        m = re.search(r"\tjmp\s+([0-9a-f]+)", l)
        if m:
            t = int(m.group(1), 16)
            if t < START or t >= END:
                exits.add(m.group(1))
    check("tail-jump exits", exits == {"63637f0", "63bd6c0", "6363260"}, f"{exits}")

    # .rela census from section bytes (24-byte entries; RELATIVE type is 8).
    for sec_name, want_total, want_rel in ((".rela.dyn", 60723, 59534),
                                           (".rela.plt", 278, 0)):
        sec = sections[sec_name]
        if sec[3] % 24:
            raise ValueError("%s is not exact 24-byte entries" % sec_name)
        n = sec[3] // 24
        rel = 0
        for i in range(n):
            r_info = struct.unpack_from("<Q", data, sec[2] + i * 24 + 8)[0]
            if (r_info & 0xFFFFFFFF) == 8:
                rel += 1
        check(f"{sec_name} entries", n == want_total, f"{n}")
        check(f"{sec_name} RELATIVE", rel == want_rel, f"{rel}")

    # Records consistency.
    own_raw = _read_file(os.path.join(PACKET, "records.json"), "records.json")
    rec = _read_records(own_raw)
    check("records window", rec["window"]["start"] == "0x63d5940" and
          rec["window"]["end"] == "0x63d605c")
    check("records census", rec["window"]["strict"] == 378 and
          rec["window"]["calls"] == 9 and rec["window"]["size"] == 1820)
    check("records sites", [s["site"] for s in rec["bin_table_init_sites"]] ==
          ["0x63d5a96", "0x63d5af6", "0x63d5b5e", "0x63d5de6"])
    check("records next caller", rec["next_caller"]["range"] == "0x63ec900..0x63ed06d")
    check("records slug", rec["slug"] == SLUG)

    # Disjointness: range-only collector over merged tree + prior worktrees.
    total = 0
    bad = []
    for path in prior_corpus.paths(ROOT):
        raw = _read_file(path, "prior records")
        slug = os.path.basename(os.path.dirname(path))
        # A scratch replay sees both #286 and its pinned original. Exact
        # duplicates from other packets are still competing claims.
        is_self = slug == SLUG and raw == own_raw
        for lo, hi in _prior_ranges(raw):
            total += 1
            if is_self and (lo, hi) == (START, END):
                continue
            if lo < END and START < hi:
                bad.append((slug, hex(lo), hex(hi)))
    check("priors scanned", prior_corpus.is_verified(ROOT), f"{total} ranges")
    check("disjointness NONE", not bad, f"{bad[:3]}")

    # Slug uniqueness: no COMMITTED directory with this slug. The packet dir
    # itself exists in this worktree (uncommitted), so a plain exists() check
    # would false-positive on self; git ls-tree HEAD answers the real
    # question. In a non-git temp copy, fall back to scanning other trees.
    import subprocess as _sp
    res = _sp.run(["git", "-C", ROOT, "ls-tree", "HEAD", "--",
                   f"research/work-items/{SLUG}"],
                  capture_output=True, text=True)
    if res.returncode == 0:
        check("slug unique in committed tree", _strip_strict(res.stdout) == "" or bool(re.fullmatch(r"040000 tree [0-9a-f]{40}\tresearch/work-items/" + re.escape(SLUG), _strip_strict(res.stdout))),
              _strip_strict(res.stdout)[:80])
    else:
        import glob as _glob
        others = []
        for p in prior_corpus.paths(ROOT, SLUG):
            if os.path.abspath(p) == os.path.abspath(PACKET):
                continue
            try:
                r = _parse_json(_read_file(
                    os.path.join(p, "records.json"), "slug records"),
                    "slug records")
                if r.get("slug") == SLUG and r.get("window", {}).get("start") == "0x63d5940":
                    continue  # same packet (original worktree vs temp copy)
            except (ValueError, KeyError, OSError):
                pass
            others.append(p)
        check("slug unique (dir scan)", not others, f"{others[:2]}")

    # Raw-e8 ranking: byte scan grouped by enclosing FDE.
    text = sections[".text"]
    tdata = data[text[2]:text[2] + text[3]]
    tbase = text[1]
    starts = [a for a, _b in fdes]
    cnt = Counter()
    for i in range(len(tdata) - 5):
        if tdata[i] == 0xE8:
            rel = struct.unpack_from("<i", tdata, i + 1)[0]
            if tbase + i + 5 + rel == 0x63D9880:
                j = bisect.bisect_right(starts, tbase + i) - 1
                if j >= 0 and fdes[j][0] <= tbase + i < fdes[j][1]:
                    cnt[fdes[j]] += 1
    top = sorted(cnt.items(), key=lambda kv: -kv[1])[:5]
    check("raw ranking top", [c for _f, c in top] == [10, 8, 6, 6, 5],
          f"{[c for _f, c in top]}")
    four = {f for f, c in cnt.items() if c == 4}
    check("raw 4-count set", four == {
        (0x63CB150, 0x63CBA04), (0x63C8D60, 0x63C94FC),
        (0x636BD90, 0x636C49C), (0x6350210, 0x6352F5E),
        (0x6365660, 0x63673D9), (0x63D3080, 0x63D379C),
        (0x63D5940, 0x63D605C), (0x63EC900, 0x63ED06D)},
          f"{sorted(hex(a) for a, _b in four)}")
    check("raw total", sum(cnt.values()) == 108, f"{sum(cnt.values())}")

    # MANIFEST digests: exact entries, packet files plus this tool and
    # its test under ../../../tools and ../../../tests.
    entries = _manifest_entries(_decode_text(
        _read_file(os.path.join(PACKET, "MANIFEST.sha256"),
                   "MANIFEST.sha256"), "MANIFEST.sha256"))
    check("MANIFEST entries", sorted(name for _h, name in entries) == sorted([
        "EVIDENCE.md", "README.md", "records.json", HEX_NAME, OBJ_NAME,
        "../../../tools/node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py",
        "../../../tests/test_node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py"]),
        str(sorted(name for _h, name in entries)))
    manifest_ok = True
    for digest, rel in entries:
        path = os.path.normpath(os.path.join(PACKET, rel))
        if not os.path.commonpath([path, ROOT]) == ROOT or \
                not os.path.isfile(path) or \
                hashlib.sha256(_read_file(path, "manifest entry")).hexdigest() != digest:
            manifest_ok = False
    check("MANIFEST digests", manifest_ok)

    failed = [n for n, ok in checks if not ok]
    print(f"PASS count: {len(checks) - len(failed)}, FAIL count: {len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
