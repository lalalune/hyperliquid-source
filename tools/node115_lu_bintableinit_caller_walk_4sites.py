#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk.

Byte reads only; never executes the target binary. Exit 0 iff every check
passes; any failure prints FAIL and exits 1. Usage:
  python3 tools/node115_lu_bintableinit_caller_walk_4sites.py [--root <repo-root>]
"""
import bisect
import hashlib
import json


def _exact_json_read_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('json read requires unique object keys')
        obj[key] = value
    return obj


def _exact_json_read_constant(name):
    raise ValueError('json read refuses non-finite constant %s' % name)


def _exact_json_read_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError('json read refuses non-finite numbers')
    return value


def _exact_json_read_check(value):
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('json read requires UTF-8 text') from None
    elif type(value) is dict:
        for key, item in value.items():
            _exact_json_read_check(key)
            _exact_json_read_check(item)
    elif type(value) is list:
        for item in value:
            _exact_json_read_check(item)
    return value


def _exact_json_read_text(text):
    if type(text) is bytes:
        text = text.decode('utf-8')
    if type(text) is not str:
        raise ValueError('json read requires exact str/bytes text')
    return text


def _exact_json_loads(text):
    return _exact_json_read_check(json.loads(
        _exact_json_read_text(text),
        object_pairs_hook=_exact_json_read_object,
        parse_constant=_exact_json_read_constant,
        parse_float=_exact_json_read_float))


def _exact_json_load(handle):
    return _exact_json_loads(handle.read())

import os
import re
import struct
import sys

SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk"
EXPECTED_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105896032
START, END = 0x63CB150, 0x63CBA04
BTI, MISS = 0x63D9880, 0x63D9700
STRICT_EXPECTED = 469
CALLS_EXPECTED = 23
BTI_SITES = [
    {"site": 0x63CB548, "block": 0x63CB540, "je": 0x63CB3A9},
    {"site": 0x63CB5AD, "block": 0x63CB5A0, "je": 0x63CB350},
    {"site": 0x63CB610, "block": 0x63CB608, "je": 0x63CB2EF},
    {"site": 0x63CB79F, "block": 0x63CB797, "je": 0x63CB490},
]
MISS_SITES = [0x63CB82F, 0x63CB8CA, 0x63CB95A, 0x63CB9FA]
CANARY_STORE = 0x63CB17C
STACK_CHK_SITE = 0x63CB839
STACK_CHK_TARGET = 0x63F0D70
RELA_DYN_TOTAL = 60723
RELA_DYN_RELATIVE = 59534
RANKING = [
    (0x63CBA10, 0x63CCD22, 10),
    (0x63C9C80, 0x63CB146, 8),
    (0x63CE8C0, 0x63CF8BC, 6),
    (0x63D4BBE, 0x63D5428, 6),
    (0x63BD8C0, 0x63BE4CE, 5),
    (START, END, 4),
]
SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde")
MANIFEST_ENTRIES = 8

PASS = 0
FAIL = 0


# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below. Identity is exact (type
# identity, never equality/membership aliasing): a bool is not a count
# or a verdict, a float is not a recorded byte count, a reversed range
# is not a range, a substring is not a call target, and malformed
# input raises ValueError (or lands in an explicit skipped list that
# main prints and counts) instead of being silently dropped, aliased,
# or dying with a bare IndexError/KeyError deep inside a check.
# Spellings the packet actually uses are preserved: bytearray image
# data, exhibits/windows as a list or dict of records, prior range
# bounds as exact ints or canonical hex strings, objdump continuation
# byte lines and headers, and MANIFEST entries naming the packet's
# own tool/tests by relative path.

_U64 = (1 << 64) - 1
_ADDR_RE = re.compile(r"0x[0-9a-f]+\Z")
_BARE_HEX_RE = re.compile(r"[0-9a-f]+\Z")
_RANGE_RE = re.compile(r"(0x[0-9a-f]+)\.\.(0x[0-9a-f]+)\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*)(?: +(\S(?:.*\S)?))?\Z")
_CONT_RE = re.compile(r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) \Z")
_LABEL_RE = re.compile(r"([0-9a-f]+) <.+>:\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_TARGET_RE = re.compile(r"([0-9a-f]+)(?: <.+>)?\Z")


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


def _range_pair(lo, hi, what="range"):
    _va(lo, what + " start")
    _int(hi, what + " end", 2, _U64 + 1)
    if hi <= lo:
        raise ValueError("%s must be non-empty and forward: %r..%r"
                         % (what, lo, hi))
    return (lo, hi)


def _read_file(path, what):
    path = _path(path, what)
    if not os.path.isfile(path):
        raise ValueError("%s is not an exact regular file: %r" % (what, path))
    with open(path, "rb") as fh:
        return fh.read()


def _json_value(value, what, seen, depth):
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
            _json_value(item, what, seen, depth + 1)
    elif type(value) is list:
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for item in value:
            _json_value(item, what, seen, depth + 1)
    elif type(value) is str:
        _text(value, what + " string")
    elif type(value) is int:
        if not -(1 << 63) <= value <= _U64:
            raise ValueError("%s int out of range: %r" % (what, value))
    elif type(value) is not bool and value is not None:
        # This packet's records carry only dict/list/str/int/bool/null;
        # a float spelling must not alias a recorded count.
        raise ValueError("%s must carry exact dict/list/str/int/bool/null "
                         "values, not %s" % (what, type(value).__name__))
    return value


def _parse_json(raw, what):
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
        value = _exact_json_read_check(json.loads(_exact_json_read_text(text), object_pairs_hook=pairs, parse_constant=constant, parse_float=_exact_json_read_float))
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("%s is not exact JSON" % what) from exc
    return _json_value(value, what, frozenset(), 0)


def _read_records(raw):
    rec = _parse_json(raw, "records.json")
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    return rec


def _manifest_entries(text, packet_dir, root):
    _text(text, "MANIFEST.sha256")
    _path(packet_dir, "packet dir")
    _path(root, "repo root")
    if not text.endswith("\n") or "\r" in text or text.endswith("\n\n"):
        raise ValueError("MANIFEST.sha256 must end with one newline")
    entries, seen = [], set()
    for line in text[:-1].split("\n"):
        digest, sep, name = line.partition("  ")
        parts = name.split("/")
        if (not sep or not _DIGEST_RE.match(digest) or not name
                or name.startswith(("/", "*")) or "\\" in name
                or any(part in ("", ".") for part in parts)
                or parts[-1] in ("..", "MANIFEST.sha256")
                or name in seen or any(c.isspace() for c in name)):
            raise ValueError("malformed MANIFEST.sha256 line: %r" % line)
        # Relative paths may climb to the packet's own tool/tests, but
        # the resolved entry must stay inside the repository root.
        resolved = os.path.normpath(os.path.join(packet_dir, name))
        if os.path.commonpath([resolved, root]) != root:
            raise ValueError("MANIFEST entry escapes the root: %r" % name)
        seen.add(name)
        entries.append((digest, name))
    if not entries:
        raise ValueError("MANIFEST.sha256 is empty")
    return entries


def _validate_tables():
    _label(SLUG, "slug")
    if not _DIGEST_RE.match(EXPECTED_SHA):
        raise ValueError("binary digest constant is not exact")
    _range_pair(START, END, "window")
    _va(BTI, "bin_table_init target")
    _va(MISS, "lu-miss target")
    for value, what in ((EXPECTED_SIZE, "binary size"),
                        (STRICT_EXPECTED, "strict count"),
                        (CALLS_EXPECTED, "call count"),
                        (RELA_DYN_TOTAL, "rela.dyn total"),
                        (RELA_DYN_RELATIVE, "rela.dyn RELATIVE"),
                        (MANIFEST_ENTRIES, "manifest entry count")):
        _int(value, what, 1, _U64)
    if type(BTI_SITES) is not list or len(BTI_SITES) != 4:
        raise ValueError("site table is not exact")
    seen = set()
    for row in BTI_SITES:
        if type(row) is not dict or set(row) != {"site", "block", "je"}:
            raise ValueError("site table row is not exact: %r" % (row,))
        for key in ("site", "block", "je"):
            _va(row[key], "site table " + key)
            if not START <= row[key] < END:
                raise ValueError("site table address outside window")
        if row["site"] in seen:
            raise ValueError("duplicate site table row")
        seen.add(row["site"])
    if type(MISS_SITES) is not list or len(MISS_SITES) != 4 \
            or len(set(MISS_SITES)) != 4 or any(
                type(a) is not int or not START <= a < END
                for a in MISS_SITES):
        raise ValueError("lu-miss site table is not exact")
    if type(RANKING) is not list or any(
            type(r) is not tuple or len(r) != 3 for r in RANKING):
        raise ValueError("ranking table is not exact")
    for lo, hi, count in RANKING:
        _range_pair(lo, hi, "ranking FDE")
        _int(count, "ranking count", 1, 1 << 20)
    if type(SKIP_KEYS) is not tuple \
            or len(set(SKIP_KEYS)) != len(SKIP_KEYS) \
            or any(type(k) is not str or not k for k in SKIP_KEYS):
        raise ValueError("SKIP_KEYS table is not exact")


def check(name, cond, detail=""):
    global PASS, FAIL
    _label(name, "check name")
    if type(cond) is not bool:
        raise ValueError("check %r verdict must be exact bool: %r"
                         % (name, cond))
    if type(detail) is not str:
        raise ValueError("check %r detail must be exact str: %r"
                         % (name, detail))
    if cond:
        PASS += 1
        print("PASS %s %s" % (name, detail))
    else:
        FAIL += 1
        print("FAIL %s %s" % (name, detail))


def parse_addr(line):
    """Exact address of a strict/continuation objdump line, else None
    for a header/label/blank line; malformed lines raise ValueError
    instead of aliasing a leading hex prefix."""
    _text(line, "objdump line")
    if "\n" in line or "\r" in line:
        raise ValueError("objdump line must be one line: %r" % line)
    if line == "" or line.endswith("file format elf64-x86-64") \
            or line == "Disassembly of section .text:" \
            or _LABEL_RE.match(line):
        return None
    m = _INSN_RE.match(line) or _CONT_RE.match(line)
    if not m:
        raise ValueError("not a strict objdump line: %r" % line)
    addr_text = m.group(1)
    if len(addr_text) > 1 and addr_text.startswith("0"):
        raise ValueError("instruction address is not canonical: %r" % line)
    return _va(int(addr_text, 16), "instruction address")


def _leb(data, off, signed):
    data = _data(data, "LEB128 data")
    _int(off, "LEB128 offset", 0, len(data))
    result, shift, start = 0, 0, off
    while True:
        if off >= len(data):
            raise ValueError("truncated LEB128 at %d" % start)
        byte = data[off]
        off += 1
        if shift == 63 and (byte not in (0x00, 0x7F) if signed else byte & 0x7E):
            raise ValueError("LEB128 overflows 64 bits at %d" % start)
        result |= (byte & 0x7F) << shift
        shift += 7
        if shift > 70:
            raise ValueError("LEB128 overlong at %d" % start)
        if not byte & 0x80:
            break
    if signed and byte & 0x40:
        result -= 1 << shift
    # Minimal encoding: re-encoding must reproduce the exact bytes.
    value, encoded = result, bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if signed:
            done = (value == 0 and not byte & 0x40) or \
                   (value == -1 and byte & 0x40)
        else:
            done = value == 0
        encoded.append(byte if done else byte | 0x80)
        if done:
            break
    if bytes(encoded) != data[start:off]:
        raise ValueError("non-minimal LEB128 at %d" % start)
    if signed:
        _int(result, "sleb128 value", -(1 << 63), (1 << 63) - 1)
    else:
        _int(result, "uleb128 value", 0, _U64)
    return result, off


def uleb(buf, off):
    return _leb(buf, off, False)


def sleb(buf, off):
    return _leb(buf, off, True)


def _elf_span(data, offset, size, what):
    if offset > len(data) or size > len(data) - offset:
        raise ValueError("%s span is outside the image" % what)


def _elf_sections(data):
    data = _data(data, "ELF image")
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("ELF image has no ELF header")
    # Exact ELF identity: 64-bit, little-endian, current version,
    # x86-64, 64-byte header -- another machine/class must not alias
    # the pinned section coordinates.
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError("ELF image is not 64-bit little-endian v1")
    e_machine, e_version = struct.unpack_from("<HI", data, 0x12)
    e_ehsize = struct.unpack_from("<H", data, 0x34)[0]
    if e_machine != 0x3E or e_version != 1 or e_ehsize != 64:
        raise ValueError("ELF machine/version/header size is not exact")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if e_shentsize != 64 or e_shoff == 0 or e_shoff % 8:
        raise ValueError("ELF section header table is not exact")
    _elf_span(data, e_shoff, 64, "ELF section header table")

    def header(index):
        off = e_shoff + index * 64
        _elf_span(data, off, 64, "ELF section header %d" % index)
        return struct.unpack_from("<IIQQQQIIQQ", data, off)

    first = header(0)
    if e_shnum == 0:
        e_shnum = first[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = first[6]
    _int(e_shnum, "section count", 1, 1 << 20)
    _int(e_shstrndx, "section-name table index", 1, e_shnum - 1)
    _elf_span(data, e_shoff, e_shnum * 64, "ELF section header table")
    raw = [header(i) for i in range(e_shnum)]
    if any(raw[0]):
        raise ValueError("ELF null section is not exact")
    strtab = raw[e_shstrndx]
    if strtab[1] != 3:
        raise ValueError("section-name table is not a string table")
    _elf_span(data, strtab[4], strtab[5], "section-name table")
    str_off, str_size = strtab[4], strtab[5]
    if str_size == 0 or data[str_off] != 0 \
            or data[str_off + str_size - 1] != 0:
        raise ValueError("section-name table is not NUL framed")
    secs = {}
    for index, (nm, typ, flags, addr, offset, size, _link, _info,
                _align, entsize) in enumerate(raw):
        _int(nm, "section name offset", 0, str_size - 1)
        end = data.find(b"\x00", str_off + nm, str_off + str_size)
        if end < 0:
            raise ValueError("section name is not NUL-terminated")
        try:
            name = data[str_off + nm:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("section name is not ASCII") from exc
        _text(name, "section name")
        if index == 0:
            if name:
                raise ValueError("ELF null section is not exact")
            continue
        if not name:
            raise ValueError("section %d has an empty name" % index)
        if name in secs:
            raise ValueError("duplicate section name: %r" % name)
        if addr + size > _U64 + 1:
            raise ValueError("section %r span wraps past u64" % name)
        if typ != 8:  # not SHT_NOBITS: file-backed span must be inside
            _elf_span(data, offset, size, "section %r" % name)
        secs[name] = (addr, offset, size, typ, entsize)
    return data, secs


def parse_elf_sections(data):
    _data_bytes, secs = _elf_sections(data)
    return {name: (addr, off, size)
            for name, (addr, off, size, _typ, _ent) in secs.items()}


def parse_eh_fdes(data, eh):
    """Parse .eh_frame FDEs through the validated CIE reader; the CIE
    encoding must be the recorded PC-relative sdata4 (0x1B). Recorded
    CIE field order: version, augmentation string, code alignment,
    data alignment, return register, then augmentation length/data."""
    data = _data(data, "ELF image")
    if type(eh) is not tuple or len(eh) != 3:
        raise ValueError("eh_frame section must be an (addr, offset, size) "
                         "tuple: %r" % (eh,))
    addr, off, size = eh
    _int(off, ".eh_frame offset", 0, _U64)
    _int(size, ".eh_frame size", 0, _U64)
    _va(addr, ".eh_frame address")
    _elf_span(data, off, size, ".eh_frame")
    fdes, cie_enc, seen_starts = [], {}, set()
    p, limit = off, off + size
    length = None
    while p < limit:
        if p + 4 > limit:
            raise ValueError("eh_frame record header is truncated")
        (length,) = struct.unpack_from("<I", data, p)
        if length == 0:
            if any(data[p:limit]):
                raise ValueError("garbage after eh_frame zero terminator")
            break
        if length == 0xFFFFFFFF:
            raise ValueError("64-bit eh_frame length is not supported here")
        rec, rec_end = p, p + 4 + length
        if length < 4 or rec_end > limit:
            raise ValueError("eh_frame record escapes the section")
        cie_id = struct.unpack_from("<I", data, p + 4)[0]
        if cie_id == 0:
            q = p + 8
            if q >= rec_end or data[q] != 1:
                raise ValueError("CIE version is not exact")
            q += 1
            z = data.find(b"\x00", q, rec_end)
            if z < 0:
                raise ValueError("CIE augmentation is not NUL-terminated")
            try:
                aug = data[q:z].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CIE augmentation is not ASCII") from exc
            q = z + 1
            _ca, q = uleb(data, q)
            _da, q = sleb(data, q)
            _rar, q = uleb(data, q)
            enc = None
            if aug.startswith("z"):
                aug_len, q = uleb(data, q)
                aug_end = q + aug_len
                if aug_end > rec_end:
                    raise ValueError("CIE augmentation data escapes the CIE")
                for ch in aug[1:]:
                    if ch == "R":
                        if q >= aug_end:
                            raise ValueError("CIE R encoding is truncated")
                        enc = data[q]
                        q += 1
                    elif ch == "L":
                        q += 1
                    elif ch == "P":
                        if q >= aug_end:
                            raise ValueError("CIE P encoding is truncated")
                        q = _read_encoded(data, q + 1, data[q], aug_end)
                    elif ch in "BGS":
                        q += 1 if ch != "S" else 0
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                    if q > aug_end:
                        raise ValueError("CIE augmentation field is truncated")
                if q != aug_end:
                    raise ValueError("CIE augmentation data does not tile")
            elif aug:
                raise ValueError("CIE augmentation without z: %r" % aug)
            if rec in cie_enc:
                raise ValueError("duplicate CIE record")
            cie_enc[rec] = enc
        else:
            cie_start = (rec + 4) - cie_id
            if cie_start not in cie_enc:
                raise ValueError("FDE references an unknown CIE")
            enc = cie_enc[cie_start]
            if enc != 0x1B:  # pcrel sdata4, the only encoding recorded
                raise ValueError("FDE CIE encoding is not pcrel sdata4: %r"
                                 % (enc,))
            if rec + 16 > rec_end:
                raise ValueError("FDE initial location/range is truncated")
            field_va = addr + (rec + 8 - off)
            init = field_va + struct.unpack_from("<i", data, rec + 8)[0]
            rng = struct.unpack_from("<I", data, rec + 12)[0]
            pair = _range_pair(init, init + rng, "FDE range")
            if pair[0] in seen_starts:
                raise ValueError("duplicate FDE start: %#x" % pair[0])
            seen_starts.add(pair[0])
            fdes.append(pair)
        p = rec_end
    if p != limit and not (p < limit and length == 0):
        raise ValueError("eh_frame records do not tile the section")
    return sorted(fdes)


# DW_EH_PE_* sizes by format nibble: udata2/4/8 and sdata2/4/8. The #115
# CIEs at 0x103d604 and 0x13d7108 record a 4-byte personality as 0x9b.
_ENC_SIZE = {0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}


def _read_encoded(data, off, enc, limit):
    if type(enc) is not int or enc == 0xFF:
        raise ValueError("encoded pointer format is not exact: %r" % (enc,))
    fmt = enc & 0x0F
    if fmt == 0x01:  # DW_EH_PE_uleb128
        _value, end = uleb(data, off)
    elif fmt == 0x09:  # DW_EH_PE_sleb128
        _value, end = sleb(data, off)
    elif fmt == 0x00:  # DW_EH_PE_absptr
        end = off + 8
    elif fmt in _ENC_SIZE:
        end = off + _ENC_SIZE[fmt]
    else:
        raise ValueError("unknown encoded pointer format: %#x" % enc)
    if end > limit or end > len(data):
        raise ValueError("truncated encoded pointer at %d" % off)
    return end


def rela_census(data):
    """Exact SHT_RELA census: .rela.dyn total/RELATIVE and .rela.plt
    total, counting the r_info type half of 24-byte entries."""
    data, secs = _elf_sections(data)
    out = []
    for name in (".rela.dyn", ".rela.plt"):
        if name not in secs:
            raise ValueError("ELF image has no %s section" % name)
        _addr, off, size, typ, entsize = secs[name]
        if typ != 4 or entsize != 24 or size % 24:
            raise ValueError("%s is not exact 24-byte rela entries" % name)
        n, rel = size // 24, 0
        for i in range(n):
            info = struct.unpack_from("<Q", data, off + i * 24 + 8)[0]
            if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
                rel += 1
        out.append((n, rel))
    return out[0][0], out[0][1], out[1][0]


def _recorded_bound(value):
    if type(value) is int:
        return _int(value, "recorded range bound", 0, _U64 + 1)
    if type(value) is str and _ADDR_RE.match(value):
        return int(value, 16)
    if type(value) is str and _BARE_HEX_RE.match(value):
        # The prior collector read bare bounds as hex (int(x, 16));
        # preserve that spelling, without sign/space/underscore alias.
        return int(value, 16)
    raise ValueError("recorded range bound is not exact: %r" % (value,))


def _recorded_range(value):
    if type(value) is str:
        m = _RANGE_RE.match(value)
        if not m:
            raise ValueError("recorded range is not exact: %r" % (value,))
        return _range_pair(int(m.group(1), 16), int(m.group(2), 16),
                           "recorded range")
    if type(value) is list and len(value) == 2:
        return _range_pair(_recorded_bound(value[0]),
                           _recorded_bound(value[1]), "recorded range")
    raise ValueError("range must be exact text or a two-end list: %r"
                     % (value,))


def collect_ranges(obj, out, skip_keys, skipped=None):
    """Collect exhibit/window ranges. Malformed records land in the
    explicit ``skipped`` sink when one is given (counted and reported
    by the caller), and raise ValueError otherwise -- never silently
    dropped."""
    if type(out) is not list:
        raise ValueError("collect_ranges out sink must be an exact list")
    if type(skip_keys) not in (set, frozenset, tuple, list) or any(
            type(k) is not str for k in skip_keys):
        raise ValueError("collect_ranges skip_keys must be exact strings")
    if skipped is not None and type(skipped) is not list:
        raise ValueError("collect_ranges skipped sink must be an exact list")
    sink = [] if skipped is None else skipped
    _collect_ranges(obj, out, frozenset(skip_keys), sink, 0)
    if skipped is None and sink:
        raise ValueError("malformed range records: %r" % (sink[:3],))


def _collect_ranges(obj, out, skip_keys, skipped, depth):
    if depth > 100:
        raise ValueError("record is nested too deeply")
    if type(obj) is dict:
        for k, v in obj.items():
            if type(k) is not str:
                skipped.append((repr(k), "not-a-string-key"))
                continue
            if k in skip_keys or k == "fde":
                continue
            if k in ("exhibits", "windows"):
                if type(v) is list:
                    items = v
                elif type(v) is dict:
                    items = list(v.values())
                else:
                    skipped.append((k, "not-a-list"))
                    continue
                for e in items:
                    try:
                        if type(e) is dict:
                            if "range" in e:
                                out.append(_recorded_range(e["range"]))
                            elif "start" in e and "end" in e:
                                out.append(_recorded_range(
                                    [e["start"], e["end"]]))
                            else:
                                skipped.append((k, "no-range"))
                        else:
                            skipped.append((k, "not-a-record"))
                    except ValueError:
                        skipped.append((k, "bad-range"))
            else:
                _collect_ranges(v, out, skip_keys, skipped, depth + 1)
    elif type(obj) is list:
        for item in obj:
            _collect_ranges(item, out, skip_keys, skipped, depth + 1)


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
    nbytes = len(byte_text.split(" "))
    if nbytes > 15:
        raise ValueError("instruction byte column overlong: %r" % line)
    return addr, nbytes, mnemonic, operands or ""


def strict_lines(text):
    """Parse objdump text into exact (addr, mnemonic, operands) tuples
    plus the end address. Headers/label are validated, continuation
    byte lines tile onto the previous instruction, and instruction
    addresses tile forward with no gaps, duplicates, or reordering."""
    _text(text, "objdump text")
    if "\r" in text:
        raise ValueError("objdump text must not carry CR")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    out, expect, label_addr = [], None, None
    for line in lines:
        if line == "" or line.endswith("file format elf64-x86-64") \
                or line == "Disassembly of section .text:":
            continue
        m = _LABEL_RE.match(line)
        if m:
            if label_addr is not None or out:
                raise ValueError("objdump label out of place: %r" % line)
            label_addr = int(m.group(1), 16)
            continue
        m = _CONT_RE.match(line)
        if m and not _INSN_RE.match(line):
            addr = int(m.group(1), 16)
            if expect is None or addr != expect:
                raise ValueError("continuation bytes do not tile: %r" % line)
            expect = addr + len(m.group(2).split(" "))
            continue
        addr, nbytes, mnemonic, operands = _insn_line(line)
        if expect is not None and addr != expect:
            raise ValueError("instructions do not tile at %#x" % addr)
        if label_addr is not None and not out and addr != label_addr:
            raise ValueError("first instruction is not the label address")
        out.append((addr, mnemonic, operands))
        expect = addr + nbytes
    if not out:
        raise ValueError("objdump text carries no instructions")
    return out, expect


def _direct_target(operands, what):
    _text(operands, what + " operands")
    m = _TARGET_RE.match(operands)
    if not m:
        raise ValueError("%s target is not direct and exact: %r"
                         % (what, operands))
    return _va(int(m.group(1), 16), what + " target")


def _exact_int_field(rec, path, want):
    node = rec
    for key in path:
        if type(node) is not dict or key not in node:
            raise ValueError("records missing field %s" % ".".join(path))
        node = node[key]
    if type(node) is not int or node != want:
        raise ValueError("records %s is not exact %r: %r"
                         % (".".join(path), want, node))
    return node


def _exact_text_field(rec, path, want):
    node = rec
    for key in path:
        if type(node) is not dict or key not in node:
            raise ValueError("records missing field %s" % ".".join(path))
        node = node[key]
    if type(node) is not str or node != want:
        raise ValueError("records %s is not exact %r: %r"
                         % (".".join(path), want, node))
    return node


def main(argv=None):
    global PASS, FAIL
    if argv is None:
        argv = sys.argv[1:]
    if type(argv) not in (list, tuple) or any(type(a) is not str
                                              for a in argv) \
            or not (len(argv) == 0
                    or (len(argv) == 2 and argv[0] == "--root"
                        and argv[1])):
        print("usage: node115_lu_bintableinit_caller_walk_4sites.py "
              "[--root <repo-root>]", file=sys.stderr)
        return 2
    _validate_tables()
    PASS, FAIL = 0, 0
    root = os.path.abspath(_path(
        argv[1] if argv else os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))), "repo root"))
    packet = os.path.join(root, "research", "work-items", SLUG)
    binary = os.path.join(root, "artifacts", "node", "115", "hl-node")

    data = _read_file(binary, "target binary")
    check("binary size", len(data) == EXPECTED_SIZE, "got %d" % len(data))
    check("binary sha256",
          hashlib.sha256(data).hexdigest() == EXPECTED_SHA)

    sections = parse_elf_sections(data)
    for name in (".text", ".eh_frame", ".rela.dyn", ".rela.plt"):
        if name not in sections:
            raise ValueError("ELF image has no %s section" % name)
    text_addr, text_off, text_size = sections[".text"]
    # The recorded va-0x1000 file mapping must be the .text identity,
    # not an assumed constant.
    check("text section mapping",
          text_addr - text_off == 0x1000
          and text_addr <= START and END <= text_addr + text_size,
          "got %#x/%#x/%#x" % (text_addr, text_off, text_size))

    def toff(va):
        _va(va, "window address")
        if not text_addr <= va < text_addr + text_size:
            raise ValueError("address outside .text: %#x" % va)
        return va - text_addr + text_off

    # --- .eh_frame bounds (read from the ELF, not objdump text) ---
    fdes = parse_eh_fdes(data, sections[".eh_frame"])
    check("fde bounds present", (START, END) in fdes)
    check("prev fde", (0x63C9C80, 0x63CB146) in fdes)
    check("next fde", (0x63CBA10, 0x63CCD22) in fdes)
    check("fde byte count", END - START == 2228, "got %d" % (END - START))
    check("gap before 10 x 0xcc",
          data[toff(0x63CB146):toff(START)] == b"\xcc" * 10)
    check("padding after 12 x 0xcc",
          data[toff(END):toff(0x63CBA10)] == b"\xcc" * 12)

    # --- exhibits ---
    raw = _read_file(os.path.join(
        packet, "bintableinit_caller_walk_4sites.hex"), "hex exhibit")
    check("hex exhibit bytes", raw == data[toff(START):toff(START) + 2228])
    check("hex exhibit length", len(raw) == 2228)
    txt = _decode_text(_read_file(os.path.join(
        packet, "bintableinit_caller_walk_4sites.objdump.txt"),
        "objdump exhibit"), "objdump exhibit")
    strict, strict_end = strict_lines(txt)
    check("strict recount", len(strict) == STRICT_EXPECTED,
          "got %d" % len(strict))
    check("strict tiling", strict[0][0] == START and strict_end == END,
          "got %#x..%#x" % (strict[0][0], strict_end))
    calls = [(addr, _direct_target(ops, "call"))
             for addr, mnem, ops in strict if mnem == "call"]
    check("call census", len(calls) == CALLS_EXPECTED,
          "got %d" % len(calls))
    bti = [a for a, t in calls if t == BTI]
    miss = [a for a, t in calls if t == MISS]
    check("bin_table_init sites",
          bti == [row["site"] for row in BTI_SITES],
          "got %s" % [hex(a) for a in bti])
    check("lu-miss sites", miss == MISS_SITES,
          "got %s" % [hex(a) for a in miss])
    rets = [addr for addr, mnem, _ops in strict if mnem == "ret"]
    check("ret count 0 (canary-checked tail-jumps)", len(rets) == 0)
    # Branch shape: each site block is the target of exactly one je
    # from the recorded address, whose previous instruction is exactly
    # test %rbp,%rbp.
    by_addr = {addr: i for i, (addr, _m, _o) in enumerate(strict)}
    ok_branch = True
    for row in BTI_SITES:
        hits = [addr for addr, mnem, ops in strict
                if mnem == "je"
                and _direct_target(ops, "je") == row["block"]]
        if hits != [row["je"]]:
            ok_branch = False
            break
        prev = strict[by_addr[hits[0]] - 1]
        if prev[1] != "test" or prev[2] != "%rbp,%rbp":
            ok_branch = False
            break
    check("rbp==0 branch shape at all 4 sites", ok_branch)
    check("canary slot read",
          (CANARY_STORE, "mov", "%rax,0x198(%rsp)") in strict)
    check("stack_chk_fail call",
          (STACK_CHK_SITE, STACK_CHK_TARGET) in calls)
    check("no bsr (no size-class block)",
          all(mnem != "bsr" for _a, mnem, _o in strict))

    # --- records consistency (exact types, no alias spellings) ---
    rec = _read_records(_read_file(
        os.path.join(packet, "records.json"), "records.json"))
    _exact_text_field(rec, ("packet",), SLUG)
    _exact_int_field(rec, ("fde", "bytes"), 2228)
    _exact_int_field(rec, ("fde", "strict"), STRICT_EXPECTED)
    _exact_int_field(rec, ("fde", "calls"), CALLS_EXPECTED)
    _exact_int_field(rec, ("fde", "rets"), 0)
    for key, want in (("bin_table_init_sites",
                       ["0x63cb548", "0x63cb5ad", "0x63cb610",
                        "0x63cb79f"]),
                      ("lu_miss_sites",
                       ["0x63cb82f", "0x63cb8ca", "0x63cb95a",
                        "0x63cb9fa"])):
        rows = rec.get(key)
        if type(rows) is not list or any(type(r) is not dict
                                         for r in rows):
            raise ValueError("records %s is not an exact list" % key)
        sites = [r.get("site") for r in rows]
        if any(type(s) is not str for s in sites) or sites != want:
            raise ValueError("records %s sites are not exact: %r"
                             % (key, sites))
        check("records %s sites" % key, True)
    _exact_int_field(rec, ("prior_pointer_verified", "verified_bytes"),
                     2228)
    _exact_int_field(rec, ("prior_pointer_verified", "verified_sites"), 4)
    check("records prior pointer verified", True)
    _exact_text_field(rec, ("next_caller", "fde"), "0x63c8d60..0x63c94fc")
    _exact_int_field(rec, ("next_caller", "bytes"), 1948)
    check("records next caller", True)
    check("records packet slug", True)
    check("records fde bytes/strict/calls/rets", True)

    # --- .rela.dyn census (from the ELF; .rela.plt excluded) ---
    rel_total, rel_relative, _rel_plt = rela_census(data)
    check("rela.dyn total", rel_total == RELA_DYN_TOTAL,
          "got %d" % rel_total)
    check("rela.dyn RELATIVE", rel_relative == RELA_DYN_RELATIVE,
          "got %d" % rel_relative)

    # --- disjointness (range-only collector; malformed priors are
    # counted and printed, never silently swallowed) ---
    import glob
    priors, skipped = [], []
    work_items = os.path.join(root, "research", "work-items")
    for path in sorted(glob.glob(os.path.join(work_items, "*",
                                              "records.json"))):
        if os.path.dirname(path) == packet:
            continue  # own packet: must not count as a prior overlap
        try:
            collect_ranges(
                _read_records(_read_file(path, "prior records.json")),
                priors, SKIP_KEYS, skipped)
        except ValueError:
            skipped.append((os.path.basename(os.path.dirname(path)),
                            "unreadable-records"))
    own, own_skipped = [], []
    collect_ranges(rec, own, SKIP_KEYS, own_skipped)
    check("own records skipped", len(own_skipped) == 0,
          "got %r" % (own_skipped[:3],))
    print("prior ranges scanned: %d, skipped prior records: %d %r"
          % (len(priors), len(skipped), skipped[:3]))
    overlap = [p for p in priors if START < p[1] and p[0] < END]
    check("disjointness", not overlap, "overlaps: %r" % (overlap[:3],))

    # --- slug collision ---
    others = [p for p in glob.glob(os.path.join(work_items, SLUG))
              if p != packet]
    check("slug no collision", others == [], "others: %r" % (others,))

    # --- raw-e8 census grouped by enclosing FDE ---
    text = data[text_off:text_off + text_size]
    starts = [s for s, _e in fdes]
    counts = {}
    i = 0
    while True:
        i = text.find(b"\xe8", i)
        if i < 0:
            break
        if i + 5 <= len(text):
            rel = int.from_bytes(text[i + 1:i + 5], "little", signed=True)
            tgt = text_addr + i + 5 + rel
            if tgt == BTI:
                va = text_addr + i
                j = bisect.bisect_right(starts, va) - 1
                if j >= 0 and fdes[j][0] <= va < fdes[j][1]:
                    counts[fdes[j]] = counts.get(fdes[j], 0) + 1
        i += 1
    check("raw-e8 this fde", counts.get((START, END)) == 4,
          "got %r" % (counts.get((START, END)),))
    top = sorted(counts.values(), reverse=True)
    check("raw-e8 ranking head", top[:6] == [10, 8, 6, 6, 5, 4],
          "got %r" % (top[:8],))
    for lo, hi, want in RANKING[:-1]:
        check("raw-e8 %#x" % lo, counts.get((lo, hi)) == want,
              "got %r" % (counts.get((lo, hi)),))

    # --- MANIFEST digests ---
    man_text = _decode_text(_read_file(
        os.path.join(packet, "MANIFEST.sha256"), "MANIFEST.sha256"),
        "MANIFEST.sha256")
    entries = _manifest_entries(man_text, packet, root)
    ok_man = True
    for digest, name in entries:
        full = os.path.normpath(os.path.join(packet, name))
        if hashlib.sha256(_read_file(full, "manifest entry")).hexdigest() \
                != digest:
            ok_man = False
            break
    check("MANIFEST digests", ok_man and len(entries) == MANIFEST_ENTRIES,
          "%d entries" % len(entries))

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
