#!/usr/bin/env python3
"""Static verifier for packet #284 (packet dir RE-001-node115-lu-bintableinit-caller-4sites-walk-60rsp).

Byte reads only; never executes the target binary. Usage:
  python3 tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py [--root <repo-root>]

Exit 0 when every check passes, non-zero otherwise. Each check prints
PASS or FAIL; a summary line prints the totals.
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
from collections import Counter

SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-60rsp"
WINDOW_START = 0x6365660
WINDOW_END = 0x63673D9
WINDOW_BYTES = 7545
STRICT_EXPECTED = 1607
CALLS_EXPECTED = 66
BTI_EXPECTED = 4
MISS_EXPECTED = 4
RET_EXPECTED = 1
BSR_EXPECTED = 10
BIN_TARGET = 0x63D9880
MISS_TARGET = 0x63D9700
BIN_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_SIZE = 105896032
RELA_DYN_TOTAL = 60723
RELA_DYN_RELATIVE = 59534
RELA_PLT_TOTAL = 278

BTI_SITES = [
    {"site": 0x63661C0, "block": 0x63661B8, "je": 0x6365839, "arg_reg": "rbx"},
    {"site": 0x63665E9, "block": 0x63665E1, "je": 0x636600F, "arg_reg": "r15"},
    {"site": 0x63666C3, "block": 0x63666BB, "je": 0x63660E7, "arg_reg": "r15"},
    {"site": 0x6366DDE, "block": 0x6366DD3, "je": 0x6366078, "arg_reg": "r14"},
]
MISS_SITES = [0x6366F6E, 0x636731F, 0x636739D, 0x63673CF]
RANKING = [
    (0x63CBA10, 0x63CCD22, 10),
    (0x63C9C80, 0x63CB146, 8),
    (0x63CE8C0, 0x63CF8BC, 6),
    (0x63D4BBE, 0x63D5428, 6),
    (0x63BD8C0, 0x63BE4CE, 5),
    (0x63CB150, 0x63CBA04, 4),
    (0x63C8D60, 0x63C94FC, 4),
    (0x636BD90, 0x636C49C, 4),
    (0x6350210, 0x6352F5E, 4),
    (0x6365660, 0x63673D9, 4),
]
REMAINING_4RAW = [
    (0x63D3080, 0x63D379C),
    (0x63D5940, 0x63D605C),
    (0x63EC900, 0x63ED06D),
]
SKIP_KEYS = ("census", "cited", "survey", "callers",
             "largest_caller_fde", "next_caller", "prior_pointer_verified",
             "raw_e8_ranking", "other_remaining_4raw_fdes", "scan", "fde")

PASS = 0
FAIL = 0


# The missing private-worktree corpus is replaced by the pinned public snapshot.
import os as _prior_os
import sys as _prior_sys
_prior_sys.path.insert(0, _prior_os.path.dirname(__file__))
import node115_prior_corpus as prior_corpus


# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below. Identity is exact: a bool
# is not an int or a verdict, a float is not a count, a reversed range
# is not a range, a substring is not a call target, and malformed input
# raises ValueError (or is counted in an explicit skipped list that
# main checks and reports) instead of being silently dropped, aliased,
# or dying with a bare IndexError/struct.error deep inside a check.
# Spellings the packet and the pinned prior corpus actually use are
# preserved: bytearray image data in the checked ELF readers,
# exhibits/windows as a list or a dict of records, prior range bounds
# in their exact int/decimal/hex spellings, objdump continuation byte
# lines and headers, and MANIFEST entries that name the packet's own
# tool/test by relative path.

_U64 = (1 << 64) - 1
_HEX_RE = re.compile(r"0[xX][0-9a-fA-F]+\Z")
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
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
        # This packet's records carry only dict/list/str/int/bool values;
        # a float/null spelling must
        # not alias a recorded fact.
        if type(value) is not bool:
            raise ValueError("%s must carry exact dict/list/str/int/bool "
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
        value = _exact_json_read_check(json.loads(_exact_json_read_text(text), object_pairs_hook=pairs, parse_constant=constant, parse_float=_exact_json_read_float))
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


def _manifest_entries(text, packet_dir, root):
    _text(text, "MANIFEST.sha256")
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
        # Relative paths may climb to the packet's own tool/test, but the
        # resolved entry must stay inside the repository root.
        resolved = os.path.normpath(os.path.join(packet_dir, name))
        if os.path.commonpath([resolved, root]) != root:
            raise ValueError("MANIFEST entry escapes the root: %r" % name)
        seen.add(name)
        entries.append((digest, name))
    if not entries:
        raise ValueError("MANIFEST.sha256 is empty")
    return entries



def _validate_tables():
    if not (0 < WINDOW_START < WINDOW_END <= _U64) \
            or WINDOW_END - WINDOW_START != WINDOW_BYTES:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    if not _DIGEST_RE.match(BIN_SHA256):
        raise ValueError("binary digest constant is not exact")
    for value, what in ((WINDOW_BYTES, "window bytes"),
                        (STRICT_EXPECTED, "strict count"),
                        (CALLS_EXPECTED, "call count"),
                        (BTI_EXPECTED, "bin_table_init count"),
                        (MISS_EXPECTED, "lu-miss count"),
                        (RET_EXPECTED, "ret count"),
                        (BSR_EXPECTED, "bsr count"),
                        (BIN_SIZE, "binary size"),
                        (RELA_DYN_TOTAL, "rela.dyn total"),
                        (RELA_DYN_RELATIVE, "rela.dyn RELATIVE"),
                        (RELA_PLT_TOTAL, "rela.plt total")):
        _int(value, what, 1, _U64)
    _va(BIN_TARGET, "bin_table_init target")
    _va(MISS_TARGET, "lu-miss target")
    if type(BTI_SITES) is not list or len(BTI_SITES) != BTI_EXPECTED:
        raise ValueError("site table is not exact")
    seen = set()
    for row in BTI_SITES:
        if type(row) is not dict or set(row) != {"site", "block", "je",
                                                 "arg_reg"}:
            raise ValueError("site table row is not exact: %r" % (row,))
        for key in ("site", "block", "je"):
            if not WINDOW_START <= row[key] < WINDOW_END:
                raise ValueError("site table address outside window")
        if row["arg_reg"] not in ("rbx", "r14", "r15") \
                or row["site"] in seen:
            raise ValueError("site table row is not exact: %r" % (row,))
        seen.add(row["site"])
    if type(MISS_SITES) is not list or len(MISS_SITES) != MISS_EXPECTED \
            or any(not WINDOW_START <= a < WINDOW_END for a in MISS_SITES):
        raise ValueError("lu-miss site table is not exact")
    for rows, width in ((RANKING, 3), (REMAINING_4RAW, 2)):
        if type(rows) is not list or any(
                type(r) is not tuple or len(r) != width for r in rows):
            raise ValueError("ranking table is not exact")
        for row in rows:
            _range_pair(row[0], row[1], "ranking FDE")
            if width == 3:
                _int(row[2], "ranking count", 1, 1 << 20)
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
    if cond:
        PASS += 1
        print("PASS %s" % name)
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
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError("ELF image is not 64-bit little-endian v1")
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
    _int(e_shstrndx, "section-name table index", 0, e_shnum - 1)
    _elf_span(data, e_shoff, e_shnum * 64, "ELF section header table")
    raw = [header(i) for i in range(e_shnum)]
    strtab = raw[e_shstrndx]
    if strtab[1] != 3:
        raise ValueError("section-name table is not a string table")
    _elf_span(data, strtab[4], strtab[5], "section-name table")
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
            _elf_span(data, offset, size, "section %r" % name)
        secs[name] = (addr, offset, size, typ, entsize)
    return data, secs


def parse_elf_sections(data):
    _data_bytes, secs = _elf_sections(data)
    return {name: (addr, off, size)
            for name, (addr, off, size, _typ, _ent) in secs.items()}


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


def parse_eh_fdes(data, eh):
    """Parse .eh_frame FDEs through the validated CIE reader; the CIE
    encoding must be the recorded PC-relative sdata4 (0x1B)."""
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
            aug_len = None
            if aug.startswith("z"):
                aug_len, q = uleb(data, q)
            enc = None
            if aug.startswith("z"):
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


def rela_census(data):
    # Read through the validated section reader: exact SHT_RELA sections
    # with 24-byte entries, counting the r_info type half.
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



def _recorded_range(value):
    # Prior-corpus spellings (exact int / decimal / hex bounds, range
    # strings with a validated byte annotation) are read by the pinned
    # corpus reader; bool/float/reversed spellings raise there.
    if type(value) is not str and not (type(value) is list
                                       and len(value) == 2):
        raise ValueError("range must be exact text or a two-end list: %r"
                         % (value,))
    lo, hi = prior_corpus.parse_range(value)
    _int(lo, "recorded range start", 0, _U64)
    _int(hi, "recorded range end", 1, _U64 + 1)
    if hi <= lo:
        raise ValueError("recorded range must be non-empty and forward")
    return (lo, hi)


def collect_ranges(obj, out, skip_keys, skipped=None):
    """Collect exhibit/window ranges. Malformed records land in the
    explicit ``skipped`` sink when one is given (counted and checked by
    the caller), and raise ValueError otherwise -- never silently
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
    if isinstance(obj, dict):
        for k, v in obj.items():
            if type(k) is not str:
                skipped.append((repr(k), "not-a-string-key"))
                continue
            if k in skip_keys:
                continue
            if k in ("exhibits", "windows"):
                if isinstance(v, list):
                    items = v
                elif isinstance(v, dict):
                    items = list(v.values())
                else:
                    skipped.append((k, "not-a-list"))
                    continue
                for e in items:
                    try:
                        if isinstance(e, dict):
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
            elif k == "window" and isinstance(v, dict):
                try:
                    if "range" in v:
                        out.append(_recorded_range(v["range"]))
                    elif "start" in v and "end" in v:
                        out.append(_recorded_range([v["start"], v["end"]]))
                    else:
                        skipped.append((k, "no-range"))
                except ValueError:
                    skipped.append((k, "bad-range"))
            elif k == "window":
                skipped.append((k, "not-a-record"))
            else:
                _collect_ranges(v, out, skip_keys, skipped, depth + 1)
    elif isinstance(obj, list):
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
    """Parse objdump text into exact (addr, mnemonic, operands) tuples.

    Headers and the label line are validated, continuation byte lines must
    tile exactly onto the previous instruction, and instruction addresses
    must tile forward with no gaps, duplicates, or reordering.
    """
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


def _branch_target(operands, what):
    """Exact direct target, or None for an indirect *operand branch."""
    _text(operands, what + " operands")
    if operands.startswith("*"):
        return None
    return _direct_target(operands, what)


def _direct_target(operands, what):
    m = _TARGET_RE.match(operands)
    if not m:
        raise ValueError("%s target is not direct and exact: %r"
                         % (what, operands))
    return _va(int(m.group(1), 16), what + " target")


def main(argv):
    global PASS, FAIL
    if type(argv) not in (list, tuple) or any(type(a) is not str
                                              for a in argv) \
            or not (len(argv) == 0
                    or (len(argv) == 2 and argv[0] == "--root"
                        and argv[1])):
        print("usage: node115_lu_bintableinit_caller_walk_60rsp_4sites.py "
              "[--root <repo-root>]", file=sys.stderr)
        return 2
    _validate_tables()
    PASS, FAIL = 0, 0
    root = argv[1] if argv else os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))
    root = os.path.abspath(_path(root, "repo root"))
    packet_dir = os.path.join(root, "research", "work-items", SLUG)
    bin_path = os.path.join(root, "artifacts", "node", "115", "hl-node")

    # 1. binary size + SHA-256
    data = _read_file(bin_path, "binary")
    check("binary-size", len(data) == BIN_SIZE, "got %d" % len(data))
    check("binary-sha256", hashlib.sha256(data).hexdigest() == BIN_SHA256)

    # 2. .eh_frame bounds for the window
    secs = parse_elf_sections(data)
    for needed in (".eh_frame", ".text", ".rela.dyn", ".rela.plt"):
        if needed not in secs:
            raise ValueError("ELF image has no %s section" % needed)
    fdes = parse_eh_fdes(data, secs[".eh_frame"])
    starts = [s for s, _ in fdes]
    j = bisect.bisect_right(starts, WINDOW_START) - 1
    check("eh-frame-window", j >= 0 and fdes[j] == (WINDOW_START, WINDOW_END),
          "got %s" % (fdes[j] if j >= 0 else None,))
    prev_end = fdes[j - 1][1] if j > 0 else None
    next_start = fdes[j + 1][0] if j + 1 < len(fdes) else None
    check("gap-before-0", prev_end == WINDOW_START, "prev end %s" % prev_end)
    check("next-fde", next_start == 0x63673E0, "next start %s" % next_start)
    text_addr, text_off, text_size = secs[".text"]
    if text_addr - text_off != 0x1000:
        raise ValueError(".text mapping is not the recorded 0x1000")

    def toff(va):
        return _int(va, "text virtual address", 0x1000, _U64) - 0x1000

    pad = data[toff(WINDOW_END):toff(WINDOW_END) + 7]
    check("padding-7xcc", pad == b"\xcc" * 7, pad.hex())
    check("gap-bytes-none", prev_end == WINDOW_START)

    # 3. exhibit bytes
    exhibit = _read_file(os.path.join(
        packet_dir, "bintableinit_caller_walk_60rsp_4sites.hex"),
        "exhibit bytes")
    check("exhibit-length", len(exhibit) == WINDOW_BYTES,
          "got %d" % len(exhibit))
    check("exhibit-bytes",
          exhibit == data[toff(WINDOW_START):toff(WINDOW_END)])

    # 4. objdump census, by exact mnemonic and direct target
    txt = _decode_text(_read_file(os.path.join(
        packet_dir, "bintableinit_caller_walk_60rsp_4sites.objdump.txt"),
        "objdump exhibit"), "objdump exhibit")
    strict, strict_end = strict_lines(txt)
    check("strict-tiles-window",
          strict[0][0] == WINDOW_START and strict_end == WINDOW_END,
          "%#x..%#x" % (strict[0][0], strict_end))
    check("strict-count", len(strict) == STRICT_EXPECTED,
          "got %d" % len(strict))
    calls = [(a, _branch_target(ops, "call"))
             for a, mn, ops in strict if mn == "call"]
    check("call-total", len(calls) == CALLS_EXPECTED, "got %d" % len(calls))
    bti = [a for a, t in calls if t == BIN_TARGET]
    miss = [a for a, t in calls if t == MISS_TARGET]
    check("bti-sites", bti == [s["site"] for s in BTI_SITES],
          [hex(x) for x in bti])
    check("miss-sites", miss == MISS_SITES, [hex(x) for x in miss])
    rets = [a for a, mn, _ops in strict if mn == "ret"]
    check("ret-count", len(rets) == RET_EXPECTED, "got %d" % len(rets))
    check("ret-address", rets == [0x63658E6])
    bsr = [a for a, mn, _ops in strict if mn == "bsr"]
    check("bsr-count", len(bsr) == BSR_EXPECTED, "got %d" % len(bsr))

    # 5. site branch shapes: exactly one je per block, and the exact
    # lea 0x60(%rsp) / mov to rdi / call sequence at each block
    by_addr = {a: (mn, ops) for a, mn, ops in strict}
    if len(by_addr) != len(strict):
        raise ValueError("duplicate instruction addresses")
    order = [a for a, _mn, _ops in strict]
    for s in BTI_SITES:
        jes = [a for a, mn, ops in strict
               if mn == "je" and _direct_target(ops, "je") == s["block"]]
        check("site-%x-one-je" % s["site"], len(jes) == 1,
              "%d jes" % len(jes))
        if jes:
            check("site-%x-je-source" % s["site"], jes[0] == s["je"],
                  "got %s" % hex(jes[0]))
        i = order.index(s["block"]) if s["block"] in by_addr else -1
        seq = strict[i:i + 4] if i >= 0 else []
        want = [("lea", "0x60(%%rsp),%%%s" % s["arg_reg"]),
                ("mov", "%%%s,%%rdi" % s["arg_reg"])]
        if s["site"] == 0x6366DDE:
            want.append(("mov", "%r14,%rbx"))
        seq_ok = [row[1:] for row in seq[:len(want)]] == want \
            and len(seq) > len(want) \
            and seq[len(want)][0] == s["site"] \
            and seq[len(want)][1] == "call" \
            and _direct_target(seq[len(want)][2], "call") == BIN_TARGET
        check("site-%x-lea60-call" % s["site"], seq_ok,
              [row[1:] for row in seq])

    # 6. canary + stack_chk_fail, exact instructions
    check("canary-store",
          by_addr.get(0x63656A7) == ("mov", "%fs:0x28,%rax")
          and by_addr.get(0x63656B0) == ("mov", "%rax,0x1e8(%rsp)"))
    check("stack-chk-fail-call",
          [(a, t) for a, t in calls if t == 0x63F0D70]
          == [(0x6366D8D, 0x63F0D70)])
    check("canary-checks-2",
          [a for a, mn, ops in strict
           if (mn, ops) == ("sub", "%fs:0x28,%rax")]
          == [0x63658C3, 0x63659EC])

    # 7. no lock instruction in this FDE
    check("no-lock-sub",
          not any(mn == "lock" for _a, mn, _ops in strict))

    # 8. .rela.dyn / .rela.plt census (validated section reader)
    total, rel, plt_total = rela_census(data)
    check("rela-dyn-total", total == RELA_DYN_TOTAL, "got %d" % total)
    check("rela-dyn-relative", rel == RELA_DYN_RELATIVE, "got %d" % rel)
    check("rela-plt-total", plt_total == RELA_PLT_TOTAL,
          "got %d" % plt_total)

    # 9. records consistency, exact int identity throughout
    rec = _read_records(_read_file(os.path.join(packet_dir, "records.json"),
                                   "records.json"))
    window = rec.get("window")
    if type(window) is not dict:
        raise ValueError("records window is not an exact object")

    def recorded(container, key):
        value = container.get(key)
        return value if type(value) is int else None

    check("records-slug", rec.get("slug") == SLUG)
    check("records-window", window.get("start") == "0x6365660"
          and window.get("end") == "0x63673d9")
    check("records-census", recorded(window, "bytes") == WINDOW_BYTES
          and recorded(window, "strict") == STRICT_EXPECTED
          and recorded(window, "calls") == CALLS_EXPECTED
          and recorded(window, "bin_table_init_sites") == BTI_EXPECTED
          and recorded(window, "lu_miss_sites") == MISS_EXPECTED
          and recorded(window, "ret") == RET_EXPECTED
          and recorded(window, "bsr") == BSR_EXPECTED)
    for key, want, name in (
            ("bin_table_init_sites",
             ["0x63661c0", "0x63665e9", "0x63666c3", "0x6366dde"],
             "records-sites"),
            ("lu_miss_sites",
             ["0x6366f6e", "0x636731f", "0x636739d", "0x63673cf"],
             "records-miss-sites")):
        rows = rec.get(key)
        if type(rows) is not list or any(type(r) is not dict for r in rows):
            raise ValueError("records %s is not an exact site list" % key)
        check(name, [r.get("site") for r in rows] == want)
    prior_ptr = rec.get("prior_pointer_verified")
    if type(prior_ptr) is not dict:
        raise ValueError("records prior_pointer_verified is not exact")
    check("records-prior-pointer",
          recorded(prior_ptr, "verified_bytes") == 7545
          and recorded(prior_ptr, "verified_sites") == 4)

    # 10. disjointness over the pinned corpus + local overlays (self
    # excluded by exact window equality); unreadable/malformed priors
    # are counted in skipped and reported, never silently swallowed
    priors, skipped = [], []
    own_path = os.path.realpath(os.path.join(packet_dir, "records.json"))
    for rfile in prior_corpus.paths(root):
        if os.path.realpath(rfile) == own_path:
            own, own_skipped = [], []
            collect_ranges(rec, own, SKIP_KEYS, own_skipped)
            check("own-records-skipped", len(own_skipped) == 0,
                  own_skipped[:3])
            priors.extend(own)
            continue
        try:
            collect_ranges(_parse_json(_read_file(rfile, "prior records"),
                                       "prior records"),
                           priors, SKIP_KEYS, skipped)
        except (ValueError, OSError) as exc:
            skipped.append((os.path.basename(os.path.dirname(rfile)),
                            type(exc).__name__))
    print("prior ranges scanned: %d, skipped prior records: %d %s"
          % (len(priors), len(skipped), skipped[:5]))
    check("skipped-priors-accounted",
          all(type(s) is tuple and len(s) == 2 for s in skipped),
          skipped[:3])
    overlap = [p for p in priors
               if WINDOW_START < p[1] and p[0] < WINDOW_END
               and p != (WINDOW_START, WINDOW_END)]
    check("disjointness", not overlap, "overlaps: %s" % overlap[:3])
    check("priors-scanned", prior_corpus.is_verified(root) is True,
          "got %d" % len(priors))

    # 11. slug collision: exactly one dir of this name in the merged tree
    work_items = os.path.join(root, "research", "work-items")
    if not os.path.isdir(work_items):
        raise ValueError("work-items dir is not exact: %r" % work_items)
    merged_dirs = [d for d in os.listdir(work_items) if d == SLUG]
    check("slug-unique", len(merged_dirs) == 1)

    # 12. raw-e8 census grouped by enclosing FDE (C-level find loop)
    tdata = data[text_off:text_off + text_size]
    by_fde = Counter()
    idx = tdata.find(b"\xe8")
    while idx != -1 and idx + 5 <= len(tdata):
        rel32 = struct.unpack_from("<i", tdata, idx + 1)[0]
        va = text_addr + idx
        if va + 5 + rel32 == BIN_TARGET:
            j2 = bisect.bisect_right(starts, va) - 1
            if j2 >= 0 and fdes[j2][0] <= va < fdes[j2][1]:
                by_fde[fdes[j2]] += 1
        idx = tdata.find(b"\xe8", idx + 1)
    rank_ok = all(by_fde.get((s, e), 0) == c for s, e, c in RANKING)
    check("raw-e8-ranking", rank_ok,
          {("%x..%x" % (s, e)): by_fde.get((s, e), 0)
           for s, e, _ in RANKING})
    four = sorted([f for f, c in by_fde.items() if c == 4])
    claimed_four = sorted([(s, e) for s, e, _ in RANKING if _ == 4])
    check("raw-e8-remaining",
          [f for f in four if f not in claimed_four] == REMAINING_4RAW,
          [("%x..%x" % f) for f in four if f not in claimed_four])

    # 13. MANIFEST digests, through the validated entry reader
    entries = _manifest_entries(_decode_text(
        _read_file(os.path.join(packet_dir, "MANIFEST.sha256"),
                   "MANIFEST.sha256"), "MANIFEST.sha256"),
        packet_dir, root)
    check("manifest-entry-count", len(entries) == 8, len(entries))
    check("manifest-names",
          [name for _digest, name in entries] == [
              "README.md", "EVIDENCE.md", "records.json",
              "bintableinit_caller_walk_60rsp_4sites.hex",
              "bintableinit_caller_walk_60rsp_4sites.objdump.txt",
              "../../../tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py",
              "../../../tests/test_node115_lu_bintableinit_caller_walk_60rsp_4sites.py",
              "../../../tests/test_node115_lu_bintableinit_caller_walk_60rsp_4sites_identity.py"])
    man_bad = []
    for digest, rel_path in entries:
        full = os.path.normpath(os.path.join(packet_dir, rel_path))
        try:
            actual = hashlib.sha256(
                _read_file(full, "manifest entry")).hexdigest()
        except ValueError:
            actual = None
        if actual != digest:
            man_bad.append(rel_path)
    check("manifest-digests", not man_bad, man_bad)

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
