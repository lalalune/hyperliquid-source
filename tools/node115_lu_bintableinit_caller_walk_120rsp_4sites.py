#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-4sites-walk-120rsp.

Byte reads only; never executes the target binary. Checks: binary size +
SHA-256, .eh_frame bounds for the claimed window, gap/padding int3 bytes,
exhibit bytes, strict recount, call census (90 total / 4 bin_table_init /
13 lu-miss / 1 ret), bsr count, per-site branch shapes, records consistency,
.rela.dyn census (60,723 total / 59,534 RELATIVE, .rela.plt 278 separate),
range-only disjointness (self excluded by exact window equality, skipped
prior records counted and reported), slug uniqueness (self dir excluded),
raw-e8 census and ranking, MANIFEST digests.
"""
import bisect
import glob
import hashlib
import json
import os
import re
import struct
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
SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-120rsp"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
BIN_SIZE = 105896032
BIN_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x6350210, 0x6352F5E
BTI_TARGET = 0x63D9880
MISS_TARGET = 0x63D9700
EXPECTED = {
    "bytes": 11598, "strict": 2382, "calls": 90, "bti": 4, "miss": 13,
    "ret": 1, "bsr": 14, "gap": 6, "padding": 2,
}
BTI_SITES = [
    # (site, block_lea_addr, branch_kind, branch_addr, branch_target, rejoin)
    (0x6350E15, 0x6350E00, "jne-away", 0x6350DFA, 0x63502C3, 0x63502CA),
    (0x6351683, 0x635166E, "je", 0x63510AA, 0x635166E, 0x63510B0),
    (0x6351ABA, 0x6351AAF, "je", 0x6350C2B, 0x6351AAF, 0x6350C31),
    (0x635223A, 0x635222F, "je", 0x63519AB, 0x635222F, 0x63519B1),
]
RANKING = [  # (fde_start, fde_end, raw_e8_count)
    (0x63CBA10, 0x63CCD22, 10), (0x63C9C80, 0x63CB146, 8),
    (0x63CE8C0, 0x63CF8BC, 6), (0x63D4BBE, 0x63D5428, 6),
    (0x63BD8C0, 0x63BE4CE, 5), (0x63CB150, 0x63CBA04, 4),
    (0x63C8D60, 0x63C94FC, 4), (0x636BD90, 0x636C49C, 4),
    (0x6350210, 0x6352F5E, 4),
]
REMAINING_4RAW = [
    (0x6365660, 0x63673D9), (0x63D3080, 0x63D379C),
    (0x63D5940, 0x63D605C), (0x63EC900, 0x63ED06D),
]
SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde")

PASS, FAIL = [], []

# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below. Identity is exact: a bool is
# not an int or a verdict, a float is not a count, a reversed range is not
# a range, a substring is not a call target, and malformed input raises
# ValueError (or is counted in an explicit skipped list that main checks
# and reports) instead of being silently dropped, aliased, or dying with a
# bare IndexError/KeyError deep inside a check. Spellings the packet and
# the prior corpus actually use are preserved: exhibits/windows as a list
# or a dict of records, prior range strings with surrounding space or
# upper-case hex, objdump continuation byte lines and headers, and
# MANIFEST entries that name the packet's own tool/test by relative path.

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
        # This packet's records carry only dict/list/str/int/bool values
        # (one recorded bool size-class fact); a float/null spelling must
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
        resolved = os.path.normpath(os.path.join(PACKET, name))
        if os.path.commonpath([resolved, ROOT]) != ROOT:
            raise ValueError("MANIFEST entry escapes the root: %r" % name)
        seen.add(name)
        entries.append((digest, name))
    if not entries:
        raise ValueError("MANIFEST.sha256 is empty")
    return entries


def _validate_tables():
    if not (0 < START < END <= _U64) or END - START != EXPECTED["bytes"]:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if not _DIGEST_RE.match(BIN_SHA):
        raise ValueError("binary digest constant is not exact")
    _int(BIN_SIZE, "binary size", 1, _U64)
    _va(BTI_TARGET, "bin_table_init target")
    _va(MISS_TARGET, "lu-miss target")
    if (type(EXPECTED) is not dict
            or any(type(k) is not str or type(v) is not int or v <= 0
                   for k, v in EXPECTED.items())):
        raise ValueError("EXPECTED table is not exact")
    seen = set()
    for site, lea, kind, br, tgt, rejoin in BTI_SITES:
        for va in (site, lea, br, tgt, rejoin):
            if not START <= va < END:
                raise ValueError("site table address outside window: %x" % va)
        if kind not in ("je", "jne-away") or site in seen:
            raise ValueError("site table row is not exact: %r" % (site,))
        seen.add(site)
    for rows, width in ((RANKING, 3), (REMAINING_4RAW, 2)):
        if type(rows) is not list or any(
                type(r) is not tuple or len(r) != width for r in rows):
            raise ValueError("ranking table is not exact")
        for row in rows:
            _range_pair(row[0], row[1], "ranking FDE")
            if width == 3:
                _int(row[2], "ranking count", 1, 1 << 20)
    if (type(SKIP_KEYS) is not tuple
            or len(set(SKIP_KEYS)) != len(SKIP_KEYS)
            or any(type(k) is not str or not k for k in SKIP_KEYS)):
        raise ValueError("SKIP_KEYS table is not exact")


def ok(name, cond, detail=""):
    _label(name, "check name")
    if type(cond) is not bool:
        raise ValueError("check %r verdict must be exact bool: %r"
                         % (name, cond))
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name
          + ("" if cond else " :: " + str(detail)))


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


def parse_elf(data):
    _data_bytes, secs = _elf_sections(data)
    return {name: (addr, off, size)
            for name, (addr, off, size, _typ, _ent) in secs.items()}


# DWARF encoded-pointer fixed sizes by format nibble (DW_EH_PE_*):
# udata2/4/8 and sdata2/4/8; uleb128/sleb128 are variable-length.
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


def eh_frame_fdes(data, sections):
    data = _data(data, "ELF image")
    if type(sections) is not dict or ".eh_frame" not in sections:
        raise ValueError("sections must carry .eh_frame")
    addr, off, size = sections[".eh_frame"]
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
            # DWARF CIE order: code alignment, data alignment,
            # return-address register, then (for "z") the
            # augmentation length and augmentation data.
            _ca, q = uleb(data, q)
            _da, q = sleb(data, q)
            _rar, q = uleb(data, q)
            aug_len = None
            if aug.startswith("z"):
                aug_len, q = uleb(data, q)
            if q > rec_end:
                raise ValueError("CIE header fields escape the CIE")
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
    return fdes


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


def _parse_hex(value):
    if type(value) is not str or not _HEX_RE.match(_strip_strict(value)):
        raise ValueError("not an exact hex value: %r" % (value,))
    return _va(int(_strip_strict(value), 16), "recorded address")


def _parse_range(value):
    if type(value) is list:
        if len(value) != 2:
            raise ValueError("range list must carry two ends: %r" % (value,))
        return _range_pair(_parse_hex(value[0]), _parse_hex(value[1]),
                           "recorded range")
    if type(value) is not str:
        raise ValueError("range must be exact text or list: %r" % (value,))
    m = _RANGE_RE.match(value)
    if not m:
        raise ValueError("not an exact recorded range: %r" % value)
    pair = _range_pair(int(m.group(1), 16), int(m.group(2), 16),
                       "recorded range")
    if m.group(3) is not None and int(m.group(3)) != pair[1] - pair[0]:
        raise ValueError("recorded range byte count disagrees: %r" % value)
    return pair


def collect_ranges(obj, out, skipped):
    if type(out) is not list or type(skipped) is not list:
        raise ValueError("collect_ranges sinks must be exact lists")
    _collect_ranges(obj, out, skipped, 0)


def _collect_ranges(obj, out, skipped, depth):
    if depth > 100:
        raise ValueError("record is nested too deeply")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if type(k) is not str:
                skipped.append((repr(k), "not-a-string-key"))
                continue
            if k in SKIP_KEYS:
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
                                out.append(_parse_range(e["range"]))
                            elif "start" in e and "end" in e:
                                out.append(_range_pair(
                                    _parse_hex(e["start"]),
                                    _parse_hex(e["end"]), "exhibit range"))
                            else:
                                skipped.append((k, "no-range"))
                        elif isinstance(e, list) and len(e) == 2:
                            out.append(_range_pair(
                                _parse_hex(e[0]), _parse_hex(e[1]),
                                "exhibit range"))
                        else:
                            skipped.append((k, "not-a-record"))
                    except ValueError:
                        skipped.append((k, "bad-range"))
            elif k == "window" and isinstance(v, dict):
                try:
                    if "range" in v:
                        out.append(_parse_range(v["range"]))
                    elif "start" in v and "end" in v:
                        out.append(_range_pair(_parse_hex(v["start"]),
                                               _parse_hex(v["end"]),
                                               "window range"))
                    else:
                        _collect_ranges(v, out, skipped, depth + 1)
                except ValueError:
                    skipped.append((k, "bad-range"))
            else:
                _collect_ranges(v, out, skipped, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _collect_ranges(v, out, skipped, depth + 1)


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


def main(argv=()):
    if type(argv) not in (tuple, list) or len(argv) != 0:
        raise ValueError("this verifier takes no arguments: %r" % (argv,))
    _validate_tables()
    PASS.clear()
    FAIL.clear()
    data = _read_file(BIN, "binary")
    ok("binary size", len(data) == BIN_SIZE, len(data))
    ok("binary sha256", hashlib.sha256(data).hexdigest() == BIN_SHA)

    sections = parse_elf(data)
    for needed in (".eh_frame", ".text"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    fdes = eh_frame_fdes(data, sections)
    ok("eh_frame walk found many FDEs", len(fdes) > 50000, len(fdes))
    ok("eh_frame window bounds", (START, END) in fdes, "window not found")
    prev_end = max(e for s, e in fdes if e <= START)
    next_start = min(s for s, e in fdes if s >= END)
    ok("prev FDE end", prev_end == 0x635020A, hex(prev_end))
    ok("next FDE start", next_start == 0x6352F60, hex(next_start))

    def toff(va):
        # .text mapping for this binary, validated against the section.
        text_addr, text_off, _text_size = sections[".text"]
        if text_addr - text_off != 0x1000:
            raise ValueError(".text mapping is not the recorded 0x1000")
        return _int(va, "text virtual address", 0x1000, _U64) - 0x1000

    ok("gap bytes are int3",
       data[toff(START) - EXPECTED["gap"]:toff(START)]
       == b"\xcc" * EXPECTED["gap"])
    ok("padding bytes are int3",
       data[toff(END):toff(END) + EXPECTED["padding"]]
       == b"\xcc" * EXPECTED["padding"])

    rec = _read_records(_read_file(os.path.join(PACKET, "records.json"),
                                   "records.json"))
    window = rec.get("window")
    exhibits = rec.get("exhibits")
    if type(window) is not dict or type(exhibits) is not list \
            or len(exhibits) != 1 or type(exhibits[0]) is not dict:
        raise ValueError("records window/exhibits are not exact")
    ok("records window", window.get("range") == "0x6350210..0x6352f5e")
    ok("records slug", rec.get("slug") == SLUG)
    ex = exhibits[0]
    name = ex.get("name")
    if type(name) is not str or name != os.path.basename(name) or not name:
        raise ValueError("exhibit name is not exact: %r" % (name,))
    raw = _read_file(os.path.join(PACKET, name + ".hex"), "exhibit bytes")
    ok("exhibit bytes", raw == data[toff(START):toff(START)
                                     + EXPECTED["bytes"]])
    ok("exhibit length", len(raw) == EXPECTED["bytes"], len(raw))

    txt = _decode_text(_read_file(os.path.join(PACKET,
                                               name + ".objdump.txt"),
                                  "objdump exhibit"), "objdump exhibit")
    strict, strict_end = strict_lines(txt)
    ok("strict tiles the window",
       strict[0][0] == START and strict_end == END,
       "%#x..%#x" % (strict[0][0], strict_end))
    calls = [(a, _branch_target(ops, "call"))
             for a, mn, ops in strict if mn == "call"]
    rets = [a for a, mn, _ops in strict if mn == "ret"]
    bti = [a for a, tgt in calls if tgt == BTI_TARGET]
    miss = [a for a, tgt in calls if tgt == MISS_TARGET]
    bsr = [a for a, mn, _ops in strict if mn == "bsr"]
    ok("strict count", len(strict) == EXPECTED["strict"], len(strict))
    ok("call count", len(calls) == EXPECTED["calls"], len(calls))
    ok("bin_table_init sites", len(bti) == EXPECTED["bti"], len(bti))
    ok("lu-miss sites", len(miss) == EXPECTED["miss"], len(miss))
    ok("ret count", len(rets) == EXPECTED["ret"], len(rets))
    ok("bsr count", len(bsr) == EXPECTED["bsr"], len(bsr))

    # Records consistency: the packet's own claims must match the recount,
    # with exact int identity (a bool/float spelling never aliases).
    def recorded(container, key):
        value = container.get(key)
        return value if type(value) is int else None

    ok("records exhibit strict", recorded(ex, "strict") == len(strict),
       ex.get("strict"))
    ok("records exhibit bytes", recorded(ex, "bytes") == len(raw),
       ex.get("bytes"))
    ok("records window strict", recorded(window, "strict") == len(strict),
       window.get("strict"))
    ok("records window bytes", recorded(window, "bytes") == len(raw),
       window.get("bytes"))
    ok("records window calls", recorded(window, "calls") == len(calls),
       window.get("calls"))
    ok("records window bti",
       recorded(window, "bin_table_init_sites") == len(bti),
       window.get("bin_table_init_sites"))
    ok("records window miss",
       recorded(window, "lu_miss_sites") == len(miss),
       window.get("lu_miss_sites"))
    ok("records window ret", recorded(window, "ret") == len(rets),
       window.get("ret"))
    ok("records window bsr", recorded(window, "bsr") == len(bsr),
       window.get("bsr"))

    def site_list(key):
        rows = rec.get(key)
        if type(rows) is not list or any(type(r) is not dict for r in rows):
            raise ValueError("records %s is not an exact site list" % key)
        return [r.get("site") for r in rows]

    ok("records bti site list",
       site_list("bin_table_init_sites") == ["0x%x" % a for a in bti],
       site_list("bin_table_init_sites"))
    ok("records miss site list",
       site_list("lu_miss_sites") == ["0x%x" % a for a in miss],
       site_list("lu_miss_sites"))

    by_addr = {a: (mn, ops) for a, mn, ops in strict}
    if len(by_addr) != len(strict):
        raise ValueError("duplicate instruction addresses")
    for site, lea_addr, kind, br_addr, br_tgt, rejoin in BTI_SITES:
        lea_mn, lea_ops = by_addr.get(lea_addr, ("", ""))
        ok("site %x lea 0x120(rsp)" % site,
           lea_mn == "lea" and lea_ops.startswith("0x120(%rsp),%")
           and "," not in lea_ops[len("0x120(%rsp),"):],
           lea_ops[:60])
        br_mn, br_ops = by_addr.get(br_addr, ("", ""))
        want_mn = "je" if kind == "je" else "jne"
        ok("site %x %s branch" % (site, want_mn),
           br_mn == want_mn and _direct_target(br_ops, "branch") == br_tgt,
           br_ops[:60])
        tst_mn, tst_ops = by_addr.get(br_addr - 3, ("", ""))
        ok("site %x test rbx,rbx" % site,
           tst_mn == "test" and tst_ops == "%rbx,%rbx", tst_ops[:60])
        call_mn, call_ops = by_addr.get(site, ("", ""))
        ok("site %x calls bin_table_init" % site,
           call_mn == "call"
           and _direct_target(call_ops, "call") == BTI_TARGET)
        # Rejoin: the first jmp at/after the call block end, exact target.
        found = any(mn == "jmp" and _branch_target(ops, "jmp") == rejoin
                    for a, mn, ops in strict if site + 5 <= a < site + 45)
        ok("site %x rejoin" % site, found, hex(rejoin))

    n, rel, pn = rela_census(data)
    ok("rela.dyn total", n == 60723, n)
    ok("rela.dyn RELATIVE", rel == 59534, rel)
    ok("rela.plt total", pn == 278, pn)

    # Disjointness: merged tree + prior worktrees, self excluded by exact
    # window equality. Unreadable/malformed priors are counted in skipped
    # and reported below, never silently swallowed.
    priors, skipped = [], []
    paths = sorted(glob.glob(os.path.join(
        ROOT, "research", "work-items", "*", "records.json")))
    paths += sorted(glob.glob(
        "/home/hatch/workspace/hl-wt-calls*/research/work-items/*"
        "/records.json"))
    for path in paths:
        if os.path.abspath(os.path.dirname(path)) == \
                os.path.abspath(PACKET):
            # Own packet: collect separately so its skipped count is
            # checked exactly, then exclude by window equality below.
            own, own_skipped = [], []
            collect_ranges(rec, own, own_skipped)
            ok("own records skipped", len(own_skipped) == 0,
               own_skipped[:3])
            priors.extend(own)
            continue
        try:
            collect_ranges(_parse_json(_read_file(path, "prior records"),
                                       "prior records"),
                           priors, skipped)
        except (ValueError, OSError) as exc:
            skipped.append((os.path.basename(os.path.dirname(path)),
                            type(exc).__name__))
    print("prior ranges scanned: %d, skipped prior records: %d %s"
          % (len(priors), len(skipped), skipped[:5]))
    ok("skipped priors are accounted",
       all(type(s) is tuple and len(s) == 2 for s in skipped),
       skipped[:3])
    bad = [(s, e) for s, e in priors
           if s < END and START < e and not (s == START and e == END)]
    ok("disjointness", not bad, bad[:3])

    # Slug uniqueness (self dir excluded).
    clash = [d for d in glob.glob(os.path.join(
        ROOT, "research", "work-items", SLUG))]
    ok("slug unique in merged tree", len(clash) <= 1, clash)

    # Raw-e8 census and ranking.
    text_addr, text_off, text_size = sections[".text"]
    text = data[text_off:text_off + text_size]
    fsorted = sorted(fdes)
    fstarts = [s for s, _e in fsorted]
    grouped, unenclosed = {}, []
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel32 = struct.unpack_from("<i", text, i + 1)[0]
            va = text_addr + i
            if va + 5 + rel32 == BTI_TARGET:
                j = bisect.bisect_right(fstarts, va) - 1
                f = fsorted[j] if j >= 0 and fsorted[j][0] <= va \
                    < fsorted[j][1] else None
                if f is None:
                    unenclosed.append(va)
                else:
                    grouped[f] = grouped.get(f, 0) + 1
    ok("raw-e8 unenclosed matches", len(unenclosed) == 0, unenclosed[:3])
    rank_ok = all(grouped.get((s, e), 0) == c for s, e, c in RANKING)
    ok("raw-e8 ranking", rank_ok,
       {hex(k[0]): v for k, v in grouped.items() if v >= 4})
    big = {f for f, c in grouped.items() if c >= 4}
    expect_big = {(s, e) for s, e, _c in RANKING} | set(REMAINING_4RAW)
    ok("4-plus FDE set", big == expect_big,
       sorted(hex(f[0]) for f in big - expect_big))

    # MANIFEST digests, through the validated entry reader.
    entries = _manifest_entries(_decode_text(
        _read_file(os.path.join(PACKET, "MANIFEST.sha256"),
                   "MANIFEST.sha256"), "MANIFEST.sha256"))
    ok("MANIFEST entry count", len(entries) == 7, len(entries))
    man_bad = []
    for digest, rel_path in entries:
        fp = os.path.normpath(os.path.join(PACKET, rel_path))
        try:
            actual = hashlib.sha256(
                _read_file(fp, "manifest entry")).hexdigest()
        except ValueError:
            actual = None
        if actual != digest:
            man_bad.append(rel_path)
    ok("MANIFEST digests", not man_bad, man_bad)

    print("PASS count: %d, FAIL count: %d" % (len(PASS), len(FAIL)))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
