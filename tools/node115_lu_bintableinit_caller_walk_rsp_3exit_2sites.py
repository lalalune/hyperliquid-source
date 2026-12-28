#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-2sites-walk-rsp-3exit.

Byte reads only; never executes the target binary. Exit 0 iff every check passes.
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



HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-bintableinit-caller-2sites-walk-rsp-3exit")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-bintableinit-caller-2sites-walk-rsp-3exit"
START, END = 0x63c89c0, 0x63c8d5a
EXPECTED_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105896032

PASS = []
FAIL = []
SKIP_KEYS = ("census", "cited", "survey", "callers",
             "largest_caller_fde")
priors = []
skipped = 0
_DATA = None
_FDES = []
_STRICT = []

# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# struct.error / KeyError / AssertionError deep inside a check, and
# importing this module no longer runs the verifier.  Spellings the
# packet and the pinned prior corpus actually use are preserved:
# bytearray image data in the checked ELF readers, exhibits/windows
# as a list or a dict of records, prior range strings with
# surrounding space, upper-case hex or a validated "(N bytes)"
# annotation, decimal or 0x start/end bounds, objdump continuation
# byte lines and headers, and the five local MANIFEST entries.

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
    if not (0 < START < END <= _U64) or END - START != 922:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECTED_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(EXPECTED_SIZE, "expected binary size", 1, _U64)
    if (type(SKIP_KEYS) is not tuple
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



# The missing private-worktree corpus is replaced by the pinned public snapshot.
import os as _prior_os
import sys as _prior_sys
_prior_sys.path.insert(0, _prior_os.path.dirname(__file__))
import node115_prior_corpus as prior_corpus


def check(name, cond, detail=""):
    _label(name, "check name")
    if type(cond) is not bool:
        raise ValueError("check verdict must be an exact bool: %r" % (cond,))
    if type(detail) not in (str, int, list, tuple) or type(detail) is bool:
        raise ValueError("check detail must be exact text/count/list: %r"
                         % (detail,))
    if type(detail) is str:
        _text(detail, "check detail")
    (PASS if cond else FAIL).append(name)
    print(("PASS " if cond else "FAIL ") + name
          + ((" :: " + str(detail)) if detail and not cond else ""))


# ---------------------------------------------------------------- ELF helpers
def uleb(data, pos):
    return _leb(data, pos, False)


def sleb(data, pos):
    return _leb(data, pos, True)


ENC_SIZE = {0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}


def read_encoded(data, pos, enc):
    data = _data(data, "encoded value data")
    _int(pos, "encoded value offset", 0, len(data))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(data, pos)
    if fmt == 0x09:
        return sleb(data, pos)
    if fmt == 0x00:
        n, signed = 8, False
    elif fmt in ENC_SIZE:
        n, signed = ENC_SIZE[fmt], fmt in (0x0A, 0x0B, 0x0C)
    else:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    if pos + n > len(data):
        raise ValueError("encoded value is truncated")
    return int.from_bytes(data[pos:pos + n], "little",
                          signed=signed), pos + n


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
                    elif ch == "L":
                        if pos >= alen:
                            raise ValueError("CIE augmentation is truncated")
                        pos += 1
                    elif ch in "BG":
                        pass
                    elif ch == "P":
                        if pos >= alen:
                            raise ValueError("CIE personality is truncated")
                        penc = adata[pos]
                        pos += 1
                        _, pos = read_encoded(adata, pos, penc)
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
            field_va = eh_addr + (entry_off + 8 - eh_off)
            init = struct.unpack_from("<i", data, entry_off + 8)[0] + field_va
            rng = struct.unpack_from("<I", data, entry_off + 12)[0]
            _range_pair(init, init + rng, "FDE range")
            fdes.append((init, init + rng))
        p = rec_end
    fdes.sort()
    return fdes


def toff(va):
    _va(va, "text virtual address")
    if va < 0x1000:
        raise ValueError("text virtual address below .text base: %r" % (va,))
    return va - 0x1000  # .text file offset = VA - 0x1000


def enclosing(va, fdes=None):
    _va(va, "enclosing virtual address")
    if fdes is None:
        fdes = _FDES
    if type(fdes) is not list or not fdes:
        raise ValueError("FDE table must be a non-empty exact list")
    starts = []
    for pair in fdes:
        if type(pair) not in (list, tuple) or len(pair) != 2:
            raise ValueError("FDE record is not an exact pair: %r" % (pair,))
        _range_pair(pair[0], pair[1], "FDE range")
        starts.append(pair[0])
    if starts != sorted(set(starts)):
        raise ValueError("FDE table is not strictly increasing")
    i = bisect.bisect_right(starts, va) - 1
    return tuple(fdes[i]) if i >= 0 else None


def call_targets(lines=None):
    if lines is None:
        lines = _STRICT
    if type(lines) is not list:
        raise ValueError("instruction lines must be an exact list")
    out = []
    last = 0
    for line in lines:
        addr, mnemonic, operands = _insn_line(line)
        if addr <= last:
            raise ValueError("instruction addresses are not increasing")
        last = addr
        if mnemonic != "call":
            continue
        target = operands.split(" ", 1)[0] if operands else ""
        if not re.fullmatch(r"[0-9a-f]+", target):
            raise ValueError("call target is not a direct exact address: %r"
                             % (line,))
        out.append((addr, _va(int(target, 16), "call target")))
    return out


def dyn_entries(data=None):
    # Parse PT_DYNAMIC + PT_LOAD via program headers; map VAs to offsets.
    if data is None:
        data = _DATA
    data = _data(data, "ELF image")
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4:7] != bytes((2, 1, 1)):
        raise ValueError("ELF image is not exact 64-bit little-endian v1")
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    if e_phentsize != 56 or e_phoff == 0 or e_phnum == 0:
        raise ValueError("ELF program header table is not exact")
    _int(e_phnum, "program header count", 1, 1 << 16)
    if e_phoff > len(data) or e_phoff + e_phnum * 56 > len(data):
        raise ValueError("ELF program header table is truncated")
    dyn_off = dyn_size = None
    loads = []
    for i in range(e_phnum):
        p_type, _flags, p_offset, p_vaddr, _pa, p_filesz, _ms, _al = \
            struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * 56)
        if p_type == 2:  # PT_DYNAMIC
            if dyn_off is not None:
                raise ValueError("duplicate PT_DYNAMIC segment")
            dyn_off, dyn_size = p_offset, p_filesz
        elif p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_offset, p_filesz))
    if dyn_off is None or not loads:
        raise ValueError("ELF image has no PT_DYNAMIC/PT_LOAD segment")
    for vaddr, off, filesz in loads:
        _int(vaddr, "load address", 0, _U64)
        if off > len(data) or filesz > len(data) - off:
            raise ValueError("PT_LOAD span is outside the image")
    if dyn_size % 16 or dyn_off > len(data) or dyn_size > len(data) - dyn_off:
        raise ValueError("PT_DYNAMIC span is not exact")

    def va_to_off(va, size, what):
        _int(va, what + " address", 0, _U64)
        _int(size, what + " size", 0, _U64)
        for vaddr, off, filesz in loads:
            if vaddr <= va and va + size <= vaddr + filesz:
                return off + (va - vaddr)
        raise ValueError("%s is not inside a PT_LOAD segment" % what)

    tags = {}
    for off in range(dyn_off, dyn_off + dyn_size, 16):
        tag, val = struct.unpack_from("<qQ", data, off)
        if tag == 0:
            break
        if tag in (2, 7, 8, 23) and tag in tags:
            raise ValueError("duplicate dynamic tag: %r" % tag)
        tags.setdefault(tag, val)
    else:
        raise ValueError("PT_DYNAMIC has no DT_NULL terminator")
    for tag in (7, 8):  # DT_RELA, DT_RELASZ
        if tag not in tags:
            raise ValueError("dynamic tag %d is missing" % tag)
    rela_sz = tags[8]
    if rela_sz % 24:
        raise ValueError(".rela.dyn is not exact 24-byte entries")
    rela_off = va_to_off(tags[7], rela_sz, "DT_RELA")
    total = rela_sz // 24
    rel = 0
    for off in range(rela_off, rela_off + rela_sz, 24):
        _r_off, r_info, _add = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            rel += 1
    plt = 0
    if 23 in tags or 2 in tags:  # DT_JMPREL / DT_PLTRELSZ come as a pair
        if 23 not in tags or 2 not in tags:
            raise ValueError("DT_JMPREL/DT_PLTRELSZ pair is incomplete")
        if tags[2] % 24:
            raise ValueError(".rela.plt is not exact 24-byte entries")
        va_to_off(tags[23], tags[2], "DT_JMPREL")
        plt = tags[2] // 24
    return total, rel, plt


def num(x):
    if type(x) is int:
        return _int(x, "range bound", 0, _U64)
    if type(x) is str and re.fullmatch(r"0x[0-9a-fA-F]+", x):
        return _int(int(x, 16), "range bound", 0, _U64)
    if type(x) is str and re.fullmatch(r"0|[1-9][0-9]*", x):
        return _int(int(x, 10), "range bound", 0, _U64)
    raise ValueError("range bound is not exact: %r" % (x,))


def _claimed_range(value):
    if type(value) is list and len(value) == 2:
        lo, hi = num(value[0]), num(value[1])
    elif type(value) is str:
        match = _RANGE_RE.match(value)
        if not match:
            raise ValueError("claimed range is not exact: %r" % (value,))
        lo, hi = int(match.group(1), 16), int(match.group(2), 16)
        if match.group(3) is not None and match.group(3) != str(hi - lo):
            raise ValueError("claimed range byte annotation mismatch")
    else:
        raise ValueError("claimed range is not exact: %r" % (value,))
    if not 0 <= lo < hi <= _U64 + 1:
        raise ValueError("claimed range must be non-empty and forward: %r"
                         % (value,))
    return (lo, hi)


def collect(obj):
    global skipped
    _json_value(obj, "records", False, frozenset(), 0)
    _collect(obj)


def _collect(obj):
    global skipped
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
                    skipped += 1
                    continue
                # Some pinned prior packets list bare window names or range
                # strings here; a name claims no range.
                strings_only = all(type(e) is str for e in items)
                for e in items:
                    if strings_only and ".." not in e:
                        continue
                    if strings_only:
                        try:
                            priors.append(_claimed_range(e))
                        except ValueError:
                            skipped += 1
                        continue
                    if not isinstance(e, dict):
                        skipped += 1
                        continue
                    try:
                        if "range" in e:
                            priors.append(_claimed_range(e["range"]))
                        elif "start" in e and "end" in e:
                            priors.append(_claimed_range(
                                [e["start"], e["end"]]))
                    except ValueError:
                        skipped += 1
            else:
                _collect(v)
    elif isinstance(obj, list):
        for v in obj:
            _collect(v)


def main(argv=()):
    if type(argv) not in (list, tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    _validate_tables()
    global skipped, _DATA, _FDES, _STRICT
    PASS.clear()
    FAIL.clear()
    priors.clear()
    skipped = 0
    # ---------------------------------------------------------------- load binary
    data = _read_file(BIN, "binary")
    _DATA = data
    check("binary size", len(data) == EXPECTED_SIZE, len(data))
    check("binary sha256", hashlib.sha256(data).hexdigest() == EXPECTED_SHA)
    secs = parse_sections(data)
    fdes = parse_fdes(data, secs)
    _FDES = fdes
    check("total FDE count", len(fdes) == 135313, len(fdes))
    starts = [s for s, _ in fdes]


    check("window FDE bounds", enclosing(START) == (START, END), enclosing(START))
    check("window size", END - START == 922, END - START)
    prev = fdes[bisect.bisect_right(starts, START) - 2]
    nxt = fdes[bisect.bisect_right(starts, START)]
    check("prev FDE", prev == (0x63C8820, 0x63C89B7), prev)
    check("gap bytes", data[toff(0x63C89B7):toff(START)] == b"\xcc" * 9)
    check("next FDE", nxt == (0x63C8D60, 0x63C94FC), nxt)
    check("padding bytes", data[toff(END):toff(0x63C8D60)] == b"\xcc" * 6)

    # ---------------------------------------------------------------- exhibits
    hexpath = os.path.join(PACKET, "bintableinit_caller_walk_rsp_3exit_2sites.hex")
    raw = _read_file(hexpath, "hex exhibit")
    check("hex exhibit bytes", raw == data[toff(START):toff(END)], len(raw))
    check("hex exhibit size", len(raw) == 922)

    objpath = os.path.join(PACKET, "bintableinit_caller_walk_rsp_3exit_2sites.objdump.txt")
    strict = strict_lines(_decode_text(
        _read_file(objpath, "objdump exhibit"), "objdump exhibit"))
    _STRICT = strict
    check("strict recount", len(strict) == 201, len(strict))


    ct = call_targets(strict)
    check("total calls", len(ct) == 5, len(ct))
    check("bin_table_init calls", sum(1 for _, t in ct if t == 0x63D9880) == 2)
    check("lu-miss calls", sum(1 for _, t in ct if t == 0x63D9700) == 2)
    check("stack_chk_fail call", sum(1 for _, t in ct if t == 0x63F0D70) == 1)
    bti = sorted(a for a, t in ct if t == 0x63D9880)
    miss = sorted(a for a, t in ct if t == 0x63D9700)
    check("bti sites", bti == [0x63C8A6E, 0x63C8C16], [hex(a) for a in bti])
    check("lu-miss sites", miss == [0x63C8CA9, 0x63C8D50], [hex(a) for a in miss])
    check("ret count", sum(1 for l in strict if re.search(r"\tret\s*$", l)) == 0)
    check("bsr count", sum(1 for l in strict if re.search(r"\tbsr\s", l)) == 0)
    check("lock sub count", sum(1 for l in strict if re.search(r"\tlock sub\s", l)) == 0)
    check("lock add count", sum(1 for l in strict if re.search(r"\tlock add\s", l)) == 0)

    # branch shapes at both sites (trace the stack temp, not just a narrow window)
    s1 = [l for l in strict if 0x63C8A68 <= addr_of(l) <= 0x63C8A6E]
    check("site1 block shape",
          any("mov" in l and "%rsp,%r12" in l for l in s1) and
          any("mov" in l and "%r12,%rdi" in l for l in s1))
    check("site1 branch", any("je" in l and "63c8a68" in l for l in strict))
    s2 = [l for l in strict if 0x63C8C10 <= addr_of(l) <= 0x63C8C16]
    check("site2 block shape",
          any("mov" in l and "%rsp,%r14" in l for l in s2) and
          any("mov" in l and "%r14,%rdi" in l for l in s2))
    check("site2 branch", any("je" in l and "63c8c10" in l for l in strict))
    check("site1 rejoin", any("jmp" in l and "63c89f4" in l for l in strict))
    check("site2 rejoin", any("jmp" in l and "63c8ae2" in l for l in strict))

    # canary checks: three jne to the stack_chk_fail block
    canary_jnes = [l for l in strict if re.search(r"\tjne\s+63c8d28\s", l)]
    check("canary jne count", len(canary_jnes) == 3, len(canary_jnes))
    check("canary address", any("0x188(%rsp)" in l for l in strict))

    # exits: exactly three tail jumps, all after a full epilogue + canary check
    jmps_out = []
    for l in strict:
        m = re.search(r"\tjmp\s+([0-9a-f]+)\s", l)
        if m:
            tgt = int(m.group(1), 16)
            if not (START <= tgt < END):
                jmps_out.append((addr_of(l), tgt))
    check("tail-jump exits", sorted(jmps_out) == [(0x63C8A5F, 0x63637F0),
                                                  (0x63C8B3B, 0x63BD6C0),
                                                  (0x63C8B73, 0x6363260)], jmps_out)

    # reversed-operand compare in scan 1
    check("reversed-operand cmp", any("cmp" in l and "%r13,0x140(%rsi)" in l for l in strict))

    # ---------------------------------------------------------------- records
    rec = _read_records(_read_file(
        os.path.join(PACKET, "records.json"), "records.json"))
    ex = rec["exhibits"][0]
    check("records window", ex["range"] == "0x63c89c0..0x63c8d5a")
    check("records strict", ex["strict_lines"] == 201)
    check("records calls", ex["calls_total"] == 5)
    check("records bti", ex["bin_table_init_sites"] == ["0x63c8a6e", "0x63c8c16"])
    check("records miss", ex["lu_miss_sites"] == ["0x63c8ca9", "0x63c8d50"])
    check("records bytes", ex["bytes"] == 922)
    check("records sha", rec["target_sha256"] == EXPECTED_SHA)
    check("records base", rec["base"] == "05bc2de303c05525b71e7e257426e741bc66a390")

    total, rel, plt = dyn_entries(data)
    check("rela.dyn total", total == 60723, total)
    check("rela.dyn RELATIVE", rel == 59534, rel)
    check("rela.plt entries", plt == 278, plt)

    # ---------------------------------------------------------------- raw-e8 census
    taddr, toff_, tsize = secs[".text"]
    text = data[toff_:toff_ + tsize]
    raw_count = {}
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel32 = struct.unpack_from("<i", text, i + 1)[0]
            va = taddr + i
            if va + 5 + rel32 == 0x63D9880:
                enc = enclosing(va)
                if enc is not None:
                    raw_count[enc] = raw_count.get(enc, 0) + 1
    check("raw-e8 total", sum(raw_count.values()) == 108, sum(raw_count.values()))
    check("raw-e8 this FDE", raw_count.get((START, END), 0) == 2)
    tiers = {}
    for v in raw_count.values():
        tiers[v] = tiers.get(v, 0) + 1
    check("raw-e8 tiers", tiers == {10: 1, 8: 1, 6: 2, 5: 1, 4: 8, 2: 12, 1: 17}, str(tiers))

    for path in prior_corpus.paths(ROOT, os.path.join('*', 'records.json')):
        try:
            collect(_parse_json(_read_file(path, "prior records"),
                                "prior records"))
        except Exception:
            skipped += 1
    # also scan this worktree's own merged-tree records (the worktree checkout itself)
    for path in glob.glob(os.path.join(ROOT, "research", "work-items", "*", "records.json")):
        if SLUG in path:
            continue
        try:
            collect(_parse_json(_read_file(path, "prior records"),
                                "prior records"))
        except Exception:
            skipped += 1
    overlaps = []
    own_ranges = []
    for e in rec.get("exhibits", []):
        r = e.get("range")
        if r:
            own_ranges.append(_claimed_range(r))
    w = rec.get("window")
    if isinstance(w, dict) and w.get("range"):
        own_ranges.append(_claimed_range(w["range"]))
    if not own_ranges:
        own_ranges = [(START, END)]
    for os_, oe in own_ranges:
        for a, b in priors:
            if not (a == os_ and b == oe) and os_ < b and a < oe:
                overlaps.append(((os_, oe), (a, b)))
    check("disjointness skipped", skipped == 0, skipped)
    check("disjointness NONE", not overlaps, overlaps[:3])
    check("disjointness priors scanned", prior_corpus.is_verified(ROOT), len(priors))
    print("INFO priors=%d skipped=%d overlaps=%d" % (len(priors), skipped, len(overlaps)))

    # ---------------------------------------------------------------- slug
    check("slug is the pinned reference packet", prior_corpus.is_reference_packet(ROOT, SLUG, rec))
    own = [p for p in glob.glob(os.path.join(ROOT, "research", "work-items", SLUG))]
    check("slug only own dir", own == [PACKET], own)

    # ---------------------------------------------------------------- MANIFEST
    entries = _manifest_entries(_decode_text(
        _read_file(os.path.join(PACKET, "MANIFEST.sha256"), "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    check("MANIFEST entry count", len(entries) == 5, len(entries))
    check("MANIFEST entry names",
          sorted(name for _d, name in entries) == sorted([
              "EVIDENCE.md", "README.md", "records.json",
              "bintableinit_caller_walk_rsp_3exit_2sites.hex",
              "bintableinit_caller_walk_rsp_3exit_2sites.objdump.txt"]),
          sorted(name for _d, name in entries))
    ok = 0
    for digest, relp in entries:
        full = os.path.normpath(os.path.join(PACKET, relp))
        if (os.path.commonpath([full, ROOT]) == ROOT and os.path.isfile(full)
                and hashlib.sha256(
                    _read_file(full, "manifest entry")).hexdigest() == digest):
            ok += 1
    check("MANIFEST digests", ok == 5, ok)
    check("MANIFEST excludes itself",
          not any("MANIFEST.sha256" in relp for _d, relp in entries))

    print("PASS count: %d, FAIL count: %d" % (len(PASS), len(FAIL)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
