#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-1site-1walk-extract-sizeclass.

Byte reads only; never executes the node binary. Checks, counted at the end:
base + binary identity, .eh_frame bounds, exhibit bytes, strict/call census,
init-guard (flag byte 0x67125f0, helper 0x63d7bd0), site-block shape
(lea 0x10 rsp via r15, no save/restore, table base lea 0x1b0 rbp),
single-walk extract (shl/sar 0x10 into helper 0x63be550), size class
(small byte-table path, bsr path, huge 0xe8 path, all to 0x8(rsp)),
trylock-guarded update (pthread_mutex_trylock, lock-wait helper 0x63bf680,
vector paddq update, helper 0x63d6690, unlock call, helper 0x63d6880 on
nonzero result, exit-flag byte 0x6717690), single 8-slot scan
(reversed-operand compares tracked: slots 5, 6), one lu-miss site
(rsi 0x6511a00 .bss, rcx entry key via r12 provenance), canary on both
exits (ret + tail jump to 0x63d72b0), jump closure with exactly one
outside target (the tail jump), rel32 targets, rela counts, raw-e8 tiers,
disjointness over every exhibit range, slug uniqueness, MANIFEST.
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
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-bintableinit-caller-1site-1walk-extract-sizeclass")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-bintableinit-caller-1site-1walk-extract-sizeclass"
NAME = "bintableinit_caller_1walk_extract_sizeclass_1site"
START, END = 0x63C2F00, 0x63C3328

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
# KeyError / StopIteration deep inside a check.  Spellings the packet
# and the pinned prior corpus actually use are preserved: bytearray
# image data in the checked ELF readers, exhibits/windows as a list or
# a dict of records, prior range strings with surrounding space,
# upper-case hex or a validated "(N bytes)" annotation, objdump
# continuation byte lines and headers, and bare (no-%) register names.

_U64 = (1 << 64) - 1
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+\Z")
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_MNEMONIC_RE = re.compile(r"[a-z][a-z0-9]*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*)(?: +(\S(?:.*\S)?))?\Z")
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
        # This packet's records carry only dict/list/str/int/null
        # values (one recorded null window); a bool/float spelling
        # of a count must not alias the count.
        if value is not None:
            raise ValueError("%s must carry exact dict/list/str/int/null "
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
        if (not sep or not _DIGEST_RE.match(digest)
                or name != os.path.basename(name) or not name
                or name in (".", "..", "MANIFEST.sha256")
                or name in seen or any(c.isspace() for c in name)):
            raise ValueError("malformed MANIFEST.sha256 line: %r" % line)
        seen.add(name)
        entries.append((digest, name))
    if not entries:
        raise ValueError("MANIFEST.sha256 is empty")
    return entries


def _cache_entries(cache, fingerprint):
    """Return validated (priors, pskipped) or None to recollect."""
    try:
        _json_value(cache, "priors cache", False, frozenset(), 0)
        if type(cache) is not dict or set(cache) != {
                "fingerprint", "priors", "pskipped"}:
            return None
        if cache["fingerprint"] != fingerprint:
            return None
        priors = []
        for item in cache["priors"]:
            if type(item) is not list or len(item) != 2:
                return None
            priors.append(_range_pair(item[0], item[1], "cached prior"))
        pskipped = []
        for item in cache["pskipped"]:
            if (type(item) is not list or len(item) != 2
                    or any(type(x) is not str for x in item)):
                return None
            pskipped.append(tuple(item))
        return priors, pskipped
    except (ValueError, TypeError):
        return None


def _validate_tables():
    if not (0 < START < END <= _U64) or END - START != 1064:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    _label(NAME, "name")
    _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if (type(SKIP_KEYS) is not tuple or len(set(SKIP_KEYS)) != len(SKIP_KEYS)
            or any(type(k) is not str or not k for k in SKIP_KEYS)):
        raise ValueError("SKIP_KEYS table is not exact")
    if (type(PAIR_KEYS) is not list
            or any(type(p) is not tuple or len(p) != 2
                   or any(type(k) is not str or not k for k in p)
                   for p in PAIR_KEYS)
            or len(set(PAIR_KEYS)) != len(PAIR_KEYS)):
        raise ValueError("PAIR_KEYS table is not exact")
    if (type(ENC_SIZE) is not dict
            or any(type(k) is not int or not 0 <= k <= 0x0F
                   or type(v) is not int or v <= 0
                   for k, v in ENC_SIZE.items())):
        raise ValueError("ENC_SIZE table is not exact")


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
        secs[name] = (nm, typ, flags, addr, offset, size)
    return data, secs


def _elf_span(data, sec, what):
    offset, size = sec[4], sec[5]
    if offset > len(data) or size > len(data) - offset:
        raise ValueError("%s span is outside the image" % what)



def check(label, ok, detail=""):
    global PASS, FAIL
    _label(label, "check label")
    if type(ok) is not bool:
        raise ValueError("check verdict must be an exact bool: %r" % (ok,))
    _text(detail, "check detail")
    if ok:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(label + " :: " + detail)
        print("FAIL: " + label + " :: " + detail)


def read(path):
    path = _path(path)
    if not os.path.isfile(path):
        raise ValueError("not a regular file: %r" % path)
    with open(path, "rb") as f:
        return f.read()


def toff(va):
    return _int(va, "virtual address", 0x1000, _U64) - 0x1000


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


def parse_int(v):
    if type(v) is int:
        return _int(v, "recorded int", 0, _U64)
    if type(v) is str and _HEX_RE.match(v):
        return _int(int(v, 16), "recorded int", 0, _U64)
    raise ValueError("not an exact recorded int: %r" % (v,))


def parse_range(v):
    if type(v) is str:
        m = _RANGE_RE.match(v)
        if not m:
            raise ValueError("not an exact recorded range: %r" % (v,))
        lo, hi = _range_pair(int(m.group(1), 16), int(m.group(2), 16))
        if m.group(3) is not None and int(m.group(3)) != hi - lo:
            raise ValueError("range byte annotation mismatch: %r" % (v,))
        return (lo, hi)
    if type(v) is list and len(v) == 2:
        return _range_pair(parse_int(v[0]), parse_int(v[1]))
    raise ValueError("not an exact recorded range: %r" % (v,))


def collect_ranges(obj, out, skipped):
    if type(out) is not list or type(skipped) is not list:
        raise ValueError("collect_ranges sinks must be exact lists")
    for item in out:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("collected range is not exact: %r" % (item,))
        _range_pair(item[0], item[1], "collected range")
    _json_value(obj, "records", False, frozenset(), 0)
    _collect_ranges(obj, out, skipped)


def _collect_ranges(obj, out, skipped):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS or k == "fde" or k == "enclosing_fde":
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
                    if not isinstance(e, dict):
                        skipped.append((k, "not-a-record"))
                        continue
                    for rk in ("range", "fde_range", "address_range"):
                        if rk in e:
                            try:
                                out.append(parse_range(e[rk]))
                            except ValueError:
                                skipped.append((rk, "bad-range"))
                    for a, b in PAIR_KEYS:
                        if a in e and b in e:
                            try:
                                out.append(_range_pair(parse_int(e[a]),
                                                       parse_int(e[b])))
                            except ValueError:
                                skipped.append((a, b))
            else:
                _collect_ranges(v, out, skipped)
    elif isinstance(obj, list):
        for v in obj:
            _collect_ranges(v, out, skipped)


SKIP_KEYS = ("census", "cited", "survey", "callers", "largest_caller_fde", "scan")
PAIR_KEYS = [("start", "end"), ("start_va", "end_va_exclusive"),
             ("start_va", "end_va"), ("address", "end"),
             ("start", "stop"), ("start", "end_exclusive")]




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
        # Minimal encoding: re-encoding must reproduce the same bytes.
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


def uleb(data, p):
    return _leb(data, p, False)


def sleb(data, p):
    return _leb(data, p, True)


ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}




def parse_eh_frame(data):
    data, secs = _elf_sections(data)
    if ".eh_frame" not in secs:
        raise ValueError("ELF image has no .eh_frame section")
    eh = secs[".eh_frame"]
    if eh[1] != 1:
        raise ValueError(".eh_frame is not a PROGBITS section")
    base_off, base_va, size = eh[4], eh[3], eh[5]
    cies = {}
    fdes = []
    seen_starts = set()
    p = base_off
    end = base_off + size
    while p < end:
        rec = p
        if p + 4 > end:
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", data, p)[0]
        if length == 0:
            if any(data[p:end]):
                raise ValueError(".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(".eh_frame extended length is not exact here")
        if length < 4 or rec + 4 + length > end:
            raise ValueError(".eh_frame record escapes the section")
        rec_end = rec + 4 + length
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
            _ca, q = uleb(data, q)
            _da, q = sleb(data, q)
            if q > rec_end:
                raise ValueError("CIE record is truncated")
            if ver == 1:
                q += 1
            else:
                _ra, q = uleb(data, q)
            if q > rec_end:
                raise ValueError("CIE record is truncated")
            fde_enc = 0x1B
            if "z" in aug:
                if not aug.startswith("z"):
                    raise ValueError("CIE augmentation order is not exact")
                alen, q = uleb(data, q)
                astart = q
                if astart + alen > rec_end:
                    raise ValueError("CIE augmentation data escapes record")
                qi = q
                for ch in aug[1:]:
                    if ch == "P":
                        if qi >= astart + alen:
                            raise ValueError("CIE personality is truncated")
                        enc = data[qi]
                        qi += 1
                        fmt = enc & 0x0F
                        if fmt == 0x01:
                            _, qi = uleb(data, qi)
                        elif fmt == 0x09:
                            _, qi = sleb(data, qi)
                        elif fmt in ENC_SIZE:
                            qi += ENC_SIZE[fmt]
                        else:
                            raise ValueError("CIE personality encoding "
                                             "is not exact: 0x%x" % enc)
                    elif ch == "L":
                        qi += 1
                    elif ch == "R":
                        if qi >= astart + alen:
                            raise ValueError("CIE FDE encoding is truncated")
                        fde_enc = data[qi]
                        qi += 1
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                if qi != astart + alen:
                    raise ValueError("CIE augmentation length mismatch")
                q = astart + alen
            elif aug:
                raise ValueError("unknown CIE augmentation: %r" % aug)
            if (fde_enc & 0x70) != 0x10 or (fde_enc & 0x0F) != 0x0B:
                raise ValueError("CIE FDE encoding is not pcrel sdata4")
            cies[rec] = fde_enc
        else:
            cie_rec = rec + 4 - cie_id
            if cie_rec not in cies:
                raise ValueError("FDE references an unknown CIE")
            if rec + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field_off = p + 8
            field_va = base_va + (field_off - base_off)
            init = struct.unpack_from("<i", data, field_off)[0] + field_va
            rng = struct.unpack_from("<I", data, field_off + 4)[0]
            _range_pair(init, init + rng, "FDE range")
            if init in seen_starts:
                raise ValueError("duplicate FDE start: %#x" % init)
            seen_starts.add(init)
            fdes.append((init, init + rng))
        p = rec_end
    fdes.sort()
    return fdes


def sections(node):
    return _elf_sections(node)[1]


def _priors_fingerprint(root, cand):
    """Content fingerprint for the HL_PRIORS_CACHE validation.

    Hashing the bytes (not just path+size+mtime) means a same-size edit
    to a prior records.json invalidates the cache instead of silently
    reusing stale priors, even if the mtime is preserved.
    """
    fp = []
    for d in cand:
        try:
            with open(d, "rb") as f:
                raw = f.read()
            fp.append([os.path.relpath(d, os.path.dirname(root)),
                       hashlib.sha256(raw).hexdigest()])
        except Exception:
            pass
    return fp


def main(argv=()):
    if type(argv) not in (list, tuple) or argv:
        print("usage: python3 tools/node115_" + NAME + ".py", file=sys.stderr)
        return 2
    _validate_tables()
    node = read(BIN)
    check("binary size 105896032", len(node) == 105896032, str(len(node)))
    check("binary sha256",
          hashlib.sha256(node).hexdigest() ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

    rec = _read_records(read(os.path.join(PACKET, "records.json")))
    check("records base", rec["base"] ==
          "05bc2de303c05525b71e7e257426e741bc66a390")

    fdes = parse_eh_frame(node)
    check("total FDEs 135313", len(fdes) == 135313, str(len(fdes)))
    starts = [a for a, _ in fdes]
    i = bisect.bisect_left(starts, START)
    check("target FDE start", i < len(fdes) and fdes[i][0] == START)
    check("target FDE end", i < len(fdes) and fdes[i][1] == END)
    check("target FDE size 1064", END - START == 1064)
    prev = fdes[i - 1]
    nxt = fdes[i + 1]
    check("prev FDE 0x63c2e80..0x63c2f00",
          prev == (0x63C2E80, 0x63C2F00), str(prev))
    check("prev gap 0", START - prev[1] == 0)
    gap = node[toff(prev[1]):toff(START)]
    check("gap bytes all cc", gap == b"\xcc" * 0, gap.hex())
    check("next FDE 0x63c3330..0x63c349b",
          nxt == (0x63C3330, 0x63C349B), str(nxt))
    check("next padding 8", nxt[0] - END == 8)
    pad = node[toff(END):toff(nxt[0])]
    check("next padding bytes all cc", pad == b"\xcc" * 8, pad.hex())
    check("no overlap with 0x63ed090 exclusion",
          END <= 0x63ED090 or START >= 0x63ED862)
    check("no overlap with 0x63ef8e0 exclusion",
          END <= 0x63EF8E0 or START >= 0x63EFBA2)

    hexb = read(os.path.join(PACKET, NAME + ".hex"))
    check("hex exhibit raw bytes 1064", len(hexb) == 1064, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])

    obj = _decode_text(read(os.path.join(
        PACKET, NAME + ".objdump.txt")), "objdump exhibit")
    lines = strict_lines(obj)
    check("strict lines 230", len(lines) == 230, str(len(lines)))
    calls = [l for l in lines if re.search(r"\tcall\s", l)]
    check("call lines 10", len(calls) == 10, str(len(calls)))
    rets = [l for l in lines if re.search(r"\tret\s*$", l)]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63c30cf", [addr_of(l) for l in rets] == [0x63C30CF],
          str([addr_of(l) for l in rets]))

    def call_targets(lines):
        out = []
        for l in lines:
            m = re.search(r"\tcall\s+([0-9a-f]+)", l)
            if m:
                out.append((addr_of(l), int(m.group(1), 16)))
        return out

    ct = call_targets(calls)
    check("call rel32 targets",
          ct == [(0x63C2FA3, 0x63BE550), (0x63C2FD7, 0x63F17B0),
                 (0x63C3068, 0x63D6690), (0x63C3086, 0x63F0B70),
                 (0x63C30D0, 0x63D7BD0), (0x63C30ED, 0x63D9880),
                 (0x63C314C, 0x63D6880), (0x63C3163, 0x63BF680),
                 (0x63C3319, 0x63D9700), (0x63C3323, 0x63F0D70)],
          str(ct))
    bti = [a for a, t in ct if t == 0x63D9880]
    check("bti sites", bti == [0x63C30ED], str(bti))
    miss = [a for a, t in ct if t == 0x63D9700]
    check("lu-miss sites", miss == [0x63C3319], str(miss))
    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 1", len(bsr) == 1, str(len(bsr)))
    check("bsr site 0x63c31a1", [addr_of(l) for l in bsr] == [0x63C31A1],
          str([addr_of(l) for l in bsr]))
    locks = [(mnemonic_of(l), operands_of(l)) for l in lines
             if mnemonic_of(l) == "lock"]
    check("lock lines 0", len(locks) == 0, str(locks))

    by_addr = {addr_of(l): l for l in lines}
    # Entry register mapping + frame.
    check("entry rdx to r14",
          "mov" in by_addr[0x63C2F08] and "%rdx,%r14" in by_addr[0x63C2F08])
    check("entry rcx to r13",
          "mov" in by_addr[0x63C2F0D] and "%rcx,%r13" in by_addr[0x63C2F0D])
    check("entry rsi to r12",
          "mov" in by_addr[0x63C2F12] and "%rsi,%r12" in by_addr[0x63C2F12])
    check("entry rdi to rbp",
          "mov" in by_addr[0x63C2F16] and "%rdi,%rbp" in by_addr[0x63C2F16])
    check("entry r8 to rbx",
          "mov" in by_addr[0x63C2F1A] and "%r8,%rbx" in by_addr[0x63C2F1A])
    check("frame sub 0x1a8 rsp",
          "sub" in by_addr[0x63C2F1D] and "$0x1a8,%rsp" in by_addr[0x63C2F1D])
    check("canary at 0x198 rsp",
          "0x198(%rsp)" in by_addr[0x63C2F2D])
    check("entry xor eax",
          "xor" in by_addr[0x63C2F35] and "%eax,%eax" in by_addr[0x63C2F35])
    # Init-guard (first 1-raw caller with one): flag byte 0x67125f0.
    check("init-guard cmpb 0x67125f0",
          "cmpb" in by_addr[0x63C2F37] and "67125f0" in by_addr[0x63C2F37])
    check("init-guard jne to helper block",
          "jne" in by_addr[0x63C2F3E] and "63c30d0" in by_addr[0x63C2F3E])
    check("init helper call 0x63d7bd0",
          "call" in by_addr[0x63C30D0] and "63d7bd0" in by_addr[0x63C30D0])
    check("init helper re-lea table base",
          "lea" in by_addr[0x63C30D5] and "0x1b0(%rbp),%r15" in by_addr[0x63C30D5])
    check("init helper re-test rbp",
          "test" in by_addr[0x63C30DC] and "%rbp,%rbp" in by_addr[0x63C30DC])
    check("init helper jne rejoin walk",
          "jne" in by_addr[0x63C30DF] and "63c2f54" in by_addr[0x63C30DF])
    check("table base lea 0x1b0 rbp",
          "lea" in by_addr[0x63C2F44] and "0x1b0(%rbp),%r15" in by_addr[0x63C2F44])
    # Null-context site + bti block.
    check("null-context test rbp",
          "test" in by_addr[0x63C2F4B] and "%rbp,%rbp" in by_addr[0x63C2F4B])
    check("null-context je to site block",
          "je" in by_addr[0x63C2F4E] and "63c30e5" in by_addr[0x63C2F4E])
    check("site lea 0x10 rsp in block",
          "lea" in by_addr[0x63C30E5] and "0x10(%rsp),%r15" in by_addr[0x63C30E5])
    check("site mov r15 to rdi",
          "mov" in by_addr[0x63C30EA] and "%r15,%rdi" in by_addr[0x63C30EA])
    check("site rejoin jmp 0x63c2f54",
          "jmp" in by_addr[0x63C30F2] and "63c2f54" in by_addr[0x63C30F2])
    check("site block is exactly lea/mov/call/jmp",
          [mnemonic_of(by_addr[a]) for a in
           sorted(a for a in by_addr if 0x63C30E5 <= a <= 0x63C30F2)] ==
          ["lea", "mov", "call", "jmp"],
          str([hex(a) for a in sorted(a for a in by_addr
               if 0x63C30E5 <= a <= 0x63C30F2)]))
    check("site block has no save/restore",
          not any("0x8(%rsp)" in by_addr[a] or "0x18(%rsp)" in by_addr[a]
                  for a in [0x63C30E5, 0x63C30EA, 0x63C30ED, 0x63C30F2]))
    check("bti table temp 0x10 rsp referenced once",
          sum(1 for l in lines if "0x10(%rsp)" in l) == 1,
          str([l for l in lines if "0x10(%rsp)" in l]))
    check("no rep stos in FDE",
          not any("rep" in l and "stos" in l for l in lines))

    # Jump closure: exactly one outside target, the tail jump.
    jmps = []
    for l in lines:
        m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|jno|js|jns|jp|jnp)\s+([0-9a-f]+)", l)
        if m:
            jmps.append((addr_of(l), int(m.group(2), 16)))
    check("jump lines 31", len(jmps) == 31, str(len(jmps)))
    outside = [(a, t) for a, t in jmps
               if not (START <= t < END)]
    check("jump closure exactly one outside (tail jump)",
          outside == [(0x63C3132, 0x63D72B0)], str(outside))
    check("tail jump target 0x63d72b0",
          "63d72b0" in by_addr[0x63C3132])
    tg = [a for a, t in jmps if t == 0x63C30E5]
    check("block 0x63c30e5 single je entry", tg == [0x63C2F4E], str(tg))

    # Walk (single).
    check("walk key mov r12 to rax",
          "mov" in by_addr[0x63C2F54] and "%r12,%rax" in by_addr[0x63C2F54])
    check("walk key mov r12 to rcx",
          "mov" in by_addr[0x63C2F57] and "%r12,%rcx" in by_addr[0x63C2F57])
    check("walk top shr 0x1a",
          "shr" in by_addr[0x63C2F5A] and "$0x1a,%rax" in by_addr[0x63C2F5A])
    check("walk high bits and",
          "and" in by_addr[0x63C2F5E] and "$0xffffffffc0000000,%rcx" in by_addr[0x63C2F5E])
    check("walk top and 0xf0",
          "and" in by_addr[0x63C2F65] and "$0xf0,%eax" in by_addr[0x63C2F65])
    check("walk add table r15",
          "add" in by_addr[0x63C2F6A] and "%r15,%rax" in by_addr[0x63C2F6A])
    check("walk top load",
          "mov" in by_addr[0x63C2F6D] and "(%rax),%rdi" in by_addr[0x63C2F6D])
    check("walk top compare",
          "cmp" in by_addr[0x63C2F70] and "%rdi,%rcx" in by_addr[0x63C2F70])
    check("walk mismatch jne scan",
          "jne" in by_addr[0x63C2F73] and "63c31e0" in by_addr[0x63C2F73])
    check("walk second level shr 0x9",
          "shr" in by_addr[0x63C2F79] and "$0x9,%r12" in by_addr[0x63C2F79])
    check("walk second level and 0x1ffff8",
          "and" in by_addr[0x63C2F7D] and "$0x1ffff8,%r12d" in by_addr[0x63C2F7D])
    check("walk second level add table entry",
          "add" in by_addr[0x63C2F84] and "0x8(%rax),%r12" in by_addr[0x63C2F84])
    check("walk second level mov r12 to rax",
          "mov" in by_addr[0x63C2F88] and "%r12,%rax" in by_addr[0x63C2F88])
    check("walk second level loaded into r12",
          "mov" in by_addr[0x63C2F8B] and "(%rax),%r12" in by_addr[0x63C2F8B])

    # Extract (shl/sar 0x10, then straight into the helper call).
    check("extract mov r14 to rdx",
          "mov" in by_addr[0x63C2F8E] and "%r14,%rdx" in by_addr[0x63C2F8E])
    check("extract mov rbx to rsi",
          "mov" in by_addr[0x63C2F91] and "%rbx,%rsi" in by_addr[0x63C2F91])
    check("extract shl 0x10 r12",
          "shl" in by_addr[0x63C2F94] and "$0x10,%r12" in by_addr[0x63C2F94])
    check("extract sar 0x10 r12",
          "sar" in by_addr[0x63C2F98] and "$0x10,%r12" in by_addr[0x63C2F98])
    check("extract and mask",
          "and" in by_addr[0x63C2F9C] and "$0xffffffffffffff80,%r12" in by_addr[0x63C2F9C])
    check("extract mov r12 to rdi",
          "mov" in by_addr[0x63C2FA0] and "%r12,%rdi" in by_addr[0x63C2FA0])
    check("extract helper call 0x63be550",
          "call" in by_addr[0x63C2FA3] and "63be550" in by_addr[0x63C2FA3])

    # Size class (first 1-raw caller with a size class): three paths,
    # all store the class to 0x8(%rsp), consumed as r8d at 0x63c2ff8.
    check("size cmp 0x1000",
          "cmp" in by_addr[0x63C2FA8] and "$0x1000,%r13" in by_addr[0x63C2FA8])
    check("size ja bsr path",
          "ja" in by_addr[0x63C2FAF] and "63c3178" in by_addr[0x63C2FAF])
    check("small path lea byte table 0x67277c0",
          "lea" in by_addr[0x63C2FB5] and "67277c0" in by_addr[0x63C2FB5])
    check("small path lea 0x7",
          "lea" in by_addr[0x63C2FBC] and "0x7(%r13),%r11" in by_addr[0x63C2FBC])
    check("small path shr 0x3",
          "shr" in by_addr[0x63C2FC0] and "$0x3,%r11" in by_addr[0x63C2FC0])
    check("small path movzbl byte table",
          "movzbl" in by_addr[0x63C2FC4] and "(%r15,%r11,1),%edi" in by_addr[0x63C2FC4])
    check("small path store class 0x8 rsp",
          "mov" in by_addr[0x63C2FC9] and "%edi,0x8(%rsp)" in by_addr[0x63C2FC9])
    check("bsr path movabs threshold",
          "movabs" in by_addr[0x63C3178] and "$0x7000000000000000,%rcx" in by_addr[0x63C3178])
    check("bsr path cmp threshold",
          "cmp" in by_addr[0x63C3182] and "%r13,%rcx" in by_addr[0x63C3182])
    check("bsr path jb huge",
          "jb" in by_addr[0x63C3185] and "63c3220" in by_addr[0x63C3185])
    check("bsr path lea 2x-1",
          "lea" in by_addr[0x63C318B] and "-0x1(%r13,%r13,1),%rax" in by_addr[0x63C318B])
    check("bsr site 0x63c31a1",
          "bsr" in by_addr[0x63C31A1] and "%rax,%r8" in by_addr[0x63C31A1])
    check("bsr path store class 0x8 rsp",
          "mov" in by_addr[0x63C31CC] and "%r10d,0x8(%rsp)" in by_addr[0x63C31CC])
    check("bsr path jmp trylock",
          "jmp" in by_addr[0x63C31D1] and "63c2fcd" in by_addr[0x63C31D1])
    check("huge path movl 0xe8 class",
          "movl" in by_addr[0x63C3220] and "$0xe8,0x8(%rsp)" in by_addr[0x63C3220])
    check("huge path jmp trylock",
          "jmp" in by_addr[0x63C3228] and "63c2fcd" in by_addr[0x63C3228])
    check("size class consumed as r8d",
          "mov" in by_addr[0x63C2FF8] and "0x8(%rsp),%r8d" in by_addr[0x63C2FF8])
    check("no size table 0x6727a00 read",
          not any("0x6727a00" in l for l in lines))
    check("no node table 0x65096c0 read",
          not any("0x65096c0" in l for l in lines))
    check("no node table 0x6511780 read",
          not any("0x6511780" in l for l in lines))

    # Trylock-guarded update.
    check("trylock mutex load rbx",
          "mov" in by_addr[0x63C2FCD] and "(%rbx),%rax" in by_addr[0x63C2FCD])
    check("trylock mutex load rax",
          "mov" in by_addr[0x63C2FD0] and "(%rax),%r15" in by_addr[0x63C2FD0])
    check("trylock mutex lea 0x40 r15",
          "lea" in by_addr[0x63C2FD3] and "0x40(%r15),%rdi" in by_addr[0x63C2FD3])
    check("trylock call is pthread_mutex_trylock",
          "pthread_mutex_trylock" in by_addr[0x63C2FD7])
    check("trylock result test eax",
          "test" in by_addr[0x63C2FDC] and "%eax,%eax" in by_addr[0x63C2FDC])
    check("trylock failure jne lock-wait block",
          "jne" in by_addr[0x63C2FDE] and "63c3160" in by_addr[0x63C2FDE])
    check("lock-wait mov r15 to rdi",
          "mov" in by_addr[0x63C3160] and "%r15,%rdi" in by_addr[0x63C3160])
    check("lock-wait call 0x63bf680",
          "call" in by_addr[0x63C3163] and "63bf680" in by_addr[0x63C3163])
    check("lock-wait sets flag byte 1",
          "movb" in by_addr[0x63C3168] and "$0x1,0x68(%r15)" in by_addr[0x63C3168])
    check("lock-wait rejoins locked section",
          "jmp" in by_addr[0x63C316D] and "63c2fe4" in by_addr[0x63C316D])
    check("locked section addq 0x38 r15",
          "addq" in by_addr[0x63C2FE4] and "$0x1,0x38(%r15)" in by_addr[0x63C2FE4])
    check("locked section owner cmp",
          "cmp" in by_addr[0x63C2FE9] and "0x30(%r15),%rbp" in by_addr[0x63C2FE9])
    check("locked section owner je skip",
          "je" in by_addr[0x63C2FED] and "63c2ff8" in by_addr[0x63C2FED])
    check("locked section owner count",
          "addq" in by_addr[0x63C2FEF] and "$0x1,0x28(%r15)" in by_addr[0x63C2FEF])
    check("locked section owner store",
          "mov" in by_addr[0x63C2FF4] and "%rbp,0x30(%r15)" in by_addr[0x63C2FF4])
    check("vector lea 0x6713620",
          "lea" in by_addr[0x63C300D] and "6713620" in by_addr[0x63C300D])
    check("vector lea 0x6713d60",
          "lea" in by_addr[0x63C301E] and "6713d60" in by_addr[0x63C301E])
    check("vector flag cmpb 0x6713601",
          "cmpb" in by_addr[0x63C3025] and "6713601" in by_addr[0x63C3025])
    check("vector paddq 0x20 store",
          "paddq" in by_addr[0x63C3036] and "%xmm0,%xmm2" in by_addr[0x63C3036]
          and "movups" in by_addr[0x63C303E] and "%xmm2,0x20(%rbx)" in by_addr[0x63C303E])
    check("vector paddq 0x30 store",
          "paddq" in by_addr[0x63C303A] and "%xmm3,%xmm1" in by_addr[0x63C303A]
          and "movups" in by_addr[0x63C3042] and "%xmm1,0x30(%rbx)" in by_addr[0x63C3042])
    check("vector flag je skip 0x40 0x50",
          "je" in by_addr[0x63C3046] and "63c3062" in by_addr[0x63C3046])
    check("vector 0x40 0x50 stores",
          "movups" in by_addr[0x63C305A] and "%xmm0,0x40(%rbx)" in by_addr[0x63C305A]
          and "movups" in by_addr[0x63C305E] and "%xmm5,0x50(%rbx)" in by_addr[0x63C305E])
    check("helper 0x63d6690 call",
          "call" in by_addr[0x63C3068] and "63d6690" in by_addr[0x63C3068])
    check("helper result mov al to 0xf rsp",
          "mov" in by_addr[0x63C3077] and "%al,0xf(%rsp)" in by_addr[0x63C3077])
    check("unlock mov rbx deref to rdi",
          "mov" in by_addr[0x63C307B] and "(%rbx),%rdi" in by_addr[0x63C307B])
    check("unlock clears flag byte",
          "movb" in by_addr[0x63C307E] and "$0x0,0x68(%rdi)" in by_addr[0x63C307E])
    check("unlock add 0x40 rdi",
          "add" in by_addr[0x63C3082] and "$0x40,%rdi" in by_addr[0x63C3082])
    check("unlock call is pthread_mutex_unlock",
          "pthread_mutex_unlock" in by_addr[0x63C3086])
    check("post-unlock result test sil",
          "test" in by_addr[0x63C3090] and "%sil,%sil" in by_addr[0x63C3090])
    check("post-unlock nonzero jne helper 0x63d6880 block",
          "jne" in by_addr[0x63C3093] and "63c3140" in by_addr[0x63C3093])
    check("helper 0x63d6880 call",
          "call" in by_addr[0x63C314C] and "63d6880" in by_addr[0x63C314C])
    check("helper 0x63d6880 block args",
          "mov" in by_addr[0x63C3140] and "%r13,%rcx" in by_addr[0x63C3140]
          and "mov" in by_addr[0x63C3143] and "%r14,%rdx" in by_addr[0x63C3143]
          and "mov" in by_addr[0x63C3146] and "%r12,%rsi" in by_addr[0x63C3146]
          and "mov" in by_addr[0x63C3149] and "%rbp,%rdi" in by_addr[0x63C3149])
    check("helper 0x63d6880 block rejoins flag check",
          "jmp" in by_addr[0x63C3151] and "63c3099" in by_addr[0x63C3151])
    check("exit flag lea 0x6717690",
          "lea" in by_addr[0x63C3099] and "6717690" in by_addr[0x63C3099])
    check("exit flag cmpb",
          "cmpb" in by_addr[0x63C30A0] and "$0x0,0x0(%r13)" in by_addr[0x63C30A0])
    check("exit flag nonzero jne tail path",
          "jne" in by_addr[0x63C30A5] and "63c3100" in by_addr[0x63C30A5])

    # Scan (single 8-slot MTF, table+0x100 in r15, key in rcx).
    slot = [0x63C31E0, 0x63C3236, 0x63C3295, 0x63C32A4,
            0x63C32B3, 0x63C32C2, 0x63C32D5, 0x63C32E2]
    check("scan all 8 slot compares are cmp",
          all(mnemonic_of(by_addr[a]) == "cmp" for a in slot),
          str([(hex(a), mnemonic_of(by_addr[a])) for a in slot
               if mnemonic_of(by_addr[a]) != "cmp"]))
    check("scan reversed-operand slots 5 and 6",
          [a for a in slot
           if operands_of(by_addr[a]).startswith("%rcx,")] == [0x63C32C2, 0x63C32D5],
          str([(hex(a), operands_of(by_addr[a])) for a in slot
               if operands_of(by_addr[a]).startswith("%rcx,")]))
    check("scan slot 7 compares memory directly",
          "cmp" in by_addr[0x63C32E2] and "0x170(%r15),%rcx" in by_addr[0x63C32E2])
    check("scan slot 0 hit mov top entry",
          "mov" in by_addr[0x63C31E9] and "%rdi,0x100(%r15)" in by_addr[0x63C31E9])
    check("scan slot 0 hit swaps top entry",
          "mov" in by_addr[0x63C31FB] and "%rdi,0x108(%r15)" in by_addr[0x63C31FB])
    check("scan slot 0 hit shr key",
          "shr" in by_addr[0x63C3202] and "$0x9,%r12" in by_addr[0x63C3202])
    check("scan slot 0 hit stores masked key",
          "mov" in by_addr[0x63C3206] and "%rcx,(%rax)" in by_addr[0x63C3206])
    check("scan slot 0 hit recomputes second level",
          "lea" in by_addr[0x63C3214] and "(%rdx,%r12,1),%rax" in by_addr[0x63C3214])
    check("scan slot 0 hit rejoins second-level deref",
          "jmp" in by_addr[0x63C3218] and "63c2f8b" in by_addr[0x63C3218])
    check("scan slot 1 jne slot 2",
          "jne" in by_addr[0x63C323D] and "63c328f" in by_addr[0x63C323D])
    check("scan slots 2-6 je shared mtf",
          all("je" in by_addr[a] and "63c323f" in by_addr[a] for a in
              [0x63C329C, 0x63C32AB, 0x63C32BA, 0x63C32C9, 0x63C32DC]),
          str([(hex(a), by_addr[a]) for a in
               [0x63C329C, 0x63C32AB, 0x63C32BA, 0x63C32C9, 0x63C32DC]
               if "63c323f" not in by_addr[a]]))
    check("scan slot 7 jne lu-miss",
          "jne" in by_addr[0x63C32E9] and "63c3300" in by_addr[0x63C32E9])
    check("scan slot 7 hit sets index 7",
          "mov" in by_addr[0x63C32EB] and "$0x7,%r8d" in by_addr[0x63C32EB])
    check("scan slot 7 hit jmp shared mtf",
          "jmp" in by_addr[0x63C32F1] and "63c323f" in by_addr[0x63C32F1])
    check("scan shared mtf rejoins slot 0 block",
          "jmp" in by_addr[0x63C328A] and "63c3202" in by_addr[0x63C328A])

    # Lu-miss site.
    check("lu-miss lea rsi 0x6511a00 bss",
          "lea" in by_addr[0x63C3300] and "6511a00" in by_addr[0x63C3300])
    check("lu-miss r9d 0",
          "xor" in by_addr[0x63C3307] and "%r9d,%r9d" in by_addr[0x63C3307])
    check("lu-miss rcx entry key",
          "mov" in by_addr[0x63C330A] and "%r12,%rcx" in by_addr[0x63C330A])
    check("lu-miss rcx r12 provenance: entry rsi, writes only on match/hit paths",
          sorted(a for a in by_addr
                 if a < 0x63C3300
                 and _strip_strict(operands_of(by_addr[a]), "right").endswith(("%r12", "%r12d"))
                 and mnemonic_of(by_addr[a]) in
                 ("mov", "shr", "shl", "sar", "and", "add", "lea", "sub",
                  "xor", "movabs")) ==
          [0x63C2F12, 0x63C2F79, 0x63C2F7D, 0x63C2F84, 0x63C2F8B,
           0x63C2F94, 0x63C2F98, 0x63C2F9C, 0x63C3202, 0x63C3209],
          str([hex(a) for a in sorted(a for a in by_addr
               if a < 0x63C3300
               and _strip_strict(operands_of(by_addr[a]), "right").endswith(("%r12", "%r12d"))
               and mnemonic_of(by_addr[a]) in
               ("mov", "shr", "shl", "sar", "and", "add", "lea", "sub",
                "xor", "movabs"))]))
    check("lu-miss rdx scan table r15",
          "mov" in by_addr[0x63C330D] and "%r15,%rdx" in by_addr[0x63C330D])
    check("lu-miss r8d 1",
          "mov" in by_addr[0x63C3310] and "$0x1,%r8d" in by_addr[0x63C3310])
    check("lu-miss rdi context rbp",
          "mov" in by_addr[0x63C3316] and "%rbp,%rdi" in by_addr[0x63C3316])
    check("lu-miss rejoin jmp 0x63c2f8b",
          "jmp" in by_addr[0x63C331E] and "63c2f8b" in by_addr[0x63C331E])

    # Exits: ret path + tail-jump path; canary on both.
    check("ret path canary check sub fs",
          "sub" in by_addr[0x63C30AF] and "%fs:0x28" in by_addr[0x63C30AF])
    check("ret path canary fail jne to stack_chk_fail",
          "jne" in by_addr[0x63C30B8] and "63c3323" in by_addr[0x63C30B8])
    check("tail path canary check sub fs",
          "sub" in by_addr[0x63C3108] and "%fs:0x28" in by_addr[0x63C3108])
    check("tail path canary fail jne to stack_chk_fail",
          "jne" in by_addr[0x63C3111] and "63c3323" in by_addr[0x63C3111])
    check("ret path add rsp epilogue",
          "add" in by_addr[0x63C30BE] and "$0x1a8,%rsp" in by_addr[0x63C30BE])
    check("tail path add rsp epilogue",
          "add" in by_addr[0x63C311B] and "$0x1a8,%rsp" in by_addr[0x63C311B])
    check("tail path mov class to esi",
          "mov" in by_addr[0x63C3117] and "0x8(%rsp),%esi" in by_addr[0x63C3117])
    check("tail path mov r14 to rdx",
          "mov" in by_addr[0x63C3122] and "%r14,%rdx" in by_addr[0x63C3122])
    check("tail path mov rbp to rdi",
          "mov" in by_addr[0x63C3125] and "%rbp,%rdi" in by_addr[0x63C3125])
    eax_writes = [addr_of(l) for l in lines
                  if "%eax" in l and mnemonic_of(l) in
                  ("xor", "and", "mov", "movl", "add", "sub", "or", "lea")]
    check("eax writes exact list",
          eax_writes == [0x63C2F35, 0x63C2F65],
          str([hex(a) for a in eax_writes]))


    # .bss + rela counts through the validated sections() reader.
    secs = sections(node)
    bss = secs.get(".bss")
    check("bss section present", bss is not None)
    check("bss is NOBITS", bss is not None and bss[1] == 8,
          str(bss[1]) if bss else "")
    check("bss section 0x64ffe40..0x6728924",
          bss is not None and bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924,
          str(bss))
    for _a in (0x6511A00, 0x67125F0, 0x6713601, 0x6713620, 0x6713D60,
               0x6717690, 0x67277C0):
        check("0x%x inside .bss" % _a,
              bss is not None and bss[3] <= _a < bss[3] + bss[5])
    dyn = secs.get(".rela.dyn")
    plt = secs.get(".rela.plt")
    if dyn is None or plt is None or dyn[5] % 24 or plt[5] % 24:
        raise ValueError("rela sections are not exact 24-byte entries")
    dyn_total = dyn[5] // 24
    plt_total = plt[5] // 24
    rel_count = 0
    for j in range(dyn_total):
        rtype = struct.unpack_from("<Q", node, dyn[4] + j * 24 + 8)[0] & 0xFFFFFFFF
        if rtype == 8:
            rel_count += 1
    check("rela.dyn total 60723", dyn_total == 60723, str(dyn_total))
    check("rela.dyn RELATIVE 59534", rel_count == 59534, str(rel_count))
    check("rela.plt 278", plt_total == 278, str(plt_total))

    # raw-e8 census: scan .text for e8 with rel32 target 0x63d9880
    text_sec = secs.get(".text")
    if text_sec is None:
        raise ValueError("ELF image has no .text section")
    tva, toff_sec, tsize = text_sec[3], text_sec[4], text_sec[5]
    tbytes = node[toff_sec:toff_sec + tsize]
    counts = {}
    pos = tbytes.find(b"\xe8")
    while pos != -1:
        if pos + 5 <= len(tbytes):
            rel = struct.unpack_from("<i", tbytes, pos + 1)[0]
            if tva + pos + 5 + rel == 0x63D9880:
                va = tva + pos
                k = bisect.bisect_right(starts, va) - 1
                if k >= 0 and fdes[k][0] <= va < fdes[k][1]:
                    counts[fdes[k][0]] = counts.get(fdes[k][0], 0) + 1
        pos = tbytes.find(b"\xe8", pos + 1)
    tiers = {}
    for v in counts.values():
        tiers[v] = tiers.get(v, 0) + 1
    check("raw-e8 total 108", sum(counts.values()) == 108,
          str(sum(counts.values())))
    check("raw-e8 tiers",
          tiers == {10: 1, 8: 1, 6: 2, 5: 1, 4: 8, 2: 12, 1: 17},
          str(tiers))
    check("this FDE raw 1", counts.get(START, 0) == 1,
          str(counts.get(START, 0)))

    # survey consistency: 17 candidates, 1 exclusion, #214 overlap real
    survey = rec.get("survey", {})
    cands = survey.get("candidates", [])
    check("survey candidates 17", len(cands) == 17, str(len(cands)))
    excluded = [c for c in cands if "EXCLUDED" in c.get("status", "")]
    check("survey exclusions 1", len(excluded) == 1,
          str([c["start"] for c in excluded]))
    check("survey excluded candidate is 0x63adf40",
          excluded and excluded[0]["start"] == "0x63adf40")
    nn_ranges = []
    nn_skipped = []
    for d in prior_corpus.paths(ROOT, os.path.join('*lu-nextnode*', 'records.json')):
        try:
            with open(d, "rb") as f:
                collect_ranges(_parse_json(f.read(), "nextnode records"), nn_ranges, nn_skipped)
        except Exception:
            pass
    check("survey exclusion overlaps #214 claim",
          any(0x63ADF40 < b and a < 0x63AE252 for a, b in nn_ranges),
          str(nn_ranges[:5]))

    # disjointness over every exhibit range
    mine = []
    skipped = []
    collect_ranges(rec, mine, skipped)
    check("exhibit ranges collected", len(mine) >= 1, str(len(mine)))
    check("0 skipped records", len(skipped) == 0, str(skipped[:3]))
    priors = []
    pskipped = []
    # Prior collection is I/O-bound (~3 min per verifier run: hundreds of
    # records.json reads). An optional fingerprint-validated cache
    # (HL_PRIORS_CACHE) reuses it across runs in one build: the fingerprint
    # is the sorted (relative path, sha256) of every candidate file, so
    # any content change -- even a same-size edit with the mtime
    # preserved -- invalidates it. Without the env var the verifier
    # always collects fresh; the cache never changes the verdict, only
    # the wall time. The tests set it and additionally assert the priors
    # count, so an empty/corrupt cache cannot pass vacuously.
    cand = sorted(prior_corpus.paths(ROOT, os.path.join('*', 'records.json')))
    cand = [os.path.normpath(d) for d in cand
            if SLUG not in os.path.normpath(d)
            and os.path.normpath(PACKET) not in os.path.normpath(d)]
    fp = _priors_fingerprint(ROOT, cand)
    cache_path = os.environ.get("HL_PRIORS_CACHE")
    used_cache = False
    if cache_path:
        try:
            with open(cache_path, "rb") as f:
                cache = _parse_json(f.read(), "priors cache")
            cached = _cache_entries(cache, fp)
            if cached is not None:
                priors, pskipped = cached
                used_cache = True
        except Exception:
            used_cache = False
    if not used_cache:
        for d in cand:
            try:
                with open(d, "rb") as f:
                    collect_ranges(_parse_json(f.read(), "prior records"), priors, pskipped)
            except Exception:
                pskipped.append(("prior", os.path.basename(
                    os.path.dirname(d))))
        if cache_path:
            try:
                with open(cache_path, "w") as f:
                    json.dump({"fingerprint": fp, "priors": priors,
                               "pskipped": pskipped}, f)
            except Exception:
                pass
    check("pinned public prior corpus", prior_corpus.is_verified(ROOT), str(len(priors)))
    mine_set = set(mine)
    bad = []
    for m in mine_set:
        for p in priors:
            if m[0] < p[1] and p[0] < m[1]:
                bad.append((m, p))
                break
    check("disjointness NONE", not bad, str(bad[:3]))
    print("priors scanned: %d" % len(priors))

    # slug uniqueness: committed tree + worktree scan, same packet excluded
    slug_hit = False
    try:
        out = subprocess.run(["git", "ls-tree", "HEAD", "--name-only",
                              "research/work-items/"],
                             cwd=ROOT, capture_output=True, text=True,
                             timeout=60)
        if SLUG in out.stdout.split():
            slug_hit = True
    except Exception:
        pass
    if not slug_hit:
        for d in prior_corpus.paths(ROOT, SLUG):
            dnorm = os.path.normpath(d)
            if os.path.normpath(PACKET) in dnorm:
                continue
            same_window = False
            try:
                with open(os.path.join(d, "records.json"), "rb") as f:
                    r2 = _parse_json(f.read(), "slug records")
                ranges2 = []
                collect_ranges(r2, ranges2, [])
                if (START, END) in ranges2:
                    same_window = True
            except Exception:
                pass
            if not same_window:
                slug_hit = True
    check("slug unique", not slug_hit)

    # MANIFEST
    man = _decode_text(read(os.path.join(PACKET, "MANIFEST.sha256")),
                       "MANIFEST.sha256")
    entries = _manifest_entries(man)
    ok = True
    for h, name in entries:
        if hashlib.sha256(read(os.path.join(PACKET, name))).hexdigest() != h:
            ok = False
            break
    check("MANIFEST hashes", ok)
    check("MANIFEST excludes itself",
          all(name != "MANIFEST.sha256" for _h, name in entries))
    check("MANIFEST entries 5", len(entries) == 5, str(len(entries)))
    check("MANIFEST names are the 5 packet files",
          sorted(name for _h, name in entries) ==
          ["EVIDENCE.md", "README.md", NAME + ".hex",
           NAME + ".objdump.txt", "records.json"],
          str(sorted(name for _h, name in entries)))

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    if FAILURES:
        for f in FAILURES:
            print("FAILED: " + f)
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
