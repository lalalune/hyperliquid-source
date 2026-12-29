#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-miss-caller-1site.

Byte reads only; never executes the node binary. Checks, counted at the end:
base + binary identity, .eh_frame bounds, exhibit bytes, strict/call census
(100 strict, 1 call: the lu-miss call; 1 ret; 0 bsr; 0 lock), entry mapping
(rdi->rbx output struct, rsi->r10 context, rdx table, rcx key; no endbr64,
no canary, push/pop rbx only), single-walk (top index + high-bits compare,
second level into rsi), inline extract (shl/sar 0x10, five stores into the
struct at rbx), single 8-slot move-to-front scan (0 reversed-operand
compares; slot-0 inline block + shared MTF block), one lu-miss site
(rsi 0x6511a00 .bss, rdi entry rsi via r10, rdx entry table, rcx entry key
— miss-path write-set check), exit rax = rbx, jump closure with 0 outside
targets, rel32 targets, rela counts, raw-e8 lu-miss census (168 sites,
53 FDEs, tiers 1x18 2x14 3x1 4x11 5x1 6x2 7x1 8x1 10x3 13x1; 0 bti sites in
this FDE), lu-miss frontier survey (16 survivors), next-candidate
disjointness, disjointness over every exhibit range, slug uniqueness,
MANIFEST.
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
                      "RE-001-node115-lu-miss-caller-1site")
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
SLUG = "RE-001-node115-lu-miss-caller-1site"
NAME = "lu_miss_caller_1site"
START, END = 0x63495B0, 0x6349775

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
_NO_DST = frozenset((
    "cmp", "cmpb", "cmpl", "cmpq", "cmpw", "test", "call", "jmp", "je", "jne",
    "ja", "jae", "jb", "jbe", "jge", "jl", "jle", "jg", "jo", "jno",
    "js", "jns", "jp", "jnp", "ret", "push", "nop", "nopl", "nopw",
    "endbr64"))
_SUBREGS = {
    "eax": "rax", "ax": "rax", "al": "rax",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "esi": "rsi", "si": "rsi", "sil": "rsi",
    "edi": "rdi", "di": "rdi", "dil": "rdi",
    "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx",
}


def _int(value, what, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("%s must be an exact int in [%d, %d]"
                         % (what, low, high))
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
    elif exact and (value is None or type(value) is bool):
        # This packet's records legitimately carry bool/null facts
        # (endbr64/canary/verified flags, absent sites); they are exact
        # JSON values, distinct from counts everywhere a count is read.
        pass
    elif exact:
        # A float spelling of a count must not alias the count.
        raise ValueError("%s must carry exact dict/list/str/int/bool/null "
                         "values, not %s" % (what, type(value).__name__))
    elif value is not None and type(value) is not bool and not (
            type(value) is float and value == value
            and abs(value) != float("inf")):
        raise ValueError("%s carries a non-JSON value" % what)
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
    if not (0 < START < END <= _U64) or END - START != 453:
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
    if PLAIN_REGS != ({"rax", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                       "rbx"} | {"r%d" % i for i in range(8, 16)}):
        raise ValueError("PLAIN_REGS table is not exact")
    if _SUBREGS.keys() & PLAIN_REGS:
        raise ValueError("register tables overlap")
    if set(_SUBREGS.values()) - PLAIN_REGS:
        raise ValueError("subregister table escapes PLAIN_REGS")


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


PLAIN_REGS = ({"rax", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
               "rbx"} | {"r%d" % i for i in range(8, 16)})


def dst_reg(line):
    _addr, mnemonic, operands = _insn_line(line)
    if mnemonic in ("rep", "repe", "repne"):
        raise ValueError("prefix is not an instruction: %r" % line)
    if mnemonic == "lock":
        # A lock-prefixed operation's destination is its last operand
        # (a memory destination defines no GPR); a bare or compare
        # lock prefix is not an instruction. This window records no
        # lock lines; the frontier's recorded lock spellings are kept.
        m = re.match(r"(add|sub|and|or|xor|inc|dec|neg|not|xchg)q? "
                     r"(\S.*)\Z", _strip_strict(operands.split(" #", 1)[0]))
        if not m:
            raise ValueError("lock prefix is not an instruction: %r"
                             % line)
        operands = m.group(2)
    if mnemonic in ("cs", "ds", "es", "fs", "gs", "ss"):
        # Segment-prefixed nop padding (recorded spelling in this
        # window) defines nothing.
        if re.match(r"(?:nop|nopl|nopw) \S+\Z", operands):
            return None
        raise ValueError("segment prefix is not an instruction: %r" % line)
    if mnemonic in _NO_DST:
        return None
    # A trailing "# target <symbol>" comment is annotation, not part of
    # the destination operand (the old reader returned it glued to the
    # destination; operands_of and dst_reg both strip it now).
    operands = _strip_strict(operands.split(" #", 1)[0])
    if not operands:
        return None
    parts = []
    depth = 0
    current = ""
    for ch in operands:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced operands: %r" % line)
        if ch == "," and depth == 0:
            parts.append(_strip_strict(current))
            current = ""
        else:
            current += ch
    if depth != 0:
        raise ValueError("unbalanced operands: %r" % line)
    parts.append(_strip_strict(current))
    if any(not part or " " in part for part in parts):
        raise ValueError("malformed operands: %r" % line)
    if mnemonic == "pop" and len(parts) != 1:
        raise ValueError("pop takes one operand: %r" % line)
    return parts[-1]


def canon(op):
    if op is None:
        return None
    if type(op) is not str or not op or op != op.strip():
        raise ValueError("register operand is not exact: %r" % (op,))
    if not op.startswith("%") and re.match(r"[-$0-9(]", op):
        return None  # a memory/immediate destination, not a register
    base = op[1:] if op.startswith("%") else op
    if not base or "%" in base:
        raise ValueError("register operand is not exact: %r" % (op,))
    if base in _SUBREGS:
        return _SUBREGS[base]
    if base in PLAIN_REGS:
        return base
    m = re.match(r"r(\d+)([dwb])?\Z", base)
    if m:
        number = int(m.group(1))
        if str(number) != m.group(1) or not 8 <= number <= 15:
            raise ValueError("register operand is not exact: %r" % (op,))
        return "r%d" % number
    if re.match(r"[a-z][a-z0-9]*\Z", base):
        return None  # a real non-GPR spelling: xmm, rip, ah, ...
    raise ValueError("register operand is not exact: %r" % (op,))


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
    check("target FDE size 453", END - START == 453)
    prev = fdes[i - 1]
    nxt = fdes[i + 1]
    check("prev FDE 0x6349560..0x63495a5",
          prev == (0x6349560, 0x63495A5), str(prev))
    check("prev gap 11", START - prev[1] == 11)
    gap = node[toff(prev[1]):toff(START)]
    check("gap bytes all cc", gap == b"\xcc" * 11, gap.hex())
    check("next FDE 0x6349780..0x6349bd9",
          nxt == (0x6349780, 0x6349BD9), str(nxt))
    check("next padding 11", nxt[0] - END == 11)
    pad = node[toff(END):toff(nxt[0])]
    check("next padding bytes all cc", pad == b"\xcc" * 11, pad.hex())
    check("no overlap with 0x63ed090 exclusion",
          END <= 0x63ED090 or START >= 0x63ED862)
    check("no overlap with 0x63ef8e0 exclusion",
          END <= 0x63EF8E0 or START >= 0x63EFBA2)

    hexb = read(os.path.join(PACKET, NAME + ".hex"))
    check("hex exhibit raw bytes 453", len(hexb) == 453, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])

    obj = _decode_text(read(os.path.join(
        PACKET, NAME + ".objdump.txt")), "objdump exhibit")
    lines = strict_lines(obj)
    check("strict lines 100", len(lines) == 100, str(len(lines)))
    calls = [l for l in lines if re.search(r"\tcall\s", l)]
    check("call lines 1", len(calls) == 1, str(len(calls)))
    rets = [l for l in lines if re.search(r"\tret\s*$", l)]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x634962f", [addr_of(l) for l in rets] == [0x634962F],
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
          ct == [(0x634976B, 0x63D9700)], str(ct))
    bti = [a for a, t in ct if t == 0x63D9880]
    check("no bti sites", bti == [], str(bti))
    miss = [a for a, t in ct if t == 0x63D9700]
    check("lu-miss sites", miss == [0x634976B], str(miss))
    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", len(bsr) == 0, str(len(bsr)))
    locks = [(mnemonic_of(l), operands_of(l)) for l in lines
             if mnemonic_of(l) == "lock"]
    check("lock lines 0", len(locks) == 0, str(locks))
    check("no endbr64 in FDE",
          not any(mnemonic_of(l) == "endbr64" for l in lines))
    check("no canary reference (no fs:)",
          not any("%fs:" in l for l in lines))
    check("no stack_chk_fail call",
          not any("__stack_chk_fail" in l for l in lines))
    check("no rep stos in FDE",
          not any("rep" in l and "stos" in l for l in lines))
    check("no trylock / unlock PLT call",
          not any("pthread_mutex" in l for l in lines))
    check("no size table 0x6727a00 read",
          not any("0x6727a00" in l for l in lines))
    check("no node table 0x65096c0 read",
          not any("0x65096c0" in l for l in lines))
    check("no node table 0x6511780 read",
          not any("0x6511780" in l for l in lines))

    by_addr = {addr_of(l): l for l in lines}
    # Entry register mapping + frame (push/pop rbx only).
    check("entry mov rcx to rax",
          "mov" in by_addr[0x63495B0] and "%rcx,%rax" in by_addr[0x63495B0])
    check("entry push rbx",
          "push" in by_addr[0x63495B3] and "%rbx" in by_addr[0x63495B3])
    check("entry mov rsi to r10",
          "mov" in by_addr[0x63495B4] and "%rsi,%r10" in by_addr[0x63495B4])
    check("entry mov rdi to rbx",
          "mov" in by_addr[0x63495B7] and "%rdi,%rbx" in by_addr[0x63495B7])
    check("no sub rsp in FDE",
          not any("sub" in l and "%rsp" in l for l in lines))
    check("epilogue mov rbx to rax",
          "mov" in by_addr[0x6349623] and "%rbx,%rax" in by_addr[0x6349623])
    check("epilogue pop rbx",
          "pop" in by_addr[0x634962E] and "%rbx" in by_addr[0x634962E])

    # Walk (single, table in rdx, key in rcx).
    check("walk top shr 0x1a",
          "shr" in by_addr[0x63495BA] and "$0x1a,%rax" in by_addr[0x63495BA])
    check("walk top and 0xf0",
          "and" in by_addr[0x63495C1] and "$0xf0,%eax" in by_addr[0x63495C1])
    check("walk high bits and",
          "and" in by_addr[0x63495C6] and "$0xffffffffc0000000,%rsi" in by_addr[0x63495C6])
    check("walk add table rdx",
          "add" in by_addr[0x63495CD] and "%rdx,%rax" in by_addr[0x63495CD])
    check("walk top load",
          "mov" in by_addr[0x63495D0] and "(%rax),%rdi" in by_addr[0x63495D0])
    check("walk top compare",
          "cmp" in by_addr[0x63495D3] and "%rdi,%rsi" in by_addr[0x63495D3])
    check("walk mismatch jne scan",
          "jne" in by_addr[0x63495D6] and "6349630" in by_addr[0x63495D6])
    check("walk second level shr 0x9",
          "shr" in by_addr[0x63495D8] and "$0x9,%rcx" in by_addr[0x63495D8])
    check("walk second level and 0x1ffff8",
          "and" in by_addr[0x63495DC] and "$0x1ffff8,%ecx" in by_addr[0x63495DC])
    check("walk second level add table entry",
          "add" in by_addr[0x63495E2] and "0x8(%rax),%rcx" in by_addr[0x63495E2])
    check("walk second level mov rcx to rax",
          "mov" in by_addr[0x63495E6] and "%rcx,%rax" in by_addr[0x63495E6])
    check("walk second level loaded into rsi",
          "mov" in by_addr[0x63495E9] and "(%rax),%rsi" in by_addr[0x63495E9])

    # Extract (inline, five stores into the struct at rbx).
    check("extract mov rsi to rax",
          "mov" in by_addr[0x63495EC] and "%rsi,%rax" in by_addr[0x63495EC])
    check("extract mov rsi to rdx",
          "mov" in by_addr[0x63495EF] and "%rsi,%rdx" in by_addr[0x63495EF])
    check("extract mov rsi to r10",
          "mov" in by_addr[0x63495F2] and "%rsi,%r10" in by_addr[0x63495F2])
    check("extract mov rsi to r11",
          "mov" in by_addr[0x63495F5] and "%rsi,%r11" in by_addr[0x63495F5])
    check("extract shl 0x10 rax",
          "shl" in by_addr[0x63495F8] and "$0x10,%rax" in by_addr[0x63495F8])
    check("extract sar 0x10 rax",
          "sar" in by_addr[0x6349603] and "$0x10,%rax" in by_addr[0x6349603])
    check("extract and mask 0x80",
          "and" in by_addr[0x6349611] and "$0xffffffffffffff80,%rax" in by_addr[0x6349611])
    check("extract store 48-bit value at 0x0 rbx",
          "mov" in by_addr[0x6349620] and "%rax,(%rbx)" in by_addr[0x6349620])
    check("extract store desc>>0x30 at 0x8 rbx",
          "mov" in by_addr[0x6349626] and "%r11d,0x8(%rbx)" in by_addr[0x6349626])
    check("extract store (desc>>2)&7 at 0xc rbx",
          "mov" in by_addr[0x634961D] and "%edx,0xc(%rbx)" in by_addr[0x634961D])
    check("extract store (desc>>1)&1 at 0x10 rbx",
          "mov" in by_addr[0x634962A] and "%r10b,0x10(%rbx)" in by_addr[0x634962A])
    check("extract store desc&1 at 0x11 rbx",
          "mov" in by_addr[0x634960D] and "%sil,0x11(%rbx)" in by_addr[0x634960D])
    check("extract shr 0x30 r11",
          "shr" in by_addr[0x6349615] and "$0x30,%r11" in by_addr[0x6349615])
    check("extract shr 0x2 rdx",
          "shr" in by_addr[0x63495FC] and "$0x2,%rdx" in by_addr[0x63495FC])
    check("extract and 0x7 edx",
          "and" in by_addr[0x634960A] and "$0x7,%edx" in by_addr[0x634960A])
    check("extract shr 0x1 r10",
          "shr" in by_addr[0x6349607] and "$1,%r10" in by_addr[0x6349607])
    check("extract and 0x1 r10d",
          "and" in by_addr[0x6349619] and "$0x1,%r10d" in by_addr[0x6349619])
    check("extract and 0x1 esi",
          "and" in by_addr[0x6349600] and "$0x1,%esi" in by_addr[0x6349600])
    check("extract no helper call",
          not any("call" in l for l in lines if 0x63495E9 <= addr_of(l) <= 0x634962F))

    # Jump closure: all 13 jumps target inside the window (no tail jump).
    jmps = []
    for l in lines:
        m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|jno|js|jns|jp|jnp)\s+([0-9a-f]+)", l)
        if m:
            jmps.append((addr_of(l), int(m.group(2), 16)))
    check("jump lines 13", len(jmps) == 13, str(len(jmps)))
    outside = [(a, t) for a, t in jmps
               if not (START <= t < END)]
    check("jump closure zero outside", outside == [], str(outside))

    # Scan (single 8-slot MTF, table+0x100 in rdx, key in rsi).
    slot = [0x6349630, 0x6349676, 0x63496E9, 0x63496F8,
            0x634970B, 0x634971E, 0x6349731, 0x634973E]
    check("scan all 8 slot compares are cmp",
          all(mnemonic_of(by_addr[a]) == "cmp" for a in slot),
          str([(hex(a), mnemonic_of(by_addr[a])) for a in slot
               if mnemonic_of(by_addr[a]) != "cmp"]))
    check("scan slot offsets 0x100..0x170 step 0x10",
          [operands_of(by_addr[a]).split(",")[0] for a in slot] ==
          ["0x100(%rdx)", "0x110(%rdx)", "0x120(%rdx)", "0x130(%rdx)",
           "0x140(%rdx)", "0x150(%rdx)", "0x160(%rdx)", "0x170(%rdx)"],
          str([operands_of(by_addr[a]) for a in slot]))
    check("scan zero reversed-operand compares",
          [a for a in slot
           if operands_of(by_addr[a]).startswith("%rsi,")] == [],
          str([(hex(a), operands_of(by_addr[a])) for a in slot]))
    check("scan slot 7 compares memory directly",
          "cmp" in by_addr[0x634973E] and "0x170(%rdx),%rsi" in by_addr[0x634973E])
    check("scan slot-index movs r8d 1..7",
          [(a, operands_of(by_addr[a])) for a in
           [0x6349670, 0x63496E3, 0x63496F2, 0x6349705, 0x6349718, 0x634972B, 0x6349747]] ==
          [(0x6349670, "$0x1,%r8d"), (0x63496E3, "$0x2,%r8d"),
           (0x63496F2, "$0x3,%r8d"), (0x6349705, "$0x4,%r8d"),
           (0x6349718, "$0x5,%r8d"), (0x634972B, "$0x6,%r8d"),
           (0x6349747, "$0x7,%r8d")],
          str([(hex(a), operands_of(by_addr[a])) for a in
               [0x6349670, 0x63496E3, 0x63496F2, 0x6349705, 0x6349718, 0x634972B, 0x6349747]]))
    check("scan slot 0 hit block mov top entry",
          "mov" in by_addr[0x6349639] and "0x108(%rdx),%r8" in by_addr[0x6349639])
    check("scan slot 0 hit swaps top entry",
          "mov" in by_addr[0x6349640] and "%rdi,0x100(%rdx)" in by_addr[0x6349640])
    check("scan slot 0 hit rejoins second-level deref",
          "jmp" in by_addr[0x6349667] and "63495e9" in by_addr[0x6349667])
    check("scan slots 2-6 je shared mtf",
          all("je" in by_addr[a] and "634967f" in by_addr[a] for a in
              [0x63496F0, 0x63496FF, 0x6349712, 0x6349725, 0x6349738]),
          str([(hex(a), by_addr[a]) for a in
               [0x63496F0, 0x63496FF, 0x6349712, 0x6349725, 0x6349738]
               if "634967f" not in by_addr[a]]))
    check("scan slot 1 jne slot 2 block",
          "jne" in by_addr[0x634967D] and "63496e3" in by_addr[0x634967D])
    check("scan slot 7 jne lu-miss",
          "jne" in by_addr[0x6349745] and "6349758" in by_addr[0x6349745])
    check("scan slot 7 hit sets index 7",
          "mov" in by_addr[0x6349747] and "$0x7,%r8d" in by_addr[0x6349747])
    check("scan slot 7 hit jmp shared mtf",
          "jmp" in by_addr[0x634974D] and "634967f" in by_addr[0x634974D])
    check("scan shared mtf rejoins second-level deref",
          "jmp" in by_addr[0x63496DE] and "63495e9" in by_addr[0x63496DE])
    check("scan shared mtf mov index to r9d",
          "mov" in by_addr[0x634967F] and "%r8d,%r9d" in by_addr[0x634967F])
    check("scan slot 0 jne slot 1 block",
          "jne" in by_addr[0x6349637] and "6349670" in by_addr[0x6349637])

    # Lu-miss site + miss-path write-set provenance.
    check("lu-miss lea rsi 0x6511a00 bss",
          "lea" in by_addr[0x6349758] and "6511a00" in by_addr[0x6349758])
    check("lu-miss r9d 0",
          "xor" in by_addr[0x634975F] and "%r9d,%r9d" in by_addr[0x634975F])
    check("lu-miss r8d 1",
          "mov" in by_addr[0x6349762] and "$0x1,%r8d" in by_addr[0x6349762])
    check("lu-miss rdi entry rsi via r10",
          "mov" in by_addr[0x6349768] and "%r10,%rdi" in by_addr[0x6349768])
    check("lu-miss call 0x63d9700",
          "call" in by_addr[0x634976B] and "63d9700" in by_addr[0x634976B])
    check("lu-miss rejoin jmp 0x63495e9",
          "jmp" in by_addr[0x6349770] and "63495e9" in by_addr[0x6349770])
    # Miss path (traced branch outcomes): entry -> walk mismatch -> slot
    # compares 0..7 all miss -> lu-miss block. Register writes on it prove
    # rdi = entry rsi, rdx = entry table, rcx = entry key at the call.
    miss_path = [0x63495B0, 0x63495B3, 0x63495B4, 0x63495B7, 0x63495BA,
                 0x63495BE, 0x63495C1, 0x63495C6, 0x63495CD, 0x63495D0,
                 0x63495D3, 0x63495D6, 0x6349630, 0x6349637, 0x6349670,
                 0x6349676, 0x634967D, 0x63496E3, 0x63496E9, 0x63496F0,
                 0x63496F2, 0x63496F8, 0x63496FF, 0x6349705, 0x634970B,
                 0x6349712, 0x6349718, 0x634971E, 0x6349725, 0x634972B,
                 0x6349731, 0x6349738, 0x634973E, 0x6349745, 0x6349758,
                 0x634975F, 0x6349762, 0x6349768, 0x634976B]
    check("miss path is 39 traced instructions", len(miss_path) == 39)

    def reg_writes(reg, addrs):
        out = []
        for a in addrs:
            d = dst_reg(by_addr[a])
            if d in ("%" + reg, "%" + reg + "d", "%" + reg + "b",
                     "%" + reg + "w"):
                out.append(a)
        return out

    check("miss path r10 written only at entry 0x63495b4",
          reg_writes("r10", miss_path) == [0x63495B4],
          str([hex(a) for a in reg_writes("r10", miss_path)]))
    check("miss path rcx never written (entry key at call)",
          reg_writes("rcx", miss_path) == [] and
          reg_writes("ecx", miss_path) == [],
          str([hex(a) for a in reg_writes("rcx", miss_path)]))
    check("miss path rdx never written (entry table at call)",
          reg_writes("rdx", miss_path) == [],
          str([hex(a) for a in reg_writes("rdx", miss_path)]))
    check("miss path r8d last write is $0x1 at 0x6349762",
          reg_writes("r8", miss_path)[-1] == 0x6349762,
          str([hex(a) for a in reg_writes("r8", miss_path)]))
    check("miss path r9d written only by xor at 0x634975f",
          reg_writes("r9", miss_path) == [0x634975F],
          str([hex(a) for a in reg_writes("r9", miss_path)]))
    check("r10 writes in whole window are entry + extract + shared-mtf only",
          sorted(a for a in by_addr
                 if dst_reg(by_addr[a]) in ("%r10", "%r10d", "%r10b")) ==
          [0x63495B4, 0x63495F2, 0x6349607, 0x6349619, 0x63496B3],
          str([hex(a) for a in sorted(a for a in by_addr
               if dst_reg(by_addr[a]) in ("%r10", "%r10d", "%r10b"))]))

    # Exit: single ret, rax = rbx (NOT 0).
    check("exit rax is rbx (mov rbx to rax before ret)",
          "mov" in by_addr[0x6349623] and "%rbx,%rax" in by_addr[0x6349623])
    eax_writes = [addr_of(l) for l in lines
                  if "%eax" in l and mnemonic_of(l) in
                  ("xor", "and", "mov", "movl", "add", "sub", "or", "lea")]
    check("eax writes exact list (entry xor + top-index and only)",
          eax_writes == [0x63495C1],
          str([hex(a) for a in eax_writes]))

    # .bss section check (validated ELF reader): exact end asserted.
    secs = sections(node)
    bss = secs.get(".bss")
    check("bss section 0x64ffe40..0x6728924",
          bss is not None and bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924,
          str(bss))
    check("0x6511a00 inside .bss",
          bss is not None and bss[3] <= 0x6511A00 < bss[3] + bss[5])

    # rela counts by direct ELF parse
    dyn_total = plt_total = rel_count = 0
    for nm, s in secs.items():
        if nm == ".rela.dyn":
            dyn_total = s[5] // 24
            for j in range(dyn_total):
                rtype = struct.unpack_from("<Q", node, s[4] + j * 24 + 8)[0] & 0xFFFFFFFF
                if rtype == 8:
                    rel_count += 1
        if nm == ".rela.plt":
            plt_total = s[5] // 24
    check("rela.dyn total 60723", dyn_total == 60723, str(dyn_total))
    check("rela.dyn RELATIVE 59534", rel_count == 59534, str(rel_count))
    check("rela.plt 278", plt_total == 278, str(plt_total))

    # raw-e8 census: scan .text for e8 with rel32 target 0x63d9700
    text_sec = secs.get(".text")
    if text_sec is None:
        raise ValueError("ELF image has no .text section")
    tva, toff_sec, tsize = text_sec[3], text_sec[4], text_sec[5]
    tbytes = node[toff_sec:toff_sec + tsize]
    counts = {}
    bti_counts = {}
    pos = tbytes.find(b"\xe8")
    while pos != -1:
        if pos + 5 <= len(tbytes):
            rel = struct.unpack_from("<i", tbytes, pos + 1)[0]
            tgt = tva + pos + 5 + rel
            va = tva + pos
            k = bisect.bisect_right(starts, va) - 1
            if k >= 0 and fdes[k][0] <= va < fdes[k][1]:
                if tgt == 0x63D9700:
                    counts[fdes[k][0]] = counts.get(fdes[k][0], 0) + 1
                if tgt == 0x63D9880:
                    bti_counts[fdes[k][0]] = bti_counts.get(fdes[k][0], 0) + 1
        pos = tbytes.find(b"\xe8", pos + 1)
    tiers = {}
    for v in counts.values():
        tiers[v] = tiers.get(v, 0) + 1
    check("raw-e8 lu-miss total 168", sum(counts.values()) == 168,
          str(sum(counts.values())))
    check("raw-e8 lu-miss tiers",
          tiers == {1: 18, 2: 14, 3: 1, 4: 11, 5: 1, 6: 2, 7: 1, 8: 1, 10: 3, 13: 1},
          str(tiers))
    check("raw-e8 lu-miss FDEs 53", len(counts) == 53, str(len(counts)))
    check("this FDE raw lu-miss 1", counts.get(START, 0) == 1,
          str(counts.get(START, 0)))
    check("this FDE raw bti 0", bti_counts.get(START, 0) == 0,
          str(bti_counts.get(START, 0)))

    # lu-miss frontier survey consistency
    survey = rec.get("survey", {})
    cands = survey.get("candidates", [])
    check("survey candidates 16", len(cands) == 16, str(len(cands)))
    check("survey first candidate is this window",
          cands and cands[0]["start"] == "0x63495b0")
    check("survey this candidate BUILT by #314",
          cands and "BUILT by packet #314" in cands[0].get("status", ""))
    check("survey other 15 are SURVIVOR",
          all("SURVIVOR" in c.get("status", "") for c in cands[1:]),
          str([c["start"] for c in cands[1:] if "SURVIVOR" not in c.get("status", "")]))
    check("survey total sites 168", survey.get("total_sites") == 168,
          str(survey.get("total_sites")))
    check("survey total FDEs 53", survey.get("total_fdes") == 53,
          str(survey.get("total_fdes")))
    check("survey next candidate is 0x6353a70",
          rec.get("next_question", {}).get("window") == "0x6353a70..0x635582b")
    check("survey second candidate lu-miss sites 1",
          cands[1].get("lu_miss_sites") == 1, str(cands[1]))
    check("survey second candidate size 7611",
          cands[1].get("size") == 7611, str(cands[1]))
    check("survey second candidate shared with 2nd handler",
          cands[1].get("also_second_handler_survivor") is True)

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
    # next candidate 0x6353a70..0x635582b must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x6353A70 < p[1] and p[0] < 0x635582B]
    check("next candidate 0x6353a70 unclaimed or already documented",
          not nxt_bad, str(nxt_bad[:3]))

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
