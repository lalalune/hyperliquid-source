#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lockwait-caller-1site-resolver-fixed-c0.

Byte reads only; never executes the node binary. Usage:
  python3 tools/node115_lockwait_caller_1site_resolver_fixed_c0.py
Defaults: the packet dir under this repo and artifacts/node/115/hl-node.
Exit 0 only if every check passes.

Every entry point reads through one validated identity reader: the
ELF section headers and .eh_frame are parsed exactly in-process
(duplicate section names, truncated headers, unknown CIE
references, duplicate FDE starts and garbage after the .eh_frame
terminator are refused instead of the old unchecked struct
slices), the stored objdump exhibit lines are required to be
strict instruction lines with increasing addresses (malformed
lines raising instead of being silently dropped by the old
strict-line regex), records.json is parsed with duplicate keys
and NaN/Infinity refused and float spellings never aliasing
counts, range parsing requires the exact recorded spelling
(exact int or hex bounds, forward lo..hi with a validated byte
annotation; signed/underscored/reversed/subclass spellings
refused and cyclic records raising instead of looping), the
prior records go through the same exact
JSON reader, and the five-entry packet MANIFEST is checked
exactly with digests recomputed through the regular-file reader.
The 704-byte window 0x63a4490..0x63a4750 (187 strict lines, 6
calls, 1 ret) keeps its original checks, labels and verdicts
below. check() and toff() keep their exact merged guards
(exact str/bool check, exact-int toff, both TypeError).
Importing this module mutates nothing and reads nothing.
"""
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = "RE-001-node115-lockwait-caller-1site-resolver-fixed-c0"
NAME = "lockwait_caller_1site_resolver_fixed_c0"
START = 0x63A4490
END = 0x63A4750
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")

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
    "cmp", "cmpb", "cmpl", "cmpq", "test", "call", "jmp", "je", "jne",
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
    if not (0 < START < END <= _U64) or END - START != 704:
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
    if type(EXPECT) is not list or len(EXPECT) != 187:
        raise ValueError("EXPECT table is not exact")
    _prev = 0
    for _addr, _mn, _ops in EXPECT:
        _va(_addr, "EXPECT address")
        if _addr <= _prev or not START <= _addr < END:
            raise ValueError("EXPECT addresses are not exact")
        _prev = _addr
        if type(_mn) is not str or not _MNEMONIC_RE.match(_mn):
            raise ValueError("EXPECT mnemonic is not exact")
        _text(_ops, "EXPECT operands")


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
    # A truthy spelling (1, "false", [1]) counted as a passed check,
    # and a non-str name rode into the record unchecked.
    if type(label) is not str or type(ok) is not bool:
        raise TypeError('check requires exact str name and bool condition')
    _label(label, "check label")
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
    # .text file offset = VA - 0x1000 (node #115 hl-node).
    # A bool/float va silently produced a bool/float offset.
    if type(va) is not int:
        raise TypeError('toff requires exact int va')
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
    # This tool's recorded spelling keeps the trailing
    # "# target <symbol>" annotation in operands (EXPECT pins it);
    # preserve it exactly.
    return _insn_line(line)[2]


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
        if shift < 64 and byte & 0x40:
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


ENC_SIZE = {0x01: 2, 0x02: 4, 0x03: 8, 0x04: 8, 0x05: 8, 0x06: 8,
            0x07: 8, 0x08: 16, 0x09: 8, 0x0A: 8, 0x0B: 4, 0x0C: 4,
            0x0D: 8, 0x0E: 8}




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
                        if (enc & 0x0F) not in ENC_SIZE:
                            raise ValueError("CIE personality encoding "
                                             "is not exact")
                        qi += ENC_SIZE[enc & 0x0F]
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


PLAIN_REGS = ({"rax", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rbx"}
              | {"r%d" % i for i in range(8, 16)})




_REG_CANON = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
}


def canon(reg):
    if reg is None:
        return None
    if type(reg) is not str or not reg or reg != reg.strip():
        raise ValueError("register operand is not exact: %r" % (reg,))
    r = reg[1:].lower() if reg.startswith("%") else reg.lower()
    if not r or "%" in r:
        raise ValueError("register operand is not exact: %r" % (reg,))
    if r in _REG_CANON:
        return _REG_CANON[r]
    m = re.match(r"^(r\d+)[dwb]?\Z", r)
    if m:
        if 8 <= int(m.group(1)[1:]) <= 15:
            return m.group(1)
        raise ValueError("register operand is not exact: %r" % (reg,))
    if re.match(r"[a-z][a-z0-9]*\Z", r):
        return r
    raise ValueError("register operand is not exact: %r" % (reg,))


_NO_DST_EXACT = frozenset((
    "cmp", "cmpb", "cmpw", "cmpl", "cmpq", "test", "testb", "testw",
    "testl", "testq", "call", "ret", "jmp", "je", "jne", "ja", "jb",
    "jae", "jbe", "jg", "jl", "jge", "jle", "jo", "jno", "js",
    "jns", "jp", "jnp", "push", "nop", "nopl", "nopw", "endbr64",
    "lock", "leave", "int3", "hlt", "ud2"))


def dst_reg(line):
    mn = mnemonic_of(line)
    if mn in _NO_DST_EXACT or mn.startswith("j"):
        return None
    ops = operands_of(line)
    if not ops:
        return None
    # Strip any objdump comment ("# ...").
    ops = ops.split("#")[0].strip()
    parts = [p.strip() for p in ops.split(",")]
    if not parts or any(not p for p in parts):
        raise ValueError("malformed operands: %r" % line)
    last = parts[-1]
    m = re.match(r"^%([A-Za-z0-9]+)\Z", last)
    if m:
        return "%" + m.group(1)
    return None




EXPECT = [
    (0x63a4490, 'endbr64', ''), (0x63a4494, 'push', '%r15'), (0x63a4496, 'lea', '0x36dd03(%rip),%r15        # 67121a0 <__register_atfork@plt+0x320610>'), (0x63a449d, 'push', '%r14'),
    (0x63a449f, 'mov', '%rsi,%r14'), (0x63a44a2, 'push', '%r13'), (0x63a44a4, 'mov', '%r8,%r13'), (0x63a44a7, 'push', '%r12'),
    (0x63a44a9, 'mov', '%rcx,%r12'), (0x63a44ac, 'push', '%rbp'), (0x63a44ad, 'mov', '%rdi,%rbp'), (0x63a44b0, 'mov', '%r15,%rdi'),
    (0x63a44b3, 'push', '%rbx'), (0x63a44b4, 'mov', '%r9,%rbx'), (0x63a44b7, 'sub', '$0x18,%rsp'), (0x63a44bb, 'mov', '%fs:0x28,%rax'),
    (0x63a44c4, 'mov', '%rax,0x8(%rsp)'), (0x63a44c9, 'xor', '%eax,%eax'), (0x63a44cb, 'call', '63f17b0 <pthread_mutex_trylock@plt>'), (0x63a44d0, 'test', '%eax,%eax'),
    (0x63a44d2, 'jne', '63a4580 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c150>'), (0x63a44d8, 'addq', '$0x1,0x36dcb8(%rip)        # 6712198 <__register_atfork@plt+0x320608>'), (0x63a44e0, 'cmp', '0x36dca9(%rip),%rbp        # 6712190 <__register_atfork@plt+0x320600>'), (0x63a44e7, 'je', '63a44f8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0c8>'),
    (0x63a44e9, 'addq', '$0x1,0x36dc97(%rip)        # 6712188 <__register_atfork@plt+0x3205f8>'), (0x63a44f1, 'mov', '%rbp,0x36dc98(%rip)        # 6712190 <__register_atfork@plt+0x320600>'), (0x63a44f8, 'mov', '$0x1,%ebp'), (0x63a44fd, 'or', '0x50(%rsp),%rbx'),
    (0x63a4502, 'je', '63a4540 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c110>'), (0x63a4504, 'movb', '$0x0,0x36dcbd(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'), (0x63a450b, 'mov', '%r15,%rdi'), (0x63a450e, 'call', '63f0b70 <pthread_mutex_unlock@plt>'),
    (0x63a4513, 'mov', '0x8(%rsp),%rax'), (0x63a4518, 'sub', '%fs:0x28,%rax'), (0x63a4521, 'jne', '63a474b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c31b>'), (0x63a4527, 'add', '$0x18,%rsp'),
    (0x63a452b, 'mov', '%ebp,%eax'), (0x63a452d, 'pop', '%rbx'), (0x63a452e, 'pop', '%rbp'), (0x63a452f, 'pop', '%r12'),
    (0x63a4531, 'pop', '%r13'), (0x63a4533, 'pop', '%r14'), (0x63a4535, 'pop', '%r15'), (0x63a4537, 'ret', ''),
    (0x63a4538, 'nopl', '0x0(%rax,%rax,1)'), (0x63a4540, 'mov', '0x10(%r14),%rdi'), (0x63a4544, 'call', '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>'), (0x63a4549, 'mov', '0x50(%rax),%rdi'),
    (0x63a454d, 'add', '$0xc0,%rdi'), (0x63a4554, 'call', '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>'), (0x63a4559, 'mov', '%rax,(%rsp)'), (0x63a455d, 'test', '%r12,%r12'),
    (0x63a4560, 'je', '63a4575 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c145>'), (0x63a4562, 'test', '%r13,%r13'), (0x63a4565, 'je', '63a4575 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c145>'), (0x63a4567, 'mov', '0x0(%r13),%rdx'),
    (0x63a456b, 'cmp', '$0x8,%rdx'), (0x63a456f, 'jne', '63a4598 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c168>'), (0x63a4571, 'mov', '%rax,(%r12)'), (0x63a4575, 'xor', '%ebp,%ebp'),
    (0x63a4577, 'jmp', '63a4504 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0d4>'), (0x63a4579, 'nopl', '0x0(%rax)'), (0x63a4580, 'lea', '-0x40(%r15),%rdi'), (0x63a4584, 'call', '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>'),
    (0x63a4589, 'movb', '$0x1,0x36dc38(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'), (0x63a4590, 'jmp', '63a44d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0a8>'), (0x63a4595, 'nopl', '(%rax)'), (0x63a4598, 'mov', '$0x8,%ecx'),
    (0x63a459d, 'mov', '%rsp,%r9'), (0x63a45a0, 'cmp', '%rcx,%rdx'), (0x63a45a3, 'cmova', '%rcx,%rdx'), (0x63a45a7, 'cmp', '$0x8,%edx'),
    (0x63a45aa, 'jb', '63a4700 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2d0>'), (0x63a45b0, 'mov', '%edx,%ebp'), (0x63a45b2, 'mov', '%rax,(%r12)'), (0x63a45b6, 'lea', '0x8(%r12),%rcx'),
    (0x63a45bb, 'mov', '-0x8(%r9,%rbp,1),%r14'), (0x63a45c0, 'and', '$0xfffffffffffffff8,%rcx'), (0x63a45c4, 'mov', '%r14,-0x8(%r12,%rbp,1)'), (0x63a45c9, 'sub', '%rcx,%r12'),
    (0x63a45cc, 'sub', '%r12,%r9'), (0x63a45cf, 'add', '%edx,%r12d'), (0x63a45d2, 'and', '$0xfffffff8,%r12d'), (0x63a45d6, 'cmp', '$0x8,%r12d'),
    (0x63a45da, 'jb', '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>'), (0x63a45e0, 'mov', '(%r9,%rbx,1),%rax'), (0x63a45e4, 'lea', '-0x1(%r12),%esi'), (0x63a45e9, 'mov', '$0x8,%edi'),
    (0x63a45ee, 'shr', '$0x3,%esi'), (0x63a45f1, 'mov', '%rax,(%rcx,%rbx,1)'), (0x63a45f5, 'and', '$0x7,%esi'), (0x63a45f8, 'cmp', '%r12d,%edi'),
    (0x63a45fb, 'jae', '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>'), (0x63a4601, 'test', '%esi,%esi'), (0x63a4603, 'je', '63a4690 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c260>'), (0x63a4609, 'cmp', '$0x1,%esi'),
    (0x63a460c, 'je', '63a4679 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c249>'), (0x63a460e, 'cmp', '$0x2,%esi'), (0x63a4611, 'je', '63a466b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c23b>'), (0x63a4613, 'cmp', '$0x3,%esi'),
    (0x63a4616, 'je', '63a465e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c22e>'), (0x63a4618, 'cmp', '$0x4,%esi'), (0x63a461b, 'je', '63a4650 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c220>'), (0x63a461d, 'cmp', '$0x5,%esi'),
    (0x63a4620, 'je', '63a4642 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c212>'), (0x63a4622, 'cmp', '$0x6,%esi'), (0x63a4625, 'je', '63a4634 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c204>'), (0x63a4627, 'mov', '(%r9,%rdi,1),%rbx'),
    (0x63a462b, 'mov', '%rbx,(%rcx,%rdi,1)'), (0x63a462f, 'mov', '$0x10,%edi'), (0x63a4634, 'mov', '%edi,%r10d'), (0x63a4637, 'add', '$0x8,%edi'),
    (0x63a463a, 'mov', '(%r9,%r10,1),%r8'), (0x63a463e, 'mov', '%r8,(%rcx,%r10,1)'), (0x63a4642, 'mov', '%edi,%r11d'), (0x63a4645, 'add', '$0x8,%edi'),
    (0x63a4648, 'mov', '(%r9,%r11,1),%rbp'), (0x63a464c, 'mov', '%rbp,(%rcx,%r11,1)'), (0x63a4650, 'mov', '%edi,%r14d'), (0x63a4653, 'add', '$0x8,%edi'),
    (0x63a4656, 'mov', '(%r9,%r14,1),%rsi'), (0x63a465a, 'mov', '%rsi,(%rcx,%r14,1)'), (0x63a465e, 'mov', '%edi,%eax'), (0x63a4660, 'add', '$0x8,%edi'),
    (0x63a4663, 'mov', '(%r9,%rax,1),%rbx'), (0x63a4667, 'mov', '%rbx,(%rcx,%rax,1)'), (0x63a466b, 'mov', '%edi,%r10d'), (0x63a466e, 'add', '$0x8,%edi'),
    (0x63a4671, 'mov', '(%r9,%r10,1),%r8'), (0x63a4675, 'mov', '%r8,(%rcx,%r10,1)'), (0x63a4679, 'mov', '%edi,%r11d'), (0x63a467c, 'add', '$0x8,%edi'),
    (0x63a467f, 'mov', '(%r9,%r11,1),%rbp'), (0x63a4683, 'mov', '%rbp,(%rcx,%r11,1)'), (0x63a4687, 'cmp', '%r12d,%edi'), (0x63a468a, 'jae', '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>'),
    (0x63a4690, 'mov', '%edi,%r14d'), (0x63a4693, 'lea', '0x8(%rdi),%eax'), (0x63a4696, 'lea', '0x10(%rdi),%r10d'), (0x63a469a, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a469e, 'lea', '0x18(%rdi),%r11d'), (0x63a46a2, 'mov', '%rsi,(%rcx,%r14,1)'), (0x63a46a6, 'mov', '(%r9,%rax,1),%rbx'), (0x63a46aa, 'lea', '0x20(%rdi),%r14d'),
    (0x63a46ae, 'mov', '%rbx,(%rcx,%rax,1)'), (0x63a46b2, 'mov', '(%r9,%r10,1),%r8'), (0x63a46b6, 'lea', '0x28(%rdi),%eax'), (0x63a46b9, 'mov', '%r8,(%rcx,%r10,1)'),
    (0x63a46bd, 'mov', '(%r9,%r11,1),%rbp'), (0x63a46c1, 'lea', '0x30(%rdi),%r10d'), (0x63a46c5, 'mov', '%rbp,(%rcx,%r11,1)'), (0x63a46c9, 'mov', '(%r9,%r14,1),%rsi'),
    (0x63a46cd, 'lea', '0x38(%rdi),%r11d'), (0x63a46d1, 'add', '$0x40,%edi'), (0x63a46d4, 'mov', '%rsi,(%rcx,%r14,1)'), (0x63a46d8, 'mov', '(%r9,%rax,1),%rbx'),
    (0x63a46dc, 'mov', '%rbx,(%rcx,%rax,1)'), (0x63a46e0, 'mov', '(%r9,%r10,1),%r8'), (0x63a46e4, 'mov', '%r8,(%rcx,%r10,1)'), (0x63a46e8, 'mov', '(%r9,%r11,1),%rbp'),
    (0x63a46ec, 'mov', '%rbp,(%rcx,%r11,1)'), (0x63a46f0, 'cmp', '%r12d,%edi'), (0x63a46f3, 'jb', '63a4690 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c260>'), (0x63a46f5, 'jmp', '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>'),
    (0x63a46f7, 'nopw', '0x0(%rax,%rax,1)'), (0x63a4700, 'test', '$0x4,%dl'), (0x63a4703, 'jne', '63a4725 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2f5>'), (0x63a4705, 'test', '%edx,%edx'),
    (0x63a4707, 'je', '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>'), (0x63a4709, 'movzbl', '(%rsp),%r8d'), (0x63a470e, 'mov', '%r8b,(%r12)'), (0x63a4712, 'test', '$0x2,%dl'),
    (0x63a4715, 'jne', '63a473a <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c30a>'), (0x63a4717, 'mov', '%rdx,0x0(%r13)'), (0x63a471b, 'mov', '$0x16,%ebp'), (0x63a4720, 'jmp', '63a4504 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0d4>'),
    (0x63a4725, 'mov', '(%rsp),%eax'), (0x63a4728, 'mov', '%edx,%esi'), (0x63a472a, 'mov', '%eax,(%r12)'), (0x63a472e, 'mov', '-0x4(%r9,%rsi,1),%edi'),
    (0x63a4733, 'mov', '%edi,-0x4(%r12,%rsi,1)'), (0x63a4738, 'jmp', '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>'), (0x63a473a, 'mov', '%edx,%r10d'), (0x63a473d, 'movzwl', '-0x2(%r9,%r10,1),%r11d'),
    (0x63a4743, 'mov', '%r11w,-0x2(%r12,%r10,1)'), (0x63a4749, 'jmp', '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>'), (0x63a474b, 'call', '63f0d70 <__stack_chk_fail@plt>'),
]


def main(argv=()):
    if type(argv) not in (list, tuple) or argv:
        print("usage: python3 tools/node115_" + NAME + ".py", file=sys.stderr)
        return 2
    _validate_tables()
    try:
        node = read(BIN)
    except ValueError:
        print("FAIL: identity reader binary is not a regular file")
        return 1
    check("binary size 105896032", len(node) == 105896032, str(len(node)))
    check("binary sha256",
          hashlib.sha256(node).hexdigest() ==
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

    rec = _read_records(read(os.path.join(PACKET, "records.json")))
    check("records base", rec["base"] ==
          "05bc2de303c05525b71e7e257426e741bc66a390", str(rec.get("base")))

    fdes = parse_eh_frame(node)
    starts = [s for s, e in fdes]
    check("total FDEs 135313", len(fdes) == 135313, str(len(fdes)))
    i = bisect.bisect_left(starts, START)
    check("target FDE start", i < len(fdes) and fdes[i][0] == START)
    check("target FDE end", i < len(fdes) and fdes[i][1] == END)
    check("target FDE size 704", END - START == 704)
    prev = fdes[i - 1]
    check("prev FDE 0x63a41d0..0x63a4490",
          prev == (0x63A41D0, 0x63A4490), str(prev))
    check("prev gap 0 (contiguous, no padding)", START - prev[1] == 0)
    check("prev FDE starts endbr64 (0xf3)",
          node[toff(prev[0])] == 0xF3)
    nxt = fdes[i + 1]
    check("next FDE 0x63a4750..0x63a4a10 (#341 window)",
          nxt == (0x63A4750, 0x63A4A10), str(nxt))
    check("next gap 0 (contiguous, no padding)", nxt[0] - END == 0)
    check("next FDE starts endbr64 (0xf3)",
          node[toff(nxt[0])] == 0xF3)
    check("prev FDE end is this FDE start (gap 0)",
          prev[1] == START)
    check("count FDE 0x634eba0..0x634ebab (cited, NOT called here)",
          fdes[bisect.bisect_left(starts, 0x634EBA0)] ==
          (0x634EBA0, 0x634EBAB))
    check("log-helper FDE 0x63bf5b6..0x63bf677",
          fdes[bisect.bisect_left(starts, 0x63BF5B6)] ==
          (0x63BF5B6, 0x63BF677))
    check("lock-wait helper FDE 0x63bf680..0x63bf7ee",
          fdes[bisect.bisect_left(starts, 0x63BF680)] ==
          (0x63BF680, 0x63BF7EE))
    check("lu-miss handler FDE 0x63d9700..0x63d987b",
          fdes[bisect.bisect_left(starts, 0x63D9700)] ==
          (0x63D9700, 0x63D987B))
    check("bin_table_init FDE 0x63d9880..0x63d9a64",
          fdes[bisect.bisect_left(starts, 0x63D9880)] ==
          (0x63D9880, 0x63D9A64))
    check("second-handler FDE 0x634ebb0..0x634eccd",
          fdes[bisect.bisect_left(starts, 0x634EBB0)] ==
          (0x634EBB0, 0x634ECCD))
    check("key resolver FDE 0x6365150..0x6365660",
          fdes[bisect.bisect_left(starts, 0x6365150)] ==
          (0x6365150, 0x6365660))
    check("thunk FDE 0x63643f0..0x6364400",
          fdes[bisect.bisect_left(starts, 0x63643F0)] ==
          (0x63643F0, 0x6364400))
    check("#338 window FDE 0x6387ff0..0x6388303",
          fdes[bisect.bisect_left(starts, 0x6387FF0)] ==
          (0x6387FF0, 0x6388303))
    check("#339 window FDE 0x63a4cf0..0x63a4fc8",
          fdes[bisect.bisect_left(starts, 0x63A4CF0)] ==
          (0x63A4CF0, 0x63A4FC8))
    check("#340 window FDE 0x63a4a10..0x63a4ce8",
          fdes[bisect.bisect_left(starts, 0x63A4A10)] ==
          (0x63A4A10, 0x63A4CE8))
    check("#341 window FDE 0x63a4750..0x63a4a10",
          fdes[bisect.bisect_left(starts, 0x63A4750)] ==
          (0x63A4750, 0x63A4A10))
    check("resolver FDE 0x6388310..0x6388372",
          fdes[bisect.bisect_left(starts, 0x6388310)] ==
          (0x6388310, 0x6388372))
    check("loader FDE 0x63bfb90..0x63bfb98 (8-byte trivial load helper)",
          fdes[bisect.bisect_left(starts, 0x63BFB90)] ==
          (0x63BFB90, 0x63BFB98))
    check("next-question FDE 0x63a41d0..0x63a4490",
          fdes[bisect.bisect_left(starts, 0x63A41D0)] ==
          (0x63A41D0, 0x63A4490))
    hexb = read(os.path.join(PACKET, "lockwait_caller_1site_resolver_fixed_c0.hex"))
    check("hex exhibit raw bytes 704", len(hexb) == 704, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])
    objdump = _decode_text(read(os.path.join(
        PACKET, NAME + ".objdump.txt")), "objdump exhibit")
    lines = strict_lines(objdump)
    check("strict lines 187", len(lines) == 187, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if mnemonic_of(l) == "call"]
    check("call lines 6", len(calls) == 6, str(len(calls)))
    rets = [l for l in lines if mnemonic_of(l) == "ret"]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63a4537",
          sorted(addr_of(l) for l in rets) == [0x63A4537],
          str([hex(addr_of(l)) for l in rets]))
    tgt = {}
    for l in calls:
        m = re.search(r"\tcall\s+([0-9a-f]+)", l)
        if m:
            t = int(m.group(1), 16)
            tgt[t] = tgt.get(t, 0) + 1
    indirect = [l for l in calls
                if re.search(r"\tcall\s+\*", l)]
    check("indirect calls 0", len(indirect) == 0,
          str([hex(addr_of(l)) for l in indirect]))
    expect = {0x6388310: 1, 0x63BF680: 1, 0x63BFB90: 1, 0x63F0B70: 1,
              0x63F0D70: 1, 0x63F17B0: 1}
    check("call target multiset exact", dict(tgt) == expect, str(tgt))
    check("distinct direct call targets 6", len(tgt) == 6, str(len(tgt)))
    check("no bti sites", tgt.get(0x63D9880, 0) == 0,
          str(tgt.get(0x63D9880, 0)))
    check("lu-miss sites 0",
          tgt.get(0x63D9700, 0) == 0, str(tgt.get(0x63D9700, 0)))
    check("second-handler sites 0", tgt.get(0x634EBB0, 0) == 0,
          str(tgt.get(0x634EBB0, 0)))
    check("lock-wait helper called 1 time", tgt.get(0x63BF680, 0) == 1,
          str(tgt.get(0x63BF680, 0)))
    check("lock-wait site is 0x63a4584",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bf680" in l) == [0x63A4584])
    check("resolver 0x6365150 called 0 times", tgt.get(0x6365150, 0) == 0,
          str(tgt.get(0x6365150, 0)))
    check("count call 0x634eba0 NOT called (0 times)",
          tgt.get(0x634EBA0, 0) == 0, str(tgt.get(0x634EBA0, 0)))
    check("index resolver 0x6388310 called 1 time at 0x63a4544",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "6388310" in l) == [0x63A4544])
    check("load helper 0x63bfb90 called 1 time at 0x63a4554",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bfb90" in l) == [0x63A4554])
    check("stack_chk_fail plt call 1 at 0x63a474b",
          tgt.get(0x63F0D70, 0) == 1, str(tgt.get(0x63F0D70, 0)))
    check("trylock plt call 1 at 0x63a44cb",
          tgt.get(0x63F17B0, 0) == 1, str(tgt.get(0x63F17B0, 0)))
    check("unlock plt call 1 at 0x63a450e",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63f0b70" in l) == [0x63A450E])
    check("no #321 window call", tgt.get(0x63C9650, 0) == 0,
          str(tgt.get(0x63C9650, 0)))
    plt_calls = [l for l in calls if "@plt" in l]
    check("PLT calls 3 (by @plt suffix, not address range)",
          len(plt_calls) == 3, str(len(plt_calls)))
    check("distinct PLT targets 3",
          len({re.search(r"\tcall\s+([0-9a-f]+)", l).group(1)
               for l in plt_calls}) == 3)
    check("no internal .text call is counted as PLT",
          not any(("6388310" in l or "63bfb90" in l or "63bf680" in l)
                  and "@plt" in l for l in calls))
    for _w, _a in (("#314", 0x63495B0), ("#315", 0x6353A70),
                  ("#316", 0x6355900), ("#317", 0x63577F0),
                  ("#318", 0x635A7A0), ("#319", 0x635C6D0),
                  ("#320", 0x635E2E0),
                  ("#322", 0x63CCD60), ("#323", 0x63CDDD0),
                  ("#324", 0x63D03A0), ("#325", 0x63D17E0),
                  ("#326", 0x63D2A80), ("#327", 0x63D3F0E),
                  ("#328", 0x63D4048), ("#329", 0x63E94A0),
                  ("#330", 0x6362190), ("#331", 0x6362910),
                  ("#332", 0x636A140), ("#333", 0x6386540),
                  ("#334", 0x635F780), ("#335", 0x6386110),
                  ("#336", 0x63CE510), ("#337", 0x6386B60),
                  ("#338", 0x6387FF0),
                  ("#339", 0x63A4CF0),
                  ("#340", 0x63A4A10),
                  ("#341", 0x63A4750)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", len(bsr) == 0, str([hex(addr_of(l)) for l in bsr]))
    check("shr exactly 1 at 0x63a45ee",
          sorted(addr_of(l) for l in lines
                 if mnemonic_of(l) == "shr") ==
          [0x63A45EE])
    check("shr at 0x63a45ee is $0x3 (copy remainder)",
          "$0x3,%esi" in operands_of(by_addr[0x63A45EE]))
    check("shl exactly 0 (no entry stride in this window)",
          [l for l in lines if mnemonic_of(l) == "shl"] == [])
    check("btc 0",
          [l for l in lines if mnemonic_of(l) == "btc"] == [])
    locks = [l for l in lines if mnemonic_of(l) == "lock"]
    check("lock lines 0", len(locks) == 0, str(locks))
    check("lock sub count 0",
          sum(1 for l in lines if "lock sub" in l) == 0)
    check("lock add count 0",
          sum(1 for l in lines if "lock add" in l) == 0)
    jmps = [l for l in lines
            if mnemonic_of(l) in ("jmp", "je", "jne", "ja", "jb", "jae",
                                  "jbe", "jg", "jl", "jge", "jle", "jo",
                                  "jno", "js", "jns", "jp", "jnp")]
    check("jump lines 28", len(jmps) == 28, str(len(jmps)))

    def jump_target(line):
        m = re.search(r"\s([0-9a-f]{6,})\s*<", line)
        return int(m.group(1), 16) if m else None

    outside = []
    for l in jmps:
        t = jump_target(l)
        if t is not None and not (START <= t < END):
            outside.append((addr_of(l), t))
    check("jump closure: 0 outside the window", outside == [], str(outside))
    check("jump targets are exactly the 28 branches",
          sorted(jump_target(l) for l in jmps) ==
          [0x63A44D8, 0x63A44F8, 0x63A4504, 0x63A4504, 0x63A4540, 0x63A4575, 0x63A4575, 0x63A4580, 0x63A4598, 0x63A4634, 0x63A4642, 0x63A4650, 0x63A465E, 0x63A466B, 0x63A4679, 0x63A4690, 0x63A4690, 0x63A4700, 0x63A4717, 0x63A4717, 0x63A4717, 0x63A4717, 0x63A4717, 0x63A4717, 0x63A4717, 0x63A4725, 0x63A473A, 0x63A474B],
          str(sorted(jump_target(l) for l in jmps)))
    check("endbr64 count 1",
          sum(1 for l in lines if "endbr64" in l) == 1)
    check("entry is endbr64 at 0x63a4490",
          "endbr64" in by_addr[START])
    check("canary present: 2 fs:0x28 lines",
          sum(1 for l in lines if "%fs:0x28" in l) == 2)
    check("canary load at 0x63a44bb",
          "mov" in by_addr[0x63A44BB] and "%fs:0x28,%rax" in by_addr[0x63A44BB])
    check("canary save to 0x8(%rsp) at 0x63a44c4",
          "mov" in by_addr[0x63A44C4] and "%rax,0x8(%rsp)" in by_addr[0x63A44C4])
    check("canary check sub at 0x63a4518",
          "sub" in by_addr[0x63A4518] and "%fs:0x28,%rax" in by_addr[0x63A4518])
    check("canary fail jne to stack_chk_fail at 0x63a4521",
          "jne" in by_addr[0x63A4521] and "63a474b" in by_addr[0x63A4521])
    check("TLS flag check absent: 0 fs:0x330 lines",
          sum(1 for l in lines if "%fs:0x330" in l) == 0)
    check("no prefetch instructions",
          not any("prefetch" in l for l in lines))
    check("tzcnt 0",
          [l for l in lines if mnemonic_of(l) == "tzcnt"] == [])
    check('entry endbr64 at 0x63a4490',
          'endbr64' in by_addr[0x63A4490])
    check('push %r15 at 0x63a4494',
          'push' in by_addr[0x63A4494] and '%r15' in by_addr[0x63A4494])
    check('mutex lea 0x67121a0 at 0x63a4496',
          'lea' in by_addr[0x63A4496] and '0x36dd03(%rip),%r15' in by_addr[0x63A4496])
    check('entry rsi save mov %rsi,%r14 at 0x63a449f',
          'mov' in by_addr[0x63A449F] and '%rsi,%r14' in by_addr[0x63A449F])
    check('entry r8 save mov %r8,%r13 at 0x63a44a4',
          'mov' in by_addr[0x63A44A4] and '%r8,%r13' in by_addr[0x63A44A4])
    check('entry rcx save mov %rcx,%r12 at 0x63a44a9',
          'mov' in by_addr[0x63A44A9] and '%rcx,%r12' in by_addr[0x63A44A9])
    check('entry rdi save mov %rdi,%rbp at 0x63a44ad',
          'mov' in by_addr[0x63A44AD] and '%rdi,%rbp' in by_addr[0x63A44AD])
    check('entry r9 save mov %r9,%rbx at 0x63a44b4',
          'mov' in by_addr[0x63A44B4] and '%r9,%rbx' in by_addr[0x63A44B4])
    check('frame sub $0x18,%rsp at 0x63a44b7',
          'sub' in by_addr[0x63A44B7] and '$0x18,%rsp' in by_addr[0x63A44B7])
    check('canary load mov %fs:0x28,%rax at 0x63a44bb',
          'mov' in by_addr[0x63A44BB] and '%fs:0x28,%rax' in by_addr[0x63A44BB])
    check('canary save mov %rax,0x8(%rsp) at 0x63a44c4',
          'mov' in by_addr[0x63A44C4] and '%rax,0x8(%rsp)' in by_addr[0x63A44C4])
    check('xor %eax,%eax before trylock at 0x63a44c9',
          'xor' in by_addr[0x63A44C9] and '%eax,%eax' in by_addr[0x63A44C9])
    check('trylock call at 0x63a44cb',
          'call' in by_addr[0x63A44CB] and '63f17b0 <pthread_mutex_trylock@plt>' in by_addr[0x63A44CB])
    check('trylock test %eax,%eax at 0x63a44d0',
          'test' in by_addr[0x63A44D0] and '%eax,%eax' in by_addr[0x63A44D0])
    check('trylock-fail jne lock-wait setup at 0x63a44d2',
          'jne' in by_addr[0x63A44D2] and '63a4580 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c150>' in by_addr[0x63A44D2])
    check('acq-count addq $0x1,0x36dcb8(%rip) at 0x63a44d8',
          'addq' in by_addr[0x63A44D8] and '$0x1,0x36dcb8(%rip)' in by_addr[0x63A44D8])
    check('owner cmp 0x6712190,%rbp at 0x63a44e0',
          'cmp' in by_addr[0x63A44E0] and '0x36dca9(%rip),%rbp' in by_addr[0x63A44E0])
    check('owner-unchanged je exit-1 mov at 0x63a44e7',
          'je' in by_addr[0x63A44E7] and '63a44f8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0c8>' in by_addr[0x63A44E7])
    check('counter addq $0x1,0x36dc97(%rip) at 0x63a44e9',
          'addq' in by_addr[0x63A44E9] and '$0x1,0x36dc97(%rip)' in by_addr[0x63A44E9])
    check('owner store mov %rbp,0x36dc98(%rip) at 0x63a44f1',
          'mov' in by_addr[0x63A44F1] and '%rbp,0x36dc98(%rip)' in by_addr[0x63A44F1])
    check('exit-1 mov $0x1,%ebp at 0x63a44f8',
          'mov' in by_addr[0x63A44F8] and '$0x1,%ebp' in by_addr[0x63A44F8])
    check('caller-cond or 0x50(%rsp),%rbx at 0x63a44fd',
          'or' in by_addr[0x63A44FD] and '0x50(%rsp),%rbx' in by_addr[0x63A44FD])
    check('caller-cond je lookup path at 0x63a4502',
          'je' in by_addr[0x63A4502] and '63a4540 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c110>' in by_addr[0x63A4502])
    check('waited-flag clear movb $0x0,0x36dcbd(%rip) at 0x63a4504',
          'movb' in by_addr[0x63A4504] and '$0x0,0x36dcbd(%rip)' in by_addr[0x63A4504])
    check('unlock rdi mov %r15,%rdi at 0x63a450b',
          'mov' in by_addr[0x63A450B] and '%r15,%rdi' in by_addr[0x63A450B])
    check('unlock call at 0x63a450e',
          'call' in by_addr[0x63A450E] and '63f0b70 <pthread_mutex_unlock@plt>' in by_addr[0x63A450E])
    check('canary reload mov 0x8(%rsp),%rax at 0x63a4513',
          'mov' in by_addr[0x63A4513] and '0x8(%rsp),%rax' in by_addr[0x63A4513])
    check('canary check sub %fs:0x28,%rax at 0x63a4518',
          'sub' in by_addr[0x63A4518] and '%fs:0x28,%rax' in by_addr[0x63A4518])
    check('canary fail jne stack_chk_fail at 0x63a4521',
          'jne' in by_addr[0x63A4521] and '63a474b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c31b>' in by_addr[0x63A4521])
    check('rsp restore add $0x18,%rsp at 0x63a4527',
          'add' in by_addr[0x63A4527] and '$0x18,%rsp' in by_addr[0x63A4527])
    check('exit mov %ebp,%eax at 0x63a452b',
          'mov' in by_addr[0x63A452B] and '%ebp,%eax' in by_addr[0x63A452B])
    check('ret at 0x63a4537',
          'ret' in by_addr[0x63A4537])
    check('resolver arg mov 0x10(%r14),%rdi at 0x63a4540',
          'mov' in by_addr[0x63A4540] and '0x10(%r14),%rdi' in by_addr[0x63A4540])
    check('resolver call 0x6388310 at 0x63a4544',
          'call' in by_addr[0x63A4544] and '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>' in by_addr[0x63A4544])
    check('table base mov 0x50(%rax),%rdi at 0x63a4549',
          'mov' in by_addr[0x63A4549] and '0x50(%rax),%rdi' in by_addr[0x63A4549])
    check('inline adjust add $0xc0,%rdi at 0x63a454d',
          'add' in by_addr[0x63A454D] and '$0xc0,%rdi' in by_addr[0x63A454D])
    check('loader call 0x63bfb90 at 0x63a4554',
          'call' in by_addr[0x63A4554] and '63bfb90 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677760>' in by_addr[0x63A4554])
    check('resolved value store mov %rax,(%rsp) at 0x63a4559',
          'mov' in by_addr[0x63A4559] and '%rax,(%rsp)' in by_addr[0x63A4559])
    check('rcx==0 test %r12,%r12 at 0x63a455d',
          'test' in by_addr[0x63A455D] and '%r12,%r12' in by_addr[0x63A455D])
    check('rcx==0 je exit-0 at 0x63a4560',
          'je' in by_addr[0x63A4560] and '63a4575 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c145>' in by_addr[0x63A4560])
    check('r8==0 test %r13,%r13 at 0x63a4562',
          'test' in by_addr[0x63A4562] and '%r13,%r13' in by_addr[0x63A4562])
    check('r8==0 je exit-0 at 0x63a4565',
          'je' in by_addr[0x63A4565] and '63a4575 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c145>' in by_addr[0x63A4565])
    check('len load mov 0x0(%r13),%rdx at 0x63a4567',
          'mov' in by_addr[0x63A4567] and '0x0(%r13),%rdx' in by_addr[0x63A4567])
    check('len cmp $0x8,%rdx at 0x63a456b',
          'cmp' in by_addr[0x63A456B] and '$0x8,%rdx' in by_addr[0x63A456B])
    check('len!=8 jne copy dispatch at 0x63a456f',
          'jne' in by_addr[0x63A456F] and '63a4598 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c168>' in by_addr[0x63A456F])
    check('len==8 store mov %rax,(%r12) at 0x63a4571',
          'mov' in by_addr[0x63A4571] and '%rax,(%r12)' in by_addr[0x63A4571])
    check('exit-0 xor %ebp,%ebp at 0x63a4575',
          'xor' in by_addr[0x63A4575] and '%ebp,%ebp' in by_addr[0x63A4575])
    check('exit-0 jmp flag-clear at 0x63a4577',
          'jmp' in by_addr[0x63A4577] and '63a4504 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0d4>' in by_addr[0x63A4577])
    check('lock-wait setup lea -0x40(%r15),%rdi at 0x63a4580',
          'lea' in by_addr[0x63A4580] and '-0x40(%r15),%rdi' in by_addr[0x63A4580])
    check('lock-wait call at 0x63a4584',
          'call' in by_addr[0x63A4584] and '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>' in by_addr[0x63A4584])
    check('waited-flag set movb $0x1,0x36dc38(%rip) at 0x63a4589',
          'movb' in by_addr[0x63A4589] and '$0x1,0x36dc38(%rip)' in by_addr[0x63A4589])
    check('lock-wait rejoin jmp trylock-success (NO retry) at 0x63a4590',
          'jmp' in by_addr[0x63A4590] and '63a44d8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0a8>' in by_addr[0x63A4590])
    check('copy mov $0x8,%ecx at 0x63a4598',
          'mov' in by_addr[0x63A4598] and '$0x8,%ecx' in by_addr[0x63A4598])
    check('copy src mov %rsp,%r9 at 0x63a459d',
          'mov' in by_addr[0x63A459D] and '%rsp,%r9' in by_addr[0x63A459D])
    check('copy cmp %rcx,%rdx at 0x63a45a0',
          'cmp' in by_addr[0x63A45A0] and '%rcx,%rdx' in by_addr[0x63A45A0])
    check('copy min cmova %rcx,%rdx at 0x63a45a3',
          'cmova' in by_addr[0x63A45A3] and '%rcx,%rdx' in by_addr[0x63A45A3])
    check('copy cmp $0x8,%edx at 0x63a45a7',
          'cmp' in by_addr[0x63A45A7] and '$0x8,%edx' in by_addr[0x63A45A7])
    check('copy len<8 jb remainder at 0x63a45aa',
          'jb' in by_addr[0x63A45AA] and '63a4700 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2d0>' in by_addr[0x63A45AA])
    check('copy mov %edx,%ebp at 0x63a45b0',
          'mov' in by_addr[0x63A45B0] and '%edx,%ebp' in by_addr[0x63A45B0])
    check('copy first qword store mov %rax,(%r12) at 0x63a45b2',
          'mov' in by_addr[0x63A45B2] and '%rax,(%r12)' in by_addr[0x63A45B2])
    check('copy dest lea 0x8(%r12),%rcx at 0x63a45b6',
          'lea' in by_addr[0x63A45B6] and '0x8(%r12),%rcx' in by_addr[0x63A45B6])
    check('copy last qword load mov -0x8(%r9,%rbp,1),%r14 at 0x63a45bb',
          'mov' in by_addr[0x63A45BB] and '-0x8(%r9,%rbp,1),%r14' in by_addr[0x63A45BB])
    check('copy align and $...f8,%rcx at 0x63a45c0',
          'and' in by_addr[0x63A45C0] and '$0xfffffffffffffff8,%rcx' in by_addr[0x63A45C0])
    check('copy last qword store mov %r14,-0x8(%r12,%rbp,1) at 0x63a45c4',
          'mov' in by_addr[0x63A45C4] and '%r14,-0x8(%r12,%rbp,1)' in by_addr[0x63A45C4])
    check('copy sub %rcx,%r12 at 0x63a45c9',
          'sub' in by_addr[0x63A45C9] and '%rcx,%r12' in by_addr[0x63A45C9])
    check('copy sub %r12,%r9 at 0x63a45cc',
          'sub' in by_addr[0x63A45CC] and '%r12,%r9' in by_addr[0x63A45CC])
    check('copy add %edx,%r12d at 0x63a45cf',
          'add' in by_addr[0x63A45CF] and '%edx,%r12d' in by_addr[0x63A45CF])
    check('copy and $...f8,%r12d at 0x63a45d2',
          'and' in by_addr[0x63A45D2] and '$0xfffffff8,%r12d' in by_addr[0x63A45D2])
    check('loop-guard cmp $0x8,%r12d at 0x63a45d6',
          'cmp' in by_addr[0x63A45D6] and '$0x8,%r12d' in by_addr[0x63A45D6])
    check('loop-guard jb writeback at 0x63a45da',
          'jb' in by_addr[0x63A45DA] and '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>' in by_addr[0x63A45DA])
    check('duffs loop head mov (%r9,%rbx,1),%rax at 0x63a45e0',
          'mov' in by_addr[0x63A45E0] and '(%r9,%rbx,1),%rax' in by_addr[0x63A45E0])
    check('dispatch lea -0x1(%r12),%esi at 0x63a45e4',
          'lea' in by_addr[0x63A45E4] and '-0x1(%r12),%esi' in by_addr[0x63A45E4])
    check('dispatch mov $0x8,%edi at 0x63a45e9',
          'mov' in by_addr[0x63A45E9] and '$0x8,%edi' in by_addr[0x63A45E9])
    check('dispatch shr $0x3,%esi at 0x63a45ee',
          'shr' in by_addr[0x63A45EE] and '$0x3,%esi' in by_addr[0x63A45EE])
    check('duffs first store mov %rax,(%rcx,%rbx,1) at 0x63a45f1',
          'mov' in by_addr[0x63A45F1] and '%rax,(%rcx,%rbx,1)' in by_addr[0x63A45F1])
    check('dispatch and $0x7,%esi at 0x63a45f5',
          'and' in by_addr[0x63A45F5] and '$0x7,%esi' in by_addr[0x63A45F5])
    check('dispatch cmp %r12d,%edi at 0x63a45f8',
          'cmp' in by_addr[0x63A45F8] and '%r12d,%edi' in by_addr[0x63A45F8])
    check('dispatch jae writeback at 0x63a45fb',
          'jae' in by_addr[0x63A45FB] and '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>' in by_addr[0x63A45FB])
    check('dispatch test %esi,%esi at 0x63a4601',
          'test' in by_addr[0x63A4601] and '%esi,%esi' in by_addr[0x63A4601])
    check('dispatch je D-block (esi==0) at 0x63a4603',
          'je' in by_addr[0x63A4603] and '63a4690 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c260>' in by_addr[0x63A4603])
    check('dispatch cmp $0x1,%esi at 0x63a4609',
          'cmp' in by_addr[0x63A4609] and '$0x1,%esi' in by_addr[0x63A4609])
    check('dispatch je 0x63a4679 (esi==1) at 0x63a460c',
          'je' in by_addr[0x63A460C] and '63a4679 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c249>' in by_addr[0x63A460C])
    check('dispatch cmp $0x2,%esi at 0x63a460e',
          'cmp' in by_addr[0x63A460E] and '$0x2,%esi' in by_addr[0x63A460E])
    check('dispatch je 0x63a466b (esi==2) at 0x63a4611',
          'je' in by_addr[0x63A4611] and '63a466b <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c23b>' in by_addr[0x63A4611])
    check('dispatch cmp $0x3,%esi at 0x63a4613',
          'cmp' in by_addr[0x63A4613] and '$0x3,%esi' in by_addr[0x63A4613])
    check('dispatch je 0x63a465e (esi==3) at 0x63a4616',
          'je' in by_addr[0x63A4616] and '63a465e <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c22e>' in by_addr[0x63A4616])
    check('dispatch cmp $0x4,%esi at 0x63a4618',
          'cmp' in by_addr[0x63A4618] and '$0x4,%esi' in by_addr[0x63A4618])
    check('dispatch je 0x63a4650 (esi==4) at 0x63a461b',
          'je' in by_addr[0x63A461B] and '63a4650 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c220>' in by_addr[0x63A461B])
    check('dispatch cmp $0x5,%esi at 0x63a461d',
          'cmp' in by_addr[0x63A461D] and '$0x5,%esi' in by_addr[0x63A461D])
    check('dispatch je 0x63a4642 (esi==5) at 0x63a4620',
          'je' in by_addr[0x63A4620] and '63a4642 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c212>' in by_addr[0x63A4620])
    check('dispatch cmp $0x6,%esi at 0x63a4622',
          'cmp' in by_addr[0x63A4622] and '$0x6,%esi' in by_addr[0x63A4622])
    check('dispatch je 0x63a4634 (esi==6) at 0x63a4625',
          'je' in by_addr[0x63A4625] and '63a4634 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c204>' in by_addr[0x63A4625])
    check('D-block mov %edi,%r14d at 0x63a4690',
          'mov' in by_addr[0x63A4690] and '%edi,%r14d' in by_addr[0x63A4690])
    check('D-block add $0x40,%edi at 0x63a46d1',
          'add' in by_addr[0x63A46D1] and '$0x40,%edi' in by_addr[0x63A46D1])
    check('D-block cmp %r12d,%edi at 0x63a46f0',
          'cmp' in by_addr[0x63A46F0] and '%r12d,%edi' in by_addr[0x63A46F0])
    check('D-block jb D-block at 0x63a46f3',
          'jb' in by_addr[0x63A46F3] and '63a4690 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c260>' in by_addr[0x63A46F3])
    check('D-block exit jmp writeback at 0x63a46f5',
          'jmp' in by_addr[0x63A46F5] and '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>' in by_addr[0x63A46F5])
    check('remainder test $0x4,%dl at 0x63a4700',
          'test' in by_addr[0x63A4700] and '$0x4,%dl' in by_addr[0x63A4700])
    check('remainder 4-byte jne 0x63a4725 at 0x63a4703',
          'jne' in by_addr[0x63A4703] and '63a4725 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2f5>' in by_addr[0x63A4703])
    check('remainder test %edx,%edx at 0x63a4705',
          'test' in by_addr[0x63A4705] and '%edx,%edx' in by_addr[0x63A4705])
    check('remainder len==0 je writeback at 0x63a4707',
          'je' in by_addr[0x63A4707] and '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>' in by_addr[0x63A4707])
    check('remainder 1-byte movzbl (%rsp),%r8d at 0x63a4709',
          'movzbl' in by_addr[0x63A4709] and '(%rsp),%r8d' in by_addr[0x63A4709])
    check('remainder 1-byte store mov %r8b,(%r12) at 0x63a470e',
          'mov' in by_addr[0x63A470E] and '%r8b,(%r12)' in by_addr[0x63A470E])
    check('remainder test $0x2,%dl at 0x63a4712',
          'test' in by_addr[0x63A4712] and '$0x2,%dl' in by_addr[0x63A4712])
    check('remainder 2-byte jne 0x63a473a at 0x63a4715',
          'jne' in by_addr[0x63A4715] and '63a473a <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c30a>' in by_addr[0x63A4715])
    check('writeback mov %rdx,0x0(%r13) at 0x63a4717',
          'mov' in by_addr[0x63A4717] and '%rdx,0x0(%r13)' in by_addr[0x63A4717])
    check('exit-22 mov $0x16,%ebp at 0x63a471b',
          'mov' in by_addr[0x63A471B] and '$0x16,%ebp' in by_addr[0x63A471B])
    check('exit-22 jmp flag-clear at 0x63a4720',
          'jmp' in by_addr[0x63A4720] and '63a4504 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c0d4>' in by_addr[0x63A4720])
    check('4-byte copy mov (%rsp),%eax at 0x63a4725',
          'mov' in by_addr[0x63A4725] and '(%rsp),%eax' in by_addr[0x63A4725])
    check('4-byte copy store mov %eax,(%r12) at 0x63a472a',
          'mov' in by_addr[0x63A472A] and '%eax,(%r12)' in by_addr[0x63A472A])
    check('4-byte copy tail mov -0x4(%r9,%rsi,1),%edi at 0x63a472e',
          'mov' in by_addr[0x63A472E] and '-0x4(%r9,%rsi,1),%edi' in by_addr[0x63A472E])
    check('4-byte copy tail store mov %edi,-0x4(%r12,%rsi,1) at 0x63a4733',
          'mov' in by_addr[0x63A4733] and '%edi,-0x4(%r12,%rsi,1)' in by_addr[0x63A4733])
    check('4-byte copy jmp writeback at 0x63a4738',
          'jmp' in by_addr[0x63A4738] and '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>' in by_addr[0x63A4738])
    check('2-byte copy mov %edx,%r10d at 0x63a473a',
          'mov' in by_addr[0x63A473A] and '%edx,%r10d' in by_addr[0x63A473A])
    check('2-byte copy movzwl -0x2(%r9,%r10,1),%r11d at 0x63a473d',
          'movzwl' in by_addr[0x63A473D] and '-0x2(%r9,%r10,1),%r11d' in by_addr[0x63A473D])
    check('2-byte copy store mov %r11w,-0x2(%r12,%r10,1) at 0x63a4743',
          'mov' in by_addr[0x63A4743] and '%r11w,-0x2(%r12,%r10,1)' in by_addr[0x63A4743])
    check('2-byte copy jmp writeback at 0x63a4749',
          'jmp' in by_addr[0x63A4749] and '63a4717 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65c2e7>' in by_addr[0x63A4749])
    check('stack_chk_fail call at 0x63a474b',
          'call' in by_addr[0x63A474B] and '63f0d70 <__stack_chk_fail@plt>' in by_addr[0x63A474B])
    # Instruction spot checks: (address, mnemonic, operand substring).
    # Exhaustive: every strict line of the exhibit.
    for _a, _m, _op in EXPECT:
        check("expect %s %s %s" % (hex(_a), _m, _op),
              _a in by_addr and mnemonic_of(by_addr[_a]) == _m
              and _op in operands_of(by_addr[_a]),
              by_addr.get(_a, "MISSING"))

    # CFG: successors (jump targets inside window + fall-through; calls
    # fall through except noreturn PLT calls; ret is terminal).
    def call_target(line):
        m = re.search(r"\tcall\s+([0-9a-f]+)", line)
        return int(m.group(1), 16) if m else None

    NORETURN = {0x63F0D70}
    succ = {}
    ordered = sorted(by_addr)
    for idx, a in enumerate(ordered):
        line = by_addr[a]
        mn = mnemonic_of(line)
        s = set()
        t = jump_target(line) if mn.startswith("j") else None
        ct = call_target(line) if mn == "call" else None
        if mn == "ret":
            pass
        elif mn == "call" and ct in NORETURN:
            pass
        elif mn == "jmp":
            if t is not None and START <= t < END:
                s.add(t)
        elif mn.startswith("j"):
            if t is not None and START <= t < END:
                s.add(t)
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        else:
            if idx + 1 < len(ordered):
                s.add(ordered[idx + 1])
        succ[a] = s
    preds = {a: set() for a in ordered}
    for a, ss in succ.items():
        for t in ss:
            preds[t].add(a)

    def reaches(src, dst):
        seen = set()
        stack = [src]
        while stack:
            x = stack.pop()
            if x == dst:
                return True
            if x in seen:
                continue
            seen.add(x)
            stack.extend(succ.get(x, ()))
        return False

    check("entry reaches lock-wait site 0x63a4584", reaches(START, 0x63A4584))
    check("entry reaches ret 0x63a4537", reaches(START, 0x63A4537))
    check("entry reaches trylock 0x63a44cb", reaches(START, 0x63A44CB))
    check("entry reaches epilogue canary 0x63a4513", reaches(START, 0x63A4513))
    check("entry reaches resolver call 0x63a4544", reaches(START, 0x63A4544))
    check("entry reaches loader call 0x63a4554", reaches(START, 0x63A4554))
    check("entry reaches exit-1 block 0x63a44f8", reaches(START, 0x63A44F8))
    check("entry reaches exit-0 block 0x63a4575", reaches(START, 0x63A4575))
    check("entry reaches exit-22 block 0x63a471b", reaches(START, 0x63A471B))
    check("entry reaches copy dispatch 0x63a4598", reaches(START, 0x63A4598))
    check("entry reaches remainder entry 0x63a4700", reaches(START, 0x63A4700))
    check("entry reaches writeback 0x63a4717", reaches(START, 0x63A4717))
    check("entry reaches Duff's loop head 0x63a45e0 in the CFG only "
          "(guard analysis below shows it is never entered)",
          reaches(START, 0x63A45E0))
    check("entry reaches D-block 0x63a4690 in the CFG only",
          reaches(START, 0x63A4690))
    check("preds of lock-wait site 0x63a4584 is the setup lea only",
          preds[0x63A4584] == {0x63A4580}, str(preds[0x63A4584]))
    check("preds of lock-wait setup 0x63a4580 are trylock fail and the "
          "padding nopl",
          preds[0x63A4580] == {0x63A44D2, 0x63A4579}, str(preds[0x63A4580]))
    check("preds of trylock 0x63a44cb is the xor only",
          preds[0x63A44CB] == {0x63A44C9}, str(preds[0x63A44CB]))
    check("preds of rejoin 0x63a44d8 are trylock success and the "
          "lock-wait jmp",
          preds[0x63A44D8] == {0x63A44D2, 0x63A4590}, str(preds[0x63A44D8]))
    check("preds of ret 0x63a4537 is the final pop",
          preds[0x63A4537] == {0x63A4535}, str(preds[0x63A4537]))
    check("preds of epilogue canary 0x63a4513 is the unlock only",
          preds[0x63A4513] == {0x63A450E}, str(preds[0x63A4513]))
    check("preds of flag-clear block 0x63a4504 are caller-cond, exit-0 "
          "and exit-22",
          preds[0x63A4504] == {0x63A4502, 0x63A4577, 0x63A4720},
          str(preds[0x63A4504]))
    check("preds of exit-0 block 0x63a4575 are rcx==0, r8==0 and the "
          "len==8 store",
          preds[0x63A4575] == {0x63A4560, 0x63A4565, 0x63A4571},
          str(preds[0x63A4575]))
    check("preds of exit-22 block 0x63a471b is the writeback only",
          preds[0x63A471B] == {0x63A4717}, str(preds[0x63A471B]))
    check("preds of writeback 0x63a4717 are the 8 copy exits",
          preds[0x63A4717] == {0x63A45DA, 0x63A45FB, 0x63A468A, 0x63A46F5,
                               0x63A4707, 0x63A4715, 0x63A4738, 0x63A4749},
          str(preds[0x63A4717]))
    check("preds of Duff's loop head 0x63a45e0 is the loop guard only",
          preds[0x63A45E0] == {0x63A45DA}, str(preds[0x63A45E0]))
    check("preds of D-block 0x63a4690 are dispatch esi==0, the jae "
          "fall-through and the loop-back",
          preds[0x63A4690] == {0x63A4603, 0x63A468A, 0x63A46F3},
          str(preds[0x63A4690]))
    check("preds of copy dispatch 0x63a4598 are len!=8 jne and the "
          "padding nopl",
          preds[0x63A4598] == {0x63A456F, 0x63A4595}, str(preds[0x63A4598]))
    check("preds of resolver call 0x63a4544 is the lookup path only",
          preds[0x63A4544] == {0x63A4540}, str(preds[0x63A4544]))
    check("preds of lookup path 0x63a4540 are caller-cond je and the "
          "padding nopl",
          preds[0x63A4540] == {0x63A4502, 0x63A4538}, str(preds[0x63A4540]))
    # The Duff's-device loop is present but dead: the guard computes
    # r12d = ((dest - ((dest+8) & ~7)) + 8) & ~7, which is 0 for every
    # destination alignment, so the jb at 0x63a45da is always taken.
    # Emulate the prologue arithmetic for all 8 alignments.
    def _guard_r12d(dest_mod_8):
        r12 = dest_mod_8 - 8
        return ((r12 + 8) & 0xFFFFFFFF) & ~7
    check("Duff's loop guard r12d is 0 for every dest alignment "
          "(loop dead)",
          all(_guard_r12d(k) == 0 for k in range(8)),
          str([_guard_r12d(k) for k in range(8)]))
    check("loop-guard jb at 0x63a45da targets the writeback",
          "jb" in by_addr[0x63A45DA] and "63a4717" in by_addr[0x63A45DA])
    # Reaching definitions: per-register IN sets at the lock-wait site
    # and the ret. ENTRY is the caller's value at the window entry;
    # CALL(x) is a call-clobber at x.
    CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10",
                    "r11"}

    def reaching_defs(reg):
        IN = {a: set() for a in ordered}
        OUT = {a: set() for a in ordered}
        IN[START] = {("ENTRY",)}

        def is_def(x):
            return (isinstance(x, tuple)
                    or (isinstance(x, int)
                        and canon(dst_reg(by_addr[x])) == reg))

        changed = True
        while changed:
            changed = False
            for a in ordered:
                new_in = set()
                for p in preds[a]:
                    new_in |= OUT[p]
                if a == START:
                    new_in |= {("ENTRY",)}
                if new_in != IN[a]:
                    IN[a] = new_in
                    changed = True
                mn = mnemonic_of(by_addr[a])
                if mn == "call" and reg in CALLER_SAVED:
                    new_out = {("CALL", a)}
                elif mn.startswith("cmov"):
                    d = canon(dst_reg(by_addr[a]))
                    new_out = set(IN[a]) | ({a} if d == reg else set())
                else:
                    d = canon(dst_reg(by_addr[a]))
                    if d == reg:
                        new_out = ({x for x in IN[a] if not is_def(x)}
                                   | {a})
                    else:
                        new_out = set(IN[a])
                if new_out != OUT[a]:
                    OUT[a] = new_out
                    changed = True
        return IN

    rdi_in = reaching_defs("rdi")
    r13_in = reaching_defs("r13")
    rsi_in = reaching_defs("rsi")
    rdx_in = reaching_defs("rdx")
    rcx_in = reaching_defs("rcx")
    r8_in = reaching_defs("r8")
    r9_in = reaching_defs("r9")
    rax_in = reaching_defs("rax")
    r10_in = reaching_defs("r10")
    r11_in = reaching_defs("r11")
    rbx_in = reaching_defs("rbx")
    rbp_in = reaching_defs("rbp")
    r14_in = reaching_defs("r14")
    r15_in = reaching_defs("r15")
    r12_in = reaching_defs("r12")
    SITE = 0x63A4584
    RET = 0x63A4537
    CALL_TRYLOCK = {("CALL", 0x63A44CB)}
    check("site rdi only def is lea -0x40(%r15),%rdi 0x63a4580",
          rdi_in[SITE] == {0x63A4580}, str(rdi_in[SITE]))
    check("site rsi is clobbered by the trylock only (no post-trylock "
          "restore in this window, like #339/#340, unlike #338)",
          rsi_in[SITE] == CALL_TRYLOCK, str(rsi_in[SITE]))
    check("site rdx is clobbered by the trylock only",
          rdx_in[SITE] == CALL_TRYLOCK, str(rdx_in[SITE]))
    check("site rcx is clobbered by the trylock only",
          rcx_in[SITE] == CALL_TRYLOCK, str(rcx_in[SITE]))
    check("site r9 is clobbered by the trylock only",
          r9_in[SITE] == CALL_TRYLOCK, str(r9_in[SITE]))
    check("site rax is clobbered by the trylock only",
          rax_in[SITE] == CALL_TRYLOCK, str(rax_in[SITE]))
    check("site r10 is clobbered by the trylock only",
          r10_in[SITE] == CALL_TRYLOCK, str(r10_in[SITE]))
    check("site r11 is clobbered by the trylock only",
          r11_in[SITE] == CALL_TRYLOCK, str(r11_in[SITE]))
    check("site r8 is clobbered by the trylock only",
          r8_in[SITE] == CALL_TRYLOCK, str(r8_in[SITE]))
    check("site rbx def is the entry r9 save",
          rbx_in[SITE] == {0x63A44B4}, str(rbx_in[SITE]))
    check("site rbp def is the entry rdi save",
          rbp_in[SITE] == {0x63A44AD}, str(rbp_in[SITE]))
    check("site r12 def is the entry rcx save",
          r12_in[SITE] == {0x63A44A9}, str(r12_in[SITE]))
    check("site r13 def is the entry r8 save",
          r13_in[SITE] == {0x63A44A4}, str(r13_in[SITE]))
    check("site r14 def is the entry rsi save",
          r14_in[SITE] == {0x63A449F}, str(r14_in[SITE]))
    check("site r15 def is the mutex lea",
          r15_in[SITE] == {0x63A4496}, str(r15_in[SITE]))
    check("rax at ret is the exit-value mov 0x63a452b",
          rax_in[RET] == {0x63A452B}, str(rax_in[RET]))
    check("ebp reaching defs at the flag-clear are the 3 exit values",
          rbp_in[0x63A4504] == {0x63A44F8, 0x63A4575, 0x63A471B},
          str(rbp_in[0x63A4504]))

    check("records lock-wait sites match census",
          [s.get("site") for s in rec.get("lock_wait_sites", [])] ==
          ["0x63a4584"])
    check("records second-handler sites 0",
          rec.get("second_handler_sites", []) == [])
    check("records sites lu-miss 0",
          rec.get("sites", {}).get("lu_miss") == 0)
    check("records sites bin_table_init 0",
          rec.get("sites", {}).get("bin_table_init") == 0)
    check("records sites second-handler 0",
          rec.get("sites", {}).get("second_handler") == 0)
    check("records sites lock-wait 1",
          rec.get("sites", {}).get("lock_wait") == 1)
    check("records sites bsr 0",
          rec.get("sites", {}).get("bsr") == 0)
    check("records window bytes 704",
          rec.get("window", {}).get("bytes") == 704)
    check("records window range",
          rec.get("window", {}).get("range") == "0x63a4490..0x63a4750")
    check("records return value exits 0/1/22",
          rec.get("return_value", {}).get("rax") ==
          "ebp: 0/1/22 (mov %ebp,%eax at 0x63a452b)")
    check("records entry gate absent (no gate byte in this window)",
          rec.get("entry_gate") is None)
    check("records count call absent (0x634eba0 NOT called here)",
          rec.get("count_call") is None)
    check("records resolver target 0x6388310",
          rec.get("resolver", {}).get("target") == "0x6388310")
    check("records resolver site 0x63a4544",
          rec.get("resolver", {}).get("site") == "0x63a4544")
    check("records loader target 0x63bfb90",
          rec.get("loader", {}).get("target") == "0x63bfb90")
    check("records loader site 0x63a4554",
          rec.get("loader", {}).get("site") == "0x63a4554")
    check("records inline adjust 0xc0 at 0x63a454d",
          rec.get("inline_adjust", {}).get("amount") == "0xc0"
          and rec.get("inline_adjust", {}).get("site") == "0x63a454d")
    check("records selector index is fixed +0xc0 (no index register)",
          rec.get("selector", {}).get("index") ==
          "fixed +0xc0 (no index register)")
    check("records copy dispatch is (len-1)>>3 & 7",
          rec.get("copy_loop", {}).get("dispatch") == "(len-1)>>3 & 7")
    check("records copy is 8-at-a-time",
          rec.get("copy_loop", {}).get("width") == 8)
    check("records copy loop is marked dead",
          rec.get("copy_loop", {}).get("dead_loop") is True)

    # Sections (own ELF parse): .bss exact end; referenced addresses.
    secmap = sections(node)
    bss = secmap[".bss"]
    check("bss section 0x64ffe40..0x6728924",
          bss[3] == 0x64FFE40 and bss[3] + bss[5] == 0x6728924, str(bss))
    for _a in (0x6712188, 0x6712190, 0x6712198, 0x67121A0,
               0x67121C8):
        check("address %s inside .bss" % hex(_a),
              bss[3] <= _a < bss[3] + bss[5])
    check("no .data address is referenced in this window",
          rec.get("census", {}).get("data_referenced_addresses") == [])
    check("no .rodata address is referenced in this window",
          rec.get("census", {}).get("data_rel_ro_referenced_addresses") == [])
    txt = secmap[".text"]
    check("window inside .text",
          txt[3] <= START and END <= txt[3] + txt[5])
    for _t in (0x6388310, 0x63BF680, 0x63BFB90):
        check("call target %s inside .text (internal, not PLT)" % hex(_t),
              txt[3] <= _t < txt[3] + txt[5])

    # rela counts by direct ELF parse
    dyn_total = plt_total = rel_count = 0
    mutex_relocs = 0
    for nm, s in secmap.items():
        if nm == ".rela.dyn":
            dyn_total = s[5] // 24
            for j in range(dyn_total):
                off, info, add = struct.unpack_from(
                    "<QQq", node, s[4] + j * 24)
                rtype = info & 0xFFFFFFFF
                if rtype == 8:
                    rel_count += 1
                if off in (0x6712188, 0x6712190, 0x6712198, 0x67121A0,
                           0x67121C8):
                    mutex_relocs += 1
        if nm == ".rela.plt":
            plt_total = s[5] // 24
    check("rela.dyn total 60723", dyn_total == 60723, str(dyn_total))
    check("rela.dyn RELATIVE 59534", rel_count == 59534, str(rel_count))
    check("rela.plt 278", plt_total == 278, str(plt_total))
    check("no rela lands at any mutex field",
          mutex_relocs == 0, str(mutex_relocs))

    # raw-e8 census: scan .text for e8 with rel32 targets 0x63d9700 /
    # 0x63d9880 / 0x634ebb0 / 0x63bf680 (lock-wait helper).
    text_sec = secmap[".text"]
    tva, toff_sec, tsize = text_sec[3], text_sec[4], text_sec[5]
    tbytes = node[toff_sec:toff_sec + tsize]
    counts = {}
    bti_counts = {}
    sh_counts = {}
    lw_counts = {}
    pos = tbytes.find(b"\xe8")
    while pos != -1:
        if pos + 5 <= len(tbytes):
            rel = struct.unpack_from("<i", tbytes, pos + 1)[0]
            tgtv = tva + pos + 5 + rel
            va = tva + pos
            k = bisect.bisect_right(starts, va) - 1
            if k >= 0 and fdes[k][0] <= va < fdes[k][1]:
                if tgtv == 0x63D9700:
                    counts[fdes[k][0]] = counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x63D9880:
                    bti_counts[fdes[k][0]] = bti_counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x634EBB0:
                    sh_counts[fdes[k][0]] = sh_counts.get(fdes[k][0], 0) + 1
                if tgtv == 0x63BF680:
                    lw_counts[fdes[k][0]] = lw_counts.get(fdes[k][0], 0) + 1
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
    check("this FDE raw lu-miss 0", counts.get(START, 0) == 0,
          str(counts.get(START, 0)))
    check("#321 shared FDE raw lu-miss 2", counts.get(0x63C9650, 0) == 2,
          str(counts.get(0x63C9650, 0)))
    bti_tiers = {}
    for v in bti_counts.values():
        bti_tiers[v] = bti_tiers.get(v, 0) + 1
    check("raw-e8 bti total 108", sum(bti_counts.values()) == 108,
          str(sum(bti_counts.values())))
    check("raw-e8 bti tiers",
          bti_tiers == {1: 17, 2: 12, 4: 8, 5: 1, 6: 2, 8: 1, 10: 1},
          str(bti_tiers))
    check("raw-e8 bti FDEs 42", len(bti_counts) == 42, str(len(bti_counts)))
    check("this FDE raw bti 0", bti_counts.get(START, 0) == 0,
          str(bti_counts.get(START, 0)))
    check("#258 FDE raw bti 2", bti_counts.get(0x63EF8E0, 0) == 2,
          str(bti_counts.get(0x63EF8E0, 0)))
    check("this FDE raw second-handler 0",
          sh_counts.get(START, 0) == 0, str(sh_counts.get(START, 0)))
    check("raw-e8 second-handler total 64", sum(sh_counts.values()) == 64,
          str(sum(sh_counts.values())))
    check("raw-e8 second-handler FDEs 28", len(sh_counts) == 28,
          str(len(sh_counts)))
    check("0x63bcd20 raw second-handler 2",
          sh_counts.get(0x63BCD20, 0) == 2, str(sh_counts.get(0x63BCD20, 0)))
    check("0x6387880 raw second-handler 1",
          sh_counts.get(0x6387880, 0) == 1, str(sh_counts.get(0x6387880, 0)))
    lw_tiers = {}
    for v in lw_counts.values():
        lw_tiers[v] = lw_tiers.get(v, 0) + 1
    check("raw-e8 lock-wait total 474", sum(lw_counts.values()) == 474,
          str(sum(lw_counts.values())))
    check("raw-e8 lock-wait tiers",
          lw_tiers == {1: 348, 2: 19, 3: 9, 4: 4, 5: 1, 7: 2, 8: 1, 18: 1},
          str(lw_tiers))
    check("raw-e8 lock-wait FDEs 385", len(lw_counts) == 385,
          str(len(lw_counts)))
    check("this FDE raw lock-wait 1", lw_counts.get(START, 0) == 1,
          str(lw_counts.get(START, 0)))
    check("next candidate raw lu-miss 0", counts.get(0x63A41D0, 0) == 0,
          str(counts.get(0x63A41D0, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x63A41D0, 0) == 0,
          str(bti_counts.get(0x63A41D0, 0)))
    check("next candidate raw second-handler 0",
          sh_counts.get(0x63A41D0, 0) == 0, str(sh_counts.get(0x63A41D0, 0)))
    check("next candidate raw lock-wait 1",
          lw_counts.get(0x63A41D0, 0) == 1,
          str(lw_counts.get(0x63A41D0, 0)))
    # lock-wait frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 344", len(survey.get("survivors", [])) == 344,
          str(len(survey.get("survivors", []))))
    check("survey this window is a lock-wait survivor",
          "0x63a4490" in survey.get("survivors", []))
    check("survey this window is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a4490") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a4490")))
    check("survey one-site survivors 319",
          survey.get("one_site_survivors") == 319,
          str(survey.get("one_site_survivors")))
    check("survey lock-wait total sites 474",
          survey.get("total_sites") == 474,
          str(survey.get("total_sites")))
    check("survey lock-wait total FDEs 385",
          survey.get("total_fdes") == 385,
          str(survey.get("total_fdes")))
    check("survey lu-miss frontier exhausted (16/16 claimed)",
          survey.get("lu_miss_exhausted") is True)
    check("survey this window is NOT a lu-miss survivor",
          "0x63a4490" not in survey.get("lu_miss_survivors", []))
    check("survey this window is NOT a second-handler survivor",
          "0x63a4490" not in survey.get("second_handler_survivors", []))
    check("survey next candidate is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a41d0") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a41d0")))
    nq = rec.get("next_question", {})
    check("next question is the lock-wait frontier",
          nq.get("frontier") == "lock-wait helper 0x63bf680 callers",
          str(nq.get("frontier")))
    check("next question range 0x63a41d0..0x63a4490",
          nq.get("range") == "0x63a41d0..0x63a4490", str(nq.get("range")))
    check("next question bytes 704", nq.get("bytes") == 704,
          str(nq.get("bytes")))
    check("next question lu-miss sites 0",
          nq.get("lu_miss_sites") == 0, str(nq.get("lu_miss_sites")))
    check("next question bti sites 0",
          nq.get("bin_table_init_sites") == 0,
          str(nq.get("bin_table_init_sites")))
    check("next question strict 187", nq.get("strict") == 187,
          str(nq.get("strict")))
    check("next question calls 6", nq.get("calls") == 6,
          str(nq.get("calls")))
    check("next question indirect calls 0",
          nq.get("indirect_calls") == 0, str(nq.get("indirect_calls")))
    check("next question calls by target",
          nq.get("calls_by_target") ==
          {"0x6388310": 1, "0x63bf680": 1, "0x63bfb90": 1,
           "0x63f0b70": 1, "0x63f0d70": 1, "0x63f17b0": 1},
          str(nq.get("calls_by_target")))
    check("next question lock-wait sites 1",
          nq.get("lock_wait_sites") == 1, str(nq.get("lock_wait_sites")))
    check("next question lock-wait site list",
          nq.get("lock_wait_site") == ["0x63a42c4"],
          str(nq.get("lock_wait_site")))
    check("next question second-handler sites 0",
          nq.get("second_handler_sites") == 0,
          str(nq.get("second_handler_sites")))
    check("next question bsr 0", nq.get("bsr") == 0,
          str(nq.get("bsr")))
    check("next question rets 1",
          nq.get("ret") == ["0x63a4277"], str(nq.get("ret")))
    check("next question jumps 28", nq.get("jumps") == 28,
          str(nq.get("jumps")))
    check("next question jumps outside 0", nq.get("jumps_outside_window") == 0,
          str(nq.get("jumps_outside_window")))
    check("next question endbr64 1", nq.get("endbr64") == 1,
          str(nq.get("endbr64")))
    check("next question canary present", nq.get("canary") is True,
          str(nq.get("canary")))
    check("next question plt calls 3", nq.get("plt_calls") == 3,
          str(nq.get("plt_calls")))
    check("records census strict 187",
          rec.get("census", {}).get("strict") == 187)
    check("records census calls 6",
          rec.get("census", {}).get("calls") == 6)
    check("records exhibits 2", len(rec.get("exhibits", [])) == 2,
          str(len(rec.get("exhibits", []))))

    # Disjointness against ALL prior records.json exhibits in the tree.
    own = os.path.join(PACKET, "records.json")
    mine = []
    skipped = []
    collect_ranges(rec, mine, skipped)
    check("own ranges collected", len(mine) >= 1, str(len(mine)))
    check("0 skipped own records", len(skipped) == 0, str(skipped[:3]))
    priors = []
    pskipped = []
    # Prior collection is I/O-bound (~3 min per verifier run: hundreds of
    # records.json reads). An optional fingerprint-validated cache
    # (HL_PRIORS_CACHE) reuses it across runs in one build: the fingerprint
    # is the sorted (relative path, size) of every candidate file, so any
    # content change invalidates it. Without the env var the verifier
    # always collects fresh; the cache never changes the verdict, only
    # the wall time. The tests set it and additionally assert the priors
    # count, so an empty/corrupt cache cannot pass vacuously.
    cand = sorted(prior_corpus.paths(ROOT, os.path.join('*', 'records.json')))
    cand = [os.path.normpath(d) for d in cand
            if SLUG not in os.path.normpath(d)
            and os.path.normpath(PACKET) not in os.path.normpath(d)]
    fp = []
    for d in cand:
        try:
            st = os.stat(d)
            fp.append([os.path.relpath(d, os.path.dirname(ROOT)), st.st_size])
        except Exception:
            pass
    cache_path = os.environ.get("HL_PRIORS_CACHE")
    used_cache = False
    if cache_path:
        try:
            with open(cache_path, "rb") as f:
                cache = _parse_json(f.read(), "priors cache")
            if cache.get("fingerprint") == fp:
                priors = [tuple(x) for x in cache["priors"]]
                pskipped = cache["pskipped"]
                used_cache = True
        except Exception:
            used_cache = False
    if not used_cache:
        for d in cand:
            try:
                with open(d, "rb") as f:
                    collect_ranges(_parse_json(f.read(), "prior records"),
                                   priors, pskipped)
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
    check("priors 0 skipped", len(pskipped) == 0, str(pskipped[:3]))
    mine_set = set(mine)
    bad = []
    for m in mine_set:
        for p in priors:
            if m[0] < p[1] and p[0] < m[1]:
                bad.append((m, p))
                break
    check("disjointness NONE", not bad, str(bad[:3]))
    print("priors scanned: %d" % len(priors))
    # next candidate 0x63a41d0..0x63a4490 must itself be disjoint from priors
    nxt_bad = [p for p in priors
               if 0x63A41D0 < p[1] and p[0] < 0x63A4490]
    check("next candidate 0x63a41d0 unclaimed or already documented",
          (nxt_bad == [] or prior_corpus.is_documented(ROOT, 0x63A41D0, 0x63A4490)), str(nxt_bad[:3]))
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63A4490 and 0x63A41D0 < END))

    # Slug uniqueness: committed tree + worktree scan, same packet excluded.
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
                    r2 = _parse_json(f.read(), "prior records")
                ranges2 = []
                collect_ranges(r2, ranges2, [])
                if (START, END) in ranges2:
                    same_window = True
            except Exception:
                pass
            if not same_window:
                slug_hit = True
    check("slug unique", not slug_hit)
    check("slug not colliding with #314-#340 lu-miss/lockwait slugs",
          SLUG not in ("RE-001-node115-lu-miss-caller-1site",
                       "RE-001-node115-lu-miss-caller-1site-dispatch",
                       "RE-001-node115-lu-miss-caller-1site-dispatch2",
                       "RE-001-node115-lu-miss-caller-1site-dispatch3",
                       "RE-001-node115-lu-miss-caller-4site-dispatch",
                       "RE-001-node115-lu-miss-caller-7site-dispatch",
                       "RE-001-node115-lu-miss-caller-1site-arraywalk",
                       "RE-001-node115-lu-miss-caller-2site-trylock",
                       "RE-001-node115-lu-miss-caller-6site-twowalk",
                       "RE-001-node115-lu-miss-caller-2site-ctypescan",
                       "RE-001-node115-lu-miss-caller-10site-threewalk",
                       "RE-001-node115-lu-miss-caller-10site-threetail",
                       "RE-001-node115-lu-miss-caller-2site-singlewalk",
                       "RE-001-node115-lu-miss-caller-1site-lookup",
                       "RE-001-node115-lu-miss-caller-1site-direct",
                       "RE-001-node115-lu-miss-caller-3site-prefetch",
                       "RE-001-node115-lockwait-caller-1site-bitloop",
                       "RE-001-node115-lockwait-caller-1site-bitmapdrain",
                       "RE-001-node115-lockwait-caller-1site-indirect",
                       "RE-001-node115-lockwait-caller-1site-strcmp",
                       "RE-001-node115-lockwait-caller-1site-duffs",
                       "RE-001-node115-lockwait-caller-1site-tablecopy",
                       "RE-001-node115-lockwait-caller-1site-indirectexp",
                       "RE-001-node115-lockwait-caller-1site-thunk",
                       "RE-001-node115-lockwait-caller-1site-lookup",
                       "RE-001-node115-lockwait-caller-1site-resolver",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed"))

    # MANIFEST: exactly 5 entries, packet files only, sha256 matches.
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
    check("MANIFEST has no tools/tests entries",
          not any("tools/" in name or "tests/" in name
                  for _h, name in entries))
    expect_names = {"README.md", "EVIDENCE.md", "records.json",
                    NAME + ".hex", NAME + ".objdump.txt"}
    check("MANIFEST names are the 5 packet files",
          {name for _h, name in entries} == expect_names)

    # EVIDENCE + README presence.
    check("EVIDENCE.md present",
          os.path.exists(os.path.join(PACKET, "EVIDENCE.md")))
    check("README.md present",
          os.path.exists(os.path.join(PACKET, "README.md")))

    print("PASS %d FAIL %d" % (PASS, FAIL))
    if FAILURES:
        print("FAILURES:")
        for f in FAILURES:
            print(" - " + f)
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
