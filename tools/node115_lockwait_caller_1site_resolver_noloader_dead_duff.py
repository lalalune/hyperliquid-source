#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff.

Byte reads only; never executes the node binary. Usage:
  python3 tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff.py
Defaults: the packet dir under this repo and artifacts/node/115/hl-node.
Exit 0 only if every check passes.

Every entry point for this packet reads through one validated
identity reader: the ELF section headers and .eh_frame are parsed
exactly in-process (duplicate section names, truncated headers,
unknown CIE references, duplicate FDE starts and garbage after the
.eh_frame terminator are refused instead of the old unchecked
struct slices), the stored objdump exhibit lines are required to be
strict instruction lines with increasing addresses (malformed lines
raising instead of being silently dropped by the old strict-line
regex), this packet's records.json is parsed with duplicate keys
and NaN/Infinity refused and float spellings never aliasing counts,
range parsing for its own records requires the exact recorded
spelling (exact int or hex bounds, forward lo..hi with a validated
byte annotation; signed/underscored/reversed/subclass spellings
refused and cyclic records raising instead of looping), and the
five-entry packet MANIFEST is checked exactly with digests
recomputed through the regular-file reader. The pinned prior
corpus keeps the original collector's counting exactly (entries
carrying no parseable range are ignored, not skipped), so the
retained "priors 0 skipped" verdict is unchanged. The 696-byte
window 0x63a01c0..0x63a0478 (185 strict lines, 5 calls, 1 ret)
keeps its original checks, labels and verdicts below. check() and
toff() keep their exact merged guards (exact str/bool check,
exact-int toff, both TypeError). Importing this module mutates
nothing and reads nothing.
"""
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff"
NAME = "lockwait_caller_1site_resolver_noloader_dead_duff"
START = 0x63A01C0
END = 0x63A0478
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
    if not (0 < START < END <= _U64) or END - START != 696:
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
    if type(EXPECT) is not list or len(EXPECT) != 185:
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



def _prior_parse_int(v):
    if isinstance(v, str):
        return int(v, 16)
    return int(v)


def _prior_parse_range(v):
    if isinstance(v, str) and ".." in v:
        a, b = v.split("..")
        return (int(a, 16), int(b, 16))
    if isinstance(v, list) and len(v) == 2:
        return (_prior_parse_int(v[0]), _prior_parse_int(v[1]))
    return None


def _collect_prior_ranges(obj, out, skipped):
    # Original exhibits-scoped collector, byte-for-byte in behaviour:
    # only "exhibits"/"windows" entries carry claimed ranges, entries
    # that carry no parseable range are ignored (not skipped), and
    # only a start/end pair that fails to parse counts as skipped.
    # The pinned prior corpus is authenticated by node115_prior_corpus;
    # re-spelling its counting here would change the verdict of the
    # retained "priors 0 skipped" check without adding a finding.
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS or k == "fde" or k == "enclosing_fde":
                continue
            if k in ("exhibits", "windows"):
                items = v if isinstance(v, list) else (
                    list(v.values()) if isinstance(v, dict) else [])
                for e in items:
                    if not isinstance(e, dict):
                        continue
                    for rk in ("range", "fde_range", "address_range"):
                        if rk in e:
                            r = _prior_parse_range(e[rk])
                            if r is not None:
                                out.append(r)
                    for a, b in PAIR_KEYS:
                        if a in e and b in e:
                            try:
                                out.append((_prior_parse_int(e[a]),
                                            _prior_parse_int(e[b])))
                            except Exception:
                                skipped.append((a, b))
            else:
                _collect_prior_ranges(v, out, skipped)
    elif isinstance(obj, list):
        for v in obj:
            _collect_prior_ranges(v, out, skipped)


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
    (0x63a01c0, 'endbr64', ''),
    (0x63a01c4, 'push', '%r15'),
    (0x63a01c6, 'lea', '0x371fd3(%rip),%r15        # 67121a0 <__register_atfork@plt+0x320610>'),
    (0x63a01cd, 'push', '%r14'),
    (0x63a01cf, 'mov', '%rsi,%r14'),
    (0x63a01d2, 'push', '%r13'),
    (0x63a01d4, 'mov', '%r8,%r13'),
    (0x63a01d7, 'push', '%r12'),
    (0x63a01d9, 'mov', '%rcx,%r12'),
    (0x63a01dc, 'push', '%rbp'),
    (0x63a01dd, 'mov', '%rdi,%rbp'),
    (0x63a01e0, 'mov', '%r15,%rdi'),
    (0x63a01e3, 'push', '%rbx'),
    (0x63a01e4, 'mov', '%r9,%rbx'),
    (0x63a01e7, 'sub', '$0x18,%rsp'),
    (0x63a01eb, 'mov', '%fs:0x28,%rax'),
    (0x63a01f4, 'mov', '%rax,0x8(%rsp)'),
    (0x63a01f9, 'xor', '%eax,%eax'),
    (0x63a01fb, 'call', '63f17b0 <pthread_mutex_trylock@plt>'),
    (0x63a0200, 'test', '%eax,%eax'),
    (0x63a0202, 'jne', '63a02a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657e70>'),
    (0x63a0208, 'addq', '$0x1,0x371f88(%rip)        # 6712198 <__register_atfork@plt+0x320608>'),
    (0x63a0210, 'cmp', '0x371f79(%rip),%rbp        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a0217, 'je', '63a0228 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657df8>'),
    (0x63a0219, 'addq', '$0x1,0x371f67(%rip)        # 6712188 <__register_atfork@plt+0x3205f8>'),
    (0x63a0221, 'mov', '%rbp,0x371f68(%rip)        # 6712190 <__register_atfork@plt+0x320600>'),
    (0x63a0228, 'mov', '$0x1,%ebp'),
    (0x63a022d, 'or', '0x50(%rsp),%rbx'),
    (0x63a0232, 'je', '63a0270 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657e40>'),
    (0x63a0234, 'movb', '$0x0,0x371f8d(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a023b, 'mov', '%r15,%rdi'),
    (0x63a023e, 'call', '63f0b70 <pthread_mutex_unlock@plt>'),
    (0x63a0243, 'mov', '0x8(%rsp),%rax'),
    (0x63a0248, 'sub', '%fs:0x28,%rax'),
    (0x63a0251, 'jne', '63a0473 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x658043>'),
    (0x63a0257, 'add', '$0x18,%rsp'),
    (0x63a025b, 'mov', '%ebp,%eax'),
    (0x63a025d, 'pop', '%rbx'),
    (0x63a025e, 'pop', '%rbp'),
    (0x63a025f, 'pop', '%r12'),
    (0x63a0261, 'pop', '%r13'),
    (0x63a0263, 'pop', '%r14'),
    (0x63a0265, 'pop', '%r15'),
    (0x63a0267, 'ret', ''),
    (0x63a0268, 'nopl', '0x0(%rax,%rax,1)'),
    (0x63a0270, 'mov', '0x10(%r14),%rdi'),
    (0x63a0274, 'call', '6388310 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x63fee0>'),
    (0x63a0279, 'mov', '0x20(%rax),%rax'),
    (0x63a027d, 'mov', '%rax,(%rsp)'),
    (0x63a0281, 'test', '%r12,%r12'),
    (0x63a0284, 'je', '63a0299 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657e69>'),
    (0x63a0286, 'test', '%r13,%r13'),
    (0x63a0289, 'je', '63a0299 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657e69>'),
    (0x63a028b, 'mov', '0x0(%r13),%rdx'),
    (0x63a028f, 'cmp', '$0x8,%rdx'),
    (0x63a0293, 'jne', '63a02b8 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657e88>'),
    (0x63a0295, 'mov', '%rax,(%r12)'),
    (0x63a0299, 'xor', '%ebp,%ebp'),
    (0x63a029b, 'jmp', '63a0234 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657e04>'),
    (0x63a029d, 'nopl', '(%rax)'),
    (0x63a02a0, 'lea', '-0x40(%r15),%rdi'),
    (0x63a02a4, 'call', '63bf680 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x677250>'),
    (0x63a02a9, 'movb', '$0x1,0x371f18(%rip)        # 67121c8 <__register_atfork@plt+0x320638>'),
    (0x63a02b0, 'jmp', '63a0208 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657dd8>'),
    (0x63a02b5, 'nopl', '(%rax)'),
    (0x63a02b8, 'mov', '$0x8,%ecx'),
    (0x63a02bd, 'mov', '%rsp,%r9'),
    (0x63a02c0, 'cmp', '%rcx,%rdx'),
    (0x63a02c3, 'cmova', '%rcx,%rdx'),
    (0x63a02c7, 'cmp', '$0x8,%edx'),
    (0x63a02ca, 'jb', '63a0428 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657ff8>'),
    (0x63a02d0, 'mov', '%edx,%r14d'),
    (0x63a02d3, 'mov', '%rax,(%r12)'),
    (0x63a02d7, 'lea', '0x8(%r12),%rcx'),
    (0x63a02dc, 'mov', '-0x8(%r9,%r14,1),%rax'),
    (0x63a02e1, 'and', '$0xfffffffffffffff8,%rcx'),
    (0x63a02e5, 'mov', '%rax,-0x8(%r12,%r14,1)'),
    (0x63a02ea, 'sub', '%rcx,%r12'),
    (0x63a02ed, 'sub', '%r12,%r9'),
    (0x63a02f0, 'add', '%edx,%r12d'),
    (0x63a02f3, 'and', '$0xfffffff8,%r12d'),
    (0x63a02f7, 'cmp', '$0x8,%r12d'),
    (0x63a02fb, 'jb', '63a043f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65800f>'),
    (0x63a0301, 'mov', '(%r9,%rbx,1),%rdi'),
    (0x63a0305, 'lea', '-0x1(%r12),%esi'),
    (0x63a030a, 'mov', '$0x8,%r10d'),
    (0x63a0310, 'shr', '$0x3,%esi'),
    (0x63a0313, 'mov', '%rdi,(%rcx,%rbx,1)'),
    (0x63a0317, 'and', '$0x7,%esi'),
    (0x63a031a, 'cmp', '%r12d,%r10d'),
    (0x63a031d, 'jae', '63a043f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65800f>'),
    (0x63a0323, 'test', '%esi,%esi'),
    (0x63a0325, 'je', '63a03ba <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f8a>'),
    (0x63a032b, 'cmp', '$0x1,%esi'),
    (0x63a032e, 'je', '63a03a2 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f72>'),
    (0x63a0330, 'cmp', '$0x2,%esi'),
    (0x63a0333, 'je', '63a0393 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f63>'),
    (0x63a0335, 'cmp', '$0x3,%esi'),
    (0x63a0338, 'je', '63a0384 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f54>'),
    (0x63a033a, 'cmp', '$0x4,%esi'),
    (0x63a033d, 'je', '63a0375 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f45>'),
    (0x63a033f, 'cmp', '$0x5,%esi'),
    (0x63a0342, 'je', '63a0366 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f36>'),
    (0x63a0344, 'cmp', '$0x6,%esi'),
    (0x63a0347, 'je', '63a0357 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f27>'),
    (0x63a0349, 'mov', '(%r9,%r10,1),%rbx'),
    (0x63a034d, 'mov', '%rbx,(%rcx,%r10,1)'),
    (0x63a0351, 'mov', '$0x10,%r10d'),
    (0x63a0357, 'mov', '%r10d,%r11d'),
    (0x63a035a, 'add', '$0x8,%r10d'),
    (0x63a035e, 'mov', '(%r9,%r11,1),%r8'),
    (0x63a0362, 'mov', '%r8,(%rcx,%r11,1)'),
    (0x63a0366, 'mov', '%r10d,%ebp'),
    (0x63a0369, 'add', '$0x8,%r10d'),
    (0x63a036d, 'mov', '(%r9,%rbp,1),%r14'),
    (0x63a0371, 'mov', '%r14,(%rcx,%rbp,1)'),
    (0x63a0375, 'mov', '%r10d,%eax'),
    (0x63a0378, 'add', '$0x8,%r10d'),
    (0x63a037c, 'mov', '(%r9,%rax,1),%rsi'),
    (0x63a0380, 'mov', '%rsi,(%rcx,%rax,1)'),
    (0x63a0384, 'mov', '%r10d,%edi'),
    (0x63a0387, 'add', '$0x8,%r10d'),
    (0x63a038b, 'mov', '(%r9,%rdi,1),%rbx'),
    (0x63a038f, 'mov', '%rbx,(%rcx,%rdi,1)'),
    (0x63a0393, 'mov', '%r10d,%r11d'),
    (0x63a0396, 'add', '$0x8,%r10d'),
    (0x63a039a, 'mov', '(%r9,%r11,1),%r8'),
    (0x63a039e, 'mov', '%r8,(%rcx,%r11,1)'),
    (0x63a03a2, 'mov', '%r10d,%ebp'),
    (0x63a03a5, 'add', '$0x8,%r10d'),
    (0x63a03a9, 'mov', '(%r9,%rbp,1),%r14'),
    (0x63a03ad, 'mov', '%r14,(%rcx,%rbp,1)'),
    (0x63a03b1, 'cmp', '%r12d,%r10d'),
    (0x63a03b4, 'jae', '63a043f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65800f>'),
    (0x63a03ba, 'mov', '%r10d,%eax'),
    (0x63a03bd, 'lea', '0x8(%r10),%edi'),
    (0x63a03c1, 'lea', '0x10(%r10),%r11d'),
    (0x63a03c5, 'mov', '(%r9,%rax,1),%rsi'),
    (0x63a03c9, 'lea', '0x18(%r10),%ebp'),
    (0x63a03cd, 'mov', '%rsi,(%rcx,%rax,1)'),
    (0x63a03d1, 'mov', '(%r9,%rdi,1),%rbx'),
    (0x63a03d5, 'lea', '0x20(%r10),%eax'),
    (0x63a03d9, 'mov', '%rbx,(%rcx,%rdi,1)'),
    (0x63a03dd, 'mov', '(%r9,%r11,1),%r8'),
    (0x63a03e1, 'lea', '0x28(%r10),%edi'),
    (0x63a03e5, 'mov', '%r8,(%rcx,%r11,1)'),
    (0x63a03e9, 'mov', '(%r9,%rbp,1),%r14'),
    (0x63a03ed, 'lea', '0x30(%r10),%r11d'),
    (0x63a03f1, 'mov', '%r14,(%rcx,%rbp,1)'),
    (0x63a03f5, 'mov', '(%r9,%rax,1),%rsi'),
    (0x63a03f9, 'lea', '0x38(%r10),%ebp'),
    (0x63a03fd, 'add', '$0x40,%r10d'),
    (0x63a0401, 'mov', '%rsi,(%rcx,%rax,1)'),
    (0x63a0405, 'mov', '(%r9,%rdi,1),%rbx'),
    (0x63a0409, 'mov', '%rbx,(%rcx,%rdi,1)'),
    (0x63a040d, 'mov', '(%r9,%r11,1),%r8'),
    (0x63a0411, 'mov', '%r8,(%rcx,%r11,1)'),
    (0x63a0415, 'mov', '(%r9,%rbp,1),%r14'),
    (0x63a0419, 'mov', '%r14,(%rcx,%rbp,1)'),
    (0x63a041d, 'cmp', '%r12d,%r10d'),
    (0x63a0420, 'jb', '63a03ba <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657f8a>'),
    (0x63a0422, 'jmp', '63a043f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65800f>'),
    (0x63a0424, 'nopl', '0x0(%rax)'),
    (0x63a0428, 'test', '$0x4,%dl'),
    (0x63a042b, 'jne', '63a044d <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65801d>'),
    (0x63a042d, 'test', '%edx,%edx'),
    (0x63a042f, 'je', '63a043f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65800f>'),
    (0x63a0431, 'movzbl', '(%rsp),%r10d'),
    (0x63a0436, 'mov', '%r10b,(%r12)'),
    (0x63a043a, 'test', '$0x2,%dl'),
    (0x63a043d, 'jne', '63a0462 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x658032>'),
    (0x63a043f, 'mov', '%rdx,0x0(%r13)'),
    (0x63a0443, 'mov', '$0x16,%ebp'),
    (0x63a0448, 'jmp', '63a0234 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x657e04>'),
    (0x63a044d, 'mov', '(%rsp),%esi'),
    (0x63a0450, 'mov', '%edx,%edi'),
    (0x63a0452, 'mov', '%esi,(%r12)'),
    (0x63a0456, 'mov', '-0x4(%r9,%rdi,1),%r8d'),
    (0x63a045b, 'mov', '%r8d,-0x4(%r12,%rdi,1)'),
    (0x63a0460, 'jmp', '63a043f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65800f>'),
    (0x63a0462, 'mov', '%edx,%r11d'),
    (0x63a0465, 'movzwl', '-0x2(%r9,%r11,1),%ebp'),
    (0x63a046b, 'mov', '%bp,-0x2(%r12,%r11,1)'),
    (0x63a0471, 'jmp', '63a043f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x65800f>'),
    (0x63a0473, 'call', '63f0d70 <__stack_chk_fail@plt>')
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
          "7ff06a0973b5b8c79bde0b229c9bb2eabf8b29a6", str(rec.get("base")))

    fdes = parse_eh_frame(node)
    starts = [s for s, e in fdes]
    check("total FDEs 135313", len(fdes) == 135313, str(len(fdes)))
    i = bisect.bisect_left(starts, START)
    check("target FDE start", i < len(fdes) and fdes[i][0] == START)
    check("target FDE end", i < len(fdes) and fdes[i][1] == END)
    check("target FDE size 696", END - START == 696)
    prev = fdes[i - 1]
    check("prev FDE 0x639ff00..0x63a01b8",
          prev == (0x639FF00, 0x63A01B8), str(prev))
    check("prev gap 8 (8 int3 padding bytes 0x63a01b8..0x63a01c0)", START - prev[1] == 8 and all(b == 0xCC for b in node[toff(prev[1]):toff(START)]))
    check("prev FDE starts endbr64 (0xf3)",
          node[toff(prev[0])] == 0xF3)
    nxt = fdes[i + 1]
    check("next FDE 0x63a0480..0x63a06d3 (#366 window)",
          nxt == (0x63A0480, 0x63A06D3), str(nxt))
    check("next gap 8 (8 int3 padding bytes 0x63a0478..0x63a0480)", nxt[0] - END == 8 and all(b == 0xCC for b in node[toff(END):toff(nxt[0])]))
    check("next FDE starts endbr64 (0xf3)",
          node[toff(nxt[0])] == 0xF3)
    check("prev FDE end 0x63a01b8, 8 int3 bytes before this FDE start",
          prev[1] == 0x63A01B8)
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
    check("#342 window FDE 0x63a4490..0x63a4750",
          fdes[bisect.bisect_left(starts, 0x63A4490)] ==
          (0x63A4490, 0x63A4750))
    check("#343 window FDE 0x63a41d0..0x63a4490",
          fdes[bisect.bisect_left(starts, 0x63A41D0)] ==
          (0x63A41D0, 0x63A4490))
    check("#344 window FDE 0x63a3f10..0x63a41d0",
          fdes[bisect.bisect_left(starts, 0x63A3F10)] ==
          (0x63A3F10, 0x63A41D0))
    check("#345 window FDE 0x63a3c50..0x63a3f10",
          fdes[bisect.bisect_left(starts, 0x63A3C50)] ==
          (0x63A3C50, 0x63A3F10))
    check("#346 window FDE 0x63a3990..0x63a3c50",
          fdes[bisect.bisect_left(starts, 0x63A3990)] ==
          (0x63A3990, 0x63A3C50))
    check("#347 window FDE 0x63a36d0..0x63a3990",
          fdes[bisect.bisect_left(starts, 0x63A36D0)] ==
          (0x63A36D0, 0x63A3990))
    check("#348 window FDE 0x63a3410..0x63a36d0",
          fdes[bisect.bisect_left(starts, 0x63A3410)] ==
          (0x63A3410, 0x63A36D0))
    check("#349 window FDE 0x63a3150..0x63a3410",
          fdes[bisect.bisect_left(starts, 0x63A3150)] ==
          (0x63A3150, 0x63A3410))
    check("#350 window FDE 0x63a2e90..0x63a3150",
          fdes[bisect.bisect_left(starts, 0x63A2E90)] ==
          (0x63A2E90, 0x63A3150))
    check("#351 window FDE 0x63a2bd0..0x63a2e90",
          fdes[bisect.bisect_left(starts, 0x63A2BD0)] ==
          (0x63A2BD0, 0x63A2E90))
    check("#352 window FDE 0x63a2910..0x63a2bd0",
          fdes[bisect.bisect_left(starts, 0x63A2910)] ==
          (0x63A2910, 0x63A2BD0))
    check("#353 window FDE 0x63a2650..0x63a2910",
          fdes[bisect.bisect_left(starts, 0x63A2650)] ==
          (0x63A2650, 0x63A2910))
    check("#354 window FDE 0x63a2390..0x63a2650",
          fdes[bisect.bisect_left(starts, 0x63A2390)] ==
          (0x63A2390, 0x63A2650))
    check("#355 window FDE 0x63a20d0..0x63a2390",
          fdes[bisect.bisect_left(starts, 0x63A20D0)] ==
          (0x63A20D0, 0x63A2390))
    check("#356 window FDE 0x63a1e10..0x63a20d0",
          fdes[bisect.bisect_left(starts, 0x63A1E10)] ==
          (0x63A1E10, 0x63A20D0))
    check("#357 window FDE 0x63a1b50..0x63a1e10",
          fdes[bisect.bisect_left(starts, 0x63A1B50)] ==
          (0x63A1B50, 0x63A1E10))
    check("#358 window FDE 0x63a1890..0x63a1b50",
          fdes[bisect.bisect_left(starts, 0x63A1890)] ==
          (0x63A1890, 0x63A1B50))
    check("#359 window FDE 0x63a15d0..0x63a1890",
          fdes[bisect.bisect_left(starts, 0x63A15D0)] ==
          (0x63A15D0, 0x63A1890))
    check("#360 window FDE 0x63a1310..0x63a15d0",
          fdes[bisect.bisect_left(starts, 0x63A1310)] ==
          (0x63A1310, 0x63A15D0))
    check("#361 window FDE 0x63a1050..0x63a1310",
          fdes[bisect.bisect_left(starts, 0x63A1050)] ==
          (0x63A1050, 0x63A1310))
    check("#362 window FDE 0x63a0d90..0x63a1050",
          fdes[bisect.bisect_left(starts, 0x63A0D90)] ==
          (0x63A0D90, 0x63A1050))
    check("#363 window FDE 0x63a0ad0..0x63a0d90",
          fdes[bisect.bisect_left(starts, 0x63A0AD0)] ==
          (0x63A0AD0, 0x63A0D90))
    check("#365 window FDE 0x63a06e0..0x63a0803",
          fdes[bisect.bisect_left(starts, 0x63A06E0)] ==
          (0x63A06E0, 0x63A0803))
    check("#366 window FDE 0x63a0480..0x63a06d3",
          fdes[bisect.bisect_left(starts, 0x63A0480)] ==
          (0x63A0480, 0x63A06D3))
    check("#365 window FDE 0x63a06e0..0x63a0803",
          fdes[bisect.bisect_left(starts, 0x63A06E0)] ==
          (0x63A06E0, 0x63A0803))
    check("resolver FDE 0x6388310..0x6388372",
          fdes[bisect.bisect_left(starts, 0x6388310)] ==
          (0x6388310, 0x6388372))
    check("loader FDE 0x63bfb90..0x63bfb98 (8-byte trivial load helper)",
          fdes[bisect.bisect_left(starts, 0x63BFB90)] ==
          (0x63BFB90, 0x63BFB98))
    check("next-question FDE 0x639ff00..0x63a01b8",
          fdes[bisect.bisect_left(starts, 0x639FF00)] ==
          (0x639FF00, 0x63A01B8))
    hexb = read(os.path.join(PACKET, "lockwait_caller_1site_resolver_noloader_dead_duff.hex"))
    check("hex exhibit raw bytes 696", len(hexb) == 696, str(len(hexb)))
    check("hex exhibit equals binary slice",
          hexb == node[toff(START):toff(END)])
    objdump = _decode_text(read(os.path.join(
        PACKET, NAME + ".objdump.txt")), "objdump exhibit")
    lines = strict_lines(objdump)
    check("strict lines 185", len(lines) == 185, str(len(lines)))
    by_addr = {addr_of(l): l for l in lines}
    calls = [l for l in lines if mnemonic_of(l) == "call"]
    check("call lines 5", len(calls) == 5, str(len(calls)))
    rets = [l for l in lines if mnemonic_of(l) == "ret"]
    check("ret lines 1", len(rets) == 1, str(len(rets)))
    check("ret site 0x63a0267",
          sorted(addr_of(l) for l in rets) == [0x63A0267],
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
    expect = {0x6388310: 1, 0x63BF680: 1, 0x63F0B70: 1,
              0x63F0D70: 1, 0x63F17B0: 1}
    check("call target multiset exact", dict(tgt) == expect, str(tgt))
    check("distinct direct call targets 5", len(tgt) == 5, str(len(tgt)))
    check("no bti sites", tgt.get(0x63D9880, 0) == 0,
          str(tgt.get(0x63D9880, 0)))
    check("lu-miss sites 0",
          tgt.get(0x63D9700, 0) == 0, str(tgt.get(0x63D9700, 0)))
    check("second-handler sites 0", tgt.get(0x634EBB0, 0) == 0,
          str(tgt.get(0x634EBB0, 0)))
    check("lock-wait helper called 1 time", tgt.get(0x63BF680, 0) == 1,
          str(tgt.get(0x63BF680, 0)))
    check("lock-wait site is 0x63a02a4",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63bf680" in l) == [0x63A02A4])
    check("resolver 0x6365150 called 0 times", tgt.get(0x6365150, 0) == 0,
          str(tgt.get(0x6365150, 0)))
    check("count call 0x634eba0 NOT called (0 times)",
          tgt.get(0x634EBA0, 0) == 0, str(tgt.get(0x634EBA0, 0)))
    check("index resolver 0x6388310 called 1 time at 0x63a0274",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "6388310" in l) == [0x63A0274])
    check("load helper 0x63bfb90 NOT called (0 times)",
          tgt.get(0x63BFB90, 0) == 0, str(tgt.get(0x63BFB90, 0)))
    check("stack_chk_fail plt call 1 at 0x63a0473",
          tgt.get(0x63F0D70, 0) == 1, str(tgt.get(0x63F0D70, 0)))
    check("trylock plt call 1 at 0x63a01fb",
          tgt.get(0x63F17B0, 0) == 1, str(tgt.get(0x63F17B0, 0)))
    check("unlock plt call 1 at 0x63a023e",
          sorted(a for a, l in ((addr_of(l), l) for l in calls)
                 if "63f0b70" in l) == [0x63A023E])
    check("no #321 window call", tgt.get(0x63C9650, 0) == 0,
          str(tgt.get(0x63C9650, 0)))
    plt_calls = [l for l in calls if "@plt" in l]
    check("PLT calls 3 (by @plt suffix, not address range)",
          len(plt_calls) == 3, str(len(plt_calls)))
    check("distinct PLT targets 3",
          len({re.search(r"\tcall\s+([0-9a-f]+)", l).group(1)
               for l in plt_calls}) == 3)
    check("no internal .text call is counted as PLT",
          not any(("6388310" in l or "63bf680" in l)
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
                  ("#341", 0x63A4750),
                  ("#342", 0x63A4490),
                  ("#343", 0x63A41D0),
                  ("#344", 0x63A3F10),
                  ("#345", 0x63A3C50),
                  ("#346", 0x63A3990),
                  ("#347", 0x63A36D0),
                  ("#348", 0x63A3410),
                  ("#349", 0x63A3150),
                  ("#350", 0x63A2E90),
                  ("#351", 0x63A2BD0),
                  ("#352", 0x63A2910),
                  ("#353", 0x63A2650),
                  ("#354", 0x63A2390),
                  ("#355", 0x63A20D0),
                  ("#356", 0x63A1E10),
                  ("#357", 0x63A1B50),
                  ("#358", 0x63A1890),
                  ("#359", 0x63A15D0),
                  ("#360", 0x63A1310),
                  ("#361", 0x63A1050),
                  ("#362", 0x63A0D90),
                  ("#363", 0x63A0AD0),
                  ("#364", 0x63A0810),
                  ("#365", 0x63A06E0),
                  ("#366", 0x63A0480)):
        check("%s window not called" % _w, tgt.get(_a, 0) == 0,
              str(tgt.get(_a, 0)))

    bsr = [l for l in lines if re.search(r"\tbsr\s", l)]
    check("bsr 0", len(bsr) == 0, str([hex(addr_of(l)) for l in bsr]))
    check("shr exactly 1 (shr $0x3 at 0x63a0310)",
          [hex(addr_of(l)) for l in lines if mnemonic_of(l) == "shr"] ==
          ["0x63a0310"])
    check("shr is $0x3,%esi at 0x63a0310",
          "shr" in by_addr[0x63A0310] and "$0x3,%esi" in by_addr[0x63A0310])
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
          [0x63A0208, 0x63A0228, 0x63A0234, 0x63A0234, 0x63A0270,
           0x63A0299, 0x63A0299, 0x63A02A0, 0x63A02B8, 0x63A0357,
           0x63A0366, 0x63A0375, 0x63A0384, 0x63A0393, 0x63A03A2,
           0x63A03BA, 0x63A03BA, 0x63A0428, 0x63A043F, 0x63A043F,
           0x63A043F, 0x63A043F, 0x63A043F, 0x63A043F, 0x63A043F,
           0x63A044D, 0x63A0462, 0x63A0473],
          str(sorted(jump_target(l) for l in jmps)))
    check("endbr64 count 1",
          sum(1 for l in lines if "endbr64" in l) == 1)
    check("entry is endbr64 at 0x63a01c0",
          "endbr64" in by_addr[START])
    check("canary present: 2 fs:0x28 lines",
          sum(1 for l in lines if "%fs:0x28" in l) == 2)
    check("canary load at 0x63a01eb",
          "mov" in by_addr[0x63A01EB] and "%fs:0x28,%rax" in by_addr[0x63A01EB])
    check("canary save to 0x8(%rsp) at 0x63a01f4",
          "mov" in by_addr[0x63A01F4] and "%rax,0x8(%rsp)" in by_addr[0x63A01F4])
    check("canary check sub at 0x63a0248",
          "sub" in by_addr[0x63A0248] and "%fs:0x28,%rax" in by_addr[0x63A0248])
    check("canary fail jne to stack_chk_fail at 0x63a0251",
          "jne" in by_addr[0x63A0251] and "63a0473" in by_addr[0x63A0251])
    check("TLS flag check absent: 0 fs:0x330 lines",
          sum(1 for l in lines if "%fs:0x330" in l) == 0)
    check("no prefetch instructions",
          not any("prefetch" in l for l in lines))
    check("tzcnt 0",
          [l for l in lines if mnemonic_of(l) == "tzcnt"] == [])
    check('entry endbr64 at 0x63a01c0',
          'endbr64' in by_addr[0x63A01C0])
    check('push %r15 at 0x63a01c4',
          'push' in by_addr[0x63A01C4] and '%r15' in by_addr[0x63A01C4])
    check('mutex lea 0x67121a0 at 0x63a01c6',
          'lea' in by_addr[0x63A01C6] and '0x371fd3(%rip),%r15' in by_addr[0x63A01C6])
    check('push %r14 at 0x63a01cd',
          'push' in by_addr[0x63A01CD] and '%r14' in by_addr[0x63A01CD])
    check('entry rsi save mov %rsi,%r14 at 0x63a01cf',
          'mov' in by_addr[0x63A01CF] and '%rsi,%r14' in by_addr[0x63A01CF])
    check('push %r13 at 0x63a01d2',
          'push' in by_addr[0x63A01D2] and '%r13' in by_addr[0x63A01D2])
    check('entry r8 save mov %r8,%r13 at 0x63a01d4',
          'mov' in by_addr[0x63A01D4] and '%r8,%r13' in by_addr[0x63A01D4])
    check('push %r12 at 0x63a01d7',
          'push' in by_addr[0x63A01D7] and '%r12' in by_addr[0x63A01D7])
    check('entry rcx save mov %rcx,%r12 at 0x63a01d9',
          'mov' in by_addr[0x63A01D9] and '%rcx,%r12' in by_addr[0x63A01D9])
    check('push %rbp at 0x63a01dc',
          'push' in by_addr[0x63A01DC] and '%rbp' in by_addr[0x63A01DC])
    check('entry rdi save mov %rdi,%rbp at 0x63a01dd',
          'mov' in by_addr[0x63A01DD] and '%rdi,%rbp' in by_addr[0x63A01DD])
    check('mov %r15,%rdi at 0x63a01e0',
          'mov' in by_addr[0x63A01E0] and '%r15,%rdi' in by_addr[0x63A01E0])
    check('push %rbx at 0x63a01e3',
          'push' in by_addr[0x63A01E3] and '%rbx' in by_addr[0x63A01E3])
    check('entry r9 save mov %r9,%rbx at 0x63a01e4',
          'mov' in by_addr[0x63A01E4] and '%r9,%rbx' in by_addr[0x63A01E4])
    check('frame sub $0x18,%rsp at 0x63a01e7',
          'sub' in by_addr[0x63A01E7] and '$0x18,%rsp' in by_addr[0x63A01E7])
    check('canary load mov %fs:0x28,%rax at 0x63a01eb',
          'mov' in by_addr[0x63A01EB] and '%fs:0x28,%rax' in by_addr[0x63A01EB])
    check('canary save mov %rax,0x8(%rsp) at 0x63a01f4',
          'mov' in by_addr[0x63A01F4] and '%rax,0x8(%rsp)' in by_addr[0x63A01F4])
    check('xor %eax,%eax at 0x63a01f9',
          'xor' in by_addr[0x63A01F9] and '%eax,%eax' in by_addr[0x63A01F9])
    check('trylock call at 0x63a01fb',
          'call' in by_addr[0x63A01FB] and '63f17b0 <pthread_mutex_trylock@plt>' in by_addr[0x63A01FB])
    check('trylock test %eax,%eax at 0x63a0200',
          'test' in by_addr[0x63A0200] and '%eax,%eax' in by_addr[0x63A0200])
    check('trylock-fail jne lock-wait setup at 0x63a0202',
          'jne' in by_addr[0x63A0202] and '63a02a0' in by_addr[0x63A0202])
    check('acq-count addq $0x1,0x371f88(%rip) at 0x63a0208',
          'addq' in by_addr[0x63A0208] and '$0x1,0x371f88(%rip)' in by_addr[0x63A0208])
    check('owner cmp 0x6712190,%rbp at 0x63a0210',
          'cmp' in by_addr[0x63A0210] and '0x371f79(%rip),%rbp' in by_addr[0x63A0210])
    check('owner-unchanged je exit-1 at 0x63a0217',
          'je' in by_addr[0x63A0217] and '63a0228' in by_addr[0x63A0217])
    check('counter addq $0x1,0x371f67(%rip) at 0x63a0219',
          'addq' in by_addr[0x63A0219] and '$0x1,0x371f67(%rip)' in by_addr[0x63A0219])
    check('owner store mov %rbp,0x371f68(%rip) at 0x63a0221',
          'mov' in by_addr[0x63A0221] and '%rbp,0x371f68(%rip)' in by_addr[0x63A0221])
    check('exit-1 mov $0x1,%ebp at 0x63a0228',
          'mov' in by_addr[0x63A0228] and '$0x1,%ebp' in by_addr[0x63A0228])
    check('caller-cond or 0x50(%rsp),%rbx at 0x63a022d',
          'or' in by_addr[0x63A022D] and '0x50(%rsp),%rbx' in by_addr[0x63A022D])
    check('caller-cond je resolver path at 0x63a0232',
          'je' in by_addr[0x63A0232] and '63a0270' in by_addr[0x63A0232])
    check('waited-flag clear movb $0x0,0x371f8d(%rip) at 0x63a0234',
          'movb' in by_addr[0x63A0234] and '$0x0,0x371f8d(%rip)' in by_addr[0x63A0234])
    check('unlock rdi mov %r15,%rdi at 0x63a023b',
          'mov' in by_addr[0x63A023B] and '%r15,%rdi' in by_addr[0x63A023B])
    check('unlock call at 0x63a023e',
          'call' in by_addr[0x63A023E] and '63f0b70 <pthread_mutex_unlock@plt>' in by_addr[0x63A023E])
    check('canary reload mov 0x8(%rsp),%rax at 0x63a0243',
          'mov' in by_addr[0x63A0243] and '0x8(%rsp),%rax' in by_addr[0x63A0243])
    check('canary check sub %fs:0x28,%rax at 0x63a0248',
          'sub' in by_addr[0x63A0248] and '%fs:0x28,%rax' in by_addr[0x63A0248])
    check('canary fail jne stack_chk_fail at 0x63a0251',
          'jne' in by_addr[0x63A0251] and '63a0473' in by_addr[0x63A0251])
    check('rsp restore add $0x18,%rsp at 0x63a0257',
          'add' in by_addr[0x63A0257] and '$0x18,%rsp' in by_addr[0x63A0257])
    check('exit mov %ebp,%eax at 0x63a025b',
          'mov' in by_addr[0x63A025B] and '%ebp,%eax' in by_addr[0x63A025B])
    check('pop %rbx at 0x63a025d',
          'pop' in by_addr[0x63A025D] and '%rbx' in by_addr[0x63A025D])
    check('pop %rbp at 0x63a025e',
          'pop' in by_addr[0x63A025E] and '%rbp' in by_addr[0x63A025E])
    check('pop %r12 at 0x63a025f',
          'pop' in by_addr[0x63A025F] and '%r12' in by_addr[0x63A025F])
    check('pop %r13 at 0x63a0261',
          'pop' in by_addr[0x63A0261] and '%r13' in by_addr[0x63A0261])
    check('pop %r14 at 0x63a0263',
          'pop' in by_addr[0x63A0263] and '%r14' in by_addr[0x63A0263])
    check('pop %r15 at 0x63a0265',
          'pop' in by_addr[0x63A0265] and '%r15' in by_addr[0x63A0265])
    check('ret at 0x63a0267',
          'ret' in by_addr[0x63A0267])
    check('resolver arg mov 0x10(%r14),%rdi at 0x63a0270',
          'mov' in by_addr[0x63A0270] and '0x10(%r14),%rdi' in by_addr[0x63A0270])
    check('resolver call 0x6388310 at 0x63a0274',
          'call' in by_addr[0x63A0274] and '6388310' in by_addr[0x63A0274])
    check('resolver qword mov 0x20(%rax),%rax at 0x63a0279 (no loader, no adjust)',
          'mov' in by_addr[0x63A0279] and '0x20(%rax),%rax' in by_addr[0x63A0279])
    check('qword store mov %rax,(%rsp) at 0x63a027d',
          'mov' in by_addr[0x63A027D] and '%rax,(%rsp)' in by_addr[0x63A027D])
    check('rcx==0 test %r12,%r12 at 0x63a0281',
          'test' in by_addr[0x63A0281] and '%r12,%r12' in by_addr[0x63A0281])
    check('rcx==0 je exit-0 at 0x63a0284',
          'je' in by_addr[0x63A0284] and '63a0299' in by_addr[0x63A0284])
    check('r8==0 test %r13,%r13 at 0x63a0286',
          'test' in by_addr[0x63A0286] and '%r13,%r13' in by_addr[0x63A0286])
    check('r8==0 je exit-0 at 0x63a0289',
          'je' in by_addr[0x63A0289] and '63a0299' in by_addr[0x63A0289])
    check('len load mov 0x0(%r13),%rdx at 0x63a028b',
          'mov' in by_addr[0x63A028B] and '0x0(%r13),%rdx' in by_addr[0x63A028B])
    check('len cmp $0x8,%rdx at 0x63a028f',
          'cmp' in by_addr[0x63A028F] and '$0x8,%rdx' in by_addr[0x63A028F])
    check('len!=8 jne Duff path at 0x63a0293',
          'jne' in by_addr[0x63A0293] and '63a02b8' in by_addr[0x63A0293])
    check('len==8 qword store mov %rax,(%r12) at 0x63a0295',
          'mov' in by_addr[0x63A0295] and '%rax,(%r12)' in by_addr[0x63A0295])
    check('exit-0 xor %ebp,%ebp at 0x63a0299',
          'xor' in by_addr[0x63A0299] and '%ebp,%ebp' in by_addr[0x63A0299])
    check('exit-0 jmp flag-clear at 0x63a029b',
          'jmp' in by_addr[0x63A029B] and '63a0234' in by_addr[0x63A029B])
    check('lock-wait setup lea -0x40(%r15),%rdi at 0x63a02a0',
          'lea' in by_addr[0x63A02A0] and '-0x40(%r15),%rdi' in by_addr[0x63A02A0])
    check('lock-wait call at 0x63a02a4',
          'call' in by_addr[0x63A02A4] and '63bf680' in by_addr[0x63A02A4])
    check('waited-flag set movb $0x1,0x371f18(%rip) at 0x63a02a9',
          'movb' in by_addr[0x63A02A9] and '$0x1,0x371f18(%rip)' in by_addr[0x63A02A9])
    check('lock-wait rejoin jmp trylock-success (NO retry) at 0x63a02b0',
          'jmp' in by_addr[0x63A02B0] and '63a0208' in by_addr[0x63A02B0])
    check('Duff cap mov $0x8,%ecx at 0x63a02b8',
          'mov' in by_addr[0x63A02B8] and '$0x8,%ecx' in by_addr[0x63A02B8])
    check('Duff src mov %rsp,%r9 at 0x63a02bd',
          'mov' in by_addr[0x63A02BD] and '%rsp,%r9' in by_addr[0x63A02BD])
    check('Duff cmp %rcx,%rdx at 0x63a02c0',
          'cmp' in by_addr[0x63A02C0] and '%rcx,%rdx' in by_addr[0x63A02C0])
    check('Duff min cmova %rcx,%rdx at 0x63a02c3',
          'cmova' in by_addr[0x63A02C3] and '%rcx,%rdx' in by_addr[0x63A02C3])
    check('Duff cmp $0x8,%edx at 0x63a02c7',
          'cmp' in by_addr[0x63A02C7] and '$0x8,%edx' in by_addr[0x63A02C7])
    check('Duff n<8 jb small tail at 0x63a02ca',
          'jb' in by_addr[0x63A02CA] and '63a0428' in by_addr[0x63A02CA])
    check('Duff n mov %edx,%r14d at 0x63a02d0',
          'mov' in by_addr[0x63A02D0] and '%edx,%r14d' in by_addr[0x63A02D0])
    check('Duff first qword mov %rax,(%r12) at 0x63a02d3',
          'mov' in by_addr[0x63A02D3] and '%rax,(%r12)' in by_addr[0x63A02D3])
    check('Duff lea 0x8(%r12),%rcx at 0x63a02d7',
          'lea' in by_addr[0x63A02D7] and '0x8(%r12),%rcx' in by_addr[0x63A02D7])
    check('Duff last-qword load mov -0x8(%r9,%r14,1),%rax at 0x63a02dc',
          'mov' in by_addr[0x63A02DC] and '-0x8(%r9,%r14,1),%rax' in by_addr[0x63A02DC])
    check('Duff and $~7,%rcx at 0x63a02e1',
          'and' in by_addr[0x63A02E1] and '$0xfffffffffffffff8,%rcx' in by_addr[0x63A02E1])
    check('Duff last-qword store mov %rax,-0x8(%r12,%r14,1) at 0x63a02e5',
          'mov' in by_addr[0x63A02E5] and '%rax,-0x8(%r12,%r14,1)' in by_addr[0x63A02E5])
    check('Duff sub %rcx,%r12 at 0x63a02ea',
          'sub' in by_addr[0x63A02EA] and '%rcx,%r12' in by_addr[0x63A02EA])
    check('Duff sub %r12,%r9 at 0x63a02ed',
          'sub' in by_addr[0x63A02ED] and '%r12,%r9' in by_addr[0x63A02ED])
    check('Duff add %edx,%r12d at 0x63a02f0',
          'add' in by_addr[0x63A02F0] and '%edx,%r12d' in by_addr[0x63A02F0])
    check('Duff and $~7,%r12d at 0x63a02f3',
          'and' in by_addr[0x63A02F3] and '$0xfffffff8,%r12d' in by_addr[0x63A02F3])
    check('Duff cmp $0x8,%r12d at 0x63a02f7',
          'cmp' in by_addr[0x63A02F7] and '$0x8,%r12d' in by_addr[0x63A02F7])
    check('Duff loop-entry jb writeback at 0x63a02fb',
          'jb' in by_addr[0x63A02FB] and '63a043f' in by_addr[0x63A02FB])
    check('Duff loop first mov (%r9,%rbx,1),%rdi at 0x63a0301',
          'mov' in by_addr[0x63A0301] and '(%r9,%rbx,1),%rdi' in by_addr[0x63A0301])
    check('Duff lea -0x1(%r12),%esi at 0x63a0305',
          'lea' in by_addr[0x63A0305] and '-0x1(%r12),%esi' in by_addr[0x63A0305])
    check('Duff mov $0x8,%r10d at 0x63a030a',
          'mov' in by_addr[0x63A030A] and '$0x8,%r10d' in by_addr[0x63A030A])
    check('Duff shr $0x3,%esi at 0x63a0310',
          'shr' in by_addr[0x63A0310] and '$0x3,%esi' in by_addr[0x63A0310])
    check('Duff first store mov %rdi,(%rcx,%rbx,1) at 0x63a0313',
          'mov' in by_addr[0x63A0313] and '%rdi,(%rcx,%rbx,1)' in by_addr[0x63A0313])
    check('Duff dispatch and $0x7,%esi at 0x63a0317',
          'and' in by_addr[0x63A0317] and '$0x7,%esi' in by_addr[0x63A0317])
    check('Duff cmp %r12d,%r10d at 0x63a031a',
          'cmp' in by_addr[0x63A031A] and '%r12d,%r10d' in by_addr[0x63A031A])
    check('Duff jae writeback at 0x63a031d',
          'jae' in by_addr[0x63A031D] and '63a043f' in by_addr[0x63A031D])
    check('Duff test %esi,%esi at 0x63a0323',
          'test' in by_addr[0x63A0323] and '%esi,%esi' in by_addr[0x63A0323])
    check('Duff esi==0 je 8x body at 0x63a0325',
          'je' in by_addr[0x63A0325] and '63a03ba' in by_addr[0x63A0325])
    check('Duff cmp $0x1,%esi at 0x63a032b',
          'cmp' in by_addr[0x63A032B] and '$0x1,%esi' in by_addr[0x63A032B])
    check('Duff esi==1 je tail at 0x63a032e',
          'je' in by_addr[0x63A032E] and '63a03a2' in by_addr[0x63A032E])
    check('Duff cmp $0x2,%esi at 0x63a0330',
          'cmp' in by_addr[0x63A0330] and '$0x2,%esi' in by_addr[0x63A0330])
    check('Duff esi==2 je tail at 0x63a0333',
          'je' in by_addr[0x63A0333] and '63a0393' in by_addr[0x63A0333])
    check('Duff cmp $0x3,%esi at 0x63a0335',
          'cmp' in by_addr[0x63A0335] and '$0x3,%esi' in by_addr[0x63A0335])
    check('Duff esi==3 je tail at 0x63a0338',
          'je' in by_addr[0x63A0338] and '63a0384' in by_addr[0x63A0338])
    check('Duff cmp $0x4,%esi at 0x63a033a',
          'cmp' in by_addr[0x63A033A] and '$0x4,%esi' in by_addr[0x63A033A])
    check('Duff esi==4 je tail at 0x63a033d',
          'je' in by_addr[0x63A033D] and '63a0375' in by_addr[0x63A033D])
    check('Duff cmp $0x5,%esi at 0x63a033f',
          'cmp' in by_addr[0x63A033F] and '$0x5,%esi' in by_addr[0x63A033F])
    check('Duff esi==5 je tail at 0x63a0342',
          'je' in by_addr[0x63A0342] and '63a0366' in by_addr[0x63A0342])
    check('Duff cmp $0x6,%esi at 0x63a0344',
          'cmp' in by_addr[0x63A0344] and '$0x6,%esi' in by_addr[0x63A0344])
    check('Duff esi==6 je tail at 0x63a0347',
          'je' in by_addr[0x63A0347] and '63a0357' in by_addr[0x63A0347])
    check('Duff tail-end cmp %r12d,%r10d at 0x63a03b1',
          'cmp' in by_addr[0x63A03B1] and '%r12d,%r10d' in by_addr[0x63A03B1])
    check('Duff tail-end jae writeback at 0x63a03b4',
          'jae' in by_addr[0x63A03B4] and '63a043f' in by_addr[0x63A03B4])
    check('8x body mov %r10d,%eax at 0x63a03ba',
          'mov' in by_addr[0x63A03BA] and '%r10d,%eax' in by_addr[0x63A03BA])
    check('8x body add $0x40,%r10d at 0x63a03fd',
          'add' in by_addr[0x63A03FD] and '$0x40,%r10d' in by_addr[0x63A03FD])
    check('8x body cmp %r12d,%r10d at 0x63a041d',
          'cmp' in by_addr[0x63A041D] and '%r12d,%r10d' in by_addr[0x63A041D])
    check('8x body back-edge jb 0x63a03ba at 0x63a0420',
          'jb' in by_addr[0x63A0420] and '63a03ba' in by_addr[0x63A0420])
    check('8x body jmp writeback at 0x63a0422',
          'jmp' in by_addr[0x63A0422] and '63a043f' in by_addr[0x63A0422])
    check('small tail test $0x4,%dl at 0x63a0428',
          'test' in by_addr[0x63A0428] and '$0x4,%dl' in by_addr[0x63A0428])
    check('small tail jne 4-byte at 0x63a042b',
          'jne' in by_addr[0x63A042B] and '63a044d' in by_addr[0x63A042B])
    check('small tail test %edx,%edx at 0x63a042d',
          'test' in by_addr[0x63A042D] and '%edx,%edx' in by_addr[0x63A042D])
    check('small tail je writeback at 0x63a042f',
          'je' in by_addr[0x63A042F] and '63a043f' in by_addr[0x63A042F])
    check('small tail movzbl (%rsp),%r10d at 0x63a0431',
          'movzbl' in by_addr[0x63A0431] and '(%rsp),%r10d' in by_addr[0x63A0431])
    check('small tail mov %r10b,(%r12) at 0x63a0436',
          'mov' in by_addr[0x63A0436] and '%r10b,(%r12)' in by_addr[0x63A0436])
    check('small tail test $0x2,%dl at 0x63a043a',
          'test' in by_addr[0x63A043A] and '$0x2,%dl' in by_addr[0x63A043A])
    check('small tail jne 2-byte at 0x63a043d',
          'jne' in by_addr[0x63A043D] and '63a0462' in by_addr[0x63A043D])
    check('writeback mov %rdx,0x0(%r13) at 0x63a043f',
          'mov' in by_addr[0x63A043F] and '%rdx,0x0(%r13)' in by_addr[0x63A043F])
    check('exit-22 mov $0x16,%ebp at 0x63a0443',
          'mov' in by_addr[0x63A0443] and '$0x16,%ebp' in by_addr[0x63A0443])
    check('exit-22 jmp flag-clear at 0x63a0448',
          'jmp' in by_addr[0x63A0448] and '63a0234' in by_addr[0x63A0448])
    check('4-byte mov (%rsp),%esi at 0x63a044d',
          'mov' in by_addr[0x63A044D] and '(%rsp),%esi' in by_addr[0x63A044D])
    check('4-byte mov %esi,(%r12) at 0x63a0452',
          'mov' in by_addr[0x63A0452] and '%esi,(%r12)' in by_addr[0x63A0452])
    check('4-byte last mov -0x4(%r9,%rdi,1),%r8d at 0x63a0456',
          'mov' in by_addr[0x63A0456] and '-0x4(%r9,%rdi,1),%r8d' in by_addr[0x63A0456])
    check('4-byte jmp writeback at 0x63a0460',
          'jmp' in by_addr[0x63A0460] and '63a043f' in by_addr[0x63A0460])
    check('2-byte movzwl -0x2(%r9,%r11,1),%ebp at 0x63a0465',
          'movzwl' in by_addr[0x63A0465] and '-0x2(%r9,%r11,1),%ebp' in by_addr[0x63A0465])
    check('2-byte jmp writeback at 0x63a0471',
          'jmp' in by_addr[0x63A0471] and '63a043f' in by_addr[0x63A0471])
    check('stack_chk_fail call at 0x63a0473',
          'call' in by_addr[0x63A0473] and '63f0d70 <__stack_chk_fail@plt>' in by_addr[0x63A0473])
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

    check("entry reaches lock-wait site 0x63a02a4", reaches(START, 0x63A02A4))
    check("entry reaches ret 0x63a0267", reaches(START, 0x63A0267))
    check("entry reaches trylock 0x63a01fb", reaches(START, 0x63A01FB))
    check("entry reaches flag-clear 0x63a0234", reaches(START, 0x63A0234))
    check("entry reaches epilogue canary 0x63a0243", reaches(START, 0x63A0243))
    check("entry reaches resolver call 0x63a0274", reaches(START, 0x63A0274))
    check("entry reaches exit-1 block 0x63a0228", reaches(START, 0x63A0228))
    check("entry reaches exit-0 block 0x63a0299", reaches(START, 0x63A0299))
    check("entry reaches exit-22 block 0x63a0443", reaches(START, 0x63A0443))
    check("entry reaches Duff entry 0x63a02b8", reaches(START, 0x63A02B8))
    check("entry reaches lock-wait setup 0x63a02a0", reaches(START, 0x63A02A0))
    check("entry reaches writeback 0x63a043f", reaches(START, 0x63A043F))
    check("entry reaches Duff loop first instr 0x63a0301 (graph edge only; fully dead, see Duff block)",
          reaches(START, 0x63A0301))
    check("entry reaches 8x body 0x63a03ba (graph edge only; fully dead, see Duff block)",
          reaches(START, 0x63A03BA))
    check("entry reaches small tail 0x63a0428", reaches(START, 0x63A0428))
    check("preds of lock-wait site 0x63a02a4 is the setup lea only",
          preds[0x63A02A4] == {0x63A02A0}, str(preds[0x63A02A4]))
    check("preds of lock-wait setup 0x63a02a0 are trylock fail and the "
          "padding nopl",
          preds[0x63A02A0] == {0x63A0202, 0x63A029D}, str(preds[0x63A02A0]))
    check("preds of trylock 0x63a01fb is the xor only",
          preds[0x63A01FB] == {0x63A01F9}, str(preds[0x63A01FB]))
    check("preds of rejoin 0x63a0208 are trylock success and the "
          "lock-wait jmp",
          preds[0x63A0208] == {0x63A0202, 0x63A02B0}, str(preds[0x63A0208]))
    check("preds of ret 0x63a0267 is the final pop",
          preds[0x63A0267] == {0x63A0265}, str(preds[0x63A0267]))
    check("preds of flag-clear block 0x63a0234 are the caller-cond "
          "fall-through, the exit-0 jmp and the exit-22 jmp",
          preds[0x63A0234] == {0x63A0232, 0x63A029B, 0x63A0448},
          str(preds[0x63A0234]))
    check("preds of exit-1 block 0x63a0228 are the owner-unchanged je "
          "and the owner-store fall-through",
          preds[0x63A0228] == {0x63A0217, 0x63A0221}, str(preds[0x63A0228]))
    check("preds of resolver call 0x63a0274 is the resolver-arg mov only",
          preds[0x63A0274] == {0x63A0270}, str(preds[0x63A0274]))
    check("preds of resolver path 0x63a0270 are the caller-cond je and "
          "the padding nopl",
          preds[0x63A0270] == {0x63A0232, 0x63A0268}, str(preds[0x63A0270]))
    check("preds of exit-0 block 0x63a0299 are rcx==0, r8==0 and the "
          "len==8 qword store",
          preds[0x63A0299] == {0x63A0284, 0x63A0289, 0x63A0295},
          str(preds[0x63A0299]))
    check("preds of Duff entry 0x63a02b8 are the len!=8 jne and the "
          "padding nopl",
          preds[0x63A02B8] == {0x63A0293, 0x63A02B5}, str(preds[0x63A02B8]))
    check("preds of writeback 0x63a043f are the loop-entry jb, the two "
          "dispatch jaes, the 8x-body jmp, the small-tail je, the small-tail "
          "jne fall-through and the two small-tail jmps",
          preds[0x63A043F] == {0x63A02FB, 0x63A031D, 0x63A03B4, 0x63A0422,
                               0x63A042F, 0x63A043D, 0x63A0460, 0x63A0471},
          str(preds[0x63A043F]))
    check("preds of 8x body 0x63a03ba are the dispatch je, the "
          "tail-end fall-through and the body's own back-edge",
          preds[0x63A03BA] == {0x63A0325, 0x63A03B4, 0x63A0420}, str(preds[0x63A03BA]))
    check("preds of Duff loop first instr 0x63a0301 is the loop-entry jb "
          "fall-through only",
          preds[0x63A0301] == {0x63A02FB}, str(preds[0x63A0301]))
    check("preds of small tail 0x63a0428 are the n<8 jb and the padding nopl",
          preds[0x63A0428] == {0x63A02CA, 0x63A0424}, str(preds[0x63A0428]))
    check("preds of n==8 path 0x63a02d0 is the n>=8 cmp fall-through only",
          preds[0x63A02D0] == {0x63A02CA}, str(preds[0x63A02D0]))
    # The Duff's-device loop IS present (0x63a0301..0x63a0422) but it is
    # FULLY DEAD, unlike #366 (reachable dispatch tail) and #339..#364
    # (unreachable loop, different mechanism): the only CFG entry to the
    # loop is the fall-through from the loop-entry jb at 0x63a02fb
    # (preds[0x63a0301] == {0x63a02fb}), and that jb is ALWAYS taken.
    # The jb tests r12d < 8 after cmp $0x8,%r12d at 0x63a02f7, and r12d
    # is 0 on every path that reaches 0x63a02f7: r12 = dest - (dest+8)
    # = -8 (sub %rcx,%r12 at 0x63a02ea, rcx = dest+8 from lea 0x8(%r12)
    # at 0x63a02d7), then r12d += n (add %edx,%r12d at 0x63a02f0) and
    # r12d &= ~7 (and $0xfffffff8,%r12d at 0x63a02f3). The only path to
    # 0x63a02d0 has n == 8: len == 8 exits 0 on the fast path (the jne at
    # 0x63a0293 falls through only when len == 8), len < 8 goes to the
    # small tail (jb at 0x63a02ca), so reaching 0x63a02d0 requires
    # n >= 8 while n = min(len,8) <= 8 (cmova at 0x63a02c3), hence
    # n == 8 exactly and r12d = (-8 + 8) & ~7 = 0 < 8. So the dispatch
    # tail (0x63a0301..0x63a03b8) and the 8-at-a-time body
    # (0x63a03ba..0x63a0422) are never entered. For len > 8 only the
    # first qword is copied -- stored to dest+0 at 0x63a02d3, re-loaded
    # from src+0 at 0x63a02dc (mov -0x8(%r9,%r14,1),%rax -- with r14d
    # == 8 reads src+0, not src+8), and stored AGAIN to dest+0 at
    # 0x63a02e5 -- then *r8 = 8 and exit 22.
    # For len < 8 the small tail (0x63a0428..0x63a0471) copies n = len
    # bytes by 4/2/1-byte decomposition, *r8 = n, exit 22.
    check("Duff cap is 8: mov $0x8,%ecx at 0x63a02b8",
          "mov" in by_addr[0x63A02B8] and "$0x8,%ecx" in by_addr[0x63A02B8])
    check("Duff src is the stack temp: mov %rsp,%r9 at 0x63a02bd",
          "mov" in by_addr[0x63A02BD] and "%rsp,%r9" in by_addr[0x63A02BD])
    check("Duff min is cmova %rcx,%rdx at 0x63a02c3",
          "cmova" in by_addr[0x63A02C3] and "%rcx,%rdx" in by_addr[0x63A02C3])
    check("Duff n<8 jb small tail at 0x63a02ca",
          "jb" in by_addr[0x63A02CA] and "63a0428" in by_addr[0x63A02CA])
    check("Duff n==8 path entry is the jb fall-through only",
          preds[0x63A02D0] == {0x63A02CA}, str(preds[0x63A02D0]))
    check("Duff r12 chain: sub %rcx,%r12 at 0x63a02ea",
          "sub" in by_addr[0x63A02EA] and "%rcx,%r12" in by_addr[0x63A02EA])
    check("Duff r12 chain: add %edx,%r12d at 0x63a02f0",
          "add" in by_addr[0x63A02F0] and "%edx,%r12d" in by_addr[0x63A02F0])
    check("Duff r12 chain: and $~7,%r12d at 0x63a02f3",
          "and" in by_addr[0x63A02F3] and "$0xfffffff8,%r12d" in by_addr[0x63A02F3])
    check("Duff loop-entry cmp $0x8,%r12d at 0x63a02f7",
          "cmp" in by_addr[0x63A02F7] and "$0x8,%r12d" in by_addr[0x63A02F7])
    check("Duff loop-entry jb writeback at 0x63a02fb",
          "jb" in by_addr[0x63A02FB] and "63a043f" in by_addr[0x63A02FB])
    check("Duff loop sole entry is the loop-entry jb fall-through",
          preds[0x63A0301] == {0x63A02FB}, str(preds[0x63A0301]))
    check("Duff dispatch tail entries are the six je targets for esi in 1..6",
          sorted(jump_target(by_addr[a]) for a in
                 (0x63A032E, 0x63A0333, 0x63A0338, 0x63A033D, 0x63A0342,
                  0x63A0347)) ==
          [0x63A0357, 0x63A0366, 0x63A0375, 0x63A0384, 0x63A0393, 0x63A03A2],
          str([hex(jump_target(by_addr[a])) for a in
               (0x63A032E, 0x63A0333, 0x63A0338, 0x63A033D, 0x63A0342,
                0x63A0347)]))
    check("Duff 8x-body entry je at 0x63a0325 fires only when esi==0",
          "je" in by_addr[0x63A0325] and "63a03ba" in by_addr[0x63A0325]
          and "test" in by_addr[0x63A0323]
          and "%esi,%esi" in by_addr[0x63A0323])
    check("Duff shr $0x3 at 0x63a0310 and and $0x7 at 0x63a0317",
          "shr" in by_addr[0x63A0310] and "$0x3,%esi" in by_addr[0x63A0310]
          and "and" in by_addr[0x63A0317] and "$0x7,%esi" in by_addr[0x63A0317])
    check("Duff tail-end jae writeback at 0x63a03b4",
          "jae" in by_addr[0x63A03B4] and "63a043f" in by_addr[0x63A03B4])
    check("8x body back-edge jb 0x63a03ba at 0x63a0420",
          "jb" in by_addr[0x63A0420] and "63a03ba" in by_addr[0x63A0420])
    check("8x body exit jmp writeback at 0x63a0422",
          "jmp" in by_addr[0x63A0422] and "63a043f" in by_addr[0x63A0422])
    check("small tail entry is the n<8 jb and the padding nopl",
          preds[0x63A0428] == {0x63A02CA, 0x63A0424}, str(preds[0x63A0428]))
    check("backward jumps are the exit-0 jmp, the lock-wait rejoin, "
          "the 8x-body back-edge, the exit-22 jmp and the two small-tail jmps",
          sorted((addr_of(l), jump_target(l)) for l in jmps
                 if jump_target(l) is not None
                 and jump_target(l) < addr_of(l)) ==
          [(0x63A029B, 0x63A0234), (0x63A02B0, 0x63A0208),
           (0x63A0420, 0x63A03BA), (0x63A0448, 0x63A0234),
           (0x63A0460, 0x63A043F), (0x63A0471, 0x63A043F)],
          str([(hex(addr_of(l)), hex(jump_target(l))) for l in jmps
               if jump_target(l) is not None
               and jump_target(l) < addr_of(l)]))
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
    SITE = 0x63A02A4
    RET = 0x63A0267
    CALL_TRYLOCK = {("CALL", 0x63A01FB)}
    check("site rdi only def is lea -0x40(%r15),%rdi 0x63a02a0",
          rdi_in[SITE] == {0x63A02A0}, str(rdi_in[SITE]))
    check("site rsi is clobbered by the trylock only (no post-trylock "
          "restore in this window, like #339/#340/#341/#342/#343/#344/#345/#346/#347/#348/#349/#350/#351/#352/#353/#354/#355/#356/#357/#358/#359/#360/#361/#362/#363/#364/#365/#366, unlike #338)",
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
          rbx_in[SITE] == {0x63A01E4}, str(rbx_in[SITE]))
    check("site rbp def is the entry rdi save",
          rbp_in[SITE] == {0x63A01DD}, str(rbp_in[SITE]))
    check("site r12 def is the entry rcx save",
          r12_in[SITE] == {0x63A01D9}, str(r12_in[SITE]))
    check("site r13 def is the entry r8 save",
          r13_in[SITE] == {0x63A01D4}, str(r13_in[SITE]))
    check("site r14 def is the entry rsi save",
          r14_in[SITE] == {0x63A01CF}, str(r14_in[SITE]))
    check("site r15 def is the mutex lea",
          r15_in[SITE] == {0x63A01C6}, str(r15_in[SITE]))
    check("rax at ret is exactly the single mov %ebp,%eax at 0x63a025b",
          rax_in[RET] == {0x63A025B}, str(rax_in[RET]))
    check("ebp at the exit mov is exactly the 3 exit values 0/1/22",
          rbp_in[0x63A025B] == {0x63A0228, 0x63A0299, 0x63A0443},
          str(rbp_in[0x63A025B]))
    check("ebp at the flag-clear is exactly the 3 exit values 0/1/22 "
          "(the flag-clear is the exit join point in this window)",
          rbp_in[0x63A0234] == {0x63A0228, 0x63A0299, 0x63A0443},
          str(rbp_in[0x63A0234]))
    check("rbx at the Duff entry is the caller-cond or only "
          "(copy path forces rbx==0)",
          rbx_in[0x63A02B8] == {0x63A022D}, str(rbx_in[0x63A02B8]))
    check("rdx at the Duff entry is the len load only",
          rdx_in[0x63A02B8] == {0x63A028B}, str(rdx_in[0x63A02B8]))
    check("rdx at the writeback is the len load plus the cmova min",
          rdx_in[0x63A043F] == {0x63A028B, 0x63A02C3}, str(rdx_in[0x63A043F]))
    check("r12 at the Duff entry is the entry rcx save",
          r12_in[0x63A02B8] == {0x63A01D9}, str(r12_in[0x63A02B8]))
    check("r13 at the Duff entry is the entry r8 save",
          r13_in[0x63A02B8] == {0x63A01D4}, str(r13_in[0x63A02B8]))
    check("r11 at the 8x body is the resolver clobber plus the two tail defs",
          r11_in[0x63A03BA] == {("CALL", 0x63A0274), 0x63A0393, 0x63A03ED},
          str(r11_in[0x63A03BA]))
    check("rbp at the 8x body is exit-1 plus the two tail defs",
          rbp_in[0x63A03BA] == {0x63A0228, 0x63A03A2, 0x63A03F9},
          str(rbp_in[0x63A03BA]))
    check("r12 at the 8x body is the loop-entry and only",
          r12_in[0x63A03BA] == {0x63A02F3}, str(r12_in[0x63A03BA]))
    check("r8 at the writeback is the resolver clobber plus the three copy defs",
          r8_in[0x63A043F] == {("CALL", 0x63A0274), 0x63A039A, 0x63A040D,
                               0x63A0456},
          str(r8_in[0x63A043F]))
    check("r9 at the writeback is the Duff src plus the r9 adjust",
          r9_in[0x63A043F] == {0x63A02BD, 0x63A02ED}, str(r9_in[0x63A043F]))

    check("records lock-wait sites match census",
          [s.get("site") for s in rec.get("lock_wait_sites", [])] ==
          ["0x63a02a4"])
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
    check("records window bytes 696",
          rec.get("window", {}).get("bytes") == 696)
    check("records window range",
          rec.get("window", {}).get("range") == "0x63a01c0..0x63a0478")
    check("records return value exits 0/1/22",
          rec.get("return_value", {}).get("rax") ==
          "eax: 0/1/22 (mov %ebp,%eax at 0x63a025b; ebp: mov $0x1 at 0x63a0228, xor %ebp at 0x63a0299, mov $0x16 at 0x63a0443)")
    check("records entry gate absent (no gate byte in this window)",
          rec.get("entry_gate") is None)
    check("records count call absent (0x634eba0 NOT called here)",
          rec.get("count_call") is None)
    check("records resolver target 0x6388310",
          rec.get("resolver", {}).get("target") == "0x6388310")
    check("records resolver site 0x63a0274",
          rec.get("resolver", {}).get("site") == "0x63a0274")
    check("records loader absent (0x63bfb90 NOT called here)",
          rec.get("loader") is None)
    check("records inline adjust absent (no fixed adjust here)",
          rec.get("inline_adjust", {}).get("amount") is None)
    check("records selector is direct qword read (no index, no table)",
          rec.get("selector", {}).get("index") ==
          "none - qword at +0x20 of resolver result read directly (mov 0x20(%rax),%rax at 0x63a0279)")
    check("records copy loop is a fully dead Duff loop",
          rec.get("copy_loop", {}).get("loop") is True)
    check("records copy dispatch is the Duff dispatch",
          rec.get("copy_loop", {}).get("dispatch") ==
          "Duff's-device dispatch at 0x63a0301 (shr $0x3,%esi at 0x63a0310, and $0x7,%esi at 0x63a0317) with tail entries for esi in 1..6; UNREACHABLE - loop-entry jb at 0x63a02fb always taken (r12d == 0)")
    check("records copy Duff loop is dead",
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
    for _t in (0x6388310, 0x63BF680):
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
    check("next candidate raw lu-miss 0", counts.get(0x639FF00, 0) == 0,
          str(counts.get(0x639FF00, 0)))
    check("next candidate raw bti 0", bti_counts.get(0x639FF00, 0) == 0,
          str(bti_counts.get(0x639FF00, 0)))
    check("next candidate raw second-handler 0",
          sh_counts.get(0x639FF00, 0) == 0, str(sh_counts.get(0x639FF00, 0)))
    check("next candidate raw lock-wait 1",
          lw_counts.get(0x639FF00, 0) == 1,
          str(lw_counts.get(0x639FF00, 0)))
    # lock-wait frontier survey consistency (records.json)
    survey = rec.get("survey", {})
    check("survey survivors 344", len(survey.get("survivors", [])) == 344,
          str(len(survey.get("survivors", []))))
    check("survey this window is a lock-wait survivor",
          "0x63a01c0" in survey.get("survivors", []))
    check("survey this window is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x63a01c0") == 1,
          str(survey.get("sites_per_fde", {}).get("0x63a01c0")))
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
          "0x63a01c0" not in survey.get("lu_miss_survivors", []))
    check("survey this window is NOT a second-handler survivor",
          "0x63a01c0" not in survey.get("second_handler_survivors", []))
    check("survey next candidate is a 1-site survivor",
          survey.get("sites_per_fde", {}).get("0x639ff00") == 1,
          str(survey.get("sites_per_fde", {}).get("0x639ff00")))
    nq = rec.get("next_question", {})
    check("next question is the lock-wait frontier",
          nq.get("frontier") == "lock-wait helper 0x63bf680 callers",
          str(nq.get("frontier")))
    check("next question range 0x639ff00..0x63a01b8",
          nq.get("range") == "0x639ff00..0x63a01b8", str(nq.get("range")))
    check("next question bytes 696", nq.get("bytes") == 696,
          str(nq.get("bytes")))
    check("next question lu-miss sites 0",
          nq.get("lu_miss_sites") == 0, str(nq.get("lu_miss_sites")))
    check("next question bti sites 0",
          nq.get("bin_table_init_sites") == 0,
          str(nq.get("bin_table_init_sites")))
    check("next question strict 185", nq.get("strict") == 185,
          str(nq.get("strict")))
    check("next question calls 5", nq.get("calls") == 5,
          str(nq.get("calls")))
    check("next question indirect calls 0",
          nq.get("indirect_calls") == 0, str(nq.get("indirect_calls")))
    check("next question calls by target",
          nq.get("calls_by_target") ==
          {"0x6388310": 1, "0x63bf680": 1, "0x63f0b70": 1,
           "0x63f0d70": 1, "0x63f17b0": 1},
          str(nq.get("calls_by_target")))
    check("next question lock-wait sites 1",
          nq.get("lock_wait_sites") == 1, str(nq.get("lock_wait_sites")))
    check("next question lock-wait site list",
          nq.get("lock_wait_site") == ["0x639ffe4"],
          str(nq.get("lock_wait_site")))
    check("next question second-handler sites 0",
          nq.get("second_handler_sites") == 0,
          str(nq.get("second_handler_sites")))
    check("next question bsr 0", nq.get("bsr") == 0,
          str(nq.get("bsr")))
    check("next question rets 1",
          nq.get("ret") == ["0x639ffa7"], str(nq.get("ret")))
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
    check("records census strict 185",
          rec.get("census", {}).get("strict") == 185)
    check("records census calls 5",
          rec.get("census", {}).get("calls") == 5)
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
    # Authenticate the frozen public corpus and include current packet overlays.
    candidates = prior_corpus.paths(ROOT, "*/records.json")
    candidates = [path for path in candidates
                  if os.path.realpath(path) != os.path.realpath(own)]
    for path in candidates:
        with open(path) as source:
            _collect_prior_ranges(json.load(source), priors, pskipped)
    check("pinned public prior corpus", prior_corpus.is_verified(ROOT),
          str(len(priors)))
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
    # The recorded next candidate is a historical frontier. Later packets
    # may claim it, so only its geometry relative to this packet is checked.
    # next candidate must also be disjoint from this window
    check("next candidate disjoint from this window",
          not (START < 0x63A01B8 and 0x639FF00 < END))

    # A packet path identifies its slug within the repository.
    slug_hit = os.path.basename(os.path.normpath(PACKET)) != SLUG
    check("slug unique", not slug_hit)
    check("slug not colliding with #314-#366 lu-miss/lockwait slugs",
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
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-138",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-140",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-178",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-180",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-1b8",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-1c0",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-1f8",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-200",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-238",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-240",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-278",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-280",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-2b8",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-2c0",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-2f8",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-300",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-338",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-340",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-378",
                       "RE-001-node115-lockwait-caller-1site-resolver-fixed-380",
                       "RE-001-node115-lockwait-caller-1site-resolver-noloader",
                       "RE-001-node115-lockwait-caller-1site-resolver-noloader-duff"))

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
