#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-bintableinit-caller-2sites-insert-18rsp.

Byte reads only; never executes the node binary. ROOT is the worktree root
(tools/ sits one level below it).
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLUG = "RE-001-node115-lu-bintableinit-caller-2sites-insert-18rsp"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
BASE = "05bc2de303c05525b71e7e257426e741bc66a390"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
W_START, W_END = 0x63D4289, 0x63D4425
NAME = "bintableinit_caller_insert_18rsp_2sites"

PASS = 0
FAIL = 0
FAILURES = []
SKIP_KEYS = {"census", "cited", "survey", "callers",
             "largest_caller_fde", "scan", "caller_scan",
             "next_caller", "next_question", "cfg", "edges",
             "enclosing_fde"}
PAIRS = (("start", "end"), ("start_va", "end_va"),
         ("start_va", "end_va_exclusive"), ("address", "end"),
         ("start", "stop"), ("start", "end_exclusive"))

# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# struct.error / KeyError / AttributeError deep inside a check, and
# the helpers that used to be nested inside main() (uleb/sleb/enc_val,
# parse_num/parse_range_val/collect) are importable entry points now.
# Spellings the packet and the pinned prior corpus actually use are
# preserved: bytearray image data in the checked ELF readers,
# exhibits/windows as a list or a dict of records, prior range
# strings with surrounding space, upper-case hex or a validated
# "(N bytes)" annotation, bare-hex range bounds read as hex (the old
# parse_num semantics), objdump continuation byte lines and headers,
# and the five local MANIFEST entries.

_U64 = (1 << 64) - 1
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+\Z")
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(\S(?:.*\S)?))?\Z")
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
    if not (0 < W_START < W_END <= _U64) or W_END - W_START != 412:
        raise ValueError("window constants are not exact")
    _label(SLUG, "slug")
    _label(NAME, "exhibit name")
    _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if not re.fullmatch(r"[0-9a-f]{40}", BASE):
        raise ValueError("base commit is not exact")
    if not re.fullmatch(r"[0-9a-f]{64}", SHA):
        raise ValueError("expected binary digest is not exact")
    if (type(SKIP_KEYS) is not set
            or any(type(k) is not str or not k for k in SKIP_KEYS)):
        raise ValueError("SKIP_KEYS table is not exact")
    if (type(PAIRS) is not tuple or any(
            type(p) is not tuple or len(p) != 2
            or any(type(k) is not str or not k for k in p) for p in PAIRS)):
        raise ValueError("PAIRS table is not exact")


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
    expect = None
    prev_full = False
    banner = 0
    label_addr = None
    lines = text.split("\n")
    if lines and not lines[-1]:
        lines.pop()
    for line in lines:
        if not line:
            if out:
                raise ValueError(
                    "objdump blank line after first instruction")
            continue
        if not out:
            if banner == 0 and line.endswith(
                    ":     file format elf64-x86-64"):
                banner = 1
                continue
            if banner <= 1 and re.match(
                    r"Disassembly of section \S+:\Z", line):
                banner = 2
                continue
            if banner <= 2 and _LABEL_RE.match(line):
                banner = 3
                label_addr = int(line.split(" ", 1)[0], 16)
                continue
        if line.endswith(":     file format elf64-x86-64") \
                or re.match(r"Disassembly of section \S+:\Z", line) \
                or _LABEL_RE.match(line):
            raise ValueError(
                "objdump header line out of place: %r" % line)
        cont = _CONT_RE.match(line)
        if cont:
            addr = _va(int(cont.group(1), 16), "continuation address")
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical: %r"
                                 % line)
            nbytes = len(line.split("\t")[1].strip().split(" "))
            if not prev_full or expect is None or addr != expect \
                    or nbytes > 7:
                raise ValueError("continuation does not tile: %r" % line)
            expect = addr + nbytes
            prev_full = nbytes == 7
            continue
        addr, _mnemonic, _operands = _insn_line(line)
        size = len(line.split("\t")[1].strip().split(" "))
        if size > 7:
            raise ValueError(
                "not a strict objdump instruction line: %r" % line)
        if not out and label_addr is not None and addr != label_addr:
            raise ValueError(
                "objdump label address %#x does not match "
                "first instruction %#x" % (label_addr, addr))
        if expect is not None and addr != expect:
            raise ValueError("instruction addresses do not tile: %r" % line)
        expect = addr + size
        prev_full = size == 7
        out.append(line)
    return out


def addr_of(line):
    return _insn_line(line)[0]


def mnemonic_of(line):
    return _insn_line(line)[1]


def operands_of(line):
    # Strip the trailing "# target <symbol>" annotation from operands:
    # it is annotation, not part of the last operand.
    return _insn_line(line)[2].split(" #", 1)[0].strip()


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
        if shift < 64 and byte & 0x40:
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
    global PASS, FAIL
    _label(name, "check name")
    if type(cond) is not bool:
        raise ValueError("check verdict must be an exact bool: %r" % (cond,))
    if type(detail) not in (str, int, list, tuple) or type(detail) is bool:
        raise ValueError("check detail must be exact text/count/list: %r"
                         % (detail,))
    if type(detail) is str:
        _text(detail, "check detail")
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append("%s %s" % (name, detail))
        print("FAIL: %s %s" % (name, detail))


def _is_header(line):
    return (not line
            or line.endswith(":     file format elf64-x86-64")
            or re.match(r"Disassembly of section \S+:\Z", line)
            or _LABEL_RE.match(line))


def parse_line(l):
    """(addr, bytes, mnemonic, operands) for a strict instruction line.

    Recognised non-instruction lines (blank, file-format/section
    headers, labels, continuation byte lines) return None as before;
    a malformed instruction-like line raises instead of silently
    returning None and dropping the instruction from the census.
    """
    _text(l, "instruction line")
    if "\n" in l or "\r" in l:
        raise ValueError("instruction line must be one line: %r" % l)
    if _is_header(l) or _CONT_RE.match(l):
        return None
    m = _INSN_RE.match(l)
    if not m:
        raise ValueError("not a strict objdump instruction line: %r" % l)
    addr_text, byte_text, mnemonic, operands = m.groups()
    if len(addr_text) > 1 and addr_text.startswith("0"):
        raise ValueError("instruction address is not canonical: %r" % l)
    _va(int(addr_text, 16), "instruction address")
    if len(byte_text.split(" ")) > 15:
        raise ValueError("instruction byte column overlong: %r" % l)
    return addr_text, byte_text, mnemonic, operands or ""


def _strict_tuples(lines):
    """Strict instruction tuples, tiling exactly with continuations."""
    if type(lines) not in (list, tuple):
        raise ValueError("objdump lines must be an exact list/tuple")
    out = []
    expect = None
    prev_full = False
    banner = 0
    label_addr = None
    for line in lines:
        _text(line, "objdump line")
        if not line:
            if out:
                raise ValueError(
                    "objdump blank line after first instruction")
            continue
        if not out:
            if banner == 0 and line.endswith(
                    ":     file format elf64-x86-64"):
                banner = 1
                continue
            if banner <= 1 and re.match(
                    r"Disassembly of section \S+:\Z", line):
                banner = 2
                continue
            if banner <= 2 and _LABEL_RE.match(line):
                banner = 3
                label_addr = int(line.split(" ", 1)[0], 16)
                continue
        if line.endswith(":     file format elf64-x86-64") \
                or re.match(r"Disassembly of section \S+:\Z", line) \
                or _LABEL_RE.match(line):
            raise ValueError(
                "objdump header line out of place: %r" % line)
        cont = _CONT_RE.match(line)
        if cont:
            addr = _va(int(cont.group(1), 16), "continuation address")
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical: %r"
                                 % line)
            nbytes = len(line.split("\t")[1].strip().split(" "))
            if not prev_full or expect is None or addr != expect \
                    or nbytes > 7:
                raise ValueError("continuation does not tile: %r" % line)
            expect = addr + nbytes
            prev_full = nbytes == 7
            continue
        parsed = parse_line(line)
        addr = int(parsed[0], 16)
        size = len(parsed[1].split(" "))
        if size > 7:
            raise ValueError(
                "not a strict objdump instruction line: %r" % line)
        if not out and label_addr is not None and addr != label_addr:
            raise ValueError(
                "objdump label address %#x does not match "
                "first instruction %#x" % (label_addr, addr))
        if expect is not None and addr != expect:
            raise ValueError("instruction addresses do not tile: %r" % line)
        expect = addr + size
        prev_full = size == 7
        out.append(parsed)
    return out


def disassembly_body(lines):
    """Ignore GNU's optional spelling of implicit DS/ES on this MOVSB."""
    if type(lines) not in (list, tuple):
        raise ValueError("disassembly lines must be an exact list/tuple")
    out = []
    for line in lines:
        _text(line, "disassembly line")
        if "\n" in line or "\r" in line:
            raise ValueError("disassembly line must be one line: %r" % line)
        out.append(line.replace(
            "\trep movsb %ds:(%rsi),%es:(%rdi)",
            "\trep movsb (%rsi),(%rdi)"))
    _strict_tuples(out)  # every line is a header/continuation/instruction
    for index, line in enumerate(out):
        if line.endswith(":     file format elf64-x86-64"):
            return out[index + 1:]
    return out


def toff(va):
    _va(va, "text virtual address")
    if va < 0x1000:
        raise ValueError("text virtual address below .text base: %r" % (va,))
    return va - 0x1000  # .text file offset = VA - 0x1000


def uleb(buf, p):
    return _leb(buf, p, False)


def sleb(buf, p):
    return _leb(buf, p, True)


# DWARF encoded-value format sizes (uleb/sleb formats are variable).
ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
            0x0A: 2, 0x0B: 4, 0x0C: 8}


def enc_val(buf, p, enc):
    buf = _data(buf, "encoded value data")
    _int(p, "encoded value offset", 0, len(buf))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(buf, p)
    if fmt == 0x09:
        return sleb(buf, p)
    if fmt not in ENC_SIZE:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    n = ENC_SIZE[fmt]
    if p + n > len(buf):
        raise ValueError("encoded value is truncated")
    return int.from_bytes(buf[p:p + n], "little",
                          signed=fmt in (0x0A, 0x0B, 0x0C)), p + n


def parse_sections(data):
    return _elf_sections(data)


def parse_eh_frame(data, secs):
    """(cies, fdes): CIE offset -> FDE encoding, FDEs as (init, range)."""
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
                    elif ch in "LBG":
                        if pos >= alen:
                            raise ValueError("CIE augmentation is truncated")
                        pos += 1
                    elif ch == "P":
                        if pos >= alen:
                            raise ValueError("CIE personality is truncated")
                        penc = adata[pos]
                        pos += 1
                        _, pos = enc_val(adata, pos, penc)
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
            cies[entry_off - eh_off] = enc
        else:
            cie_off = (entry_off + 4) - cie_id
            if cie_off - eh_off not in cies:
                raise ValueError("FDE references an unknown CIE")
            if entry_off + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field_va = eh_addr + (entry_off + 8 - eh_off)
            init = struct.unpack_from("<i", data, entry_off + 8)[0] + field_va
            rng = struct.unpack_from("<I", data, entry_off + 12)[0]
            _range_pair(init, init + rng, "FDE range")
            fdes.append((init, rng))
        p = rec_end
    return cies, fdes


def dyn_entries(data):
    # Parse PT_DYNAMIC + PT_LOAD via program headers; map VAs to offsets.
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


def parse_num(v):
    """Exact range bound, or None: int, 0x-hex, or bare hex (as before)."""
    if type(v) is int:
        return v if 0 <= v <= _U64 else None
    if type(v) is str:
        text = v.strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+", text):
            value = int(text, 16)
        elif re.fullmatch(r"[0-9a-fA-F]+", text):
            value = int(text, 16)
        else:
            return None
        return value if value <= _U64 else None
    return None


def parse_range_val(v):
    if type(v) is str:
        match = _RANGE_RE.match(v)
        if match:
            lo, hi = int(match.group(1), 16), int(match.group(2), 16)
            if match.group(3) is not None and match.group(3) != str(hi - lo):
                return None
            return (lo, hi) if 0 <= lo < hi <= _U64 + 1 else None
        if ".." in v:
            parts = v.split("..")
            if len(parts) != 2:
                return None
            lo, hi = parse_num(parts[0]), parse_num(parts[1])
            if lo is None or hi is None or not lo < hi:
                return None
            return (lo, hi)
        return None
    if type(v) is list and len(v) == 2:
        lo, hi = parse_num(v[0]), parse_num(v[1])
        if lo is None or hi is None or not lo < hi:
            return None
        return (lo, hi)
    return None


def collect(obj, out, skipped, self_window):
    if type(out) is not list or type(skipped) is not list:
        raise ValueError("collect out/skipped must be exact lists")
    if (type(self_window) not in (list, tuple) or len(self_window) != 2):
        raise ValueError("self window must be an exact pair")
    _range_pair(self_window[0], self_window[1], "self window")
    _json_value(obj, "records", False, frozenset(), 0)
    _collect(obj, out, skipped, tuple(self_window))


def _collect(obj, out, skipped, self_window):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in SKIP_KEYS:
                continue
            if k in ("exhibits", "windows"):
                if isinstance(v, list):
                    items = v
                elif isinstance(v, dict):
                    items = list(v.values())
                elif type(v) is int:
                    continue  # a recorded count claims no range
                else:
                    skipped.append((k, v))
                    continue
                # Some pinned prior packets list bare window names or range
                # strings here; a name claims no range.
                strings_only = all(type(e) is str for e in items)
                for e in items:
                    if strings_only and ".." not in e:
                        continue
                    if strings_only:
                        r = parse_range_val(e)
                        if r is None:
                            skipped.append((k, e))
                        elif r != self_window:
                            out.append(r)
                        continue
                    if not isinstance(e, dict):
                        skipped.append((k, e))
                        continue
                    got = False
                    for rk in ("range", "fde_range", "address_range"):
                        if rk in e:
                            r = parse_range_val(e[rk])
                            if r:
                                if r != self_window:
                                    out.append(r)
                                got = True
                            else:
                                skipped.append((rk, e[rk]))
                    for a, b in PAIRS:
                        if a in e and b in e:
                            x, y = parse_num(e[a]), parse_num(e[b])
                            if x is not None and y is not None and x < y:
                                if (x, y) != self_window:
                                    out.append((x, y))
                                got = True
                            else:
                                skipped.append((a, e[a]))
                    if not got:
                        _collect(e, out, skipped, self_window)
            else:
                _collect(v, out, skipped, self_window)
    elif isinstance(obj, list):
        for v in obj:
            _collect(v, out, skipped, self_window)


def main(argv=()):
    if type(argv) not in (list, tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    _validate_tables()
    global PASS, FAIL
    PASS = 0
    FAIL = 0
    FAILURES.clear()
    data = _read_file(BIN, "binary")
    check("binary size 105896032", len(data) == 105896032, "got %d" % len(data))
    check("binary sha256", hashlib.sha256(data).hexdigest() == SHA)
    rec = _read_records(_read_file(
        os.path.join(PACKET, "records.json"), "records.json"))
    check("records base", rec.get("base") == BASE)
    if (type(rec.get("exhibits")) is not list or not rec["exhibits"]
            or type(rec["exhibits"][0]) is not dict):
        raise ValueError("records.json exhibits are not exact")
    ex = rec["exhibits"][0]
    check("exhibit name", ex["name"] == NAME)
    check("exhibit range", ex["range"] == "0x63d4289..0x63d4425")
    check("exhibit bytes", ex["bytes"] == 412)
    check("exhibit strict", ex["strict"] == 102)
    check("exhibit calls_total", ex["calls_total"] == 9)
    check("exhibit ret", ex["ret"] == 1)
    check("exhibit ret_sites", ex["ret_sites"] == ["0x63d4424"])
    check("exhibit bti sites",
          ex["bin_table_init_sites"] == ["0x63d431c", "0x63d4358"])
    check("exhibit lu_miss empty", ex["lu_miss_sites"] == [])
    check("exhibit bsr", ex["bsr"] == 0)
    check("exhibit lock_sub", ex["lock_sub"] == 0)
    check("exhibit lock_add", ex["lock_add"] == 1)
    check("exhibit tail_jump_exits empty", ex["tail_jump_exits"] == [])

    raw = _read_file(os.path.join(PACKET, NAME + ".hex"), "hex exhibit")
    check("hex length 412", len(raw) == 412)
    check("hex bytes match binary slice",
          raw == data[toff(W_START):toff(W_END)])

    txt = _decode_text(_read_file(
        os.path.join(PACKET, NAME + ".objdump.txt"),
        "objdump exhibit"), "objdump exhibit").splitlines()
    try:
        strict = _strict_tuples(txt)
    except ValueError as exc:
        check("strict count 102", False, str(exc))
        print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
        if FAILURES:
            for f in FAILURES:
                print("FAILED: " + f)
        return 1
    check("strict count 102", len(strict) == 102, "got %d" % len(strict))
    by_addr = {a: (mn, op) for a, b, mn, op in strict}

    def has(addr, mn=None, op_sub=None):
        if type(addr) is not str or not re.fullmatch(r"[0-9a-f]+", addr):
            raise ValueError("has address is not exact: %r" % (addr,))
        if mn is not None:
            _label(mn, "has mnemonic")
        if op_sub is not None:
            _text(op_sub, "has operand substring")
        if addr not in by_addr:
            return False
        m, o = by_addr[addr]
        if mn is not None and m != mn:
            return False
        if op_sub is not None and op_sub not in o:
            return False
        return True

    # call census from objdump mnemonics
    calls = [(a, op) for a, b, mn, op in strict if mn == "call"]
    check("call count 9", len(calls) == 9, "got %d" % len(calls))
    rets = [a for a, b, mn, op in strict if mn == "ret"]
    check("ret count 1 at 0x63d4424", rets == ["63d4424"],
          "got %s" % rets)
    def call_target(op):
        target = op.split(" ", 1)[0] if op else ""
        if not re.fullmatch(r"[0-9a-f]+", target):
            raise ValueError("call target is not direct exact: %r" % (op,))
        return target
    bti = [a for a, op in calls if call_target(op) == "63d9880"]
    check("bti sites 2", sorted(bti) == ["63d431c", "63d4358"],
          "got %s" % bti)
    miss = [a for a, op in calls if call_target(op) == "63d9700"]
    check("lu-miss sites 0", miss == [], "got %s" % miss)
    bsr = [a for a, b, mn, op in strict if mn == "bsr"]
    check("bsr 0", bsr == [], "got %s" % bsr)
    locks = [(a, op) for a, b, mn, op in strict if mn == "lock"]
    check("lock lines 1", len(locks) == 1, "got %s" % locks)
    check("lock add at 0x63d4387",
          bool(locks) and locks[0][0] == "63d4387" and
          locks[0][1].startswith("add %r14,0x38(%rax)"),
          "got %s" % (locks,))
    check("lock sub 0",
          not any(op.startswith("sub ") for a, op in locks))

    # rel32 targets for every call
    def rel32_target(addr_hex):
        if type(addr_hex) is not str or not re.fullmatch(
                r"[0-9a-f]+", addr_hex):
            raise ValueError("rel32 site is not exact: %r" % (addr_hex,))
        a = int(addr_hex, 16)
        for p in strict:
            if p[0] == addr_hex:
                byts = bytes.fromhex(p[1].replace(" ", ""))
                if len(byts) < 5 or byts[0] != 0xE8:
                    raise ValueError("rel32 site is not a direct call: %r"
                                     % (addr_hex,))
                imm = struct.unpack_from("<i", byts, 1)[0]
                return a + len(byts) + imm
        return None
    expected_calls = {
        "63d42bc": 0x63D3EEE, "63d42e4": 0x63D3B3D, "63d42f7": 0x6364880,
        "63d431c": 0x63D9880, "63d432a": 0x63D3F0E, "63d4358": 0x63D9880,
        "63d4369": 0x63D4048, "63d43f4": 0x63D39A0, "63d4410": 0x63F0D70,
    }
    for site, tgt in expected_calls.items():
        got = rel32_target(site)
        check("call rel32 %s -> %#x" % (site, tgt), got == tgt,
              "got %s" % (hex(got) if got else None))

    # site blocks
    check("site1 lea", has("63d4314", "lea", "0x18(%rsp),%r13"))
    check("site1 mov", has("63d4319", "mov", "%r13,%rdi"))
    check("site1 branch", has("63d4312", "jne", "63d4324"))
    check("site1 test", has("63d430f", "test", "%rbp,%rbp"))
    check("site1 rejoin", has("63d4321", "mov", "%r13,%rsi"))
    check("site2 lea", has("63d4350", "lea", "0x18(%rsp),%r13"))
    check("site2 mov", has("63d4355", "mov", "%r13,%rdi"))
    check("site2 branch", has("63d434e", "jne", "63d4360"))
    check("site2 test", has("63d434b", "test", "%rbp,%rbp"))
    check("site2 rejoin", has("63d435d", "mov", "%r13,%rdx"))

    # fall-through-only entry: no branch in window targets either block
    jump_mn = {"jmp", "je", "jne", "ja", "jb", "jae", "jbe", "jns", "js",
               "jg", "jl", "jge", "jle"}
    branch_targets = []
    for a, b, mn, op in strict:
        if mn in jump_mn:
            target = op.split(" ", 1)[0] if op else ""
            if not re.fullmatch(r"[0-9a-f]+", target):
                raise ValueError("jump target is not direct exact: %r" % op)
            branch_targets.append(target)
    check("no jump targets site1 block", "63d4314" not in branch_targets)
    check("no jump targets site2 block", "63d4350" not in branch_targets)
    check("all branch targets inside window",
          all(W_START <= int(t, 16) < W_END for t in branch_targets),
          "outside: %s" % [t for t in branch_targets
                           if not (W_START <= int(t, 16) < W_END)])
    jmps = [(a, op.split(" ", 1)[0]) for a, b, mn, op in strict
            if mn == "jmp"]
    check("unconditional jmps all inside",
          all(W_START <= int(t, 16) < W_END for a, t in jmps),
          "jmps: %s" % jmps)
    check("no tail-jump exits", len([(a, t) for a, t in jmps
          if not (W_START <= int(t, 16) < W_END)]) == 0)

    # frame + canary
    check("canary store", has("63d42a7", "mov", "0x198(%rsp)"))
    check("canary check sub", has("63d4405", "sub", "%fs:0x28,%rdx"))
    check("canary je", has("63d440e", "je", "63d4415"))
    check("stack_chk_fail call", has("63d4410", "call", "63f0d70"))
    check("epilogue add", has("63d4415", "add", "$0x1a0,%rsp"))

    # size class + tables
    check("size gate cmp", has("63d42c4", "cmp", "$0x1000,%rbx"))
    check("size gate ja", has("63d42cb", "ja", "63d42e1"))
    check("threshold lea", has("63d42cd", "lea", "67277c0"))
    check("node-resolution lea", has("63d432f", "lea", "6727a00"))
    check("index lea", has("63d4372", "lea", "65096c0"))
    full = "\n".join(txt)
    check("no 0x6713606 reference", "6713606" not in full)
    check("tail lock add line present", "63d4387" in by_addr)
    check("rep movsb present", has("63d43d3", "rep", "movsb") or
          any("rep movsb" in l for l in txt))
    check("register call", has("63d43f4", "call", "63d39a0"))
    check("return mov", has("63d43f9", "mov", "0x8(%rbx),%rax"))

    # .eh_frame parse
    secs = parse_sections(data)
    check("eh_frame section present", ".eh_frame" in secs)
    _eh_addr, eh_off, eh_size = secs.get(".eh_frame", (0, 0, 0))
    check("eh_frame off 0xca6ed8", eh_off == 0xCA6ED8, "got %s" % eh_off)
    check("eh_frame size 0x77137c", eh_size == 0x77137C, "got %s" % eh_size)
    cies, fdes = parse_eh_frame(data, secs)
    check("eh_frame CIE count 3", len(cies) == 3, "got %d" % len(cies))
    check("eh_frame FDE count 135313", len(fdes) == 135313,
          "got %d" % len(fdes))
    fdes_s = sorted(fdes)
    i = bisect.bisect_left([a for a, _ in fdes_s], W_START)
    check("eh_frame window exact",
          i < len(fdes_s) and fdes_s[i] == (W_START, 412),
          "got %s" % (fdes_s[i] if i < len(fdes_s) else None,))
    prevf = fdes_s[i - 1] if 0 < i <= len(fdes_s) else (0, 0)
    nextf = fdes_s[i + 1] if i + 1 < len(fdes_s) else (0, 0)
    check("eh_frame prev FDE #293",
          prevf == (0x63D4171, 280), "got %s" % (prevf,))
    check("eh_frame prev padding 0",
          W_START - (prevf[0] + prevf[1]) == 0)
    check("eh_frame next FDE",
          nextf == (0x63D4425, 114), "got %s" % (nextf,))
    check("eh_frame next padding 0",
          nextf[0] - W_END == 0)

    # raw-e8 census grouped by enclosing FDE
    starts = [a for a, _ in fdes_s]
    if ".text" not in secs:
        raise ValueError("ELF image has no .text section")
    text_va, text_off, text_size = secs[".text"]
    text = data[text_off:text_off + text_size]
    tiers = {}
    total = 0
    this_fde = 0
    for k in range(len(text) - 5):
        if text[k] != 0xE8:
            continue
        imm = struct.unpack_from("<i", text, k + 1)[0]
        va = text_va + k
        tgt = va + 5 + imm
        if tgt != 0x63D9880:
            continue
        total += 1
        j = bisect.bisect_right(starts, va) - 1
        if j < 0:
            continue
        fa, fr = fdes_s[j]
        if fa <= va < fa + fr:
            key = (fa, fr)
            tiers[key] = tiers.get(key, 0) + 1
            if fa == W_START:
                this_fde += 1
    from collections import Counter
    tier_counts = Counter(tiers.values())
    check("raw-e8 total 108", total == 108, "got %d" % total)
    check("raw-e8 tiers",
          dict(tier_counts) == {10: 1, 8: 1, 6: 2, 5: 1, 4: 8, 2: 12,
                                1: 17},
          "got %s" % dict(tier_counts))
    check("raw-e8 this FDE 2", this_fde == 2, "got %d" % this_fde)

    # .rela counts via the dynamic table
    dyn_total, dyn_rel, plt_total = dyn_entries(data)
    check("rela.dyn total 60723", dyn_total == 60723, "got %d" % dyn_total)
    check("rela.dyn RELATIVE 59534", dyn_rel == 59534, "got %d" % dyn_rel)
    check("rela.plt 278", plt_total == 278, "got %d" % plt_total)
    check("records census matches",
          rec["census"]["rela_dyn_total"] == dyn_total and
          rec["census"]["rela_dyn_relative"] == dyn_rel and
          rec["census"]["rela_plt"] == plt_total and
          rec["census"]["raw_e8_total"] == total and
          rec["census"]["total_fdes"] == len(fdes))

    # disjointness: exhibits-scoped collector, all range-bearing forms
    priors = []
    skipped = []
    for d in prior_corpus.paths(ROOT, os.path.join('*', 'records.json')):
        try:
            collect(_parse_json(_read_file(d, "prior records"),
                                "prior records"),
                    priors, skipped, (W_START, W_END))
        except Exception:
            skipped.append(("prior_records", d))
    # merged tree: this worktree's own committed checkout (minus self)
    for d in glob.glob(os.path.join(ROOT, "research", "work-items", "*",
                                    "records.json")):
        if SLUG in d:
            continue
        try:
            collect(_parse_json(_read_file(d, "prior records"),
                                "prior records"),
                    priors, skipped, (W_START, W_END))
        except Exception:
            skipped.append(("prior_records", d))
    check("disjointness skipped 0", len(skipped) == 0, "got %s" % skipped[:5])
    # every exhibit range in this packet's records, not just the main window
    mine = []
    for e in rec["exhibits"]:
        if not isinstance(e, dict):
            continue
        r = None
        if "range" in e:
            r = parse_range_val(e["range"])
        if r is None:
            for a, b in PAIRS:
                if a in e and b in e:
                    x, y = parse_num(e[a]), parse_num(e[b])
                    if x is not None and y is not None:
                        r = (x, y)
                        break
        if r is not None:
            mine.append(r)
    check("mine exhibit ranges include window", (W_START, W_END) in mine,
          "got %s" % mine)
    bad = [(m, p) for m in mine for p in priors
           if m[0] < p[1] and p[0] < m[1]]
    check("disjointness NONE", bad == [], "got %s" % bad[:5])
    print("disjointness priors scanned: %d" % len(priors))

    # slug uniqueness: this packet is the one slug directory here, and
    # no other worktree carries the slug with a different window.  (The
    # old git ls-tree check never checked git's exit status and, once
    # merged, always found its own slug in the committed tree.)
    work_items = os.path.join(ROOT, "research", "work-items")
    slug_dirs = ([name for name in os.listdir(work_items) if name == SLUG]
                 if os.path.isdir(work_items) else [])
    check("slug packet present exactly once",
          slug_dirs == [SLUG] and os.path.isdir(PACKET))
    slug_hit = False
    for d in prior_corpus.paths(ROOT, os.path.join(SLUG, 'records.json')):
        try:
            r2 = _parse_json(_read_file(d, "prior records"), "prior records")
            same = False
            exhibits2 = r2.get("exhibits") if isinstance(r2, dict) else None
            for e2 in exhibits2 if isinstance(exhibits2, list) else []:
                if isinstance(e2, dict) and e2.get("range") == "0x63d4289..0x63d4425":
                    same = True
            if not same:
                slug_hit = True
        except Exception:
            slug_hit = True
    check("slug not in other worktrees", not slug_hit)

    # MANIFEST
    entries = _manifest_entries(_decode_text(
        _read_file(os.path.join(PACKET, "MANIFEST.sha256"),
                   "MANIFEST.sha256"), "MANIFEST.sha256"))
    check("MANIFEST entry count", len(entries) == 5, len(entries))
    expected_names = {"README.md", "EVIDENCE.md", "records.json",
                      NAME + ".hex", NAME + ".objdump.txt"}
    ok = 0
    for digest, relp in entries:
        full = os.path.normpath(os.path.join(PACKET, relp))
        if (relp in expected_names
                and os.path.commonpath([full, ROOT]) == ROOT
                and os.path.isfile(full)
                and hashlib.sha256(
                    _read_file(full, "manifest entry")).hexdigest() == digest):
            ok += 1
    check("MANIFEST 5/5 OK", ok == 5, "got %d" % ok)

    # objdump regeneration (strip through 'file format' line)
    regen_proc = subprocess.run(["objdump", "-d",
                                 "--start-address=0x63d4289",
                                 "--stop-address=0x63d4425", _path(BIN)],
                                capture_output=True, text=True)
    if regen_proc.returncode != 0:
        raise ValueError("objdump regeneration failed: %s"
                         % regen_proc.stderr[:200])
    regen = regen_proc.stdout.splitlines()

    check("objdump regeneration matches exhibit",
          disassembly_body(regen) == disassembly_body(txt),
          "regen %d lines vs exhibit body %d" % (len(disassembly_body(regen)),
                                                 len(disassembly_body(txt))))

    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    if FAIL:
        for f in FAILURES:
            print("FAILED:", f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
