#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-flag-completion.

Checks, all read-only (the node binary is never executed):
  - binary size and SHA-256
  - both claimed FDE byte sets (full + body-proper SHAs) vs packet hex
  - ret bytes at both body ends
  - 12 opcode spot checks inside the claimed FDEs
  - GOT relocation addends (free target, memmove import, panic Locations)
  - panic message strings in .rodata
  - packet records.json agreement (SHAs, counts, census)
  - whole-.text caller census re-derived by byte scan

Usage: python3 tools/node115_lu_flag_completion.py
Exit 0 on success, 1 on any failure. Prints a JSON summary.

Every entry point reads through one validated identity
reader (below): the ELF section table, .eh_frame,
.rela.dyn/.dynsym/.dynstr, the objdump/hex exhibits,
records.json and the MANIFEST are parsed exactly
in-process instead of by loose regexes and unchecked
slices (the old verifier compared the packet hex as a
stripped string but never refused an upper-case, spaced
or re-wrapped spelling of it -- the recorded spelling
here is one line of lowercase unspaced hex with one
trailing newline, preserved exactly -- never read the
stored objdump exhibits at all, so their addresses, byte
columns, instruction counts and body/tail split were
checked against nothing, parsed relocations out of
`readelf -r` text with a loose regex that silently
dropped unmatched lines and let a duplicate offset
overwrite an earlier entry, rescanned .text at
hard-coded offsets/sizes with no section check, read the
panic strings at hard-coded file offsets with no .rodata
check, agreed records.json only on the fields it happened
to touch, never checked the MANIFEST, and opened every
file by path following symlinks), the va - 0x1000 mapping
is checked against .text instead of assumed, both claimed
ranges are required to be .eh_frame FDEs exactly
(0x4dccf20..0x4dcd300, 992 bytes, 251 instruction lines,
body ret 0x4dcd2c0; 0x4da86a0..0x4da885b, 443 bytes, 113
instruction lines, body ret 0x4da881b), and symlinked
exhibit/binary/records/manifest paths are refused.
sha256(b), text_bytes(data, va_start, va_end) and
expect(cond, msg, failures) keep their exact merged
shapes (exact int range / exact bool condition and str
msg gates); verify(binary_path, packet_dir) keeps its
{ok, failures, checks} shape -- an identity refusal is
recorded as a failure, exactly as a tampered packet was
-- and additionally takes an exact bytes image;
parse_relocations(binary) keeps its
{offset: (type, addend_hex, symbol)} shape, read from
.rela.dyn/.dynsym in-process instead of readelf text;
scan_e8(data, target) keeps the original census bound
range(TEXT_SIZE - 5) over the .text slice (required to
match the ELF .text section exactly), so a candidate in
the last five bytes is not scanned, exactly as before;
records.json is validated exactly (float/null/bool
spellings refused; this packet records no such fact);
main() takes no argv, prints the JSON summary, returns 0
only when every check (including the ten-entry MANIFEST)
passes and 1 otherwise, exactly as the original. The two
exhibits are the whole FDEs, pairwise disjoint; the
exhibited calls (flag 7 direct + 1 GOT, completion 2
direct + 4 GOT), jumps (24 / 9, all internal) and the
single body ret of each helper are read from tiled
objdump rows whose byte columns match the hex exhibits,
and the caller census is flag 2 E8 / completion 1 E8
with no GOT addend naming either FDE start.
"""

import hashlib
import json
import os
import re
import stat
import struct
import sys
from pathlib import Path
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



ROOT = Path(os.path.abspath(__file__)).parent.parent
REPO = ROOT
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
BIN = BINARY
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-flag-completion"

TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032

# (name, records key, exhibit stem, start, end, body ret, bytes,
#  body bytes, instruction lines, body lines, tail lines,
#  full sha256, body sha256, direct E8 callers)
HELPERS = (
    ("flag", "flag_helper", "fdeccf20", 0x4DCCF20, 0x4DCD300,
     0x4DCD2C0, 992, 928, 251, 234, 17,
     "1f553432dcdfc266e8c5199fffde1e93f78ef777daaa01ba4d827e211669be72",
     "0755b0a92a47356d34f74014b45b7ccef69e0b37df9b7bde7392112a23719091",
     ("0x4fb530f", "0x4fac740")),
    ("completion", "completion_helper", "fde86a0", 0x4DA86A0,
     0x4DA885B, 0x4DA881B, 443, 379, 113, 102, 11,
     "338fee89876ab02fa1f9ac5f2948c35cd8a6f64fbf3283ab16796d3de1376361",
     "7afb93c6e32ad71cc32050e9287bb0e466dcf2aea214832d6e974c4fd2761da3",
     ("0x4fb539e",)),
)
# Opcode spot checks: (VA, expected bytes), as the original.
SPOTS = (
    (0x4DCD06C, "e85fdfa200"),   # call lookup 0x57fafd0
    (0x4DCD07A, "49837e183f"),   # cmp [r14+0x18],0x3f
    (0x4DCD04E, "48b80000000000000080"),  # movabs sentinel
    (0x4DCD1C4, "0fb7b8e6000000"),  # movzx edi,[rax+0xe6]
    (0x4DCD2A9, "48893b"),       # mov [rbx],rdi (flag)
    (0x4DCD2C0, "c3"),           # flag ret
    (0x4DA86E6, "48ff4810"),     # dec [rax+0x10]
    (0x4DA86EA, "807c240701"),   # cmp [rsp+0x7],1
    (0x4DA8726, "be48010000"),   # mov esi,0x148
    (0x4DA872D, "ff156d6d7301"),  # call [GOT 0x64df4a0]
    (0x4DA87EA, "4d897e18"),     # mov [r14+0x18],r15
    (0x4DA881B, "c3"),           # completion ret
)
# Direct calls exhibited in each FDE: (site, target).
DIRECT_CALLS = {
    "flag": ((0x4DCCFE2, 0x5B99EF0), (0x4DCD026, 0x51E8720),
             (0x4DCD06C, 0x57FAFD0), (0x4DCD0BD, 0x5155EC0),
             (0x4DCD186, 0x51E8720), (0x4DCD2DC, 0x63F0A50),
             (0x4DCD2FB, 0x63F0A50)),
    "completion": ((0x4DA86C9, 0x4D35B60), (0x4DA87E2, 0x58132D0)),
}
# GOT calls exhibited in each FDE: (site, GOT slot).
GOT_CALLS = {
    "flag": ((0x4DCD157, 0x64DF4A0),),
    "completion": ((0x4DA872D, 0x64DF4A0), (0x4DA8823, 0x64DF830),
                   (0x4DA883C, 0x64DF730), (0x4DA8855, 0x64DF770)),
}
JUMP_COUNTS = {"flag": 24, "completion": 9}
# GOT relocation addends: (slot, addend hex), as the original.
RELOC_ADDENDS = (
    (0x64DF4A0, "635de30"),   # free target
    (0x649CC20, "4402cd"),    # panic Location
    (0x649A528, "4344f8"),    # panic Location
    (0x64A36D0, "430444"),    # panic Location
)
MEMMOVE_SLOT = 0x64DF568
# Panic strings in .rodata (file offset == VA, checked).
PANIC_STRINGS = (
    (0x9171B6, b"occupied entry index"),
    (0x913418, b"assertion failed: self.height > 0"),
)
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "fdeccf20.hex", "fdeccf20.objdump.txt",
    "fde86a0.hex", "fde86a0.objdump.txt",
    "../../../tools/node115_lu_flag_completion.py",
    "../../../tests/test_node115_lu_flag_completion.py",
    "../../../tests/test_node115_lu_flag_completion_identity.py",
]

# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below.  Identity is exact: a bool
# is not an int, a float is not a count, a reversed range is not a
# range, an upper-case or otherwise non-canonical spelling is not the
# recorded spelling, and malformed input raises ValueError instead of
# being silently dropped, aliased, or dying with a bare IndexError /
# struct.error / KeyError deep inside a check.  The helpers that used
# Exact-type checks
# use identity (type(value) is bytes), never equality membership
# (type(value) in (bytes, bytearray)): a metaclass __eq__ returning
# True would otherwise bypass the membership test and leak a foreign
# iterable into bytes(value).  Spellings the packet actually
# uses are preserved: bytearray image data in the
# checked ELF readers, objdump continuation byte lines and headers,
# and the ten recorded MANIFEST entries.

_U64 = (1 << 64) - 1
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"(\.byte|[a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(\S(?:.*\S)?))?\Z")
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
    if type(value) is not bytes and type(value) is not bytearray:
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
    # Exact identity includes the path itself: a symlinked exhibit,
    # binary, records file or manifest entry (or a symlinked directory
    # above it) is refused, never followed to whatever it points at.
    absolute = os.path.abspath(path)
    prefix = os.path.sep
    for part in absolute.split(os.path.sep):
        if not part:
            continue
        prefix = os.path.join(prefix, part)
        try:
            info = os.lstat(prefix)
        except OSError as exc:
            raise ValueError("%s is not a regular file: %r"
                             % (what, path)) from exc
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("%s path is a symlink: %r" % (what, prefix))
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("%s is not a regular file: %r" % (what, path))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(absolute, flags)
    except OSError as exc:
        raise ValueError("%s is not a regular file: %r"
                         % (what, path)) from exc
    with os.fdopen(fd, "rb") as fh:
        opened = os.fstat(fh.fileno())
        if (not stat.S_ISREG(opened.st_mode)
                or opened.st_dev != info.st_dev
                or opened.st_ino != info.st_ino):
            raise ValueError("%s changed identity while opening: %r"
                             % (what, path))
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
    if type(value) is dict:
        if id(value) in seen:
            raise ValueError("%s is cyclic" % what)
        seen = seen | {id(value)}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact strings" % what)
            _text(key, what + " key")
            _json_value(item, what, exact, seen, depth + 1)
    elif type(value) is list:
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
        # This packet records no null/bool/float fact; those
        # spellings must not alias a recorded fact (false is not
        # a helper byte count, 992.0 is not a helper byte
        # total).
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


def _exact_keys(table, want, what):
    """Exact key set of a table, keys validated before sorting."""
    if type(table) is not dict:
        raise ValueError("%s table is not exact" % what)
    for key in table:
        _text(key, what + " key")
    if type(want) is not list and type(want) is not tuple:
        raise ValueError("%s table is not exact" % what)
    for key in want:
        _text(key, what + " key")
    if sorted(table) != sorted(want):
        raise ValueError("%s table is not exact" % what)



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


def _is_header(line):
    return (not line
            or line.endswith(":     file format elf64-x86-64")
            or re.match(r"Disassembly of section \S+:\Z", line)
            or _LABEL_RE.match(line))


def parse_line(l):
    """(addr, bytes, mnemonic, operands) for a strict instruction line.

    Recognised non-instruction lines (blank, file-format/section
    headers, labels, continuation byte lines) return None; a
    malformed instruction-like line raises instead of silently
    dropping the instruction from the census.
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


STRICT = re.compile(
    r"^ *([1-9a-f][0-9a-f]*):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"(\.byte|[a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(.*))?$")


def _strict_tuples(lines):
    """Strict instruction tuples, tiling exactly with continuations."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    out = []
    expect = None
    prev_shown = 0
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line):
            if out or expect is not None:
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            addr = _va(int(cont.group(1), 16), "continuation address")
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical: %r"
                                 % line)
            nbytes = len(_strip_strict(line.split("\t")[1]).split(" "))
            if expect is None or addr != expect:
                raise ValueError("continuation does not tile: %r" % line)
            expect = addr + nbytes
            continue
        parsed = parse_line(line)
        addr = int(parsed[0], 16)
        if expect is not None and addr != expect and not (
                prev_shown == 7 and expect < addr <= expect + 8):
            raise ValueError("instruction addresses do not tile: %r" % line)
        prev_shown = len(parsed[1].split(" "))
        expect = addr + prev_shown
        out.append(parsed)
    return out


def strict_lines(text):
    _text(text, "objdump text")
    lines = text.split("\n")
    _strict_tuples(lines)  # every line is a header/continuation/insn
    return [line for line in lines if parse_line(line) is not None]


def addr_of(line):
    return _insn_line(line)[0]


def mnemonic_of(line):
    return _insn_line(line)[1]


def operands_of(line):
    # Strip the trailing "# target <symbol>" annotation from operands:
    # it is annotation, not part of the last operand.
    return _strip_strict(_insn_line(line)[2].split(" #", 1)[0])


def _elf_span(data, sec, what):
    offset, size = sec[4], sec[5]
    if offset > len(data) or size > len(data) - offset:
        raise ValueError("%s span is outside the image" % what)


def _elf_sections(data):
    """Section name -> (addr, offset, size, entsize), read whole."""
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
            _elf_span(data, (nm, typ, flags, addr, offset, size),
                      "section %r" % name)
        secs[name] = (addr, offset, size, entsize)
    return secs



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



def uleb(data, pos):
    return _leb(data, pos, False)


def sleb(data, pos):
    return _leb(data, pos, True)


# DWARF encoded-value format sizes (uleb/sleb formats are variable).
ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
            0x0A: 2, 0x0B: 4, 0x0C: 8}


def enc_value(data, pos, enc):
    data = _data(data, "encoded value data")
    _int(pos, "encoded value offset", 0, len(data))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return uleb(data, pos)
    if fmt == 0x09:
        return sleb(data, pos)
    if fmt not in ENC_SIZE:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    size = ENC_SIZE[fmt]
    if pos + size > len(data):
        raise ValueError("encoded value is truncated")
    return int.from_bytes(data[pos:pos + size], "little",
                          signed=fmt in (0x0A, 0x0B, 0x0C)), pos + size


def parse_eh_frame(data, base_va):
    """FDEs as (init, init + range) from exact .eh_frame section bytes.

    CIE pointer is relative to the CIE_id field (rec+4, not rec).
    Version-1 CIEs carry the return-address register as a single byte.
    Code/data alignment and return-address register come BEFORE the 'z'
    augmentation data.  Records tile the section exactly; a CIE whose
    FDE encoding is not pcrel sdata4 (0x1b), an unknown CIE reference,
    an empty FDE range, or garbage after the zero terminator raises.
    """
    data = _data(data, ".eh_frame data")
    _va(base_va, ".eh_frame base address")
    fdes, cies, pos, n = [], {}, 0, len(data)
    while pos < n:
        if pos + 4 > n:
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            if any(data[pos:n]):
                raise ValueError(".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(".eh_frame extended length is not exact here")
        if length < 4 or pos + 4 + length > n:
            raise ValueError(".eh_frame record escapes the section")
        rec_end = pos + 4 + length
        cie_id = struct.unpack_from("<I", data, pos + 4)[0]
        if cie_id == 0:
            body = pos + 8
            if body >= rec_end:
                raise ValueError("CIE record is truncated")
            version = data[body]
            body += 1
            if version not in (1, 3):
                raise ValueError("CIE version is not exact: %r" % version)
            aug_end = data.find(b"\x00", body, rec_end)
            if aug_end < 0:
                raise ValueError("CIE augmentation is not NUL-terminated")
            try:
                aug = data[body:aug_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CIE augmentation is not ASCII") from exc
            _text(aug, "CIE augmentation")
            body = aug_end + 1
            _, body = uleb(data, body)
            _, body = sleb(data, body)
            if version == 1:
                body += 1
            else:
                _, body = uleb(data, body)
            if body > rec_end:
                raise ValueError("CIE record is truncated")
            fde_enc = None
            if aug.startswith("z"):
                alen, body = uleb(data, body)
                adata = data[body:body + alen]
                if len(adata) != alen or body + alen > rec_end:
                    raise ValueError("CIE augmentation data escapes record")
                q = 0
                for ch in aug[1:]:
                    if ch == "R":
                        if q >= alen:
                            raise ValueError("CIE FDE encoding is truncated")
                        fde_enc = adata[q]
                        q += 1
                    elif ch == "P":
                        if q >= alen:
                            raise ValueError("CIE personality is truncated")
                        penc = adata[q]
                        q += 1
                        _, q = enc_value(adata, q, penc)
                        if q > alen:
                            raise ValueError("CIE personality escapes record")
                    elif ch in "Lb":
                        if q >= alen:
                            raise ValueError("CIE augmentation is truncated")
                        q += 1
                    elif ch == "e":
                        if q + 2 > alen:
                            raise ValueError("CIE augmentation is truncated")
                        q += 2
                    else:
                        raise ValueError("unknown CIE augmentation: %r" % ch)
                if q != alen:
                    raise ValueError("CIE augmentation length mismatch")
                body += alen
            elif aug:
                raise ValueError("unknown CIE augmentation: %r" % aug)
            if fde_enc != 0x1B:
                raise ValueError("CIE FDE encoding is not pcrel sdata4: "
                                 "%r" % (fde_enc,))
            cies[pos] = fde_enc
        else:
            cie_addr = (pos + 4) - cie_id
            if cie_addr not in cies:
                raise ValueError("FDE references an unknown CIE at %#x" % pos)
            if pos + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field = pos + 8
            loc = struct.unpack_from("<i", data, field)[0] + field + base_va
            rng = struct.unpack_from("<I", data, field + 4)[0]
            _range_pair(loc, loc + rng, "FDE range")
            fdes.append((loc, loc + rng))
        pos = rec_end
    return fdes



def _validate_tables():
    _path(ROOT, "repo path"); _path(BINARY, "binary path")
    _path(PACKET, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", SHA):
        raise ValueError("expected binary digest is not exact")
    _int(SIZE, "expected binary size", 1, _U64)
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8, 60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if type(HELPERS) is not tuple or len(HELPERS) != 2:
        raise ValueError("HELPERS table is not exact")
    spans = []
    for row in HELPERS:
        if type(row) is not tuple or len(row) != 14:
            raise ValueError("HELPERS table is not exact")
        (name, key, stem, start, end, ret, nbytes, body_bytes,
         total, body, tail, full_sha, body_sha, callers) = row
        _label(name, "helper name"); _label(key, "helper records key")
        _label(stem, "helper exhibit stem")
        _range_pair(start, end, "helper FDE range")
        _va(ret, "helper body ret")
        if not start <= ret < end:
            raise ValueError("helper body ret is outside the FDE")
        if end - start != nbytes or ret - start != body_bytes:
            raise ValueError("helper byte counts are not exact")
        if body + tail != total:
            raise ValueError("helper instruction split is not exact")
        for digest in (full_sha, body_sha):
            if type(digest) is not str or not _DIGEST_RE.match(digest):
                raise ValueError("helper digest is not exact")
        if type(callers) is not tuple or not callers or any(
                type(c) is not str
                or not re.fullmatch(r"0x[1-9a-f][0-9a-f]*", c)
                for c in callers):
            raise ValueError("helper caller table is not exact")
        spans.append((start, end))
    if [row[0] for row in HELPERS] != ["flag", "completion"]:
        raise ValueError("HELPERS table is not exact")
    if HELPERS[0][3] != 0x4DCCF20 or HELPERS[1][3] != 0x4DA86A0:
        raise ValueError("HELPERS table is not exact")
    spans.sort()
    if spans[0][1] > spans[1][0]:
        raise ValueError("helper FDEs overlap")
    if sum(row[6] for row in HELPERS) != 1435:
        raise ValueError("helper byte total is not exact")
    if sum(row[8] for row in HELPERS) != 364:
        raise ValueError("helper instruction total is not exact")
    if type(SPOTS) is not tuple or len(SPOTS) != 12:
        raise ValueError("SPOTS table is not exact")
    for va, hx in SPOTS:
        _va(va, "spot check address")
        if type(hx) is not str or not hx or len(hx) % 2 \
                or not re.fullmatch(r"[0-9a-f]+", hx):
            raise ValueError("SPOTS table is not exact")
        if not any(row[3] <= va and va + len(hx) // 2 <= row[4]
                   for row in HELPERS):
            raise ValueError("spot check is outside the FDEs")
    for table, what in ((DIRECT_CALLS, "direct call"),
                        (GOT_CALLS, "GOT call")):
        _exact_keys(table, ["flag", "completion"], what + " table")
        for row in HELPERS:
            sites = table[row[0]]
            if type(sites) is not tuple or not sites:
                raise ValueError(what + " table is not exact")
            for site, target in sites:
                _va(site, what + " site"); _va(target, what + " target")
                if not row[3] <= site < row[4]:
                    raise ValueError(what + " site is outside the FDE")
    if (len(DIRECT_CALLS["flag"]), len(DIRECT_CALLS["completion"]),
            len(GOT_CALLS["flag"]),
            len(GOT_CALLS["completion"])) != (7, 2, 1, 4):
        raise ValueError("exhibited call table is not exact")
    _exact_keys(JUMP_COUNTS, ["flag", "completion"], "jump table")
    if JUMP_COUNTS != {"flag": 24, "completion": 9}:
        raise ValueError("jump table is not exact")
    if type(RELOC_ADDENDS) is not tuple or len(RELOC_ADDENDS) != 4:
        raise ValueError("RELOC_ADDENDS table is not exact")
    for slot, addend in RELOC_ADDENDS:
        _va(slot, "relocation slot")
        if type(addend) is not str \
                or not re.fullmatch(r"[0-9a-f]+", addend):
            raise ValueError("RELOC_ADDENDS table is not exact")
    _va(MEMMOVE_SLOT, "memmove slot")
    if type(PANIC_STRINGS) is not tuple or len(PANIC_STRINGS) != 2:
        raise ValueError("PANIC_STRINGS table is not exact")
    for va, want in PANIC_STRINGS:
        _va(va, "panic string address")
        if type(want) is not bytes or not want:
            raise ValueError("PANIC_STRINGS table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 10
            or len(set(MANIFEST_NAMES)) != 10 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _require(cond, msg):
    """One verdict identity: exact bool condition, exact str message."""
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "verdict requires exact bool condition and str message")
    if not cond:
        raise ValueError(msg)





def sha256(b):
    return hashlib.sha256(b).hexdigest()


def text_bytes(data, va_start, va_end):
    # bool/float/str VAs, a start below .text, or a reversed range
    # silently sliced tail/pre-text bytes (or empty) instead of failing.
    if type(va_start) is not int or type(va_end) is not int:
        raise TypeError('text_bytes requires exact int va_start and va_end')
    if va_start < TEXT_VA or va_end < va_start:
        raise ValueError('text_bytes requires TEXT_VA <= va_start <= va_end')
    return data[TEXT_OFF + (va_start - TEXT_VA):TEXT_OFF + (va_end - TEXT_VA)]


def expect(cond, msg, failures):
    # A non-bool condition (1, 'false') passed as a checked fact,
    # and a non-str msg was recorded in failures unchecked.
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError('expect requires exact bool condition and str msg')
    if not cond:
        failures.append(msg)


def off(va):
    """va - 0x1000, the .text mapping checked against the ELF."""
    if type(va) is not int:
        raise TypeError('off requires exact int va')
    if va < 0x1000:
        raise ValueError('off va below 0x1000')
    return va - 0x1000


va_off = off
text_off = off
va_to_off = off

def mnemonic(line):
    # Original shape over exact lines: the mnemonic of one
    # strict instruction line, None for a header/continuation;
    # the old tab-split returned whatever token sat in the
    # third field of any line, checked against nothing.
    _text(line, "instruction line")
    if "\n" in line or "\r" in line:
        raise ValueError("instruction line must be one line: %r" % line)
    if _is_header(line) or _CONT_RE.match(line):
        return None
    return parse_line(line)[2]


def jump_target(line):
    # Original shape over exact lines: the hex operand target
    # of one strict instruction line, None when the operand
    # carries no hex target (or the line is a
    # header/continuation); the old regex took the first
    # 6+-hex-digit token anywhere in the last tab field.
    _text(line, "instruction line")
    if "\n" in line or "\r" in line:
        raise ValueError("instruction line must be one line: %r" % line)
    if _is_header(line) or _CONT_RE.match(line):
        return None
    operands = parse_line(line)[3]
    target_text = operands.split(" ", 1)[0] if operands else ""
    if re.fullmatch(r"[0-9a-f]+", target_text):
        return int(target_text, 16)
    return None


def _image(raw):
    if raw is None:
        return _read_file(BIN, "binary")
    return _data(raw, "ELF image")


def rel32_call(site, raw=None):
    """Direct E8 target at one exact site, or None when the
    site byte is not E8; an exact image may be passed instead
    of reading the binary (without following symlinks).  The
    old reader seeked unchecked and died with a bare
    IndexError/struct.error off-image."""
    _va(site, "call site")
    raw = _image(raw)
    o = off(site)
    if o + 5 > len(raw):
        raise ValueError("call site escapes the image: %#x" % site)
    if raw[o] != 0xE8:
        return None
    return site + 5 + struct.unpack("<i", raw[o + 1:o + 5])[0]


def _sections(data):
    """ELF sections plus the header identity the mapping relies on."""
    data = _data(data, "ELF image")
    sections = _elf_sections(data)
    machine, version = struct.unpack_from("<HI", data, 18)
    if machine != 62 or version != 1:
        raise ValueError("ELF image is not x86-64 v1")
    for needed in (".text", ".eh_frame", ".rela.dyn"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    # The old census hard-coded TEXT_VA/TEXT_OFF/TEXT_SIZE and the
    # old section walk never checked the va - 0x1000 mapping its
    # exhibits assume, nor that .text is non-empty/forward.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


def parse_sections(data):
    """{name: (addr, offset, size)} for .text and .rela.dyn, with
    the whole section table validated first: the old walk in
    parse_rela_relative sliced it unchecked, so a truncated
    header, duplicate section names overwriting each other, or a
    name decoded past the string table were never refused."""
    sections = _sections(data)
    return {name: sections[name][:3]
            for name in (".text", ".rela.dyn")}


def _va_offset(data, va, n):
    """File offset of an exact VA range inside .text."""
    _va(va, "virtual address")
    _int(n, "byte count", 1, _U64)
    sections = _sections(data)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    if va < text_addr or va + n > text_addr + text_size:
        raise ValueError("virtual address range is outside .text: "
                         "%#x+%d" % (va, n))
    return text_off + (va - text_addr)


def _read_va_from(data, va, n):
    data = _data(data, "ELF image")
    off = _va_offset(data, va, n)
    raw = data[off:off + n]
    if len(raw) != n:
        raise ValueError("read_va range out of bounds")
    return raw


def read_va(va, n):
    # Slicing with unchecked va/n let a bool or float alias, a
    # negative offset wrap to the file tail, and a short read past
    # EOF return truncated bytes silently.  The binary was also
    # opened by path, following any symlink.
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read_va requires exact int va and positive int n")
    _va(va, "virtual address")
    return _read_va_from(_read_file(BIN, "binary"), va, n)






def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn.  The old
    check hard-coded the .rela.dyn file offset and entry count,
    never checking the entry size or a trailing partial entry."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]


def parse_rela_relative(data):
    """{r_offset: r_addend} for R_X86_64_RELATIVE entries, exact:
    the old walk sliced the section table unchecked, decoded names
    past the string table, let a duplicate r_offset silently
    overwrite an earlier entry, and never checked the entry size
    or a trailing partial entry."""
    data = _data(data, "ELF image")
    out = {}
    for offset, info, addend in _rela_entries(data):
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            if offset in out:
                raise ValueError(
                    "duplicate RELATIVE r_offset: %#x" % offset)
            out[offset] = addend
    return out



def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: one line of lowercase unspaced hex
    with one trailing newline, exactly as recorded. The old
    reader compared the stripped packet string, so an
    upper-case, spaced or re-wrapped spelling was never
    refused as a spelling (it merely mismatched), and a
    reader joining whitespace would alias it outright."""
    text = _decode_text(raw, what)
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("%s is not exact single-line hex" % what)
    line = text[:-1]
    if not re.fullmatch(r"[0-9a-f]+", line) or len(line) % 2:
        raise ValueError("%s is not exact single-line hex" % what)
    return bytes.fromhex(line)


def _packet_dir(packet_dir):
    """Packet directory as a Path: a str assignment is
    accepted exactly, anything else refused."""
    _path(packet_dir, "packet path")
    return Path(packet_dir)


def _packet():
    return _packet_dir(PACKET)


def _address_lines(lines):
    """(address, is_continuation) for every address line of a
    stored objdump exhibit, headers validated exactly: the
    recorded instruction counts count continuation byte
    lines, exactly as the packet test counts them."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    out = []
    seen_insn = False
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line):
            if seen_insn:
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            if not seen_insn:
                raise ValueError("continuation has no instruction")
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical")
            out.append((_va(int(cont.group(1), 16),
                            "continuation address"), True))
            continue
        parsed = parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        seen_insn = True
        out.append((int(parsed[0], 16), False))
    if not out:
        raise ValueError("objdump exhibit has no instruction")
    return out


def objdump_lines(lo, hi, packet_dir=None):
    """Stored address lines of one claimed helper FDE, as a
    list, validated tiling against the FDE range and its hex
    exhibit; a coerced, reversed or unclaimed range is
    refused. The old verifier never read the stored objdump
    exhibits at all."""
    if type(lo) is not int or type(hi) is not int:
        raise TypeError("objdump_lines requires exact int lo/hi")
    _range_pair(lo, hi, "objdump range")
    packet = _packet() if packet_dir is None else _packet_dir(packet_dir)
    for row in HELPERS:
        if (row[3], row[4]) == (lo, hi):
            lines = _decode_text(
                _read_file(packet / (row[2] + ".objdump.txt"),
                           "objdump exhibit"),
                "objdump exhibit").splitlines()
            claimed = _hex_bytes(
                _read_file(packet / (row[2] + ".hex"), "hex exhibit"),
                row[2] + ".hex")
            _exhibit_tuples(lines, lo, hi, claimed)
            _address_lines(lines)
            return lines
    raise ValueError("objdump range is not a claimed range: "
                     "%#x..%#x" % (lo, hi))


def strict_count(objdump_path):
    """Instruction lines (continuations counted, as recorded)
    in one stored exhibit, every line exact and the path read
    without following symlinks."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    return len(_address_lines(text.splitlines()))


def check_manifest(packet_dir=None):
    """MANIFEST.sha256 identity: the ten recorded entries in
    order, digests recomputed through the symlink-refusing
    reader, paths confined to the packet and its tools/tests
    siblings. The old verifier never checked the MANIFEST."""
    packet = _packet() if packet_dir is None else _packet_dir(packet_dir)
    _validate_tables()
    entries = _manifest_entries(_decode_text(
        _read_file(packet / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    if [name for _digest, name in entries] != MANIFEST_NAMES:
        raise ValueError("MANIFEST.sha256 entries are not exact")
    for digest, name in entries:
        path = Path(os.path.normpath(packet / name))
        got = hashlib.sha256(
            _read_file(path, "MANIFEST entry")).hexdigest()
        if got != digest:
            raise ValueError("MANIFEST digest mismatch: %s" % name)
    return len(entries)

def _exhibit_tuples(lines, start, stop, claimed):
    """Strict tuples tiling one excerpt exactly.  Continuation byte
    lines merge into their instruction and must tile its address;
    any gap, reordering, duplicate or malformed line is refused
    instead of being silently dropped by the old tab-split counter,
    which counted any line whose third field was non-empty."""
    _range_pair(start, stop, "excerpt range")
    claimed = _data(claimed, "hex exhibit")
    if len(claimed) != stop - start:
        raise ValueError("hex exhibit length is not exact")
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    strict = []
    for line in lines:
        _text(line, "objdump line")
        if _is_header(line):
            if strict:
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            if not strict:
                raise ValueError("continuation has no instruction")
            addr_text, byte_text, mnemonic, operands = strict[-1]
            addr = int(addr_text, 16)
            shown = byte_text.split(" ")
            cont_addr = int(cont.group(1), 16)
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical")
            if cont_addr != addr + len(shown):
                raise ValueError("continuation does not tile: %r" % line)
            cont_bytes = _strip_strict(line.split("\t")[1]).split(" ")
            strict[-1] = (addr_text, " ".join(shown + cont_bytes),
                          mnemonic, operands)
            continue
        parsed = parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        strict.append(parsed)
    expect = start
    rows = []
    for i, (addr_text, byte_text, mn, op) in enumerate(strict):
        addr = int(addr_text, 16)
        if addr != expect and not (
                rows and len(rows[-1][1].split(" ")) == 7
                and expect < addr <= expect + 8):
            raise ValueError("instruction addresses do not tile: "
                             "%#x != %#x" % (addr, expect))
        if rows and addr != expect:
            # Previous column was truncated at seven bytes; expand
            # it to the full instruction, verified against the hex.
            p_addr, _p_bytes, p_mn, p_op = rows[-1]
            full = claimed[int(p_addr, 16) - start:addr - start]
            if len(full) > 15:
                raise ValueError("instruction overlong at %s" % p_addr)
            rows[-1] = (p_addr, " ".join("%02x" % b for b in full),
                        p_mn, p_op)
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if addr + len(shown) > stop:
            raise ValueError("instruction range escapes the excerpt")
        if claimed[addr - start:addr - start + len(shown)] != shown:
            raise ValueError("objdump bytes != hex exhibit at %#x"
                             % addr)
        rows.append((addr_text, byte_text, mn, op))
        expect = addr + len(shown)
    if expect != stop and not (
            rows and len(rows[-1][1].split(" ")) == 7
            and expect < stop <= expect + 8):
        raise ValueError("objdump exhibit does not tile its range")
    if expect != stop:
        p_addr, _p_bytes, p_mn, p_op = rows[-1]
        full = claimed[int(p_addr, 16) - start:stop - start]
        rows[-1] = (p_addr, " ".join("%02x" % b for b in full),
                    p_mn, p_op)
    return rows


def _parse_body(lines, claimed=None, start=None, end=None):
    """(call sites, jump (site, target) pairs, bare ret sites)
    from whole-FDE objdump lines of one claimed helper,
    parsed exactly.

    The old check regex-counted `call` mnemonics and jump
    targets over subprocess objdump output, so a line with a
    re-spelled address, bytes that do not match the binary,
    or an operand target disagreeing with the rel8/rel32 in
    its own byte column was counted unchecked. Here every
    line must be a header/label, a continuation tiling the
    previous instruction, or a strict instruction line inside
    the FDE at a strictly increasing address whose shown
    bytes match the claimed body bytes (when given); a direct
    call/jump target must agree with its own displacement.
    Census semantics are preserved: every `call` mnemonic
    line is a call site and every j* line with a hex operand
    target is a jump, exactly as the old regexes counted."""
    if type(lines) is not list and type(lines) is not tuple:
        raise ValueError("objdump lines must be an exact list/tuple")
    if start is None and end is None:
        start, end = HELPERS[0][3], HELPERS[0][4]
    _range_pair(start, end, "FDE range")
    if claimed is not None:
        claimed = _data(claimed, "FDE bytes")
        if len(claimed) != end - start:
            raise ValueError("FDE bytes length is not exact")
    calls, jumps, rets = [], [], []
    prev_addr = None
    expect = None
    seen_insn = False
    for line in lines:
        _text(line, "objdump line")
        if line == "...":
            expect = None
            continue
        bad = re.match(
            r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *"
            r"\t\(bad\)\Z", line)
        if bad:
            addr = int(bad.group(1), 16)
            if not start <= addr < end or (
                    prev_addr is not None and addr <= prev_addr):
                raise ValueError("objdump (bad) line is not exact: %r"
                                 % (line,))
            shown = bytes.fromhex(bad.group(2).replace(" ", ""))
            if claimed is not None and claimed[
                    addr - start:
                    addr - start + len(shown)] != shown:
                raise ValueError("objdump bytes != binary at %#x" % addr)
            seen_insn = True
            prev_addr = addr
            expect = addr + len(shown)
            continue
        if _is_header(line):
            if seen_insn and not _LABEL_RE.match(line):
                raise ValueError("objdump header after instructions: %r"
                                 % (line,))
            continue
        cont = _CONT_RE.match(line)
        if cont:
            if expect is None:
                raise ValueError("continuation has no instruction")
            cont_addr = int(cont.group(1), 16)
            if len(cont.group(1)) > 1 and cont.group(1).startswith("0"):
                raise ValueError("continuation address is not canonical")
            cont_bytes = bytes.fromhex(
                _strip_strict(line.split("\t")[1]).replace(" ", ""))
            if cont_addr != expect:
                raise ValueError("continuation does not tile: %r" % line)
            if claimed is not None and claimed[
                    cont_addr - start:
                    cont_addr - start + len(cont_bytes)] != cont_bytes:
                raise ValueError("objdump bytes != binary at %#x"
                                 % cont_addr)
            expect = cont_addr + len(cont_bytes)
            continue
        parsed = parse_line(line)
        if parsed is None:
            raise ValueError("objdump line is not an instruction: %r"
                             % (line,))
        addr_text, byte_text, mnemonic, operands = parsed
        addr = int(addr_text, 16)
        if not start <= addr < end:
            raise ValueError("objdump instruction outside the FDE: %r"
                             % (line,))
        if prev_addr is not None and addr <= prev_addr:
            raise ValueError("objdump addresses do not increase: %r"
                             % (line,))
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if claimed is not None and claimed[
                addr - start:addr - start + len(shown)] != shown:
            raise ValueError("objdump bytes != binary at %#x" % addr)
        seen_insn = True
        prev_addr = addr
        expect = addr + len(shown)
        target_text = operands.split(" ", 1)[0] if operands else ""
        if mnemonic == "call":
            calls.append(addr)
            if re.fullmatch(r"[0-9a-f]+", target_text):
                if len(shown) < 5 or shown[0] != 0xE8:
                    raise ValueError(
                        "direct call byte column is not E8 rel32: %r"
                        % (line,))
                rel = struct.unpack("<i", shown[1:5])[0]
                if addr + 5 + rel != int(target_text, 16):
                    raise ValueError(
                        "direct call rel32 != operand target: %r"
                        % (line,))
        elif re.fullmatch(r"j\w+", mnemonic) and re.fullmatch(
                r"[0-9a-f]+", target_text):
            target = int(target_text, 16)
            if shown[0] in (0xE8, 0xE9) and len(shown) >= 5:
                rel = struct.unpack("<i", shown[1:5])[0]
                if addr + 5 + rel != target:
                    raise ValueError(
                        "direct jump rel32 != operand target: %r"
                        % (line,))
            elif shown[0] == 0x0F and len(shown) >= 6 and                     0x80 <= shown[1] <= 0x8F:
                rel = struct.unpack("<i", shown[2:6])[0]
                if addr + 6 + rel != target:
                    raise ValueError(
                        "conditional jump rel32 != operand target: %r"
                        % (line,))
            elif shown[0] == 0xEB or 0x70 <= shown[0] <= 0x7F:
                if len(shown) != 2:
                    raise ValueError(
                        "short jump byte column is not rel8: %r"
                        % (line,))
                rel = struct.unpack("<b", shown[1:2])[0]
                if addr + 2 + rel != target:
                    raise ValueError(
                        "short jump rel8 != operand target: %r"
                        % (line,))
            jumps.append((addr, target))
        elif mnemonic == "ret" and not operands:
            rets.append(addr)
    if not seen_insn:
        raise ValueError("objdump output has no instruction")
    return calls, jumps, rets


def _validate_records(rec):
    """Exact records identity: exact key sets (keys validated
    as exact text before any sorting, so a mixed-key mapping
    raises ValueError, never a bare TypeError), exact counts
    and spellings. The old verifier agreed records.json only
    on the fields it happened to touch, so a re-spelled
    helper/census/panic record aliased the packet it claimed
    to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['base_commit', 'binary', 'caller_call_sites_in_194', 'completion_helper', 'coordinate_system', 'flag_helper', 'inviting_prior', 'leaf_op_flag_write', 'limitations', 'lookup_helper', 'node_layout_328', 'panics', 'table_struct_32', 'task'], 'rec')
    if rec['base_commit'] != '8fd8db680ec4bfef40996e5616bce3d5156d0b86':
        raise ValueError("rec['base_commit'] is not exact")
    _exact_keys(rec['binary'], ['path', 'sha256', 'size'], "rec['binary']")
    if rec['binary']['path'] != 'artifacts/node/115/hl-node':
        raise ValueError("rec['binary']['path'] is not exact")
    if rec['binary']['sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("rec['binary']['sha256'] is not exact")
    if type(rec['binary']['size']) is not int or rec['binary']['size'] != 105896032:
        raise ValueError("rec['binary']['size'] is not exact")
    _exact_keys(rec['caller_call_sites_in_194'], ['completion_call', 'completion_call_bytes', 'flag_call', 'flag_call_bytes', 'second_flag_caller', 'second_flag_caller_bytes', 'second_flag_caller_next_call'], "rec['caller_call_sites_in_194']")
    if rec['caller_call_sites_in_194']['completion_call'] != '0x4fb539e':
        raise ValueError("rec['caller_call_sites_in_194']['completion_call'] is not exact")
    if rec['caller_call_sites_in_194']['completion_call_bytes'] != 'e8 fd 32 df ff':
        raise ValueError("rec['caller_call_sites_in_194']['completion_call_bytes'] is not exact")
    if rec['caller_call_sites_in_194']['flag_call'] != '0x4fb530f':
        raise ValueError("rec['caller_call_sites_in_194']['flag_call'] is not exact")
    if rec['caller_call_sites_in_194']['flag_call_bytes'] != 'e8 0c 7c e1 ff':
        raise ValueError("rec['caller_call_sites_in_194']['flag_call_bytes'] is not exact")
    if rec['caller_call_sites_in_194']['second_flag_caller'] != '0x4fac740':
        raise ValueError("rec['caller_call_sites_in_194']['second_flag_caller'] is not exact")
    if rec['caller_call_sites_in_194']['second_flag_caller_bytes'] != 'e8 db 07 e2 ff':
        raise ValueError("rec['caller_call_sites_in_194']['second_flag_caller_bytes'] is not exact")
    if rec['caller_call_sites_in_194']['second_flag_caller_next_call'] != '0x4da6c80':
        raise ValueError("rec['caller_call_sites_in_194']['second_flag_caller_next_call'] is not exact")
    _exact_keys(rec['completion_helper'], ['body_bytes', 'body_end_ret', 'body_instructions', 'body_sha256', 'bytes', 'cie', 'direct_e8_callers', 'end', 'flag_gate_cmp_bytes', 'flag_gate_cmp_site', 'free_call_site', 'free_got_slot', 'free_size', 'free_size_hex', 'free_target', 'full_sha256', 'got_sites', 'loc_layout', 'resolver_call_site', 'resolver_callee', 'shift_call_site', 'shift_callee', 'shift_memmove_got_slot', 'signature', 'start', 'table_count_dec_sites', 'tail_bytes', 'tail_instructions', 'total_dec_bytes', 'total_dec_site', 'total_instructions', 'unlink_head_store_site'], "rec['completion_helper']")
    if type(rec['completion_helper']['body_bytes']) is not int or rec['completion_helper']['body_bytes'] != 379:
        raise ValueError("rec['completion_helper']['body_bytes'] is not exact")
    if rec['completion_helper']['body_end_ret'] != '0x4da881b':
        raise ValueError("rec['completion_helper']['body_end_ret'] is not exact")
    if type(rec['completion_helper']['body_instructions']) is not int or rec['completion_helper']['body_instructions'] != 102:
        raise ValueError("rec['completion_helper']['body_instructions'] is not exact")
    if rec['completion_helper']['body_sha256'] != '7afb93c6e32ad71cc32050e9287bb0e466dcf2aea214832d6e974c4fd2761da3':
        raise ValueError("rec['completion_helper']['body_sha256'] is not exact")
    if type(rec['completion_helper']['bytes']) is not int or rec['completion_helper']['bytes'] != 443:
        raise ValueError("rec['completion_helper']['bytes'] is not exact")
    if rec['completion_helper']['cie'] != '00000000':
        raise ValueError("rec['completion_helper']['cie'] is not exact")
    if type(rec['completion_helper']['direct_e8_callers']) is not list or len(rec['completion_helper']['direct_e8_callers']) != 1:
        raise ValueError("rec['completion_helper']['direct_e8_callers'] is not exact")
    if rec['completion_helper']['direct_e8_callers'][0] != '0x4fb539e':
        raise ValueError("rec['completion_helper']['direct_e8_callers'][0] is not exact")
    if rec['completion_helper']['end'] != '0x4da885b':
        raise ValueError("rec['completion_helper']['end'] is not exact")
    if rec['completion_helper']['flag_gate_cmp_bytes'] != '80 7c 24 07 01':
        raise ValueError("rec['completion_helper']['flag_gate_cmp_bytes'] is not exact")
    if rec['completion_helper']['flag_gate_cmp_site'] != '0x4da86ea':
        raise ValueError("rec['completion_helper']['flag_gate_cmp_site'] is not exact")
    if rec['completion_helper']['free_call_site'] != '0x4da872d':
        raise ValueError("rec['completion_helper']['free_call_site'] is not exact")
    if rec['completion_helper']['free_got_slot'] != '0x64df4a0':
        raise ValueError("rec['completion_helper']['free_got_slot'] is not exact")
    if type(rec['completion_helper']['free_size']) is not int or rec['completion_helper']['free_size'] != 328:
        raise ValueError("rec['completion_helper']['free_size'] is not exact")
    if rec['completion_helper']['free_size_hex'] != '0x148':
        raise ValueError("rec['completion_helper']['free_size_hex'] is not exact")
    if rec['completion_helper']['free_target'] != '0x635de30':
        raise ValueError("rec['completion_helper']['free_target'] is not exact")
    if rec['completion_helper']['full_sha256'] != '338fee89876ab02fa1f9ac5f2948c35cd8a6f64fbf3283ab16796d3de1376361':
        raise ValueError("rec['completion_helper']['full_sha256'] is not exact")
    if type(rec['completion_helper']['got_sites']) is not int or rec['completion_helper']['got_sites'] != 0:
        raise ValueError("rec['completion_helper']['got_sites'] is not exact")
    if type(rec['completion_helper']['loc_layout']) is not list or len(rec['completion_helper']['loc_layout']) != 4:
        raise ValueError("rec['completion_helper']['loc_layout'] is not exact")
    if rec['completion_helper']['loc_layout'][0] != '[0] node-or-zero':
        raise ValueError("rec['completion_helper']['loc_layout'][0] is not exact")
    if rec['completion_helper']['loc_layout'][1] != '[0x8] table-or-remaining':
        raise ValueError("rec['completion_helper']['loc_layout'][1] is not exact")
    if rec['completion_helper']['loc_layout'][2] != '[0x10] index-or-position':
        raise ValueError("rec['completion_helper']['loc_layout'][2] is not exact")
    if rec['completion_helper']['loc_layout'][3] != '[0x18] slot-pointer':
        raise ValueError("rec['completion_helper']['loc_layout'][3] is not exact")
    if rec['completion_helper']['resolver_call_site'] != '0x4da86c9':
        raise ValueError("rec['completion_helper']['resolver_call_site'] is not exact")
    if rec['completion_helper']['resolver_callee'] != '0x4d35b60':
        raise ValueError("rec['completion_helper']['resolver_callee'] is not exact")
    if rec['completion_helper']['shift_call_site'] != '0x4da87e2':
        raise ValueError("rec['completion_helper']['shift_call_site'] is not exact")
    if rec['completion_helper']['shift_callee'] != '0x58132d0':
        raise ValueError("rec['completion_helper']['shift_callee'] is not exact")
    if rec['completion_helper']['shift_memmove_got_slot'] != '0x64df568':
        raise ValueError("rec['completion_helper']['shift_memmove_got_slot'] is not exact")
    if rec['completion_helper']['signature'] != 'f(out: *mut [u8; 24], loc: *const Loc32)':
        raise ValueError("rec['completion_helper']['signature'] is not exact")
    if rec['completion_helper']['start'] != '0x4da86a0':
        raise ValueError("rec['completion_helper']['start'] is not exact")
    if type(rec['completion_helper']['table_count_dec_sites']) is not list or len(rec['completion_helper']['table_count_dec_sites']) != 2:
        raise ValueError("rec['completion_helper']['table_count_dec_sites'] is not exact")
    if rec['completion_helper']['table_count_dec_sites'][0] != '0x4da87e7':
        raise ValueError("rec['completion_helper']['table_count_dec_sites'][0] is not exact")
    if rec['completion_helper']['table_count_dec_sites'][1] != '0x4da87ea':
        raise ValueError("rec['completion_helper']['table_count_dec_sites'][1] is not exact")
    if type(rec['completion_helper']['tail_bytes']) is not int or rec['completion_helper']['tail_bytes'] != 64:
        raise ValueError("rec['completion_helper']['tail_bytes'] is not exact")
    if type(rec['completion_helper']['tail_instructions']) is not int or rec['completion_helper']['tail_instructions'] != 11:
        raise ValueError("rec['completion_helper']['tail_instructions'] is not exact")
    if rec['completion_helper']['total_dec_bytes'] != '48 ff 48 10':
        raise ValueError("rec['completion_helper']['total_dec_bytes'] is not exact")
    if rec['completion_helper']['total_dec_site'] != '0x4da86e6':
        raise ValueError("rec['completion_helper']['total_dec_site'] is not exact")
    if type(rec['completion_helper']['total_instructions']) is not int or rec['completion_helper']['total_instructions'] != 113:
        raise ValueError("rec['completion_helper']['total_instructions'] is not exact")
    if rec['completion_helper']['unlink_head_store_site'] != '0x4da8711':
        raise ValueError("rec['completion_helper']['unlink_head_store_site'] is not exact")
    if rec['coordinate_system'] != '.text file offset = VA - 0x1000; .data.rel.ro/.got file offset = VA - 0x2000; .rodata file offset = VA':
        raise ValueError("rec['coordinate_system'] is not exact")
    _exact_keys(rec['flag_helper'], ['body_bytes', 'body_end_ret', 'body_instructions', 'body_sha256', 'bytes', 'cie', 'direct_e8_callers', 'drain_callees', 'end', 'flag_store_bytes', 'flag_store_site', 'full_sha256', 'got_sites', 'grow_call_site', 'grow_callee', 'length_threshold', 'length_threshold_cmp_bytes', 'length_threshold_cmp_site', 'lookup_call_bytes', 'lookup_call_site', 'out_layout', 'reset_length_bound', 'reset_sentinel', 'signature', 'small_hit_out', 'small_miss_out', 'start', 'tail_bytes', 'tail_instructions', 'total_instructions', 'tree_hit_out', 'tree_miss_out', 'walk_key_count_load_bytes', 'walk_key_count_load_site'], "rec['flag_helper']")
    if type(rec['flag_helper']['body_bytes']) is not int or rec['flag_helper']['body_bytes'] != 928:
        raise ValueError("rec['flag_helper']['body_bytes'] is not exact")
    if rec['flag_helper']['body_end_ret'] != '0x4dcd2c0':
        raise ValueError("rec['flag_helper']['body_end_ret'] is not exact")
    if type(rec['flag_helper']['body_instructions']) is not int or rec['flag_helper']['body_instructions'] != 234:
        raise ValueError("rec['flag_helper']['body_instructions'] is not exact")
    if rec['flag_helper']['body_sha256'] != '0755b0a92a47356d34f74014b45b7ccef69e0b37df9b7bde7392112a23719091':
        raise ValueError("rec['flag_helper']['body_sha256'] is not exact")
    if type(rec['flag_helper']['bytes']) is not int or rec['flag_helper']['bytes'] != 992:
        raise ValueError("rec['flag_helper']['bytes'] is not exact")
    if rec['flag_helper']['cie'] != '0039672c':
        raise ValueError("rec['flag_helper']['cie'] is not exact")
    if type(rec['flag_helper']['direct_e8_callers']) is not list or len(rec['flag_helper']['direct_e8_callers']) != 2:
        raise ValueError("rec['flag_helper']['direct_e8_callers'] is not exact")
    if rec['flag_helper']['direct_e8_callers'][0] != '0x4fb530f':
        raise ValueError("rec['flag_helper']['direct_e8_callers'][0] is not exact")
    if rec['flag_helper']['direct_e8_callers'][1] != '0x4fac740':
        raise ValueError("rec['flag_helper']['direct_e8_callers'][1] is not exact")
    if type(rec['flag_helper']['drain_callees']) is not list or len(rec['flag_helper']['drain_callees']) != 2:
        raise ValueError("rec['flag_helper']['drain_callees'] is not exact")
    if rec['flag_helper']['drain_callees'][0] != '0x5b99ef0':
        raise ValueError("rec['flag_helper']['drain_callees'][0] is not exact")
    if rec['flag_helper']['drain_callees'][1] != '0x51e8720':
        raise ValueError("rec['flag_helper']['drain_callees'][1] is not exact")
    if rec['flag_helper']['end'] != '0x4dcd300':
        raise ValueError("rec['flag_helper']['end'] is not exact")
    if rec['flag_helper']['flag_store_bytes'] != '48 89 3b':
        raise ValueError("rec['flag_helper']['flag_store_bytes'] is not exact")
    if rec['flag_helper']['flag_store_site'] != '0x4dcd2a9':
        raise ValueError("rec['flag_helper']['flag_store_site'] is not exact")
    if rec['flag_helper']['full_sha256'] != '1f553432dcdfc266e8c5199fffde1e93f78ef777daaa01ba4d827e211669be72':
        raise ValueError("rec['flag_helper']['full_sha256'] is not exact")
    if type(rec['flag_helper']['got_sites']) is not int or rec['flag_helper']['got_sites'] != 0:
        raise ValueError("rec['flag_helper']['got_sites'] is not exact")
    if rec['flag_helper']['grow_call_site'] != '0x4dcd0bd':
        raise ValueError("rec['flag_helper']['grow_call_site'] is not exact")
    if rec['flag_helper']['grow_callee'] != '0x5155ec0':
        raise ValueError("rec['flag_helper']['grow_callee'] is not exact")
    if type(rec['flag_helper']['length_threshold']) is not int or rec['flag_helper']['length_threshold'] != 63:
        raise ValueError("rec['flag_helper']['length_threshold'] is not exact")
    if rec['flag_helper']['length_threshold_cmp_bytes'] != '49 83 7e 18 3f':
        raise ValueError("rec['flag_helper']['length_threshold_cmp_bytes'] is not exact")
    if rec['flag_helper']['length_threshold_cmp_site'] != '0x4dcd07a':
        raise ValueError("rec['flag_helper']['length_threshold_cmp_site'] is not exact")
    if rec['flag_helper']['lookup_call_bytes'] != 'e8 5f df a2 00':
        raise ValueError("rec['flag_helper']['lookup_call_bytes'] is not exact")
    if rec['flag_helper']['lookup_call_site'] != '0x4dcd06c':
        raise ValueError("rec['flag_helper']['lookup_call_site'] is not exact")
    if type(rec['flag_helper']['out_layout']) is not list or len(rec['flag_helper']['out_layout']) != 5:
        raise ValueError("rec['flag_helper']['out_layout'] is not exact")
    if rec['flag_helper']['out_layout'][0] != '[0] flag u64 (caller compares low dword)':
        raise ValueError("rec['flag_helper']['out_layout'][0] is not exact")
    if rec['flag_helper']['out_layout'][1] != '[0x8] field A':
        raise ValueError("rec['flag_helper']['out_layout'][1] is not exact")
    if rec['flag_helper']['out_layout'][2] != '[0x10] field B':
        raise ValueError("rec['flag_helper']['out_layout'][2] is not exact")
    if rec['flag_helper']['out_layout'][3] != '[0x18] field C':
        raise ValueError("rec['flag_helper']['out_layout'][3] is not exact")
    if rec['flag_helper']['out_layout'][4] != '[0x20] field D':
        raise ValueError("rec['flag_helper']['out_layout'][4] is not exact")
    if type(rec['flag_helper']['reset_length_bound']) is not int or rec['flag_helper']['reset_length_bound'] != 32:
        raise ValueError("rec['flag_helper']['reset_length_bound'] is not exact")
    if rec['flag_helper']['reset_sentinel'] != '0x8000000000000000':
        raise ValueError("rec['flag_helper']['reset_sentinel'] is not exact")
    if rec['flag_helper']['signature'] != 'f(out: *mut Out, table: *const Table32, key: u32)':
        raise ValueError("rec['flag_helper']['signature'] is not exact")
    if type(rec['flag_helper']['small_hit_out']) is not list or len(rec['flag_helper']['small_hit_out']) != 4:
        raise ValueError("rec['flag_helper']['small_hit_out'] is not exact")
    if rec['flag_helper']['small_hit_out'][0] != 'flag=1':
        raise ValueError("rec['flag_helper']['small_hit_out'][0] is not exact")
    if rec['flag_helper']['small_hit_out'][1] != 'A=0':
        raise ValueError("rec['flag_helper']['small_hit_out'][1] is not exact")
    if rec['flag_helper']['small_hit_out'][2] != 'B=table':
        raise ValueError("rec['flag_helper']['small_hit_out'][2] is not exact")
    if rec['flag_helper']['small_hit_out'][3] != 'C=key':
        raise ValueError("rec['flag_helper']['small_hit_out'][3] is not exact")
    if type(rec['flag_helper']['small_miss_out']) is not list or len(rec['flag_helper']['small_miss_out']) != 5:
        raise ValueError("rec['flag_helper']['small_miss_out'] is not exact")
    if rec['flag_helper']['small_miss_out'][0] != 'flag=0':
        raise ValueError("rec['flag_helper']['small_miss_out'][0] is not exact")
    if rec['flag_helper']['small_miss_out'][1] != 'A=0':
        raise ValueError("rec['flag_helper']['small_miss_out'][1] is not exact")
    if rec['flag_helper']['small_miss_out'][2] != 'B=table':
        raise ValueError("rec['flag_helper']['small_miss_out'][2] is not exact")
    if rec['flag_helper']['small_miss_out'][3] != 'C=key':
        raise ValueError("rec['flag_helper']['small_miss_out'][3] is not exact")
    if rec['flag_helper']['small_miss_out'][4] != 'D=key (written only on this path)':
        raise ValueError("rec['flag_helper']['small_miss_out'][4] is not exact")
    if rec['flag_helper']['start'] != '0x4dccf20':
        raise ValueError("rec['flag_helper']['start'] is not exact")
    if type(rec['flag_helper']['tail_bytes']) is not int or rec['flag_helper']['tail_bytes'] != 64:
        raise ValueError("rec['flag_helper']['tail_bytes'] is not exact")
    if type(rec['flag_helper']['tail_instructions']) is not int or rec['flag_helper']['tail_instructions'] != 17:
        raise ValueError("rec['flag_helper']['tail_instructions'] is not exact")
    if type(rec['flag_helper']['total_instructions']) is not int or rec['flag_helper']['total_instructions'] != 251:
        raise ValueError("rec['flag_helper']['total_instructions'] is not exact")
    if type(rec['flag_helper']['tree_hit_out']) is not list or len(rec['flag_helper']['tree_hit_out']) != 5:
        raise ValueError("rec['flag_helper']['tree_hit_out'] is not exact")
    if rec['flag_helper']['tree_hit_out'][0] != 'flag=1':
        raise ValueError("rec['flag_helper']['tree_hit_out'][0] is not exact")
    if rec['flag_helper']['tree_hit_out'][1] != 'A=node pointer':
        raise ValueError("rec['flag_helper']['tree_hit_out'][1] is not exact")
    if rec['flag_helper']['tree_hit_out'][2] != 'B=remaining levels':
        raise ValueError("rec['flag_helper']['tree_hit_out'][2] is not exact")
    if rec['flag_helper']['tree_hit_out'][3] != 'C=key position in node':
        raise ValueError("rec['flag_helper']['tree_hit_out'][3] is not exact")
    if rec['flag_helper']['tree_hit_out'][4] != 'D=address of table buffer field':
        raise ValueError("rec['flag_helper']['tree_hit_out'][4] is not exact")
    if type(rec['flag_helper']['tree_miss_out']) is not list or len(rec['flag_helper']['tree_miss_out']) != 1:
        raise ValueError("rec['flag_helper']['tree_miss_out'] is not exact")
    if rec['flag_helper']['tree_miss_out'][0] != 'flag=0, trailing fields path-dependent and unused by the caller':
        raise ValueError("rec['flag_helper']['tree_miss_out'][0] is not exact")
    if rec['flag_helper']['walk_key_count_load_bytes'] != '0f b7 b8 e6 00 00 00':
        raise ValueError("rec['flag_helper']['walk_key_count_load_bytes'] is not exact")
    if rec['flag_helper']['walk_key_count_load_site'] != '0x4dcd1c4':
        raise ValueError("rec['flag_helper']['walk_key_count_load_site'] is not exact")
    if rec['inviting_prior'] != '#194 (PR #2278)':
        raise ValueError("rec['inviting_prior'] is not exact")
    _exact_keys(rec['leaf_op_flag_write'], ['address', 'condition', 'flag_write_bytes', 'flag_write_site', 'note'], "rec['leaf_op_flag_write']")
    if rec['leaf_op_flag_write']['address'] != '0x4d24790':
        raise ValueError("rec['leaf_op_flag_write']['address'] is not exact")
    if rec['leaf_op_flag_write']['condition'] != 'rax == 0 at 0x4d24eec (exact meaning of rax inside the leaf op not decoded)':
        raise ValueError("rec['leaf_op_flag_write']['condition'] is not exact")
    if rec['leaf_op_flag_write']['flag_write_bytes'] != 'c6 00 01':
        raise ValueError("rec['leaf_op_flag_write']['flag_write_bytes'] is not exact")
    if rec['leaf_op_flag_write']['flag_write_site'] != '0x4d24efa':
        raise ValueError("rec['leaf_op_flag_write']['flag_write_site'] is not exact")
    if rec['leaf_op_flag_write']['note'] != 'supporting characterization only; 0x4d24790 bytes are NOT claimed by this packet':
        raise ValueError("rec['leaf_op_flag_write']['note'] is not exact")
    if type(rec['limitations']) is not list or len(rec['limitations']) != 7:
        raise ValueError("rec['limitations'] is not exact")
    if rec['limitations'][0] != 'Leaf op 0x4d24790 internals not decoded: the exact meaning of its rax == 0 flag condition is not established, only that it is the sole writer of the completion flag byte.':
        raise ValueError("rec['limitations'][0] is not exact")
    if rec['limitations'][1] != 'Grow callee 0x5155ec0 internals not decoded: called with stack copies after the table is reset to empty-with-capacity-8; described as grow/rehash from call shape only.':
        raise ValueError("rec['limitations'][1] is not exact")
    if rec['limitations'][2] != 'Drain callees 0x5b99ef0 and 0x51e8720 internals not decoded: described as old-contents drain from call shape only.':
        raise ValueError("rec['limitations'][2] is not exact")
    if rec['limitations'][3] != 'Table-struct field names (capacity/head/length) are inferred from lookup wrap arithmetic and threshold checks, not from a named struct.':
        raise ValueError("rec['limitations'][3] is not exact")
    if rec['limitations'][4] != 'Node +0xe4 second u16 counter role not fully established (walk uses +0xe6 as key count; leaf op writes +0xe4).':
        raise ValueError("rec['limitations'][4] is not exact")
    if rec['limitations'][5] != 'Tree-miss out-struct trailing fields are path-dependent and are not pinned; the caller only reads the flag on that path.':
        raise ValueError("rec['limitations'][5] is not exact")
    if rec['limitations'][6] != 'Static analysis only; the node binary was never executed.':
        raise ValueError("rec['limitations'][6] is not exact")
    _exact_keys(rec['lookup_helper'], ['address', 'direct_e8_callers', 'entry_stride', 'got_sites', 'returns'], "rec['lookup_helper']")
    if rec['lookup_helper']['address'] != '0x57fafd0':
        raise ValueError("rec['lookup_helper']['address'] is not exact")
    if type(rec['lookup_helper']['direct_e8_callers']) is not list or len(rec['lookup_helper']['direct_e8_callers']) != 3:
        raise ValueError("rec['lookup_helper']['direct_e8_callers'] is not exact")
    if rec['lookup_helper']['direct_e8_callers'][0] != '0x4dcd06c':
        raise ValueError("rec['lookup_helper']['direct_e8_callers'][0] is not exact")
    if rec['lookup_helper']['direct_e8_callers'][1] != '0x4fac5fa':
        raise ValueError("rec['lookup_helper']['direct_e8_callers'][1] is not exact")
    if rec['lookup_helper']['direct_e8_callers'][2] != '0x4fac8d2':
        raise ValueError("rec['lookup_helper']['direct_e8_callers'][2] is not exact")
    if type(rec['lookup_helper']['entry_stride']) is not int or rec['lookup_helper']['entry_stride'] != 24:
        raise ValueError("rec['lookup_helper']['entry_stride'] is not exact")
    if type(rec['lookup_helper']['got_sites']) is not int or rec['lookup_helper']['got_sites'] != 0:
        raise ValueError("rec['lookup_helper']['got_sites'] is not exact")
    if rec['lookup_helper']['returns'] != 'rax = 0 if key present, 1 if key absent; rdx = position (insertion index when absent)':
        raise ValueError("rec['lookup_helper']['returns'] is not exact")
    _exact_keys(rec['node_layout_328'], ['children', 'key_array', 'key_count_u16', 'parent', 'second_counter_u16', 'size', 'value_slots'], "rec['node_layout_328']")
    if rec['node_layout_328']['children'] != 'pointers at +0xe8 + 8*i':
        raise ValueError("rec['node_layout_328']['children'] is not exact")
    if rec['node_layout_328']['key_array'] != 'u32 keys at +0xb8 + 4*i':
        raise ValueError("rec['node_layout_328']['key_array'] is not exact")
    if rec['node_layout_328']['key_count_u16'] != '+0xe6':
        raise ValueError("rec['node_layout_328']['key_count_u16'] is not exact")
    if rec['node_layout_328']['parent'] != '+0xb0':
        raise ValueError("rec['node_layout_328']['parent'] is not exact")
    if rec['node_layout_328']['second_counter_u16'] != '+0xe4 (written by leaf op 0x4d24790; role not fully established)':
        raise ValueError("rec['node_layout_328']['second_counter_u16'] is not exact")
    if type(rec['node_layout_328']['size']) is not int or rec['node_layout_328']['size'] != 328:
        raise ValueError("rec['node_layout_328']['size'] is not exact")
    if rec['node_layout_328']['value_slots'] != '16 bytes each at +16*i for key position i (count at slot +0, per caller read)':
        raise ValueError("rec['node_layout_328']['value_slots'] is not exact")
    if type(rec['panics']) is not list or len(rec['panics']) != 3:
        raise ValueError("rec['panics'] is not exact")
    _exact_keys(rec['panics'][0], ['col', 'line', 'location_file', 'location_file_len', 'location_file_va', 'location_struct', 'message', 'message_len', 'message_va', 'raised_from'], "rec['panics'][0]")
    if type(rec['panics'][0]['col']) is not int or rec['panics'][0]['col'] != 39:
        raise ValueError("rec['panics'][0]['col'] is not exact")
    if type(rec['panics'][0]['line']) is not int or rec['panics'][0]['line'] != 210:
        raise ValueError("rec['panics'][0]['line'] is not exact")
    if rec['panics'][0]['location_file'] != 'base/src/l1_map/entry.rs':
        raise ValueError("rec['panics'][0]['location_file'] is not exact")
    if type(rec['panics'][0]['location_file_len']) is not int or rec['panics'][0]['location_file_len'] != 24:
        raise ValueError("rec['panics'][0]['location_file_len'] is not exact")
    if rec['panics'][0]['location_file_va'] != '0x4402cd':
        raise ValueError("rec['panics'][0]['location_file_va'] is not exact")
    if rec['panics'][0]['location_struct'] != '0x649cc20':
        raise ValueError("rec['panics'][0]['location_struct'] is not exact")
    if rec['panics'][0]['message'] != 'occupied entry index':
        raise ValueError("rec['panics'][0]['message'] is not exact")
    if type(rec['panics'][0]['message_len']) is not int or rec['panics'][0]['message_len'] != 20:
        raise ValueError("rec['panics'][0]['message_len'] is not exact")
    if rec['panics'][0]['message_va'] != '0x9171b6':
        raise ValueError("rec['panics'][0]['message_va'] is not exact")
    if type(rec['panics'][0]['raised_from']) is not list or len(rec['panics'][0]['raised_from']) != 2:
        raise ValueError("rec['panics'][0]['raised_from'] is not exact")
    if rec['panics'][0]['raised_from'][0] != 'completion table-path index >= count':
        raise ValueError("rec['panics'][0]['raised_from'][0] is not exact")
    if rec['panics'][0]['raised_from'][1] != 'completion table-path entry flag byte == 2 (after shift and count decrement)':
        raise ValueError("rec['panics'][0]['raised_from'][1] is not exact")
    _exact_keys(rec['panics'][1], ['col', 'line', 'location_file', 'location_file_len', 'location_file_va', 'location_struct', 'message', 'message_len', 'message_va', 'raised_from'], "rec['panics'][1]")
    if type(rec['panics'][1]['col']) is not int or rec['panics'][1]['col'] != 9:
        raise ValueError("rec['panics'][1]['col'] is not exact")
    if type(rec['panics'][1]['line']) is not int or rec['panics'][1]['line'] != 618:
        raise ValueError("rec['panics'][1]['line'] is not exact")
    if rec['panics'][1]['location_file'] != '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs':
        raise ValueError("rec['panics'][1]['location_file'] is not exact")
    if type(rec['panics'][1]['location_file_len']) is not int or rec['panics'][1]['location_file_len'] != 91:
        raise ValueError("rec['panics'][1]['location_file_len'] is not exact")
    if rec['panics'][1]['location_file_va'] != '0x4344f8':
        raise ValueError("rec['panics'][1]['location_file_va'] is not exact")
    if rec['panics'][1]['location_struct'] != '0x649a528':
        raise ValueError("rec['panics'][1]['location_struct'] is not exact")
    if rec['panics'][1]['message'] != 'assertion failed: self.height > 0':
        raise ValueError("rec['panics'][1]['message'] is not exact")
    if type(rec['panics'][1]['message_len']) is not int or rec['panics'][1]['message_len'] != 33:
        raise ValueError("rec['panics'][1]['message_len'] is not exact")
    if rec['panics'][1]['message_va'] != '0x913418':
        raise ValueError("rec['panics'][1]['message_va'] is not exact")
    if type(rec['panics'][1]['raised_from']) is not list or len(rec['panics'][1]['raised_from']) != 1:
        raise ValueError("rec['panics'][1]['raised_from'] is not exact")
    if rec['panics'][1]['raised_from'][0] != 'completion tree-path node-count == 0 branch':
        raise ValueError("rec['panics'][1]['raised_from'][0] is not exact")
    _exact_keys(rec['panics'][2], ['call_got_slot', 'call_site', 'call_target', 'col', 'line', 'location_file', 'location_file_len', 'location_file_va', 'location_struct', 'message', 'raised_from'], "rec['panics'][2]")
    if rec['panics'][2]['call_got_slot'] != '0x64df830':
        raise ValueError("rec['panics'][2]['call_got_slot'] is not exact")
    if rec['panics'][2]['call_site'] != '0x4da881c':
        raise ValueError("rec['panics'][2]['call_site'] is not exact")
    if rec['panics'][2]['call_target'] != '0x1680c10':
        raise ValueError("rec['panics'][2]['call_target'] is not exact")
    if type(rec['panics'][2]['col']) is not int or rec['panics'][2]['col'] != 42:
        raise ValueError("rec['panics'][2]['col'] is not exact")
    if type(rec['panics'][2]['line']) is not int or rec['panics'][2]['line'] != 614:
        raise ValueError("rec['panics'][2]['line'] is not exact")
    if rec['panics'][2]['location_file'] != '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map/entry.rs':
        raise ValueError("rec['panics'][2]['location_file'] is not exact")
    if type(rec['panics'][2]['location_file_len']) is not int or rec['panics'][2]['location_file_len'] != 96:
        raise ValueError("rec['panics'][2]['location_file_len'] is not exact")
    if rec['panics'][2]['location_file_va'] != '0x430444':
        raise ValueError("rec['panics'][2]['location_file_va'] is not exact")
    if rec['panics'][2]['location_struct'] != '0x64a36d0':
        raise ValueError("rec['panics'][2]['location_struct'] is not exact")
    if rec['panics'][2]['message'] != 'location-only panic call (no message argument)':
        raise ValueError("rec['panics'][2]['message'] is not exact")
    if type(rec['panics'][2]['raised_from']) is not list or len(rec['panics'][2]['raised_from']) != 1:
        raise ValueError("rec['panics'][2]['raised_from'] is not exact")
    if rec['panics'][2]['raised_from'][0] != 'completion tree-path head pointer == 0':
        raise ValueError("rec['panics'][2]['raised_from'][0] is not exact")
    _exact_keys(rec['table_struct_32'], ['field_roles', 'fields'], "rec['table_struct_32']")
    if rec['table_struct_32']['field_roles'] != 'inferred from lookup wrap arithmetic and flag-helper threshold/reset checks':
        raise ValueError("rec['table_struct_32']['field_roles'] is not exact")
    if type(rec['table_struct_32']['fields']) is not list or len(rec['table_struct_32']['fields']) != 4:
        raise ValueError("rec['table_struct_32']['fields'] is not exact")
    if rec['table_struct_32']['fields'][0] != '[0] capacity':
        raise ValueError("rec['table_struct_32']['fields'][0] is not exact")
    if rec['table_struct_32']['fields'][1] != '[0x8] buffer pointer':
        raise ValueError("rec['table_struct_32']['fields'][1] is not exact")
    if rec['table_struct_32']['fields'][2] != '[0x10] head/start':
        raise ValueError("rec['table_struct_32']['fields'][2] is not exact")
    if rec['table_struct_32']['fields'][3] != '[0x18] length':
        raise ValueError("rec['table_struct_32']['fields'][3] is not exact")
    if rec['task'] != 'RE-001-node115-lu-flag-completion':
        raise ValueError("rec['task'] is not exact")
    return rec



# R_X86_64 relocation type names (the readelf spellings).
RELOC_TYPES = {
    0: "R_X86_64_NONE", 1: "R_X86_64_64", 2: "R_X86_64_PC32",
    4: "R_X86_64_PLT32", 5: "R_X86_64_COPY", 6: "R_X86_64_GLOB_DAT",
    7: "R_X86_64_JUMP_SLOT", 8: "R_X86_64_RELATIVE",
    9: "R_X86_64_GOTPCREL", 10: "R_X86_64_32", 11: "R_X86_64_32S",
    24: "R_X86_64_PC64",
    37: "R_X86_64_IRELATIVE", 41: "R_X86_64_GOTPCRELX",
    42: "R_X86_64_REX_GOTPCRELX",
}


def parse_relocations(binary):
    """Return {offset: (type, addend_or_symbol)} from
    .rela.dyn/.dynsym, read exactly in-process. The old
    reader regex-parsed `readelf -r` text, silently dropping
    unmatched lines, letting a duplicate offset overwrite an
    earlier entry, and recording the symbol column unchecked.
    An exact bytes image may be passed instead of a path."""
    if type(binary) is bytes or type(binary) is bytearray:
        data = _data(binary, "ELF image")
    else:
        data = _read_file(binary, "binary")
    sections = _sections(data)
    for needed in (".dynsym", ".dynstr"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    _saddr, sym_off, sym_size, sym_entsize = sections[".dynsym"]
    _taddr, str_off, str_size, _tentsize = sections[".dynstr"]
    if sym_entsize != 24 or sym_size % sym_entsize:
        raise ValueError(".dynsym entry identity is not exact")
    nsyms = sym_size // sym_entsize
    relocs = {}
    for offset, info, addend in _rela_entries(data):
        if offset in relocs:
            raise ValueError("duplicate relocation offset: %#x" % offset)
        rtype = info & 0xFFFFFFFF
        sym = info >> 32
        name = ""
        if sym:
            if sym >= nsyms:
                raise ValueError("relocation symbol index escapes "
                                 ".dynsym: %d" % sym)
            st_name = struct.unpack_from(
                "<I", data, sym_off + sym * sym_entsize)[0]
            if st_name >= str_size:
                raise ValueError("symbol name escapes .dynstr")
            end = data.find(b"\x00", str_off + st_name,
                            str_off + str_size)
            if end < 0:
                raise ValueError("symbol name is not NUL-terminated")
            try:
                name = data[str_off + st_name:end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("symbol name is not ASCII") from exc
            _text(name, "symbol name")
        relocs[offset] = (RELOC_TYPES.get(rtype, "R_X86_64_%d" % rtype),
                          format(addend % (1 << 64), "x"), name)
    return relocs


def scan_e8(data, target):
    """Whole-.text E8 caller census for one target, with the
    image/target identities exact and the original bound
    preserved: the original scanned range(TEXT_SIZE - 5), so
    a candidate in the last five bytes is not scanned,
    exactly as before (and never a struct.error or a wrapped
    slice on a truncated image)."""
    data = _data(data, "census image")
    _va(target, "census target")
    if len(data) < TEXT_OFF + TEXT_SIZE:
        raise ValueError("census image is truncated")
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    hits = []
    pos = text.find(b"\xe8")
    while pos >= 0:
        if pos < TEXT_SIZE - 5:
            rel = struct.unpack("<i", text[pos + 1:pos + 5])[0]
            if TEXT_VA + pos + 5 + rel == target:
                hits.append(TEXT_VA + pos)
        pos = text.find(b"\xe8", pos + 1)
    return hits



def verify(binary_path=BINARY, packet_dir=PACKET):
    failures = []
    checks = {}
    try:
        _validate_tables()
        packet = _packet_dir(packet_dir)
        if type(binary_path) is bytes or type(binary_path) is bytearray:
            data = _data(binary_path, "ELF image")
        else:
            data = _read_file(binary_path, "binary")
        records = _validate_records(_read_records(
            _read_file(packet / "records.json", "records.json")))
        flag = records["flag_helper"]
        comp = records["completion_helper"]

        # ELF identity: .text/.rela.dyn slices and the .rodata
        # mapping the panic-string offsets assume, checked
        # against the section table instead of hard-coded.
        sections = _sections(data)
        text_addr, text_off, text_size, _e = sections[".text"]
        _require((text_addr, text_off, text_size)
                 == (TEXT_VA, TEXT_OFF, TEXT_SIZE),
                 ".text section != census slice: %#x/%#x/%#x"
                 % (text_addr, text_off, text_size))
        _raddr, rela_off, rela_size, _re = sections[".rela.dyn"]
        _require((rela_off, rela_size) == (RELA_OFF, RELA_SIZE),
                 ".rela.dyn section != census slice: %#x/%#x"
                 % (rela_off, rela_size))
        _require(".rodata" in sections, "ELF image has no .rodata")
        ro_addr, ro_off, ro_size, _roe = sections[".rodata"]
        _require(ro_addr == ro_off,
                 ".rodata address/offset mapping is not exact")
        # Both claimed ranges are .eh_frame FDEs exactly.
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
        for row in HELPERS:
            _require((row[3], row[4]) in fdes,
                     "%s range is not an .eh_frame FDE" % row[0])

        # Binary identity.
        checks["binary_size"] = len(data)
        expect(len(data) == records["binary"]["size"],
               f"binary size {len(data)} != {records['binary']['size']}",
               failures)
        digest = sha256(data)
        checks["binary_sha256"] = digest
        expect(digest == records["binary"]["sha256"],
               "binary SHA-256 mismatch", failures)

        # FDE byte sets, SHAs, stored objdump exhibits.
        for (name, key, stem, start, end, body_end, nbytes,
             body_bytes, total, body_lines, tail_lines, full_sha,
             body_sha, callers) in HELPERS:
            rec = records[key]
            claimed = _hex_bytes(
                _read_file(packet / (stem + ".hex"), "hex exhibit"),
                stem + ".hex")
            body = text_bytes(data, start, body_end)
            full = text_bytes(data, start, end)
            expect(len(full) == rec["bytes"],
                   f"{name} FDE length {len(full)} != {rec['bytes']}",
                   failures)
            expect(len(body) == rec["body_bytes"],
                   f"{name} body length {len(body)} != "
                   f"{rec['body_bytes']}", failures)
            expect(sha256(full) == rec["full_sha256"],
                   f"{name} full-FDE SHA mismatch", failures)
            expect(sha256(body) == rec["body_sha256"],
                   f"{name} body SHA mismatch", failures)
            expect(claimed == full,
                   f"{name} packet hex != binary bytes", failures)
            expect(full[body_end - start] == 0xC3,
                   f"{name} ret byte != 0xc3", failures)
            lines = objdump_lines(start, end, packet)
            addr_lines = _address_lines(lines)
            _require(len(addr_lines) == total,
                     "%s instruction lines %d != %d"
                     % (name, len(addr_lines), total))
            # Body lines precede the ret; the 64-byte tail
            # starts at the ret itself, as recorded.
            _require(sum(1 for addr, _c in addr_lines
                         if addr < body_end) == body_lines
                     and sum(1 for addr, _c in addr_lines
                             if addr >= body_end) == tail_lines,
                     "%s body/tail instruction split is not exact"
                     % name)
            calls, jumps, rets = _parse_body(lines, claimed, start, end)
            _require(rets == [body_end],
                     "%s ret sites: %s" % (name, [hex(x) for x in rets]))
            _require(calls == sorted(
                [site for site, _t in DIRECT_CALLS[name]]
                + [site for site, _s in GOT_CALLS[name]]),
                "%s exhibited call sites are not exact" % name)
            for site, target in DIRECT_CALLS[name]:
                _require(rel32_call(site, data) == target,
                         "call %#x -> %#x is not exact" % (site, target))
            for site, slot in GOT_CALLS[name]:
                shown = text_bytes(data, site, site + 6)
                _require(shown[:2] == b"\xff\x15"
                         and site + 6 + struct.unpack(
                             "<i", shown[2:6])[0] == slot,
                         "GOT call %#x -> %#x is not exact" % (site, slot))
            _require(len(jumps) == JUMP_COUNTS[name]
                     and all(start <= target < end
                             for _site, target in jumps),
                     "%s exhibited jumps are not exact/internal" % name)
            checks[f"{name}_bytes"] = len(full)
            checks[f"{name}_instructions_body_plus_tail"] = (
                rec["body_instructions"] + rec["tail_instructions"])

        # Opcode spot checks: (VA, expected bytes).
        for va, want_hex in SPOTS:
            want = bytes.fromhex(want_hex)
            got = text_bytes(data, va, va + len(want))
            expect(got == want, f"spot check at 0x{va:x} mismatch",
                   failures)
        checks["spot_checks"] = len(SPOTS)

        # GOT relocations, read in-process exactly.
        relocs = parse_relocations(data)
        _require(len(relocs) == EXPECT_RELA,
                 ".rela.dyn entry count is not exact")
        checks["rela_entries"] = len(relocs)
        for slot, want in RELOC_ADDENDS:
            expect(relocs.get(slot, (None, None, None))[1] == want,
                   f"relocation slot 0x{slot:x} addend != 0x{want}",
                   failures)
        typ, _, sym = relocs.get(MEMMOVE_SLOT, (None, None, ""))
        expect(typ == "R_X86_64_GLOB_DAT" and "memmove" in sym,
               "memmove GOT slot 0x64df568 mismatch", failures)
        checks["relocations_checked"] = 5

        # Panic strings (.rodata file offset == VA, checked).
        for va, want in PANIC_STRINGS:
            _require(ro_addr <= va and va + len(want) <= ro_addr + ro_size,
                     "panic string %#x is outside .rodata" % va)
            expect(data[va:va + len(want)] == want,
                   "panic message at %#x mismatch" % va, failures)

        # Caller census re-derived by byte scan.
        flag_callers = scan_e8(data, HELPERS[0][3])
        comp_callers = scan_e8(data, HELPERS[1][3])
        expect(sorted(hex(x) for x in flag_callers) ==
               sorted(flag["direct_e8_callers"]),
               f"flag E8 census {flag_callers} != records", failures)
        expect(sorted(hex(x) for x in comp_callers) ==
               sorted(comp["direct_e8_callers"]),
               f"completion E8 census {comp_callers} != records",
               failures)
        for site in flag_callers:
            _require(rel32_call(site, data) == HELPERS[0][3],
                     "flag census E8 rel32 %#x is not exact" % site)
        for site in comp_callers:
            _require(rel32_call(site, data) == HELPERS[1][3],
                   "completion census E8 rel32 %#x is not exact" % site)
        expect(not any(v[1] in ("4dccf20", "4da86a0")
                       for v in relocs.values()),
               "unexpected GOT addend for a claimed FDE", failures)
        checks["flag_e8_callers"] = len(flag_callers)
        checks["completion_e8_callers"] = len(comp_callers)

        # Records agreement for counts.
        expect(flag["total_instructions"] ==
               flag["body_instructions"] + flag["tail_instructions"],
               "flag instruction split mismatch", failures)
        expect(comp["total_instructions"] ==
               comp["body_instructions"] + comp["tail_instructions"],
               "completion instruction split mismatch", failures)
    except ValueError as exc:
        # An identity refusal is a failed verification, exactly
        # as a tampered packet was recorded before.
        failures.append(str(exc))

    return {"ok": not failures, "failures": failures, "checks": checks}


def main():
    result = verify()
    if result["ok"]:
        try:
            result["checks"]["manifest_entries"] = check_manifest()
        except ValueError as exc:
            result["ok"] = False
            result["failures"].append(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
