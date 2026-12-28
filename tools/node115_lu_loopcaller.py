#!/usr/bin/env python3
"""Static verifier for the node #115 lu loop-caller packet
(RE-001-node115-lu-loopcaller).

Byte reads only; never executes the node binary. Checks:
binary SHA-256/size, exhibit bytes, objdump regeneration,
strict counts, FDE bounds (0x63b81b0..0x63b8517, 871 bytes,
entry push sequence -- notably NOT endbr64), single ret,
key bytes, call rel32s, every direct branch target in the
FDE inside the FDE, census 5 E8 / 0 E9 / 0 LEA / 0 GOT
(60,723 .rela.dyn entries), neighbouring claimed ranges
disjoint, MANIFEST.sha256 (18 entries).
Exit 0 only when every check passes.

Every entry point reads through one validated identity
reader (below): the ELF section table, .eh_frame,
.rela.dyn, the objdump/hex exhibits, records.json and the
MANIFEST are parsed exactly in-process instead of by loose
regexes and unchecked slices (the old verifier joined the
hex exhibits on whitespace so upper-case/spaced/re-wrapped
spellings aliased the recorded bytes -- the recorded
spelling here is lowercase unspaced hex wrapped at 32
characters (16 bytes) per line, preserved exactly --
strict-counted objdump by regex over lines whose
addresses, byte columns and operands were never checked
against the binary or tiled against the exhibit range,
counted rets and branch targets by regex over the whole
FDE, rescanned .text at hard-coded offsets/sizes with no
section check, read the GOT census at a hard-coded
.rela.dyn offset/count, never read records.json at all,
checked the MANIFEST by splitting lines unchecked so
paths could escape the packet, and opened every file by
path following symlinks), the va - 0x1000 mapping is
checked against .text instead of assumed, and symlinked
exhibit/binary/records/manifest paths are refused.
fail(msg) keeps its exact merged shape (exact str message,
prints FAIL and exits 1) and is self-contained; off(va)
keeps its exact-int / va-below-0x1000 gates (it was nested
in main(); it is the same reader at top level now, with
va_off / text_off / va_to_off aliases); read_node() reads
the binary without following symlinks; objdump_lines(lo,
hi) returns the claimed exhibit/FDE address lines as a
list, refusing coerced, reversed or unclaimed ranges;
mnemonic(line) and jump_target(line) keep exact-line
shapes (headers/continuations return None);
rel32_call(site) and rel32_jump(site, width) take an
optional exact image, widths 2 (eb/7x rel8), 5 (e9 rel32)
and 6 (0f 8x rel32), any other width returns None, and an
escaping site is refused instead of a bare
IndexError/struct.error; records.json is validated exactly
(float/null/bool spellings refused; this packet records
no such fact), a str PACKET assignment is accepted exactly
as before, and main() takes no argv, exits via
SystemExit(1) on failure and returns on success, exactly
as the original. Census semantics are the original's: one
whole-.text scan (file offset 0x1418300, size 0x4fd7700,
VA base 0x1419300, now required to match the ELF .text
section exactly) over range(len(text) - 7) for E8/E9
opcode bytes and rip-relative LEA sites (original
0x48..0x4f REX prefixes, 0x8d, modrm mask 0xc7 == 0x05),
so a candidate in the last seven bytes is not scanned,
exactly as before, and the GOT census counts every
.rela.dyn addend naming the FDE start, any relocation
type, at the section-table offset/size (required to match
0x6be8/0x163cc8, 60,723 entries). The six exhibits (475
bytes, 114 strict) lie inside the 871-byte FDE, pairwise
disjoint; the exhibited calls/jumps/ret are read from
tiled exhibit rows, the whole-FDE objdump check counts
every call mnemonic (17 direct E8 sites plus the virtual
call), the single ret and requires every jump target
internal, now with every line parsed exactly against the
binary bytes, the eleven recorded direct calls are
rel32-verified exactly as the original checked them, and
neighbour disjointness still checks the thirteen recorded
neighbouring claimed ranges against the FDE.

Usage: python3 tools/node115_lu_loopcaller.py
(exit 0 = all pass)
"""

import glob
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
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



REPO = Path(os.path.abspath(__file__)).parents[1]
ROOT = REPO
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
BINARY = BIN
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-loopcaller"
HERE = os.path.dirname(os.path.abspath(__file__))

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SHA = SHA
TARGET_SHA = SHA
SIZE = 105896032
EXPECT_SIZE = SIZE
TARGET_SIZE = SIZE
NODE = str(BIN)
FDE_LO, FDE_HI = 0x63B81B0, 0x63B8517
FDE_START, FDE_END = FDE_LO, FDE_HI
BODY_START, BODY_END = FDE_LO, FDE_HI
TARGET = 0x63B81B0
RET_SITES = [0x63B84D4]
CALLS = [(0x63B825A, 0x63B5840), (0x63B827F, 0x63D9340), (0x63B8296, 0x63D8E70), (0x63B82BE, 0x63BA680), (0x63B8330, 0x63AE2B0), (0x63B83AC, 0x63D9070), (0x63B8467, 0x63B59E0), (0x63B8480, 0x63B7900), (0x63B8488, 0x63D94A0), (0x63B84F3, 0x63BF680), (0x63B850B, 0x63B76B0)]
BODY_CALLS = (0x63B8205, 0x63B825A, 0x63B827F, 0x63B8296, 0x63B82BE, 0x63B8330, 0x63B8383, 0x63B83AC, 0x63B844A, 0x63B8455, 0x63B8467, 0x63B8480, 0x63B8488, 0x63B84AE, 0x63B84E5, 0x63B84F3, 0x63B850B, 0x63B8512)
INTERNAL_CALLS = BODY_CALLS
CALL_TARGETS = dict(CALLS)
CALLERS = (0x63B8BAF, 0x63B8C59, 0x63B8E1A, 0x63B8E95, 0x63B8F4D)
EXPECTED_E8 = ['0x63b8baf', '0x63b8c59', '0x63b8e1a', '0x63b8e95', '0x63b8f4d']
TEXT_VA, TEXT_OFF, TEXT_SZ = 0x1419300, 0x1418300, 0x4FD7700
TEXT_SIZE = TEXT_SZ
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
EXCERPTS = [('lc_entry', 0x63B81B0, 0x63B8212, 24), ('lc_loop', 0x63B8250, 0x63B8290, 15), ('lc_take', 0x63B8290, 0x63B82C3, 12), ('lc_build', 0x63B82C3, 0x63B8335, 24), ('lc_splice', 0x63B83B1, 0x63B840A, 22), ('lc_ret', 0x63B849A, 0x63B84D5, 17)]
EXHIBITS = {name: (start, stop, stop - start, strict)
            for name, start, stop, strict in EXCERPTS}
KEY_BYTES = [(0x63B81B0, '41574156'), (0x63B82B4, '49897608'), (0x63B8320, '4d897718'), (0x63B83CD, '4883c501'), (0x63B83D5, '4c897830'), (0x63B83F8, '48396c24'), (0x63B8471, '41c6450001'), (0x63B849F, '418801'), (0x63B84C7, '4889e8')]
PADDING = [(0x63B8517, 9)]
JUMP_SITES = [(0x63B820C, 6, 0x63B84F0), (0x63B8273, 6, 0x63B846C), (0x63B828A, 6, 0x63B84D8), (0x63B82A0, 2, 0x63B82B8), (0x63B83C7, 2, 0x63B8410), (0x63B83FD, 6, 0x63B8250), (0x63B8408, 2, 0x63B8476), (0x63B84C1, 2, 0x63B8512)]
EXHIBIT_CALLS = {0x63B8205: 0x63F17B0, 0x63B825A: 0x63B5840, 0x63B827F: 0x63D9340, 0x63B8296: 0x63D8E70, 0x63B82BE: 0x63BA680, 0x63B8330: 0x63AE2B0, 0x63B84AE: 0x63F0B70}
EXHIBIT_RETS = tuple(RET_SITES)
EXHIBIT_JUMPS = {0x63B820C: 0x63B84F0, 0x63B8273: 0x63B846C, 0x63B828A: 0x63B84D8, 0x63B82A0: 0x63B82B8, 0x63B83C7: 0x63B8410, 0x63B83FD: 0x63B8250, 0x63B8408: 0x63B8476, 0x63B84C1: 0x63B8512}
NEIGHBOURS = {'single-shot caller (#232)': (0x63B8820, 0x63B8D85), 'driver FDE (cited)': (0x63B8D90, 0x63B8FD1), 'tiny wrapper (adjacent)': (0x63B8160, 0x63B81AB), 'next function': (0x63B8520, 0x63B8530), 'class-search (#230)': (0x63D9340, 0x63D945B), 'class-merge (#231)': (0x63B9690, 0x63B99C8), 'finder (#226)': (0x63B0980, 0x63B15E9), 'slot-head (#225)': (0x63ABD00, 0x63AC0CC), 'release (#224)': (0x63B0780, 0x63B0980), 'size rep (#227)': (0x63E8C80, 0x63E8D87), 'table-fill (#228)': (0x63E8D90, 0x63E9152), 'descbuild thunk (#229)': (0x63DA080, 0x63DA089), 'descbuild body (#229)': (0x63D9BA0, 0x63D9ED3)}
MANIFEST_NAMES = ['README.md', 'EVIDENCE.md', 'records.json', 'lc_entry.hex', 'lc_entry.objdump.txt', 'lc_loop.hex', 'lc_loop.objdump.txt', 'lc_take.hex', 'lc_take.objdump.txt', 'lc_build.hex', 'lc_build.objdump.txt', 'lc_splice.hex', 'lc_splice.objdump.txt', 'lc_ret.hex', 'lc_ret.objdump.txt', '../../../tools/node115_lu_loopcaller.py', '../../../tests/test_node115_lu_loopcaller.py', '../../../tests/test_node115_lu_loopcaller_identity.py']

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
# and the eighteen recorded MANIFEST entries.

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
        # an exhibit strict count, 475.0 is not an exhibit byte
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
    _path(REPO, "repo path"); _path(BIN, "binary path"); _path(PACKET, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECT_SHA) or SHA != EXPECT_SHA:
        raise ValueError("expected binary digest is not exact")
    _int(EXPECT_SIZE, "expected binary size", 1, _U64)
    if SIZE != EXPECT_SIZE:
        raise ValueError("expected binary size is not exact")
    if (FDE_START, FDE_END) != (0x63B81B0, 0x63B8517):
        raise ValueError("FDE bounds are not exact")
    if (FDE_LO, FDE_HI, BODY_START, BODY_END, TARGET) != \
            (FDE_START, FDE_END, FDE_START, FDE_END, FDE_START):
        raise ValueError("FDE alias table is not exact")
    _range_pair(FDE_START, FDE_END, "FDE range")
    if FDE_END - FDE_START != 871:
        raise ValueError("FDE size is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300, 0x4FD7700) \
            or TEXT_SZ != TEXT_SIZE:
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8, 60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if RET_SITES != [0x63B84D4]:
        raise ValueError("RET_SITES table is not exact")
    for site in RET_SITES:
        _va(site, "ret site")
        if not FDE_START <= site < FDE_END:
            raise ValueError("ret site is outside the FDE")
    if CALLS != [(0x63B825A, 0x63B5840), (0x63B827F, 0x63D9340), (0x63B8296, 0x63D8E70), (0x63B82BE, 0x63BA680), (0x63B8330, 0x63AE2B0), (0x63B83AC, 0x63D9070), (0x63B8467, 0x63B59E0), (0x63B8480, 0x63B7900), (0x63B8488, 0x63D94A0), (0x63B84F3, 0x63BF680), (0x63B850B, 0x63B76B0)]:
        raise ValueError("internal call table is not exact")
    if BODY_CALLS != (0x63B8205, 0x63B825A, 0x63B827F, 0x63B8296, 0x63B82BE, 0x63B8330, 0x63B8383, 0x63B83AC, 0x63B844A, 0x63B8455, 0x63B8467, 0x63B8480, 0x63B8488, 0x63B84AE, 0x63B84E5, 0x63B84F3, 0x63B850B, 0x63B8512) \
            or INTERNAL_CALLS != BODY_CALLS \
            or CALL_TARGETS != dict(CALLS) \
            or EXPECTED_E8 != ['0x63b8baf', '0x63b8c59', '0x63b8e1a', '0x63b8e95', '0x63b8f4d']:
        raise ValueError("internal call table is not exact")
    for site, target in CALLS:
        _va(site, "internal call site"); _va(target, "call target")
        if not FDE_START <= site < FDE_END:
            raise ValueError("internal call site is outside the FDE")
    if CALLERS != (0x63B8BAF, 0x63B8C59, 0x63B8E1A, 0x63B8E95, 0x63B8F4D):
        raise ValueError("census site table is not exact")
    for site in CALLERS:
        _va(site, "census site")
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 6 or any(
            type(row) is not tuple or len(row) != 4 for row in EXCERPTS)):
        raise ValueError("EXCERPTS table is not exact")
    names = []
    for name, start, stop, strict in EXCERPTS:
        _label(name, "excerpt name")
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name) or name in names:
            raise ValueError("EXCERPTS table is not exact")
        names.append(name); _range_pair(start, stop, "excerpt range")
        _int(strict, "excerpt strict count", 1, stop - start)
        if not FDE_START <= start and stop <= FDE_END:
            raise ValueError("exhibit is outside the FDE")
    if names != ['lc_entry', 'lc_loop', 'lc_take', 'lc_build', 'lc_splice', 'lc_ret']:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop - start for _n, start, stop, _s in EXCERPTS) != 475:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n, _a, _b, strict in EXCERPTS) != 114:
        raise ValueError("EXCERPTS strict total is not exact")
    spans = sorted((start, stop) for _n, start, stop, _s in EXCERPTS)
    for (a0, a1), (b0, _b1) in zip(spans, spans[1:]):
        if a1 > b0:
            raise ValueError("exhibits overlap")
    if EXHIBITS != {name: (start, stop, stop - start, strict)
                    for name, start, stop, strict in EXCERPTS}:
        raise ValueError("EXHIBITS table is not exact")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 9 or any(
            type(row) is not tuple or len(row) != 2 for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx in KEY_BYTES:
        _va(va, "key byte address")
        if type(hx) is not str or not hx or len(hx) % 2 \
                or not re.fullmatch(r"[0-9a-f]+", hx):
            raise ValueError("KEY_BYTES table is not exact")
        if not FDE_START <= va and va + len(hx) // 2 <= FDE_END:
            raise ValueError("key byte site is outside the FDE")
    if KEY_BYTES != [(0x63B81B0, '41574156'), (0x63B82B4, '49897608'), (0x63B8320, '4d897718'), (0x63B83CD, '4883c501'), (0x63B83D5, '4c897830'), (0x63B83F8, '48396c24'), (0x63B8471, '41c6450001'), (0x63B849F, '418801'), (0x63B84C7, '4889e8')]:
        raise ValueError("KEY_BYTES table is not exact")
    if PADDING != [(0x63B8517, 9)]:
        raise ValueError("PADDING table is not exact")
    for va, n in PADDING:
        _va(va, "padding address"); _int(n, "padding length", 1, 64)
        if va != FDE_END:
            raise ValueError("padding does not follow the FDE")
    if JUMP_SITES != [(0x63B820C, 6, 0x63B84F0), (0x63B8273, 6, 0x63B846C), (0x63B828A, 6, 0x63B84D8), (0x63B82A0, 2, 0x63B82B8), (0x63B83C7, 2, 0x63B8410), (0x63B83FD, 6, 0x63B8250), (0x63B8408, 2, 0x63B8476), (0x63B84C1, 2, 0x63B8512)]:
        raise ValueError("JUMP_SITES table is not exact")
    for site, width, target in JUMP_SITES:
        _va(site, "jump site"); _va(target, "jump target")
        if width not in (2, 5, 6) or not FDE_START <= site < FDE_END \
                or not FDE_START <= target < FDE_END:
            raise ValueError("JUMP_SITES table is not exact")
    if (EXHIBIT_CALLS != {0x63B8205: 0x63F17B0, 0x63B825A: 0x63B5840, 0x63B827F: 0x63D9340, 0x63B8296: 0x63D8E70, 0x63B82BE: 0x63BA680, 0x63B8330: 0x63AE2B0, 0x63B84AE: 0x63F0B70}
            or EXHIBIT_RETS != tuple(RET_SITES)
            or EXHIBIT_JUMPS != {0x63B820C: 0x63B84F0, 0x63B8273: 0x63B846C, 0x63B828A: 0x63B84D8, 0x63B82A0: 0x63B82B8, 0x63B83C7: 0x63B8410, 0x63B83FD: 0x63B8250, 0x63B8408: 0x63B8476, 0x63B84C1: 0x63B8512}):
        raise ValueError("exhibit call/ret/jump table is not exact")
    if NEIGHBOURS != {'single-shot caller (#232)': (0x63B8820, 0x63B8D85), 'driver FDE (cited)': (0x63B8D90, 0x63B8FD1), 'tiny wrapper (adjacent)': (0x63B8160, 0x63B81AB), 'next function': (0x63B8520, 0x63B8530), 'class-search (#230)': (0x63D9340, 0x63D945B), 'class-merge (#231)': (0x63B9690, 0x63B99C8), 'finder (#226)': (0x63B0980, 0x63B15E9), 'slot-head (#225)': (0x63ABD00, 0x63AC0CC), 'release (#224)': (0x63B0780, 0x63B0980), 'size rep (#227)': (0x63E8C80, 0x63E8D87), 'table-fill (#228)': (0x63E8D90, 0x63E9152), 'descbuild thunk (#229)': (0x63DA080, 0x63DA089), 'descbuild body (#229)': (0x63D9BA0, 0x63D9ED3)}:
        raise ValueError("NEIGHBOURS table is not exact")
    for label, (s, e) in NEIGHBOURS.items():
        _label(label, "neighbour label")
        _range_pair(s, e, "neighbour range")
        if not (e <= FDE_START or s >= FDE_END):
            raise ValueError("neighbour overlaps the FDE")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 18
            or len(set(MANIFEST_NAMES)) != 18 or any(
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



def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    print("FAIL:", msg)
    sys.exit(1)


def read_node():
    return _read_file(BIN, "binary")


def off(va):
    # va below 0x1000 gave a negative offset (tail slice) and
    # bool va aliased 1: wrong bytes, no error.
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


def rel32_jump(site, width, raw=None):
    """Direct jump target at one exact site/width, or None
    when the opcode bytes do not match the width (or the
    width is not 2/5/6): width 2 checks an eb/7x rel8 lead,
    width 5 the e9 rel32, width 6 a 0f 8x rel32. An exact
    image may be passed instead of reading the binary; a
    bool/float width or a site escaping the image is refused
    instead of aliasing or dying with a bare struct.error."""
    _va(site, "jump site")
    if type(width) is not int:
        raise TypeError("rel32_jump requires exact int width")
    if width not in (2, 5, 6):
        return None
    raw = _image(raw)
    o = off(site)
    if o + width > len(raw):
        raise ValueError("jump site escapes the image: %#x" % site)
    b = raw[o:o + width]
    if width == 2:
        if b[0] != 0xEB and not 0x70 <= b[0] <= 0x7F:
            return None
        return site + 2 + struct.unpack("<b", b[1:2])[0]
    if width == 6:
        if b[0] != 0x0F or not 0x80 <= b[1] <= 0x8F:
            return None
        return site + 6 + struct.unpack("<i", b[2:6])[0]
    if b[0] != 0xE9:
        return None
    return site + 5 + struct.unpack("<i", b[1:5])[0]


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
    """Exact hex exhibit: lowercase unspaced hex wrapped at
    32 characters (16 bytes) per line, last line the
    remainder, one trailing newline, no extra token, exactly
    as recorded. The old reader joined whitespace and
    bytes.fromhex accepted upper case, spaced hex and any
    re-wrapping, so re-spelled exhibits aliased the
    recorded bytes."""
    text = _decode_text(raw, what)
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("%s is not exact wrapped hex" % what)
    lines = text[:-1].split("\n")
    if not lines or any(not re.fullmatch(r"[0-9a-f]+", line)
                        or len(line) % 2 for line in lines):
        raise ValueError("%s is not exact wrapped hex" % what)
    if any(len(line) != 32 for line in lines[:-1]) \
            or not 2 <= len(lines[-1]) <= 32:
        raise ValueError("%s is not exact wrapped hex" % what)
    return bytes.fromhex("".join(lines))



def _packet():
    """Packet directory as a Path: a str assignment (the
    original tamper test copies the packet and rebinds PACKET
    to a str) is accepted exactly, anything else refused."""
    _path(PACKET, "packet path")
    return Path(PACKET)


def _excerpt(name):
    _label(name, "excerpt name")
    for row in EXCERPTS:
        if row[0] == name:
            return row
    raise ValueError("unknown excerpt: %r" % (name,))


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


def _objdump_range(lo, hi):
    """Address lines of objdump over one range, exactly the
    original filter (address-tab lines only, header dropped
    because it embeds the invoked path), with the subprocess
    failure refused instead of a bare CalledProcessError and
    the binary path read without following symlinks."""
    binary = _path(BIN, "binary path")
    _read_file(BIN, "binary")
    try:
        result = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % hex(lo),
             "--stop-address=%s" % hex(hi), binary],
            capture_output=True, text=True)
    except OSError as exc:
        raise ValueError("objdump failed on %#x..%#x: %s" % (lo, hi, exc))
    if result.returncode != 0:
        raise ValueError("objdump failed on %#x..%#x" % (lo, hi))
    return [l for l in result.stdout.splitlines()
            if re.match(r"^\s*[0-9a-f]+:\t", l)]


def objdump_lines(lo, hi):
    # Original shape: the address lines of one range, as a
    # list. Only the claimed exhibit/FDE ranges have an
    # objdump identity; a coerced, reversed or unclaimed
    # range is refused. Exhibits return their stored lines,
    # validated tiling against the exhibit range and hex
    # bytes (the old reader regenerated them and compared
    # text, strict-counting by tab count with no tiling);
    # the FDE range is regenerated by objdump exactly as the
    # original and parsed exactly by its consumer against
    # the binary bytes.
    if type(lo) is not int or type(hi) is not int:
        raise TypeError("objdump_lines requires exact int lo/hi")
    _range_pair(lo, hi, "objdump range")
    for name, start, stop, _strict in EXCERPTS:
        if (start, stop) == (lo, hi):
            lines = _decode_text(
                _read_file(_packet() / (name + ".objdump.txt"),
                           "objdump exhibit"),
                "objdump exhibit").splitlines()
            claimed = _hex_bytes(
                _read_file(_packet() / (name + ".hex"), "hex exhibit"),
                name + ".hex")
            _exhibit_tuples(lines, start, stop, claimed)
            return lines
    if (lo, hi) == (FDE_START, FDE_END):
        return _objdump_range(lo, hi)
    raise ValueError("objdump range is not a claimed range: "
                     "%#x..%#x" % (lo, hi))


def strict_count(objdump_path):
    """Strict mnemonic lines in one exhibit: every line must
    be an exact instruction/continuation tiling its neighbours
    and the path is read without following symlinks: the old
    tab-count counter counted any line with >= 2 tabs and
    silently ignored the rest, with no tiling against the
    exhibit range or its hex bytes."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    lines = text.splitlines()
    if not lines:
        raise ValueError("objdump exhibit is empty")
    first = None
    for line in lines:
        first = parse_line(line)
        if first is not None:
            break
        if not _is_header(line):
            break
    if first is None:
        raise ValueError("objdump exhibit has no instruction")
    tuples = _strict_tuples(lines)
    return len(tuples)


def check_binary():
    _validate_tables()
    data = _read_file(BIN, "binary")
    _sections(data)
    sha = hashlib.sha256(data).hexdigest()
    _require(sha == EXPECT_SHA,
             "binary sha %s != %s" % (sha, EXPECT_SHA))
    _require(len(data) == EXPECT_SIZE,
             "binary size %d != %d" % (len(data), EXPECT_SIZE))
    print("binary sha ok (%d bytes)" % EXPECT_SIZE)
    return data


def check_excerpts(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    total_bytes = 0
    total_strict = 0
    for name, start, stop, strict in EXCERPTS:
        raw = _read_va_from(data, start, stop - start)
        claimed = _hex_bytes(
            _read_file(_packet() / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(raw == claimed,
                 "%s: binary bytes != %s.hex" % (name, name))
        lines = objdump_lines(start, stop)
        stored = _decode_text(
            _read_file(_packet() / (name + ".objdump.txt"),
                       "objdump exhibit"),
            "objdump exhibit")
        _require(lines == stored.splitlines(),
                 "%s: objdump lines != %s.objdump.txt" % (name, name))
        regen = "\n".join(_objdump_range(start, stop)) + "\n"
        _require(stored == regen,
                 "%s: objdump regeneration mismatch" % name)
        got_strict = len(_exhibit_tuples(lines, start, stop, claimed))
        _require(got_strict == strict,
                 "%s: strict %d != %d" % (name, got_strict, strict))
        _require(strict_count(_packet() / (name + ".objdump.txt"))
                 == strict, "%s: strict_count mismatch" % name)
        _require(FDE_START <= start and stop <= FDE_END,
                 "%s: exhibit outside the FDE" % name)
        total_bytes += stop - start
        total_strict += strict
    _require((total_bytes, total_strict) == (475, 114),
             "exhibit totals are not exact")
    spans = sorted((start, stop, name)
                   for name, start, stop, _s in EXCERPTS)
    for (lo1, hi1, n1), (lo2, _hi2, n2) in zip(spans, spans[1:]):
        _require(hi1 <= lo2,
                 "exhibits overlap %s/%s" % (n1, n2))
    print("exhibits ok: %d excerpts, %d bytes, %d strict"
          % (len(EXCERPTS), total_bytes, total_strict))
    return total_bytes, total_strict


def check_key_bytes(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    for va, hx in KEY_BYTES:
        want = bytes.fromhex(hx)
        got = _read_va_from(data, va, len(want))
        _require(got == want,
                 "key bytes at %#x: %s != %s" % (va, got.hex(), hx))
    for va, n in PADDING:
        got = _read_va_from(data, va, n)
        _require(got == b"\xcc" * n,
                 "padding at %#x is not int3: %s" % (va, got.hex()))
    # Next function starts with endbr64, as the original.
    _require(_read_va_from(data, 0x63B8520, 4)
             == bytes.fromhex("f30f1efa"),
             "next function does not start with endbr64")
    for site, target in CALLS:
        _require(rel32_call(site, data) == target,
                 "call %#x -> %#x is not exact" % (site, target))
    for site, width, target in JUMP_SITES:
        _require(rel32_jump(site, width, data) == target,
                 "jump %#x width %d -> %#x is not exact"
                 % (site, width, target))
    for site in RET_SITES:
        _require(_read_va_from(data, site, 1) == b"\xc3",
                 "ret site %#x is not exact" % site)
    print("key bytes ok: push entry (not endbr64), stamp/embed/"
          "splice stores, counter increment, count comparison, "
          "flag/completion byte sets, return load, int3 padding "
          "after the FDE, next-function endbr64, "
          "11 recorded calls, 8 exhibited jumps, 1 ret")


def scan_targets(text, text_addr, op, target):
    """Whole-.text rel32 census for one target, with the
    image/opcode/target identities exact and the original
    single-loop bound preserved: the original scanned
    range(t_off, t_off + t_size - 7), i.e. pos + 7 <
    len(text), for E8/E9 and LEA alike, so a candidate in
    the last seven bytes is not scanned, exactly as before
    (and never a struct.error or a wrapped slice)."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    if type(op) is not int or (op != 0xE8 and op != 0xE9):
        raise ValueError("census opcode must be exact 0xe8/0xe9: %r"
                         % (op,))
    hits = []
    pos = text.find(bytes([op]))
    while pos >= 0:
        if pos + 7 < len(text):
            rel = struct.unpack("<i", text[pos + 1:pos + 5])[0]
            if text_addr + pos + 5 + rel == target:
                hits.append(text_addr + pos)
        pos = text.find(bytes([op]), pos + 1)
    return hits


def rel_targets(text, target):
    """(E8 sites, E9 sites) naming target, the original
    census shape over the hard-coded .text slice."""
    return (scan_targets(text, TEXT_VA, 0xE8, target),
            scan_targets(text, TEXT_VA, 0xE9, target))


def lea_targets(text, target):
    """Rip-relative LEA sites naming target, the original
    census exactly: 0x48..0x4f REX prefixes, 0x8d, modrm
    masked 0xc7 == 0x05, range(len(text) - 7) bound
    (pos + 7 < len(text)), target = site + 7 + rel32."""
    text = _data(text, "census image")
    _va(target, "census target")
    hits = []
    for pos in range(len(text) - 7):
        if 0x48 <= text[pos] <= 0x4F and text[pos + 1] == 0x8D \
                and (text[pos + 2] & 0xC7) == 0x05:
            rel = struct.unpack("<i", text[pos + 3:pos + 7])[0]
            if TEXT_VA + pos + 7 + rel == target:
                hits.append(TEXT_VA + pos)
    return hits


def _parse_body(lines, claimed=None):
    """(call sites, jump (site, target) pairs, bare ret sites)
    from whole-FDE objdump lines, parsed exactly.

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
    if claimed is not None:
        claimed = _data(claimed, "FDE bytes")
        if len(claimed) != FDE_END - FDE_START:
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
            if not FDE_START <= addr < FDE_END or (
                    prev_addr is not None and addr <= prev_addr):
                raise ValueError("objdump (bad) line is not exact: %r"
                                 % (line,))
            shown = bytes.fromhex(bad.group(2).replace(" ", ""))
            if claimed is not None and claimed[
                    addr - FDE_START:
                    addr - FDE_START + len(shown)] != shown:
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
                    cont_addr - FDE_START:
                    cont_addr - FDE_START + len(cont_bytes)] != cont_bytes:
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
        if not FDE_START <= addr < FDE_END:
            raise ValueError("objdump instruction outside the FDE: %r"
                             % (line,))
        if prev_addr is not None and addr <= prev_addr:
            raise ValueError("objdump addresses do not increase: %r"
                             % (line,))
        shown = bytes.fromhex(byte_text.replace(" ", ""))
        if claimed is not None and claimed[
                addr - FDE_START:addr - FDE_START + len(shown)] != shown:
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


def check_body_objdump(data):
    """Every call mnemonic (17 direct E8 sites plus the
    virtual call), the single ret site and every jump
    target internal, from objdump of the whole FDE exactly
    as the original (immediates cannot fake a call), with
    every line parsed through the identity reader against
    the binary bytes. The eleven recorded direct calls are
    rel32-verified, as the original checked them."""
    data = _data(data, "ELF image")
    _validate_tables()
    claimed = _read_va_from(data, FDE_START, FDE_END - FDE_START)
    lines = objdump_lines(FDE_START, FDE_END)
    calls, jumps, rets = _parse_body(lines, claimed)
    _require(calls == list(BODY_CALLS),
             "body call sites: %s" % [hex(x) for x in calls])
    for site, target in CALLS:
        _require(rel32_call(site, data) == target,
                 "call %#x -> %#x is not exact" % (site, target))
    for site, target in jumps:
        _require(FDE_START <= target < FDE_END,
                 "FDE jump %#x -> %#x outside FDE" % (site, target))
    _require(rets == list(RET_SITES),
             "FDE ret sites: %s" % [hex(x) for x in rets])
    print("FDE shape ok: 871B, %d calls, %d internal jumps, 1 ret"
          % (len(calls), len(jumps)))
    return calls, jumps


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


def _site_list(values, what):
    if type(values) is not list:
        raise ValueError("%s is not exact" % what)
    out = []
    for site in values:
        if (type(site) is not str
                or not re.fullmatch(r"0x[1-9a-f][0-9a-f]*", site)):
            raise ValueError("%s site spelling is not exact: %r"
                             % (what, site))
        out.append(int(site, 16))
    if out != sorted(set(out)):
        raise ValueError("%s is not sorted/unique" % what)
    return out



def _validate_records(rec):
    """Exact records identity: exact key sets (keys validated
    as exact text before any sorting, so a mixed-key mapping
    raises ValueError, never a bare TypeError), exact counts
    and spellings. The old verifier never read records.json,
    so a re-spelled exhibit/FDE/census record aliased the
    packet it claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['census', 'corrections', 'exhibits', 'function', 'next_question', 'packet', 'target', 'unresolved'], 'rec')
    _exact_keys(rec['census'], ['E8', 'E9', 'GOT', 'LEA', 'rela_dyn_entries'], "rec['census']")
    if type(rec['census']['E8']) is not list or len(rec['census']['E8']) != 5:
        raise ValueError("rec['census']['E8'] is not exact")
    if rec['census']['E8'][0] != '0x63b8baf':
        raise ValueError("rec['census']['E8'][0] is not exact")
    if rec['census']['E8'][1] != '0x63b8c59':
        raise ValueError("rec['census']['E8'][1] is not exact")
    if rec['census']['E8'][2] != '0x63b8e1a':
        raise ValueError("rec['census']['E8'][2] is not exact")
    if rec['census']['E8'][3] != '0x63b8e95':
        raise ValueError("rec['census']['E8'][3] is not exact")
    if rec['census']['E8'][4] != '0x63b8f4d':
        raise ValueError("rec['census']['E8'][4] is not exact")
    if type(rec['census']['E9']) is not list or len(rec['census']['E9']) != 0:
        raise ValueError("rec['census']['E9'] is not exact")
    if type(rec['census']['GOT']) is not list or len(rec['census']['GOT']) != 0:
        raise ValueError("rec['census']['GOT'] is not exact")
    if type(rec['census']['LEA']) is not list or len(rec['census']['LEA']) != 0:
        raise ValueError("rec['census']['LEA'] is not exact")
    if type(rec['census']['rela_dyn_entries']) is not int or rec['census']['rela_dyn_entries'] != 60723:
        raise ValueError("rec['census']['rela_dyn_entries'] is not exact")
    _exact_keys(rec['corrections'], ['#230', '#231', '#232'], "rec['corrections']")
    if rec['corrections']['#230'] != "corrected: the first class-search caller's enclosing FDE is this FDE (0x63b81b0..0x63b8517), not 0x63b8160..0x63b81ab — that range is the preceding tiny wrapper function (endbr64, one call to 0x63b7ef0, ret), which cannot contain site 0x63b827f; the site's argument setup (r12 record, r13 size, NULL test) matches #230's note exactly, only the FDE range was wrong":
        raise ValueError("rec['corrections']['#230'] is not exact")
    if rec['corrections']['#231'] != "confirmed and completed: the consumer's merged minimum is what each loop iteration takes, stamps, embeds, and re-registers; the loop is the general form of the single-shot consumption":
        raise ValueError("rec['corrections']['#231'] is not exact")
    if rec['corrections']['#232'] != "confirmed and completed: the single-shot caller's second-phase delegation is to this FDE (call sites 0x63b8baf with count 1 and 0x63b8c59 with count 1 minus first return, cited by address); the single-shot consumption is a separate FDE duplicating this loop's body once, not the loop's body inline — the loop adds count-bounded repetition, per-iteration splicing into the entry-slot chain, and a spliced-count return":
        raise ValueError("rec['corrections']['#232'] is not exact")
    _exact_keys(rec['exhibits'], ['lc_build', 'lc_entry', 'lc_loop', 'lc_ret', 'lc_splice', 'lc_take'], "rec['exhibits']")
    _exact_keys(rec['exhibits']['lc_build'], ['bytes', 'range', 'strict'], "rec['exhibits']['lc_build']")
    if type(rec['exhibits']['lc_build']['bytes']) is not int or rec['exhibits']['lc_build']['bytes'] != 114:
        raise ValueError("rec['exhibits']['lc_build']['bytes'] is not exact")
    if type(rec['exhibits']['lc_build']['range']) is not list or len(rec['exhibits']['lc_build']['range']) != 2:
        raise ValueError("rec['exhibits']['lc_build']['range'] is not exact")
    if rec['exhibits']['lc_build']['range'][0] != '0x63b82c3':
        raise ValueError("rec['exhibits']['lc_build']['range'][0] is not exact")
    if rec['exhibits']['lc_build']['range'][1] != '0x63b8335':
        raise ValueError("rec['exhibits']['lc_build']['range'][1] is not exact")
    if type(rec['exhibits']['lc_build']['strict']) is not int or rec['exhibits']['lc_build']['strict'] != 24:
        raise ValueError("rec['exhibits']['lc_build']['strict'] is not exact")
    _exact_keys(rec['exhibits']['lc_entry'], ['bytes', 'range', 'strict'], "rec['exhibits']['lc_entry']")
    if type(rec['exhibits']['lc_entry']['bytes']) is not int or rec['exhibits']['lc_entry']['bytes'] != 98:
        raise ValueError("rec['exhibits']['lc_entry']['bytes'] is not exact")
    if type(rec['exhibits']['lc_entry']['range']) is not list or len(rec['exhibits']['lc_entry']['range']) != 2:
        raise ValueError("rec['exhibits']['lc_entry']['range'] is not exact")
    if rec['exhibits']['lc_entry']['range'][0] != '0x63b81b0':
        raise ValueError("rec['exhibits']['lc_entry']['range'][0] is not exact")
    if rec['exhibits']['lc_entry']['range'][1] != '0x63b8212':
        raise ValueError("rec['exhibits']['lc_entry']['range'][1] is not exact")
    if type(rec['exhibits']['lc_entry']['strict']) is not int or rec['exhibits']['lc_entry']['strict'] != 24:
        raise ValueError("rec['exhibits']['lc_entry']['strict'] is not exact")
    _exact_keys(rec['exhibits']['lc_loop'], ['bytes', 'range', 'strict'], "rec['exhibits']['lc_loop']")
    if type(rec['exhibits']['lc_loop']['bytes']) is not int or rec['exhibits']['lc_loop']['bytes'] != 64:
        raise ValueError("rec['exhibits']['lc_loop']['bytes'] is not exact")
    if type(rec['exhibits']['lc_loop']['range']) is not list or len(rec['exhibits']['lc_loop']['range']) != 2:
        raise ValueError("rec['exhibits']['lc_loop']['range'] is not exact")
    if rec['exhibits']['lc_loop']['range'][0] != '0x63b8250':
        raise ValueError("rec['exhibits']['lc_loop']['range'][0] is not exact")
    if rec['exhibits']['lc_loop']['range'][1] != '0x63b8290':
        raise ValueError("rec['exhibits']['lc_loop']['range'][1] is not exact")
    if type(rec['exhibits']['lc_loop']['strict']) is not int or rec['exhibits']['lc_loop']['strict'] != 15:
        raise ValueError("rec['exhibits']['lc_loop']['strict'] is not exact")
    _exact_keys(rec['exhibits']['lc_ret'], ['bytes', 'range', 'strict'], "rec['exhibits']['lc_ret']")
    if type(rec['exhibits']['lc_ret']['bytes']) is not int or rec['exhibits']['lc_ret']['bytes'] != 59:
        raise ValueError("rec['exhibits']['lc_ret']['bytes'] is not exact")
    if type(rec['exhibits']['lc_ret']['range']) is not list or len(rec['exhibits']['lc_ret']['range']) != 2:
        raise ValueError("rec['exhibits']['lc_ret']['range'] is not exact")
    if rec['exhibits']['lc_ret']['range'][0] != '0x63b849a':
        raise ValueError("rec['exhibits']['lc_ret']['range'][0] is not exact")
    if rec['exhibits']['lc_ret']['range'][1] != '0x63b84d5':
        raise ValueError("rec['exhibits']['lc_ret']['range'][1] is not exact")
    if type(rec['exhibits']['lc_ret']['strict']) is not int or rec['exhibits']['lc_ret']['strict'] != 17:
        raise ValueError("rec['exhibits']['lc_ret']['strict'] is not exact")
    _exact_keys(rec['exhibits']['lc_splice'], ['bytes', 'range', 'strict'], "rec['exhibits']['lc_splice']")
    if type(rec['exhibits']['lc_splice']['bytes']) is not int or rec['exhibits']['lc_splice']['bytes'] != 89:
        raise ValueError("rec['exhibits']['lc_splice']['bytes'] is not exact")
    if type(rec['exhibits']['lc_splice']['range']) is not list or len(rec['exhibits']['lc_splice']['range']) != 2:
        raise ValueError("rec['exhibits']['lc_splice']['range'] is not exact")
    if rec['exhibits']['lc_splice']['range'][0] != '0x63b83b1':
        raise ValueError("rec['exhibits']['lc_splice']['range'][0] is not exact")
    if rec['exhibits']['lc_splice']['range'][1] != '0x63b840a':
        raise ValueError("rec['exhibits']['lc_splice']['range'][1] is not exact")
    if type(rec['exhibits']['lc_splice']['strict']) is not int or rec['exhibits']['lc_splice']['strict'] != 22:
        raise ValueError("rec['exhibits']['lc_splice']['strict'] is not exact")
    _exact_keys(rec['exhibits']['lc_take'], ['bytes', 'range', 'strict'], "rec['exhibits']['lc_take']")
    if type(rec['exhibits']['lc_take']['bytes']) is not int or rec['exhibits']['lc_take']['bytes'] != 51:
        raise ValueError("rec['exhibits']['lc_take']['bytes'] is not exact")
    if type(rec['exhibits']['lc_take']['range']) is not list or len(rec['exhibits']['lc_take']['range']) != 2:
        raise ValueError("rec['exhibits']['lc_take']['range'] is not exact")
    if rec['exhibits']['lc_take']['range'][0] != '0x63b8290':
        raise ValueError("rec['exhibits']['lc_take']['range'][0] is not exact")
    if rec['exhibits']['lc_take']['range'][1] != '0x63b82c3':
        raise ValueError("rec['exhibits']['lc_take']['range'][1] is not exact")
    if type(rec['exhibits']['lc_take']['strict']) is not int or rec['exhibits']['lc_take']['strict'] != 12:
        raise ValueError("rec['exhibits']['lc_take']['strict'] is not exact")
    _exact_keys(rec['function'], ['args', 'bytes', 'calls', 'key', 'name', 'range', 'ret_sites', 'returns'], "rec['function']")
    if type(rec['function']['args']) is not list or len(rec['function']['args']) != 7:
        raise ValueError("rec['function']['args'] is not exact")
    if rec['function']['args'][0] != 'rdi = first argument object (saved, thread-accounting identity)':
        raise ValueError("rec['function']['args'][0] is not exact")
    if rec['function']['args'][1] != 'rsi = context object (rbx)':
        raise ValueError("rec['function']['args'][1] is not exact")
    if rec['function']['args'][2] != 'rdx = size argument (r13)':
        raise ValueError("rec['function']['args'][2] is not exact")
    if rec['function']['args'][3] != 'rcx = early-stop flag-byte pointer (set to 1 on NULL item or predicate divert)':
        raise ValueError("rec['function']['args'][3] is not exact")
    if rec['function']['args'][4] != 'r8 = iteration count bound (loop exits when spliced count reaches it; 0 means return 0 immediately)':
        raise ValueError("rec['function']['args'][4] is not exact")
    if rec['function']['args'][5] != 'r9 = entry-slot pointer (chain head slot each built entry is spliced into)':
        raise ValueError("rec['function']['args'][5] is not exact")
    if rec['function']['args'][6] != 'stack argument = completion-byte pointer (always set to 1 at the epilogue)':
        raise ValueError("rec['function']['args'][6] is not exact")
    if type(rec['function']['bytes']) is not int or rec['function']['bytes'] != 871:
        raise ValueError("rec['function']['bytes'] is not exact")
    _exact_keys(rec['function']['calls'], ['internal', 'tail_in'], "rec['function']['calls']")
    if type(rec['function']['calls']['internal']) is not list or len(rec['function']['calls']['internal']) != 17:
        raise ValueError("rec['function']['calls']['internal'] is not exact")
    if rec['function']['calls']['internal'][0] != '0x63b8205 -> pthread_mutex_trylock@plt (context+0x80)':
        raise ValueError("rec['function']['calls']['internal'][0] is not exact")
    if rec['function']['calls']['internal'][1] != '0x63b825a -> 0x63b5840 item fetch':
        raise ValueError("rec['function']['calls']['internal'][1] is not exact")
    if rec['function']['calls']['internal'][2] != '0x63b827f -> 0x63d9340 class-search (#230; cited only)':
        raise ValueError("rec['function']['calls']['internal'][2] is not exact")
    if rec['function']['calls']['internal'][3] != '0x63b8296 -> 0x63d8e70 take helper (cited only)':
        raise ValueError("rec['function']['calls']['internal'][3] is not exact")
    if rec['function']['calls']['internal'][4] != '0x63b82be -> 0x63ba680 value compute (cited only)':
        raise ValueError("rec['function']['calls']['internal'][4] is not exact")
    if rec['function']['calls']['internal'][5] != '0x63b8330 -> 0x63ae2b0 predicate (cited only)':
        raise ValueError("rec['function']['calls']['internal'][5] is not exact")
    if rec['function']['calls']['internal'][6] != '0x63b8383 -> virtual *0x128(%r8) wake (cited only)':
        raise ValueError("rec['function']['calls']['internal'][6] is not exact")
    if rec['function']['calls']['internal'][7] != '0x63b83ac -> 0x63d9070 give-back helper (cited only)':
        raise ValueError("rec['function']['calls']['internal'][7] is not exact")
    if rec['function']['calls']['internal'][8] != '0x63b844a -> 0x63bb330 predicate-path helper (cited only)':
        raise ValueError("rec['function']['calls']['internal'][8] is not exact")
    if rec['function']['calls']['internal'][9] != '0x63b8455 -> 0x63d9070 give-back helper, second site (cited only)':
        raise ValueError("rec['function']['calls']['internal'][9] is not exact")
    if rec['function']['calls']['internal'][10] != '0x63b8467 -> 0x63b59e0 release helper (cited only)':
        raise ValueError("rec['function']['calls']['internal'][10] is not exact")
    if rec['function']['calls']['internal'][11] != '0x63b8480 -> 0x63b7900, 0x63b8488 -> 0x63d94a0 completion read':
        raise ValueError("rec['function']['calls']['internal'][11] is not exact")
    if rec['function']['calls']['internal'][12] != '0x63b84ae -> pthread_mutex_unlock@plt':
        raise ValueError("rec['function']['calls']['internal'][12] is not exact")
    if rec['function']['calls']['internal'][13] != '0x63b84e5 -> 0x63b59e0 release helper, second site (cited only)':
        raise ValueError("rec['function']['calls']['internal'][13] is not exact")
    if rec['function']['calls']['internal'][14] != '0x63b84f3 -> 0x63bf680 contention helper (cited only)':
        raise ValueError("rec['function']['calls']['internal'][14] is not exact")
    if rec['function']['calls']['internal'][15] != '0x63b850b -> 0x63b76b0 fallback helper (cited only)':
        raise ValueError("rec['function']['calls']['internal'][15] is not exact")
    if rec['function']['calls']['internal'][16] != '0x63b8512 -> __stack_chk_fail@plt, canary mismatch from 0x63b84c1':
        raise ValueError("rec['function']['calls']['internal'][16] is not exact")
    if type(rec['function']['calls']['tail_in']) is not list or len(rec['function']['calls']['tail_in']) != 0:
        raise ValueError("rec['function']['calls']['tail_in'] is not exact")
    if rec['function']['key'] != 'each iteration consumes one class minimum exactly like the single-shot caller (fetch, class search, take, stamp, value, build, predicate/wake, give-back) and additionally splices the built entry into the entry-slot chain; return value is the spliced-iteration count':
        raise ValueError("rec['function']['key'] is not exact")
    if rec['function']['name'] != 'lu loop caller (count-bounded class-minimum consumer)':
        raise ValueError("rec['function']['name'] is not exact")
    if type(rec['function']['range']) is not list or len(rec['function']['range']) != 2:
        raise ValueError("rec['function']['range'] is not exact")
    if rec['function']['range'][0] != '0x63b81b0':
        raise ValueError("rec['function']['range'][0] is not exact")
    if rec['function']['range'][1] != '0x63b8517':
        raise ValueError("rec['function']['range'][1] is not exact")
    if type(rec['function']['ret_sites']) is not list or len(rec['function']['ret_sites']) != 1:
        raise ValueError("rec['function']['ret_sites'] is not exact")
    if rec['function']['ret_sites'][0] != '0x63b84d4':
        raise ValueError("rec['function']['ret_sites'][0] is not exact")
    if rec['function']['returns'] != 'spliced-iteration count in rax (== count on full completion, fewer on early exit); the rcx flag byte is set to 1 on NULL-item or predicate-divert early exit; the stack completion byte is set to 1 on every epilogue path':
        raise ValueError("rec['function']['returns'] is not exact")
    if rec['next_question'] != "Decode the driver FDE 0x63b8d90..0x63b8fd1 end to end: how it accumulates the loop caller's returns across its three call sites, what its intermediate 0x63b85f0 call does between rounds, and when it stops — this decides what the loop caller is driven by and what the accumulated count means to its caller.":
        raise ValueError("rec['next_question'] is not exact")
    if rec['packet'] != 'RE-001-node115-lu-loopcaller':
        raise ValueError("rec['packet'] is not exact")
    _exact_keys(rec['target'], ['bytes', 'node', 'sha256', 'upstream_main'], "rec['target']")
    if type(rec['target']['bytes']) is not int or rec['target']['bytes'] != 105896032:
        raise ValueError("rec['target']['bytes'] is not exact")
    if type(rec['target']['node']) is not int or rec['target']['node'] != 115:
        raise ValueError("rec['target']['node'] is not exact")
    if rec['target']['sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("rec['target']['sha256'] is not exact")
    if rec['target']['upstream_main'] != '8fd8db6':
        raise ValueError("rec['target']['upstream_main'] is not exact")
    if type(rec['unresolved']) is not list or len(rec['unresolved']) != 6:
        raise ValueError("rec['unresolved'] is not exact")
    if rec['unresolved'][0] != 'the identity and semantics of the fetched item (0x63b5840) and the value computed by 0x63ba680':
        raise ValueError("rec['unresolved'][0] is not exact")
    if rec['unresolved'][1] != "the wake predicate (0x63ae2b0) and the virtual *0x128 call's role in setting node+0x14/+0x18":
        raise ValueError("rec['unresolved'][1] is not exact")
    if rec['unresolved'][2] != "the completion-byte protocol (stack argument) and the 0x63d94a0/0x63b76b0 pair's return contract":
        raise ValueError("rec['unresolved'][2] is not exact")
    if rec['unresolved'][3] != "why the loop caller's entry has no endbr64 while its neighbours do, and whether that affects indirect-call reachability":
        raise ValueError("rec['unresolved'][3] is not exact")
    if rec['unresolved'][4] != 'whether the entry-slot chain order (head unchanged, new entries inserted after the head) is observable to later passes, or only the slot head matters':
        raise ValueError("rec['unresolved'][4] is not exact")
    if rec['unresolved'][5] != "the driver FDE 0x63b8d90..0x63b8fd1's purpose beyond accumulating loop returns (cited by address only, not decoded here)":
        raise ValueError("rec['unresolved'][5] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    # Census exactly as the original, through the reader: one
    # whole-.text scan (required to match the ELF .text
    # section exactly) over range(len(text) - 7) for E8/E9
    # opcode bytes and rip-relative LEA sites (original
    # 0x48..0x4f prefixes, modrm mask); GOT counts every
    # .rela.dyn addend naming the FDE start, any relocation
    # type, at the section-table offset/size required to
    # match 0x6be8/0x163cc8 (the old check read the
    # hard-coded offset/count unchecked).
    text_addr, text_off, text_size, _entsize = sections_map[".text"]
    _require((text_addr, text_off, text_size)
             == (TEXT_VA, TEXT_OFF, TEXT_SIZE),
             ".text section != census slice: %#x/%#x/%#x"
             % (text_addr, text_off, text_size))
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    _require(len(text) == TEXT_SIZE, ".text slice is truncated")
    e8, e9 = rel_targets(text, TARGET)
    _require(e8 == list(CALLERS) and e9 == [],
             "census E8 %s E9 %s"
             % ([hex(x) for x in e8], [hex(x) for x in e9]))
    _require([hex(x) for x in e8] == EXPECTED_E8,
             "census E8 spellings are not exact")
    for site in e8:
        _require(rel32_call(site, data) == TARGET,
                 "census E8 rel32 %#x is not exact" % site)
    lea = lea_targets(text, TARGET)
    _require(lea == [], "census LEA %s" % [hex(x) for x in lea])
    _raddr, rela_off, rela_size, _rentsize = sections_map[".rela.dyn"]
    _require((rela_off, rela_size) == (RELA_OFF, RELA_SIZE),
             ".rela.dyn section != census slice: %#x/%#x"
             % (rela_off, rela_size))
    entries = _rela_entries(data)
    _require(len(entries) == EXPECT_RELA,
             ".rela.dyn entry count is not exact")
    hits = [offset for offset, _info, addend in entries
            if addend == TARGET]
    _require(not hits,
             "census GOT addends naming FDE: %s"
             % [hex(x) for x in hits])
    parse_rela_relative(data)
    print("census ok: %d E8, 0 E9, 0 LEA, 0 GOT, 60723 rela entries"
          % len(CALLERS))


def _exhibit_rows():
    """(ret sites, call sites, jump targets) from the tiled
    exhibit lines, in exhibit order."""
    rets, calls, jumps = [], [], []
    for name, start, stop, _strict in EXCERPTS:
        lines = objdump_lines(start, stop)
        claimed = _hex_bytes(
            _read_file(_packet() / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        for addr_text, _bytes, mnemonic, operands in \
                _exhibit_tuples(lines, start, stop, claimed):
            addr = int(addr_text, 16)
            if mnemonic == "ret":
                rets.append(addr)
            elif mnemonic in ("call", "callq"):
                calls.append(addr)
            elif mnemonic.startswith("j"):
                target_text = operands.split(" ", 1)[0]
                if not re.fullmatch(r"[0-9a-f]+", target_text):
                    raise ValueError("jump target is not exact: %r"
                                     % operands)
                jumps.append((addr, int(target_text, 16)))
    return rets, calls, jumps



def check_fde(data):
    """FDE bounds from .eh_frame plus exhibited shape: the
    six exhibits inside the FDE, the one exhibited ret
    site, the seven exhibited calls and the eight exhibited
    jumps, read from tiled exhibit rows.

    The old verifier checked FDE bounds only by the recorded
    range and entry bytes, with strict counts by tab count
    and no tiling against the exhibit ranges or their hex
    bytes."""
    data = _data(data, "ELF image")
    sections_map = _sections(data)
    eh_addr, eh_off, eh_size, _entsize = sections_map[".eh_frame"]
    fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
    _require((FDE_START, FDE_END) in fdes,
             "FDE bounds %#x..%#x not in .eh_frame"
             % (FDE_START, FDE_END))
    for name, start, stop, _strict in EXCERPTS:
        _require(FDE_START <= start and stop <= FDE_END,
                 "exhibit %s outside the FDE" % name)
    rets, calls, jumps = _exhibit_rows()
    _require(tuple(rets) == EXHIBIT_RETS,
             "exhibited ret sites: %s" % [hex(x) for x in rets])
    _require(calls == sorted(EXHIBIT_CALLS),
             "exhibited call sites: %s" % [hex(x) for x in calls])
    _require(dict(jumps) == EXHIBIT_JUMPS and len(jumps) == 8,
             "exhibited jumps: %s" % (jumps,))
    for _site, target in jumps:
        _require(FDE_START <= target < FDE_END,
                 "exhibited jump target %#x outside FDE" % target)
    print("FDE bounds ok: %#x..%#x (871B), %d exhibited calls, "
          "%d exhibited jumps, 1 exhibited ret"
          % (FDE_START, FDE_END, len(calls), len(jumps)))


def check_disjoint():
    """Neighbour disjointness over the thirteen recorded
    neighbouring claimed ranges, exactly as the original
    checked them against the FDE, with the table validated
    exactly first (a re-spelled neighbour range cannot
    alias the recorded one)."""
    _validate_tables()
    overlaps = []
    for label, (s, e) in NEIGHBOURS.items():
        if not (e <= FDE_START or s >= FDE_END):
            overlaps.append((label, hex(s), hex(e)))
    print("note: disjointness ranges checked %d" % len(NEIGHBOURS))
    _require(overlaps == [],
             "neighbour overlap: %s" % (overlaps[:3],))
    return len(NEIGHBOURS)


def check_manifest():
    # Read and recompute the MANIFEST ourselves: the old check
    # split each line unchecked (bare ValueError on a malformed
    # one), followed symlinks, let paths escape the packet, and
    # compared only the entry count and digests, never the
    # recorded names or order.
    entries = _manifest_entries(_decode_text(
        _read_file(_packet() / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    _require([name for _d, name in entries] == MANIFEST_NAMES,
             "MANIFEST entries are not the recorded eighteen")
    for digest, name in entries:
        path = Path(os.path.normpath(_packet() / name))
        if os.path.commonpath([str(REPO), str(path)]) != str(REPO):
            raise ValueError("MANIFEST entry escapes the repo: %r"
                             % (name,))
        got = hashlib.sha256(
            _read_file(path, "MANIFEST entry")).hexdigest()
        _require(got == digest, "MANIFEST digest mismatch: %s" % name)
    print("MANIFEST ok: %d/%d entries"
          % (len(entries), len(MANIFEST_NAMES)))


def main():
    # No argv; SystemExit(1) on failure and return on success,
    # exactly as the original.
    try:
        _validate_tables()
        _validate_records(
            _read_records(_read_file(_packet() / "records.json",
                                     "records.json")))
        data = check_binary()
        nbytes, nstrict = check_excerpts(data)
        check_key_bytes(data)
        check_body_objdump(data)
        check_fde(data)
        check_census(data)
        check_disjoint()
        check_manifest()
    except ValueError as exc:
        fail(str(exc))
    print("verifier: all checks passed (6 excerpts, %d bytes, "
          "%d strict, census %d E8 / 0 E9 / 0 LEA, "
          "MANIFEST %d/%d)"
          % (nbytes, nstrict, len(CALLERS),
             len(MANIFEST_NAMES), len(MANIFEST_NAMES)))


if __name__ == "__main__":
    main()
