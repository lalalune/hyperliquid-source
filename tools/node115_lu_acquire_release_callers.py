#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-acquire-release-callers.

Reads bytes only; never executes the node binary. Verifies binary
identity (size + SHA-256), 3 excerpt regenerations (255 bytes, 53
strict), 13 GOT call sites (2 acquire through slot 0x64e7338, 11
release through slot 0x64e7290), the acquire NULL-branch targets and
error-log call, the wrapper shape (body ret, tail jmp/call to the
free slot) and its 12 direct E8 callers inside the 4 caller FDEs,
the three log/span strings, the whole-.text census (acquire
0x4fac710 and release 0x4fb52e0: 0 direct E8, 0 E9, 0 LEA, 0
absolute references outside .rela.dyn), the RELATIVE relocations
for the acquire/release/free slots, exhibit disjointness from each
other and from prior packets' ranges, records agreement and
MANIFEST hashes.  Exit 0 only when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process, the va - 0x1000 mapping is checked against
.text instead of assumed (the old section walk sliced the section
table unchecked and decoded names past the string table), census
sites are scanned over the .text section the ELF actually
declares, and symlinked exhibit/binary/manifest paths are
refused.  The merged exact-str fail() and exact text_bytes(data,
va, n) shapes (exact int va/n, va below 0x1000 and negative n
refused) are preserved verbatim, records.json is validated
exactly instead of trusted as spelled (the old verifier never
read it), and extra CLI arguments are refused instead of
ignored.  Census semantics are the original verifier's, preserved
exactly: LEA forms are REX 48 only (not 4c), and no whole-.text
FF 15 count is claimed beyond the 13 recorded GOT sites, whose
bytes and slot resolution are pinned exactly.

Usage: python3 tools/node115_lu_acquire_release_callers.py
(exit 0 = all pass)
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



REPO = Path(os.path.abspath(__file__)).parents[1]
ROOT = REPO
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
BINARY = BIN
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-acquire-release-callers"

EXPECT_SIZE = 105896032
BIN_SIZE = EXPECT_SIZE
EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_SHA256 = EXPECT_SHA
ACQUIRE = 0x4FAC710
RELEASE = 0x4FB52E0
ACQ_SLOT = 0x64E7338
REL_SLOT = 0x64E7290
FREE_SLOT = 0x64E7278
FREE_TARGET = 0x5A8E3C0
WRAPPER = 0x2AC0F60
TARGET = ACQUIRE

# name, start VA, end VA, strict mnemonic lines
EXCERPTS = [
    ("wrapper", 0x2ac0f60, 0x2ac0fb0, 27),
    ("acquire_a", 0x2ace08b, 0x2ace0ec, 15),
    ("release_a", 0x2aceb52, 0x2aceba0, 11),
]
EXHIBITS = EXCERPTS

# address, expected bytes (hex): the 13 GOT sites in the original
# verifier's order, the 2 acquire NULL-branch je sites, the
# error-log call, the wrapper shape sites, then the 12 wrapper
# direct E8 caller sites.
KEY_BYTES = [
    (0x2ace0be, "ff157492a103"),
    (0x2ad20da, "ff155852a103"),
    (0x2aa5a79, "ff151118a403"),
    (0x2aa5c2c, "ff155e16a403"),
    (0x2aa77d9, "ff15b1faa303"),
    (0x2aa798c, "ff15fef8a303"),
    (0x2ac0f70, "ff151a63a203"),
    (0x2aceb7a, "ff151087a103"),
    (0x2acf336, "ff15547fa103"),
    (0x2ad06c2, "ff15c86ba103"),
    (0x2ad2b7d, "ff150d47a103"),
    (0x2ad3303, "ff15873fa103"),
    (0x2ad46cf, "ff15bb2ba103"),
    (0x2ace0cd, "0f84f3020000"),
    (0x2ad20e9, "0f84f8020000"),
    (0x2ace421, "e89a052800"),
    (0x2ac0f8f, "c3"),
    (0x2ac0f84, "ff25ee62a203"),
    (0x2ac0f9c, "ff15d662a203"),
    (0x2aa5d0e, "e84db20100"),
    (0x2aa5e20, "e83bb10100"),
    (0x2aa5e84, "e8d7b00100"),
    (0x2aa7a6e, "e8ed940100"),
    (0x2aa7b80, "e8db930100"),
    (0x2aa7be4, "e877930100"),
    (0x2acfb35, "e82614ffff"),
    (0x2acffc8, "e8930fffff"),
    (0x2ad0d77, "e8e401ffff"),
    (0x2ad3b5a, "e801d4feff"),
    (0x2ad3ff0, "e86bcffeff"),
    (0x2ad4d7e, "e8ddc1feff"),
]

# (site, opcode, expected target, label) rel32 call sites: the
# error-log call, then the 12 wrapper callers.
KEY_CALLS = [
    (0x2ace421, 0xe8, 0x2d4e9c0, "error-log call"),
    (0x2aa5d0e, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2aa5e20, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2aa5e84, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2aa7a6e, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2aa7b80, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2aa7be4, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2acfb35, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2acffc8, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2ad0d77, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2ad3b5a, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2ad3ff0, 0xe8, 0x2ac0f60, "wrapper caller"),
    (0x2ad4d7e, 0xe8, 0x2ac0f60, "wrapper caller"),
]

# (site, length, expected slot, label) rip-relative FF 15 / FF 25
# sites: the 13 GOT call sites, then the wrapper tail jmp and
# unwind free call through the free slot.
RIP_TARGETS = [
    (0x2ace0be, 6, 0x64e7338, "acquire GOT call"),
    (0x2ad20da, 6, 0x64e7338, "acquire GOT call"),
    (0x2aa5a79, 6, 0x64e7290, "release GOT call"),
    (0x2aa5c2c, 6, 0x64e7290, "release GOT call"),
    (0x2aa77d9, 6, 0x64e7290, "release GOT call"),
    (0x2aa798c, 6, 0x64e7290, "release GOT call"),
    (0x2ac0f70, 6, 0x64e7290, "release GOT call"),
    (0x2aceb7a, 6, 0x64e7290, "release GOT call"),
    (0x2acf336, 6, 0x64e7290, "release GOT call"),
    (0x2ad06c2, 6, 0x64e7290, "release GOT call"),
    (0x2ad2b7d, 6, 0x64e7290, "release GOT call"),
    (0x2ad3303, 6, 0x64e7290, "release GOT call"),
    (0x2ad46cf, 6, 0x64e7290, "release GOT call"),
    (0x2ac0f84, 6, 0x64e7278, "wrapper tail jmp to free slot"),
    (0x2ac0f9c, 6, 0x64e7278, "wrapper unwind free call"),
]

LEAS = []

# GOT call sites: (site VA, expected 6 bytes hex, slot VA, name).
GOT_SPOTS = [
    (0x2ace0be, "ff157492a103", 0x64e7338, "acquire"),
    (0x2ad20da, "ff155852a103", 0x64e7338, "acquire"),
    (0x2aa5a79, "ff151118a403", 0x64e7290, "release"),
    (0x2aa5c2c, "ff155e16a403", 0x64e7290, "release"),
    (0x2aa77d9, "ff15b1faa303", 0x64e7290, "release"),
    (0x2aa798c, "ff15fef8a303", 0x64e7290, "release"),
    (0x2ac0f70, "ff151a63a203", 0x64e7290, "release"),
    (0x2aceb7a, "ff151087a103", 0x64e7290, "release"),
    (0x2acf336, "ff15547fa103", 0x64e7290, "release"),
    (0x2ad06c2, "ff15c86ba103", 0x64e7290, "release"),
    (0x2ad2b7d, "ff150d47a103", 0x64e7290, "release"),
    (0x2ad3303, "ff15873fa103", 0x64e7290, "release"),
    (0x2ad46cf, "ff15bb2ba103", 0x64e7290, "release"),
]
GOT_SITES = GOT_SPOTS

# Acquire NULL branches: (je site VA, expected target, label).
JE_SITES = [
    (0x2ace0cd, 0x2ace3c6, "acquire A NULL branch"),
    (0x2ad20e9, 0x2ad23e7, "acquire B NULL branch"),
]

# Direct E8 callers of the wrapper: (site VA, enclosing FDE start).
WRAPPER_CALLERS = [
    (0x2aa5d0e, 0x2aa59f0),
    (0x2aa5e20, 0x2aa59f0),
    (0x2aa5e84, 0x2aa59f0),
    (0x2aa7a6e, 0x2aa7750),
    (0x2aa7b80, 0x2aa7750),
    (0x2aa7be4, 0x2aa7750),
    (0x2acfb35, 0x2accee0),
    (0x2acffc8, 0x2accee0),
    (0x2ad0d77, 0x2accee0),
    (0x2ad3b5a, 0x2ad0db0),
    (0x2ad3ff0, 0x2ad0db0),
    (0x2ad4d7e, 0x2ad0db0),
]

# Caller/wrapper FDE ranges from records.json: start VA -> end VA.
CALLER_FDES = {
    0x2aa59f0: 0x2aa5eb0,
    0x2aa7750: 0x2aa7c10,
    0x2ac0f60: 0x2ac0fb0,
    0x2accee0: 0x2ad0db0,
    0x2ad0db0: 0x2ad4dc0,
}

# Log/span strings: (rodata VA, expected bytes).
STRINGS = [
    (0x60567b, b'closing gossip stream because peer is already connected'),
    (0x605781, b'dropping connection after sending abci state'),
    (0x6056b2, b'node_stream_connection'),
]

# target VA -> (expected E8 sites, expected E9 sites)
CENSUS = {
    0x4FAC710: ([], []),
    0x4FB52E0: ([], []),
}

# GOT slot VA -> RELATIVE relocation addend.
RELA_SLOTS = {
    0x64E7338: 0x4FAC710,
    0x64E7290: 0x4FB52E0,
    0x64E7278: 0x5A8E3C0,
}

# Sections scanned for absolute 8-byte references to the targets.
ABS_SECTIONS = (".data.rel.ro", ".rodata", ".data", ".got",
                ".got.plt", ".gcc_except_table", ".eh_frame",
                ".eh_frame_hdr")

# Prior packets' claimed FDE ranges; ours must stay disjoint.
PRIOR_RANGES = [
    (0x4fac710, 0x4fac7e0),
    (0x4fb52e0, 0x4fb5440),
    (0x4da86a0, 0x4da8860),
    (0x4da6c80, 0x4da6d70),
]
PRIOR = PRIOR_RANGES

MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "wrapper.hex", "wrapper.objdump.txt",
    "acquire_a.hex", "acquire_a.objdump.txt",
    "release_a.hex", "release_a.objdump.txt",
    "../../../tools/node115_lu_acquire_release_callers.py",
    "../../../tests/test_node115_lu_acquire_release_callers.py",
    "../../../tests/test_node115_lu_acquire_release_callers_identity.py",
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
# iterable into bytes(value).  Spellings the packet and the
# packet actually uses are preserved: bytearray image data in the
# checked ELF readers, objdump continuation byte lines and headers,
# and the twelve recorded MANIFEST entries.

_U64 = (1 << 64) - 1
_RANGE_RE = re.compile(
    r"\s*(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
    r"(?:\s*\((\d+) bytes\))?\s*\Z")
_INSN_RE = re.compile(
    r" *([0-9a-f]+):\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *\t"
    r"([a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(\S(?:.*\S)?))?\Z")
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
        # census got_slots 0, 0.0 is not direct_e8 0).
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
    r"([a-z][a-z0-9]*(?:\.[a-z0-9]+)*)(?: +(.*))?$")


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
    _path(REPO, "repo path")
    _path(BIN, "binary path")
    _path(PACKET, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", EXPECT_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(EXPECT_SIZE, "expected binary size", 1, _U64)
    if (ACQUIRE, RELEASE, ACQ_SLOT, REL_SLOT, FREE_SLOT,
            FREE_TARGET, WRAPPER) != (
            0x4FAC710, 0x4FB52E0, 0x64E7338, 0x64E7290, 0x64E7278,
            0x5A8E3C0, 0x2AC0F60):
        raise ValueError("acquire/release targets are not exact")
    if (type(EXCERPTS) is not list or len(EXCERPTS) != 3 or any(
            type(row) is not tuple or len(row) != 4
            for row in EXCERPTS)):
        raise ValueError("EXCERPTS table is not exact")
    names = []
    for name, start, stop, strict in EXCERPTS:
        _label(name, "excerpt name")
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name) \
                or name in names:
            raise ValueError("EXCERPTS table is not exact")
        names.append(name)
        _range_pair(start, stop, "excerpt range")
        _int(strict, "excerpt strict count", 1, stop - start)
    if names != ["wrapper", "acquire_a", "release_a"]:
        raise ValueError("EXCERPTS table is not exact")
    if sum(stop - start for _n, start, stop, _s in EXCERPTS) != 255:
        raise ValueError("EXCERPTS byte total is not exact")
    if sum(strict for _n, _a, _b, strict in EXCERPTS) != 53:
        raise ValueError("EXCERPTS strict total is not exact")
    if {name: (start, stop) for name, start, stop, _s in EXCERPTS} != {
            "wrapper": (WRAPPER, 0x2AC0FB0),
            "acquire_a": (0x2ACE08B, 0x2ACE0EC),
            "release_a": (0x2ACEB52, 0x2ACEBA0)}:
        raise ValueError("EXCERPTS ranges are not the claimed excerpts")
    if (type(KEY_BYTES) is not list or len(KEY_BYTES) != 31 or any(
            type(row) is not tuple or len(row) != 2
            for row in KEY_BYTES)):
        raise ValueError("KEY_BYTES table is not exact")
    for va, hx in KEY_BYTES:
        _va(va, "key byte address")
        if (type(hx) is not str or not hx or len(hx) % 2
                or not re.fullmatch(r"[0-9a-f]+", hx)):
            raise ValueError("KEY_BYTES table is not exact")
    if len({va for va, _hx in KEY_BYTES}) != len(KEY_BYTES):
        raise ValueError("KEY_BYTES table is not exact")
    if type(CENSUS) is not dict or len(CENSUS) != 2:
        raise ValueError("CENSUS table is not exact")
    for target, pair in CENSUS.items():
        _va(target, "census target")
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("CENSUS table is not exact")
        for sites in pair:
            if type(sites) is not list or any(
                    type(site) is not int for site in sites):
                raise ValueError("CENSUS table is not exact")
            for site in sites:
                _va(site, "census site")
            if sites != sorted(set(sites)):
                raise ValueError("CENSUS sites are not sorted/unique")
    if sorted(CENSUS) != [ACQUIRE, RELEASE]:
        raise ValueError("CENSUS targets are not exact")
    if sum(len(pair[0]) for pair in CENSUS.values()) != 0 \
            or sum(len(pair[1]) for pair in CENSUS.values()) != 0:
        raise ValueError("CENSUS totals are not exact")
    if RELA_SLOTS != {ACQ_SLOT: ACQUIRE, REL_SLOT: RELEASE,
                      FREE_SLOT: FREE_TARGET}:
        raise ValueError("RELA_SLOTS table is not exact")
    if ABS_SECTIONS != (".data.rel.ro", ".rodata", ".data", ".got",
                        ".got.plt", ".gcc_except_table", ".eh_frame",
                        ".eh_frame_hdr"):
        raise ValueError("ABS_SECTIONS table is not exact")
    for table, want, what in ((KEY_CALLS, 13, "KEY_CALLS"),
                              (RIP_TARGETS, 15, "RIP_TARGETS"),
                              (LEAS, 0, "LEAS"),
                              (GOT_SPOTS, 13, "GOT_SPOTS"),
                              (JE_SITES, 2, "JE_SITES"),
                              (WRAPPER_CALLERS, 12, "WRAPPER_CALLERS"),
                              (STRINGS, 3, "STRINGS")):
        if (type(table) is not list or len(table) != want or any(
                type(row) is not tuple for row in table)):
            raise ValueError("%s table is not exact" % what)
    for site, opcode, target, label in KEY_CALLS:
        _va(site, "key call site"); _va(target, "key call target")
        _label(label, "key call label")
        if type(opcode) is not int or opcode not in (0xE8, 0xE9):
            raise ValueError("KEY_CALLS table is not exact")
        want = (bytes([opcode])
                + struct.pack("<i", target - site - 5)).hex()
        if (site, want) not in KEY_BYTES:
            raise ValueError("KEY_CALLS/KEY_BYTES disagree")
    if len({row[0] for row in KEY_CALLS}) != len(KEY_CALLS):
        raise ValueError("KEY_CALLS table is not exact")
    if [row[0] for row in KEY_CALLS[1:]] != \
            [site for site, _fde in WRAPPER_CALLERS] or any(
            row[2] != WRAPPER for row in KEY_CALLS[1:]):
        raise ValueError("KEY_CALLS/WRAPPER_CALLERS disagree")
    known = dict(KEY_BYTES)
    for va, hx, slot, name in GOT_SPOTS:
        _va(va, "GOT site"); _va(slot, "GOT slot")
        _label(name, "GOT name")
        if (type(hx) is not str or len(hx) != 12
                or not hx.startswith("ff15")
                or not re.fullmatch(r"[0-9a-f]+", hx)):
            raise ValueError("GOT_SPOTS table is not exact")
        if name not in ("acquire", "release") or slot != (
                ACQ_SLOT if name == "acquire" else REL_SLOT):
            raise ValueError("GOT_SPOTS table is not exact")
        disp = struct.unpack("<i", bytes.fromhex(hx)[2:6])[0]
        if va + 6 + disp != slot:
            raise ValueError("GOT_SPOTS site resolves wrong")
        known[va] = hx
    if len({row[0] for row in GOT_SPOTS}) != len(GOT_SPOTS):
        raise ValueError("GOT_SPOTS table is not exact")
    if sum(1 for row in GOT_SPOTS if row[3] == "acquire") != 2 \
            or sum(1 for row in GOT_SPOTS if row[3] == "release") != 11:
        raise ValueError("GOT_SPOTS counts are not exact")
    for site, length, target, label in RIP_TARGETS:
        _va(site, "rip site"); _va(target, "rip target")
        _label(label, "rip label")
        _int(length, "rip instruction length", 5, 15)
        hx = known.get(site)
        if hx is None or len(hx) != 2 * length \
                or hx[:4] not in ("ff15", "ff25"):
            raise ValueError("RIP_TARGETS/KEY_BYTES disagree")
        disp = struct.unpack("<i", bytes.fromhex(hx)[2:6])[0]
        if site + length + disp != target:
            raise ValueError("RIP_TARGETS site resolves wrong")
    if len({row[0] for row in RIP_TARGETS}) != len(RIP_TARGETS):
        raise ValueError("RIP_TARGETS table is not exact")
    for site, target, label in JE_SITES:
        _va(site, "je site"); _va(target, "je target")
        _label(label, "je label")
        want = (bytes.fromhex("0f84")
                + struct.pack("<i", target - site - 6)).hex()
        if (site, want) not in KEY_BYTES:
            raise ValueError("JE_SITES/KEY_BYTES disagree")
    if type(CALLER_FDES) is not dict or CALLER_FDES != {
            0x2AA59F0: 0x2AA5EB0, 0x2AA7750: 0x2AA7C10,
            0x2AC0F60: 0x2AC0FB0, 0x2ACCEE0: 0x2AD0DB0,
            0x2AD0DB0: 0x2AD4DC0}:
        raise ValueError("CALLER_FDES table is not exact")
    for lo, hi in CALLER_FDES.items():
        _range_pair(lo, hi, "caller FDE range")
    for site, fde in WRAPPER_CALLERS:
        _va(site, "wrapper caller site"); _va(fde, "caller FDE")
        if fde not in CALLER_FDES or not fde <= site < CALLER_FDES[fde]:
            raise ValueError("wrapper caller is outside its FDE")
    for va, _hx, _slot, _name in GOT_SPOTS:
        if not any(lo <= va < hi for lo, hi in CALLER_FDES.items()):
            raise ValueError("GOT site is outside the caller FDEs")
    for va, want in STRINGS:
        _va(va, "string address")
        if type(want) is not bytes or not want:
            raise ValueError("STRINGS table is not exact")
    if [va for va, _want in STRINGS] != [0x60567B, 0x605781, 0x6056B2]:
        raise ValueError("STRINGS table is not exact")
    for site, target, label in LEAS:
        _va(site, "lea site"); _va(target, "lea target")
        _label(label, "lea label")
    # Exhibits are pairwise disjoint and disjoint from prior
    # packets' claimed FDE ranges (the old verifier checked prior
    # disjointness only inside main(), after trusting every
    # exhibit spelling it had already read).
    spans = sorted((start, stop) for _n, start, stop, _s in EXCERPTS)
    for (a0, a1), (b0, _b1) in zip(spans, spans[1:]):
        if a1 > b0:
            raise ValueError("exhibits overlap")
    if (type(PRIOR_RANGES) is not list or len(PRIOR_RANGES) != 4
            or any(type(row) is not tuple or len(row) != 2
                   for row in PRIOR_RANGES)):
        raise ValueError("PRIOR_RANGES table is not exact")
    for lo, hi in PRIOR_RANGES:
        _range_pair(lo, hi, "prior range")
        for start, stop in spans:
            if start < hi and lo < stop:
                raise ValueError("exhibit overlaps a prior range")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 12
            or len(set(MANIFEST_NAMES)) != 12 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")







def _require(cond, msg):
    """One verdict identity: exact bool condition, exact str message."""
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "verdict requires exact bool condition and str message")
    if not cond:
        fail(msg)


def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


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


def text_bytes(data, va, n):
    # bool/float/str va or n, va below .text, or negative n silently
    # sliced tail bytes (or a 1-byte bool length) instead of failing.
    if type(va) is not int or type(n) is not int:
        raise TypeError('text_bytes requires exact int va and n')
    if va < 0x1000 or n < 0:
        raise ValueError('text_bytes requires va >= 0x1000 and n >= 0')
    # .text file offset = VA - 0x1000
    off = va - 0x1000
    return data[off:off + n]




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

def va_to_off(va):
    """File offset for a .text VA, as before, but exact: the old
    helper subtracted 0x1000 from anything (bool va aliased 1, a
    va below 0x1000 gave a negative tail-slice offset)."""
    if type(va) is not int:
        raise TypeError("va_to_off requires exact int va")
    if va < 0x1000:
        raise ValueError('va_to_off va below 0x1000')
    return va - 0x1000


def check(va, want, label, data=None):
    """Key-byte verdict, exact: exact
    int va, non-empty exact bytes want, exact str label (an empty
    want passed vacuously at any va, a str want crashed in the
    failure path, a bool va was silently address 0x1).  The image
    is read through the validated reader, symlink-free, and the
    range must lie inside .text."""
    if type(va) is not int:
        raise TypeError('check requires exact int va')
    if type(want) is not bytes or not want:
        raise TypeError('check requires non-empty exact bytes want')
    if type(label) is not str:
        raise TypeError('check requires exact str label')
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    got = _read_va_from(data, va, len(want))
    _require(got == want,
             "%s at %#x: %s != %s" % (label, va, got.hex(),
                                      want.hex()))


def read_at(data, va, n):
    """Bytes at VA in an exact image, exact: bool/float va/n,
    n <= 0, out-of-bounds ranges and a non-bytes image (str/list
    slicing into a plausible-looking result) are refused."""
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read_at requires exact int va and positive int n")
    data = _data(data, "ELF image")
    off = va - 0x1000
    if off < 0 or off + n > len(data):
        raise ValueError("read_at range out of bounds")
    return data[off:off + n]


def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: contiguous lowercase hex, one trailing
    newline, no extra token.  The old reader strip()ed the file
    and bytes.fromhex accepted upper case and embedded spaces, so
    re-wrapped or re-spelled exhibits aliased the recorded
    bytes."""
    text = _decode_text(raw, what)
    if not re.fullmatch(r"[0-9a-f]+\n", text) or len(text) % 2 == 0:
        raise ValueError("%s is not exact lowercase hex" % what)
    return bytes.fromhex(text[:-1])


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


def _objdump_exhibit(name):
    _name, start, stop, strict_count = _excerpt(name)
    lines = _decode_text(
        _read_file(PACKET / (name + ".objdump.txt"), "objdump exhibit"),
        "objdump exhibit").splitlines()
    claimed = _hex_bytes(
        _read_file(PACKET / (name + ".hex"), "hex exhibit"),
        name + ".hex")
    strict = _exhibit_tuples(lines, start, stop, claimed)
    _require(len(strict) == strict_count,
             "%s: strict %d != %d" % (name, len(strict), strict_count))
    return lines, strict


def objdump_lines(start, stop):
    # Only the three claimed excerpts have an objdump identity; a
    # coerced, reversed or unclaimed range is refused.
    if type(start) is not int or type(stop) is not int:
        raise TypeError("objdump_lines requires exact int start/stop")
    _range_pair(start, stop, "objdump range")
    for name, lo, hi, _strict in EXCERPTS:
        if (lo, hi) == (start, stop):
            lines, strict = _objdump_exhibit(name)
            return lines, len(strict)
    raise ValueError("objdump range is not a claimed excerpt: "
                     "%#x..%#x" % (start, stop))


def strict_count(objdump_path):
    """Strict mnemonic lines in one exhibit: every
    line must be an exact instruction/continuation tiling its
    neighbours and the path is read without following symlinks:
    the old STRICT_RE counter counted any line matching its loose
    pattern and silently ignored the rest, with no tiling against
    the excerpt range or its hex bytes."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    lines = text.splitlines()
    if not lines:
        raise ValueError("objdump exhibit is empty")
    # Tile against the exhibit's own first/last addresses using the
    # merged tuples; claimed-range tiling is _objdump_exhibit's job.
    first = None
    for line in lines:
        first = parse_line(line)
        if first is not None:
            break
        if not _is_header(line):
            break
    if first is None:
        raise ValueError("objdump exhibit has no instruction")
    start = int(first[0], 16)
    # Recover the end from the last instruction/continuation line.
    end = None
    for line in lines:
        cont = _CONT_RE.match(line)
        if cont:
            end = int(cont.group(1), 16) + len(
                _strip_strict(line.split("\t")[1]).split(" "))
            continue
        parsed = parse_line(line)
        if parsed is None:
            if _is_header(line) and end is None:
                continue
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        end = int(parsed[0], 16) + len(parsed[1].split(" "))
    # The claimed hex exhibit is not known from the path alone, so
    # tile the tuples against a zero claim of the right length by
    # checking addresses/lengths through _strict_tuples instead.
    tuples = _strict_tuples(lines)
    if end is None or end <= start:
        raise ValueError("objdump exhibit range is not exact")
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
            _read_file(PACKET / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(raw == claimed,
                 "%s: binary bytes != %s.hex" % (name, name))
        lines, got_strict = objdump_lines(start, stop)
        stored = _decode_text(
            _read_file(PACKET / (name + ".objdump.txt"),
                       "objdump exhibit"),
            "objdump exhibit").splitlines()
        _require(lines == stored,
                 "%s: objdump lines != %s.objdump.txt" % (name, name))
        _require(got_strict == strict,
                 "%s: strict %d != %d" % (name, got_strict, strict))
        _require(strict_count(PACKET / (name + ".objdump.txt"))
                 == strict, "%s: strict_count mismatch" % name)
        total_bytes += stop - start
        total_strict += strict
    print("exhibits ok: %d excerpts, %d bytes, %d strict"
          % (len(EXCERPTS), total_bytes, total_strict))
    return total_bytes, total_strict


def check_key_bytes(data=None):
    if data is None:
        data = _read_file(BIN, "binary")
    data = _data(data, "ELF image")
    for va, hx in KEY_BYTES:
        check(va, bytes.fromhex(hx), "key bytes", data)
    for site, opcode, target, label in KEY_CALLS:
        b = _read_va_from(data, site, 5)
        _require(b[0] == opcode,
                 "%s at %#x: opcode %#x != %#x"
                 % (label, site, b[0], opcode))
        got = site + 5 + struct.unpack("<i", b[1:5])[0]
        _require(got == target,
                 "%s at %#x: target %#x != %#x"
                 % (label, site, got, target))
    for site, length, target, label in RIP_TARGETS:
        b = _read_va_from(data, site, length)
        disp = struct.unpack("<i", b[length - 4:length])[0]
        _require(site + length + disp == target,
                 "%s at %#x: rip target mismatch" % (label, site))
    for site, target, label in LEAS:
        b = _read_va_from(data, site, 7)
        _require(b[1] == 0x8D and b[2] & 0xC7 == 0x05,
                 "%s at %#x: not a rip-relative lea" % (label, site))
        disp = struct.unpack("<i", b[3:7])[0]
        _require(site + 7 + disp == target,
                 "%s at %#x: lea target mismatch" % (label, site))
    print("key bytes ok: %d key sites, %d rel32, %d rip, %d leas"
          % (len(KEY_BYTES), len(KEY_CALLS), len(RIP_TARGETS),
             len(LEAS)))

def scan_targets(text, text_addr, op, target):
    """Whole-.text rel32 census for one target, with the
    image/opcode/target identities exact and a candidate opcode
    in the last four bytes treated as truncated input, not a
    struct.error or a silently wrapped slice."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    if type(op) is not int or (op != 0xE8 and op != 0xE9):
        raise ValueError("census opcode must be exact 0xe8/0xe9: %r"
                         % (op,))
    hits = []
    i = text.find(bytes([op]))
    while i != -1:
        if i + 5 <= len(text):
            rel = struct.unpack("<i", text[i + 1:i + 5])[0]
            if text_addr + i + 5 + rel == target:
                hits.append(text_addr + i)
        i = text.find(bytes([op]), i + 1)
    return hits


def _scan_lea(text, text_addr, target):
    """RIP-relative LEA forms naming target: REX 48, 8d, modrm
    with mod=00 r/m=101, exact 7-byte instruction identity.  The
    single REX form is the original verifier's census semantics,
    preserved exactly (a 4c form is not counted); the scan now
    runs over the .text section the ELF declares, with exact
    identities."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(target, "census target")
    lea = []
    for rex in (0x48,):
        for modrm in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
            pat = bytes([rex, 0x8D, modrm])
            i = text.find(pat)
            while i != -1:
                if i + 7 <= len(text):
                    disp = struct.unpack("<i", text[i + 3:i + 7])[0]
                    if text_addr + i + 7 + disp == target:
                        lea.append(text_addr + i)
                i = text.find(pat, i + 1)
    return sorted(lea)


def _scan_ff15(text, text_addr, slot):
    """FF 15 call sites through one GOT slot, with the original
    verifier's scan semantics preserved exactly: candidates are
    found in order and the search advances two bytes past each
    candidate, so a candidate inside another's displacement is
    not double-counted.  Identities are exact and a candidate in
    the last five bytes is truncated input, not a struct.error."""
    text = _data(text, "census image")
    _va(text_addr, ".text address")
    _va(slot, "GOT slot")
    hits = []
    i = text.find(b"\xff\x15")
    while i != -1:
        if i + 6 <= len(text):
            disp = struct.unpack("<i", text[i + 2:i + 6])[0]
            if text_addr + i + 6 + disp == slot:
                hits.append(text_addr + i)
        i = text.find(b"\xff\x15", i + 2)
    return hits


def _absolute_refs(data, sections, target):
    """Absolute 8-byte references to target in the recorded data
    sections, as (section, VA) pairs.  Every section must be
    present and lie inside the image; the old walk sliced
    unchecked section tuples, so a truncated or re-spelled
    section silently scanned the wrong bytes."""
    data = _data(data, "ELF image")
    _va(target, "census target")
    if type(sections) is not dict:
        raise ValueError("sections table is not exact")
    hits = []
    pat = struct.pack("<Q", target)
    for name in ABS_SECTIONS:
        if name not in sections:
            raise ValueError("ELF image has no %s section" % name)
        addr, off, size, _entsize = sections[name]
        _va(addr, "section address")
        _int(off, "section offset", 0, _U64)
        _int(size, "section size", 0, _U64)
        if off + size > len(data):
            raise ValueError("%s section escapes the image" % name)
        blob = data[off:off + size]
        j = blob.find(pat)
        while j != -1:
            hits.append((name, addr + j))
            j = blob.find(pat, j + 1)
    return hits


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn.  The old
    check regex-parsed readelf output and silently skipped lines
    whose addend field did not parse, never checking the entry
    size or a trailing partial entry."""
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
    """The records identity every check below relies on: exact key
    sets (keys validated as exact text before any sorting, so a
    mixed-key mapping raises ValueError, never a bare TypeError
    from comparing int with str), exact counts and spellings.
    The old verifier never read records.json at all, so a
    re-spelled census/excerpt/relocation record aliased the
    packet it claimed to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['acquire_outcomes', 'base_commit', 'binary', 'caller_fdes', 'census', 'coordinate_system', 'corrections_to_earlier_packets', 'excerpts', 'inviting_prior', 'next_question', 'open_items', 'release_template', 'relocations_relative', 'strings', 'task'], 'records.json')
    _exact_keys(rec['acquire_outcomes'], ['null', 'pair', 'state_128_eq_4'], "records.json['acquire_outcomes']")
    if rec['acquire_outcomes']['null'] != 'log 55-byte gossip string via 0x2d4e9c0, flag rbx+0x163 = 0, teardown without pair':
        raise ValueError("records.json['acquire_outcomes']['null'] is not exact")
    if rec['acquire_outcomes']['pair'] != 'flag rbx+0x163 = 1, copy 16-byte pair to own slot, log node_stream_connection span, install to rbx+0x278, teardown drops own slot via wrapper':
        raise ValueError("records.json['acquire_outcomes']['pair'] is not exact")
    if rec['acquire_outcomes']['state_128_eq_4'] != 'skip acquire, zero pair slot, flag rbx+0x163 = 1, proceed':
        raise ValueError("records.json['acquire_outcomes']['state_128_eq_4'] is not exact")
    if rec['base_commit'] != '8fd8db680ec4bfef40996e5616bce3d5156d0b86':
        raise ValueError("records.json['base_commit'] is not exact")
    _exact_keys(rec['binary'], ['path', 'sha256', 'size'], "records.json['binary']")
    if rec['binary']['path'] != 'artifacts/node/115/hl-node':
        raise ValueError("records.json['binary']['path'] is not exact")
    if rec['binary']['sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("records.json['binary']['sha256'] is not exact")
    if type(rec['binary']['size']) is not int or rec['binary']['size'] != 105896032:
        raise ValueError("records.json['binary']['size'] is not exact")
    _exact_keys(rec['caller_fdes'], ['0x2aa59f0', '0x2aa7750', '0x2ac0f60', '0x2accee0', '0x2ad0db0'], "records.json['caller_fdes']")
    _exact_keys(rec['caller_fdes']['0x2aa59f0'], ['end', 'kind', 'release_field', 'release_sites', 'size'], "records.json['caller_fdes']['0x2aa59f0']")
    if rec['caller_fdes']['0x2aa59f0']['end'] != '0x2aa5eb0':
        raise ValueError("records.json['caller_fdes']['0x2aa59f0']['end'] is not exact")
    if rec['caller_fdes']['0x2aa59f0']['kind'] != 'drop, twin of 0x2aa7750':
        raise ValueError("records.json['caller_fdes']['0x2aa59f0']['kind'] is not exact")
    if rec['caller_fdes']['0x2aa59f0']['release_field'] != 'rbx+0xe8':
        raise ValueError("records.json['caller_fdes']['0x2aa59f0']['release_field'] is not exact")
    if type(rec['caller_fdes']['0x2aa59f0']['release_sites']) is not list or len(rec['caller_fdes']['0x2aa59f0']['release_sites']) != 2:
        raise ValueError("records.json['caller_fdes']['0x2aa59f0']['release_sites'] is not exact")
    if rec['caller_fdes']['0x2aa59f0']['release_sites'][0] != '0x2aa5a79':
        raise ValueError("records.json['caller_fdes']['0x2aa59f0']['release_sites'][0] is not exact")
    if rec['caller_fdes']['0x2aa59f0']['release_sites'][1] != '0x2aa5c2c':
        raise ValueError("records.json['caller_fdes']['0x2aa59f0']['release_sites'][1] is not exact")
    if type(rec['caller_fdes']['0x2aa59f0']['size']) is not int or rec['caller_fdes']['0x2aa59f0']['size'] != 1216:
        raise ValueError("records.json['caller_fdes']['0x2aa59f0']['size'] is not exact")
    _exact_keys(rec['caller_fdes']['0x2aa7750'], ['end', 'kind', 'release_field', 'release_sites', 'size'], "records.json['caller_fdes']['0x2aa7750']")
    if rec['caller_fdes']['0x2aa7750']['end'] != '0x2aa7c10':
        raise ValueError("records.json['caller_fdes']['0x2aa7750']['end'] is not exact")
    if rec['caller_fdes']['0x2aa7750']['kind'] != 'drop, twin of 0x2aa59f0':
        raise ValueError("records.json['caller_fdes']['0x2aa7750']['kind'] is not exact")
    if rec['caller_fdes']['0x2aa7750']['release_field'] != 'rbx+0xe8':
        raise ValueError("records.json['caller_fdes']['0x2aa7750']['release_field'] is not exact")
    if type(rec['caller_fdes']['0x2aa7750']['release_sites']) is not list or len(rec['caller_fdes']['0x2aa7750']['release_sites']) != 2:
        raise ValueError("records.json['caller_fdes']['0x2aa7750']['release_sites'] is not exact")
    if rec['caller_fdes']['0x2aa7750']['release_sites'][0] != '0x2aa77d9':
        raise ValueError("records.json['caller_fdes']['0x2aa7750']['release_sites'][0] is not exact")
    if rec['caller_fdes']['0x2aa7750']['release_sites'][1] != '0x2aa798c':
        raise ValueError("records.json['caller_fdes']['0x2aa7750']['release_sites'][1] is not exact")
    if type(rec['caller_fdes']['0x2aa7750']['size']) is not int or rec['caller_fdes']['0x2aa7750']['size'] != 1216:
        raise ValueError("records.json['caller_fdes']['0x2aa7750']['size'] is not exact")
    _exact_keys(rec['caller_fdes']['0x2ac0f60'], ['body_instructions', 'body_ret', 'end', 'kind', 'release_sites', 'size', 'tail_instructions'], "records.json['caller_fdes']['0x2ac0f60']")
    if type(rec['caller_fdes']['0x2ac0f60']['body_instructions']) is not int or rec['caller_fdes']['0x2ac0f60']['body_instructions'] != 19:
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['body_instructions'] is not exact")
    if rec['caller_fdes']['0x2ac0f60']['body_ret'] != '0x2ac0f8f':
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['body_ret'] is not exact")
    if rec['caller_fdes']['0x2ac0f60']['end'] != '0x2ac0fb0':
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['end'] is not exact")
    if rec['caller_fdes']['0x2ac0f60']['kind'] != 'standalone pair drop wrapper':
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['kind'] is not exact")
    if type(rec['caller_fdes']['0x2ac0f60']['release_sites']) is not list or len(rec['caller_fdes']['0x2ac0f60']['release_sites']) != 1:
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['release_sites'] is not exact")
    if rec['caller_fdes']['0x2ac0f60']['release_sites'][0] != '0x2ac0f70':
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['release_sites'][0] is not exact")
    if type(rec['caller_fdes']['0x2ac0f60']['size']) is not int or rec['caller_fdes']['0x2ac0f60']['size'] != 80:
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['size'] is not exact")
    if type(rec['caller_fdes']['0x2ac0f60']['tail_instructions']) is not int or rec['caller_fdes']['0x2ac0f60']['tail_instructions'] != 8:
        raise ValueError("records.json['caller_fdes']['0x2ac0f60']['tail_instructions'] is not exact")
    _exact_keys(rec['caller_fdes']['0x2accee0'], ['acquire_input', 'acquire_null_target', 'acquire_out', 'acquire_pair_slot', 'acquire_site', 'end', 'kind', 'pair_install', 'release_sites', 'stored_pair_field'], "records.json['caller_fdes']['0x2accee0']")
    if rec['caller_fdes']['0x2accee0']['acquire_input'] != 'r15d':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['acquire_input'] is not exact")
    if rec['caller_fdes']['0x2accee0']['acquire_null_target'] != '0x2ace3c6':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['acquire_null_target'] is not exact")
    if rec['caller_fdes']['0x2accee0']['acquire_out'] != 'rsp+0x180':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['acquire_out'] is not exact")
    if rec['caller_fdes']['0x2accee0']['acquire_pair_slot'] != 'rsp+0x160':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['acquire_pair_slot'] is not exact")
    if rec['caller_fdes']['0x2accee0']['acquire_site'] != '0x2ace0be':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['acquire_site'] is not exact")
    if rec['caller_fdes']['0x2accee0']['end'] != '0x2ad0db0':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['end'] is not exact")
    if rec['caller_fdes']['0x2accee0']['kind'] != 'node-stream-connection handler A, twin of 0x2ad0db0':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['kind'] is not exact")
    if rec['caller_fdes']['0x2accee0']['pair_install'] != 'rbx+0x278':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['pair_install'] is not exact")
    if type(rec['caller_fdes']['0x2accee0']['release_sites']) is not list or len(rec['caller_fdes']['0x2accee0']['release_sites']) != 3:
        raise ValueError("records.json['caller_fdes']['0x2accee0']['release_sites'] is not exact")
    if rec['caller_fdes']['0x2accee0']['release_sites'][0] != '0x2aceb7a':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['release_sites'][0] is not exact")
    if rec['caller_fdes']['0x2accee0']['release_sites'][1] != '0x2acf336':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['release_sites'][1] is not exact")
    if rec['caller_fdes']['0x2accee0']['release_sites'][2] != '0x2ad06c2':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['release_sites'][2] is not exact")
    if rec['caller_fdes']['0x2accee0']['stored_pair_field'] != 'rbx+0x1200':
        raise ValueError("records.json['caller_fdes']['0x2accee0']['stored_pair_field'] is not exact")
    _exact_keys(rec['caller_fdes']['0x2ad0db0'], ['acquire_input', 'acquire_null_target', 'acquire_out', 'acquire_pair_slot', 'acquire_site', 'end', 'kind', 'pair_install', 'release_sites', 'stored_pair_field'], "records.json['caller_fdes']['0x2ad0db0']")
    if rec['caller_fdes']['0x2ad0db0']['acquire_input'] != 'r13d':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['acquire_input'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['acquire_null_target'] != '0x2ad23e7':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['acquire_null_target'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['acquire_out'] != 'rsp+0x150':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['acquire_out'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['acquire_pair_slot'] != 'rsp+0x130':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['acquire_pair_slot'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['acquire_site'] != '0x2ad20da':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['acquire_site'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['end'] != '0x2ad4dc0':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['end'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['kind'] != 'node-stream-connection handler B, twin of 0x2accee0':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['kind'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['pair_install'] != 'rbx+0x278':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['pair_install'] is not exact")
    if type(rec['caller_fdes']['0x2ad0db0']['release_sites']) is not list or len(rec['caller_fdes']['0x2ad0db0']['release_sites']) != 3:
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['release_sites'] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['release_sites'][0] != '0x2ad2b7d':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['release_sites'][0] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['release_sites'][1] != '0x2ad3303':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['release_sites'][1] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['release_sites'][2] != '0x2ad46cf':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['release_sites'][2] is not exact")
    if rec['caller_fdes']['0x2ad0db0']['stored_pair_field'] != 'rbx+0x1200':
        raise ValueError("records.json['caller_fdes']['0x2ad0db0']['stored_pair_field'] is not exact")
    _exact_keys(rec['census'], ['acquire', 'release', 'wrapper_direct_e8_callers'], "records.json['census']")
    _exact_keys(rec['census']['acquire'], ['absolute_data_refs', 'direct_e8_callers', 'e9_tail_jumps', 'got_call_sites', 'got_slot', 'lea_address_taken', 'target'], "records.json['census']['acquire']")
    if type(rec['census']['acquire']['absolute_data_refs']) is not list or len(rec['census']['acquire']['absolute_data_refs']) != 0:
        raise ValueError("records.json['census']['acquire']['absolute_data_refs'] is not exact")
    if type(rec['census']['acquire']['direct_e8_callers']) is not list or len(rec['census']['acquire']['direct_e8_callers']) != 0:
        raise ValueError("records.json['census']['acquire']['direct_e8_callers'] is not exact")
    if type(rec['census']['acquire']['e9_tail_jumps']) is not list or len(rec['census']['acquire']['e9_tail_jumps']) != 0:
        raise ValueError("records.json['census']['acquire']['e9_tail_jumps'] is not exact")
    if type(rec['census']['acquire']['got_call_sites']) is not list or len(rec['census']['acquire']['got_call_sites']) != 2:
        raise ValueError("records.json['census']['acquire']['got_call_sites'] is not exact")
    if rec['census']['acquire']['got_call_sites'][0] != '0x2ace0be':
        raise ValueError("records.json['census']['acquire']['got_call_sites'][0] is not exact")
    if rec['census']['acquire']['got_call_sites'][1] != '0x2ad20da':
        raise ValueError("records.json['census']['acquire']['got_call_sites'][1] is not exact")
    if rec['census']['acquire']['got_slot'] != '0x64e7338':
        raise ValueError("records.json['census']['acquire']['got_slot'] is not exact")
    if type(rec['census']['acquire']['lea_address_taken']) is not list or len(rec['census']['acquire']['lea_address_taken']) != 0:
        raise ValueError("records.json['census']['acquire']['lea_address_taken'] is not exact")
    if rec['census']['acquire']['target'] != '0x4fac710':
        raise ValueError("records.json['census']['acquire']['target'] is not exact")
    _exact_keys(rec['census']['release'], ['absolute_data_refs', 'direct_e8_callers', 'e9_tail_jumps', 'got_call_sites', 'got_slot', 'lea_address_taken', 'target'], "records.json['census']['release']")
    if type(rec['census']['release']['absolute_data_refs']) is not list or len(rec['census']['release']['absolute_data_refs']) != 0:
        raise ValueError("records.json['census']['release']['absolute_data_refs'] is not exact")
    if type(rec['census']['release']['direct_e8_callers']) is not list or len(rec['census']['release']['direct_e8_callers']) != 0:
        raise ValueError("records.json['census']['release']['direct_e8_callers'] is not exact")
    if type(rec['census']['release']['e9_tail_jumps']) is not list or len(rec['census']['release']['e9_tail_jumps']) != 0:
        raise ValueError("records.json['census']['release']['e9_tail_jumps'] is not exact")
    if type(rec['census']['release']['got_call_sites']) is not list or len(rec['census']['release']['got_call_sites']) != 11:
        raise ValueError("records.json['census']['release']['got_call_sites'] is not exact")
    if rec['census']['release']['got_call_sites'][0] != '0x2aa5a79':
        raise ValueError("records.json['census']['release']['got_call_sites'][0] is not exact")
    if rec['census']['release']['got_call_sites'][1] != '0x2aa5c2c':
        raise ValueError("records.json['census']['release']['got_call_sites'][1] is not exact")
    if rec['census']['release']['got_call_sites'][2] != '0x2aa77d9':
        raise ValueError("records.json['census']['release']['got_call_sites'][2] is not exact")
    if rec['census']['release']['got_call_sites'][3] != '0x2aa798c':
        raise ValueError("records.json['census']['release']['got_call_sites'][3] is not exact")
    if rec['census']['release']['got_call_sites'][4] != '0x2ac0f70':
        raise ValueError("records.json['census']['release']['got_call_sites'][4] is not exact")
    if rec['census']['release']['got_call_sites'][5] != '0x2aceb7a':
        raise ValueError("records.json['census']['release']['got_call_sites'][5] is not exact")
    if rec['census']['release']['got_call_sites'][6] != '0x2acf336':
        raise ValueError("records.json['census']['release']['got_call_sites'][6] is not exact")
    if rec['census']['release']['got_call_sites'][7] != '0x2ad06c2':
        raise ValueError("records.json['census']['release']['got_call_sites'][7] is not exact")
    if rec['census']['release']['got_call_sites'][8] != '0x2ad2b7d':
        raise ValueError("records.json['census']['release']['got_call_sites'][8] is not exact")
    if rec['census']['release']['got_call_sites'][9] != '0x2ad3303':
        raise ValueError("records.json['census']['release']['got_call_sites'][9] is not exact")
    if rec['census']['release']['got_call_sites'][10] != '0x2ad46cf':
        raise ValueError("records.json['census']['release']['got_call_sites'][10] is not exact")
    if rec['census']['release']['got_slot'] != '0x64e7290':
        raise ValueError("records.json['census']['release']['got_slot'] is not exact")
    if type(rec['census']['release']['lea_address_taken']) is not list or len(rec['census']['release']['lea_address_taken']) != 0:
        raise ValueError("records.json['census']['release']['lea_address_taken'] is not exact")
    if rec['census']['release']['target'] != '0x4fb52e0':
        raise ValueError("records.json['census']['release']['target'] is not exact")
    if type(rec['census']['wrapper_direct_e8_callers']) is not list or len(rec['census']['wrapper_direct_e8_callers']) != 12:
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][0] != '0x2aa5d0e':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][0] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][1] != '0x2aa5e20':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][1] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][2] != '0x2aa5e84':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][2] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][3] != '0x2aa7a6e':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][3] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][4] != '0x2aa7b80':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][4] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][5] != '0x2aa7be4':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][5] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][6] != '0x2acfb35':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][6] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][7] != '0x2acffc8':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][7] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][8] != '0x2ad0d77':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][8] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][9] != '0x2ad3b5a':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][9] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][10] != '0x2ad3ff0':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][10] is not exact")
    if rec['census']['wrapper_direct_e8_callers'][11] != '0x2ad4d7e':
        raise ValueError("records.json['census']['wrapper_direct_e8_callers'][11] is not exact")
    if rec['coordinate_system'] != '.text file offset = VA - 0x1000; .data.rel.ro/.got file offset = VA - 0x2000; .rodata file offset = VA':
        raise ValueError("records.json['coordinate_system'] is not exact")
    if rec['corrections_to_earlier_packets'] != 'none':
        raise ValueError("records.json['corrections_to_earlier_packets'] is not exact")
    _exact_keys(rec['excerpts'], ['acquire_a', 'release_a', 'wrapper'], "records.json['excerpts']")
    _exact_keys(rec['excerpts']['acquire_a'], ['bytes', 'end', 'sha256_prefix', 'start', 'strict_instructions'], "records.json['excerpts']['acquire_a']")
    if type(rec['excerpts']['acquire_a']['bytes']) is not int or rec['excerpts']['acquire_a']['bytes'] != 97:
        raise ValueError("records.json['excerpts']['acquire_a']['bytes'] is not exact")
    if rec['excerpts']['acquire_a']['end'] != '0x2ace0ec':
        raise ValueError("records.json['excerpts']['acquire_a']['end'] is not exact")
    if rec['excerpts']['acquire_a']['sha256_prefix'] != '7f432b11ab5e9902':
        raise ValueError("records.json['excerpts']['acquire_a']['sha256_prefix'] is not exact")
    if rec['excerpts']['acquire_a']['start'] != '0x2ace08b':
        raise ValueError("records.json['excerpts']['acquire_a']['start'] is not exact")
    if type(rec['excerpts']['acquire_a']['strict_instructions']) is not int or rec['excerpts']['acquire_a']['strict_instructions'] != 15:
        raise ValueError("records.json['excerpts']['acquire_a']['strict_instructions'] is not exact")
    _exact_keys(rec['excerpts']['release_a'], ['bytes', 'end', 'sha256_prefix', 'start', 'strict_instructions'], "records.json['excerpts']['release_a']")
    if type(rec['excerpts']['release_a']['bytes']) is not int or rec['excerpts']['release_a']['bytes'] != 78:
        raise ValueError("records.json['excerpts']['release_a']['bytes'] is not exact")
    if rec['excerpts']['release_a']['end'] != '0x2aceba0':
        raise ValueError("records.json['excerpts']['release_a']['end'] is not exact")
    if rec['excerpts']['release_a']['sha256_prefix'] != '3829304c6bd87d30':
        raise ValueError("records.json['excerpts']['release_a']['sha256_prefix'] is not exact")
    if rec['excerpts']['release_a']['start'] != '0x2aceb52':
        raise ValueError("records.json['excerpts']['release_a']['start'] is not exact")
    if type(rec['excerpts']['release_a']['strict_instructions']) is not int or rec['excerpts']['release_a']['strict_instructions'] != 11:
        raise ValueError("records.json['excerpts']['release_a']['strict_instructions'] is not exact")
    _exact_keys(rec['excerpts']['wrapper'], ['bytes', 'end', 'sha256_prefix', 'start', 'strict_instructions'], "records.json['excerpts']['wrapper']")
    if type(rec['excerpts']['wrapper']['bytes']) is not int or rec['excerpts']['wrapper']['bytes'] != 80:
        raise ValueError("records.json['excerpts']['wrapper']['bytes'] is not exact")
    if rec['excerpts']['wrapper']['end'] != '0x2ac0fb0':
        raise ValueError("records.json['excerpts']['wrapper']['end'] is not exact")
    if rec['excerpts']['wrapper']['sha256_prefix'] != '44b9bd761d3feccc':
        raise ValueError("records.json['excerpts']['wrapper']['sha256_prefix'] is not exact")
    if rec['excerpts']['wrapper']['start'] != '0x2ac0f60':
        raise ValueError("records.json['excerpts']['wrapper']['start'] is not exact")
    if type(rec['excerpts']['wrapper']['strict_instructions']) is not int or rec['excerpts']['wrapper']['strict_instructions'] != 27:
        raise ValueError("records.json['excerpts']['wrapper']['strict_instructions'] is not exact")
    if rec['inviting_prior'] != '#200 (completion callers)':
        raise ValueError("records.json['inviting_prior'] is not exact")
    if rec['next_question'] != 'Decode the free target 0x5a8e3c0 and its sibling field drops (0x5a8c9f0, 0x5a8c110): what deallocation family frees the pair at refcount zero, and what happens to the freed memory?':
        raise ValueError("records.json['next_question'] is not exact")
    if type(rec['open_items']) is not list or len(rec['open_items']) != 5:
        raise ValueError("records.json['open_items'] is not exact")
    if rec['open_items'][0] != 'free target 0x5a8e3c0 internals and sibling drops 0x5a8c9f0, 0x5a8c110':
        raise ValueError("records.json['open_items'][0] is not exact")
    if rec['open_items'][1] != 'delegates 0x51f3e20 and 0x57ec1b0 (from #200)':
        raise ValueError("records.json['open_items'][1] is not exact")
    if rec['open_items'][2] != 'unwind callee 0x1680cab (from #200)':
        raise ValueError("records.json['open_items'][2] is not exact")
    if rec['open_items'][3] != 'installer of the rbx+0x1200 stored pair':
        raise ValueError("records.json['open_items'][3] is not exact")
    if rec['open_items'][4] != 'meaning of state byte rbx+0x128 == 4':
        raise ValueError("records.json['open_items'][4] is not exact")
    if rec['release_template'] != 'call release via GOT 0x64e7290, lock dec [P], call free via GOT 0x64e7278 iff decremented value is zero':
        raise ValueError("records.json['release_template'] is not exact")
    _exact_keys(rec['relocations_relative'], ['0x64e7208', '0x64e7270', '0x64e7278', '0x64e7290', '0x64e7338'], "records.json['relocations_relative']")
    if rec['relocations_relative']['0x64e7208'] != '0x5a8c110':
        raise ValueError("records.json['relocations_relative']['0x64e7208'] is not exact")
    if rec['relocations_relative']['0x64e7270'] != '0x5a8c9f0':
        raise ValueError("records.json['relocations_relative']['0x64e7270'] is not exact")
    if rec['relocations_relative']['0x64e7278'] != '0x5a8e3c0':
        raise ValueError("records.json['relocations_relative']['0x64e7278'] is not exact")
    if rec['relocations_relative']['0x64e7290'] != '0x4fb52e0':
        raise ValueError("records.json['relocations_relative']['0x64e7290'] is not exact")
    if rec['relocations_relative']['0x64e7338'] != '0x4fac710':
        raise ValueError("records.json['relocations_relative']['0x64e7338'] is not exact")
    _exact_keys(rec['strings'], ['0x60567b', '0x6056b2', '0x605781'], "records.json['strings']")
    if rec['strings']['0x60567b'] != 'closing gossip stream because peer is already connected':
        raise ValueError("records.json['strings']['0x60567b'] is not exact")
    if rec['strings']['0x6056b2'] != 'node_stream_connection':
        raise ValueError("records.json['strings']['0x6056b2'] is not exact")
    if rec['strings']['0x605781'] != 'dropping connection after sending abci state':
        raise ValueError("records.json['strings']['0x605781'] is not exact")
    if rec['task'] != 'RE-001-node115-lu-acquire-release-callers':
        raise ValueError("records.json['task'] is not exact")
    return rec



def check_census(data):
    data = _data(data, "ELF image")
    sections = _sections(data)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    text = data[text_off:text_off + text_size]
    rec = _validate_records(
        _read_records(_read_file(PACKET / "records.json",
                                 "records.json")))
    for target, (want_e8, want_e9) in CENSUS.items():
        e8 = scan_targets(text, text_addr, 0xE8, target)
        _require(e8 == want_e8,
                 "census E8 %#x: %s" % (target, [hex(x) for x in e8]))
        e9 = scan_targets(text, text_addr, 0xE9, target)
        _require(e9 == want_e9,
                 "census E9 %#x: %s" % (target, [hex(x) for x in e9]))
        lea = _scan_lea(text, text_addr, target)
        _require(not lea,
                 "census LEA %#x: %s" % (target, [hex(x) for x in lea]))
        absolute = _absolute_refs(data, sections, target)
        _require(not absolute,
                 "census absolute %#x: %s" % (target, absolute))
    # The wrapper's direct E8 callers are exactly the recorded
    # twelve, each inside its recorded caller FDE.
    w_hits = scan_targets(text, text_addr, 0xE8, WRAPPER)
    _require(w_hits == [site for site, _fde in WRAPPER_CALLERS],
             "wrapper E8 callers: %s" % [hex(x) for x in w_hits])
    _require(rec["census"]["wrapper_direct_e8_callers"] ==
             ["%#x" % site for site, _fde in WRAPPER_CALLERS],
             "records wrapper callers are not exact")
    for name, slot in (("acquire", ACQ_SLOT), ("release", REL_SLOT)):
        _require(rec["census"][name]["got_call_sites"] ==
                 ["%#x" % va for va, _hx, got_slot, got_name
                  in GOT_SPOTS if got_name == name
                  and got_slot == slot],
                 "records %s GOT sites are not exact" % name)
    # Log/span strings at their rodata VAs (file offset = VA).
    for va, want in STRINGS:
        _require(va + len(want) <= len(data)
                 and data[va:va + len(want)] == want,
                 "string at %#x mismatch" % va)
    entries = _rela_entries(data)
    _require(len(entries) == 60723,
             ".rela.dyn entry count is not exact")
    rela = parse_rela_relative(data)
    for slot, target in RELA_SLOTS.items():
        _require(rela.get(slot) == target,
                 "slot %#x relocation is not exact" % slot)
    _require(rec["relocations_relative"] == {
        "0x64e7208": "0x5a8c110", "0x64e7270": "0x5a8c9f0",
        "0x64e7278": "0x5a8e3c0", "0x64e7290": "0x4fb52e0",
        "0x64e7338": "0x4fac710"},
        "records relocations are not exact")
    print("census ok: acquire/release 0 E8/E9/LEA/absolute, "
          "13 GOT sites (2 acquire, 11 release), 12 wrapper "
          "callers, 3 strings, 3 slots exact, %d rela entries"
          % len(entries))










def check_manifest():
    # Read and recompute the MANIFEST ourselves: the old check
    # split each line on two spaces unchecked (bare ValueError on
    # a malformed one), followed symlinks, let paths escape the
    # packet, and compared only the entry count, never the
    # recorded order or set.
    entries = _manifest_entries(_decode_text(
        _read_file(PACKET / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    _require([name for _d, name in entries] == MANIFEST_NAMES,
             "MANIFEST entries are not the recorded twelve")
    for digest, name in entries:
        path = Path(os.path.normpath(PACKET / name))
        if os.path.commonpath([str(REPO), str(path)]) != str(REPO):
            raise ValueError("MANIFEST entry escapes the repo: %r"
                             % (name,))
        got = hashlib.sha256(
            _read_file(path, "MANIFEST entry")).hexdigest()
        _require(got == digest, "MANIFEST digest mismatch: %s" % name)
    print("MANIFEST ok: %d/%d entries"
          % (len(entries), len(MANIFEST_NAMES)))


def main(argv=()):
    if (type(argv) is not list and type(argv) is not tuple) or argv:
        print("usage: python3 tools/" + os.path.basename(__file__),
              file=sys.stderr)
        return 2
    try:
        _validate_tables()
        data = check_binary()
        nbytes, nstrict = check_excerpts(data)
        check_key_bytes(data)
        check_census(data)
        check_manifest()
    except ValueError as exc:
        print("FAIL: %s" % exc)
        return 1
    print("verifier: all checks passed (%d excerpts, %d bytes, "
          "%d strict, census 0 E8/E9/LEA/absolute for "
          "acquire/release, 13 GOT sites, 12 wrapper callers, "
          "MANIFEST %d entries)"
          % (len(EXCERPTS), nbytes, nstrict, len(MANIFEST_NAMES)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
