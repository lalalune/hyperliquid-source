#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-grow-build.

Checks the node #115 binary (never executed) against the packet:
binary digest/size, FDE bytes and hashes, body/tail splits, ret bytes,
pinned opcode sites, GOT relocations, panic Locations, direct-caller
census (with displacement recomputation), claimed-range disjointness
from packets #183-#196, and packet/records agreement.
Returns exit 0 only when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose regexes and unchecked
slices (the old verifier never parsed the ELF sections or
.eh_frame -- FDE bounds came from constants -- assumed the
va - 0x1000 / va - 0x2000 / .rodata VA == offset mappings,
compared the packet hex as a stripped string so an upper-case,
spaced or re-wrapped spelling was never refused as a spelling
-- the recorded spelling here is one line of lowercase unspaced
hex with one trailing newline, preserved exactly -- counted
objdump instructions with a regex that silently dropped
malformed lines and never checked the stored exhibits' byte
columns, addresses or tiling against the hex, parsed GOT
relocations out of `readelf -r` text letting a duplicate offset
overwrite an earlier entry, agreed records.json only on sizes
and instruction counts, never checked the MANIFEST, and opened
every file by path following symlinks).  The six exhibits are
the whole FDEs, pairwise disjoint (grow 0x5155ec0..0x5156053,
403 bytes, 94 instructions, body ret 0x5155fdd; build
0x4cbd730..0x4cbdcb0, 1408 bytes, 292 instructions, body ret
0x4cbdbe0; iter 0x4d58320..0x4d5845a, 314 bytes, 93
instructions, rets 0x4d5842e/0x4d58459; drain
0x5b9f6f0..0x5b9f898, 424 bytes, 121 instructions, ret
0x5b9f83f; sort_small 0x53ef680..0x53ef73c, 188 bytes, 50
instructions, early ret 0x53ef692; sort_large_wrap
0x4f3fd80..0x4f3fe90, 272 bytes, 74 instructions, ret
0x4f3fe52; 3009 bytes / 724 instructions in all), each required
to be an .eh_frame FDE exactly and disjoint from the thirteen
prior claimed ranges; the exhibited calls (grow 4 direct + 5
GOT, build 3 + 12, iter 0, drain 1 + 4, sort_small 0,
sort_large_wrap 3 + 5), jumps (10/43/11/14/8/6, all internal),
rets and nop counts (0/5/1/1/1/0) are read from tiled objdump
rows whose byte columns match the hex exhibits; the fourteen
recorded E8 caller sites have their displacements recomputed,
the seven GOT slots and three panic Locations are read from
.rela.dyn in-process (60723 entries), no .rela.dyn addend names
the grow/build/iter/drain FDE starts, as recorded, and
records.json is validated exactly (float/null/bool spellings
refused; this packet records no such fact).  fail(), txt() and
dr() keep their exact merged shapes; parse_objdump(path) keeps
its [(addr, mnemonic-text)] shape over strict lines read
without following symlinks; main() takes no argv, prints the
same success line, returns 0 only when every check (including
the eighteen-entry MANIFEST) passes and fails through fail()
otherwise, exactly as the original.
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
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
FDE_NAMES = ("grow", "build", "iter", "drain", "sort_small",
             "sort_large_wrap")
# Exhibited shape read from the tiled objdump rows.
DIRECT_CALLS = {
    "grow": ((0x5155EE9, 0x5B9F6F0), (0x5155F89, 0x4CBD730),
             (0x5155FF4, 0x53EF680), (0x515604E, 0x63F0A50)),
    "build": ((0x4CBD88B, 0x4D58320), (0x4CBDBCB, 0x4C93C20),
              (0x4CBDCA9, 0x63F0A50)),
    "iter": (),
    "drain": ((0x5B9F893, 0x63F0A50),),
    "sort_small": (),
    "sort_large_wrap": ((0x4F3FE21, 0x4F6D1E0), (0x4F3FE70, 0x63F0A50),
                        (0x4F3FE8B, 0x63F0A50)),
}
GOT_CALLS = {
    "grow": ((0x5155F1F, 0x64DF480), (0x5155FC9, 0x64DF4A0),
             (0x5156008, 0x64DF490), (0x515601B, 0x64EBAE0),
             (0x5156045, 0x64DF4A0)),
    "build": ((0x4CBD8F0, 0x64DF480), (0x4CBD94A, 0x64DF480),
              (0x4CBD985, 0x64DF480), (0x4CBDB40, 0x64DF4A0),
              (0x4CBDBFD, 0x64DF490), (0x4CBDC18, 0x64DF730),
              (0x4CBDC28, 0x64DF490), (0x4CBDC43, 0x64DF730),
              (0x4CBDC55, 0x64DF490), (0x4CBDC64, 0x64DF830),
              (0x4CBDC78, 0x64DF4A0), (0x4CBDCA0, 0x64DF4A0)),
    "iter": (),
    "drain": ((0x5B9F722, 0x64DF498), (0x5B9F739, 0x64DF480),
              (0x5B9F81D, 0x64DF4A0), (0x5B9F88A, 0x64DF4A0)),
    "sort_small": (),
    "sort_large_wrap": ((0x4F3FDEA, 0x64DF498), (0x4F3FDF9, 0x64DF480),
                        (0x4F3FE3C, 0x64DF4A0), (0x4F3FE5B, 0x64DF498),
                        (0x4F3FE82, 0x64DF4A0)),
}
JUMP_COUNTS = {"grow": 10, "build": 43, "iter": 11, "drain": 14,
               "sort_small": 8, "sort_large_wrap": 6}
RET_SITES = {"grow": (0x5155FDD,), "build": (0x4CBDBE0,),
             "iter": (0x4D5842E, 0x4D58459), "drain": (0x5B9F83F,),
             "sort_small": (0x53EF692,),
             "sort_large_wrap": (0x4F3FE52,)}
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "grow.hex", "grow.objdump.txt",
    "build.hex", "build.objdump.txt",
    "iter.hex", "iter.objdump.txt",
    "drain.hex", "drain.objdump.txt",
    "sort_small.hex", "sort_small.objdump.txt",
    "sort_large_wrap.hex", "sort_large_wrap.objdump.txt",
    "../../../tools/node115_lu_grow_build.py",
    "../../../tests/test_node115_lu_grow_build.py",
    "../../../tests/test_node115_lu_grow_build_identity.py",
]

BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = 105896032

PACKET_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..",
    "research", "work-items", "RE-001-node115-lu-grow-build")

# name -> (start, end, ret or None, full sha, body sha or None)
FDES = {
    "grow": (0x5155EC0, 0x5156053, 0x5155FDD,
             "3ed34fc96c72a81a93bbc728b4c59dd56086fa7e2b31295e276175b79674fe58",
             "d39f3dda5f79e649a6f8b57065675f2467d9611f17e407bf553386067b7c74d8"),
    "build": (0x4CBD730, 0x4CBDCB0, 0x4CBDBE0,
              "b5f3e07d7c0da9d0fa6ec9e7e0973f768fce220a279cbf386c1fe9a368996bbc",
              "f22415432c1f16a1dbf5fa678c9da1c96d0ce22bbda8586da1632452c75d24a3"),
    "iter": (0x4D58320, 0x4D5845A, None,
             "b14162b03a5aaa422626b6e82e239daa1377f9b9d32cf4033e8a4d693d4f3b88",
             None),
    "drain": (0x5B9F6F0, 0x5B9F898, 0x5B9F83F,
              "df31a2f3aa27f8d54c6a49a055670b67ec3b00a85e93788c6b4c180c5ce1bfc7",
              "1ed4e60164b5060a72d661ee104d063d922a27a43fca9a6a5227d9c965b84e78"),
    "sort_small": (0x53EF680, 0x53EF73C, None,
                   "f3e884289978335f149eab5415e89aad3b37193d7a40426a402e0d4e78aba985",
                   None),
    "sort_large_wrap": (0x4F3FD80, 0x4F3FE90, 0x4F3FE52,
                        "d5bb2e20816db3d19088314d4c1445e22c81e78a5695e4796a51654b20e0d9d4",
                        None),
}

# (address, exact bytes) pinned opcode sites
BYTE_CHECKS = [
    (0x4DCD0BD, "e8 fe 8d 38 00"),   # flag helper -> grow
    (0x5155EE9, "e8 02 98 a4 00"),   # grow -> drain
    (0x5155F1A, "bf e8 00 00 00"),   # grow leaf alloc 232
    (0x5155FDE, "49 83 ff 15"),      # grow sort dispatch cmp len,21
    (0x5155FF4, "e8 87 96 29 00"),   # grow -> small sort
    (0x515601B, "ff 15 bf 5a 39 01"),  # grow -> large sort GOT
    (0x5155F89, "e8 a2 77 b6 ff"),   # grow -> build
    (0x5155F75, "c6 44 24 70 03"),   # grow range flag byte 3
    (0x4CBD88B, "e8 90 aa 09 00"),   # build -> iterator
    (0x4CBD896, "41 80 fe 02"),      # build flag == 2 check
    (0x4CBD8B1, "48 83 f8 0b"),      # build count == 11 check
    (0x4CBDBCB, "e8 50 60 fd ff"),   # build post-pass -> redistribute-left
    (0x4D58342, "80 fa 03"),         # iterator state == 3 check
    (0x4D5841C, "c6 46 30 02"),      # iterator state = 2
    (0x4D58422, "c6 46 30 03"),      # iterator state = 3 (end path)
    (0x4D58426, "c6 40 10 02"),      # iterator out flag = 2
    (0x53EF6D7, "41 0f c8"),         # small sort bswap
    (0x53EF6DA, "0f ce"),            # small sort bswap
    (0x4F3FDA6, "41 bc 15 16 05 00"),  # large wrapper min bound 333333
    (0x4F3FDB7, "49 81 fc ab 00 00 00"),  # large wrapper heap threshold 171
    (0x5B9F823, "4c 89 2b"),         # drain out length
    (0x5B9F826, "4c 89 7b 08"),      # drain out buffer
    (0x5B9F82A, "4c 89 63 10"),      # drain out count
]

# (call site, expected target) — displacement recomputed
E8_CALLERS = {
    0x4DCD0BD: 0x5155EC0,
    0x5155EE9: 0x5B9F6F0,
    0x5155F89: 0x4CBD730,
    0x5155FF4: 0x53EF680,
    0x515D223: 0x4CBD730,
    0x4CBD88B: 0x4D58320,
    0x4CBDBCB: 0x4C93C20,
    0x4F3FE21: 0x4F6D1E0,
    0x4DE6306: 0x53EF680,
    0x515D28E: 0x53EF680,
    0x4E6C40D: 0x4F6D1E0,
    0x4D2497B: 0x4C93C20,
    0x4D24F12: 0x4C93C20,
    0x4D24967: 0x4CA2500,
}

# GOT slot -> expected relocation addend (hex, no 0x)
GOT_CHECKS = {
    0x64DF480: "6355830",
    0x64DF490: "141e251",
    0x64DF498: "141e264",
    0x64DF4A0: "635de30",
    0x64DF730: "1680e60",
    0x64DF830: "1680c10",
    0x64EBAE0: "4f3fd80",
}

# Location struct VA -> (file string VA, file len, line, col)
LOCATIONS = {
    0x649A468: (0x4344F8, 91, 367, 9),
    0x649A4E0: (0x4344F8, 91, 698, 9),
    0x649A4F8: (0x4344F8, 91, 240, 77),
}

# (message VA, length, expected bytes prefix)
MESSAGES = [
    (0x913338, 25, b"assertion failed: len > 0"),
    (0x4585C0, 32, b"assertion failed: idx < CAPACITY"),
]

# Prior packets' claimed FDE ranges (#185, #187-#196, exact sizes only) —
# new claims must not overlap
PRIOR_RANGES = [
    (0x5CF3B90, 0x5CF3B90 + 162),    # #185 coop
    (0x5CFC310, 0x5CFC310 + 195),    # #185 proceed
    (0x5CFD8C0, 0x5CFD8C0 + 209),    # #187 wake
    (0x5BB42E0, 0x5BB42E0 + 899),    # #188 park
    (0x5BB6790, 0x5BB6790 + 329),    # #189 contention helper
    (0x5BB2440, 0x5BB2440 + 4525),   # #190 timed wait
    (0x5BB3CA0, 0x5BB3CA0 + 417),    # #191 timeout handler
    (0x5BB1A60, 0x5BB1A60 + 1706),   # #192 RwLock read wait
    (0x5BB35F0, 0x5BB35F0 + 1700),   # #193 grant-wake
    (0x4FB52E0, 0x4FB52E0 + 341),    # #194 gate-release
    (0x4DCCF20, 0x4DCCF20 + 992),    # #195 flag helper
    (0x4DA86A0, 0x4DA86A0 + 443),    # #195 completion helper
    (0x4D24790, 0x4D24790 + 2008),   # #196 leaf op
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
        # an FDE byte count, 1408.0 is not a build byte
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
    _path(PACKET_DIR, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", BINARY_SHA256):
        raise ValueError("expected binary digest is not exact")
    _int(BINARY_SIZE, "expected binary size", 1, _U64)
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8, 60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    _exact_keys(FDES, list(FDE_NAMES), "FDES")
    spans = []
    for name in FDE_NAMES:
        row = FDES[name]
        if type(row) is not tuple or len(row) != 5:
            raise ValueError("FDES table is not exact")
        start, end, ret, full_sha, body_sha = row
        _range_pair(start, end, "FDE range")
        if ret is not None:
            _va(ret, "FDE ret")
            if not start <= ret < end:
                raise ValueError("FDE ret is outside the FDE")
        if type(full_sha) is not str or not _DIGEST_RE.match(full_sha):
            raise ValueError("FDE digest is not exact")
        if body_sha is not None and (type(body_sha) is not str
                                     or not _DIGEST_RE.match(body_sha)):
            raise ValueError("FDE body digest is not exact")
        spans.append((start, end))
    if [FDES[name][0] for name in FDE_NAMES] != [
            0x5155EC0, 0x4CBD730, 0x4D58320, 0x5B9F6F0, 0x53EF680,
            0x4F3FD80]:
        raise ValueError("FDES table is not exact")
    spans.sort()
    for (lo, hi), (next_lo, _next_hi) in zip(spans, spans[1:]):
        if hi > next_lo:
            raise ValueError("claimed FDEs overlap")
    if sum(FDES[name][1] - FDES[name][0] for name in FDE_NAMES) != 3009:
        raise ValueError("FDE byte total is not exact")
    if type(BYTE_CHECKS) is not list or len(BYTE_CHECKS) != 23:
        raise ValueError("BYTE_CHECKS table is not exact")
    for addr, hexs in BYTE_CHECKS:
        _va(addr, "pinned site")
        if type(hexs) is not str or not re.fullmatch(
                r"[0-9a-f]{2}(?: [0-9a-f]{2})*", hexs):
            raise ValueError("BYTE_CHECKS table is not exact")
    if type(E8_CALLERS) is not dict:
        raise ValueError("E8_CALLERS table is not exact")
    if len(E8_CALLERS) != 14:
        raise ValueError("E8_CALLERS table is not exact")
    for site, target in E8_CALLERS.items():
        _va(site, "E8 caller site"); _va(target, "E8 caller target")
    if type(GOT_CHECKS) is not dict:
        raise ValueError("GOT_CHECKS table is not exact")
    if len(GOT_CHECKS) != 7:
        raise ValueError("GOT_CHECKS table is not exact")
    for slot, addend in GOT_CHECKS.items():
        _va(slot, "GOT slot")
        if type(addend) is not str or not re.fullmatch(r"[0-9a-f]+",
                                                       addend):
            raise ValueError("GOT_CHECKS table is not exact")
    if type(LOCATIONS) is not dict:
        raise ValueError("LOCATIONS table is not exact")
    if len(LOCATIONS) != 3:
        raise ValueError("LOCATIONS table is not exact")
    for struct_va, row in LOCATIONS.items():
        _va(struct_va, "Location struct")
        if type(row) is not tuple or len(row) != 4:
            raise ValueError("LOCATIONS table is not exact")
        _va(row[0], "Location file")
        _int(row[1], "Location file length", 1, _U64)
        _int(row[2], "Location line", 1, _U64)
        _int(row[3], "Location column", 1, _U64)
    if type(MESSAGES) is not list or len(MESSAGES) != 2:
        raise ValueError("MESSAGES table is not exact")
    for va, length, prefix in MESSAGES:
        _va(va, "message address")
        _int(length, "message length", 1, _U64)
        if type(prefix) is not bytes or len(prefix) != length:
            raise ValueError("MESSAGES table is not exact")
    if type(PRIOR_RANGES) is not list or len(PRIOR_RANGES) != 13:
        raise ValueError("PRIOR_RANGES table is not exact")
    for lo, hi in PRIOR_RANGES:
        _range_pair(lo, hi, "prior claimed range")
    for table, what in ((DIRECT_CALLS, "direct call"),
                        (GOT_CALLS, "GOT call")):
        _exact_keys(table, list(FDE_NAMES), what + " table")
        for name in FDE_NAMES:
            sites = table[name]
            if type(sites) is not tuple:
                raise ValueError(what + " table is not exact")
            for site, target in sites:
                _va(site, what + " site"); _va(target, what + " target")
                if not FDES[name][0] <= site < FDES[name][1]:
                    raise ValueError(what + " site is outside the FDE")
    if [len(DIRECT_CALLS[name]) for name in FDE_NAMES] != [4, 3, 0, 1, 0, 3]:
        raise ValueError("exhibited direct call table is not exact")
    if [len(GOT_CALLS[name]) for name in FDE_NAMES] != [5, 12, 0, 4, 0, 5]:
        raise ValueError("exhibited GOT call table is not exact")
    _exact_keys(JUMP_COUNTS, list(FDE_NAMES), "jump table")
    if [JUMP_COUNTS[name] for name in FDE_NAMES] != [10, 43, 11, 14, 8, 6]:
        raise ValueError("jump table is not exact")
    _exact_keys(RET_SITES, list(FDE_NAMES), "ret table")
    for name in FDE_NAMES:
        if type(RET_SITES[name]) is not tuple or not RET_SITES[name]:
            raise ValueError("ret table is not exact")
        for ret in RET_SITES[name]:
            _va(ret, "ret site")
            if not FDES[name][0] <= ret < FDES[name][1]:
                raise ValueError("ret site is outside the FDE")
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
    raise AssertionError(msg)


def txt(va, n, data):
    # bool/float/str va or n, va below .text, or negative n silently
    # sliced tail bytes (or a 1-byte bool length) instead of failing.
    if type(va) is not int or type(n) is not int:
        raise TypeError('txt requires exact int va and n')
    if va < 0x1000 or n < 0:
        raise ValueError('txt requires va >= 0x1000 and n >= 0')
    off = va - 0x1000
    return data[off:off + n]


def dr(va, n, data):
    if type(va) is not int or type(n) is not int:
        raise TypeError('dr requires exact int va and n')
    if va < 0x2000 or n < 0:
        raise ValueError('dr requires va >= 0x2000 and n >= 0')
    off = va - 0x2000
    return data[off:off + n]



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


def _sections(data):
    """ELF sections plus the header identity the mappings rely on."""
    data = _data(data, "ELF image")
    sections = _elf_sections(data)
    machine, version = struct.unpack_from("<HI", data, 18)
    if machine != 62 or version != 1:
        raise ValueError("ELF image is not x86-64 v1")
    for needed in (".text", ".eh_frame", ".rela.dyn", ".rodata"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    # The old verifier hard-coded the va - 0x1000 mapping and
    # never checked it; main() additionally requires .text and
    # .rela.dyn to be the recorded slices exactly.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    ro_addr, ro_off, _ro_size, _roe = sections[".rodata"]
    if ro_addr != ro_off:
        raise ValueError(".rodata address/offset mapping is not exact")
    return sections


def parse_sections(data):
    """{name: (addr, offset, size)} for .text and .rela.dyn, with
    the whole section table validated first."""
    sections = _sections(data)
    return {name: sections[name][:3]
            for name in (".text", ".rela.dyn")}


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, exact."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]


def parse_rela_relative(data):
    """{r_offset: r_addend} for R_X86_64_RELATIVE entries, exact:
    a duplicate r_offset is refused instead of overwriting."""
    data = _data(data, "ELF image")
    out = {}
    for offset, info, addend in _rela_entries(data):
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            if offset in out:
                raise ValueError(
                    "duplicate RELATIVE r_offset: %#x" % offset)
            out[offset] = addend
    return out


def _reloc_addends(data):
    """{r_offset: addend hex} over every .rela.dyn entry, exact:
    the old readelf-text reader let a duplicate offset overwrite
    an earlier entry and dropped unmatched lines silently."""
    out = {}
    for offset, _info, addend in _rela_entries(data):
        if offset in out:
            raise ValueError("duplicate relocation offset: %#x" % offset)
        out[offset] = format(addend % (1 << 64), "x")
    return out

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
        return _read_file(BINARY, "binary")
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
    return _packet_dir(PACKET_DIR)



def _instruction_addrs(lines):
    """Instruction addresses of a stored objdump exhibit, headers
    and continuations validated exactly.  Continuation byte
    lines are not instructions, exactly as the recorded counts
    count them."""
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
            continue
        parsed = parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        seen_insn = True
        out.append(int(parsed[0], 16))
    if not out:
        raise ValueError("objdump exhibit has no instruction")
    return out


def objdump_lines(lo, hi, packet_dir=None):
    """Stored lines of one claimed FDE exhibit, as a list,
    validated tiling against the FDE range and its hex exhibit;
    a coerced, reversed or unclaimed range is refused.  The old
    verifier counted these lines by regex and checked their
    byte columns against nothing."""
    if type(lo) is not int or type(hi) is not int:
        raise TypeError("objdump_lines requires exact int lo/hi")
    _range_pair(lo, hi, "objdump range")
    packet = _packet() if packet_dir is None else _packet_dir(packet_dir)
    for name in FDE_NAMES:
        if (FDES[name][0], FDES[name][1]) == (lo, hi):
            lines = _decode_text(
                _read_file(packet / (name + ".objdump.txt"),
                           "objdump exhibit"),
                "objdump exhibit").splitlines()
            claimed = _hex_bytes(
                _read_file(packet / (name + ".hex"), "hex exhibit"),
                name + ".hex")
            _exhibit_tuples(lines, lo, hi, claimed)
            _instruction_addrs(lines)
            return lines
    raise ValueError("objdump range is not a claimed range: "
                     "%#x..%#x" % (lo, hi))


def strict_count(objdump_path):
    """Instruction lines (continuations not counted, as recorded)
    in one stored exhibit, every line exact and the path read
    without following symlinks."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    return len(_instruction_addrs(text.splitlines()))


def check_manifest(packet_dir=None):
    """MANIFEST.sha256 identity: the eighteen recorded entries in
    order, digests recomputed through the symlink-refusing
    reader, paths confined to the packet and its tools/tests
    siblings.  The old verifier never checked the MANIFEST."""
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


def parse_objdump(path):
    """Return list of (addr, mnemonic-text) for real instructions only.

    Same shape as the original, over strict lines: every line
    must be a header, a continuation tiling its instruction, or
    a strict instruction line, read without following symlinks;
    the old regex silently dropped any line it did not match.
    """
    lines = _decode_text(
        _read_file(path, "objdump exhibit"),
        "objdump exhibit").splitlines()
    _strict_tuples(lines)
    ins = []
    for line in lines:
        if parse_line(line) is not None:
            addr_text = _strip_strict(line.split(":", 1)[0])
            ins.append((int(addr_text, 16),
                        _strip_strict(line.split("\t", 2)[2])))
    if not ins:
        raise ValueError("objdump exhibit has no instruction")
    return ins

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
    from whole-FDE objdump lines of one claimed FDE,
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
        start, end = FDES["grow"][0], FDES["grow"][1]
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
    and spellings.  The old verifier agreed records.json only
    on FDE sizes and instruction counts, so a re-spelled
    caller/census/panic record aliased the packet it claimed
    to describe."""
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _json_value(rec, "records.json", True, frozenset(), 0)
    _exact_keys(rec, ['base_commit', 'binary', 'build', 'caller_contract', 'coordinate_system', 'direct_e8_callers', 'drain', 'entry_layout_24', 'got_sites', 'got_sites_for_claimed_bodies', 'grow', 'inviting_prior', 'iter', 'limitations', 'merge_helper_not_called_by_build', 'node_layouts', 'panics', 'post_pass', 'sort_large_wrap', 'sort_small', 'task', 'thresholds', 'tree_out_24'], 'rec')
    if rec['base_commit'] != '8fd8db680ec4bfef40996e5616bce3d5156d0b86':
        raise ValueError("rec['base_commit'] is not exact")
    _exact_keys(rec['binary'], ['path', 'sha256', 'size'], "rec['binary']")
    if rec['binary']['path'] != 'artifacts/node/115/hl-node':
        raise ValueError("rec['binary']['path'] is not exact")
    if rec['binary']['sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
        raise ValueError("rec['binary']['sha256'] is not exact")
    if type(rec['binary']['size']) is not int or rec['binary']['size'] != 105896032:
        raise ValueError("rec['binary']['size'] is not exact")
    _exact_keys(rec['build'], ['body_bytes', 'body_sha256', 'bytes', 'cie', 'end', 'full_sha256', 'instructions', 'nops', 'ret', 'start', 'tail_bytes'], "rec['build']")
    if type(rec['build']['body_bytes']) is not int or rec['build']['body_bytes'] != 1201:
        raise ValueError("rec['build']['body_bytes'] is not exact")
    if rec['build']['body_sha256'] != 'f22415432c1f16a1dbf5fa678c9da1c96d0ce22bbda8586da1632452c75d24a3':
        raise ValueError("rec['build']['body_sha256'] is not exact")
    if type(rec['build']['bytes']) is not int or rec['build']['bytes'] != 1408:
        raise ValueError("rec['build']['bytes'] is not exact")
    if rec['build']['cie'] != '0039672c':
        raise ValueError("rec['build']['cie'] is not exact")
    if rec['build']['end'] != '0x4cbdcb0':
        raise ValueError("rec['build']['end'] is not exact")
    if rec['build']['full_sha256'] != 'b5f3e07d7c0da9d0fa6ec9e7e0973f768fce220a279cbf386c1fe9a368996bbc':
        raise ValueError("rec['build']['full_sha256'] is not exact")
    if type(rec['build']['instructions']) is not int or rec['build']['instructions'] != 292:
        raise ValueError("rec['build']['instructions'] is not exact")
    if type(rec['build']['nops']) is not int or rec['build']['nops'] != 5:
        raise ValueError("rec['build']['nops'] is not exact")
    if rec['build']['ret'] != '0x4cbdbe0':
        raise ValueError("rec['build']['ret'] is not exact")
    if rec['build']['start'] != '0x4cbd730':
        raise ValueError("rec['build']['start'] is not exact")
    if type(rec['build']['tail_bytes']) is not int or rec['build']['tail_bytes'] != 207:
        raise ValueError("rec['build']['tail_bytes'] is not exact")
    _exact_keys(rec['caller_contract'], ['flag_helper_call_bytes', 'flag_helper_call_site', 'grow_args', 'out_installed_as_table_tree_mode', 'table_reset_before_call'], "rec['caller_contract']")
    if rec['caller_contract']['flag_helper_call_bytes'] != 'e8 fe 8d 38 00':
        raise ValueError("rec['caller_contract']['flag_helper_call_bytes'] is not exact")
    if rec['caller_contract']['flag_helper_call_site'] != '0x4dcd0bd':
        raise ValueError("rec['caller_contract']['flag_helper_call_site'] is not exact")
    if rec['caller_contract']['grow_args'] != 'f(out: *mut Tree24, table_copy: *const Table32)':
        raise ValueError("rec['caller_contract']['grow_args'] is not exact")
    _exact_keys(rec['caller_contract']['out_installed_as_table_tree_mode'], ['count_field', 'height_field', 'root_field', 'sentinel_field', 'sites'], "rec['caller_contract']['out_installed_as_table_tree_mode']")
    if rec['caller_contract']['out_installed_as_table_tree_mode']['count_field'] != '[table+0x18] = grow out count':
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['count_field'] is not exact")
    if rec['caller_contract']['out_installed_as_table_tree_mode']['height_field'] != '[table+0x10] = grow out height':
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['height_field'] is not exact")
    if rec['caller_contract']['out_installed_as_table_tree_mode']['root_field'] != '[table+0x8] = grow out root':
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['root_field'] is not exact")
    if rec['caller_contract']['out_installed_as_table_tree_mode']['sentinel_field'] != '[table] = 0x8000000000000000 (marks tree mode)':
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['sentinel_field'] is not exact")
    if type(rec['caller_contract']['out_installed_as_table_tree_mode']['sites']) is not list or len(rec['caller_contract']['out_installed_as_table_tree_mode']['sites']) != 3:
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['sites'] is not exact")
    if rec['caller_contract']['out_installed_as_table_tree_mode']['sites'][0] != '0x4dcd193 (sentinel store)':
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['sites'][0] is not exact")
    if rec['caller_contract']['out_installed_as_table_tree_mode']['sites'][1] != '0x4dcd19f (count store)':
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['sites'][1] is not exact")
    if rec['caller_contract']['out_installed_as_table_tree_mode']['sites'][2] != '0x4dcd1a3 (root+height 16-byte store)':
        raise ValueError("rec['caller_contract']['out_installed_as_table_tree_mode']['sites'][2] is not exact")
    _exact_keys(rec['caller_contract']['table_reset_before_call'], ['buffer_field', 'head_and_length_zeroed', 'root_field', 'sites'], "rec['caller_contract']['table_reset_before_call']")
    if rec['caller_contract']['table_reset_before_call']['buffer_field'] != '[table+0x8] = 8 (capacity 8)':
        raise ValueError("rec['caller_contract']['table_reset_before_call']['buffer_field'] is not exact")
    if rec['caller_contract']['table_reset_before_call']['head_and_length_zeroed'] != '[table+0x10..0x20] = 0 (16 bytes)':
        raise ValueError("rec['caller_contract']['table_reset_before_call']['head_and_length_zeroed'] is not exact")
    if rec['caller_contract']['table_reset_before_call']['root_field'] != '[table] = 0':
        raise ValueError("rec['caller_contract']['table_reset_before_call']['root_field'] is not exact")
    if type(rec['caller_contract']['table_reset_before_call']['sites']) is not list or len(rec['caller_contract']['table_reset_before_call']['sites']) != 3:
        raise ValueError("rec['caller_contract']['table_reset_before_call']['sites'] is not exact")
    if rec['caller_contract']['table_reset_before_call']['sites'][0] != '0x4dcd098':
        raise ValueError("rec['caller_contract']['table_reset_before_call']['sites'][0] is not exact")
    if rec['caller_contract']['table_reset_before_call']['sites'][1] != '0x4dcd0a3':
        raise ValueError("rec['caller_contract']['table_reset_before_call']['sites'][1] is not exact")
    if rec['caller_contract']['table_reset_before_call']['sites'][2] != '0x4dcd0ae':
        raise ValueError("rec['caller_contract']['table_reset_before_call']['sites'][2] is not exact")
    if rec['coordinate_system'] != '.text file offset = VA - 0x1000; .data.rel.ro/.got file offset = VA - 0x2000; .rodata file offset = VA':
        raise ValueError("rec['coordinate_system'] is not exact")
    _exact_keys(rec['direct_e8_callers'], ['build', 'drain', 'grow', 'iter', 'redistribute_left', 'sort_inner', 'sort_small'], "rec['direct_e8_callers']")
    if type(rec['direct_e8_callers']['build']) is not list or len(rec['direct_e8_callers']['build']) != 2:
        raise ValueError("rec['direct_e8_callers']['build'] is not exact")
    _exact_keys(rec['direct_e8_callers']['build'][0], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['build'][0]")
    if rec['direct_e8_callers']['build'][0]['address'] != '0x5155f89':
        raise ValueError("rec['direct_e8_callers']['build'][0]['address'] is not exact")
    if rec['direct_e8_callers']['build'][0]['bytes'] != 'e8 a2 77 b6 ff':
        raise ValueError("rec['direct_e8_callers']['build'][0]['bytes'] is not exact")
    if rec['direct_e8_callers']['build'][0]['in'] != 'grow 0x5155ec0':
        raise ValueError("rec['direct_e8_callers']['build'][0]['in'] is not exact")
    _exact_keys(rec['direct_e8_callers']['build'][1], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['build'][1]")
    if rec['direct_e8_callers']['build'][1]['address'] != '0x515d223':
        raise ValueError("rec['direct_e8_callers']['build'][1]['address'] is not exact")
    if rec['direct_e8_callers']['build'][1]['bytes'] != 'e8 08 05 b6 ff':
        raise ValueError("rec['direct_e8_callers']['build'][1]['bytes'] is not exact")
    if rec['direct_e8_callers']['build'][1]['in'] != 'FDE 0x515d170 (second build caller, not decoded)':
        raise ValueError("rec['direct_e8_callers']['build'][1]['in'] is not exact")
    if type(rec['direct_e8_callers']['drain']) is not list or len(rec['direct_e8_callers']['drain']) != 1:
        raise ValueError("rec['direct_e8_callers']['drain'] is not exact")
    _exact_keys(rec['direct_e8_callers']['drain'][0], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['drain'][0]")
    if rec['direct_e8_callers']['drain'][0]['address'] != '0x5155ee9':
        raise ValueError("rec['direct_e8_callers']['drain'][0]['address'] is not exact")
    if rec['direct_e8_callers']['drain'][0]['bytes'] != 'e8 02 98 a4 00':
        raise ValueError("rec['direct_e8_callers']['drain'][0]['bytes'] is not exact")
    if rec['direct_e8_callers']['drain'][0]['in'] != 'grow 0x5155ec0':
        raise ValueError("rec['direct_e8_callers']['drain'][0]['in'] is not exact")
    if type(rec['direct_e8_callers']['grow']) is not list or len(rec['direct_e8_callers']['grow']) != 1:
        raise ValueError("rec['direct_e8_callers']['grow'] is not exact")
    _exact_keys(rec['direct_e8_callers']['grow'][0], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['grow'][0]")
    if rec['direct_e8_callers']['grow'][0]['address'] != '0x4dcd0bd':
        raise ValueError("rec['direct_e8_callers']['grow'][0]['address'] is not exact")
    if rec['direct_e8_callers']['grow'][0]['bytes'] != 'e8 fe 8d 38 00':
        raise ValueError("rec['direct_e8_callers']['grow'][0]['bytes'] is not exact")
    if rec['direct_e8_callers']['grow'][0]['in'] != 'flag helper 0x4dccf20':
        raise ValueError("rec['direct_e8_callers']['grow'][0]['in'] is not exact")
    if type(rec['direct_e8_callers']['iter']) is not list or len(rec['direct_e8_callers']['iter']) != 1:
        raise ValueError("rec['direct_e8_callers']['iter'] is not exact")
    _exact_keys(rec['direct_e8_callers']['iter'][0], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['iter'][0]")
    if rec['direct_e8_callers']['iter'][0]['address'] != '0x4cbd88b':
        raise ValueError("rec['direct_e8_callers']['iter'][0]['address'] is not exact")
    if rec['direct_e8_callers']['iter'][0]['bytes'] != 'e8 90 aa 09 00':
        raise ValueError("rec['direct_e8_callers']['iter'][0]['bytes'] is not exact")
    if rec['direct_e8_callers']['iter'][0]['in'] != 'build 0x4cbd730':
        raise ValueError("rec['direct_e8_callers']['iter'][0]['in'] is not exact")
    if type(rec['direct_e8_callers']['redistribute_left']) is not list or len(rec['direct_e8_callers']['redistribute_left']) != 3:
        raise ValueError("rec['direct_e8_callers']['redistribute_left'] is not exact")
    _exact_keys(rec['direct_e8_callers']['redistribute_left'][0], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['redistribute_left'][0]")
    if rec['direct_e8_callers']['redistribute_left'][0]['address'] != '0x4cbdbcb':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][0]['address'] is not exact")
    if rec['direct_e8_callers']['redistribute_left'][0]['bytes'] != 'e8 50 60 fd ff':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][0]['bytes'] is not exact")
    if rec['direct_e8_callers']['redistribute_left'][0]['in'] != 'build 0x4cbd730 post-pass':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][0]['in'] is not exact")
    _exact_keys(rec['direct_e8_callers']['redistribute_left'][1], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['redistribute_left'][1]")
    if rec['direct_e8_callers']['redistribute_left'][1]['address'] != '0x4d2497b':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][1]['address'] is not exact")
    if rec['direct_e8_callers']['redistribute_left'][1]['bytes'] != 'e8 a0 f2 f6 ff':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][1]['bytes'] is not exact")
    if rec['direct_e8_callers']['redistribute_left'][1]['in'] != 'leaf op 0x4d24790':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][1]['in'] is not exact")
    _exact_keys(rec['direct_e8_callers']['redistribute_left'][2], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['redistribute_left'][2]")
    if rec['direct_e8_callers']['redistribute_left'][2]['address'] != '0x4d24f12':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][2]['address'] is not exact")
    if rec['direct_e8_callers']['redistribute_left'][2]['bytes'] != 'e8 09 ed f6 ff':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][2]['bytes'] is not exact")
    if rec['direct_e8_callers']['redistribute_left'][2]['in'] != 'leaf op 0x4d24790':
        raise ValueError("rec['direct_e8_callers']['redistribute_left'][2]['in'] is not exact")
    if type(rec['direct_e8_callers']['sort_inner']) is not list or len(rec['direct_e8_callers']['sort_inner']) != 2:
        raise ValueError("rec['direct_e8_callers']['sort_inner'] is not exact")
    _exact_keys(rec['direct_e8_callers']['sort_inner'][0], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['sort_inner'][0]")
    if rec['direct_e8_callers']['sort_inner'][0]['address'] != '0x4f3fe21':
        raise ValueError("rec['direct_e8_callers']['sort_inner'][0]['address'] is not exact")
    if rec['direct_e8_callers']['sort_inner'][0]['bytes'] != 'e8 ba d3 02 00':
        raise ValueError("rec['direct_e8_callers']['sort_inner'][0]['bytes'] is not exact")
    if rec['direct_e8_callers']['sort_inner'][0]['in'] != 'large-sort wrapper 0x4f3fd80':
        raise ValueError("rec['direct_e8_callers']['sort_inner'][0]['in'] is not exact")
    _exact_keys(rec['direct_e8_callers']['sort_inner'][1], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['sort_inner'][1]")
    if rec['direct_e8_callers']['sort_inner'][1]['address'] != '0x4e6c40d':
        raise ValueError("rec['direct_e8_callers']['sort_inner'][1]['address'] is not exact")
    if rec['direct_e8_callers']['sort_inner'][1]['bytes'] != 'e8 ce 0d 10 00':
        raise ValueError("rec['direct_e8_callers']['sort_inner'][1]['bytes'] is not exact")
    if rec['direct_e8_callers']['sort_inner'][1]['in'] != 'FDE 0x4e6bf30 (not decoded)':
        raise ValueError("rec['direct_e8_callers']['sort_inner'][1]['in'] is not exact")
    if type(rec['direct_e8_callers']['sort_small']) is not list or len(rec['direct_e8_callers']['sort_small']) != 3:
        raise ValueError("rec['direct_e8_callers']['sort_small'] is not exact")
    _exact_keys(rec['direct_e8_callers']['sort_small'][0], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['sort_small'][0]")
    if rec['direct_e8_callers']['sort_small'][0]['address'] != '0x5155ff4':
        raise ValueError("rec['direct_e8_callers']['sort_small'][0]['address'] is not exact")
    if rec['direct_e8_callers']['sort_small'][0]['bytes'] != 'e8 87 96 29 00':
        raise ValueError("rec['direct_e8_callers']['sort_small'][0]['bytes'] is not exact")
    if rec['direct_e8_callers']['sort_small'][0]['in'] != 'grow 0x5155ec0':
        raise ValueError("rec['direct_e8_callers']['sort_small'][0]['in'] is not exact")
    _exact_keys(rec['direct_e8_callers']['sort_small'][1], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['sort_small'][1]")
    if rec['direct_e8_callers']['sort_small'][1]['address'] != '0x4de6306':
        raise ValueError("rec['direct_e8_callers']['sort_small'][1]['address'] is not exact")
    if rec['direct_e8_callers']['sort_small'][1]['bytes'] != 'e8 75 93 60 00':
        raise ValueError("rec['direct_e8_callers']['sort_small'][1]['bytes'] is not exact")
    if rec['direct_e8_callers']['sort_small'][1]['in'] != 'FDE 0x4de6210 (not decoded)':
        raise ValueError("rec['direct_e8_callers']['sort_small'][1]['in'] is not exact")
    _exact_keys(rec['direct_e8_callers']['sort_small'][2], ['address', 'bytes', 'in'], "rec['direct_e8_callers']['sort_small'][2]")
    if rec['direct_e8_callers']['sort_small'][2]['address'] != '0x515d28e':
        raise ValueError("rec['direct_e8_callers']['sort_small'][2]['address'] is not exact")
    if rec['direct_e8_callers']['sort_small'][2]['bytes'] != 'e8 ed 23 29 00':
        raise ValueError("rec['direct_e8_callers']['sort_small'][2]['bytes'] is not exact")
    if rec['direct_e8_callers']['sort_small'][2]['in'] != 'FDE 0x515d170 (not decoded)':
        raise ValueError("rec['direct_e8_callers']['sort_small'][2]['in'] is not exact")
    _exact_keys(rec['drain'], ['bytes', 'end', 'full_sha256', 'instructions', 'nops', 'out_layout', 'out_writes', 'ring_copy', 'start'], "rec['drain']")
    if type(rec['drain']['bytes']) is not int or rec['drain']['bytes'] != 424:
        raise ValueError("rec['drain']['bytes'] is not exact")
    if rec['drain']['end'] != '0x5b9f898':
        raise ValueError("rec['drain']['end'] is not exact")
    if rec['drain']['full_sha256'] != 'df31a2f3aa27f8d54c6a49a055670b67ec3b00a85e93788c6b4c180c5ce1bfc7':
        raise ValueError("rec['drain']['full_sha256'] is not exact")
    if type(rec['drain']['instructions']) is not int or rec['drain']['instructions'] != 121:
        raise ValueError("rec['drain']['instructions'] is not exact")
    if type(rec['drain']['nops']) is not int or rec['drain']['nops'] != 1:
        raise ValueError("rec['drain']['nops'] is not exact")
    if type(rec['drain']['out_layout']) is not list or len(rec['drain']['out_layout']) != 3:
        raise ValueError("rec['drain']['out_layout'] is not exact")
    if rec['drain']['out_layout'][0] != '[0] length (table+0x18)':
        raise ValueError("rec['drain']['out_layout'][0] is not exact")
    if rec['drain']['out_layout'][1] != ' [+0x8] new buffer (exact length*24 bytes; 8 when empty, never dereferenced on the empty path)':
        raise ValueError("rec['drain']['out_layout'][1] is not exact")
    if rec['drain']['out_layout'][2] != '[0x10] copied count (== length when the ring is consistent)':
        raise ValueError("rec['drain']['out_layout'][2] is not exact")
    if type(rec['drain']['out_writes']) is not list or len(rec['drain']['out_writes']) != 3:
        raise ValueError("rec['drain']['out_writes'] is not exact")
    if rec['drain']['out_writes'][0] != '0x5b9f823 ([rbx] = length)':
        raise ValueError("rec['drain']['out_writes'][0] is not exact")
    if rec['drain']['out_writes'][1] != '0x5b9f826 ([rbx+0x8] = buffer)':
        raise ValueError("rec['drain']['out_writes'][1] is not exact")
    if rec['drain']['out_writes'][2] != '0x5b9f82a ([rbx+0x10] = copied count)':
        raise ValueError("rec['drain']['out_writes'][2] is not exact")
    _exact_keys(rec['drain']['ring_copy'], ['first_chunk', 'second_chunk', 'sites'], "rec['drain']['ring_copy']")
    if rec['drain']['ring_copy']['first_chunk'] != 'head..min(head+length, capacity), 24-byte verbatim copies':
        raise ValueError("rec['drain']['ring_copy']['first_chunk'] is not exact")
    if rec['drain']['ring_copy']['second_chunk'] != 'buffer start..remainder, 24-byte verbatim copies':
        raise ValueError("rec['drain']['ring_copy']['second_chunk'] is not exact")
    if type(rec['drain']['ring_copy']['sites']) is not list or len(rec['drain']['ring_copy']['sites']) != 2:
        raise ValueError("rec['drain']['ring_copy']['sites'] is not exact")
    if rec['drain']['ring_copy']['sites'][0] != '0x5b9f7b0 (first-chunk copy loop)':
        raise ValueError("rec['drain']['ring_copy']['sites'][0] is not exact")
    if rec['drain']['ring_copy']['sites'][1] != '0x5b9f7f0 (second-chunk copy loop)':
        raise ValueError("rec['drain']['ring_copy']['sites'][1] is not exact")
    if rec['drain']['start'] != '0x5b9f6f0':
        raise ValueError("rec['drain']['start'] is not exact")
    _exact_keys(rec['entry_layout_24'], ['fields', 'size'], "rec['entry_layout_24']")
    if type(rec['entry_layout_24']['fields']) is not list or len(rec['entry_layout_24']['fields']) != 5:
        raise ValueError("rec['entry_layout_24']['fields'] is not exact")
    if rec['entry_layout_24']['fields'][0] != 'key u32 @+0':
        raise ValueError("rec['entry_layout_24']['fields'][0] is not exact")
    if rec['entry_layout_24']['fields'][1] != 'pad u32 @+4 (alignment)':
        raise ValueError("rec['entry_layout_24']['fields'][1] is not exact")
    if rec['entry_layout_24']['fields'][2] != 'value u64 @+8':
        raise ValueError("rec['entry_layout_24']['fields'][2] is not exact")
    if rec['entry_layout_24']['fields'][3] != 'flag u8 @+0x10':
        raise ValueError("rec['entry_layout_24']['fields'][3] is not exact")
    if rec['entry_layout_24']['fields'][4] != 'pad 7 bytes @+0x11..0x18':
        raise ValueError("rec['entry_layout_24']['fields'][4] is not exact")
    if type(rec['entry_layout_24']['size']) is not int or rec['entry_layout_24']['size'] != 24:
        raise ValueError("rec['entry_layout_24']['size'] is not exact")
    _exact_keys(rec['got_sites'], ['large_sort_wrapper', 'slots'], "rec['got_sites']")
    _exact_keys(rec['got_sites']['large_sort_wrapper'], ['call_site', 'call_site_bytes', 'slot', 'target'], "rec['got_sites']['large_sort_wrapper']")
    if rec['got_sites']['large_sort_wrapper']['call_site'] != '0x515601b':
        raise ValueError("rec['got_sites']['large_sort_wrapper']['call_site'] is not exact")
    if rec['got_sites']['large_sort_wrapper']['call_site_bytes'] != 'ff 15 bf 5a 39 01':
        raise ValueError("rec['got_sites']['large_sort_wrapper']['call_site_bytes'] is not exact")
    if rec['got_sites']['large_sort_wrapper']['slot'] != '0x64ebae0':
        raise ValueError("rec['got_sites']['large_sort_wrapper']['slot'] is not exact")
    if rec['got_sites']['large_sort_wrapper']['target'] != '0x4f3fd80':
        raise ValueError("rec['got_sites']['large_sort_wrapper']['target'] is not exact")
    _exact_keys(rec['got_sites']['slots'], ['0x64df480', '0x64df490', '0x64df498', '0x64df4a0', '0x64df730', '0x64df830'], "rec['got_sites']['slots']")
    if rec['got_sites']['slots']['0x64df480'] != '0x6355830 (alloc, size in rdi)':
        raise ValueError("rec['got_sites']['slots']['0x64df480'] is not exact")
    if rec['got_sites']['slots']['0x64df490'] != '0x141e251 (alloc error, align in rdi, size in rsi)':
        raise ValueError("rec['got_sites']['slots']['0x64df490'] is not exact")
    if rec['got_sites']['slots']['0x64df498'] != '0x141e264 (alloc error variant, size in rsi)':
        raise ValueError("rec['got_sites']['slots']['0x64df498'] is not exact")
    if rec['got_sites']['slots']['0x64df4a0'] != '0x635de30 (free, ptr in rdi, size in rsi)':
        raise ValueError("rec['got_sites']['slots']['0x64df4a0'] is not exact")
    if rec['got_sites']['slots']['0x64df730'] != '0x1680e60 (panic, message ptr in rdi, message len in rsi, location ptr in rdx)':
        raise ValueError("rec['got_sites']['slots']['0x64df730'] is not exact")
    if rec['got_sites']['slots']['0x64df830'] != '0x1680c10 (location-only panic, location ptr in rdi)':
        raise ValueError("rec['got_sites']['slots']['0x64df830'] is not exact")
    _exact_keys(rec['got_sites_for_claimed_bodies'], ['build', 'drain', 'grow', 'iter'], "rec['got_sites_for_claimed_bodies']")
    if type(rec['got_sites_for_claimed_bodies']['build']) is not int or rec['got_sites_for_claimed_bodies']['build'] != 0:
        raise ValueError("rec['got_sites_for_claimed_bodies']['build'] is not exact")
    if type(rec['got_sites_for_claimed_bodies']['drain']) is not int or rec['got_sites_for_claimed_bodies']['drain'] != 0:
        raise ValueError("rec['got_sites_for_claimed_bodies']['drain'] is not exact")
    if type(rec['got_sites_for_claimed_bodies']['grow']) is not int or rec['got_sites_for_claimed_bodies']['grow'] != 0:
        raise ValueError("rec['got_sites_for_claimed_bodies']['grow'] is not exact")
    if type(rec['got_sites_for_claimed_bodies']['iter']) is not int or rec['got_sites_for_claimed_bodies']['iter'] != 0:
        raise ValueError("rec['got_sites_for_claimed_bodies']['iter'] is not exact")
    _exact_keys(rec['grow'], ['alloc_fail', 'alloc_leaf', 'body_bytes', 'body_sha256', 'bytes', 'cie', 'drain_call', 'empty_path', 'end', 'full_sha256', 'instructions', 'nops', 'range_struct', 'ret', 'sort_dispatch', 'start', 'tail_bytes', 'tree_out', 'tree_out_init'], "rec['grow']")
    _exact_keys(rec['grow']['alloc_fail'], ['site', 'sites_bytes'], "rec['grow']['alloc_fail']")
    if rec['grow']['alloc_fail']['site'] != '0x5155ffe':
        raise ValueError("rec['grow']['alloc_fail']['site'] is not exact")
    if rec['grow']['alloc_fail']['sites_bytes'] != 'bf 08 00 00 00 / be e8 00 00 00 (align 8, size 0xe8) then ud2':
        raise ValueError("rec['grow']['alloc_fail']['sites_bytes'] is not exact")
    _exact_keys(rec['grow']['alloc_leaf'], ['site', 'site_bytes', 'size', 'size_hex'], "rec['grow']['alloc_leaf']")
    if rec['grow']['alloc_leaf']['site'] != '0x5155f1a':
        raise ValueError("rec['grow']['alloc_leaf']['site'] is not exact")
    if rec['grow']['alloc_leaf']['site_bytes'] != 'bf e8 00 00 00':
        raise ValueError("rec['grow']['alloc_leaf']['site_bytes'] is not exact")
    if type(rec['grow']['alloc_leaf']['size']) is not int or rec['grow']['alloc_leaf']['size'] != 232:
        raise ValueError("rec['grow']['alloc_leaf']['size'] is not exact")
    if rec['grow']['alloc_leaf']['size_hex'] != '0xe8':
        raise ValueError("rec['grow']['alloc_leaf']['size_hex'] is not exact")
    if type(rec['grow']['body_bytes']) is not int or rec['grow']['body_bytes'] != 286:
        raise ValueError("rec['grow']['body_bytes'] is not exact")
    if rec['grow']['body_sha256'] != 'd39f3dda5f79e649a6f8b57065675f2467d9611f17e407bf553386067b7c74d8':
        raise ValueError("rec['grow']['body_sha256'] is not exact")
    if type(rec['grow']['bytes']) is not int or rec['grow']['bytes'] != 403:
        raise ValueError("rec['grow']['bytes'] is not exact")
    if rec['grow']['cie'] != '0039672c':
        raise ValueError("rec['grow']['cie'] is not exact")
    if rec['grow']['drain_call'] != '0x5155ee9':
        raise ValueError("rec['grow']['drain_call'] is not exact")
    _exact_keys(rec['grow']['empty_path'], ['free_check', 'free_size', 'out_zero_sites', 'site'], "rec['grow']['empty_path']")
    if rec['grow']['empty_path']['free_check'] != '0x5155fb0 (skip free when [rsp+0x18] == 0)':
        raise ValueError("rec['grow']['empty_path']['free_check'] is not exact")
    if rec['grow']['empty_path']['free_size'] != '[rsp+0x18]*24 at 0x5155fbf-0x5155fc3':
        raise ValueError("rec['grow']['empty_path']['free_size'] is not exact")
    if type(rec['grow']['empty_path']['out_zero_sites']) is not list or len(rec['grow']['empty_path']['out_zero_sites']) != 2:
        raise ValueError("rec['grow']['empty_path']['out_zero_sites'] is not exact")
    if rec['grow']['empty_path']['out_zero_sites'][0] != '0x5155fa1 ([rbx] = 0)':
        raise ValueError("rec['grow']['empty_path']['out_zero_sites'][0] is not exact")
    if rec['grow']['empty_path']['out_zero_sites'][1] != '0x5155fa8 ([rbx+0x10] = 0, height field untouched)':
        raise ValueError("rec['grow']['empty_path']['out_zero_sites'][1] is not exact")
    if rec['grow']['empty_path']['site'] != '0x5155ef6 (je when count == 0)':
        raise ValueError("rec['grow']['empty_path']['site'] is not exact")
    if rec['grow']['end'] != '0x5156053':
        raise ValueError("rec['grow']['end'] is not exact")
    if rec['grow']['full_sha256'] != '3ed34fc96c72a81a93bbc728b4c59dd56086fa7e2b31295e276175b79674fe58':
        raise ValueError("rec['grow']['full_sha256'] is not exact")
    if type(rec['grow']['instructions']) is not int or rec['grow']['instructions'] != 94:
        raise ValueError("rec['grow']['instructions'] is not exact")
    if type(rec['grow']['nops']) is not int or rec['grow']['nops'] != 0:
        raise ValueError("rec['grow']['nops'] is not exact")
    _exact_keys(rec['grow']['range_struct'], ['fields', 'sites'], "rec['grow']['range_struct']")
    if type(rec['grow']['range_struct']['fields']) is not list or len(rec['grow']['range_struct']['fields']) != 6:
        raise ValueError("rec['grow']['range_struct']['fields'] is not exact")
    if rec['grow']['range_struct']['fields'][0] != '[0x40] begin = entries buffer':
        raise ValueError("rec['grow']['range_struct']['fields'][0] is not exact")
    if rec['grow']['range_struct']['fields'][1] != '[0x48] begin again (iterator cursor init)':
        raise ValueError("rec['grow']['range_struct']['fields'][1] is not exact")
    if rec['grow']['range_struct']['fields'][2] != '[0x50] length (drain out+0)':
        raise ValueError("rec['grow']['range_struct']['fields'][2] is not exact")
    if rec['grow']['range_struct']['fields'][3] != '[0x58] end = begin + count*24':
        raise ValueError("rec['grow']['range_struct']['fields'][3] is not exact")
    if rec['grow']['range_struct']['fields'][4] != '[0x60..0x70] iterator stash area (filled by first peek, not by grow)':
        raise ValueError("rec['grow']['range_struct']['fields'][4] is not exact")
    if rec['grow']['range_struct']['fields'][5] != '[0x70] flag byte 3 (iterator cursor mode)':
        raise ValueError("rec['grow']['range_struct']['fields'][5] is not exact")
    if type(rec['grow']['range_struct']['sites']) is not list or len(rec['grow']['range_struct']['sites']) != 5:
        raise ValueError("rec['grow']['range_struct']['sites'] is not exact")
    if rec['grow']['range_struct']['sites'][0] != '0x5155f61 ([rsp+0x40] = begin)':
        raise ValueError("rec['grow']['range_struct']['sites'][0] is not exact")
    if rec['grow']['range_struct']['sites'][1] != '0x5155f66 ([rsp+0x48] = begin)':
        raise ValueError("rec['grow']['range_struct']['sites'][1] is not exact")
    if rec['grow']['range_struct']['sites'][2] != '0x5155f6b ([rsp+0x50] = drain cap/length)':
        raise ValueError("rec['grow']['range_struct']['sites'][2] is not exact")
    if rec['grow']['range_struct']['sites'][3] != '0x5155f70 ([rsp+0x58] = end)':
        raise ValueError("rec['grow']['range_struct']['sites'][3] is not exact")
    if rec['grow']['range_struct']['sites'][4] != '0x5155f75 ([rsp+0x70] = 3)':
        raise ValueError("rec['grow']['range_struct']['sites'][4] is not exact")
    if rec['grow']['ret'] != '0x5155fdd':
        raise ValueError("rec['grow']['ret'] is not exact")
    _exact_keys(rec['grow']['sort_dispatch'], ['large_call', 'large_threshold', 'single_skip', 'site', 'small_call', 'small_threshold'], "rec['grow']['sort_dispatch']")
    if rec['grow']['sort_dispatch']['large_call'] != '0x515601b (GOT 0x64ebae0 -> 0x4f3fd80)':
        raise ValueError("rec['grow']['sort_dispatch']['large_call'] is not exact")
    if rec['grow']['sort_dispatch']['large_threshold'] != 'len >= 21 (0x15)':
        raise ValueError("rec['grow']['sort_dispatch']['large_threshold'] is not exact")
    if rec['grow']['sort_dispatch']['single_skip'] != 'len == 1 bypasses sort (0x5155f0b cmp r15,0x1; jne sort)':
        raise ValueError("rec['grow']['sort_dispatch']['single_skip'] is not exact")
    if rec['grow']['sort_dispatch']['site'] != '0x5155fde (cmp r15,0x15; jae large)':
        raise ValueError("rec['grow']['sort_dispatch']['site'] is not exact")
    if rec['grow']['sort_dispatch']['small_call'] != '0x5155ff4 (0x53ef680, start index rdx = 1)':
        raise ValueError("rec['grow']['sort_dispatch']['small_call'] is not exact")
    if rec['grow']['sort_dispatch']['small_threshold'] != '2 <= len <= 20':
        raise ValueError("rec['grow']['sort_dispatch']['small_threshold'] is not exact")
    if rec['grow']['start'] != '0x5155ec0':
        raise ValueError("rec['grow']['start'] is not exact")
    if type(rec['grow']['tail_bytes']) is not int or rec['grow']['tail_bytes'] != 117:
        raise ValueError("rec['grow']['tail_bytes'] is not exact")
    _exact_keys(rec['grow']['tree_out'], ['fields', 'sites'], "rec['grow']['tree_out']")
    if type(rec['grow']['tree_out']['fields']) is not list or len(rec['grow']['tree_out']['fields']) != 3:
        raise ValueError("rec['grow']['tree_out']['fields'] is not exact")
    if rec['grow']['tree_out']['fields'][0] != '[0] root':
        raise ValueError("rec['grow']['tree_out']['fields'][0] is not exact")
    if rec['grow']['tree_out']['fields'][1] != '[0x8] height':
        raise ValueError("rec['grow']['tree_out']['fields'][1] is not exact")
    if rec['grow']['tree_out']['fields'][2] != '[0x10] inserted count':
        raise ValueError("rec['grow']['tree_out']['fields'][2] is not exact")
    if type(rec['grow']['tree_out']['sites']) is not list or len(rec['grow']['tree_out']['sites']) != 3:
        raise ValueError("rec['grow']['tree_out']['sites'] is not exact")
    if rec['grow']['tree_out']['sites'][0] != '0x5155f8e (16-byte copy from build out [rsp+0x30])':
        raise ValueError("rec['grow']['tree_out']['sites'][0] is not exact")
    if rec['grow']['tree_out']['sites'][1] != '0x5155f98 ([rbx] = root+height)':
        raise ValueError("rec['grow']['tree_out']['sites'][1] is not exact")
    if rec['grow']['tree_out']['sites'][2] != '0x5155f9b ([rbx+0x10] = count)':
        raise ValueError("rec['grow']['tree_out']['sites'][2] is not exact")
    _exact_keys(rec['grow']['tree_out_init'], ['height_zero', 'node_count_zero', 'node_parent_zero', 'node_ptr'], "rec['grow']['tree_out_init']")
    if rec['grow']['tree_out_init']['height_zero'] != '0x5155f50 ([rsp+0x38] = 0)':
        raise ValueError("rec['grow']['tree_out_init']['height_zero'] is not exact")
    if rec['grow']['tree_out_init']['node_count_zero'] != '0x5155f39 ([rax+0xe6] = 0)':
        raise ValueError("rec['grow']['tree_out_init']['node_count_zero'] is not exact")
    if rec['grow']['tree_out_init']['node_parent_zero'] != '0x5155f2e ([rax+0xb0] = 0)':
        raise ValueError("rec['grow']['tree_out_init']['node_parent_zero'] is not exact")
    if rec['grow']['tree_out_init']['node_ptr'] != '0x5155f4b ([rsp+0x30] = new leaf)':
        raise ValueError("rec['grow']['tree_out_init']['node_ptr'] is not exact")
    if rec['inviting_prior'] != '#196 (PR #2314)':
        raise ValueError("rec['inviting_prior'] is not exact")
    _exact_keys(rec['iter'], ['bytes', 'cie', 'dedup', 'end', 'end_signal', 'end_sites', 'flag3_quirk', 'full_sha256', 'instructions', 'mode_select', 'nops', 'out_layout', 'rets', 'start', 'state_layout'], "rec['iter']")
    if type(rec['iter']['bytes']) is not int or rec['iter']['bytes'] != 314:
        raise ValueError("rec['iter']['bytes'] is not exact")
    if rec['iter']['cie'] != '00000000':
        raise ValueError("rec['iter']['cie'] is not exact")
    if rec['iter']['dedup'] != 'consecutive equal keys collapse to the LAST entry of the run (earlier entries dropped without output)':
        raise ValueError("rec['iter']['dedup'] is not exact")
    if rec['iter']['end'] != '0x4d5845a':
        raise ValueError("rec['iter']['end'] is not exact")
    if rec['iter']['end_signal'] != 'out flag byte == 2 (yielded once as terminator, never inserted)':
        raise ValueError("rec['iter']['end_signal'] is not exact")
    if type(rec['iter']['end_sites']) is not list or len(rec['iter']['end_sites']) != 3:
        raise ValueError("rec['iter']['end_sites'] is not exact")
    if rec['iter']['end_sites'][0] != '0x4d58384 (current flag == 2 -> end)':
        raise ValueError("rec['iter']['end_sites'][0] is not exact")
    if rec['iter']['end_sites'][1] != '0x4d5841c (state byte = 2 after next flag == 2)':
        raise ValueError("rec['iter']['end_sites'][1] is not exact")
    if rec['iter']['end_sites'][2] != '0x4d58422 (out flag = 2, state byte = 3)':
        raise ValueError("rec['iter']['end_sites'][2] is not exact")
    if rec['iter']['flag3_quirk'] != "a peeked entry with flag 3 is skipped, not yielded: the state byte doubles as the pending entry's flag, and value 3 selects cursor mode, so the next call reads past the stashed flag-3 entry; whether flag 3 occurs in real drained streams is not established":
        raise ValueError("rec['iter']['flag3_quirk'] is not exact")
    if rec['iter']['full_sha256'] != 'b14162b03a5aaa422626b6e82e239daa1377f9b9d32cf4033e8a4d693d4f3b88':
        raise ValueError("rec['iter']['full_sha256'] is not exact")
    if type(rec['iter']['instructions']) is not int or rec['iter']['instructions'] != 93:
        raise ValueError("rec['iter']['instructions'] is not exact")
    if rec['iter']['mode_select'] != '0x4d58342 (cmp dl,0x3; jne stash mode)':
        raise ValueError("rec['iter']['mode_select'] is not exact")
    if type(rec['iter']['nops']) is not int or rec['iter']['nops'] != 1:
        raise ValueError("rec['iter']['nops'] is not exact")
    if type(rec['iter']['out_layout']) is not list or len(rec['iter']['out_layout']) != 6:
        raise ValueError("rec['iter']['out_layout'] is not exact")
    if rec['iter']['out_layout'][0] != '[0] key u32':
        raise ValueError("rec['iter']['out_layout'][0] is not exact")
    if rec['iter']['out_layout'][1] != '[0x4] value qword (entry+4, verbatim)':
        raise ValueError("rec['iter']['out_layout'][1] is not exact")
    if rec['iter']['out_layout'][2] != '[0xc] dword (entry+0xc, verbatim)':
        raise ValueError("rec['iter']['out_layout'][2] is not exact")
    if rec['iter']['out_layout'][3] != '[0x10] flag byte':
        raise ValueError("rec['iter']['out_layout'][3] is not exact")
    if rec['iter']['out_layout'][4] != '[0x11] dword (entry+0x11, verbatim)':
        raise ValueError("rec['iter']['out_layout'][4] is not exact")
    if rec['iter']['out_layout'][5] != '[0x14] dword (entry+0x14, verbatim)':
        raise ValueError("rec['iter']['out_layout'][5] is not exact")
    if type(rec['iter']['rets']) is not list or len(rec['iter']['rets']) != 2:
        raise ValueError("rec['iter']['rets'] is not exact")
    if rec['iter']['rets'][0] != '0x4d5842e (end path)':
        raise ValueError("rec['iter']['rets'][0] is not exact")
    if rec['iter']['rets'][1] != '0x4d58459 (normal path)':
        raise ValueError("rec['iter']['rets'][1] is not exact")
    if rec['iter']['start'] != '0x4d58320':
        raise ValueError("rec['iter']['start'] is not exact")
    if type(rec['iter']['state_layout']) is not list or len(rec['iter']['state_layout']) != 5:
        raise ValueError("rec['iter']['state_layout'] is not exact")
    if rec['iter']['state_layout'][0] != '[+0] begin':
        raise ValueError("rec['iter']['state_layout'][0] is not exact")
    if rec['iter']['state_layout'][1] != '[+8] cursor (advanced 0x18 per entry)':
        raise ValueError("rec['iter']['state_layout'][1] is not exact")
    if rec['iter']['state_layout'][2] != "[+0x10] length (used only by build's end-of-stream free)":
        raise ValueError("rec['iter']['state_layout'][2] is not exact")
    if rec['iter']['state_layout'][3] != '[+0x18] end':
        raise ValueError("rec['iter']['state_layout'][3] is not exact")
    if rec['iter']['state_layout'][4] != '[+0x20..+0x38] stash: next entry copy (16 bytes + tail dwords; flag at +0x30 doubles as state byte)':
        raise ValueError("rec['iter']['state_layout'][4] is not exact")
    if type(rec['limitations']) is not list or len(rec['limitations']) != 7:
        raise ValueError("rec['limitations'] is not exact")
    if rec['limitations'][0] != "Large-sort inner 0x4f6d1e0 (1694 bytes, FDE 0x4f6d1e0..0x4f6d87e) is not decoded; only the wrapper's buffer policy is pinned.":
        raise ValueError("rec['limitations'][0] is not exact")
    if rec['limitations'][1] != 'Merge helper 0x4ca2500 and redistribute helpers 0x4c93c20 / 0x4c9b3b0 internals are not decoded; only the build post-pass dispatch (borrow = 5 - count, left redistribute) is pinned.':
        raise ValueError("rec['limitations'][1] is not exact")
    if rec['limitations'][2] != 'Drain out length vs copied count coincide only when the ring is consistent; the two fields are pinned separately and the iterator bounds by end (count-based) while the end-of-stream free uses length.':
        raise ValueError("rec['limitations'][2] is not exact")
    if rec['limitations'][3] != "The iterator's flag-3 stash-skip behavior is observed mechanically; whether flag 3 occurs in real drained streams, and what it means, is not established.":
        raise ValueError("rec['limitations'][3] is not exact")
    if rec['limitations'][4] != 'Second build caller (FDE 0x515d170, call site 0x515d223) is not decoded; the packet claims the grow path only.':
        raise ValueError("rec['limitations'][4] is not exact")
    if rec['limitations'][5] != "Build's out-struct fields for non-grow callers (prologue descent with nonzero height) are traced only for the grow path (height 0, prologue skipped); the prologue descent itself is decoded (last-child links, mod-8 + unrolled-8 steps) but no non-grow caller is traced end to end.":
        raise ValueError("rec['limitations'][5] is not exact")
    if rec['limitations'][6] != 'Static analysis only; the node binary was never executed.':
        raise ValueError("rec['limitations'][6] is not exact")
    if rec['merge_helper_not_called_by_build'] != 'build calls only redistribute-left 0x4c93c20 in its post-pass; the merge helper 0x4ca2500 is called only from the leaf op (0x4d24967), not from build':
        raise ValueError("rec['merge_helper_not_called_by_build'] is not exact")
    _exact_keys(rec['node_layouts'], ['internal_328', 'leaf_232'], "rec['node_layouts']")
    _exact_keys(rec['node_layouts']['internal_328'], ['children', 'key_array', 'key_count_u16', 'parent', 'size', 'value_slots'], "rec['node_layouts']['internal_328']")
    if rec['node_layouts']['internal_328']['children'] != 'pointers at +0xe8 + 8*i (12 slots)':
        raise ValueError("rec['node_layouts']['internal_328']['children'] is not exact")
    if rec['node_layouts']['internal_328']['key_array'] != 'u32 keys at +0xb8 + 4*i':
        raise ValueError("rec['node_layouts']['internal_328']['key_array'] is not exact")
    if rec['node_layouts']['internal_328']['key_count_u16'] != '+0xe6':
        raise ValueError("rec['node_layouts']['internal_328']['key_count_u16'] is not exact")
    if rec['node_layouts']['internal_328']['parent'] != '+0xb0':
        raise ValueError("rec['node_layouts']['internal_328']['parent'] is not exact")
    if type(rec['node_layouts']['internal_328']['size']) is not int or rec['node_layouts']['internal_328']['size'] != 328:
        raise ValueError("rec['node_layouts']['internal_328']['size'] is not exact")
    if rec['node_layouts']['internal_328']['value_slots'] != '16 bytes each at +16*i ([0] u64 value, [8] flag byte)':
        raise ValueError("rec['node_layouts']['internal_328']['value_slots'] is not exact")
    _exact_keys(rec['node_layouts']['leaf_232'], ['note', 'size'], "rec['node_layouts']['leaf_232']")
    if rec['node_layouts']['leaf_232']['note'] != "the 328-byte layout truncated before the children array; a leaf's children region is never read or written by the builder (descents land ON the leaf and stop; inserts write only keys/values/counts/parent/index)":
        raise ValueError("rec['node_layouts']['leaf_232']['note'] is not exact")
    if type(rec['node_layouts']['leaf_232']['size']) is not int or rec['node_layouts']['leaf_232']['size'] != 232:
        raise ValueError("rec['node_layouts']['leaf_232']['size'] is not exact")
    if type(rec['panics']) is not list or len(rec['panics']) != 3:
        raise ValueError("rec['panics'] is not exact")
    _exact_keys(rec['panics'][0], ['col', 'from', 'line', 'location_file', 'location_file_len', 'location_file_va', 'location_struct', 'message', 'message_len', 'message_va', 'raised_from'], "rec['panics'][0]")
    if type(rec['panics'][0]['col']) is not int or rec['panics'][0]['col'] != 9:
        raise ValueError("rec['panics'][0]['col'] is not exact")
    if rec['panics'][0]['from'] != 'build post-pass descent: current node key count == 0':
        raise ValueError("rec['panics'][0]['from'] is not exact")
    if type(rec['panics'][0]['line']) is not int or rec['panics'][0]['line'] != 367:
        raise ValueError("rec['panics'][0]['line'] is not exact")
    if rec['panics'][0]['location_file'] != '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs':
        raise ValueError("rec['panics'][0]['location_file'] is not exact")
    if type(rec['panics'][0]['location_file_len']) is not int or rec['panics'][0]['location_file_len'] != 91:
        raise ValueError("rec['panics'][0]['location_file_len'] is not exact")
    if rec['panics'][0]['location_file_va'] != '0x4344f8':
        raise ValueError("rec['panics'][0]['location_file_va'] is not exact")
    if rec['panics'][0]['location_struct'] != '0x649a468':
        raise ValueError("rec['panics'][0]['location_struct'] is not exact")
    if rec['panics'][0]['message'] != 'assertion failed: len > 0':
        raise ValueError("rec['panics'][0]['message'] is not exact")
    if type(rec['panics'][0]['message_len']) is not int or rec['panics'][0]['message_len'] != 25:
        raise ValueError("rec['panics'][0]['message_len'] is not exact")
    if rec['panics'][0]['message_va'] != '0x913338':
        raise ValueError("rec['panics'][0]['message_va'] is not exact")
    if rec['panics'][0]['raised_from'] != '0x4cbdc05':
        raise ValueError("rec['panics'][0]['raised_from'] is not exact")
    _exact_keys(rec['panics'][1], ['col', 'from', 'line', 'location_file', 'location_file_len', 'location_file_va', 'location_struct', 'message', 'message_len', 'message_va', 'raised_from'], "rec['panics'][1]")
    if type(rec['panics'][1]['col']) is not int or rec['panics'][1]['col'] != 9:
        raise ValueError("rec['panics'][1]['col'] is not exact")
    if rec['panics'][1]['from'] != 'build chain insert: ancestor key count still >= 11 (defensive; walk-up guarantees < 11)':
        raise ValueError("rec['panics'][1]['from'] is not exact")
    if type(rec['panics'][1]['line']) is not int or rec['panics'][1]['line'] != 698:
        raise ValueError("rec['panics'][1]['line'] is not exact")
    if rec['panics'][1]['location_file'] != '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs':
        raise ValueError("rec['panics'][1]['location_file'] is not exact")
    if type(rec['panics'][1]['location_file_len']) is not int or rec['panics'][1]['location_file_len'] != 91:
        raise ValueError("rec['panics'][1]['location_file_len'] is not exact")
    if rec['panics'][1]['location_file_va'] != '0x4344f8':
        raise ValueError("rec['panics'][1]['location_file_va'] is not exact")
    if rec['panics'][1]['location_struct'] != '0x649a4e0':
        raise ValueError("rec['panics'][1]['location_struct'] is not exact")
    if rec['panics'][1]['message'] != 'assertion failed: idx < CAPACITY':
        raise ValueError("rec['panics'][1]['message'] is not exact")
    if type(rec['panics'][1]['message_len']) is not int or rec['panics'][1]['message_len'] != 32:
        raise ValueError("rec['panics'][1]['message_len'] is not exact")
    if rec['panics'][1]['message_va'] != '0x4585c0':
        raise ValueError("rec['panics'][1]['message_va'] is not exact")
    if rec['panics'][1]['raised_from'] != '0x4cbdc30':
        raise ValueError("rec['panics'][1]['raised_from'] is not exact")
    _exact_keys(rec['panics'][2], ['col', 'from', 'line', 'location_file', 'location_file_len', 'location_file_va', 'location_struct', 'message', 'raised_from'], "rec['panics'][2]")
    if type(rec['panics'][2]['col']) is not int or rec['panics'][2]['col'] != 77:
        raise ValueError("rec['panics'][2]['col'] is not exact")
    if rec['panics'][2]['from'] != 'build new-root height wraparound guard (inc height == 0; practically dead)':
        raise ValueError("rec['panics'][2]['from'] is not exact")
    if type(rec['panics'][2]['line']) is not int or rec['panics'][2]['line'] != 240:
        raise ValueError("rec['panics'][2]['line'] is not exact")
    if rec['panics'][2]['location_file'] != '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs':
        raise ValueError("rec['panics'][2]['location_file'] is not exact")
    if type(rec['panics'][2]['location_file_len']) is not int or rec['panics'][2]['location_file_len'] != 91:
        raise ValueError("rec['panics'][2]['location_file_len'] is not exact")
    if rec['panics'][2]['location_file_va'] != '0x4344f8':
        raise ValueError("rec['panics'][2]['location_file_va'] is not exact")
    if rec['panics'][2]['location_struct'] != '0x649a4f8':
        raise ValueError("rec['panics'][2]['location_struct'] is not exact")
    if rec['panics'][2]['message'] != 'location-only panic call (no message argument)':
        raise ValueError("rec['panics'][2]['message'] is not exact")
    if rec['panics'][2]['raised_from'] != '0x4cbdc5d':
        raise ValueError("rec['panics'][2]['raised_from'] is not exact")
    _exact_keys(rec['post_pass'], ['borrow', 'call_site', 'callee', 'descent', 'sites'], "rec['post_pass']")
    if rec['post_pass']['borrow'] != '5 - last_child_count (esi)':
        raise ValueError("rec['post_pass']['borrow'] is not exact")
    if rec['post_pass']['call_site'] != '0x4cbdbcb':
        raise ValueError("rec['post_pass']['call_site'] is not exact")
    if rec['post_pass']['callee'] != '0x4c93c20 (left redistribute)':
        raise ValueError("rec['post_pass']['callee'] is not exact")
    if rec['post_pass']['descent'] != 'rightmost path only, via last-child links, while height remains':
        raise ValueError("rec['post_pass']['descent'] is not exact")
    if type(rec['post_pass']['sites']) is not list or len(rec['post_pass']['sites']) != 6:
        raise ValueError("rec['post_pass']['sites'] is not exact")
    if rec['post_pass']['sites'][0] != '0x4cbdb46 (height = [out+8]; 0 -> done)':
        raise ValueError("rec['post_pass']['sites'][0] is not exact")
    if rec['post_pass']['sites'][1] != '0x4cbdb68 (count == 0 -> panic)':
        raise ValueError("rec['post_pass']['sites'][1] is not exact")
    if rec['post_pass']['sites'][2] != '0x4cbdb84 (last child = children[count])':
        raise ValueError("rec['post_pass']['sites'][2] is not exact")
    if rec['post_pass']['sites'][3] != '0x4cbdb7c (left sibling = children[count-1])':
        raise ValueError("rec['post_pass']['sites'][3] is not exact")
    if rec['post_pass']['sites'][4] != '0x4cbdbb2 (last child count >= 5 -> descend)':
        raise ValueError("rec['post_pass']['sites'][4] is not exact")
    if rec['post_pass']['sites'][5] != '0x4cbdbc0 (esi = 5 - count)':
        raise ValueError("rec['post_pass']['sites'][5] is not exact")
    _exact_keys(rec['sort_large_wrap'], ['buffer_count', 'bytes', 'end', 'full_sha256', 'heap_threshold', 'inner_call', 'inner_not_decoded', 'instructions', 'nops', 'ret', 'small_flag', 'start'], "rec['sort_large_wrap']")
    if rec['sort_large_wrap']['buffer_count'] != 'r12 = min(len, 333333 (0x51615), ceil(len/2))':
        raise ValueError("rec['sort_large_wrap']['buffer_count'] is not exact")
    if type(rec['sort_large_wrap']['bytes']) is not int or rec['sort_large_wrap']['bytes'] != 272:
        raise ValueError("rec['sort_large_wrap']['bytes'] is not exact")
    if rec['sort_large_wrap']['end'] != '0x4f3fe90':
        raise ValueError("rec['sort_large_wrap']['end'] is not exact")
    if rec['sort_large_wrap']['full_sha256'] != 'd5bb2e20816db3d19088314d4c1445e22c81e78a5695e4796a51654b20e0d9d4':
        raise ValueError("rec['sort_large_wrap']['full_sha256'] is not exact")
    if rec['sort_large_wrap']['heap_threshold'] != 'r12 > 170 (0xaa) -> heap buffer via alloc wrapper; else stack buffer (sub rsp,0x1000)':
        raise ValueError("rec['sort_large_wrap']['heap_threshold'] is not exact")
    if rec['sort_large_wrap']['inner_call'] != '0x4f3fe21 (0x4f6d1e0, args: ptr, len, temp buffer, count, small-flag = (len < 65))':
        raise ValueError("rec['sort_large_wrap']['inner_call'] is not exact")
    if rec['sort_large_wrap']['inner_not_decoded'] != '0x4f6d1e0 (1694 bytes)':
        raise ValueError("rec['sort_large_wrap']['inner_not_decoded'] is not exact")
    if type(rec['sort_large_wrap']['instructions']) is not int or rec['sort_large_wrap']['instructions'] != 74:
        raise ValueError("rec['sort_large_wrap']['instructions'] is not exact")
    if type(rec['sort_large_wrap']['nops']) is not int or rec['sort_large_wrap']['nops'] != 0:
        raise ValueError("rec['sort_large_wrap']['nops'] is not exact")
    if rec['sort_large_wrap']['ret'] != '0x4f3fe52':
        raise ValueError("rec['sort_large_wrap']['ret'] is not exact")
    if rec['sort_large_wrap']['small_flag'] != 'r8 = 1 iff len < 65 (0x41)':
        raise ValueError("rec['sort_large_wrap']['small_flag'] is not exact")
    if rec['sort_large_wrap']['start'] != '0x4f3fd80':
        raise ValueError("rec['sort_large_wrap']['start'] is not exact")
    _exact_keys(rec['sort_small'], ['bswap_sites', 'bytes', 'early_ret', 'end', 'full_sha256', 'guard', 'instructions', 'key', 'nops', 'shape', 'start'], "rec['sort_small']")
    if type(rec['sort_small']['bswap_sites']) is not list or len(rec['sort_small']['bswap_sites']) != 2:
        raise ValueError("rec['sort_small']['bswap_sites'] is not exact")
    if rec['sort_small']['bswap_sites'][0] != '0x53ef6d7 / 0x53ef6da (outer compare, bswap both keys)':
        raise ValueError("rec['sort_small']['bswap_sites'][0] is not exact")
    if rec['sort_small']['bswap_sites'][1] != '0x53ef71e / 0x53ef726 (inner compare, bswap both keys)':
        raise ValueError("rec['sort_small']['bswap_sites'][1] is not exact")
    if type(rec['sort_small']['bytes']) is not int or rec['sort_small']['bytes'] != 188:
        raise ValueError("rec['sort_small']['bytes'] is not exact")
    if rec['sort_small']['early_ret'] != '0x53ef692 (len == 1)':
        raise ValueError("rec['sort_small']['early_ret'] is not exact")
    if rec['sort_small']['end'] != '0x53ef73c':
        raise ValueError("rec['sort_small']['end'] is not exact")
    if rec['sort_small']['full_sha256'] != 'f3e884289978335f149eab5415e89aad3b37193d7a40426a402e0d4e78aba985':
        raise ValueError("rec['sort_small']['full_sha256'] is not exact")
    if rec['sort_small']['guard'] != '0x53ef680 (start index rdx = 1; len <= 0 -> ud2)':
        raise ValueError("rec['sort_small']['guard'] is not exact")
    if type(rec['sort_small']['instructions']) is not int or rec['sort_small']['instructions'] != 50:
        raise ValueError("rec['sort_small']['instructions'] is not exact")
    if rec['sort_small']['key'] != 'u32 at entry+0, compared after bswap, ascending (same comparison as the flag-helper walk)':
        raise ValueError("rec['sort_small']['key'] is not exact")
    if type(rec['sort_small']['nops']) is not int or rec['sort_small']['nops'] != 1:
        raise ValueError("rec['sort_small']['nops'] is not exact")
    if rec['sort_small']['shape'] != 'insertion sort over 24-byte entries (16-byte + 8-byte moves)':
        raise ValueError("rec['sort_small']['shape'] is not exact")
    if rec['sort_small']['start'] != '0x53ef680':
        raise ValueError("rec['sort_small']['start'] is not exact")
    if rec['task'] != 'RE-001-node115-lu-grow-build':
        raise ValueError("rec['task'] is not exact")
    _exact_keys(rec['thresholds'], ['grow_called_when', 'insert_append', 'leaf_capacity', 'min_fill', 'new_root_when', 'sort_large_at', 'sort_small_range', 'walk_up_while'], "rec['thresholds']")
    if rec['thresholds']['grow_called_when'] != 'table length > 63 (caller-side, #195)':
        raise ValueError("rec['thresholds']['grow_called_when'] is not exact")
    if rec['thresholds']['insert_append'] != 'current node count < 11 (0xb) -> append at index count':
        raise ValueError("rec['thresholds']['insert_append'] is not exact")
    if type(rec['thresholds']['leaf_capacity']) is not int or rec['thresholds']['leaf_capacity'] != 11:
        raise ValueError("rec['thresholds']['leaf_capacity'] is not exact")
    if type(rec['thresholds']['min_fill']) is not int or rec['thresholds']['min_fill'] != 5:
        raise ValueError("rec['thresholds']['min_fill'] is not exact")
    if rec['thresholds']['new_root_when'] != 'walk-up reaches a null parent (old root full)':
        raise ValueError("rec['thresholds']['new_root_when'] is not exact")
    if rec['thresholds']['sort_large_at'] != 'len >= 21 (0x15)':
        raise ValueError("rec['thresholds']['sort_large_at'] is not exact")
    if rec['thresholds']['sort_small_range'] != '2 <= len <= 20':
        raise ValueError("rec['thresholds']['sort_small_range'] is not exact")
    if rec['thresholds']['walk_up_while'] != 'ancestor count == 11':
        raise ValueError("rec['thresholds']['walk_up_while'] is not exact")
    _exact_keys(rec['tree_out_24'], ['fields', 'note'], "rec['tree_out_24']")
    if type(rec['tree_out_24']['fields']) is not list or len(rec['tree_out_24']['fields']) != 3:
        raise ValueError("rec['tree_out_24']['fields'] is not exact")
    if rec['tree_out_24']['fields'][0] != '[0] root pointer':
        raise ValueError("rec['tree_out_24']['fields'][0] is not exact")
    if rec['tree_out_24']['fields'][1] != '[0x8] height (levels from root to leaf)':
        raise ValueError("rec['tree_out_24']['fields'][1] is not exact")
    if rec['tree_out_24']['fields'][2] != '[0x10] inserted count (unique keys; duplicates dropped by the iterator)':
        raise ValueError("rec['tree_out_24']['fields'][2] is not exact")
    if rec['tree_out_24']['note'] != 'empty path zeroes root and count but leaves height untouched (dead for the flag-helper caller, whose drained count is always > 63)':
        raise ValueError("rec['tree_out_24']['note'] is not exact")
    return rec


def _check_packet(packet):
    """Packet exhibits/records identity, without the binary:
    {name: (hex bytes, objdump lines)} after exact validation."""
    _validate_tables()
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    exhibits = {}
    for name in FDE_NAMES:
        start, end, ret, full_sha, body_sha = FDES[name]
        claimed = _hex_bytes(
            _read_file(packet / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(len(claimed) == end - start,
                 "%s packet hex length is not exact" % name)
        _require(hashlib.sha256(claimed).hexdigest() == full_sha,
                 "%s packet hex sha mismatch" % name)
        if ret is not None:
            _require(claimed[ret - start] == 0xC3,
                     "%s ret byte not c3 at %#x" % (name, ret))
            if body_sha:
                _require(hashlib.sha256(
                    claimed[:ret + 1 - start]).hexdigest() == body_sha,
                    "%s body sha mismatch" % name)
        lines = objdump_lines(start, end, packet)
        _require(len(_instruction_addrs(lines))
                 == records[name]["instructions"],
                 "%s objdump count is not exact" % name)
        rows = _exhibit_tuples(lines, start, end, claimed)
        calls, jumps, rets = _parse_body(lines, claimed, start, end)
        _require(rets == list(RET_SITES[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        _require(calls == sorted(
            [site for site, _t in DIRECT_CALLS[name]]
            + [site for site, _s in GOT_CALLS[name]]),
            "%s exhibited call sites are not exact" % name)
        for site, target in DIRECT_CALLS[name]:
            shown = claimed[site - start:site - start + 5]
            _require(shown[0] == 0xE8 and site + 5 + struct.unpack(
                "<i", shown[1:5])[0] == target,
                "direct call %#x -> %#x is not exact" % (site, target))
        for site, slot in GOT_CALLS[name]:
            shown = claimed[site - start:site - start + 6]
            _require(shown[:2] == b"\xff\x15" and site + 6
                     + struct.unpack("<i", shown[2:6])[0] == slot,
                     "GOT call %#x -> %#x is not exact" % (site, slot))
        _require(len(jumps) == JUMP_COUNTS[name]
                 and all(start <= target < end
                         for _site, target in jumps),
                 "%s exhibited jumps are not exact/internal" % name)
        _require(sum(1 for row in rows if row[2].startswith("nop"))
                 == records[name]["nops"],
                 "%s nop count is not exact" % name)
        exhibits[name] = (claimed, lines)
    # Claimed-range disjointness from prior packets, as before.
    for name in FDE_NAMES:
        start, end = FDES[name][0], FDES[name][1]
        for prior_lo, prior_hi in PRIOR_RANGES:
            _require(not (start < prior_hi and prior_lo < end),
                     "%s range overlaps prior range %#x..%#x"
                     % (name, prior_lo, prior_hi))
    return records, exhibits


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # tools/ is repo-root/tools; packet dir is computed from this file
    # (this file lives in tools/, packet under research/work-items/)
    binpath = os.path.join(root, "artifacts", "node", "115", "hl-node")
    if not _read_file_exists(binpath):
        # also try cwd-relative (make test runs from repo root)
        binpath = os.path.join("artifacts", "node", "115", "hl-node")
    try:
        packet = _packet()
        records, exhibits = _check_packet(packet)
        data = _read_file(binpath, "binary")
        _require(hashlib.sha256(data).hexdigest() == BINARY_SHA256,
                 "binary digest mismatch")
        _require(len(data) == BINARY_SIZE, "binary size mismatch")
        sections = _sections(data)
        _require(sections[".text"][:3] == (TEXT_VA, TEXT_OFF, TEXT_SIZE),
                 ".text section is not the recorded slice")
        _require(sections[".rela.dyn"][1:3] == (RELA_OFF, RELA_SIZE),
                 ".rela.dyn section is not the recorded slice")
        # Every claimed range is an .eh_frame FDE exactly.
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fdes = parse_eh_frame(data[eh_off:eh_off + eh_size], eh_addr)
        for name in FDE_NAMES:
            _require((FDES[name][0], FDES[name][1]) in fdes,
                     "%s range is not an .eh_frame FDE" % name)
        # FDE bytes vs packet hex (hashes/rets/counts already
        # checked on the packet exhibits themselves).
        for name in FDE_NAMES:
            start, end = FDES[name][0], FDES[name][1]
            _require(txt(start, end - start, data) == exhibits[name][0],
                     "%s FDE bytes != packet hex" % name)
        # Iterator has two rets (also in RET_SITES, checked above).
        for ret in RET_SITES["iter"]:
            _require(txt(ret, 1, data) == b"\xc3",
                     "iter ret byte not c3 at %#x" % ret)
        # Pinned bytes, as before.
        for addr, hexs in BYTE_CHECKS:
            got = txt(addr, len(hexs.split()), data).hex(" ")
            _require(got == hexs,
                     "bytes at %#x: %s != %s" % (addr, got, hexs))
        # E8 caller displacement recomputation, as before.
        for site, target in E8_CALLERS.items():
            _require(rel32_call(site, data) == target,
                     "call at %#x does not target %#x" % (site, target))
        # GOT relocations and panic Locations, read in-process
        # from .rela.dyn instead of readelf text.
        relmap = _reloc_addends(data)
        _require(len(relmap) == EXPECT_RELA,
                 ".rela.dyn entry count is not exact")
        for slot, addend in GOT_CHECKS.items():
            _require(relmap.get(slot) == addend,
                     "GOT slot %#x: %s != %s"
                     % (slot, relmap.get(slot), addend))
        # No .rela.dyn addend names a claimed FDE start, as
        # recorded for grow/build/iter/drain.
        for name in ("grow", "build", "iter", "drain"):
            _require(format(FDES[name][0], "x") not in relmap.values(),
                     "unexpected GOT addend for %s" % name)
        ro_addr, _ro_off, ro_size, _roe = sections[".rodata"]
        for struct_va, (fva, flen, line, col) in LOCATIONS.items():
            _require(relmap.get(struct_va) == format(fva, "x"),
                     "Location %#x file ptr reloc mismatch" % struct_va)
            # .data.rel.ro file offset = VA - 0x2000, checked
            # against the section containing the struct.
            _require(any(addr - offset == 0x2000
                         and addr <= struct_va
                         and struct_va + 24 <= addr + size
                         for addr, offset, size, _e in sections.values()),
                     "Location %#x is outside a va - 0x2000 section"
                     % struct_va)
            raw = dr(struct_va, 24, data)
            _fptr, flen_got, linecol = struct.unpack("<QQQ", raw)
            _require(flen_got == flen,
                     "Location %#x file len mismatch" % struct_va)
            _require((linecol & 0xFFFFFFFF) == line
                     and (linecol >> 32) == col,
                     "Location %#x line/col mismatch" % struct_va)
        for mva, mlen, prefix in MESSAGES:
            _require(ro_addr <= mva and mva + mlen <= ro_addr + ro_size,
                     "message %#x is outside .rodata" % mva)
            _require(data[mva:mva + mlen] == prefix,
                     "message at %#x mismatch" % mva)
        check_manifest(packet)
    except ValueError as exc:
        # An identity refusal fails the verifier through fail(),
        # exactly as a tampered packet did before.
        fail(str(exc))
    print("grow-build verifier: all checks passed")
    return 0


def _read_file_exists(path):
    """True when path is an existing regular file (not a symlink):
    the original main() fell back to the cwd-relative binary path
    when the repo-relative one did not exist."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode)


if __name__ == "__main__":
    sys.exit(main())
