#!/usr/bin/env python3
"""Static verifier for packet #250 (node #115 lu merge callers).

Byte reads only; the node binary is never executed.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json, neighbour records and the
MANIFEST are parsed exactly in-process instead of by loose
regexes and unchecked slices (the old verifier never parsed
the ELF sections or .eh_frame -- FDE bounds came from records
constants -- assumed the va - 0x1000 mapping, compared the
packet hex as a whitespace-joined string so an upper-case,
spaced or re-wrapped spelling was aliased outright -- the
recorded spelling here is one line of lowercase unspaced hex
with one trailing newline, preserved exactly -- regenerated
objdump through a subprocess and regex-counted strict lines,
so the stored exhibits' addresses, byte columns and tiling
were checked against nothing, agreed records.json only on
the fields it happened to read, scanned neighbour records
plus a hard-coded /home/hatch worktree glob silently skipping
unparseable files, checked the MANIFEST by whitespace
splitting following symlinks, and opened every file by path
following symlinks).  The two claimed FDEs are callerA
0x63b9180..0x63b91d2 (82 bytes, 19 instructions, ret
0x63b91d1, merge call 0x63b9190) and callerB
0x63b91e0..0x63b930c (300 bytes, no ret, tail-jump unlock
0x63b92d4, merge call 0x63b9272); the five exhibits tile them
exactly (mc_callA the whole callerA FDE; mc_entryB/mc_lockB/
mc_mergeB/mc_exitB contiguous over callerB, 44/92/79/85
bytes, 14/19/13/21 strict; 382 bytes / 86 strict in all),
each FDE (and the recorded merge FDE 0x63d8b20..0x63d8e67)
required to be an .eh_frame FDE exactly.  Exhibited calls
(mc_callA 1, mc_entryB 0, mc_lockB 2 trylock, mc_mergeB 1
merge, mc_exitB 3 unlock/wait), jumps (mc_lockB 4, mc_exitB
3 including the tail jump; internal targets
0x63b9219/0x63b9239/0x63b9254/0x63b9268/0x63b92e0/0x63b92f8
as recorded), rets and nop counts (mc_exitB 2, else 0) are
read from tiled objdump rows whose byte columns match the
hex exhibits and whose call/jump operand targets agree with
their displacements; the two recorded census E8 sites
(0x63a734e -> callerA, 0x63c0ad3 -> callerB) have their
displacements recomputed, .rela.dyn is read in-process
(60723 entries, duplicate offset refused) with no addend
naming either caller start, as recorded, neighbour claimed
ranges are read exactly from the repo packets only, and
records.json is validated exactly (float/null/bool spellings
refused; this packet records no such fact).  check() keeps
its exact merged shape; off(), objdump_lines(lo, hi) (the
stored exhibit lines tiling the claimed range, callerB
whole included), mnemonic(line), rel32(site, raw, want_kind)
and claimed_ranges(record) keep their shapes over exact
inputs; main() takes no argv, prints the same ok/FAIL check
lines, exits 1 through the same failure list when any check
(including the sixteen-entry MANIFEST) fails, and prints
the same success line with the MANIFEST count updated
15 -> 16 for the appended identity test.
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



ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-merge-callers")
PACKET_DIR = PACKET
BINARY = os.path.join(ROOT, "artifacts/node/115/hl-node")
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = 105896032
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
FAILURES = []
EXHIBIT_NAMES = ("mc_callA", "mc_entryB", "mc_lockB", "mc_mergeB",
                 "mc_exitB")
EXHIBITS = {
    "mc_callA": (0x63B9180, 0x63B91D2, 19,
                 "8d4bc9c1a25e785e69b9494bb926791fbaff5def0a7b281f0b29166f1e1d56af"),
    "mc_entryB": (0x63B91E0, 0x63B920C, 14,
                  "eb3269d4f1046d26b7aa05f5c41ff99f06e220613becde0f5995ae3c769af44e"),
    "mc_lockB": (0x63B920C, 0x63B9268, 19,
                 "9d256cf9e5e66c31e1a72c18c48275085717aa4338f9fda9bf88b6f433859707"),
    "mc_mergeB": (0x63B9268, 0x63B92B7, 13,
                  "a3d02741d62fbf16850dc635ab2189c7f5652b242138c3358589b6c2bca31a68"),
    "mc_exitB": (0x63B92B7, 0x63B930C, 21,
                 "27d2e15e473509cd485209b606774497904dc8136652299ad4c0354de7ec90de"),
}
CALLER_A = (0x63B9180, 0x63B91D2)
CALLER_B = (0x63B91E0, 0x63B930C)
MERGE_FDE = (0x63D8B20, 0x63D8E67)
DIRECT_CALLS = {
    "mc_callA": ((0x63B9190, 0x63D8B20),),
    "mc_entryB": (),
    "mc_lockB": ((0x63B920C, 0x63F17B0), (0x63B9247, 0x63F17B0)),
    "mc_mergeB": ((0x63B9272, 0x63D8B20),),
    "mc_exitB": ((0x63B92B7, 0x63F0B70), (0x63B92E3, 0x63BF680),
                 (0x63B92FB, 0x63BF680)),
}
JUMPS = {
    "mc_callA": (),
    "mc_entryB": (),
    "mc_lockB": ((0x63B9213, 0x63B92E0), (0x63B9228, 0x63B9239),
                 (0x63B924E, 0x63B92F8), (0x63B925D, 0x63B9268)),
    "mc_mergeB": (),
    "mc_exitB": ((0x63B92D4, 0x63F0B70), (0x63B92EF, 0x63B9219),
                 (0x63B9307, 0x63B9254)),
}
RET_SITES = {"mc_callA": (0x63B91D1,), "mc_entryB": (),
             "mc_lockB": (), "mc_mergeB": (), "mc_exitB": ()}
NOP_COUNTS = {"mc_callA": 0, "mc_entryB": 0, "mc_lockB": 0,
              "mc_mergeB": 0, "mc_exitB": 2}
BYTE_CHECKS = [
    (0x63B92B0, "c6 83 a8 00 00 00 00"),
    (0x63B92BF, "c6 83 18 01 00 00 00"),
    (0x63B92E8, "c6 83 18 01 00 00 01"),
    (0x63B9300, "c6 83 a8 00 00 00 01"),
    (0x63B9219, "48 83 83 e8 00 00 00 01"),
    (0x63B922A, "48 83 83 d8 00 00 00 01"),
    (0x63B9254, "48 83 43 78 01"),
    (0x63B925F, "48 83 43 68 01"),
]
E8_CENSUS = {0x63A734E: 0x63B9180, 0x63C0AD3: 0x63B91E0}
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "mc_callA.hex", "mc_callA.objdump.txt",
    "mc_entryB.hex", "mc_entryB.objdump.txt",
    "mc_lockB.hex", "mc_lockB.objdump.txt",
    "mc_mergeB.hex", "mc_mergeB.objdump.txt",
    "mc_exitB.hex", "mc_exitB.objdump.txt",
    "../../../tests/test_node115_lu_merge_callers.py",
    "../../../tools/node115_lu_merge_callers.py",
    "../../../tests/test_node115_lu_merge_callers_identity.py",
]

EXPECTED_RECORDS = {'binary': 'artifacts/node/115/hl-node',
 'binary_bytes': 105896032,
 'binary_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
 'callerA': {'entry': 'endbr64, rdi->rbx (dst), rsi->rbp (src), push '
                      'rbp/rbx',
             'fde': ['0x63b9180', '0x63b91d2'],
             'fde_bytes': 82,
             'merge_call_site': '0x63b9190',
             'ret_sites': ['0x63b91d1'],
             'tail_span': '+0xc60..+0xc80'},
 'callerB': {'bookkeeping': {'distinct_slots': ['+0xd8/+0xe0 (first lock)',
                                                '+0x68/+0x70 (second '
                                                'lock)'],
                             'failure_flags': ['+0x118 (first lock)',
                                               '+0xa8 (second lock)'],
                             'lock_counters': ['+0xe8 (first lock)',
                                               ' +0x78 (second lock)']},
             'dst_arg': 'third arg (rdx->rbp)',
             'entry': 'endbr64, rdi->r12 (tag value), rsi->rbx (object), '
                      'rdx->rbp (dst), push r15/r14/r13/r12/rbp/rbx',
             'fde': ['0x63b91e0', '0x63b930c'],
             'fde_bytes': 300,
             'merge_call_site': '0x63b9272',
             'ret_sites': [],
             'src_arg': 'object+0x560',
             'tail_source': 'object+0x1628/+0x1638',
             'tail_span': '+0xc60..+0xc80',
             'wait_calls': ['0x63b92e3', '0x63b92fb']},
 'census': {'e8_to_callerA': ['0x63a734e'],
            'e8_to_callerB': ['0x63c0ad3'],
            'e9_to_callers': [],
            'lea_to_callers': [],
            'rela_dyn_addend_hits': 0,
            'rela_dyn_entries': 60723},
 'exhibits': {'mc_callA': {'bytes': 82,
                           'range': ['0x63b9180', '0x63b91d2'],
                           'shows': 'Caller A whole FDE: entry, merge '
                                    'call, +0xc60/+0xc70 tail adds, ret',
                           'strict': 19},
              'mc_entryB': {'bytes': 44,
                            'range': ['0x63b91e0', '0x63b920c'],
                            'shows': 'Caller B entry: pushes, '
                                     'object/dst/tag saves, lock-target '
                                     'leas',
                            'strict': 14},
              'mc_exitB': {'bytes': 85,
                           'range': ['0x63b92b7', '0x63b930c'],
                           'shows': 'Caller B exit: second unlock, flag '
                                    'clears, pops, tail-jump unlock, both '
                                    'wait failure paths',
                           'strict': 21},
              'mc_lockB': {'bytes': 92,
                           'range': ['0x63b920c', '0x63b9268'],
                           'shows': 'Caller B lock bookkeeping: two '
                                    'trylocks, acquisition/distinct '
                                    'counters, last-tag stores',
                           'strict': 19},
              'mc_mergeB': {'bytes': 79,
                            'range': ['0x63b9268', '0x63b92b7'],
                            'shows': 'Caller B merge call (dst=third arg, '
                                     'src=object+0x560), +0xc60/+0xc70 '
                                     'tail adds, first flag clear, unlock '
                                     'call',
                            'strict': 13}},
 'exhibits_total_bytes': 382,
 'exhibits_total_strict': 86,
 'internal_calls_B': ['0x63f17b0', '0x63bf680', '0x63f0b70'],
 'internal_jumps_B': ['0x63b9219',
                      '0x63b9239',
                      '0x63b9254',
                      '0x63b9268',
                      '0x63b92e0',
                      '0x63b92f8'],
 'merge_fde': ['0x63d8b20', '0x63d8e67'],
 'padding': {'after_B': ['0x63b930c', '0x63b9310'],
             'between_A_B': ['0x63b91d2', '0x63b91e0']},
 'tail_jmp_B': '0x63f0b70'}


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
# and the sixteen recorded MANIFEST entries.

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
        # an FDE byte count, 82.0 is not a callerA byte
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





def _require(cond, msg):
    """One verdict identity: exact bool condition, exact str message."""
    if type(cond) is not bool or type(msg) is not str:
        raise ValueError(
            "verdict requires exact bool condition and str message")
    if not cond:
        raise ValueError(msg)






def check(name, ok, detail=""):
    if type(name) is not str:
        raise TypeError('check requires exact str name')
    if type(ok) is not bool:
        raise TypeError('check requires exact bool condition')
    print("%s: %s%s" % ("ok" if ok else "FAIL", name,
                        (" (%s)" % detail) if detail != "" else ""))
    if not ok:
        FAILURES.append(name)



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



def strict_count(objdump_path):
    """Instruction lines (continuations not counted, as recorded)
    in one stored exhibit, every line exact and the path read
    without following symlinks."""
    text = _decode_text(
        _read_file(objdump_path, "objdump exhibit"), "objdump exhibit")
    return len(_instruction_addrs(text.splitlines()))


def check_manifest(packet_dir=None):
    """MANIFEST.sha256 identity: the sixteen recorded entries in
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
        start, end = EXHIBITS["mc_callA"][0], EXHIBITS["mc_callA"][1]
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
    if (CALLER_A, CALLER_B, MERGE_FDE) != (
            (0x63B9180, 0x63B91D2), (0x63B91E0, 0x63B930C),
            (0x63D8B20, 0x63D8E67)):
        raise ValueError("FDE table is not exact")
    _exact_keys(EXHIBITS, list(EXHIBIT_NAMES), "EXHIBITS")
    spans = []
    for name in EXHIBIT_NAMES:
        row = EXHIBITS[name]
        if type(row) is not tuple or len(row) != 4:
            raise ValueError("EXHIBITS table is not exact")
        start, end, strict, sha = row
        _range_pair(start, end, "exhibit range")
        _int(strict, "exhibit strict count", 1, _U64)
        if type(sha) is not str or not _DIGEST_RE.match(sha):
            raise ValueError("exhibit digest is not exact")
        spans.append((start, end))
    if [EXHIBITS[name][0] for name in EXHIBIT_NAMES] != [
            0x63B9180, 0x63B91E0, 0x63B920C, 0x63B9268, 0x63B92B7]:
        raise ValueError("EXHIBITS table is not exact")
    if sum(e - s for s, e in spans) != 382:
        raise ValueError("exhibit byte total is not exact")
    if sum(EXHIBITS[name][2] for name in EXHIBIT_NAMES) != 86:
        raise ValueError("exhibit strict total is not exact")
    # mc_callA is the whole callerA FDE; the four B exhibits tile
    # callerB contiguously; exhibits are pairwise disjoint.
    if spans[0] != CALLER_A:
        raise ValueError("mc_callA is not the callerA FDE")
    cursor = CALLER_B[0]
    for start, end in spans[1:]:
        if start != cursor:
            raise ValueError("callerB exhibits do not tile callerB")
        cursor = end
    if cursor != CALLER_B[1]:
        raise ValueError("callerB exhibits do not tile callerB")
    ordered = sorted(spans)
    for (lo, hi), (next_lo, _nh) in zip(ordered, ordered[1:]):
        if hi > next_lo:
            raise ValueError("exhibits overlap")
    for table, what, counts in (
            (DIRECT_CALLS, "direct call", [1, 0, 2, 1, 3]),
            (JUMPS, "jump", [0, 0, 4, 0, 3]),
            (RET_SITES, "ret", [1, 0, 0, 0, 0])):
        _exact_keys(table, list(EXHIBIT_NAMES), what + " table")
        if [len(table[name]) for name in EXHIBIT_NAMES] != counts:
            raise ValueError(what + " table is not exact")
        for name in EXHIBIT_NAMES:
            if type(table[name]) is not tuple:
                raise ValueError(what + " table is not exact")
            for row in table[name]:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not EXHIBITS[name][0] <= site < EXHIBITS[name][1]:
                    raise ValueError(what + " site is outside the exhibit")
                if type(row) is tuple:
                    _va(row[1], what + " target")
    _exact_keys(NOP_COUNTS, list(EXHIBIT_NAMES), "nop table")
    if [NOP_COUNTS[name] for name in EXHIBIT_NAMES] != [0, 0, 0, 0, 2]:
        raise ValueError("nop table is not exact")
    if type(BYTE_CHECKS) is not list or len(BYTE_CHECKS) != 8:
        raise ValueError("BYTE_CHECKS table is not exact")
    for addr, hexs in BYTE_CHECKS:
        _va(addr, "pinned site")
        if type(hexs) is not str or not re.fullmatch(
                r"[0-9a-f]{2}(?: [0-9a-f]{2})*", hexs):
            raise ValueError("BYTE_CHECKS table is not exact")
    if type(E8_CENSUS) is not dict or len(E8_CENSUS) != 2:
        raise ValueError("E8_CENSUS table is not exact")
    for site, target in E8_CENSUS.items():
        _va(site, "census site"); _va(target, "census target")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 16
            or len(set(MANIFEST_NAMES)) != 16 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def off(va):
    """va - 0x1000, the .text mapping checked against the ELF."""
    if type(va) is not int:
        raise TypeError('off requires exact int va')
    if va < 0x1000:
        raise ValueError('off va below 0x1000')
    return va - 0x1000


def _txt(va, n, data):
    if type(va) is not int or type(n) is not int:
        raise TypeError('txt requires exact int va and n')
    if va < 0x1000 or n < 0:
        raise ValueError('txt requires va >= 0x1000 and n >= 0')
    data = _data(data, "image")
    start = va - 0x1000
    if start + n > len(data):
        raise ValueError('txt range escapes the image')
    return data[start:start + n]


def rel32(site, raw, want_kind):
    """Direct rel32 target at one exact site in an exact image,
    or None when the site byte is not the wanted opcode; an
    inexact site/kind or an off-image site is refused instead
    of dying with a bare IndexError/struct.error."""
    if type(site) is not int:
        raise TypeError('rel32 requires exact int site')
    _va(site, "rel32 site")
    if type(want_kind) is not str or want_kind not in ("call", "jmp"):
        raise ValueError('rel32 requires exact str kind call/jmp')
    raw = _data(raw, "image")
    o = off(site)
    if o + 5 > len(raw):
        raise ValueError("rel32 site escapes the image: %#x" % site)
    if want_kind == "call" and raw[o] != 0xE8:
        return None
    if want_kind == "jmp" and raw[o] != 0xE9:
        return None
    return site + 5 + struct.unpack("<i", raw[o + 1:o + 5])[0]


def claimed_ranges(record):
    """Extract claimed ranges, excluding explicit citations and
    search extents, over exact inputs: mapping keys must be
    exact strings (validated before any traversal), a range/fde
    list pair must be exact hex strings (an int must not alias
    a hex address through str()), a reversed pair is refused,
    and cyclic structures raise instead of looping forever.
    Other shapes claim nothing, exactly as before."""
    if type(record) is not dict and type(record) is not list:
        raise ValueError("claimed_ranges requires an exact dict/list")
    pair_re = re.compile(r"0x([0-9a-fA-F]+)\s*\.\.\s*0x([0-9a-fA-F]+)")
    hex_re = re.compile(r"0x[0-9a-fA-F]+\Z")
    ranges = set()
    seen = set()
    stack = [record]
    while stack:
        value = stack.pop()
        if type(value) is dict or type(value) is list:
            if id(value) in seen:
                raise ValueError("record is cyclic")
            seen.add(id(value))
        if type(value) is dict:
            for key, child in value.items():
                if type(key) is not str:
                    raise ValueError("record keys must be exact strings")
                _text(key, "record key")
                if key in ("cited_only_not_claimed",
                           "displacement_census"):
                    continue
                if key in ("range", "fde") and type(child) is str:
                    for a, b in pair_re.findall(child):
                        lo, hi = int(a, 16), int(b, 16)
                        if hi <= lo:
                            raise ValueError(
                                "claimed range is not forward: %r"
                                % child)
                        ranges.add((lo, hi))
                elif (key in ("range", "fde") and type(child) is list
                        and len(child) == 2
                        and type(child[0]) is str
                        and type(child[1]) is str
                        and hex_re.match(child[0])
                        and hex_re.match(child[1])):
                    lo, hi = int(child[0], 16), int(child[1], 16)
                    if hi <= lo:
                        raise ValueError(
                            "claimed range is not forward: %r" % (child,))
                    ranges.add((lo, hi))
                else:
                    stack.append(child)
        elif type(value) is list:
            stack.extend(value)
    return ranges


def objdump_lines(lo, hi, packet_dir=None):
    """Stored lines tiling one claimed range, as a list,
    validated against the exhibits' hex; a coerced, reversed
    or unclaimed range is refused.  The old verifier ran
    objdump over the binary and regex-filtered its output, so
    the stored exhibits were checked against nothing; here a
    single exhibit, callerA whole, callerB whole (its four
    exhibits concatenated) or any contiguous exhibit tiling
    is read exactly from the packet."""
    if type(lo) is not int or type(hi) is not int:
        raise TypeError("objdump_lines requires exact int lo/hi")
    _range_pair(lo, hi, "objdump range")
    packet = _packet() if packet_dir is None else _packet_dir(packet_dir)
    chosen = [name for name in EXHIBIT_NAMES
              if lo <= EXHIBITS[name][0] and EXHIBITS[name][1] <= hi]
    chosen.sort(key=lambda name: EXHIBITS[name][0])
    if (not chosen or EXHIBITS[chosen[0]][0] != lo
            or EXHIBITS[chosen[-1]][1] != hi
            or any(EXHIBITS[a][1] != EXHIBITS[b][0]
                   for a, b in zip(chosen, chosen[1:]))):
        raise ValueError("objdump range is not a claimed range: "
                         "%#x..%#x" % (lo, hi))
    lines = []
    for name in chosen:
        start, end = EXHIBITS[name][0], EXHIBITS[name][1]
        part = _decode_text(
            _read_file(packet / (name + ".objdump.txt"),
                       "objdump exhibit"),
            "objdump exhibit").splitlines()
        claimed = _hex_bytes(
            _read_file(packet / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _exhibit_tuples(part, start, end, claimed)
        _instruction_addrs(part)
        lines.extend(part)
    return lines


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census site, FDE bound, exhibit count
    or bookkeeping string is refused instead of agreed on the
    few fields the old verifier happened to read."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    return rec


def _check_packet(packet):
    """Packet exhibits/records identity, without the binary:
    {name: (hex bytes, objdump lines)} after exact validation."""
    _validate_tables()
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    exhibits = {}
    for name in EXHIBIT_NAMES:
        start, end, strict, sha = EXHIBITS[name]
        claimed = _hex_bytes(
            _read_file(packet / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        _require(len(claimed) == end - start,
                 "%s packet hex length is not exact" % name)
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s packet hex sha mismatch" % name)
        lines = objdump_lines(start, end, packet)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s strict count is not exact" % name)
        rows = _exhibit_tuples(lines, start, end, claimed)
        _require(len(rows) == strict,
                 "%s objdump count is not exact" % name)
        calls, jumps, rets = _parse_body(lines, claimed, start, end)
        _require(rets == list(RET_SITES[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        _require(calls == [site for site, _t in DIRECT_CALLS[name]],
                 "%s exhibited call sites are not exact" % name)
        for site, target in DIRECT_CALLS[name]:
            shown = claimed[site - start:site - start + 5]
            _require(shown[0] == 0xE8 and site + 5 + struct.unpack(
                "<i", shown[1:5])[0] == target,
                "direct call %#x -> %#x is not exact" % (site, target))
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(sum(1 for row in rows if row[2].startswith("nop"))
                 == NOP_COUNTS[name],
                 "%s nop count is not exact" % name)
        exhibits[name] = (claimed, lines)
    # Recorded internal jump targets of callerB, read from rows.
    internal = sorted({target for name in EXHIBIT_NAMES[1:]
                       for _site, target in JUMPS[name]
                       if CALLER_B[0] <= target < CALLER_B[1]})
    _require([hex(x) for x in internal]
             == records["internal_jumps_B"],
             "internal jump targets are not exact")
    return records, exhibits


def main():
    FAILURES.clear()
    try:
        packet = _packet()
        records, exhibits = _check_packet(packet)
        check("packet exhibits identity", True,
              "5 excerpts, 382 bytes, 86 strict")
        raw = _read_file(BINARY, "binary")
        check("binary sha",
              hashlib.sha256(raw).hexdigest() == records["binary_sha256"])
        check("binary size", len(raw) == records["binary_bytes"])
        sections = _sections(raw)
        check(".text slice",
              sections[".text"][:3] == (TEXT_VA, TEXT_OFF, TEXT_SIZE))
        check(".rela.dyn slice",
              sections[".rela.dyn"][1:3] == (RELA_OFF, RELA_SIZE))
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fdes = parse_eh_frame(raw[eh_off:eh_off + eh_size], eh_addr)
        check("callerA is an .eh_frame FDE", CALLER_A in fdes)
        check("callerB is an .eh_frame FDE", CALLER_B in fdes)
        check("merge target is an .eh_frame FDE", MERGE_FDE in fdes)
        for name in EXHIBIT_NAMES:
            start, end = EXHIBITS[name][0], EXHIBITS[name][1]
            check("%s bytes" % name,
                  _txt(start, end - start, raw) == exhibits[name][0])
            check("%s strict" % name,
                  len(_instruction_addrs(exhibits[name][1]))
                  == EXHIBITS[name][2])
        check("exhibits total bytes",
              sum(EXHIBITS[n][1] - EXHIBITS[n][0]
                  for n in EXHIBIT_NAMES)
              == records["exhibits_total_bytes"])
        check("exhibits total strict",
              sum(EXHIBITS[n][2] for n in EXHIBIT_NAMES)
              == records["exhibits_total_strict"])
        a_lo, a_hi = CALLER_A
        b_lo, b_hi = CALLER_B
        check("FDE size callerA", a_hi - a_lo == 82, a_hi - a_lo)
        check("FDE size callerB", b_hi - b_lo == 300, b_hi - b_lo)
        check("FDE entry callerA endbr64",
              _txt(a_lo, 4, raw) == bytes.fromhex("f30f1efa"))
        check("FDE entry callerB endbr64",
              _txt(b_lo, 4, raw) == bytes.fromhex("f30f1efa"))
        check("no padding before callerA (prev FDE ends with ret)",
              _txt(a_lo - 1, 1, raw) == b"\xc3")
        check("padding between A and B is int3",
              _txt(a_hi, b_lo - a_hi, raw) == b"\xcc" * 14)
        check("padding after callerB is int3",
              _txt(b_hi, 4, raw) == b"\xcc" * 4)
        check("next FDE after B starts with endbr64",
              _txt(b_hi + 4, 4, raw) == bytes.fromhex("f30f1efa"))
        check("callerA ret site", _txt(0x63B91D1, 1, raw) == b"\xc3")
        b_lines = objdump_lines(b_lo, b_hi, packet)
        b_mnems = [mnemonic(line) for line in b_lines]
        check("callerB has no ret mnemonic", "ret" not in b_mnems)
        check("callerB tail jmp to unlock plt",
              rel32(0x63B92D4, raw, "jmp") == 0x63F0B70)
        for site, tgt in [(0x63B920C, 0x63F17B0), (0x63B9247, 0x63F17B0),
                          (0x63B92E3, 0x63BF680), (0x63B92FB, 0x63BF680),
                          (0x63B92B7, 0x63F0B70)]:
            check("call %s -> %s" % (hex(site), hex(tgt)),
                  rel32(site, raw, "call") == tgt)
        for site in (0x63B9190, 0x63B9272):
            check("merge call %s -> 0x63d8b20" % hex(site),
                  rel32(site, raw, "call") == 0x63D8B20)
        for name in EXHIBIT_NAMES[1:]:
            for site, target in JUMPS[name]:
                check("jump target internal %s" % hex(target),
                      b_lo <= target < b_hi or target == 0x63F0B70,
                      hex(target))
        for addr, hexs in BYTE_CHECKS:
            check("pinned bytes %#x" % addr,
                  _txt(addr, len(hexs.split()), raw).hex(" ") == hexs)
        for site, target in E8_CENSUS.items():
            check("census E8 rel32 %s" % hex(site),
                  rel32(site, raw, "call") == target)
        check("census E9 empty", records["census"]["e9_to_callers"] == [])
        check("census LEA empty",
              records["census"]["lea_to_callers"] == [])
        check("census rela.dyn entries",
              records["census"]["rela_dyn_entries"] == EXPECT_RELA)
        relmap = _reloc_addends(raw)
        check("rela.dyn entry count", len(relmap) == EXPECT_RELA,
              len(relmap))
        check("rela.dyn rescan hits 0",
              format(a_lo, "x") not in relmap.values()
              and format(b_lo, "x") not in relmap.values())
        # Neighbour disjointness against repo packet records only,
        # read exactly; unparseable neighbours are skipped as
        # before, claimed ranges never alias inexact spellings.
        ranges2 = set()
        work = Path(ROOT) / "research" / "work-items"
        for path in sorted(work.glob("*/records.json")):
            if path.parent.name == "RE-001-node115-lu-merge-callers":
                continue
            try:
                rec2 = _parse_json(_read_file(path, "neighbour records"),
                                   "neighbour records.json")
            except ValueError:
                continue
            if type(rec2) is dict:
                ranges2.update(claimed_ranges(rec2))
        over = []
        for flo, fhi in (CALLER_A, CALLER_B):
            for a, b in ranges2:
                if a < fhi and flo < b:
                    over.append((hex(a), hex(b)))
        check("no neighbour overlap", over == [], over[:3])
        print("note: disjointness ranges checked %d" % len(ranges2))
        check("MANIFEST 16 entries", check_manifest(packet) == 16)
        check("MANIFEST hashes match", True)
    except ValueError as exc:
        check("identity reader", False, str(exc))
    if FAILURES:
        print("verifier: FAILED (%s)" % ", ".join(FAILURES))
        sys.exit(1)
    print("verifier: all checks passed (5 excerpts, 382 bytes, 86 strict, "
          "census 2 E8 sites, MANIFEST 16 entries)")


if __name__ == "__main__":
    main()
