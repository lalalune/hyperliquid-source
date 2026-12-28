#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-handon.

Reads only bytes from artifacts/node/115/hl-node; never executes it.
Checks: binary identity, exhibit regeneration, strict counts, key-byte
targets, census (E8/E9 sites + .rela.dyn GOT absence), FDE bounds,
exhibit disjointness/containment, and MANIFEST coverage.
Exit 0 only if every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the hex
and objdump exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and whitespace
splits (the old verifier opened the binary, packet and MANIFEST
by path following symlinks, assumed the va - 0x1000 mapping and
the .text/.rela.dyn slices without checking them against the
ELF, accepted the hex exhibits in any case/spacing/wrapping
strip() would take, counted strict lines by tab-split alone
dropping malformed lines, never read records.json, printed a
0 LEA census it never scanned, split MANIFEST lines on the
first double-space or " *" skipping blanks/duplicates with
paths free to escape the packet via resolve(), and let main()
die with a traceback when the binary was absent).  The exhibits
are the five hand-on excerpts (ho_lock 89B/26 strict, ho_loop
35B/10, ho_join 55B/11, ho_reenter 33B/9, ho_acct 54B/9; 266
bytes, 65 strict, 6 exhibited calls, 3 jumps, 0 rets): their
stored objdump rows tile each range exactly and their byte
columns match the single-line lowercase hex exhibits.
.rela.dyn is read in-process (60723 entries, duplicate offsets
refused; no addend names the hand-on target), the hand-on FDE
(0x63b38d0..0x63b3af1, 545B) and the recorded census caller
FDE starts are required in .eh_frame exactly, and the
whole-.text census keeps the old every-position scan semantics
bounds-safe with the recorded lists pinned exactly (6 E8 sites,
2 E9 sites, LEA/GOT none -- the LEA scan is now actually run).
fail(), read() and main() keep their exact merged shapes and
verdicts (including the merged exact-str and lone-surrogate
fail() guards and the exact-int/bounds read() guard; main()
fails closed when the binary is absent), and the sixteen-entry
MANIFEST (count updated 15 -> 16 for the appended identity
test) is checked exactly.  Importing this module mutates
nothing and reads nothing.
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



SLUG = "RE-001-node115-lu-handon"
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / SLUG
PACKET_DIR = PACKET
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
_SHA_EXACT = SHA
SIZE = 105896032
TEXT_VA, TEXT_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8
EXPECT_RELA = 60723
HANDON = 0x63B38D0
FDE_START, FDE_END = 0x63B38D0, 0x63B3AF1
DATA = None

EXHIBITS = [('ho_lock', 104544464, 104544553, 89, 26),
 ('ho_loop', 104544608, 104544643, 35, 10),
 ('ho_join', 104544672, 104544727, 55, 11),
 ('ho_reenter', 104544886, 104544919, 33, 9),
 ('ho_acct', 104544919, 104544973, 54, 9)]

# (site, opcode, expected target) for E8/E9 checks.
CALLS = [(104544520, 232, 104798128, 'trylock PLT'),
 (104544628, 232, 104536928, 'chain call'),
 (104544692, 232, 104520528, 'join call 1'),
 (104544722, 232, 104531296, 'join call 2'),
 (104544794, 232, 104536928, 'single call'),
 (104544819, 232, 104593024, 'wait helper'),
 (104544848, 232, 104602688, 'probe 1'),
 (104544871, 232, 104602688, 'probe 2'),
 (104544893, 232, 104794992, 'unlock call'),
 (104544914, 232, 104542336, 're-entry'),
 (104544768, 233, 104794992, 'unlock tail'),
 (104542481, 233, 104544464, 'census release tail'),
 (104545043, 233, 104544464, 'census shim tail')]

# (site, expected bytes) for fixed-opcode key sites.
KEY_BYTES = [(104544553, b'I\xf7\x07\x00\x00\x01\x00', 'bit16 test'),
 (104544562, b'\x80\xbb\xe8K\x00\x00\x00', 'dest+0x4be8 cmp'),
 (104544585, b'H=\xff?\x00\x00', 'size cmp 0x3fff'),
 (104544727, b'\xc6Ch\x00', 'flag clear'),
 (104545028, b'I\x81`\x08\x00\xf0\xff\xff', 'shim andq node+8'),
 (104545036, b'I\x81 \xff\x7f\xff\xff', 'shim andq node[0]')]

CENSUS_E8 = (104549025, 104550790, 104550821, 104551517, 104551640, 104603413)
CENSUS_E9 = (104542481, 104545043)

MANIFEST_FILES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'ho_lock.hex',
 'ho_lock.objdump.txt',
 'ho_loop.hex',
 'ho_loop.objdump.txt',
 'ho_join.hex',
 'ho_join.objdump.txt',
 'ho_reenter.hex',
 'ho_reenter.objdump.txt',
 'ho_acct.hex',
 'ho_acct.objdump.txt',
 '../../../tools/node115_lu_handon.py',
 '../../../tests/test_node115_lu_handon.py',
 '../../../tests/test_node115_lu_handon_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)

_EXHIBITS_EXACT = [('ho_lock', 104544464, 104544553, 89, 26),
 ('ho_loop', 104544608, 104544643, 35, 10),
 ('ho_join', 104544672, 104544727, 55, 11),
 ('ho_reenter', 104544886, 104544919, 33, 9),
 ('ho_acct', 104544919, 104544973, 54, 9)]
_CALLS_EXACT = [(104544520, 232, 104798128, 'trylock PLT'),
 (104544628, 232, 104536928, 'chain call'),
 (104544692, 232, 104520528, 'join call 1'),
 (104544722, 232, 104531296, 'join call 2'),
 (104544794, 232, 104536928, 'single call'),
 (104544819, 232, 104593024, 'wait helper'),
 (104544848, 232, 104602688, 'probe 1'),
 (104544871, 232, 104602688, 'probe 2'),
 (104544893, 232, 104794992, 'unlock call'),
 (104544914, 232, 104542336, 're-entry'),
 (104544768, 233, 104794992, 'unlock tail'),
 (104542481, 233, 104544464, 'census release tail'),
 (104545043, 233, 104544464, 'census shim tail')]
_KEY_BYTES_EXACT = [(104544553, b'I\xf7\x07\x00\x00\x01\x00', 'bit16 test'),
 (104544562, b'\x80\xbb\xe8K\x00\x00\x00', 'dest+0x4be8 cmp'),
 (104544585, b'H=\xff?\x00\x00', 'size cmp 0x3fff'),
 (104544727, b'\xc6Ch\x00', 'flag clear'),
 (104545028, b'I\x81`\x08\x00\xf0\xff\xff', 'shim andq node+8'),
 (104545036, b'I\x81 \xff\x7f\xff\xff', 'shim andq node[0]')]
_CENSUS_E8_EXACT = (104549025, 104550790, 104550821, 104551517, 104551640, 104603413)
_CENSUS_E9_EXACT = (104542481, 104545043)
_MANIFEST_FILES_EXACT = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'ho_lock.hex',
 'ho_lock.objdump.txt',
 'ho_loop.hex',
 'ho_loop.objdump.txt',
 'ho_join.hex',
 'ho_join.objdump.txt',
 'ho_reenter.hex',
 'ho_reenter.objdump.txt',
 'ho_acct.hex',
 'ho_acct.objdump.txt',
 '../../../tools/node115_lu_handon.py',
 '../../../tests/test_node115_lu_handon.py',
 '../../../tests/test_node115_lu_handon_identity.py']
CALL_SITES = {'ho_acct': (),
 'ho_join': (104544692, 104544722),
 'ho_lock': (104544520,),
 'ho_loop': (104544628,),
 'ho_reenter': (104544893, 104544914)}
JUMPS = {'ho_acct': (),
 'ho_join': (),
 'ho_lock': ((104544527, 104544816), (104544542, 104544553)),
 'ho_loop': ((104544641, 104544608),),
 'ho_reenter': ()}
RETS = {'ho_acct': (),
 'ho_join': (),
 'ho_lock': (),
 'ho_loop': (),
 'ho_reenter': ()}

EXPECTED_RECORDS = {'arg_convention': ['thread',
                    'ref=seg+0x29b0',
                    'pool',
                    'dest=ref+0x9818',
                    'node=r8'],
 'base_commit': '8fd8db6',
 'binary_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
 'census': {'handon_e8': ['0x63b4aa1',
                          '0x63b5186',
                          '0x63b51a5',
                          '0x63b545d',
                          '0x63b54d8',
                          '0x63c1f15'],
            'handon_e8_count': 6,
            'handon_e8_fdes': ['0x63b46e0', '0x63b4b50', '0x63c1cd0'],
            'handon_e9': ['0x63b3111', '0x63b3b13'],
            'handon_e9_count': 2,
            'handon_got': [],
            'handon_lea': [],
            'rela_dyn_entries': 60723},
 'corrections_to_earlier_packets': ['none that change a verdict; #211 '
                                    'confirmed in full (release tail-jump '
                                    'site 0x63b3111 and register setup, '
                                    'hand-on FDE bounds 545B, re-entry '
                                    'call site 0x63b3a92, dest+0x40 lock '
                                    'with counters)',
                                    '#211 extended twice: dest is '
                                    'ref+0x9818 (not just dest); re-entry '
                                    'accounting shape explicit '
                                    '([ref+0xf310]+0x8/+0x10/+0x38, no '
                                    '+0x0 run count on that object)',
                                    'disambiguation: hand-on chain helper '
                                    '0x63b1b60 (6 args, flag out-param) is '
                                    'NOT #210 selector 0x63b2630 (5 args, '
                                    'base threshold)'],
 'exhibits': [{'bytes': 89,
               'end': '0x63b3929',
               'name': 'ho_lock',
               'start': '0x63b38d0',
               'strict_instrs': 26},
              {'bytes': 35,
               'end': '0x63b3983',
               'name': 'ho_loop',
               'start': '0x63b3960',
               'strict_instrs': 10},
              {'bytes': 55,
               'end': '0x63b39d7',
               'name': 'ho_join',
               'start': '0x63b39a0',
               'strict_instrs': 11},
              {'bytes': 33,
               'end': '0x63b3a97',
               'name': 'ho_reenter',
               'start': '0x63b3a76',
               'strict_instrs': 9},
              {'bytes': 54,
               'end': '0x63b3acd',
               'name': 'ho_acct',
               'start': '0x63b3a97',
               'strict_instrs': 9}],
 'handon_fde': {'end': '0x63b3af1',
                'size_bytes': 545,
                'start': '0x63b38d0'},
 'packet': 'RE-001-node115-lu-handon',
 'reentry': {'accounting': ['lock addq $1 at [ref+0xf310]+0x8',
                            'lock add [node+0x10]>>12 at [ref+0xf310]+0x10',
                            'lock sub [node+0x10]&~0xfff at '
                            '[ref+0xf310]+0x38'],
             'call_site': '0x63b3a92',
             'gates': ['page-aligned [result+0x10] >= [ref+0xe510]',
                       '0x63c1c40(ref, 1) != -1',
                       '0x63c1c40(ref, 2) != -1']},
 'target': 'node #115',
 'total_exhibit_bytes': 266,
 'total_strict_instrs': 65,
 'unresolved': ['internals of 0x63b1b60, 0x63adb50, 0x63b0560, 0x63c1c40, '
                '0x63bf680',
                'meaning of [ref+0xe510] threshold and identity of '
                '[ref+0xf310] object',
                'roles of E8 caller FDEs 0x63b46e0, 0x63b4b50, 0x63c1cd0',
                'predicate 0x63b2e60, ordered-insert 0x63aa7d0, repurpose '
                'pair 0x63b3c00/0x63b3b00, compute callee 0x63a9750, '
                'C-0x80 divisor source, entry+8 condvar waiters, runtime '
                'method pointees, drain helper 0x51e8720, field-drop '
                'callees, #200 delegates and unwind callee']}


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
# uses are preserved: objdump continuation byte lines and headers,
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
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes: %r"
                         % (what, type(value).__name__))
    return value


def _text(value, what):
    if type(value) is not str or any(
            (ord(c) < 0x20 and c not in "\t\n") or ord(c) == 0x7F
            or 0xD800 <= ord(c) <= 0xDFFF for c in value):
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
        # an FDE byte count, 89.0 is not a ho_lock byte total).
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


def _parse_line(l):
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
        parsed = _parse_line(line)
        addr = int(parsed[0], 16)
        if expect is not None and addr != expect and not (
                prev_shown == 7 and expect < addr <= expect + 8):
            raise ValueError("instruction addresses do not tile: %r" % line)
        prev_shown = len(parsed[1].split(" "))
        expect = addr + prev_shown
        out.append(parsed)
    return out


def _elf_span(data, sec, what):
    offset, size = sec[4], sec[5]
    if offset > len(data) or size > len(data) - offset:
        raise ValueError("%s span is outside the image" % what)


def _elf_sections(data):
    """Section name -> (name offset, type, addr, offset, size,
    entsize), whole -- the merged elf_sections() shape."""
    data = _data(data, "ELF image")
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("ELF image has no ELF header")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise ValueError("ELF image is not 64-bit little-endian v1")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if e_shentsize != 64 or e_shoff == 0:
        raise ValueError("ELF section header table is not exact")
    if e_shoff > len(data):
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
        secs[name] = (nm, typ, addr, offset, size, entsize)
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



def _uleb(data, pos):
    return _leb(data, pos, False)


def _sleb(data, pos):
    return _leb(data, pos, True)


# DWARF encoded-value format sizes (uleb/sleb formats are variable).
ENC_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
            0x0A: 2, 0x0B: 4, 0x0C: 8}


def _enc_value(data, pos, enc):
    data = _data(data, "encoded value data")
    _int(pos, "encoded value offset", 0, len(data))
    _int(enc, "DWARF encoding", 0, 0xFF)
    fmt = enc & 0x0F
    if fmt == 0x01:
        return _uleb(data, pos)
    if fmt == 0x09:
        return _sleb(data, pos)
    if fmt not in ENC_SIZE:
        raise ValueError("DWARF encoding format is not exact: %r" % (enc,))
    size = ENC_SIZE[fmt]
    if pos + size > len(data):
        raise ValueError("encoded value is truncated")
    return int.from_bytes(data[pos:pos + size], "little",
                          signed=fmt in (0x0A, 0x0B, 0x0C)), pos + size


def _parse_eh_frame(data, base_va):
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
            _, body = _uleb(data, body)
            _, body = _sleb(data, body)
            if version == 1:
                body += 1
            else:
                _, body = _uleb(data, body)
            if body > rec_end:
                raise ValueError("CIE record is truncated")
            fde_enc = None
            if aug.startswith("z"):
                alen, body = _uleb(data, body)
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
                        _, q = _enc_value(adata, q, penc)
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

















def _sections(data):
    """ELF sections plus the header identity the mappings rely on."""
    data = _data(data, "ELF image")
    sections = _elf_sections(data)
    machine, version = struct.unpack_from("<HI", data, 18)
    if machine != 62 or version != 1:
        raise ValueError("ELF image is not x86-64 v1")
    for needed in (".text", ".eh_frame", ".rela.dyn"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    _nm, _tt, text_addr, text_off, text_size, _e = sections[".text"]
    # The old verifier hard-coded the va - 0x1000 mapping and
    # never checked it; main() additionally requires .text and
    # .rela.dyn to be the recorded slices exactly.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, exact."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _nm, _typ, _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]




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
        parsed = _parse_line(line)
        if parsed is None:
            raise ValueError("objdump exhibit line is not an "
                             "instruction: %r" % (line,))
        seen_insn = True
        out.append(int(parsed[0], 16))
    if not out:
        raise ValueError("objdump exhibit has no instruction")
    return out














def _check_manifest(packet_dir=None):
    """MANIFEST.sha256 identity: the sixteen recorded entries
    in order, digests recomputed through the symlink-refusing
    reader, paths confined to the packet and its tools/tests
    siblings.  The old verifier split lines on whitespace and
    followed symlinks."""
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
        parsed = _parse_line(line)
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
    if start is None or end is None:
        raise ValueError("FDE range must be explicit")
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
        parsed = _parse_line(line)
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
    _path(ROOT, "repo path"); _path(PACKET, "packet path")
    _path(BIN, "binary path")
    if not str(PACKET).endswith(os.path.join(
            "research", "work-items", SLUG)):
        raise ValueError("PACKET table is not exact")
    if SLUG != "RE-001-node115-lu-handon":
        raise ValueError("SLUG table is not exact")
    if SHA != _SHA_EXACT or not _DIGEST_RE.match(SHA):
        raise ValueError("SHA table is not exact")
    if SIZE != 105896032:
        raise ValueError("SIZE table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_LEN) != (0x1419300, 0x1418300,
                                         0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8,
                                              60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if HANDON != 0x63B38D0 or HANDON != FDE_START:
        raise ValueError("hand-on target table is not exact")
    if EXHIBITS != _EXHIBITS_EXACT:
        raise ValueError("EXHIBITS table is not exact")
    if (FDE_START, FDE_END) != (0x63B38D0, 0x63B3AF1):
        raise ValueError("FDE table is not exact")
    if CALLS != _CALLS_EXACT:
        raise ValueError("CALLS table is not exact")
    if KEY_BYTES != _KEY_BYTES_EXACT:
        raise ValueError("KEY_BYTES table is not exact")
    if CENSUS_E8 != _CENSUS_E8_EXACT or CENSUS_E9 != _CENSUS_E9_EXACT:
        raise ValueError("census table is not exact")
    if MANIFEST_FILES != _MANIFEST_FILES_EXACT:
        raise ValueError("MANIFEST_FILES table is not exact")
    if MANIFEST_NAMES != MANIFEST_FILES:
        raise ValueError("MANIFEST_NAMES table is not exact")
    names = [name for name, _lo, _hi, _nb, _ns in EXHIBITS]
    if names != ["ho_lock", "ho_loop", "ho_join", "ho_reenter",
                 "ho_acct"] or len(set(names)) != 5:
        raise ValueError("EXHIBITS names are not exact")
    for name, lo, hi, nbytes, nstrict in EXHIBITS:
        _label(name, "exhibit name"); _range_pair(lo, hi, name)
        if nbytes != hi - lo:
            raise ValueError("exhibit byte count is not exact: %s" % name)
        _int(nstrict, name + " strict count", 1, hi - lo)
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("exhibit is outside .text: %s" % name)
        if not FDE_START <= lo and hi <= FDE_END:
            raise ValueError("exhibit is outside the hand-on FDE: %s"
                             % name)
    spans = sorted((lo, hi) for _n, lo, hi, _nb, _ns in EXHIBITS)
    for (_lo, hi), (lo2, _hi2) in zip(spans, spans[1:]):
        if hi > lo2:
            raise ValueError("exhibits overlap each other")
    if sum(nb for *_x, nb, _s in EXHIBITS) != 266:
        raise ValueError("exhibit byte total is not exact")
    if sum(s for *_x, _nb, s in EXHIBITS) != 65:
        raise ValueError("exhibit strict total is not exact")
    _range_pair(FDE_START, FDE_END, "hand-on FDE")
    if FDE_END - FDE_START != 545:
        raise ValueError("FDE size is not exact")
    if len(CALLS) != 13:
        raise ValueError("CALLS table is not exact")
    for site, opcode, target, label in CALLS:
        _va(site, "call site"); _va(target, "call target")
        _label(label, "call label")
        if opcode not in (0xE8, 0xE9):
            raise ValueError("call opcode is not exact: %s" % label)
        if not TEXT_VA <= site < TEXT_VA + TEXT_LEN:
            raise ValueError("call site is outside .text: %s" % label)
    if len(KEY_BYTES) != 6:
        raise ValueError("KEY_BYTES table is not exact")
    for site, expected, label in KEY_BYTES:
        _va(site, "key-byte site"); _label(label, "key-byte label")
        if type(expected) is not bytes or not expected:
            raise ValueError("key bytes are not exact: %s" % label)
        if not TEXT_VA <= site < TEXT_VA + TEXT_LEN:
            raise ValueError("key-byte site is outside .text: %s" % label)
    for census, want in ((CENSUS_E8, 6), (CENSUS_E9, 2)):
        if len(census) != want or list(census) != sorted(census) \
                or len(set(census)) != want:
            raise ValueError("census table is not exact")
        for site in census:
            _va(site, "census site")
            if not TEXT_VA <= site < TEXT_VA + TEXT_LEN:
                raise ValueError("census site is outside .text")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump"),
                        (RETS, "ret")):
        if type(table) is not dict or set(table) != set(names):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi = [(a, b) for n, a, b, _nb, _s in EXHIBITS
                      if n == name][0]
            if type(rows) is not tuple:
                raise ValueError(what + " table is not exact")
            sites = []
            for row in rows:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not lo <= site < hi:
                    raise ValueError(what + " site is outside its "
                                     "exhibit")
                if type(row) is tuple:
                    if len(row) != 2:
                        raise ValueError(what + " table is not exact")
                    _va(row[1], what + " target")
                sites.append(site)
            if sites != sorted(sites) or len(set(sites)) != len(sites):
                raise ValueError(what + " table is not exact")
    if {n: len(r) for n, r in CALL_SITES.items()} != {
            "ho_lock": 1, "ho_loop": 1, "ho_join": 2,
            "ho_reenter": 2, "ho_acct": 0}:
        raise ValueError("call table is not exact")
    if {n: len(r) for n, r in JUMPS.items()} != {
            "ho_lock": 2, "ho_loop": 1, "ho_join": 0,
            "ho_reenter": 0, "ho_acct": 0}:
        raise ValueError("jump table is not exact")
    if any(RETS[name] for name in names):
        raise ValueError("ret table is not exact")
    if (type(MANIFEST_FILES) is not list or len(MANIFEST_FILES) != 16
            or len(set(MANIFEST_FILES)) != 16 or any(
                type(name) is not str or not name
                for name in MANIFEST_FILES)):
        raise ValueError("MANIFEST_FILES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census site, exhibit range, FDE fact or
    total is refused instead of the old verifier never reading
    records.json at all."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    _require(rec["packet"] == SLUG
             and rec["binary_sha256"] == SHA
             and rec["total_exhibit_bytes"] == 266
             and rec["total_strict_instrs"] == 65,
             "records packet identity is not exact")
    _require([int(s, 16) for s in rec["census"]["handon_e8"]]
             == list(CENSUS_E8)
             and [int(s, 16) for s in rec["census"]["handon_e9"]]
             == list(CENSUS_E9)
             and rec["census"]["handon_lea"] == []
             and rec["census"]["handon_got"] == []
             and rec["census"]["rela_dyn_entries"] == EXPECT_RELA,
             "records census is not exact")
    _require(rec["handon_fde"] == {"start": hex(FDE_START),
                                   "end": hex(FDE_END),
                                   "size_bytes": 545},
             "records FDE is not exact")
    for entry, (name, lo, hi, nbytes, nstrict) in zip(
            rec["exhibits"], EXHIBITS):
        _require(entry == {"name": name, "start": hex(lo),
                           "end": hex(hi), "bytes": nbytes,
                           "strict_instrs": nstrict},
                 "records exhibit %s is not exact" % name)
    return rec


def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: one lowercase unspaced
    hex line plus one newline, pinned length.  The old reader
    compared strip() of a path-followed read, so upper case,
    embedded spaces, wrapping and extra blank lines all aliased
    the recorded spelling."""
    what = "%s.hex" % name
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not re.fullmatch(r"[0-9a-f]+\n", text):
        raise ValueError(
            "%s is not one lowercase unspaced hex line" % what)
    claimed = bytes.fromhex(text[:-1])
    if len(claimed) != hi - lo:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _objdump_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier compared splitlines() of a path-followed read
    and counted any line whose third tab field was non-empty."""
    packet = _packet_dir(packet)
    what = "%s.objdump.txt" % name
    text = _decode_text(_read_file(packet / what, what), what)
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("%s ending is not exact" % what)
    return text[:-1].split("\n")


def _check_packet(packet):
    """Packet exhibit/records identity, without the binary:
    (records, {name: pinned bytes}, {name: objdump lines}) after
    exact validation."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    pinned, all_lines = {}, {}
    for name, lo, hi, _nbytes, strict in EXHIBITS:
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        lines = _objdump_lines(packet, name)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s.objdump.txt strict count is not exact" % name)
        _require(sum(1 for line in lines if _CONT_RE.match(line)) == 0,
                 "%s.objdump.txt continuation count is not exact"
                 % name)
        rows = _exhibit_tuples(lines, lo, hi, claimed)
        _require(len(rows) == strict,
                 "%s.objdump.txt row count is not exact" % name)
        calls, jumps, rets = _parse_body(lines, claimed, lo, hi)
        _require(calls == list(CALL_SITES[name]),
                 "%s exhibited call sites are not exact" % name)
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(rets == list(RETS[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        for addr_text, byte_text, _mn, operands in rows:
            match = re.search(r"# ([0-9a-f]+) <", operands)
            if match:
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                _require(len(shown) >= 4
                         and int(addr_text, 16) + len(shown)
                         + struct.unpack("<i", shown[-4:])[0]
                         == int(match.group(1), 16),
                         "%s comment target is not exact at %s"
                         % (name, addr_text))
        pinned[name] = claimed
        all_lines[name] = lines
    return records, pinned, all_lines


def _va_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the
    old verifier assumed the mapping without checking it against
    the ELF."""
    _va(va, what + " address")
    _int(size, what + " size", 1, _U64)
    hits = []
    for name, (_nm, _typ, addr, off, sec_size, _entsize) \
            in sections.items():
        if addr - off == delta and addr <= va \
                and va + size <= addr + sec_size:
            hits.append((name, va - delta))
    if len(hits) != 1:
        raise ValueError("%s address is not in exactly one section "
                         "with the recorded mapping: %#x" % (what, va))
    return hits[0][1]


def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed; a lone surrogate
    # passed the type gate and crashed printing instead of
    # refusing cleanly (the merged #16767 guard, preserved).
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    try:
        msg.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('fail requires UTF-8 text message') from None
    print(f"verifier: FAIL: {msg}")
    sys.exit(1)


def _read_from(data, va, n):
    """Exact bytes at [va, va+n) of an exact-bytes image through
    the recorded va - 0x1000 mapping, bounds-checked."""
    data = _data(data, "binary image")
    if type(va) is not int or type(n) is not int or n <= 0:
        raise TypeError("read requires exact int va and positive int n")
    off = va - 0x1000
    if off < 0 or off + n > len(data):
        raise ValueError("read range out of bounds")
    return data[off:off + n]


def read(va, n):
    # va below 0x1000 sliced from the tail (negative offset), n<=0
    # returned empty/long tail, past-EOF truncated silently, and
    # bool va/n aliased 1: wrong bytes, no error (merged guard,
    # preserved; the image itself must now be exact bytes too).
    if DATA is None:
        raise ValueError("binary image is not loaded")
    return _read_from(DATA, va, n)


def _census_scan(text_bytes, text_va, target):
    """Whole-.text hand-on census scan, bounds-safe: every-position
    E8/E9/LEA scans, exactly the old every-position semantics
    (the old scan skipped a truncated tail opcode by a length
    check and never scanned LEA at all despite printing 0)."""
    text_bytes = _data(text_bytes, ".text bytes")
    _va(text_va, ".text address"); _va(target, "census target")
    e8, e9, lea = [], [], []
    for i in range(max(len(text_bytes) - 4, 0)):
        opcode = text_bytes[i]
        if opcode in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
            if text_va + i + 5 + rel == target:
                (e8 if opcode == 0xE8 else e9).append(text_va + i)
    for i in range(max(len(text_bytes) - 6, 0)):
        if text_bytes[i] in (0x48, 0x4C, 0x49, 0x4D) \
                and text_bytes[i + 1] == 0x8D \
                and (text_bytes[i + 2] & 0xC7) == 0x05:
            rel = struct.unpack_from("<i", text_bytes, i + 3)[0]
            if text_va + i + 7 + rel == target:
                lea.append(text_va + i)
    return e8, e9, lea


def _census(data, sections):
    """Recorded-slice census: E8/E9/LEA lists plus the .rela.dyn
    addend census with duplicate offsets refused."""
    _nm, _typ, text_addr, text_off, text_size, _e = sections[".text"]
    if (text_addr, text_off, text_size) != (TEXT_VA, TEXT_OFF,
                                            TEXT_LEN):
        raise ValueError(".text slice is not the recorded slice")
    text_bytes = data[text_off:text_off + text_size]
    if len(text_bytes) != text_size:
        raise ValueError(".text slice is truncated")
    e8, e9, lea = _census_scan(text_bytes, text_addr, HANDON)
    entries = _rela_entries(data)
    offsets = [entry[0] for entry in entries]
    if len(set(offsets)) != len(offsets):
        raise ValueError(".rela.dyn has duplicate offsets")
    hits = sum(1 for _off, _info, addend in entries
               if addend == HANDON)
    return e8, e9, lea, len(entries), hits


def main():
    global DATA
    try:
        _validate_tables()
        data = _read_file(BIN, "binary")
        DATA = data
        if len(data) != SIZE:
            fail(f"binary size {len(data)} != {SIZE}")
        if hashlib.sha256(data).hexdigest() != SHA:
            fail("binary sha256 mismatch")
        print(f"binary sha ok ({SIZE} bytes)")
        _records, pinned, _stored = _check_packet(PACKET)
        sections = _sections(data)
        text = sections[".text"]
        if (text[2], text[3], text[4]) != (TEXT_VA, TEXT_OFF,
                                           TEXT_LEN):
            raise ValueError(".text slice is not the recorded slice")
        rela = sections[".rela.dyn"]
        if (rela[3], rela[4], rela[5]) != (RELA_OFF, RELA_SIZE, 24):
            raise ValueError(".rela.dyn slice is not exact")
        # FDE bounds from .eh_frame itself, not just the constants:
        # the hand-on FDE and the census caller FDE starts recorded
        # in records.json must be present exactly.
        fde_map = {}
        eh = sections[".eh_frame"]
        for lo, hi in _parse_eh_frame(
                data[eh[3]:eh[3] + eh[4]], eh[2]):
            if lo in fde_map:
                raise ValueError("duplicate FDE start: %#x" % lo)
            fde_map[lo] = hi - lo
        if fde_map.get(FDE_START) != FDE_END - FDE_START:
            fail("hand-on FDE bounds mismatch in .eh_frame")
        for start in (0x63B46E0, 0x63B4B50, 0x63C1CD0):
            if start not in fde_map:
                fail(f"census caller FDE {hex(start)} missing")
        # Exhibits: pinned packet bytes must equal the image bytes.
        total_b = total_s = 0
        for name, start, end, nbytes, nstrict in EXHIBITS:
            off = _va_offset(sections, start, end - start, 0x1000,
                             name)
            raw = data[off:off + (end - start)]
            if len(raw) != nbytes or pinned[name] != raw:
                fail(f"{name}: hex mismatch")
            total_b += nbytes
            total_s += nstrict
        print(f"exhibits ok: {len(EXHIBITS)} excerpts, {total_b} bytes, "
              f"{total_s} strict")
        if total_b != 266 or total_s != 65:
            fail(f"exhibit totals {total_b}B/{total_s} != 266B/65")
        # Key-byte targets.
        for site, opcode, target, label in CALLS:
            b = _read_from(data, site, 5)
            if b[0] != opcode:
                fail(f"{label} at {hex(site)}: opcode {hex(b[0])} "
                     f"!= {hex(opcode)}")
            got = site + 5 + struct.unpack("<i", b[1:5])[0]
            if got != target:
                fail(f"{label} at {hex(site)}: target {hex(got)} "
                     f"!= {hex(target)}")
        for site, expected, label in KEY_BYTES:
            if _read_from(data, site, len(expected)) != expected:
                fail(f"{label} at {hex(site)}: bytes mismatch")
        print(f"key bytes ok: {len(CALLS)} calls, "
              f"{len(KEY_BYTES)} opcodes")
        # Census: full .text scan + .rela.dyn GOT check.
        e8, e9, lea, n_rela, got_hits = _census(data, sections)
        if e8 != list(CENSUS_E8):
            fail(f"census E8 mismatch: {[hex(x) for x in e8]}")
        if e9 != list(CENSUS_E9):
            fail(f"census E9 mismatch: {[hex(x) for x in e9]}")
        if lea != []:
            fail(f"census LEA mismatch: {[hex(x) for x in lea]}")
        if got_hits != 0:
            fail(f"GOT hits {got_hits} != 0")
        if n_rela != EXPECT_RELA:
            fail(f".rela.dyn entries {n_rela} != {EXPECT_RELA}")
        print(f"census ok: hand-on 6 E8, 2 E9, 0 LEA/GOT, "
              f"{n_rela} rela entries")
        if FDE_END - FDE_START != 545:
            fail("FDE size != 545")
        print("FDE bounds ok: hand-on 545B")
        count = _check_manifest(PACKET)
        if count != 16:
            fail(f"MANIFEST entries {count} != 16")
        print(f"MANIFEST ok: {count}/{count} entries")
        print("verifier: all checks passed (5 excerpts, 65 strict, "
              "census 6/2 E8/E9 sites, MANIFEST 16 entries)")
    except ValueError as exc:
        fail(str(exc))


if __name__ == "__main__":
    main()
