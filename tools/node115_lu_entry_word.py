#!/usr/bin/env python3
"""Verifier for the RE-001-node115-lu-entry-word packet.

Checks the node #115 binary (never executes it) against the packet's
pinned records: target digest, helper body hash, word-transition sites
(claim/lock/push/futex), and the call-site census (2 direct E8 lookup
callers, 3 GOT park sites, 13 GOT helper sites, 44 GOT cleanup sites).
Exits nonzero naming the failing check.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibit, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and unchecked
spellings (the old verifier opened the binary and exhibits by
path following symlinks, assumed the va - 0x1000 helper mapping
and the .text slice without checking either against the ELF,
accepted the hex exhibit in any case/spacing/wrapping
bytes.fromhex would take, never read the objdump exhibit, read
only the helper byte count and digest of records.json and never
the MANIFEST, counted the census sites without pinning the
recorded E8/park site lists, and let a lone-surrogate fail()
message through unchecked).  The exhibit is the helper FDE
(329B, 99 instructions plus 5 continuation byte lines -- the
104 recorded lines -- 2 register calls, 16 jumps all staying
inside the body, one ret at 0x5bb68d8): its stored objdump rows
tile the range exactly, their byte columns match the
single-line lowercase hex exhibit, the thirteen word-transition
needles are checked on the pinned bytes before the digest so
each corruption control fails at its own named check, and
direct jump targets and every rip-relative comment target
agree with their own displacements.  .rela.dyn is read
in-process (60723 entries, duplicate offsets refused; the five
recorded internal GOT resolutions are RELATIVE addends exactly
and both exhibited GOT load slots have a relocation), the
helper is required to be an .eh_frame FDE exactly, and the
whole-.text census keeps the old one-pass opcode-scan semantics
with the recorded site lists pinned exactly (2 E8 lookup
callers, 3 GOT park sites, 13 GOT helper sites, 44 GOT cleanup
sites).  fail() and the nested site() keep their exact merged
shapes (fail() now also refuses lone-surrogate messages),
main() prints the same success line and fails closed when the
binary is absent, and the eight-entry MANIFEST (count updated
7 -> 8 for the appended identity test) is checked exactly.
Importing this module mutates nothing and reads nothing.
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



SLUG = 'RE-001-node115-lu-entry-word'
TOOL = Path(__file__).resolve()
ROOT = TOOL.parents[1]
PACKET = ROOT / "research" / "work-items" / SLUG
PACKET_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "research", "work-items", SLUG)
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
RECORDS = PACKET / "records.json"

TARGET_SIZE = 105896032
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_SIZE = TARGET_SIZE
NODE_SHA = TARGET_SHA
HELPER_LO, HELPER_HI = 0x5BB6790, 0x5BB68D9
HELPER_SHA = "a94378e14e8639339101729a199bd051e7795fc54c0ca9f2ff528bffcf902be8"
BODIES = {"helper": (HELPER_LO, HELPER_HI, HELPER_SHA)}
# name -> (strict rows, continuation lines, ret or None)
EXHIBITS = {"helper": (99, 5, 0x5BB68D8)}
TEXT_VA, TEXT_OFF, TEXT_SIZE = 0x1419300, 0x1418300, 0x4FD7700
LOOKUP = 0x5BB4D00
GOT_PARK, GOT_HELPER, GOT_CLEANUP = 0x64EC188, 0x64EC160, 0x64EC150
GOT_EXPECTED = {
    0x64EC148: 0x64FFF28,
    0x64EC150: 0x5BB66B0,
    0x64EC158: 0x5BB6400,
    0x64EC160: 0x5BB6790,
    0x64EC188: 0x5BB42E0,
}
GOT_EXTERNAL = {
    0x64E06B8: "syscall@GLIBC_2.2.5",
    0x64E1558: "sched_yield@GLIBC_2.2.5",
}
NEEDLES = [
    (0x5BB6790, bytes.fromhex("55415741564155415453"),
     "helper prologue"),
    (0x5BB67CB, bytes.fromhex("f0480fb10b"), "acquire cmpxchg bit 0"),
    (0x5BB67D7, bytes.fromhex("4883f804"), "spin cmp word,4"),
    (0x5BB67DE, bytes.fromhex("83fd0a"), "spin cmp rounds,10"),
    (0x5BB67E8, bytes.fromhex("83fd03"), "yield threshold cmp rounds,3"),
    (0x5BB6874, bytes.fromhex("83e103"), "push flags mask and ecx,3"),
    (0x5BB6877, bytes.fromhex("4c09f9"), "push or rcx,r15 (node | flags)"),
    (0x5BB687A, bytes.fromhex("f0480fb10b"), "push cmpxchg"),
    (0x5BB68A0, bytes.fromhex("bfca000000"), "futex nr 202"),
    (0x5BB68A8, bytes.fromhex("ba80000000"), "futex op 0x80"),
    (0x5BB68AD, bytes.fromhex("b901000000"), "futex count 1"),
    (0x5BB68B7, bytes.fromhex("41ffd5"), "futex syscall call"),
    (0x5BB68D8, bytes.fromhex("c3"), "helper ret"),
]
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
CENSUS_CLEANUP = 44
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "helper.hex", "helper.objdump.txt",
    "../../../tools/node115_lu_entry_word.py",
    "../../../tests/test_node115_lu_entry_word.py",
    "../../../tests/test_node115_lu_entry_word_identity.py",
]

CENSUS_E8 = (96157281, 96158449)
CENSUS_PARK = (97472142, 97473051, 97507685)
CENSUS_HELPER_SITES = (96148624,
 96150043,
 96151661,
 96152504,
 96153561,
 96159622,
 96160322,
 96161383,
 96161490,
 96163673,
 96164666,
 96165598,
 96166179)
CALL_SITES = {'helper': (96168071, 96168119)}
JUMPS = {'helper': ((96167874, 96167895),
            (96167888, 96167872),
            (96167890, 96168138),
            (96167910, 96167992),
            (96167915, 96168071),
            (96167941, 96167984),
            (96167971, 96167952),
            (96167975, 96168074),
            (96167988, 96167984),
            (96167990, 96168074),
            (96168027, 96168036),
            (96168063, 96167872),
            (96168069, 96168122),
            (96168079, 96167872),
            (96168128, 96168096),
            (96168133, 96167868))}

EXPECTED_RECORDS = {'bodies': {'helper': {'bytes': 329,
                       'cie': '0x00000000',
                       'eh_frame_offset': '0x00330574',
                       'hi': '0x5bb68d9',
                       'instructions': 104,
                       'lo': '0x5bb6790',
                       'ret': '0x5bb68d8',
                       'role': 'characterized: entry-word contention '
                               'helper — bit-0 lock acquire, spin/yield '
                               'backoff, FIFO waiter-chain push, futex '
                               'wait',
                       'sha256': 'a94378e14e8639339101729a199bd051e7795fc54c0ca9f2ff528bffcf902be8'}},
 'census': {'e8_lookup': ['0x5bb3e61', '0x5bb42f1'],
            'e8_lookup_callers': {'0x5bb3e61': 'FDE 0x5bb3e50..0x5bb42d9 '
                                               '(1161B), sibling function '
                                               'immediately before park',
                                  '0x5bb42f1': 'park 0x5bb42e0 (first '
                                               'call: lookup(rdi, rsi))'},
            'got_cleanup_call_sites': 44,
            'got_helper_call_sites': ['0x5bb1c90',
                                      '0x5bb221b',
                                      '0x5bb286d',
                                      '0x5bb2bb8',
                                      '0x5bb2fd9',
                                      '0x5bb4786',
                                      '0x5bb4a42',
                                      '0x5bb4e67',
                                      '0x5bb4ed2',
                                      '0x5bb5759',
                                      '0x5bb5b3a',
                                      '0x5bb5ede',
                                      '0x5bb6123'],
            'got_helper_callers': {'0x5bb1c90': 'FDE 0x5bb1a60..0x5bb210a '
                                                '(1706B)',
                                   '0x5bb221b': 'FDE 0x5bb2110..0x5bb2436 '
                                                '(806B)',
                                   '0x5bb286d': 'FDE 0x5bb2440..0x5bb35ed '
                                                '(4525B)',
                                   '0x5bb2bb8': 'FDE 0x5bb2440..0x5bb35ed '
                                                '(4525B)',
                                   '0x5bb2fd9': 'FDE 0x5bb2440..0x5bb35ed '
                                                '(4525B)',
                                   '0x5bb4786': 'FDE 0x5bb4670..0x5bb4cfd '
                                                '(1677B)',
                                   '0x5bb4a42': 'FDE 0x5bb4670..0x5bb4cfd '
                                                '(1677B)',
                                   '0x5bb4e67': 'lookup 0x5bb4d00 '
                                                '(contention path)',
                                   '0x5bb4ed2': 'lookup 0x5bb4d00 '
                                                '(second-claim contention '
                                                'path)',
                                   '0x5bb5759': 'FDE 0x5bb5650..0x5bb59c5 '
                                                '(885B)',
                                   '0x5bb5b3a': 'FDE 0x5bb59d0..0x5bb606d '
                                                '(1693B)',
                                   '0x5bb5ede': 'FDE 0x5bb59d0..0x5bb606d '
                                                '(1693B)',
                                   '0x5bb6123': 'FDE 0x5bb6070..0x5bb63f5 '
                                                '(901B)'},
            'got_park_call_sites': ['0x5cf4e8e', '0x5cf521b', '0x5cfd965'],
            'tblvar_load_sites': 12},
 'correction_of_188': {'clarified': "packet #188's next question phrased "
                                    "the pointer regime as '>= 5'. The "
                                    'code gates on >= 4 (release condition '
                                    'old >= 4 with bit 1 clear; cleanup '
                                    'early-returns when [rdi] < 4). '
                                    'Installed pointers are 8-aligned '
                                    'stack addresses, so pointer-bearing '
                                    'values are >= 8 in practice; 4..7 '
                                    'occur only as transient flag '
                                    'combinations, never as installed '
                                    'values.',
                       'prior_claim': "entry-word lifecycle open: 'what "
                                      'turns the claim value 1 into a '
                                      'pointer-bearing word, and what '
                                      "raises it to >= 5'",
                       'prior_source': 'PR #2190 records/README (packet '
                                       '#188)'},
 'fde': {'helper': {'cie': '0x00000000',
                    'eh_frame_offset': '0x00330574',
                    'range': ['0x5bb6790', '0x5bb68d9']}},
 'got': {'0x64e06b8': 'syscall@GLIBC_2.2.5',
         '0x64e1558': 'sched_yield@GLIBC_2.2.5',
         '0x64ec148': 'table variable 0x64fff28',
         '0x64ec150': '0x5bb66b0',
         '0x64ec158': '0x5bb6400',
         '0x64ec160': '0x5bb6790',
         '0x64ec188': '0x5bb42e0'},
 'helper': {'acquire': 'lock cmpxchg [rbx], rax|1 at 0x5bb67cb; returns '
                       'with bit 0 held',
            'futex_op': '0x80 (FUTEX_WAIT_PRIVATE)',
            'futex_site': '0x5bb68a0..0x5bb68b7 (mov edi,202; mov '
                          'rsi,[rsp+0x20]; mov edx,0x80; mov ecx,1; xor '
                          'r8d,r8d; call syscall)',
            'futex_word': '[rsp+0x20] (waiter node +0x18 under the rsp+0x8 '
                          'framing); loop re-checks it and waits while '
                          'nonzero',
            'pause_backoff': '2^(round+1) pause instructions per round; '
                             'sched_yield (GOT 0x64e1558) from round >= 3',
            'push': 'lock cmpxchg [rbx], (stack node rsp+0x8 | old low 2 '
                    'bits) at 0x5bb687a; stack node +0x10 carries the '
                    'previous head P (or 0)',
            'spin_condition': 'word < 4 AND rounds < 10; otherwise the '
                              'futex path is taken immediately',
            'waiter_node': '[rsp+0x0]=1 (unattributed stack slot below the '
                           'node); node at rsp+0x8: +0x0=self-or-0, '
                           '+0x8=0, +0x10=previous head P, +0x18=futex '
                           'word (1=waiting)'},
 'prior_packets_cited_not_reclaimed': ['#183 (PR #2106) lu conversion',
                                       '#184 (PR #2125) tag 1 vs 3',
                                       '#185 (PR #2137) context pointer',
                                       '#186 (PR #2158) vtable consumers',
                                       '#187 (PR #2179) Q table slot +0x8',
                                       '#188 (PR #2190) park queue '
                                       '(lookup, park, cleanup bodies; the '
                                       'inviting prior packet)'],
 'word_states': {'0': 'free (lookup claims with cmpxchg 0 -> 1)',
                 '1': 'freshly claimed, no waiters (lookup cmpxchg target; '
                      'released by xadd -1 back to 0)',
                 'bit0': 'lock held (set by helper acquire cmpxchg; '
                         'cleared by a release xadd -1)',
                 'bit1': 'cleanup in progress (set by cleanup cmpxchg '
                         'old|2; cleared on exit)',
                 'pointer': 'waiter-chain head: (newest waiter node | old '
                            'low 2 flag bits), installed only by the '
                            'helper push; chain links via node +0x10 '
                            'toward older waiters; cleanup walks to the '
                            'oldest, clears its +0x18 futex word, and '
                            'futex-wakes it'}}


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
# and the eight recorded MANIFEST entries.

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
        # an FDE byte count, 329.0 is not a helper byte total).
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


def _rela_entries(data):
    """(r_offset, r_info, r_addend) rows of .rela.dyn, exact."""
    data = _data(data, "ELF image")
    sections = _sections(data)
    _addr, off, size, entsize = sections[".rela.dyn"]
    if entsize != 24 or size % entsize:
        raise ValueError(".rela.dyn entry identity is not exact")
    return [struct.unpack_from("<QQq", data, off + i * entsize)
            for i in range(size // entsize)]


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
    """MANIFEST.sha256 identity: the eight recorded entries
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











def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: lowercase unspaced hex on
    one line plus one newline, pinned length.  The old reader ran
    bytes.fromhex over read_text().strip(), so upper case,
    embedded spaces and re-wrapped lines all aliased the recorded
    spelling."""
    what = "%s.hex" % name
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not re.fullmatch(r"[0-9a-f]+\n", text):
        raise ValueError(
            "%s is not one line of lowercase unspaced hex" % what)
    claimed = bytes.fromhex(text[:-1])
    if len(claimed) != hi - lo:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _validate_tables():
    _path(str(ROOT), "repo path"); _path(PACKET_DIR, "packet path")
    _path(str(PACKET), "packet path"); _path(str(NODE), "binary path")
    _path(str(RECORDS), "records path")
    if SLUG != 'RE-001-node115-lu-entry-word':
        raise ValueError("SLUG table is not exact")
    if (TARGET_SIZE, NODE_SIZE) != (105896032, 105896032):
        raise ValueError("expected binary size is not exact")
    if TARGET_SHA != NODE_SHA or not re.fullmatch(
            r"[0-9a-f]{64}", TARGET_SHA):
        raise ValueError("expected binary digest is not exact")
    if (HELPER_LO, HELPER_HI) != (0x5BB6790, 0x5BB68D9):
        raise ValueError("helper range table is not exact")
    if HELPER_SHA != ("a94378e14e8639339101729a199bd051e7795fc54"
                      "c0ca9f2ff528bffcf902be8"):
        raise ValueError("helper digest table is not exact")
    if type(BODIES) is not dict or list(BODIES) != ["helper"]:
        raise ValueError("BODIES table is not exact")
    for name, (lo, hi, sha) in BODIES.items():
        _label(name, "body name"); _range_pair(lo, hi, name + " range")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("BODIES digest table is not exact")
    if BODIES["helper"] != (HELPER_LO, HELPER_HI, HELPER_SHA):
        raise ValueError("BODIES table is not exact")
    if EXHIBITS != {"helper": (99, 5, 0x5BB68D8)}:
        raise ValueError("EXHIBITS table is not exact")
    for name, (strict, cont, ret) in EXHIBITS.items():
        lo, hi, _sha = BODIES[name]
        if ret is not None and not lo <= ret < hi:
            raise ValueError("EXHIBITS table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if LOOKUP != 0x5BB4D00:
        raise ValueError("lookup table is not exact")
    if (GOT_PARK, GOT_HELPER, GOT_CLEANUP) != (0x64EC188, 0x64EC160,
                                               0x64EC150):
        raise ValueError("census GOT slot table is not exact")
    if GOT_EXPECTED != {
            0x64EC148: 0x64FFF28, 0x64EC150: 0x5BB66B0,
            0x64EC158: 0x5BB6400, 0x64EC160: 0x5BB6790,
            0x64EC188: 0x5BB42E0}:
        raise ValueError("GOT resolution table is not exact")
    if GOT_EXTERNAL != {0x64E06B8: "syscall@GLIBC_2.2.5",
                        0x64E1558: "sched_yield@GLIBC_2.2.5"}:
        raise ValueError("external GOT table is not exact")
    if [(va, needle.hex(), name) for va, needle, name in NEEDLES] != [
            (0x5BB6790, "55415741564155415453", "helper prologue"),
            (0x5BB67CB, "f0480fb10b", "acquire cmpxchg bit 0"),
            (0x5BB67D7, "4883f804", "spin cmp word,4"),
            (0x5BB67DE, "83fd0a", "spin cmp rounds,10"),
            (0x5BB67E8, "83fd03", "yield threshold cmp rounds,3"),
            (0x5BB6874, "83e103", "push flags mask and ecx,3"),
            (0x5BB6877, "4c09f9", "push or rcx,r15 (node | flags)"),
            (0x5BB687A, "f0480fb10b", "push cmpxchg"),
            (0x5BB68A0, "bfca000000", "futex nr 202"),
            (0x5BB68A8, "ba80000000", "futex op 0x80"),
            (0x5BB68AD, "b901000000", "futex count 1"),
            (0x5BB68B7, "41ffd5", "futex syscall call"),
            (0x5BB68D8, "c3", "helper ret")]:
        raise ValueError("needle table is not exact")
    for va, needle, _name in NEEDLES:
        _va(va, "needle site")
        if not HELPER_LO <= va and va + len(needle) <= HELPER_HI:
            raise ValueError("needle site is outside the helper body")
    if CENSUS_E8 != (0x5BB3E61, 0x5BB42F1):
        raise ValueError("E8 census table is not exact")
    if CENSUS_PARK != (0x5CF4E8E, 0x5CF521B, 0x5CFD965):
        raise ValueError("park census table is not exact")
    if len(CENSUS_HELPER_SITES) != 13 or \
            list(CENSUS_HELPER_SITES) != sorted(CENSUS_HELPER_SITES) or \
            len(set(CENSUS_HELPER_SITES)) != 13:
        raise ValueError("helper census table is not exact")
    for site in CENSUS_E8 + CENSUS_PARK + CENSUS_HELPER_SITES:
        _va(site, "census site")
    if CENSUS_CLEANUP != 44:
        raise ValueError("cleanup census table is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8,
                                              60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump")):
        if type(table) is not dict or set(table) != set(BODIES):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi, _sha = BODIES[name]
            if type(rows) is not tuple:
                raise ValueError(what + " table is not exact")
            sites = []
            for row in rows:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not lo <= site < hi:
                    raise ValueError(what + " site is outside its body")
                if type(row) is tuple:
                    if len(row) != 2:
                        raise ValueError(what + " table is not exact")
                    _va(row[1], what + " target")
                sites.append(site)
            if sites != sorted(sites) or len(set(sites)) != len(sites):
                raise ValueError(what + " table is not exact")
    if {name: len(rows) for name, rows in CALL_SITES.items()} != {
            "helper": 2}:
        raise ValueError("call table is not exact")
    if {name: len(rows) for name, rows in JUMPS.items()} != {
            "helper": 16}:
        raise ValueError("jump table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 8
            or len(set(MANIFEST_NAMES)) != 8 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census site, GOT resolution or word-state
    fact is refused instead of the old verifier reading only the
    helper byte count and digest of records.json."""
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


def _objdump_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier never read the objdump exhibit at all."""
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
    exact validation.  The needle checks run on the pinned bytes
    before the digest check, so each corruption control fails at
    its own named check, as the old verifier ordered them."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _read_records(
        _read_file(packet / "records.json", "records.json"))
    helper_rec = records.get("bodies", {})
    helper_rec = helper_rec.get("helper", {}) \
        if type(helper_rec) is dict else {}
    if type(helper_rec) is not dict \
            or helper_rec.get("bytes") != HELPER_HI - HELPER_LO:
        raise ValueError(
            "records helper byte count mismatch (329 expected)")
    if helper_rec.get("sha256") != HELPER_SHA:
        raise ValueError("records helper sha mismatch")
    records = _validate_records(records)
    strict, cont, ret = EXHIBITS["helper"]
    _require(records["bodies"]["helper"]["lo"] == hex(HELPER_LO)
             and records["bodies"]["helper"]["hi"] == hex(HELPER_HI)
             and records["bodies"]["helper"]["bytes"] == 329
             and records["bodies"]["helper"]["instructions"]
             == strict + cont
             and records["bodies"]["helper"]["ret"] == hex(ret),
             "records helper identity is not exact")
    _require(records["fde"]["helper"]["range"]
             == [hex(HELPER_LO), hex(HELPER_HI)],
             "records helper FDE identity is not exact")
    _require([int(site, 16) for site in records["census"]["e8_lookup"]]
             == list(CENSUS_E8)
             and [int(site, 16)
                  for site in records["census"]["got_park_call_sites"]]
             == list(CENSUS_PARK)
             and [int(site, 16) for site
                  in records["census"]["got_helper_call_sites"]]
             == list(CENSUS_HELPER_SITES)
             and records["census"]["got_cleanup_call_sites"]
             == CENSUS_CLEANUP,
             "records census is not exact")
    _require({int(slot, 16): target
              for slot, target in records["got"].items()}
             == {**{slot: hex(target)
                    for slot, target in GOT_EXPECTED.items()
                    if slot != 0x64EC148},
                 0x64EC148: "table variable 0x64fff28",
                 **GOT_EXTERNAL},
             "records GOT resolutions are not exact")
    bodies, all_lines = {}, {}
    for name, (lo, hi, sha) in BODIES.items():
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        for va, needle, needle_name in NEEDLES:
            _require(claimed[va - lo:va - lo + len(needle)] == needle,
                     "%s.hex missing %s at body offset %s"
                     % (name, needle_name, hex(va - lo)))
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s.hex sha mismatch" % name)
        _require(claimed[0x148] == 0xC3 and claimed[0x147] == 0x5D,
                 "helper ret/pop rbp misplaced")
        lines = _objdump_lines(packet, name)
        strict, cont, ret = EXHIBITS[name]
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s.objdump.txt strict count is not exact" % name)
        _require(sum(1 for line in lines if _CONT_RE.match(line))
                 == cont,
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
        _require(rets == ([] if ret is None else [ret]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        # Every rip-relative comment target must agree with the
        # disp32 in its own byte column; the exhibited GOT load
        # slots are collected for the relocation check in main().
        for addr_text, byte_text, mnemonic, operands in rows:
            match = re.search(r"# ([0-9a-f]+) <", operands)
            if match:
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                _require(len(shown) >= 4
                         and int(addr_text, 16) + len(shown)
                         + struct.unpack("<i", shown[-4:])[0]
                         == int(match.group(1), 16),
                         "%s comment target is not exact at %s"
                         % (name, addr_text))
        bodies[name] = claimed
        all_lines[name] = lines
    return records, bodies, all_lines


def _got_slots(all_lines, bodies):
    """GOT slots named by exhibited rip-relative rows, exact."""
    slots = set()
    for name, lines in all_lines.items():
        lo, hi, _sha = BODIES[name]
        for addr_text, byte_text, _mn, operands in _exhibit_tuples(
                lines, lo, hi, bodies[name]):
            match = re.search(r"# ([0-9a-f]+) <", operands)
            if match:
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                slot = int(addr_text, 16) + len(shown) \
                    + struct.unpack("<i", shown[-4:])[0]
                _require(slot == int(match.group(1), 16),
                         "GOT comment slot is not exact at %s"
                         % addr_text)
                slots.add(slot)
    return slots


def _census(text, base_va):
    """(E8 lookup sites, GOT park sites, GOT helper sites, GOT
    cleanup count) over one exact .text slice, old opcode-scan
    semantics exactly: one pass, every displacement verified,
    the ff15 branch taken only where the E8 branch was not."""
    text = _data(text, ".text slice")
    _va(base_va, ".text base address")
    e8_sites, park_sites, helper_sites = [], [], []
    cleanup = 0
    for i in range(len(text) - 5):
        b = text[i]
        if b == 0xE8:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if base_va + i + 5 + rel == LOOKUP:
                e8_sites.append(base_va + i)
        elif b == 0xFF and text[i + 1] == 0x15:
            disp = struct.unpack_from("<i", text, i + 2)[0]
            slot = base_va + i + 6 + disp
            if slot == GOT_PARK:
                park_sites.append(base_va + i)
            elif slot == GOT_HELPER:
                helper_sites.append(base_va + i)
            elif slot == GOT_CLEANUP:
                cleanup += 1
    return e8_sites, park_sites, helper_sites, cleanup


def _va_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the
    old verifier assumed va - 0x1000 without checking it
    against the ELF."""
    _va(va, what + " address")
    _int(size, what + " size", 1, _U64)
    hits = []
    for name, (addr, off, sec_size, _entsize) in sections.items():
        if addr - off == delta and addr <= va \
                and va + size <= addr + sec_size:
            hits.append((name, va - delta))
    if len(hits) != 1:
        raise ValueError("%s mapping is not exact" % what)
    return hits[0][1]


def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed; a lone-surrogate
    # message is not exact text either and is refused the same way.
    if type(msg) is not str or any(
            0xD800 <= ord(c) <= 0xDFFF for c in msg):
        raise ValueError('fail requires exact str message')
    print(f"FAIL: {msg}")
    sys.exit(1)


def main():
    try:
        _validate_tables()
        records, pinned, all_lines = _check_packet(PACKET)
        data = _read_file(NODE, "binary")
        if len(data) != TARGET_SIZE:
            fail(f"node size {len(data)} != {TARGET_SIZE}")
        if hashlib.sha256(data).hexdigest() != TARGET_SHA:
            fail("node digest mismatch")
        sections = _sections(data)
        if sections[".text"][:3] != (TEXT_VA, TEXT_OFF, TEXT_SIZE):
            fail(".text slice is not exact")
        if sections[".rela.dyn"][1:3] != (RELA_OFF, RELA_SIZE):
            fail(".rela.dyn slice is not exact")
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fde_set = set(_parse_eh_frame(
            data[eh_off:eh_off + eh_size], eh_addr))
        if (HELPER_LO, HELPER_HI) not in fde_set:
            fail("eh_frame FDE bounds are not exact: helper")
        rela = {}
        for offset, info, addend in _rela_entries(data):
            if offset in rela:
                raise ValueError(
                    "duplicate relocation offset: %#x" % offset)
            rela[offset] = (info & 0xFFFFFFFF, addend)
        if len(rela) != EXPECT_RELA:
            fail("rela.dyn entries are not exact")

        def qword(va, what):
            off = _va_offset(sections, va, 8, 0x2000, what)
            return struct.unpack_from("<Q", data, off)[0]

        def resolve_slot(va, want):
            # A recorded internal target must be the RELATIVE
            # addend exactly, never a file value alone.
            value = qword(va, "slot")
            entry = rela.get(va)
            if entry is None or entry != (8, want):
                fail(f"slot {va:#x} relocation is not exact")
            if value:
                return value
            return entry[1]

        for slot, target in GOT_EXPECTED.items():
            if resolve_slot(slot, target) != target:
                fail(f"GOT {slot:#x} does not resolve to "
                     f"{target:#x}")
        for slot in _got_slots(all_lines, pinned):
            if slot not in rela:
                fail(f"exhibited GOT {slot:#x} has no relocation")

        off = _va_offset(sections, HELPER_LO, HELPER_HI - HELPER_LO,
                         0x1000, "helper")
        helper = data[off:off + (HELPER_HI - HELPER_LO)]
        if len(helper) != HELPER_HI - HELPER_LO \
                or hashlib.sha256(helper).hexdigest() != HELPER_SHA:
            fail("helper body hash mismatch")

        def site(va):
            # bool/float va silently aliased (True -> huge negative
            # offset tail-slicing pinned bytes, float -> float offset);
            # va outside the helper body gave an out-of-range offset
            # instead of erroring in the verifier itself.
            if type(va) is not int:
                raise TypeError("site requires exact int va")
            if not HELPER_LO <= va < HELPER_HI:
                raise ValueError("site va outside helper body")
            return va - HELPER_LO

        for va, needle, name in NEEDLES:
            if pinned["helper"][site(va):site(va) + len(needle)] \
                    != needle:
                fail(f"helper.hex missing {name} at body offset "
                     f"{hex(site(va))}")
        if pinned["helper"] != helper:
            fail("helper.hex != binary body")
        if helper[0x148] != 0xC3 or helper[0x147] != 0x5D:
            fail("helper ret/pop rbp misplaced")

        text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
        e8_sites, park_sites, helper_sites, cleanup = _census(
            text, TEXT_VA)
        if e8_sites != list(CENSUS_E8):
            fail("E8 lookup callers != 2")
        if park_sites != list(CENSUS_PARK):
            fail(f"GOT park call sites != 3 (got {len(park_sites)})")
        if helper_sites != list(CENSUS_HELPER_SITES):
            fail(f"GOT helper call sites != 13 "
                 f"(got {len(helper_sites)})")
        if cleanup != CENSUS_CLEANUP:
            fail(f"GOT cleanup call sites != 44 (got {cleanup})")
        if _check_manifest(PACKET) != 8:
            fail("MANIFEST entry count is not exact")
    except ValueError as exc:
        fail("identity reader: %s" % exc)
    print(f"Verified node #115 lu entry-word packet: helper 0x5bb6790..0x5bb68d9 "
          f"(329B, 104 instructions), census 2 E8 lookup / 3 GOT park / "
          f"13 GOT helper / 44 GOT cleanup sites")


if __name__ == "__main__":
    main()
