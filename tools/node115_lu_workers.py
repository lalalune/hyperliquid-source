#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-workers (packet #209).

Reads binary bytes only; never executes the node. Checks:
binary size + SHA-256, excerpt regeneration (hex + objdump),
strict mnemonic counts, key-byte sites, whole-.text census
(E8/E9/LEA/GOT), prior-range disjointness, MANIFEST hashes.
Exit 0 on success, 1 on any failure. No pipes are involved.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the
objdump/hex exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and whitespace
splits (the old verifier opened the binary, exhibits and
MANIFEST by path following symlinks, regenerated objdump from
a separately-read binary while run_checks() was handed other
bytes, assumed the va - 0x1000 mapping without checking it
against the ELF, let va_bytes() truncate an overlong slice
silently, accepted the hex exhibits in any case/spacing/
wrapping bytes.fromhex would take, counted strict lines by
regex alone, let section_headers() take a bytearray/subclass/
memoryview image with unchecked header fields and duplicate
section names overwriting earlier ones, indexed past the end
of a truncated .text in the census, read .rela.dyn in 24-byte
strides without entry identity, split MANIFEST lines on
whitespace skipping blanks and duplicates with paths free to
escape the packet, and never read records.json).  The exhibits
are the five worker/callee excerpts (wB_head 47B/16 strict,
wA_gate 35B/8, wA_mode 22B/6, wA_call 32B/11, callee_gate
60B/22 plus one continuation; 196 bytes, 63 strict, 3 calls,
5 jumps, 1 ret): their stored objdump rows tile each range
exactly and their byte columns match the single-line lowercase
hex exhibits.  .rela.dyn is read in-process (60723 entries,
duplicate offsets refused; no RELATIVE addend names a worker),
both worker FDE ranges are required in .eh_frame exactly, and
the whole-.text census keeps the old one-pass opcode-scan
semantics with the recorded lists pinned exactly (workerA E8
4, workerB E8 2, E9/LEA/GOT none).  load_binary(), va_bytes(),
objdump_body(), section_headers(), census(), check_manifest(),
run_checks() and main() keep their exact merged shapes and
success lines, main() fails closed when the binary is absent,
and the sixteen-entry MANIFEST (count updated 15 -> 16 for the
appended identity test) is checked exactly.  Importing this
module mutates nothing and reads nothing.
"""

import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
from pathlib import Path

SLUG = 'RE-001-node115-lu-workers'
TOOL = Path(__file__).resolve()
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = Path(ROOT) / "research" / "work-items" / SLUG
PACKET_DIR = os.path.join(ROOT, "research", "work-items", SLUG)
BIN_PATH = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
NODE = Path(BIN_PATH)
EXPECTED_SHA = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
EXPECTED_SIZE = 105896032
TARGET_SHA = EXPECTED_SHA
TARGET_SIZE = EXPECTED_SIZE
NODE_SHA = EXPECTED_SHA
NODE_SIZE = EXPECTED_SIZE

EXCERPTS = [('wB_head', 104601904, 104601951, 16),
 ('wA_gate', 104602063, 104602098, 8),
 ('wA_mode', 104602140, 104602162, 6),
 ('wA_call', 104602222, 104602254, 11),
 ('callee_gate', 104599600, 104599660, 22)]

# (va, expected bytes) -- address-cited claims, not shipped excerpts.
KEY_BYTES = [(104531216, 'f30f1efa488b87a8250000c3'),
 (104201133, '488d05041f3b00'),
 (104201140, '41b902000000'),
 (104201154, '4129d1'),
 (104201352, '488d0d291e3b00'),
 (104201359, '4531c9'),
 (104201367, 'e929ffffff'),
 (104201069, '807c245000'),
 (104601910, '4589cf'),
 (104601966, '450fb6cf'),
 (104601993, 'e8a2f6ffff'),
 (104602337, 'e84af5ffff'),
 (104602343, '31c0'),
 (104602200, '4183f902'),
 (104602204, '75d4'),
 (104602206, '84c0'),
 (104602208, '74d0'),
 (104599696, 'e8dbfa0200'),
 (104599701, '488bbd08e40000'),
 (104594711, 'bf06000000'),
 (104201176, 'e8c31d0600'),
 (104201329, 'e8ba1c0600'),
 (104602196, 'c3'),
 (104602012, 'c3'),
 (104602098, '488d7d70'),
 (104602107, '488dbd28260000'),
 (104601928, '498d7870'),
 (104601951, '488dbb28260000'),
 (104602274, '31c0'),
 (104599656, 'c6427001'),
 (104503168, 'ff10'),
 (104602135, 'e8347dfeff'),
 (104602093, 'e8fee2ffff')]

# (call-site va, expected target) for E8 rel32 verification.
CALL_TARGETS = [(104201176, 104602016),
 (104206204, 104602016),
 (104206831, 104602016),
 (104602620, 104602016),
 (104201329, 104601904),
 (104206500, 104601904),
 (104601993, 104599600),
 (104602249, 104599600),
 (104602337, 104599600),
 (104601946, 104531216),
 (104601961, 104531216),
 (104602102, 104531216),
 (104602117, 104531216)]

EXPECTED_CENSUS = {104601904: ([104201329, 104206500], [], []),
 104602016: ([104201176, 104206204, 104206831, 104602620], [], [])}

# Prior packets' claimed exhibit ranges (must not overlap ours).
PRIOR_RANGES = [(104193584, 104193734),
 (94954432, 94954643),
 (94947824, 94947884),
 (94945552, 94945612),
 (104187600, 104188038),
 (104189432, 104189511),
 (104189160, 104189311),
 (104771312, 104771454),
 (104774096, 104774216),
 (104584768, 104584839),
 (104775705, 104775784),
 (104596288, 104596456),
 (104584839, 104584883),
 (104207078, 104207123),
 (104203792, 104203834),
 (104201040, 104201104),
 (104201264, 104201334),
 (104201133, 104201189),
 (104203834, 104203887),
 (104203904, 104203930),
 (104199392, 104199435),
 (104199459, 104199486),
 (104199800, 104199821),
 (104199696, 104199735),
 (104201189, 104201246),
 (104241056, 104241106),
 (104503058, 104503106),
 (104594320, 104594328)]

STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")

# name -> (strict rows, continuation lines)
EXHIBIT_INFO = {"wB_head": (16, 0), "wA_gate": (8, 0),
                "wA_mode": (6, 0), "wA_call": (11, 0),
                "callee_gate": (22, 1)}
FDE_RANGES = {"workerA": (0x63C19A0, 0x63C1AF4),
              "workerB": (0x63C1930, 0x63C199D)}
TEXT_VA, TEXT_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "wB_head.hex", "wB_head.objdump.txt",
    "wA_gate.hex", "wA_gate.objdump.txt",
    "wA_mode.hex", "wA_mode.objdump.txt",
    "wA_call.hex", "wA_call.objdump.txt",
    "callee_gate.hex", "callee_gate.objdump.txt",
    "../../../tools/node115_lu_workers.py",
    "../../../tests/test_node115_lu_workers.py",
    "../../../tests/test_node115_lu_workers_identity.py",
]

_EXCERPTS_EXACT = [('wB_head', 104601904, 104601951, 16),
 ('wA_gate', 104602063, 104602098, 8),
 ('wA_mode', 104602140, 104602162, 6),
 ('wA_call', 104602222, 104602254, 11),
 ('callee_gate', 104599600, 104599660, 22)]
_KEY_BYTES_EXACT = [(104531216, 'f30f1efa488b87a8250000c3'),
 (104201133, '488d05041f3b00'),
 (104201140, '41b902000000'),
 (104201154, '4129d1'),
 (104201352, '488d0d291e3b00'),
 (104201359, '4531c9'),
 (104201367, 'e929ffffff'),
 (104201069, '807c245000'),
 (104601910, '4589cf'),
 (104601966, '450fb6cf'),
 (104601993, 'e8a2f6ffff'),
 (104602337, 'e84af5ffff'),
 (104602343, '31c0'),
 (104602200, '4183f902'),
 (104602204, '75d4'),
 (104602206, '84c0'),
 (104602208, '74d0'),
 (104599696, 'e8dbfa0200'),
 (104599701, '488bbd08e40000'),
 (104594711, 'bf06000000'),
 (104201176, 'e8c31d0600'),
 (104201329, 'e8ba1c0600'),
 (104602196, 'c3'),
 (104602012, 'c3'),
 (104602098, '488d7d70'),
 (104602107, '488dbd28260000'),
 (104601928, '498d7870'),
 (104601951, '488dbb28260000'),
 (104602274, '31c0'),
 (104599656, 'c6427001'),
 (104503168, 'ff10'),
 (104602135, 'e8347dfeff'),
 (104602093, 'e8fee2ffff')]
_CALL_TARGETS_EXACT = [(104201176, 104602016),
 (104206204, 104602016),
 (104206831, 104602016),
 (104602620, 104602016),
 (104201329, 104601904),
 (104206500, 104601904),
 (104601993, 104599600),
 (104602249, 104599600),
 (104602337, 104599600),
 (104601946, 104531216),
 (104601961, 104531216),
 (104602102, 104531216),
 (104602117, 104531216)]
_PRIOR_RANGES_EXACT = [(104193584, 104193734),
 (94954432, 94954643),
 (94947824, 94947884),
 (94945552, 94945612),
 (104187600, 104188038),
 (104189432, 104189511),
 (104189160, 104189311),
 (104771312, 104771454),
 (104774096, 104774216),
 (104584768, 104584839),
 (104775705, 104775784),
 (104596288, 104596456),
 (104584839, 104584883),
 (104207078, 104207123),
 (104203792, 104203834),
 (104201040, 104201104),
 (104201264, 104201334),
 (104201133, 104201189),
 (104203834, 104203887),
 (104203904, 104203930),
 (104199392, 104199435),
 (104199459, 104199486),
 (104199800, 104199821),
 (104199696, 104199735),
 (104201189, 104201246),
 (104241056, 104241106),
 (104503058, 104503106),
 (104594320, 104594328)]
CALL_SITES = {'callee_gate': (),
 'wA_call': (104602249,),
 'wA_gate': (104602093,),
 'wA_mode': (),
 'wB_head': (104601946,)}
JUMPS = {'callee_gate': ((104599623, 104599636), (104599634, 104599656)),
 'wA_call': (),
 'wA_gate': ((104602070, 104602272),),
 'wA_mode': ((104602148, 104602200), (104602160, 104602222)),
 'wB_head': ()}
RETS = {'callee_gate': (104599650,),
 'wA_call': (),
 'wA_gate': (),
 'wA_mode': (),
 'wB_head': ()}

EXPECTED_RECORDS = {'arg_convention': ['thread',
                    'ref=seg+0x29b0',
                    'C=seg+0x10ec8 or seg+0x115c0',
                    'arg4',
                    'arg5=seg+0x29e8 or seg+0x75d8',
                    'mode'],
 'base_commit': '8fd8db6',
 'binary_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
 'callee_entry_gate': {'amount_arg': 'stack arg8 (0x88(%rsp) in callee '
                                     'frame)',
                       'latch': '[C+0x70]: nonzero -> immediate return; '
                                'zero + amount != 0 -> set 1 and proceed; '
                                'zero + amount == 0 -> return',
                       'ref_use': '[ref+0xe408] = [seg+0x10db8] via '
                                  '0x636b340',
                       'unlock': 'pthread_mutex_unlock(C+0x40) at '
                                 '0x63c1090'},
 'census': {'got_count': 0,
            'lea_count': 0,
            'workerA_e8': ['0x635fbd8',
                           '0x6360f7c',
                           '0x63611ef',
                           '0x63c1bfc'],
            'workerA_e8_count': 4,
            'workerA_e9': [],
            'workerB_e8': ['0x635fc71', '0x63610a4'],
            'workerB_e8_count': 2,
            'workerB_e9': []},
 'corrections_to_earlier_packets': ['none that change a verdict; #206 '
                                    'confirmed in full (stack7 selection, '
                                    'workerA mode formula, ref '
                                    'passthrough, two C values, worker '
                                    'census A 4 / B 2 reproduced)',
                                    "#204 extended: C+0xa0 is workerA's "
                                    'capacity/already-credited amount; '
                                    "C+0x78 gates workerA's regime "
                                    "(tri-state); the +0x78 < 0 arm's "
                                    'meaning is unresolved, not a '
                                    'relabelling'],
 'exhibits': [{'bytes': 47,
               'end': '0x63c195f',
               'name': 'wB_head',
               'start': '0x63c1930',
               'strict_instrs': 16},
              {'bytes': 35,
               'end': '0x63c19f2',
               'name': 'wA_gate',
               'start': '0x63c19cf',
               'strict_instrs': 8},
              {'bytes': 22,
               'end': '0x63c1a32',
               'name': 'wA_mode',
               'start': '0x63c1a1c',
               'strict_instrs': 6},
              {'bytes': 32,
               'end': '0x63c1a8e',
               'name': 'wA_call',
               'start': '0x63c1a6e',
               'strict_instrs': 11},
              {'bytes': 60,
               'end': '0x63c106c',
               'name': 'callee_gate',
               'start': '0x63c1030',
               'strict_instrs': 22}],
 'modes': {'mode_0': 'workerA: capacity check only; call 0x63c1030 with '
                     '(0, [C+0xa0], sum-[C+0xa0]) iff [C+0xa0] < sum',
           'mode_1': 'workerA: return al without calling; workerB: '
                     'forwarded to 0x63c1030 as 6th arg',
           'mode_2_minus_bss': 'workerA: like mode 0, additionally gated '
                               'on al != 0; bss byte is 0x6711ab8, '
                               'runtime-populated'},
 'packet': 'RE-001-node115-lu-workers',
 'ref_role': 'passed untouched as arg2 to 0x63c1030 by both workers in '
             'every call; never dereferenced by the workers themselves',
 'sum': '[arg5+0x2618] + [arg5+0x4bd0] via field loader 0x63b0510 (mov '
        '0x25a8(%rdi)) with arg5+0x70 and arg5+0x2628',
 'target': 'node #115',
 'total_exhibit_bytes': 196,
 'total_strict_instrs': 63,
 'unresolved': ['full decode of compute callee 0x63a9750 (GOT predicate '
                'selects C+0x98 vs C+0x88; index clamped at 199 with '
                'C+0xb0 table; rest open)',
                'full decode of shared callee 0x63c1030 past its entry '
                "gate (mode's role inside, 0x63b2630's use of arg7)",
                'semantic labels of arg4/arg5 beyond their roles; identity '
                "of the object behind arg5's +0x2618/+0x4bd0 fields",
                "FDE 0x6360ed0 workerB site's arg3/arg4/arg5 values "
                "(path-dependent); FDE 0x63c1b00 workerA site's "
                'pass-through mode value',
                'meaning of the [C+0x78] < 0 arm; purpose of [C+0x70] '
                'beyond the latch; all .bss contents'],
 'workerA': {'fde_bytes': 340,
             'fde_end': '0x63c1af4',
             'fde_start': '0x63c19a0',
             'gate_C_0x78': {'eq_0': 'call 0x63c1030 with (0, 0, sum), '
                                     'return 0',
                             'gt_0': 'compute path: timestamp + 0x63a9750, '
                                     'return al, mode-gated call',
                             'lt_0': 'return 0, no calls'},
             'return': "compute-path exits return al (0x63a9750's low "
                       'byte); other paths return 0'},
 'workerB': {'fde_bytes': 109,
             'fde_end': '0x63c199d',
             'fde_start': '0x63c1930',
             'return': 'no contract; both callers discard eax'}}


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
        # an FDE byte count, 47.0 is not a wB_head byte total).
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
            nbytes = len(line.split("\t")[1].strip().split(" "))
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
    """Section name -> (type, addr, offset, size, entsize), whole."""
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
        secs[name] = (typ, addr, offset, size, entsize)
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
    _tt, text_addr, text_off, text_size, _e = sections[".text"]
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
    _typ, _addr, off, size, entsize = sections[".rela.dyn"]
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
            cont_bytes = line.split("\t")[1].strip().split(" ")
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
                line.split("\t")[1].strip().replace(" ", ""))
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
    _path(ROOT, "repo path"); _path(PACKET_DIR, "packet path")
    _path(str(PACKET), "packet path"); _path(BIN_PATH, "binary path")
    if SLUG != 'RE-001-node115-lu-workers':
        raise ValueError("SLUG table is not exact")
    if (EXPECTED_SIZE, TARGET_SIZE, NODE_SIZE) != (
            105896032, 105896032, 105896032):
        raise ValueError("expected binary size is not exact")
    if not (EXPECTED_SHA == TARGET_SHA == NODE_SHA) or not re.fullmatch(
            r"[0-9a-f]{64}", EXPECTED_SHA):
        raise ValueError("expected binary digest is not exact")
    if EXCERPTS != _EXCERPTS_EXACT:
        raise ValueError("EXCERPTS table is not exact")
    if KEY_BYTES != _KEY_BYTES_EXACT:
        raise ValueError("KEY_BYTES table is not exact")
    if CALL_TARGETS != _CALL_TARGETS_EXACT:
        raise ValueError("CALL_TARGETS table is not exact")
    if PRIOR_RANGES != _PRIOR_RANGES_EXACT:
        raise ValueError("PRIOR_RANGES table is not exact")
    if EXPECTED_CENSUS != {
            0x63C19A0: ([0x635FBD8, 0x6360F7C, 0x63611EF, 0x63C1BFC],
                        [], []),
            0x63C1930: ([0x635FC71, 0x63610A4], [], [])}:
        raise ValueError("EXPECTED_CENSUS table is not exact")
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
    if FDE_RANGES != {"workerA": (0x63C19A0, 0x63C1AF4),
                      "workerB": (0x63C1930, 0x63C199D)}:
        raise ValueError("FDE table is not exact")
    for lo, hi in FDE_RANGES.values():
        _range_pair(lo, hi, "FDE range")
    if EXHIBIT_INFO != {"wB_head": (16, 0), "wA_gate": (8, 0),
                        "wA_mode": (6, 0), "wA_call": (11, 0),
                        "callee_gate": (22, 1)}:
        raise ValueError("EXHIBIT_INFO table is not exact")
    names = [name for name, _lo, _hi, _s in EXCERPTS]
    if names != list(EXHIBIT_INFO) or len(set(names)) != 5:
        raise ValueError("EXCERPTS names are not exact")
    for name, lo, hi, strict in EXCERPTS:
        _label(name, "excerpt name"); _range_pair(lo, hi, name)
        if strict != EXHIBIT_INFO[name][0]:
            raise ValueError("EXCERPTS strict table is not exact")
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("excerpt is outside .text: %s" % name)
        for ps, pe in PRIOR_RANGES:
            _range_pair(ps, pe, "prior range")
            if lo < pe and ps < hi:
                raise ValueError("excerpt overlaps a prior range: %s"
                                 % name)
    spans = sorted((lo, hi) for _n, lo, hi, _s in EXCERPTS)
    for (_lo, hi), (lo2, _hi2) in zip(spans, spans[1:]):
        if hi > lo2:
            raise ValueError("excerpts overlap each other")
    if sum(hi - lo for _n, lo, hi, _s in EXCERPTS) != 196:
        raise ValueError("excerpt byte total is not exact")
    if sum(s for *_x, s in EXCERPTS) != 63:
        raise ValueError("excerpt strict total is not exact")
    if len(KEY_BYTES) != 33 or len({va for va, _h in KEY_BYTES}) != 33:
        raise ValueError("KEY_BYTES table is not exact")
    for va, hexstr in KEY_BYTES:
        _va(va, "key-byte site")
        if not re.fullmatch(r"([0-9a-f]{2})+", hexstr):
            raise ValueError("KEY_BYTES spelling is not exact")
        if not TEXT_VA <= va < TEXT_VA + TEXT_LEN:
            raise ValueError("key-byte site is outside .text")
    if len(CALL_TARGETS) != 13 or len(
            {site for site, _t in CALL_TARGETS}) != 13:
        raise ValueError("CALL_TARGETS table is not exact")
    for site, target in CALL_TARGETS:
        _va(site, "call site"); _va(target, "call target")
        if not TEXT_VA <= site < TEXT_VA + TEXT_LEN:
            raise ValueError("call site is outside .text")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump"),
                        (RETS, "ret")):
        if type(table) is not dict or set(table) != set(names):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi = [(a, b) for n, a, b, _s in EXCERPTS
                      if n == name][0]
            if type(rows) is not tuple:
                raise ValueError(what + " table is not exact")
            sites = []
            for row in rows:
                site = row[0] if type(row) is tuple else row
                _va(site, what + " site")
                if not lo <= site < hi:
                    raise ValueError(what + " site is outside its "
                                     "excerpt")
                if type(row) is tuple:
                    if len(row) != 2:
                        raise ValueError(what + " table is not exact")
                    _va(row[1], what + " target")
                sites.append(site)
            if sites != sorted(sites) or len(set(sites)) != len(sites):
                raise ValueError(what + " table is not exact")
    if {n: len(r) for n, r in CALL_SITES.items()} != {
            "wB_head": 1, "wA_gate": 1, "wA_mode": 0,
            "wA_call": 1, "callee_gate": 0}:
        raise ValueError("call table is not exact")
    if {n: len(r) for n, r in JUMPS.items()} != {
            "wB_head": 0, "wA_gate": 1, "wA_mode": 2,
            "wA_call": 0, "callee_gate": 2}:
        raise ValueError("jump table is not exact")
    if {n: len(r) for n, r in RETS.items()} != {
            "wB_head": 0, "wA_gate": 0, "wA_mode": 0,
            "wA_call": 0, "callee_gate": 1}:
        raise ValueError("ret table is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 16
            or len(set(MANIFEST_NAMES)) != 16 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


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
             and rec["binary_sha256"] == EXPECTED_SHA
             and rec["total_exhibit_bytes"] == 196
             and rec["total_strict_instrs"] == 63,
             "records packet identity is not exact")
    _require(rec["exhibits"] == [
        {"bytes": hi - lo, "end": hex(hi), "name": name,
         "start": hex(lo), "strict_instrs": strict}
        for name, lo, hi, strict in EXCERPTS],
        "records exhibits are not exact")
    census_rec = rec["census"]
    _require([int(s, 16) for s in census_rec["workerA_e8"]]
             == EXPECTED_CENSUS[0x63C19A0][0]
             and [int(s, 16) for s in census_rec["workerB_e8"]]
             == EXPECTED_CENSUS[0x63C1930][0]
             and census_rec["workerA_e9"] == []
             and census_rec["workerB_e9"] == []
             and census_rec["lea_count"] == 0
             and census_rec["got_count"] == 0,
             "records census is not exact")
    for worker in ("workerA", "workerB"):
        lo, hi = FDE_RANGES[worker]
        _require(rec[worker]["fde_start"] == hex(lo)
                 and rec[worker]["fde_end"] == hex(hi)
                 and rec[worker]["fde_bytes"] == hi - lo,
                 "records %s FDE identity is not exact" % worker)
    return rec


def _objdump_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier compared splitlines() of a path-followed read
    against fresh subprocess output and never validated a line."""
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
    for name, lo, hi, strict in EXCERPTS:
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        lines = _objdump_lines(packet, name)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s.objdump.txt strict count is not exact" % name)
        _require(sum(1 for line in lines if _CONT_RE.match(line))
                 == EXHIBIT_INFO[name][1],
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
    old verifier assumed va - 0x1000 without checking it against
    the ELF."""
    _va(va, what + " address")
    _int(size, what + " size", 1, _U64)
    hits = []
    for name, (_typ, addr, off, sec_size, _entsize) \
            in sections.items():
        if addr - off == delta and addr <= va \
                and va + size <= addr + sec_size:
            hits.append((name, va - delta))
    if len(hits) != 1:
        raise ValueError("%s mapping is not exact" % what)
    return hits[0][1]


def load_binary():
    """The node image, read once through the symlink-refusing
    reader (the old helper opened BIN_PATH following symlinks)."""
    _validate_tables()
    return _read_file(BIN_PATH, "binary")


def va_bytes(data, va, n):
    # A bool/float va or a va below 0x1000 made a negative
    # (tail-relative) slice, and n=True/-1 silently returned
    # 1 byte / almost the whole buffer.  Exact bytes data and a
    # slice that stays inside the image are required too: a
    # bytearray/subclass/memoryview image or an overlong n used
    # to alias or silently truncate the checked bytes.
    if type(data) is not bytes:
        raise ValueError('va_bytes requires exact bytes data')
    if type(va) is not int or type(n) is not int:
        raise TypeError('va_bytes requires exact int va and n')
    if va < 0x1000 or n < 0:
        raise ValueError('va_bytes requires va >= 0x1000 and n >= 0')
    off = va - 0x1000
    if off > len(data) or n > len(data) - off:
        raise ValueError('va_bytes slice escapes the image')
    return data[off:off + n]


def objdump_body(start, end):
    """Regenerated objdump lines for [start, end), exact: the
    range is validated, the binary is identity-read first, the
    subprocess output header is validated instead of dropped
    until the first instruction-like line, and the rows must
    tile the range with byte columns matching the image."""
    _range_pair(start, end, "objdump range")
    data = load_binary()
    sections = _sections(data)
    off = _va_offset(sections, start, end - start, 0x1000,
                     "objdump range")
    claimed = data[off:off + (end - start)]
    try:
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % hex(start),
             "--stop-address=%s" % hex(end), BIN_PATH],
            capture_output=True, text=True)
    except OSError as exc:
        raise ValueError("objdump is not available: %s" % exc) \
            from exc
    if proc.returncode != 0:
        raise ValueError("objdump failed for %#x..%#x: %s"
                         % (start, end, proc.stderr.strip()))
    text = _text(proc.stdout, "objdump output")
    if "\r" in text:
        raise ValueError("objdump output ending is not exact")
    lines = text.splitlines()
    first = None
    for i, line in enumerate(lines):
        if _INSN_RE.match(line):
            first = i
            break
        if not _is_header(line):
            raise ValueError("objdump header is not exact: %r" % line)
    if first is None:
        raise ValueError("objdump output has no instruction")
    body = lines[first:]
    _exhibit_tuples(body, start, end, claimed)
    return body


def section_headers(data):
    # Exact bytes only: a bytearray/subclass/memoryview image
    # aliased the checked ELF identity (the small-slice defect
    # folded into this consolidation).
    if type(data) is not bytes:
        raise ValueError('section_headers requires exact bytes data')
    return {name: (typ, addr, offset, size)
            for name, (typ, addr, offset, size, _entsize)
            in _elf_sections(data).items()}


def census(data):
    """(e8, e9, lea, got) whole-.text census, old one-pass
    opcode-scan semantics exactly (E8/E9 skip 5, a rip-relative
    lea skips 7, anything else steps 1), read through the
    validated section table: the old scan indexed past the end
    of a truncated .text, sliced a short blob silently, and
    read .rela.dyn in 24-byte strides without checking the
    entry identity or duplicate offsets."""
    if type(data) is not bytes:
        raise ValueError('census requires exact bytes data')
    sections = _sections(data)
    _typ, text_addr, text_off, text_size, _e = sections[".text"]
    blob = data[text_off:text_off + text_size]
    if len(blob) != text_size:
        raise ValueError(".text slice is truncated")
    e8 = {t: [] for t in EXPECTED_CENSUS}
    e9 = {t: [] for t in EXPECTED_CENSUS}
    lea = {t: [] for t in EXPECTED_CENSUS}
    i = 0
    while i < len(blob):
        va = text_addr + i
        op = blob[i]
        if op in (0xE8, 0xE9) and i + 5 <= len(blob):
            rel = struct.unpack_from("<i", blob, i + 1)[0]
            tgt = va + 5 + rel
            if tgt in EXPECTED_CENSUS:
                (e8 if op == 0xE8 else e9)[tgt].append(va)
            i += 5
        elif op in (0x48, 0x4C) and i + 7 <= len(blob) \
                and blob[i + 1] == 0x8D \
                and (blob[i + 2] & 0xC7) == 0x05:
            rel = struct.unpack_from("<i", blob, i + 3)[0]
            tgt = va + 7 + rel
            if tgt in EXPECTED_CENSUS:
                lea[tgt].append(va)
            i += 7
        else:
            i += 1
    got = []
    seen_offsets = set()
    for r_offset, r_info, r_addend in _rela_entries(data):
        if r_offset in seen_offsets:
            raise ValueError("duplicate relocation offset: %#x"
                             % r_offset)
        seen_offsets.add(r_offset)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend in EXPECTED_CENSUS:
            got.append((hex(r_offset), hex(r_addend)))
    return e8, e9, lea, got


def check_manifest(packet_dir=None):
    """(ok, message) MANIFEST verdict, exact shape preserved:
    the sixteen recorded entries in order, digests recomputed
    through the symlink-refusing reader.  The old verifier
    split lines on whitespace, skipped blank lines, let a
    duplicate entry or an escaping path through, and followed
    symlinks; a digest mismatch still returns (False, ...)."""
    packet = _packet() if packet_dir is None \
        else _packet_dir(packet_dir)
    try:
        count = _check_manifest(packet)
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("MANIFEST digest mismatch: "):
            return False, "MANIFEST mismatch: %s" % msg.split(": ", 1)[1]
        raise
    return True, "%d entries" % count


def run_checks(data):
    """(failures, manifest message) for one exact image.  Every
    exhibit, key-byte site, call target, census list, FDE range
    and the MANIFEST is checked against this image and the
    pinned packet; the old verifier re-read the binary through
    objdump subprocesses separately from the data it was given,
    accepted any hex spelling bytes.fromhex would take, counted
    strict lines by regex alone, and never read records.json."""
    if type(data) is not bytes:
        raise ValueError('run_checks requires exact bytes data')
    _validate_tables()
    failures = []
    if len(data) != EXPECTED_SIZE:
        failures.append("binary size %d != %d"
                        % (len(data), EXPECTED_SIZE))
    if hashlib.sha256(data).hexdigest() != EXPECTED_SHA:
        failures.append("binary SHA mismatch")
    try:
        _records, pinned, all_lines = _check_packet(PACKET)
    except ValueError as exc:
        failures.append(str(exc))
        pinned, all_lines = {}, {}
    for name, start, end, strict in EXCERPTS:
        try:
            raw = va_bytes(data, start, end - start)
        except ValueError as exc:
            failures.append("%s: %s" % (name, exc))
            continue
        if name in pinned and pinned[name] != raw:
            failures.append("hex mismatch: %s" % name)
        if name in all_lines:
            try:
                rows = _exhibit_tuples(all_lines[name], start, end,
                                       raw)
                if len(rows) != strict:
                    failures.append("strict count %s: %d != %d"
                                    % (name, len(rows), strict))
            except ValueError as exc:
                failures.append("objdump mismatch: %s: %s"
                                % (name, exc))
    for va, hexstr in KEY_BYTES:
        try:
            got = va_bytes(data, va, len(hexstr) // 2).hex()
        except ValueError as exc:
            failures.append("key bytes at %#x: %s" % (va, exc))
            continue
        if got != hexstr:
            failures.append("key bytes mismatch at %#x" % va)
    for va, tgt in CALL_TARGETS:
        try:
            raw = va_bytes(data, va, 5)
        except ValueError as exc:
            failures.append("call site %#x: %s" % (va, exc))
            continue
        if raw[0] != 0xE8:
            failures.append("not E8 at %#x" % va)
            continue
        got = va + 5 + struct.unpack("<i", raw[1:5])[0]
        if got != tgt:
            failures.append("call target %#x -> %#x != %#x"
                            % (va, got, tgt))
    try:
        sections = _sections(data)
        if sections[".text"][1:4] != (TEXT_VA, TEXT_OFF, TEXT_LEN):
            failures.append(".text slice is not exact")
        if sections[".rela.dyn"][2:4] != (RELA_OFF, RELA_SIZE):
            failures.append(".rela.dyn slice is not exact")
        eh_addr, eh_off, eh_size = sections[".eh_frame"][1:4]
        fde_set = set(_parse_eh_frame(
            data[eh_off:eh_off + eh_size], eh_addr))
        for worker, span in FDE_RANGES.items():
            if span not in fde_set:
                failures.append("FDE range missing for %s: %s..%s"
                                % (worker, hex(span[0]),
                                   hex(span[1])))
    except ValueError as exc:
        failures.append(str(exc))
    try:
        e8, e9, lea, got = census(data)
        for tgt, (exp_e8, exp_e9, exp_lea) in EXPECTED_CENSUS.items():
            if e8[tgt] != exp_e8 or e9[tgt] != exp_e9 \
                    or lea[tgt] != exp_lea:
                failures.append(
                    "census mismatch at %#x: E8 %s E9 %s LEA %s"
                    % (tgt, e8[tgt], e9[tgt], lea[tgt]))
        if got:
            failures.append("GOT hits: %s" % got)
    except ValueError as exc:
        failures.append(str(exc))
    try:
        ok, manifest_msg = check_manifest()
        if not ok:
            failures.append(manifest_msg)
    except ValueError as exc:
        manifest_msg = "MANIFEST identity refused"
        failures.append(str(exc))
    return failures, manifest_msg


def main():
    try:
        data = load_binary()
        failures, manifest_msg = run_checks(data)
    except ValueError as exc:
        print("FAIL: identity reader: %s" % exc)
        return 1
    if failures:
        for failure in failures:
            print("FAIL: %s" % failure)
        return 1
    total_bytes = sum(e - s for _, s, e, _ in EXCERPTS)
    total_strict = sum(s for *_, s in EXCERPTS)
    print("verifier: all checks passed (%d excerpts, %d key-byte sites, "
          "census %d E8 sites, MANIFEST %s)"
          % (len(EXCERPTS), len(KEY_BYTES),
             sum(len(v[0]) for v in EXPECTED_CENSUS.values()),
             manifest_msg))
    print("verifier: exhibit totals %d bytes, %d strict mnemonics"
          % (total_bytes, total_strict))
    return 0


if __name__ == "__main__":
    sys.exit(main())
