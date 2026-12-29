#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-completion-callers.

Checks the acquire and cell-resolver FDE bytes against the node #115
binary, the strict mnemonic-line objdump counts, the pinned call/census
sites, and the records agreement. Reads bytes only; never executes the
node binary. Returns exit 0 only when every check passes.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the hex and
objdump exhibits, records.json and the MANIFEST are parsed exactly
in-process instead of by loose slices and text scraping (the old
verifier opened the binary, packet and records by path following
symlinks, assumed the va - 0x1000 mapping without checking it
against the ELF, accepted the hex exhibits in any case/spacing/
wrapping strip() + bytes.fromhex() would take, dropped objdump
lines its regex missed, read only a handful of headline fields out
of records.json, parsed readelf text for the section ranges and
substring-matched the raw relocation text for the GOT census,
never checked the MANIFEST at all, and let a missing binary die
with a traceback).  The exhibits include the acquire FDE and its padding
(0x4fac710..0x4fac7e0, 208 bytes, 67 strict instructions, body
41 / tail 26, 5 int3, 1 ud2, 7 calls, 9 jumps, the single ret at
0x4fac78f) and the cell-resolver FDE plus padding (0x4da6c80..0x4da6d70,
240 bytes, 71 strict instructions with its one continuation line
at 0x4da6d02 excluded exactly as recorded, body 37 / tail 34,
4 int3, 3 calls, 7 jumps, rets at 0x4da6cf7 and 0x4da6d47):
their stored objdump rows tile the ranges exactly and their byte
columns match the single-line lowercase hex exhibits.  .rela.dyn
is read in-process (60723 entries, duplicate slots refused; no
addend names the completion or cell-resolver entry, and the three
recorded GOT slots resolve by addend exactly), both FDE ranges are
required in .eh_frame exactly, the direct-E8 caller census for
all six recorded targets keeps the old every-position scan
semantics bounds-safe with the recorded sites pinned exactly
(completion 1 caller and 0 E9 tail jumps), and the shared panic
message/Location/file string are checked with their mappings
verified against the ELF.  fail(), section_range(),
parse_objdump(), check_fde(), verify() and main() keep their
exact merged shapes and verdicts (including the merged exact-str
fail() guard and the exact-int check_fde range guard; main()
fails closed when the binary is absent and recomputes the
MANIFEST digests), and the ten-entry MANIFEST (count updated
9 -> 10 for the appended identity test) is checked exactly.
Importing this module mutates nothing and reads nothing.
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



SLUG = "RE-001-node115-lu-completion-callers"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
PACKET_DIR = Path(PACKET)
BINARY_SIZE = 105896032
SIZE = BINARY_SIZE
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHA = BINARY_SHA256
_SHA_EXACT = SHA
TEXT_VA, TEXT_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8
EXPECT_RELA = 60723

# The historical *_END values and records.json totals describe the
# complete disassembly exhibits, including INT3 bytes before the next FDE.
ACQUIRE_START = 83543824
ACQUIRE_END = 83544032
ACQUIRE_SHA256 = 'aa5eb35906ab3735f5ee0c3743ede1af848a5b9fcbaf0dc6ec62f02689be0e85'
ACQUIRE_FIRST16 = '5541574156534883ec3889d54989fe4c'
ACQUIRE_LAST16 = '485301ebebff15e52c5301cccccccccc'
ACQUIRE_TOTAL = 67
ACQUIRE_BODY = 41
ACQUIRE_TAIL = 26
ACQUIRE_FIRST_RET = 83543951
ACQUIRE_INT3 = 5
ACQUIRE_UD2 = 1
CELLRES_START = 81423488
CELLRES_END = 81423728
CELLRES_SHA256 = '26d50d5fa39bad341fa9ce83b8d45a9cf6a9536a88cf66297e68c3696452bf05'
CELLRES_FIRST16 = '4156534883ec48488b47084c8b771048'
CELLRES_LAST16 = '01be14000000ff15048a7301cccccccc'
CELLRES_TOTAL = 71
CELLRES_BODY = 37
CELLRES_TAIL = 34
CELLRES_FIRST_RET = 81423607
CELLRES_INT3 = 4
COMPLETION_START = 81430176

# In-acquire E8 sites: address -> (bytes, target).
ACQUIRE_CALLS = {83543872: ('e8db07e2ff', 81579808), 83543882: ('e831a5dfff', 81423488)}
# In-cell-resolver E8 sites: address -> (bytes, target).
CELLRES_CALLS = {81423574: ('e845d14400', 85933600), 81423634: ('e89954a400', 92193200)}
# Gate-release bytes cited from #194, checked not claimed:
# completion call setup (lea out, lea loc, call) and the post-call ret.
CITED_GATE = {83579796: '488d7c2458', 83579801: '488d742438', 83579806: 'e8fd32dfff'}
# (address, mnemonic prefix) that must appear in the packet objdumps.
ACQUIRE_KEY_SITES = [(83543853, 'lock'),
 (83543872, 'call'),
 (83543882, 'call'),
 (83543890, 'cmp'),
 (83543902, 'lock'),
 (83543908, 'mov'),
 (83543917, 'mov'),
 (83543931, 'lock'),
 (83543951, 'ret'),
 (83543960, 'call'),
 (83543973, 'call'),
 (83543981, 'ud2'),
 (83544003, 'call')]
CELLRES_KEY_SITES = [(81423507, 'cmp'),
 (81423519, 'mov'),
 (81423574, 'call'),
 (81423593, 'shl'),
 (81423607, 'ret'),
 (81423634, 'call'),
 (81423639, 'cmp'),
 (81423699, 'lea'),
 (81423718, 'call')]

# Strict mnemonic-line count: address, byte field, tab, mnemonic.
# Byte-continuation lines (address + bytes only) are excluded.
INSTR_RE = re.compile(r"\s+[0-9a-f]+:\t[0-9a-f ]+\t\S")

EXHIBITS = {'acquire': (83543824, 83544032, 208, 67),
 'cellres': (81423488, 81423728, 240, 71)}

# Direct-E8 caller census, recorded sites per target (completion,
# cell-resolver, flag, resolver, and the two cell-resolver delegates).
CENSUS_E8 = {81430176: (83579806,),
 81423488: (83543882,),
 81579808: (83543872, 83579663),
 80960352: (81430217,),
 85933600: (81423574,),
 92193200: (81423634,)}

# Recorded GOT slot -> RELATIVE addend (timed wait, grant-wake,
# shared panic wrapper).
GOT_ADDENDS = {105779184: 96150592, 105779200: 96155120, 105772912: 23595984}

MANIFEST_FILES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'acquire.hex',
 'acquire.objdump.txt',
 'cellres.hex',
 'cellres.objdump.txt',
 '../../../tools/node115_lu_completion_callers.py',
 '../../../tests/test_node115_lu_completion_callers.py',
 '../../../tests/test_node115_lu_completion_callers_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)

_FDE_KEYS = {'acquire': ['ACQUIRE_START',
             'ACQUIRE_END',
             'ACQUIRE_SHA256',
             'ACQUIRE_FIRST16',
             'ACQUIRE_LAST16',
             'ACQUIRE_TOTAL',
             'ACQUIRE_BODY',
             'ACQUIRE_TAIL',
             'ACQUIRE_FIRST_RET',
             'ACQUIRE_INT3',
             'ACQUIRE_UD2'],
 'cellres': ['CELLRES_START',
             'CELLRES_END',
             'CELLRES_SHA256',
             'CELLRES_FIRST16',
             'CELLRES_LAST16',
             'CELLRES_TOTAL',
             'CELLRES_BODY',
             'CELLRES_TAIL',
             'CELLRES_FIRST_RET',
             'CELLRES_INT3']}
_FDE_TABLES = {'acquire': (83543824,
             83544032,
             'aa5eb35906ab3735f5ee0c3743ede1af848a5b9fcbaf0dc6ec62f02689be0e85',
             '5541574156534883ec3889d54989fe4c',
             '485301ebebff15e52c5301cccccccccc',
             67,
             41,
             26,
             83543951,
             5,
             1),
 'cellres': (81423488,
             81423728,
             '26d50d5fa39bad341fa9ce83b8d45a9cf6a9536a88cf66297e68c3696452bf05',
             '4156534883ec48488b47084c8b771048',
             '01be14000000ff15048a7301cccccccc',
             71,
             37,
             34,
             81423607,
             4)}
_EXHIBITS_EXACT = {'acquire': (83543824, 83544032, 208, 67),
 'cellres': (81423488, 81423728, 240, 71)}
_ACQUIRE_CALLS_EXACT = {83543872: ('e8db07e2ff', 81579808), 83543882: ('e831a5dfff', 81423488)}
_CELLRES_CALLS_EXACT = {81423574: ('e845d14400', 85933600), 81423634: ('e89954a400', 92193200)}
_CITED_GATE_EXACT = {83579796: '488d7c2458', 83579801: '488d742438', 83579806: 'e8fd32dfff'}
_ACQUIRE_KEY_SITES_EXACT = [(83543853, 'lock'),
 (83543872, 'call'),
 (83543882, 'call'),
 (83543890, 'cmp'),
 (83543902, 'lock'),
 (83543908, 'mov'),
 (83543917, 'mov'),
 (83543931, 'lock'),
 (83543951, 'ret'),
 (83543960, 'call'),
 (83543973, 'call'),
 (83543981, 'ud2'),
 (83544003, 'call')]
_CELLRES_KEY_SITES_EXACT = [(81423507, 'cmp'),
 (81423519, 'mov'),
 (81423574, 'call'),
 (81423593, 'shl'),
 (81423607, 'ret'),
 (81423634, 'call'),
 (81423639, 'cmp'),
 (81423699, 'lea'),
 (81423718, 'call')]
_CENSUS_E8_EXACT = {81430176: (83579806,),
 81423488: (83543882,),
 81579808: (83543872, 83579663),
 80960352: (81430217,),
 85933600: (81423574,),
 92193200: (81423634,)}
_GOT_ADDENDS_EXACT = {105779184: 96150592, 105779200: 96155120, 105772912: 23595984}
_MANIFEST_FILES_EXACT = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'acquire.hex',
 'acquire.objdump.txt',
 'cellres.hex',
 'cellres.objdump.txt',
 '../../../tools/node115_lu_completion_callers.py',
 '../../../tests/test_node115_lu_completion_callers.py',
 '../../../tests/test_node115_lu_completion_callers_identity.py']
CALL_SITES = {'acquire': (83543872,
             83543882,
             83543960,
             83543973,
             83544003,
             83544013,
             83544021),
 'cellres': (81423574, 81423634, 81423718)}
JUMPS = {'acquire': ((83543859, 83543952),
             (83543894, 83543917),
             (83543906, 83543981),
             (83543915, 83543924),
             (83543936, 83543968),
             (83543966, 83543861),
             (83543979, 83543938),
             (83543998, 83544008),
             (83544019, 83544000)),
 'cellres': ((81423510, 81423519),
             (81423515, 81423593),
             (81423517, 81423639),
             (81423525, 81423608),
             (81423591, 81423688),
             (81423643, 81423699),
             (81423697, 81423645))}
RETS = {'acquire': (83543951,), 'cellres': (81423607, 81423687)}

EXPECTED_RECORDS = {'acquire_fde': {'body_bytes': 128,
                 'body_instructions': 41,
                 'end': '0x4fac7e0',
                 'first_ret': '0x4fac78f',
                 'full_sha256': 'aa5eb35906ab3735f5ee0c3743ede1af848a5b9fcbaf0dc6ec62f02689be0e85',
                 'int3_padding': 5,
                 'last16': '485301ebebff15e52c5301cccccccccc',
                 'nops': 0,
                 'signature': 'f(out: *mut {P, input}, pcell: *const P, '
                              'input: u32)',
                 'start': '0x4fac710',
                 'tail_bytes': 80,
                 'tail_instructions': 26,
                 'total_bytes': 208,
                 'total_instructions': 67,
                 'ud2_guards': 1},
 'base_commit': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
 'binary': {'path': 'artifacts/node/115/hl-node',
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032},
 'cell_resolver_fde': {'body_bytes': 120,
                       'body_instructions': 37,
                       'continuation_lines_excluded': ['0x4da6d02'],
                       'end': '0x4da6d70',
                       'first_ret': '0x4da6cf7',
                       'full_sha256': '26d50d5fa39bad341fa9ce83b8d45a9cf6a9536a88cf66297e68c3696452bf05',
                       'int3_padding': 4,
                       'last16': '01be14000000ff15048a7301cccccccc',
                       'loose_regex_total_would_be': 72,
                       'nops': 0,
                       'signature': 'f(flag_out: *const FlagOut) -> *mut '
                                    'count_cell',
                       'start': '0x4da6c80',
                       'tail_bytes': 120,
                       'tail_instructions': 34,
                       'total_bytes': 240,
                       'total_instructions': 71},
 'census': {'cell_resolver_direct_e8_callers': ['0x4fac74a'],
            'completion_absolute_data_refs': 0,
            'completion_direct_e8_callers': ['0x4fb539e'],
            'completion_e9_tail_jumps': [],
            'completion_got_sites': 0,
            'completion_lea_address_taken': [],
            'completion_relocation_addends': 0,
            'delegate_51f3e20_direct_e8_callers': ['0x4da6cd6'],
            'delegate_57ec1b0_direct_e8_callers': ['0x4da6d12'],
            'flag_direct_e8_callers': ['0x4fac740', '0x4fb530f'],
            'resolver_direct_e8_callers': ['0x4da86c9']},
 'completion_payload_fate': {'call_setup': {'loc_lea': '0x4fb5399',
                                            'loc_lea_bytes': '488d742438',
                                            'out_lea': '0x4fb5394',
                                            'out_lea_bytes': '488d7c2458'},
                             'correction_to_194': '#194 records say rdi = '
                                                  '[rsp+0x58] (pointer '
                                                  'load); the bytes are '
                                                  'lea rdi,[rsp+0x58] '
                                                  '(stack buffer address)',
                             'frame_teardown': '0x4fb53b1',
                             'out_buffer': 'rsp+0x58..0x70 (gate-release '
                                           'stack frame tail)',
                             'post_call_reads_of_out_buffer': [],
                             'ret': '0x4fb53ba',
                             'verdict': 'payload written to a dead stack '
                                        'buffer, never read, dies with the '
                                        'frame'},
 'coordinate_system': '.text file offset = VA - 0x1000; .data.rel.ro/.got '
                      'file offset = VA - 0x2000; .rodata file offset = VA',
 'gate_protocol_shared': {'acquire_cmpxchg': '0x4fac72d',
                          'grant_wake_got': '0x64e1000',
                          'grant_wake_target': '0x5bb35f0',
                          'release_cmpxchg_acquire': '0x4fac77b',
                          'release_cmpxchg_release': '0x4fb53aa',
                          'timed_wait_got': '0x64e0ff0',
                          'timed_wait_target': '0x5bb2440',
                          'untimed_sentinel': '0x3b9aca00'},
 'inviting_prior': '#199 (resolver)',
 'key_sites': {'acquire': {'count_cap_branch': '0x4fac756',
                           'count_increment': '0x4fac758',
                           'flag_call': '0x4fac740',
                           'grant_wake_call': '0x4fac7a5',
                           'out_null_store': '0x4fac76d',
                           'out_store': '0x4fac764',
                           'refcount_inc': '0x4fac75e',
                           'release_cmpxchg': '0x4fac77b',
                           'resolver_call': '0x4fac74a',
                           'timed_wait_call': '0x4fac798',
                           'ud2_guard': '0x4fac7ad',
                           'unwind_resume_call': '0x4fac7c3'},
               'cell_resolver': {'bounds_check': '0x4da6d17',
                                 'flag_cmp': '0x4da6c93',
                                 'panic_call': '0x4da6d66',
                                 'small_miss_call': '0x4da6d12',
                                 'table_path_entry': '0x4da6d17',
                                 'tree_hit_return': '0x4da6ce9',
                                 'tree_miss_call': '0x4da6cd6'}},
 'limitations': ['No runtime behavior is claimed; the node binary was '
                 'never executed.',
                 'Delegates 0x51f3e20 and 0x57ec1b0 are characterized by '
                 'call shape only; their internals are not decoded.',
                 'The unwind-path GOT callee 0x1680cab in acquire is not '
                 'identified.',
                 'Callers of the acquire/release pair are not censused '
                 'here; that is the next question.',
                 'The flag-out struct as read here is 48 bytes (through '
                 '+0x2c); #195 pinned it through +0x20 only.'],
 'panic_shared': {'col': 17,
                  'file': 'base/src/l1_map/entry.rs',
                  'file_string_len': 24,
                  'file_string_va': '0x4402cd',
                  'got_wrapper': '0x64df770',
                  'got_wrapper_target': '0x1680bd0',
                  'line': 64,
                  'location_struct_va': '0x649cc08',
                  'message_len': 20,
                  'message_text': 'Out of bounds access',
                  'message_va': '0x9171a2',
                  'sites': {'acquire_cell_resolver': '0x4da6d53',
                            'gate_release': '0x4fb53ee'}},
 'task': 'RE-001-node115-lu-completion-callers'}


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
        # an FDE byte count, 208.0 is not an acquire FDE byte total).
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
    """MANIFEST.sha256 identity: the ten recorded entries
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
    if SLUG != "RE-001-node115-lu-completion-callers":
        raise ValueError("SLUG table is not exact")
    if BINARY_SHA256 != _SHA_EXACT or SHA != _SHA_EXACT \
            or not _DIGEST_RE.match(BINARY_SHA256):
        raise ValueError("BINARY_SHA256 table is not exact")
    if BINARY_SIZE != 105896032 or SIZE != BINARY_SIZE:
        raise ValueError("BINARY_SIZE table is not exact")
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
    if INSTR_RE.pattern != r"\s+[0-9a-f]+:\t[0-9a-f ]+\t\S":
        raise ValueError("INSTR_RE table is not exact")
    for name, values in _FDE_TABLES.items():
        got = tuple(globals()[key] for key in _FDE_KEYS[name])
        if got != values:
            raise ValueError("%s FDE table is not exact" % name)
    if COMPLETION_START != 0x4DA86A0:
        raise ValueError("COMPLETION_START table is not exact")
    if ACQUIRE_CALLS != _ACQUIRE_CALLS_EXACT \
            or CELLRES_CALLS != _CELLRES_CALLS_EXACT \
            or CITED_GATE != _CITED_GATE_EXACT:
        raise ValueError("call/cited-gate table is not exact")
    if ACQUIRE_KEY_SITES != _ACQUIRE_KEY_SITES_EXACT \
            or CELLRES_KEY_SITES != _CELLRES_KEY_SITES_EXACT:
        raise ValueError("key-site table is not exact")
    if EXHIBITS != _EXHIBITS_EXACT:
        raise ValueError("EXHIBITS table is not exact")
    if CENSUS_E8 != _CENSUS_E8_EXACT:
        raise ValueError("CENSUS_E8 table is not exact")
    if GOT_ADDENDS != _GOT_ADDENDS_EXACT:
        raise ValueError("GOT_ADDENDS table is not exact")
    if MANIFEST_FILES != _MANIFEST_FILES_EXACT:
        raise ValueError("MANIFEST_FILES table is not exact")
    if MANIFEST_NAMES != MANIFEST_FILES:
        raise ValueError("MANIFEST_NAMES table is not exact")
    names = list(EXHIBITS)
    if names != ["acquire", "cellres"]:
        raise ValueError("EXHIBITS names are not exact")
    for name, (lo, hi, nbytes, nstrict) in EXHIBITS.items():
        _label(name, "exhibit name"); _range_pair(lo, hi, name)
        if nbytes != hi - lo:
            raise ValueError("exhibit counts are not exact: %s" % name)
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("exhibit is outside .text: %s" % name)
    if EXHIBITS["acquire"] != (ACQUIRE_START, ACQUIRE_END, 208,
                               ACQUIRE_TOTAL) \
            or EXHIBITS["cellres"] != (CELLRES_START, CELLRES_END,
                                       240, CELLRES_TOTAL):
        raise ValueError("exhibit FDE table is not exact")
    if ACQUIRE_BODY + ACQUIRE_TAIL != ACQUIRE_TOTAL \
            or CELLRES_BODY + CELLRES_TAIL != CELLRES_TOTAL:
        raise ValueError("body/tail split is not exact")
    if ACQUIRE_FIRST_RET != ACQUIRE_START + 127 \
            or CELLRES_FIRST_RET != CELLRES_START + 119:
        raise ValueError("first-ret table is not exact")
    for calls, lo, hi in ((ACQUIRE_CALLS, ACQUIRE_START, ACQUIRE_END),
                          (CELLRES_CALLS, CELLRES_START, CELLRES_END)):
        for site, (shown, target) in calls.items():
            _va(site, "call site"); _va(target, "call target")
            if not lo <= site < hi - 4:
                raise ValueError("call site is outside its FDE")
            if type(shown) is not str \
                    or not re.fullmatch(r"e8[0-9a-f]{8}", shown):
                raise ValueError("call bytes are not exact")
            rel = struct.unpack("<i", bytes.fromhex(shown)[1:5])[0]
            if site + 5 + rel != target:
                raise ValueError("call does not target its table entry")
    for site, shown in CITED_GATE.items():
        _va(site, "cited gate site")
        if type(shown) is not str \
                or not re.fullmatch(r"[0-9a-f]+", shown) \
                or len(shown) % 2:
            raise ValueError("cited gate bytes are not exact")
    gate_call = CITED_GATE[0x4FB539E]
    rel = struct.unpack("<i", bytes.fromhex(gate_call)[1:5])[0]
    if 0x4FB539E + 5 + rel != COMPLETION_START:
        raise ValueError("cited gate call does not target completion")
    for sites, lo, hi in (
            (ACQUIRE_KEY_SITES, ACQUIRE_START, ACQUIRE_END),
            (CELLRES_KEY_SITES, CELLRES_START, CELLRES_END)):
        addrs = []
        for addr, mnemonic in sites:
            _va(addr, "key-site address")
            _label(mnemonic, "key-site mnemonic")
            if not lo <= addr < hi:
                raise ValueError("key site is outside its FDE")
            addrs.append(addr)
        if addrs != sorted(addrs) or len(set(addrs)) != len(addrs):
            raise ValueError("key-site addresses are not exact")
    for target, sites in CENSUS_E8.items():
        _va(target, "census target")
        if type(sites) is not tuple or not sites:
            raise ValueError("census table is not exact")
        for site in sites:
            _va(site, "census site")
        if list(sites) != sorted(sites) \
                or len(set(sites)) != len(sites):
            raise ValueError("census sites are not exact")
    if CENSUS_E8[COMPLETION_START] != (0x4FB539E,) \
            or CENSUS_E8[CELLRES_START] != (0x4FAC74A,):
        raise ValueError("census headline is not exact")
    for slot, addend in GOT_ADDENDS.items():
        _va(slot, "GOT slot"); _va(addend, "GOT addend")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump"),
                        (RETS, "ret")):
        if type(table) is not dict or set(table) != set(names):
            raise ValueError(what + " table is not exact")
        for name, rows in table.items():
            lo, hi = EXHIBITS[name][0], EXHIBITS[name][1]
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
            "acquire": 7, "cellres": 3}:
        raise ValueError("call table is not exact")
    if {n: len(r) for n, r in JUMPS.items()} != {
            "acquire": 9, "cellres": 7}:
        raise ValueError("jump table is not exact")
    if RETS != {"acquire": (ACQUIRE_FIRST_RET,),
                "cellres": (CELLRES_FIRST_RET, 0x4DA6D47)}:
        raise ValueError("ret table is not exact")
    if (type(MANIFEST_FILES) is not list or len(MANIFEST_FILES) != 10
            or len(set(MANIFEST_FILES)) != 10 or any(
                type(name) is not str or not name
                for name in MANIFEST_FILES)):
        raise ValueError("MANIFEST_FILES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census, GOT fact or FDE headline is
    refused instead of the old verifier reading only a handful
    of headline fields out of records.json."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    for key, start, end, sha, total, body_n, tail_n, first_ret in (
            ("acquire_fde", ACQUIRE_START, ACQUIRE_END, ACQUIRE_SHA256,
             ACQUIRE_TOTAL, ACQUIRE_BODY, ACQUIRE_TAIL,
             ACQUIRE_FIRST_RET),
            ("cell_resolver_fde", CELLRES_START, CELLRES_END,
             CELLRES_SHA256, CELLRES_TOTAL, CELLRES_BODY,
             CELLRES_TAIL, CELLRES_FIRST_RET)):
        row = rec[key]
        _require((row["start"], row["end"]) == (hex(start), hex(end))
                 and row["total_bytes"] == end - start
                 and row["full_sha256"] == sha
                 and row["total_instructions"] == total
                 and row["body_instructions"] == body_n
                 and row["tail_instructions"] == tail_n
                 and row["first_ret"] == hex(first_ret),
                 "records %s is not exact" % key)
    cen = rec["census"]
    _require(cen["completion_direct_e8_callers"] == ["0x4fb539e"]
             and cen["cell_resolver_direct_e8_callers"]
             == ["0x4fac74a"]
             and cen["completion_got_sites"] == 0
             and cen["completion_e9_tail_jumps"] == []
             and cen["flag_direct_e8_callers"]
             == ["0x4fac740", "0x4fb530f"]
             and cen["resolver_direct_e8_callers"] == ["0x4da86c9"]
             and rec["binary"]["sha256"] == BINARY_SHA256
             and rec["binary"]["size"] == BINARY_SIZE
             and rec["task"] == SLUG,
             "records census/headline is not exact")
    return rec


def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: one lowercase unspaced
    hex line plus one newline, pinned length.  The old reader
    strip()ed a path-followed read and bytes.fromhex() took any
    case/spacing/wrapping, so those spellings all aliased the
    recorded spelling."""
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


def _stored_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier regex-matched a path-followed read and
    silently dropped every line the regex missed."""
    packet = _packet_dir(packet)
    what = "%s.objdump.txt" % name
    text = _decode_text(_read_file(packet / what, what), what)
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("%s ending is not exact" % what)
    return text[:-1].split("\n")


_FDE_FACTS = {
    "acquire": ("ACQUIRE_SHA256", "ACQUIRE_FIRST16", "ACQUIRE_LAST16",
                "ACQUIRE_TOTAL", "ACQUIRE_BODY", "ACQUIRE_TAIL",
                "ACQUIRE_FIRST_RET", "ACQUIRE_INT3",
                "ACQUIRE_KEY_SITES", 0),
    "cellres": ("CELLRES_SHA256", "CELLRES_FIRST16", "CELLRES_LAST16",
                "CELLRES_TOTAL", "CELLRES_BODY", "CELLRES_TAIL",
                "CELLRES_FIRST_RET", "CELLRES_INT3",
                "CELLRES_KEY_SITES", 1),
}


def _check_packet(packet):
    """Packet exhibit/records identity, without the binary:
    (records, {name: pinned bytes}, {name: objdump lines}) after
    exact validation.  The recorded totals are strict mnemonic
    counts: acquire 67 with no continuation line, cellres 71
    with its one continuation line at 0x4da6d02 excluded exactly
    as recorded (a loose count would give 72)."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    pinned, all_lines = {}, {}
    for name, (lo, hi, _nbytes, strict) in EXHIBITS.items():
        (sha_key, first_key, last_key, _total_key, body_key,
         tail_key, ret_key, int3_key, sites_key,
         cont_n) = _FDE_FACTS[name]
        claimed = _hex_exhibit(
            _read_file(packet / ("%s.hex" % name), "%s.hex" % name),
            name, lo, hi)
        _require(hashlib.sha256(claimed).hexdigest()
                 == globals()[sha_key],
                 "%s.hex digest is not exact" % name)
        _require(claimed[:16].hex() == globals()[first_key]
                 and claimed[-16:].hex() == globals()[last_key],
                 "%s.hex first/last 16 bytes are not exact" % name)
        lines = _stored_lines(packet, name)
        addrs = _instruction_addrs(lines)
        cont = [line for line in lines if _CONT_RE.match(line)]
        _require(len(addrs) == strict and len(cont) == cont_n,
                 "%s.objdump.txt strict count is not exact" % name)
        first_ret = globals()[ret_key]
        _require(claimed[first_ret - lo] == 0xC3,
                 "%s first ret byte is not exact" % name)
        body = [a for a in addrs if a <= first_ret]
        tail = [a for a in addrs if a > first_ret]
        _require(len(body) == globals()[body_key]
                 and len(tail) == globals()[tail_key],
                 "%s.objdump.txt body/tail split is not exact" % name)
        rows = _exhibit_tuples(lines, lo, hi, claimed)
        _require(len(rows) == strict,
                 "%s.objdump.txt row count is not exact" % name)
        _require(min(addrs) == lo and max(addrs) == hi - 1,
                 "%s.objdump.txt does not span its exhibit" % name)
        int3s = [row for row in rows if row[2] == "int3"]
        _require(len(int3s) == globals()[int3_key],
                 "%s int3 count is not exact" % name)
        by_addr = {int(row[0], 16): row[2] for row in rows}
        for addr, mnemonic in globals()[sites_key]:
            _require(by_addr.get(addr) == mnemonic,
                     "%s key site is not exact at %#x" % (name, addr))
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
    ud2s = [row for row in _exhibit_tuples(
        all_lines["acquire"], ACQUIRE_START, ACQUIRE_END,
        pinned["acquire"]) if row[2] == "ud2"]
    _require(len(ud2s) == ACQUIRE_UD2
             and int(ud2s[0][0], 16) == 0x4FAC7AD,
             "acquire ud2 guard is not exact")
    for calls, name in ((ACQUIRE_CALLS, "acquire"),
                        (CELLRES_CALLS, "cellres")):
        lo = EXHIBITS[name][0]
        for site, (shown, _target) in calls.items():
            _require(pinned[name][site - lo:site - lo + 5].hex()
                     == shown,
                     "%s call bytes are not exact at %#x"
                     % (name, site))
    return records, pinned, all_lines


def _mapped_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the
    old verifier assumed va - 0x1000 / va - 0x2000 / va without
    checking any of them against the ELF."""
    _va(va, what + " address")
    _int(size, what + " size", 1, _U64)
    hits = [name for name, (_nm, _typ, addr, off, sec_size, _e)
            in sections.items()
            if addr - off == delta and addr <= va
            and va + size <= addr + sec_size]
    if not hits:
        raise ValueError("%s address is in no section with the "
                         "recorded mapping: %#x" % (what, va))
    return va - delta


def fail(msg):
    # Merged exact-str guard, preserved: a non-str message (123,
    # None) was printed/recorded unchecked, so the failure record
    # itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    raise AssertionError(msg)


def _image_at(path, what="binary"):
    return _read_file(_path(path, what + " path"), what)


def section_range(binary_path, name):
    """(address, offset, size) of one PROGBITS section, read from
    the ELF itself; the old helper parsed readelf text and took
    the first section-shaped line pair it found.  A missing
    section keeps the merged verdict: fail() AssertionError."""
    _validate_tables()
    if type(name) is not str:
        raise ValueError("section name must be exact str")
    wanted = "." + name.lstrip(".")
    _label(wanted, "section name")
    image = _image_at(binary_path)
    sections = _elf_sections(image)
    if wanted not in sections or sections[wanted][1] != 1:
        fail(f"no .{name.lstrip('.')} section found")
    _nm, _typ, addr, off, size, _e = sections[wanted]
    return addr, off, size


def parse_objdump(path):
    """[(address, mnemonic field, stripped line)] for the strict
    mnemonic lines of a stored objdump exhibit, the merged shape.
    Headers and byte-continuation lines are not instructions,
    exactly as the recorded counts count them; a malformed
    instruction-like line raises instead of being dropped by
    the old regex, and the file is read symlink-refusing."""
    _validate_tables()
    text = _decode_text(_read_file(_path(path, "objdump path"),
                                   "objdump exhibit"),
                        "objdump exhibit")
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("objdump exhibit ending is not exact")
    instrs = []
    for line in text[:-1].split("\n"):
        if _is_header(line) or _CONT_RE.match(line):
            continue
        parsed = _parse_line(line)
        if parsed is None:
            raise ValueError("objdump line is not an instruction: %r"
                             % (line,))
        addr_text, _bytes, mnemonic, operands = parsed
        field = mnemonic + (" " + operands if operands else "")
        instrs.append((int(addr_text, 16), field, _strip_strict(line)))
    if not instrs:
        raise ValueError("objdump exhibit has no instruction")
    return instrs


def check_fde(blob, packet_dir, hex_name, objdump_name, start, end,
              sha, first16, last16, total, body_n, tail_n, first_ret,
              int3_n, key_sites, label):
    """One FDE exhibit against the binary bytes, exact; returns
    the parse_objdump() instruction list, the merged shape and
    verdicts (including the merged exact-int start/end guard)."""
    _validate_tables()
    # A bool/float/str bound was coerced by slicing (below-base
    # bounds wrap to the file tail), so a malformed range could
    # compare against the wrong bytes instead of failing.
    if type(start) is not int or type(end) is not int:
        raise TypeError('check_fde requires exact int start/end')
    if start < 0x1000:
        raise ValueError('check_fde start below .text base 0x1000')
    if end <= start:
        raise ValueError('check_fde end must exceed start')
    blob = _data(blob, "binary bytes")
    if end - 0x1000 > len(blob):
        raise ValueError('check_fde range past end of binary')
    packet = _packet_dir(packet_dir)
    for value, what in ((hex_name, "hex exhibit name"),
                        (objdump_name, "objdump exhibit name"),
                        (label, "FDE label")):
        _label(value, what)
        if "/" in value or "\\" in value:
            raise ValueError("%s is not exact: %r" % (what, value))
    if type(sha) is not str or not _DIGEST_RE.match(sha):
        raise ValueError("check_fde sha is not exact")
    for value, what in ((first16, "first16"), (last16, "last16")):
        if type(value) is not str \
                or not re.fullmatch(r"[0-9a-f]{32}", value):
            raise ValueError("check_fde %s is not exact" % what)
    for value, what in ((total, "total"), (body_n, "body"),
                        (tail_n, "tail"), (int3_n, "int3")):
        _int(value, "check_fde " + what, 0, 1 << 32)
    _va(first_ret, "check_fde first ret")
    if type(key_sites) is not list and type(key_sites) is not tuple:
        raise ValueError("check_fde key sites are not exact")
    for site in key_sites:
        if type(site) is not tuple or len(site) != 2:
            raise ValueError("check_fde key sites are not exact")
        _va(site[0], "key-site address")
        _label(site[1], "key-site mnemonic")
    raw = _hex_exhibit(
        _read_file(packet / hex_name, hex_name),
        hex_name[:-4] if hex_name.endswith(".hex") else hex_name,
        start, end)
    if len(raw) != end - start:
        fail(f"{label} hex length {len(raw)} != {end - start}")
    if raw != blob[start - 0x1000:end - 0x1000]:
        fail(f"{label} hex does not match binary bytes")
    if hashlib.sha256(raw).hexdigest() != sha:
        fail(f"{label} sha256 mismatch")
    if raw[:16].hex() != first16 or raw[-16:].hex() != last16:
        fail(f"{label} first/last 16 bytes mismatch")
    instrs = parse_objdump(str(packet / objdump_name))
    lines = _stored_lines(packet, objdump_name[:-len(".objdump.txt")]
                          if objdump_name.endswith(".objdump.txt")
                          else objdump_name)
    rows = _exhibit_tuples(lines, start, end, raw)
    if len(instrs) != total or len(rows) != total:
        fail(f"{label} objdump instructions {len(instrs)} != {total}")
    body = [a for a, _, _ in instrs if a <= first_ret]
    tail = [a for a, _, _ in instrs if a > first_ret]
    if len(body) != body_n or len(tail) != tail_n:
        fail(f"{label} body/tail {len(body)}/{len(tail)} "
             f"!= {body_n}/{tail_n}")
    int3s = [a for a, field, _ in instrs if field.startswith("int3")]
    if len(int3s) != int3_n:
        fail(f"{label} int3 {len(int3s)} != {int3_n}")
    if min(a for a, _, _ in instrs) != start:
        fail(f"{label} objdump does not start at FDE start")
    by_addr = {a: field.split()[0] for a, field, _ in instrs}
    for addr, prefix in key_sites:
        if by_addr.get(addr, "") != prefix:
            fail(f"{label} key site {addr:#x} mnemonic "
                 f"{by_addr.get(addr)} != {prefix}")
    return instrs


def _rel32_census_scan(text_bytes, text_va, opcode, target):
    """Every-position rel32 census over .text, bounds-safe: the
    old scan read the displacement of a truncated tail through
    its find loop unchecked at the section end."""
    text_bytes = _data(text_bytes, "census bytes")
    _va(text_va, "census address"); _va(target, "census target")
    _int(opcode, "census opcode", 0, 0xFF)
    found = {}
    for i in range(max(len(text_bytes) - 4, 0)):
        if text_bytes[i] == opcode:
            rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
            va = text_va + i
            if va + 5 + rel == target:
                found[va] = text_bytes[i:i + 5].hex()
    return found


def _e8_census_scan(text_bytes, text_va, target):
    return _rel32_census_scan(text_bytes, text_va, 0xE8, target)


def _regen_rows(binary_path, start, stop):
    """Regenerated Intel-syntax objdump rows (addr, byte text,
    mnemonic text) for [start, stop), parsed exactly with
    continuations merged; a malformed instruction-like line
    raises instead of being dropped."""
    _range_pair(start, stop, "objdump range")
    path = _path(binary_path, "binary path")
    out = subprocess.run(
        ["objdump", "-d", "-M", "intel",
         "--start-address=%s" % hex(start),
         "--stop-address=%s" % hex(stop), path],
        capture_output=True, text=True, check=True).stdout
    lines = []
    for ln in out.splitlines():
        if _is_header(ln):
            continue
        cont = _CONT_RE.match(ln)
        if cont:
            if not lines:
                raise ValueError("objdump continuation has no "
                                 "instruction: %r" % (ln,))
            addr, byte_text, mnemonic = lines[-1]
            cont_bytes = _strip_strict(ln.split("\t")[1])
            if int(cont.group(1), 16) != addr + len(byte_text.split(" ")):
                raise ValueError("objdump continuation does not tile: %r"
                                 % (ln,))
            lines[-1] = (addr, byte_text + " " + cont_bytes, mnemonic)
            continue
        parsed = _parse_line(ln)
        if parsed is None:
            raise ValueError("objdump line is not an instruction: %r"
                             % (ln,))
        addr_text, byte_text, mnemonic, operands = parsed
        addr = int(addr_text, 16)
        if not start <= addr < stop:
            raise ValueError("objdump instruction outside the range: %r"
                             % (ln,))
        lines.append((addr, byte_text,
                      mnemonic + (" " + operands if operands else "")))
    if not lines:
        raise ValueError("objdump output has no instruction")
    return lines


def _check_fde_extents(fde_map, pinned):
    """Check .eh_frame extents and the separate gaps to the next starts."""
    for name, start, end, stop, padding in (
            ("acquire", ACQUIRE_START, 0x4FAC7DB, ACQUIRE_END, ACQUIRE_INT3),
            ("cellres", CELLRES_START, 0x4DA6D6C, CELLRES_END, CELLRES_INT3)):
        if fde_map.get(start) != end:
            fail(f"{name} FDE bounds in .eh_frame mismatch")
        if min((va for va in fde_map if va > start), default=None) != stop:
            fail(f"{name} next FDE start mismatch")
        if stop - end != padding or pinned[name][end - start:] != b"\xcc" * padding:
            fail(f"{name} post-FDE padding mismatch")


def verify(root, packet_dir, binary_path):
    _validate_tables()
    _path(root, "root path")
    packet = _packet_dir(packet_dir)
    try:
        image = _image_at(binary_path)
    except ValueError as exc:
        fail("identity reader %s" % exc)
    if len(image) != BINARY_SIZE:
        fail(f"binary size {len(image)} != {BINARY_SIZE}")
    if hashlib.sha256(image).hexdigest() != BINARY_SHA256:
        fail("binary sha256 mismatch")
    try:
        sections = _sections(image)
        text = sections[".text"]
        if (text[2], text[3], text[4]) != (TEXT_VA, TEXT_OFF,
                                           TEXT_LEN):
            raise ValueError(".text slice is not the recorded slice")
        _records, pinned, stored_lines = _check_packet(packet)
        # Both FDE exhibits against the image, merged check_fde
        # shape and verdicts.
        check_fde(image, str(packet), "acquire.hex",
                  "acquire.objdump.txt", ACQUIRE_START, ACQUIRE_END,
                  ACQUIRE_SHA256, ACQUIRE_FIRST16, ACQUIRE_LAST16,
                  ACQUIRE_TOTAL, ACQUIRE_BODY, ACQUIRE_TAIL,
                  ACQUIRE_FIRST_RET, ACQUIRE_INT3, ACQUIRE_KEY_SITES,
                  "acquire")
        check_fde(image, str(packet), "cellres.hex",
                  "cellres.objdump.txt", CELLRES_START, CELLRES_END,
                  CELLRES_SHA256, CELLRES_FIRST16, CELLRES_LAST16,
                  CELLRES_TOTAL, CELLRES_BODY, CELLRES_TAIL,
                  CELLRES_FIRST_RET, CELLRES_INT3, CELLRES_KEY_SITES,
                  "cellres")
        # FDE bounds from .eh_frame itself, duplicate starts
        # refused.
        fde_map = {}
        eh = sections[".eh_frame"]
        for lo, hi in _parse_eh_frame(
                image[eh[3]:eh[3] + eh[4]], eh[2]):
            if lo in fde_map:
                raise ValueError("duplicate FDE start: %#x" % lo)
            fde_map[lo] = hi
        _check_fde_extents(fde_map, pinned)
        # Stored objdumps regenerate exactly from the binary.
        for name, (lo, hi, _nb, _strict) in EXHIBITS.items():
            stored = [(int(a, 16), b.split(),
                       (mn + (" " + op if op else "")))
                      for a, b, mn, op in _exhibit_tuples(
                          stored_lines[name], lo, hi, pinned[name])]
            regen = [(a, b.split(), m) for a, b, m in
                     _regen_rows(binary_path, lo, hi)]
            if stored != regen:
                fail("%s objdump regeneration mismatch" % name)
        # Pinned call sites and the cited gate-release bytes,
        # mappings checked against the ELF.
        for calls in (ACQUIRE_CALLS, CELLRES_CALLS):
            for site, (hexbytes, target) in calls.items():
                off = _mapped_offset(sections, site, 5, 0x1000,
                                     "call site")
                if image[off:off + 5].hex() != hexbytes:
                    fail(f"call bytes at {site:#x} mismatch")
                rel = struct.unpack_from("<i", image, off + 1)[0]
                if site + 5 + rel != target:
                    fail(f"call at {site:#x} targets "
                         f"{site + 5 + rel:#x}")
        for site, hexbytes in CITED_GATE.items():
            size = len(bytes.fromhex(hexbytes))
            off = _mapped_offset(sections, site, size, 0x1000,
                                 "cited gate site")
            if image[off:off + size].hex() != hexbytes:
                fail(f"cited gate bytes at {site:#x} mismatch")
        # Dead-payload proof, as recorded: the post-call sequence
        # (xor ecx; mov eax,8; lock cmpxchg) and no read of the
        # rsp+0x58 out buffer in it.
        post_off = _mapped_offset(sections, 0x4FB53A3, 0x18, 0x1000,
                                  "gate post-call sequence")
        post = image[post_off:post_off + 0x18]
        if post[:3].hex() != "31c9b8" \
                or b"\x48\x8d\x7c\x24\x58" in post:
            fail("gate post-call sequence mismatch")
        # Census: one full .text pass per recorded target, plus
        # E9 for completion, all bounds-safe every-position scans
        # with the recorded sites pinned exactly.
        text_bytes = image[TEXT_OFF:TEXT_OFF + TEXT_LEN]
        for target, sites in CENSUS_E8.items():
            found = _e8_census_scan(text_bytes, TEXT_VA, target)
            if tuple(sorted(found)) != sites:
                fail("direct E8 callers of %#x mismatch: %r"
                     % (target, sorted(found)))
        e9 = _rel32_census_scan(text_bytes, TEXT_VA, 0xE9,
                                COMPLETION_START)
        if e9:
            fail("completion E9 tail jump at %#x" % min(e9))
        # Relocations in-process: count pinned, duplicate slots
        # refused, no addend names completion/cell-resolver, and
        # the recorded GOT slots resolve by addend exactly.
        rela = sections[".rela.dyn"]
        if (rela[3], rela[4], rela[5]) != (RELA_OFF, RELA_SIZE, 24):
            raise ValueError(".rela.dyn slice is not exact")
        entries = _rela_entries(image)
        if len(entries) != EXPECT_RELA:
            raise ValueError(".rela.dyn count is not exact")
        rows = {}
        for offset, info, addend in entries:
            if offset in rows:
                raise ValueError(".rela.dyn has duplicate offsets")
            rows[offset] = (info, addend)
        if any(addend in (COMPLETION_START, CELLRES_START)
               for _info, addend in rows.values()):
            fail("unexpected GOT relocation addend for "
                 "completion/cell-resolver")
        for slot, want in GOT_ADDENDS.items():
            _info, addend = rows.get(slot, (None, None))
            if addend != want:
                fail("GOT %#x addend mismatch: %r" % (slot, addend))
        # Shared panic identity: message, Location struct and
        # file string, mappings checked against the ELF.
        msg_off = _mapped_offset(sections, 0x9171A2, 20, 0,
                                 "panic message")
        if image[msg_off:msg_off + 20] != b"Out of bounds access":
            fail("panic message mismatch")
        loc_off = _mapped_offset(sections, 0x649CC08, 24, 0x2000,
                                 "panic Location")
        _q0, ln, line_no, col_no = struct.unpack_from(
            "<QQII", image, loc_off)
        _info, addend = rows.get(0x649CC08, (None, None))
        if addend != 0x4402CD or (ln, line_no, col_no) != (24, 64, 17):
            fail("panic Location fields mismatch")
        str_off = _mapped_offset(sections, 0x4402CD, 24, 0,
                                 "panic file string")
        if image[str_off:str_off + 24] != b"base/src/l1_map/entry.rs":
            fail("panic file string mismatch")
        # No absolute completion reference in the recorded data
        # sections.
        pat = struct.pack("<Q", COMPLETION_START)
        for sec in ("data.rel.ro", "rodata", "data", "got",
                    "got.plt", "gcc_except_table", "eh_frame",
                    "eh_frame_hdr"):
            if "." + sec not in sections:
                continue
            _nm, _typ, _addr, off, size, _e = sections["." + sec]
            if image[off:off + size].find(pat) != -1:
                fail(f"absolute completion reference in .{sec}")
    except ValueError as exc:
        fail("identity reader %s" % exc)
    return True


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    packet_dir = os.path.join(root, "research", "work-items",
                              "RE-001-node115-lu-completion-callers")
    binary_path = os.path.join(root, "artifacts", "node", "115",
                               "hl-node")
    try:
        verify(root, packet_dir, binary_path)
        count = _check_manifest(packet_dir)
        if count != 10:
            fail("MANIFEST count %d != 10" % count)
    except AssertionError as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print("FAIL: identity reader %s" % exc, file=sys.stderr)
        return 1
    print(f"node115_lu_completion_callers: PASS (acquire 208B/"
          f"{ACQUIRE_TOTAL} instrs, cell-resolver 240B/"
          f"{CELLRES_TOTAL} instrs, completion 1 direct caller, "
          f"0 GOT sites)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
