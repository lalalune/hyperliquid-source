#!/usr/bin/env python3
"""Verify the RE-001-node115-lu-coop-context packet against node #115.

Static only: reads the node binary and the packet files, never executes
the node. Exits non-zero on the first failed check.

Every entry point reads through one validated identity reader (below):
the ELF section table, .eh_frame, .rela.dyn, the objdump/hex exhibits,
records.json and the MANIFEST are parsed exactly in-process instead of
by loose slices and unchecked spellings (the old verifier opened the
binary and packet by path following symlinks, assumed the va - 0x1000
.text mapping and the hard-coded .rela.dyn slice without checking
either against the ELF, read the hex exhibits with bytes.fromhex over
stripped text so an upper-case, spaced or re-wrapped spelling was
aliased outright -- the recorded spelling here is lowercase unspaced
hex on one line with one trailing newline, preserved exactly -- never
read the stored objdump exhibits at all, agreed records.json only on
its tls_offsets field, resolved GOT/Location slots through a va_to_off
whose None result died as a bare struct.error, built the rela map by
overwriting duplicate offsets unchecked, and checked the census by
counts over regex byte scans).  The two exhibits (coop
0x5cf3b90..0x5cf3c32/162 bytes/44 strict, proceed
0x5cfc310..0x5cfc3d3/195/58; 357 bytes / 102 strict, disjoint) tile
their ranges exactly in the stored objdump rows, whose byte columns
match the hex exhibits and whose call/jump operand targets agree with
their displacements: exhibited calls coop 2 (both GOT-indirect),
proceed 6 (one direct, to _Unwind_Resume), jumps coop 8 (including
the tail jmp to proceed), proceed 7, rets coop none / proceed
0x5cfc3a5, no nops.  Both exhibits and the two cited proceed-caller
FDEs are required to be .eh_frame FDEs exactly.  All 6 GOT slots, the
3 Location records, the exact 52-site coop GOT census, the exact
2-site proceed E8 census, the zero direct-caller censuses and the 3
RELATIVE rela refs are recomputed from the exact records, whose
claimed ranges are read with census/cited-not-claimed metadata
excluded as counted-not-claimed.  fail(), tls_offsets(coop),
validate_tls_record(coop, record) and main()'s nested va_to_off(va)
keep their exact merged shapes over exact inputs (a float TLS offset
no longer aliases the recorded int, an int no longer aliases a hex
range spelling); main() takes no argv, fails on the first failed
check through fail(), and prints the same two success lines.  The
twelve-entry MANIFEST (count updated 11 -> 12 for the appended
identity test) is checked exactly.  Importing this module mutates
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



ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-coop-context"
PACKET_DIR = PACKET
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"

NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE_SIZE = 105896032
COOP = (0x5CF3B90, 0x5CF3C32)
COOP_SHA = "4e1e4bdf5cc0958d8dcda1d39d881129a4e7da55b093d24049090e460c5c20ab"
PROCEED = (0x5CFC310, 0x5CFC3D3)
PROCEED_SHA = "324f8fca50735d84a2e13d3c3d667b274a06ccd412587091544846b7a3122a81"
GOT_EXPECTED = {
    0x64E0520: 0x5CF3B90,   # helper (and 51 other sites) -> coop callee
    0x64E0510: 0x5CA0D20,   # TLS init, shared with the helper
    0x64E1090: 0x1680BA0,   # coop budget panic
    0x64E12E0: 0x1680B70,   # proceed landing-pad call
    0x64DF4C0: 0x1680CAB,   # landing-pad cleanup
    0x64ECC20: 0x5CE7020,   # proceed vec grow
}
LOC_EXPECTED = [
    # (slot, file suffix, length, line, col)
    (0x64C6648, "tokio/src/task/coop/mod.rs", 0x40, 397, 13),
    (0x64C6380, "tokio/src/runtime/scheduler/multi_thread/worker.rs", 0x58, 922, 22),
    (0x64C6DE8, "tokio/src/runtime/scheduler/defer.rs", 0x4A, 16, 42),
]
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
# (va start, va size, file offset) slices va_to_off maps, in order.
VA_MAP = (
    (0x1419300, 0x4FD7700, 0x1418300),
    (0x430400, 0x76E640, 0x430400),
    (0x63F3C20, 0xEB628, 0x63F1C20),
    (0x64DF458, 0xED00, 0x64DD458),
    (0x64EE158, 0x8C8, 0x64EC158),
)
EXHIBIT_NAMES = ("coop", "proceed")
EXHIBITS = {
    "coop": (COOP[0], COOP[1], 44, COOP_SHA),
    "proceed": (PROCEED[0], PROCEED[1], 58, PROCEED_SHA),
}
FDE_OF = {"coop": COOP, "proceed": PROCEED}
CALLER_FDES = ((0x5A34440, 0x5A3539F), (0x5A35480, 0x5A35F48))
CALL_SITES = {
    "coop": (0x5CF3BC3, 0x5CF3C2C),
    "proceed": (0x5CFC35A, 0x5CFC370, 0x5CFC3AD, 0x5CFC3B9,
                0x5CFC3BF, 0x5CFC3CE),
}
JUMPS = {
    "coop": ((0x5CF3BA3, 0x5CF3BD1), (0x5CF3BA8, 0x5CF3C14),
             (0x5CF3BD6, 0x5CF3C14), (0x5CF3BE0, 0x5CF3C14),
             (0x5CF3BE5, 0x5CF3BFE), (0x5CF3BF5, 0x5CF3C25),
             (0x5CF3BFC, 0x5CF3C14), (0x5CF3C0F, PROCEED[0])),
    "proceed": ((0x5CFC31C, 0x5CFC3A6), (0x5CFC336, 0x5CFC356),
                (0x5CFC349, 0x5CFC35A), (0x5CFC350, 0x5CFC35A),
                (0x5CFC354, 0x5CFC397), (0x5CFC36A, 0x5CFC376),
                (0x5CFC3BD, 0x5CFC3C8)),
}
RET_SITES = {"coop": (), "proceed": (0x5CFC3A5,)}
NOP_COUNTS = {"coop": 0, "proceed": 0}
BYTE_CHECKS = {
    "coop": [
        (0x5CF3B90, "41565350", "coop entry pushes missing"),
        (0x5CF3B94, "48c7c3d0eeffff", "coop TLS base -0x1130 missing"),
        (0x5CF3B9B, "640fb64348", "coop TLS state byte load missing"),
        (0x5CF3C0F, "e9fc860000", "coop tail jmp to proceed missing"),
        (0x5CF3C22, "ff6010", "coop tail indirect jmp [rax+0x10] missing"),
        (0x5CF3C25, "488d3d54277d00",
         "coop panic lea to worker.rs Location missing"),
    ],
    "proceed": [
        (0x5CFC318, "48833f00", "proceed guard cmp [rdi],0 missing"),
        (0x5CFC325, "48c707ffffffff", "proceed guard set -1 missing"),
        (0x5CFC344, "4839440af0", "proceed dedup cmp last-pair[0] missing"),
        (0x5CFC34B, "48397c0af8", "proceed dedup cmp last-pair[1] missing"),
        (0x5CFC35A, "ff10", "proceed call [rax] missing"),
        (0x5CFC3A5, "c3", "proceed ret missing"),
        (0x5CFC3CE, "e87d466f00",
         "proceed landing-pad _Unwind_Resume call missing"),
    ],
}
GOT_SITES = [
    0x14E1FFB, 0x15FB70C, 0x15FB8E6, 0x160715C, 0x1607410, 0x16075ED,
    0x16D363C, 0x16D5C5C, 0x16F63DB, 0x2CC0D81, 0x2CCCCEC, 0x2CCE3A7,
    0x2CDC982, 0x2CDCAAD, 0x2CDD101, 0x2CDD302, 0x2CDD524, 0x2CDD795,
    0x2CDD9A7, 0x2CDE08F, 0x2CDE167, 0x2CDE1EE, 0x2CE0E48, 0x2CE111F,
    0x2CE2BCC, 0x2CED879, 0x2E4AA81, 0x2E4ABDD, 0x2E4AD48, 0x2E4AEAD,
    0x2E4B035, 0x2E4B22C, 0x2E4B37D, 0x2E4B4D4, 0x2E918B3, 0x5679FE1,
    0x5A6040A, 0x5A71629, 0x5A7C1ED, 0x5A7DA96, 0x5A7E18E, 0x5A7FF03,
    0x5A8244B, 0x5A83CD5, 0x5A87D40, 0x5A8889F, 0x5AABCA2, 0x5AB70D7,
    0x5CE6AFA, 0x5CE9758, 0x5CF2468, 0x5CF2EFE,
]
PROCEED_E8_SITES = [0x5A34BBC, 0x5A35859]
RELA_REFS = [0x6401300, 0x64014C0, 0x64E0520]
META_KEYS = ("census", "cited_not_claimed")
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "coop.hex", "coop.objdump.txt",
    "proceed.hex", "proceed.objdump.txt",
    "../../../tools/node115_lu_coop_context.py",
    "../../../tests/test_node115_lu_coop_context.py",
    "../../../tests/test_lu_tls_offsets115.py",
    "TLS-OFFSET-CORRECTION.md",
    "../../../tests/test_node115_lu_coop_context_identity.py",
]

EXPECTED_RECORDS = {'census': {'caller2_direct_e8_callers': 0,
            'caller2_lea_sites': 0,
            'caller2_ref_neighbor': 'slot 0x6401300 is immediately '
                                    'followed by the lu.rs:159:64 Location '
                                    'record at 0x6401308',
            'caller2_relocated_data_refs': ['0x6401300'],
            'coop_direct_e8_callers': 0,
            'coop_got_sites': {'count': 52,
                               'fdes': 45,
                               'got_slot': '0x64e0520',
                               'sites': ['0x14e1ffb',
                                         '0x15fb70c',
                                         '0x15fb8e6',
                                         '0x160715c',
                                         '0x1607410',
                                         '0x16075ed',
                                         '0x16d363c',
                                         '0x16d5c5c',
                                         '0x16f63db',
                                         '0x2cc0d81',
                                         '0x2ccccec',
                                         '0x2cce3a7',
                                         '0x2cdc982',
                                         '0x2cdcaad',
                                         '0x2cdd101',
                                         '0x2cdd302',
                                         '0x2cdd524',
                                         '0x2cdd795',
                                         '0x2cdd9a7',
                                         '0x2cde08f',
                                         '0x2cde167',
                                         '0x2cde1ee',
                                         '0x2ce0e48',
                                         '0x2ce111f',
                                         '0x2ce2bcc',
                                         '0x2ced879',
                                         '0x2e4aa81',
                                         '0x2e4abdd',
                                         '0x2e4ad48',
                                         '0x2e4aead',
                                         '0x2e4b035',
                                         '0x2e4b22c',
                                         '0x2e4b37d',
                                         '0x2e4b4d4',
                                         '0x2e918b3',
                                         '0x5679fe1',
                                         '0x5a6040a',
                                         '0x5a71629',
                                         '0x5a7c1ed',
                                         '0x5a7da96',
                                         '0x5a7e18e',
                                         '0x5a7ff03',
                                         '0x5a8244b',
                                         '0x5a83cd5',
                                         '0x5a87d40',
                                         '0x5a8889f',
                                         '0x5aabca2',
                                         '0x5ab70d7',
                                         '0x5ce6afa',
                                         '0x5ce9758',
                                         '0x5cf2468',
                                         '0x5cf2efe'],
                               'verified': 'each site confirmed by per-FDE '
                                           'objdump as call qword ptr '
                                           '[rip+disp] resolving to '
                                           '0x64e0520'},
            'proceed_direct_e8_callers': [{'fde': ['0x5a34440',
                                                   '0x5a3539f'],
                                           'setup': 'add rdi, 0x20; lea '
                                                    'rsi, [rsp+0x190]',
                                           'site': '0x5a34bbc'},
                                          {'fde': ['0x5a35480',
                                                   '0x5a35f48'],
                                           'setup': 'add rdi, 0x20; lea '
                                                    'rsi, [rsp+0x40]',
                                           'site': '0x5a35859'}],
            'proceed_tail_jmp_from_coop': '0x5cf3c0f',
            'state_machine_direct_e8_callers': 0,
            'state_machine_lea_sites': 0,
            'state_machine_ref_neighbor': 'slot 0x64014c0 is immediately '
                                          'followed by the lu.rs:220:26 '
                                          'Location record at 0x64014c8',
            'state_machine_relocated_data_refs': ['0x64014c0'],
            'text_rip_refs_to_either_data_slot': 0},
 'cited_not_claimed': {'caller2': '0x15d5b00..0x15d5cae, packet #183 '
                                  'context',
                       'caller_state_machine': '0x15d6e00..0x15d6ee1, '
                                               'packet #183 context',
                       'conversion_body': '0x15d5cb0..0x15d606b, packet '
                                          '#183 (PR #2106)',
                       'conversion_callsite': '0x15d5f37..0x15d5f8e, '
                                              'packet #183/#184',
                       'helper_body': '0x5cf2d30..0x5cf2fef, packet #184 '
                                      '(PR #2125)'},
 'claimed': {'coop': {'bytes': 162,
                      'fde': {'cie': '0x00000000',
                              'eh_frame_offset': '0x33fef8',
                              'length': '0x34'},
                      'instructions': 44,
                      'range': ['0x5cf3b90', '0x5cf3c32'],
                      'sha256': '4e1e4bdf5cc0958d8dcda1d39d881129a4e7da55b093d24049090e460c5c20ab'},
             'proceed': {'bytes': 195,
                         'fde': {'cie': '0x39672c',
                                 'eh_frame_offset': '0x72ed08',
                                 'length': '0x3c'},
                         'full_instructions': 58,
                         'landing_pad': ['0x5cfc3a6', '0x5cfc3d3'],
                         'main_instructions': 47,
                         'range': ['0x5cfc310', '0x5cfc3d3'],
                         'ret': '0x5cfc3a5',
                         'sha256': '324f8fca50735d84a2e13d3c3d667b274a06ccd412587091544846b7a3122a81'}},
 'context_pointer_chain': [{'instruction': 'mov r15, rsi',
                            'note': 'conversion entry saves its 2nd '
                                    'argument',
                            'site': '0x15d5cc1'},
                           {'instruction': 'mov rsi, r15',
                            'note': 'conversion passes it to the helper '
                                    'untouched',
                            'site': '0x15d5f3e'},
                           {'instruction': 'mov r14, rsi',
                            'note': 'state machine entry saves its 2nd '
                                    'argument',
                            'site': '0x15d6e05'},
                           {'instruction': 'mov rsi, r14',
                            'note': 'state machine passes it to the '
                                    'conversion at 0x15d6e4c',
                            'site': '0x15d6e49'},
                           {'instruction': 'mov r14, rsi',
                            'note': 'caller2 entry saves its 2nd argument',
                            'site': '0x15d5b0b'},
                           {'instruction': 'mov rsi, r14',
                            'note': 'caller2 passes it to the conversion '
                                    'at 0x15d5bc7',
                            'site': '0x15d5bc4'},
                           {'instruction': 'mov rsi, [rsi]',
                            'note': 'helper entry dereferences it once',
                            'site': '0x5cf2d41'},
                           {'instruction': 'mov rdi, rsi',
                            'note': 'helper passes the dereferenced value '
                                    'to the coop callee',
                            'site': '0x5cf2ef4'},
                           {'instruction': 'lea rsi, [0x64c6648]',
                            'note': 'helper passes the coop/mod.rs:397:13 '
                                    'Location as 2nd argument (unread in '
                                    'the callee body)',
                            'site': '0x5cf2ef7'}],
 'got_resolutions_via_relative_addend': {'0x64df4c0': '0x1680cab',
                                         '0x64e0510': '0x5ca0d20',
                                         '0x64e0520': '0x5cf3b90',
                                         '0x64e1090': '0x1680ba0',
                                         '0x64e12e0': '0x1680b70',
                                         '0x64ecc20': '0x5ce7020'},
 'helper_coop_path_condition': {'after_call': 'helper returns true (mov '
                                              'al, 0x1 at 0x5cf2f04), so '
                                              'the coop path yields tag 3 '
                                              'in the conversion',
                                'branch': '0x5cf2d99 je 0x5cf2ef4',
                                'condition': 'low bit == 1 AND second byte '
                                             'fs:[-0x10eb] == 0',
                                'note': "From packet #184's helper body, "
                                        're-read for this packet',
                                'tls_word': 'fs:[-0x10ec] (word at '
                                            'fs:[r15+0x44], r15 = '
                                            '-0x1130)'},
 'location_records': [{'column': 13,
                       'file': '/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/task/coop/mod.rs',
                       'length': 64,
                       'line': 397,
                       'slot': '0x64c6648'},
                      {'column': 22,
                       'file': '/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/scheduler/multi_thread/worker.rs',
                       'length': 88,
                       'line': 922,
                       'slot': '0x64c6380'},
                      {'column': 42,
                       'file': '/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/scheduler/defer.rs',
                       'length': 74,
                       'line': 16,
                       'slot': '0x64c6de8'}],
 'target': {'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
            'bytes': 105896032,
            'coordinate_system': 'ELF virtual addresses (PIE); .text file '
                                 'offset = VA - 0x1000, .data.rel.ro/.got '
                                 'file offset = VA - 0x2000, .rodata file '
                                 'offset = VA',
            'node': 115,
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'},
 'tls_offsets': {'base': -4400,
                 'object_pointer': -4360,
                 'route_byte': -4330,
                 'state_byte': -4328}}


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
# and the twelve recorded MANIFEST entries.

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
        # a census count, 52.0 is not a GOT site count).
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
    for needed in (".text", ".eh_frame", ".rela.dyn"):
        if needed not in sections:
            raise ValueError("ELF image has no %s section" % needed)
    text_addr, text_off, text_size, _entsize = sections[".text"]
    # The old verifier hard-coded the va - 0x1000 mapping and
    # the .rela.dyn slice and never checked either; main()
    # additionally requires both to be the recorded slices
    # exactly.
    if text_addr - text_off != 0x1000:
        raise ValueError(".text address/offset mapping is not exact")
    _range_pair(text_addr, text_addr + text_size, ".text range")
    return sections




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
    """MANIFEST.sha256 identity: the twelve recorded entries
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
    if start is None and end is None:
        start, end = EXHIBITS["coop"][0], EXHIBITS["coop"][1]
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





def _hex_bytes(raw, what="hex exhibit"):
    """Exact hex exhibit: lowercase unspaced hex on one line, one
    trailing newline, exactly as recorded.  The old reader ran
    bytes.fromhex over stripped text, so an upper-case, spaced or
    re-wrapped spelling aliased the recorded bytes outright."""
    text = _decode_text(raw, what)
    if (not text.endswith("\n") or "\r" in text
            or not re.fullmatch(r"(?:[0-9a-f]{2})+", text[:-1])):
        raise ValueError("%s is not exact unspaced hex" % what)
    return bytes.fromhex(text[:-1])


def _validate_tables():
    _path(ROOT, "repo path"); _path(NODE, "binary path")
    _path(PACKET_DIR, "packet path")
    if not re.fullmatch(r"[0-9a-f]{64}", NODE_SHA):
        raise ValueError("expected binary digest is not exact")
    _int(NODE_SIZE, "expected binary size", 1, _U64)
    if (COOP, PROCEED) != ((0x5CF3B90, 0x5CF3C32),
                            (0x5CFC310, 0x5CFC3D3)):
        raise ValueError("exhibit range table is not exact")
    if (TEXT_VA, TEXT_OFF, TEXT_SIZE) != (0x1419300, 0x1418300,
                                          0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if (RELA_OFF, RELA_SIZE) != (0x6BE8, 0x163CC8) or RELA_SIZE % 24:
        raise ValueError(".rela.dyn slice table is not exact")
    if VA_MAP != ((0x1419300, 0x4FD7700, 0x1418300),
                  (0x430400, 0x76E640, 0x430400),
                  (0x63F3C20, 0xEB628, 0x63F1C20),
                  (0x64DF458, 0xED00, 0x64DD458),
                  (0x64EE158, 0x8C8, 0x64EC158)):
        raise ValueError("va_to_off map table is not exact")
    for va, size, off in VA_MAP:
        _range_pair(va, va + size, "va_to_off slice")
        _int(off, "va_to_off offset", 0, _U64)
    if META_KEYS != ("census", "cited_not_claimed"):
        raise ValueError("META_KEYS table is not exact")
    _exact_keys(EXHIBITS, list(EXHIBIT_NAMES), "EXHIBITS")
    _exact_keys(FDE_OF, list(EXHIBIT_NAMES), "FDE_OF")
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
        if FDE_OF[name] != (start, end):
            raise ValueError("exhibit FDE table is not exact")
        spans.append((start, end))
    if sum(e - s for s, e in spans) != 357:
        raise ValueError("exhibit byte total is not exact")
    if sum(EXHIBITS[name][2] for name in EXHIBIT_NAMES) != 102:
        raise ValueError("exhibit strict total is not exact")
    if spans[0][1] > spans[1][0]:
        raise ValueError("exhibits overlap")
    if CALLER_FDES != ((0x5A34440, 0x5A3539F),
                       (0x5A35480, 0x5A35F48)):
        raise ValueError("caller FDE table is not exact")
    for table, what, counts in (
            (CALL_SITES, "call", [2, 6]),
            (JUMPS, "jump", [8, 7]),
            (RET_SITES, "ret", [0, 1])):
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
    if [NOP_COUNTS[name] for name in EXHIBIT_NAMES] != [0, 0]:
        raise ValueError("nop table is not exact")
    _exact_keys(BYTE_CHECKS, list(EXHIBIT_NAMES), "byte check table")
    if [len(BYTE_CHECKS[name]) for name in EXHIBIT_NAMES] != [6, 7]:
        raise ValueError("BYTE_CHECKS table is not exact")
    for name in EXHIBIT_NAMES:
        for addr, hexs, label in BYTE_CHECKS[name]:
            _va(addr, "pinned site"); _label(label, "pinned label")
            if not EXHIBITS[name][0] <= addr < EXHIBITS[name][1]:
                raise ValueError("pinned site is outside the exhibit")
            if type(hexs) is not str or not re.fullmatch(
                    r"(?:[0-9a-f]{2})+", hexs):
                raise ValueError("BYTE_CHECKS table is not exact")
    if type(GOT_EXPECTED) is not dict or len(GOT_EXPECTED) != 6:
        raise ValueError("GOT_EXPECTED table is not exact")
    for slot, want in GOT_EXPECTED.items():
        _va(slot, "GOT slot"); _va(want, "GOT target")
    if type(LOC_EXPECTED) is not list or len(LOC_EXPECTED) != 3:
        raise ValueError("LOC_EXPECTED table is not exact")
    for slot, suffix, length, line, col in LOC_EXPECTED:
        _va(slot, "Location slot"); _label(suffix, "Location file")
        _int(length, "Location length", 1, _U64)
        _int(line, "Location line", 1, _U64)
        _int(col, "Location column", 1, _U64)
    for table, what, count in ((GOT_SITES, "GOT census", 52),
                               (PROCEED_E8_SITES, "proceed census", 2),
                               (RELA_REFS, "rela refs", 3)):
        if (type(table) is not list or len(table) != count
                or len(set(table)) != count or table != sorted(table)):
            raise ValueError(what + " table is not exact")
        for site in table:
            _va(site, what + " site")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 12
            or len(set(MANIFEST_NAMES)) != 12 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def fail(msg):
    # A non-str message (123, None) was printed/recorded unchecked,
    # so the failure record itself was malformed.
    if type(msg) is not str:
        raise ValueError('fail requires exact str message')
    raise SystemExit(f"FAIL: {msg}")


def tls_offsets(coop):
    """Decode the signed imm32 base and the observed signed disp8 operands."""
    coop = _data(coop, "coop body")
    instruction = coop[4:11]  # 0x5cf3b94: mov rbx, sign_extend(imm32).
    if len(instruction) != 7 or instruction[:3] != bytes.fromhex('48c7c3'):
        raise ValueError('coop TLS-base instruction mismatch')
    base = struct.unpack_from('<i', instruction, 3)[0]
    result = {'base': base}
    for name, offset, prefix in (
        ('state_byte', 0x0b, '640fb643'),
        ('route_byte', 0x41, '64807b'),
        ('object_pointer', 0x48, '64488b43'),
    ):
        prefix = bytes.fromhex(prefix)
        raw = coop[offset:offset + len(prefix) + 1]
        if len(raw) != len(prefix) + 1 or raw[:-1] != prefix:
            raise ValueError(f'coop TLS operand mismatch: {name}')
        result[name] = base + struct.unpack('<b', raw[-1:])[0]
    return result


def validate_tls_record(coop, record):
    offsets = tls_offsets(coop)
    if type(record) is not dict:
        raise ValueError('records.json TLS record is not exact')
    recorded = record.get('tls_offsets')
    if type(recorded) is not dict:
        raise ValueError('records.json TLS offsets do not match signed operands')
    _exact_keys(recorded, list(offsets), "tls_offsets")
    for key, value in recorded.items():
        if type(value) is not int:
            raise ValueError(
                'records.json TLS offsets do not match signed operands')
    if recorded != offsets:
        raise ValueError('records.json TLS offsets do not match signed operands')
    return offsets


def _va_to_off(va):
    """va_to_off's mapping over exact inputs: an exact int va in a
    recorded slice maps to its file offset, anything else is None,
    exactly as main()'s nested va_to_off(va) spells it."""
    if type(va) is not int:
        raise TypeError("va_to_off requires exact int va")
    for start, size, off in VA_MAP:
        if start <= va < start + size:
            return off + (va - start)
    return None


def _ranges_from(obj, out, meta=False):
    """Append claimed (lo, hi) ranges from a records object over
    exact inputs: out must be an exact list, meta an exact bool,
    mapping keys exact strings (validated before traversal), a
    range/fde list pair exact hex strings (an int must not alias a
    hex address through int(v, 16)), a reversed pair is refused,
    and cyclic structures raise instead of looping forever.
    Census/cited-not-claimed metadata subtrees claim nothing; other
    shapes claim nothing."""
    if type(out) is not list:
        raise TypeError("ranges_from requires an exact list out")
    if type(meta) is not bool:
        raise TypeError("ranges_from requires an exact bool meta")
    if type(obj) is not dict and type(obj) is not list:
        raise ValueError("ranges_from requires an exact dict/list")
    hex_re = re.compile(r"0x[0-9a-fA-F]+\Z")
    seen = set()
    stack = [(obj, meta)]
    while stack:
        value, is_meta = stack.pop()
        if type(value) is dict or type(value) is list:
            if id(value) in seen:
                raise ValueError("record is cyclic")
            seen.add(id(value))
        if type(value) is dict:
            for key, child in value.items():
                if type(key) is not str:
                    raise ValueError("record keys must be exact strings")
                _text(key, "record key")
                if (not is_meta and key in ("range", "fde")
                        and type(child) is list
                        and len(child) == 2
                        and type(child[0]) is str
                        and type(child[1]) is str
                        and hex_re.match(child[0])
                        and hex_re.match(child[1])):
                    lo, hi = int(child[0], 16), int(child[1], 16)
                    if hi <= lo:
                        raise ValueError(
                            "claimed range is not forward: %r" % (child,))
                    out.append((lo, hi))
                stack.append((child, is_meta or key in META_KEYS))
        elif type(value) is list:
            stack.extend((child, is_meta) for child in value)


def objdump_lines(lo, hi, packet_dir=None):
    """Stored lines tiling one claimed exhibit range, as a list,
    validated against the exhibit's hex; a coerced, reversed or
    unclaimed range is refused.  The old verifier never read the
    stored exhibits, so they were checked against nothing."""
    if type(lo) is not int or type(hi) is not int:
        raise TypeError("objdump_lines requires exact int lo/hi")
    _range_pair(lo, hi, "objdump range")
    packet = _packet() if packet_dir is None else _packet_dir(packet_dir)
    chosen = [name for name in EXHIBIT_NAMES
              if (EXHIBITS[name][0], EXHIBITS[name][1]) == (lo, hi)]
    if len(chosen) != 1:
        raise ValueError("objdump range is not a claimed range: "
                         "%#x..%#x" % (lo, hi))
    name = chosen[0]
    lines = _decode_text(
        _read_file(packet / (name + ".objdump.txt"), "objdump exhibit"),
        "objdump exhibit").splitlines()
    claimed = _hex_bytes(
        _read_file(packet / (name + ".hex"), name + ".hex"),
        name + ".hex")
    _exhibit_tuples(lines, lo, hi, claimed)
    _instruction_addrs(lines)
    return lines


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census count, FDE bound, exhibit count,
    site or bookkeeping string is refused instead of agreed on the
    one field (tls_offsets) the old verifier happened to read."""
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
    (records, {name: (hex bytes, objdump lines)}) after exact
    validation."""
    _validate_tables()
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    target = records["target"]
    _require(target["sha256"] == NODE_SHA
             and target["bytes"] == NODE_SIZE
             and target["node"] == 115,
             "records target identity is not exact")
    census = records["census"]
    got = census["coop_got_sites"]
    _require(got["count"] == 52 and got["fdes"] == 45
             and got["got_slot"] == "0x64e0520"
             and got["sites"] == [hex(s) for s in GOT_SITES]
             and 0x5CF2EFE in GOT_SITES,
             "records coop GOT census is not exact")
    callers = census["proceed_direct_e8_callers"]
    _require([c["site"] for c in callers]
             == [hex(s) for s in PROCEED_E8_SITES]
             and [tuple(int(x, 16) for x in c["fde"]) for c in callers]
             == list(CALLER_FDES)
             and census["proceed_tail_jmp_from_coop"] == hex(JUMPS["coop"][-1][0])
             and census["coop_direct_e8_callers"] == 0
             and census["state_machine_direct_e8_callers"] == 0
             and census["caller2_direct_e8_callers"] == 0
             and census["caller2_relocated_data_refs"] == [hex(RELA_REFS[0])]
             and census["state_machine_relocated_data_refs"]
             == [hex(RELA_REFS[1])],
             "records census is not exact")
    claimed_ranges = []
    _ranges_from(records, claimed_ranges)
    _require(sorted(claimed_ranges) == [COOP, PROCEED],
             "records claimed ranges are not exact")
    for text in records["cited_not_claimed"].values():
        m = _RANGE_RE.match(text.split(",")[0])
        _require(m is not None, "records cited range is not exact")
        lo, hi = int(m.group(1), 16), int(m.group(2), 16)
        _range_pair(lo, hi, "cited range")
        _require(all(hi <= s or e <= lo for s, e in (COOP, PROCEED)),
                 "records cited range overlaps a claimed range")
    _require(records["got_resolutions_via_relative_addend"] == {
        hex(slot): hex(want) for slot, want in GOT_EXPECTED.items()},
        "records GOT resolutions are not exact")
    _require([(r["slot"], r["length"], r["line"], r["column"])
              for r in records["location_records"]]
             == [(hex(slot), length, line, col)
                 for slot, _sfx, length, line, col in LOC_EXPECTED]
             and all(r["file"].endswith("/" + suffix)
                     for r, (_slot, suffix, _l, _ln, _c)
                     in zip(records["location_records"], LOC_EXPECTED)),
             "records Location records are not exact")
    exhibits = {}
    for name in EXHIBIT_NAMES:
        start, end, strict, sha = EXHIBITS[name]
        rec_ex = records["claimed"][name]
        _require(rec_ex["range"] == [hex(start), hex(end)]
                 and rec_ex["bytes"] == end - start
                 and rec_ex["sha256"] == sha,
                 "%s records exhibit is not exact" % name)
        claimed = _hex_bytes(
            _read_file(packet / (name + ".hex"), name + ".hex"),
            name + ".hex")
        _require(len(claimed) == end - start,
                 "%s.hex length is not exact" % name)
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s.hex sha mismatch" % name)
        lines = objdump_lines(start, end, packet)
        _require(len(_instruction_addrs(lines)) == strict,
                 "%s strict count is not exact" % name)
        rows = _exhibit_tuples(lines, start, end, claimed)
        _require(len(rows) == strict,
                 "%s objdump count is not exact" % name)
        calls, jumps, rets = _parse_body(lines, claimed, start, end)
        _require(calls == list(CALL_SITES[name]),
                 "%s exhibited call sites are not exact" % name)
        _require(jumps == list(JUMPS[name]),
                 "%s exhibited jumps are not exact" % name)
        _require(rets == list(RET_SITES[name]),
                 "%s ret sites: %s" % (name, [hex(x) for x in rets]))
        _require(sum(1 for row in rows if row[2].startswith("nop"))
                 == NOP_COUNTS[name],
                 "%s nop count is not exact" % name)
        for addr, hexs, label in BYTE_CHECKS[name]:
            shown = claimed[addr - start:addr - start + len(hexs) // 2]
            _require(shown.hex() == hexs, label)
        exhibits[name] = (claimed, lines)
    _require(records["claimed"]["coop"]["instructions"] == 44
             and records["claimed"]["proceed"]["full_instructions"] == 58
             and records["claimed"]["proceed"]["main_instructions"] == 47
             and records["claimed"]["proceed"]["landing_pad"]
             == ["0x5cfc3a6", "0x5cfc3d3"]
             and records["claimed"]["proceed"]["ret"] == "0x5cfc3a5",
             "records exhibit counts are not exact")
    validate_tls_record(exhibits["coop"][0], records)
    return records, exhibits


def main():
    try:
        packet = _packet()
        records, exhibits = _check_packet(packet)
        data = _read_file(NODE, "binary")
        if len(data) != NODE_SIZE:
            fail(f"node size {len(data)} != {NODE_SIZE}")
        if hashlib.sha256(data).hexdigest() != NODE_SHA:
            fail("node digest mismatch")
        sections = _sections(data)
        if sections[".text"][:3] != (TEXT_VA, TEXT_OFF, TEXT_SIZE):
            fail(".text slice is not the recorded slice")
        rela = sections[".rela.dyn"]
        if rela[1:3] != (RELA_OFF, RELA_SIZE):
            fail(".rela.dyn slice is not the recorded slice")
        eh_addr, eh_off, eh_size, _ehe = sections[".eh_frame"]
        fde_set = set(_parse_eh_frame(data[eh_off:eh_off + eh_size],
                                      eh_addr))
        for name in EXHIBIT_NAMES:
            if FDE_OF[name] not in fde_set:
                fail("%s is not an .eh_frame FDE" % name)
        for flo, fhi in CALLER_FDES:
            if (flo, fhi) not in fde_set:
                fail("proceed caller FDE %#x is not an .eh_frame FDE"
                     % flo)

        def body(va0, va1):
            off = va0 - 0x1000  # .text
            return data[off:off + (va1 - va0)]

        coop = body(*COOP)
        if len(coop) != 162 or hashlib.sha256(coop).hexdigest() != COOP_SHA:
            fail("coop body mismatch")
        if exhibits["coop"][0] != coop:
            fail("coop.hex does not match binary body")
        proceed = body(*PROCEED)
        if len(proceed) != 195 or hashlib.sha256(proceed).hexdigest() != PROCEED_SHA:
            fail("proceed body mismatch")
        if exhibits["proceed"][0] != proceed:
            fail("proceed.hex does not match binary body")
        if data[0x5CF3C32 - 0x1000] != 0xCC:
            fail("coop int3 padding missing after body")
        try:
            validate_tls_record(coop, records)
        except ValueError as error:
            fail(str(error))

        # .rela.dyn map: offset -> (type, addend), read exactly:
        # a duplicate offset is refused instead of overwritten.
        relamap = {}
        for i in range(RELA_SIZE // 24):
            off, info, add = struct.unpack_from(
                "<QQq", data, RELA_OFF + i * 24)
            if off in relamap:
                fail("duplicate .rela.dyn offset %#x" % off)
            relamap[off] = (info & 0xFFFFFFFF, add)

        def va_to_off(va):
            # A float va in range returned a float offset (and bool va
            # silently fell through to None); require an exact int va.
            if type(va) is not int:
                raise TypeError("va_to_off requires exact int va")
            if 0x1419300 <= va < 0x1419300 + 0x4FD7700:
                return 0x1418300 + (va - 0x1419300)
            if 0x430400 <= va < 0x430400 + 0x76E640:
                return va
            if 0x63F3C20 <= va < 0x63F3C20 + 0xEB628:
                return 0x63F1C20 + (va - 0x63F3C20)
            if 0x64DF458 <= va < 0x64DF458 + 0xED00:
                return 0x64DD458 + (va - 0x64DF458)
            if 0x64EE158 <= va < 0x64EE158 + 0x8C8:
                return 0x64EC158 + (va - 0x64EE158)
            return None

        def resolve_slot(va):
            off = va_to_off(va)
            if off is None or off + 8 > len(data):
                fail(f"slot 0x{va:x} unresolvable")
            v = struct.unpack_from("<Q", data, off)[0]
            if v:
                return v
            t = relamap.get(va)
            if t and t[0] == 8:
                return t[1]
            fail(f"slot 0x{va:x} unresolvable")

        for slot_va, want in GOT_EXPECTED.items():
            got = resolve_slot(slot_va)
            if got != want:
                fail(f"GOT 0x{slot_va:x} -> 0x{got:x} != 0x{want:x}")

        for slot_va, suffix, length, line, col in LOC_EXPECTED:
            fptr = resolve_slot(slot_va)
            off = va_to_off(slot_va + 8)
            if off is None or off + 16 > len(data):
                fail(f"Location 0x{slot_va:x} unresolvable")
            flen = struct.unpack_from("<Q", data, off)[0]
            packed = struct.unpack_from(
                "<Q", data, va_to_off(slot_va + 16))[0]
            if flen != length:
                fail(f"Location 0x{slot_va:x} length 0x{flen:x} != 0x{length:x}")
            if (packed & 0xFFFFFFFF) != line or (packed >> 32) != col:
                fail(f"Location 0x{slot_va:x} line/col mismatch")
            if fptr >= len(data):
                fail(f"Location 0x{slot_va:x} file mismatch")
            end = data.find(b"\0", fptr)
            if end < 0 or not data[fptr:end].decode(
                    errors="replace").endswith(suffix):
                fail(f"Location 0x{slot_va:x} file mismatch")

        # Census byte-scans over .text, exact site lists.
        text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
        tva = TEXT_VA

        def e8_sites(target):
            hits = []
            for m in re.finditer(b"\xe8", text):
                i = m.start()
                if i + 5 > len(text):
                    break
                r = struct.unpack_from("<i", text, i + 1)[0]
                if tva + i + 5 + r == target:
                    hits.append(tva + i)
            return hits

        def ff15_sites(got):
            hits = []
            for m in re.finditer(b"\xff\x15", text):
                i = m.start()
                if i + 6 > len(text):
                    break
                disp = struct.unpack_from("<i", text, i + 2)[0]
                if tva + i + 6 + disp == got:
                    hits.append(tva + i)
            return hits

        got_sites = ff15_sites(0x64E0520)
        if got_sites != GOT_SITES:
            fail(f"coop GOT call sites {[hex(x) for x in got_sites]} "
                 f"!= recorded 52 sites")
        proc_sites = e8_sites(0x5CFC310)
        if proc_sites != PROCEED_E8_SITES:
            fail(f"proceed E8 sites { [hex(x) for x in proc_sites] } != [0x5a34bbc, 0x5a35859]")
        if e8_sites(0x5CF3B90):
            fail("coop callee has unexpected direct E8 callers")
        if e8_sites(0x15D6E00):
            fail("state machine has unexpected direct E8 callers")
        if e8_sites(0x15D5B00):
            fail("caller2 has unexpected direct E8 callers")
        rela_refs = [o for o, (ty, a) in relamap.items() if a in
                     (0x5CF3B90, 0x15D6E00, 0x15D5B00)]
        if sorted(rela_refs) != RELA_REFS:
            fail(f"RELATIVE refs mismatch: {[hex(x) for x in sorted(rela_refs)]}")
        if _check_manifest(packet) != 12:
            fail("MANIFEST entries are not exact")
    except ValueError as exc:
        fail(str(exc))

    print("Verified node #115 lu.rs coop-context packet: "
          "coop 0x5cf3b90..0x5cf3c32 (162B), proceed 0x5cfc310..0x5cfc3d3 (195B)")
    print("GOT slots: 6; Location records: 3; coop GOT sites: 52; "
          "proceed E8 sites: 2")


if __name__ == "__main__":
    main()
