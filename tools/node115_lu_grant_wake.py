#!/usr/bin/env python3
"""Static verifier for the node #115 lu grant-wake packet.

Answers hyperliquid-source packet #192's next question (a): who writes
waiter node +0x10 = 1. The writer is FDE 0x5bb35f0..0x5bb3c94: its reset
loop stores [node+0x10] = bpl (the grant flag) for every collected waiter
node and then futex-wakes each node's +0x20 word.

This verifier reads bytes only. It never executes the node binary. It
checks the binary digest, the exact FDE bytes, opcode spot checks, ELF
relocation addends for the GOT slots the FDE uses, the panic Location
structs, the packet hex reference, the packet records, and the caller
census (0 direct E8 callers, 66 GOT-indirect sites via slot 0x64e1000,
counted by an every-position byte scan over .text that matches the
objdump-boundary census exactly).

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the hex
and objdump exhibits, records.json and the MANIFEST are parsed
exactly in-process instead of by loose slices and whitespace
splits (the old verifier opened the binary and packet by path
following symlinks, let verify() take a bytearray/subclass/
memoryview image, assumed the va - 0x1000 mapping without
checking it against the ELF, let parse_sections() take a
non-bytes image with unchecked header fields, duplicate
section names and duplicate relocation offsets overwriting
earlier entries, let va_to_off() take any mapping and the
first overlapping section, sliced a truncated .text silently
in the census, recomputed rip-relative targets from its own
constants without reading the displacement bytes, accepted
the hex exhibit in any case/spacing/wrapping bytes.fromhex
would take, read only the fde sub-record of records.json,
never read the objdump exhibit or the MANIFEST, and let
main() ignore extra arguments and die with a traceback).
The exhibit is the whole FDE (1700 bytes, 419 strict rows
plus 27 continuations = the recorded 446, body 402/tail 44,
18 calls, 59 jumps all inside, 1 ret, 5 nop sites): its
stored objdump rows tile the range exactly and their byte
columns match the 64-column lowercase hex exhibit.  .rela.dyn
is read in-process (60723 entries, duplicate offsets
refused; the five RELATIVE addends and three GLOB_DAT slots
are required exactly), the FDE range is required in
.eh_frame exactly, and the whole-.text census keeps the old
every-position scan semantics with the recorded counts
pinned exactly (0 E8, 66 GOT sites, 65 calls, 1 jmp).
TEXT_OFF(), _expect(), _rip_target(), parse_sections(),
va_to_off(), census(), verify() and main() keep their exact
merged shapes and verdicts (parse_sections() now requires
exact bytes; main() fails closed when the binary is absent
and recomputes the MANIFEST digests), and the eight-entry
MANIFEST (count updated 7 -> 8 for the appended identity
test) is checked exactly.  Importing this module mutates
nothing and reads nothing.

Usage: python3 tools/node115_lu_grant_wake.py [binary-path]
"""

import hashlib
import json
import os
import re
import stat
import struct
import sys
from pathlib import Path

SLUG = 'RE-001-node115-lu-grant-wake'
REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / SLUG
DEFAULT_BINARY = REPO / "artifacts" / "node" / "115" / "hl-node"

BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FDE_START = 0x5BB35F0
FDE_END = 0x5BB3C94
FDE_BYTES = 1700
BODY_SHA256 = "026fbc7f26d2434e257dc9cbe5f7aa75a7afe89dace5cc3c541961d144d28e75"
_BODY_SHA_EXACT = BODY_SHA256
RET_ADDR = 0x5BB3BC8
BODY_BYTES = 1497
TAIL_BYTES = 203

TEXT_VA, TEXT_FILE_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
EXPECTED_CENSUS = (0, 66, 65, 1)
GLOB_DAT_SLOTS = (0x64DF4A0, 0x64DF508, 0x64E06B8)
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "fde35f0.hex", "fde35f0.objdump.txt",
    "../../../tools/node115_lu_grant_wake.py",
    "../../../tests/test_node115_lu_grant_wake.py",
    "../../../tests/test_node115_lu_grant_wake_identity.py",
]

# (va, expected hex, message) -- opcode spot checks.
SPOT_CHECKS = [(96155141, '49be157c4a7fb979379e', 'golden ratio changed'),
 (96155265, 'f0480fb12c39', 'bucket claim cmpxchg changed'),
 (96155498, 'a808', 'accumulator bit-3 test changed'),
 (96155511, 'a804', 'accumulator bit-2 test changed'),
 (96155536, '4901c5', 'accumulator add changed'),
 (96155625, '4c8924d1', 'vector node store changed'),
 (96155901, '4008cd', 'grant or changed'),
 (96155906, '4020c5', 'grant and changed'),
 (96155925, '488908', 'slot word store changed'),
 (96155966, '400fb6fd', 'movzx edi,bpl changed'),
 (96156035, '49897910', 'grant store changed'),
 (96156099, '48897910', 'grant store changed'),
 (96156133, '48897910', 'grant store changed'),
 (96156168, '48897910', 'grant store changed'),
 (96156203, '48897910', 'grant store changed'),
 (96156254, 'f0480fc103', 'bucket release xadd changed'),
 (96156443, '48837bf802', 'wake flag-2 skip changed'),
 (96156453, 'bfca000000', 'futex number changed'),
 (96156458, 'ba81000000', 'futex op changed'),
 (96156463, 'b901000000', 'futex count changed'),
 (96155824, 'c1e60d', 'xorshift 13 changed'),
 (96155831, 'c1ef11', 'xorshift 17 changed'),
 (96155838, 'c1e105', 'xorshift 5 changed'),
 (96155846, '4869f183de1b43', 'xorshift magic changed'),
 (96155853, '48c1ee32', 'xorshift shift 50 changed'),
 (96155857, '69f640420f00', 'jitter mod 10^6 changed'),
 (96155867, '81f900ca9a3b', 'deadline 10^9 compare changed'),
 (96155884, '81c1003665c4', 'deadline carry changed')]

# (va, instr_end, disp, slot, message) -- rip-relative GOT loads.
RIP_CHECKS = [(96155160, 96155167, 9669417, 105824584, 'table slot changed'),
 (96155167, 96155174, 9669426, 105824600, 'table-create slot changed'),
 (96155179, 96155186, 9669406, 105824592, 'cleanup slot changed'),
 (96155186, 96155193, 9669415, 105824608, 'helper slot changed'),
 (96156423, 96156430, 9620394, 105776824, 'syscall slot changed'),
 (96156309, 96156315, 9615981, 105772296, 'memcpy slot changed'),
 (96156593, 96156599, 9615593, 105772192, 'free slot changed')]

# GOT slot -> RELATIVE addend.
WANT_ADDENDS = {105779200: 96155120,
 105824584: 105905960,
 105824592: 96167600,
 105824600: 96166912,
 105824608: 96167824}

# Location struct va -> (line, col).
WANT_LOCATIONS = {105632328: (963, 31),
 105632352: (352, 45),
 105632376: (352, 5),
 105632400: (363, 23),
 105632448: (1124, 13),
 105632888: (2243, 17)}

_SPOT_EXACT = [(96155141, '49be157c4a7fb979379e', 'golden ratio changed'),
 (96155265, 'f0480fb12c39', 'bucket claim cmpxchg changed'),
 (96155498, 'a808', 'accumulator bit-3 test changed'),
 (96155511, 'a804', 'accumulator bit-2 test changed'),
 (96155536, '4901c5', 'accumulator add changed'),
 (96155625, '4c8924d1', 'vector node store changed'),
 (96155901, '4008cd', 'grant or changed'),
 (96155906, '4020c5', 'grant and changed'),
 (96155925, '488908', 'slot word store changed'),
 (96155966, '400fb6fd', 'movzx edi,bpl changed'),
 (96156035, '49897910', 'grant store changed'),
 (96156099, '48897910', 'grant store changed'),
 (96156133, '48897910', 'grant store changed'),
 (96156168, '48897910', 'grant store changed'),
 (96156203, '48897910', 'grant store changed'),
 (96156254, 'f0480fc103', 'bucket release xadd changed'),
 (96156443, '48837bf802', 'wake flag-2 skip changed'),
 (96156453, 'bfca000000', 'futex number changed'),
 (96156458, 'ba81000000', 'futex op changed'),
 (96156463, 'b901000000', 'futex count changed'),
 (96155824, 'c1e60d', 'xorshift 13 changed'),
 (96155831, 'c1ef11', 'xorshift 17 changed'),
 (96155838, 'c1e105', 'xorshift 5 changed'),
 (96155846, '4869f183de1b43', 'xorshift magic changed'),
 (96155853, '48c1ee32', 'xorshift shift 50 changed'),
 (96155857, '69f640420f00', 'jitter mod 10^6 changed'),
 (96155867, '81f900ca9a3b', 'deadline 10^9 compare changed'),
 (96155884, '81c1003665c4', 'deadline carry changed')]
_RIP_EXACT = [(96155160, 96155167, 9669417, 105824584, 'table slot changed'),
 (96155167, 96155174, 9669426, 105824600, 'table-create slot changed'),
 (96155179, 96155186, 9669406, 105824592, 'cleanup slot changed'),
 (96155186, 96155193, 9669415, 105824608, 'helper slot changed'),
 (96156423, 96156430, 9620394, 105776824, 'syscall slot changed'),
 (96156309, 96156315, 9615981, 105772296, 'memcpy slot changed'),
 (96156593, 96156599, 9615593, 105772192, 'free slot changed')]
_ADDENDS_EXACT = {105779200: 96155120,
 105824584: 105905960,
 105824592: 96167600,
 105824600: 96166912,
 105824608: 96167824}
_LOCATIONS_EXACT = {105632328: (963, 31),
 105632352: (352, 45),
 105632376: (352, 5),
 105632400: (363, 23),
 105632448: (1124, 13),
 105632888: (2243, 17)}
CALL_SITES = (96155321,
 96155341,
 96155375,
 96155674,
 96155775,
 96156309,
 96156470,
 96156593,
 96156620,
 96156650,
 96156665,
 96156678,
 96156691,
 96156704,
 96156719,
 96156734,
 96156806,
 96156815)
JUMPS = ((96155207, 96155335),
 (96155218, 96156658),
 (96155227, 96156684),
 (96155246, 96156671),
 (96155271, 96155372),
 (96155280, 96155401),
 (96155310, 96155200),
 (96155330, 96155200),
 (96155361, 96155224),
 (96155367, 96156658),
 (96155399, 96155282),
 (96155420, 96155701),
 (96155447, 96155477),
 (96155471, 96155737),
 (96155496, 96155456),
 (96155500, 96155728),
 (96155513, 96155536),
 (96155521, 96155536),
 (96155532, 96155459),
 (96155539, 96156712),
 (96155552, 96155558),
 (96155619, 96155671),
 (96155645, 96156727),
 (96155663, 96155477),
 (96155669, 96155737),
 (96155699, 96155621),
 (96155723, 96155901),
 (96155768, 96155804),
 (96155791, 96155814),
 (96155796, 96155819),
 (96155802, 96155901),
 (96155812, 96155901),
 (96155817, 96155798),
 (96155873, 96155890),
 (96155878, 96156631),
 (96155932, 96155952),
 (96155945, 96155966),
 (96155947, 96156247),
 (96155960, 96156247),
 (96156015, 96156075),
 (96156073, 96156032),
 (96156079, 96156247),
 (96156241, 96156096),
 (96156275, 96156617),
 (96156406, 96156495),
 (96156448, 96156495),
 (96156493, 96156432),
 (96156536, 96156568),
 (96156541, 96156697),
 (96156566, 96156528),
 (96156577, 96156599),
 (96156626, 96156281),
 (96156656, 96156740),
 (96156710, 96156740),
 (96156725, 96156740),
 (96156742, 96156774),
 (96156753, 96156812),
 (96156772, 96156804),
 (96156789, 96156812))
RETS = (96156616,)
NOP_SITES = (0x5BB3639, 0x5BB3739, 0x5BB397C, 0x5BB39B8, 0x5BB3B64)

EXPECTED_RECORDS = {'binary': {'artifact': 'artifacts/node/115/hl-node',
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032},
 'bucket_claim': {'claim': 'lock cmpxchg entry,1 at 0x5bb3681',
                  'entry_stride': 64,
                  'hash': 'rdi * 0x9e3779b97f4a7c15 at 0x5bb3614, shr by '
                          '(64 - [table+0x18])',
                  'helper_on_race': '0x5bb6790 via GOT 0x64ec160 at '
                                    '0x5bb36ef',
                  'release_and_retry_on_table_change': 'lock xadd -1 at '
                                                       '0x5bb3699, cleanup '
                                                       'on (old&2)==0 AND '
                                                       'old>=4',
                  'shape': 'same as #188 lookup',
                  'table_create_on_null': '0x5bb6400 via GOT 0x64ec158 at '
                                          '0x5bb36cd'},
 'census': {'caller_fdes': ['0x1546aa0',
                            '0x154b3b0',
                            '0x154c700',
                            '0x15516f0',
                            '0x2a5c2e0',
                            '0x2a5c7e0',
                            '0x2a5cc50',
                            '0x2a5d0f0',
                            '0x2a5d6a0',
                            '0x4524c20',
                            '0x4524e40',
                            '0x4fac470',
                            '0x4fac710',
                            '0x4fb52e0',
                            '0x4fca1c0',
                            '0x4fca680',
                            '0x4fcac10',
                            '0x4fcb120',
                            '0x4fcb590',
                            '0x4fcbe60',
                            '0x4fcc3a0',
                            '0x4fcc810',
                            '0x4fccd50',
                            '0x5a628d0',
                            '0x5a82670',
                            '0x5ce7380'],
            'distinct_caller_fdes': 26,
            'e8_callers': 0,
            'got_calls': 65,
            'got_jmps': 1,
            'got_sites': 66,
            'got_slot': '0x64e1000',
            'sampled_caller_esi': {'0x15471e3': 0,
                                   '0x4fca510': 0,
                                   '0x5ce74e3': 0,
                                   'note': 'all three sampled sites pass '
                                           'esi=0; no esi=1 caller '
                                           'identified in the sample'}},
 'deadline': {'carry': 'on reaching 10^9, seconds +1 with signed-overflow '
                       'panic; nanoseconds -= 10^9',
              'clock': '0x5c842e0 at 0x5bb387f with edi=1',
              'fields': '[rbx+0x18] seconds, [rbx+0x20] nanoseconds, '
                        '[rbx+0x28] xorshift seed',
              'jitter': '(seed * 0x431bde83 >> 50) mod 10^6, magic '
                        '0x431bde83, shift 50, mod 10^6',
              'refresh_sets_cl': 'cl=1 at 0x5bb38fb, forcing bpl=1',
              'xorshift': '13/17/5 at 0x5bb38b0/0x5bb38b7/0x5bb38be'},
 'fde': {'body_bytes': 1497,
         'body_sha256': '026fbc7f26d2434e257dc9cbe5f7aa75a7afe89dace5cc3c541961d144d28e75',
         'bytes': 1700,
         'cie': '0x39672c',
         'end': '0x5bb3c94',
         'ret': '0x5bb3bc8',
         'start': '0x5bb35f0',
         'tail_bytes': 203},
 'got_slots': {'0x64df4a0': 'GLOB_DAT free',
               '0x64df508': 'GLOB_DAT memcpy',
               '0x64e06b8': 'GLOB_DAT syscall',
               '0x64e1000': '0x5bb35f0',
               '0x64ec148': '0x64fff28',
               '0x64ec150': '0x5bb66b0',
               '0x64ec158': '0x5bb6400',
               '0x64ec160': '0x5bb6790'},
 'grant': {'flag_formula': 'bpl = (esi_low_byte OR deadline_refreshed) AND '
                           'nodes_present',
           'flag_sites': {'and_bpl_al': '0x5bb3902',
                          'movzx_edi_bpl': '0x5bb393e',
                          'or_bpl_cl': '0x5bb38fd'},
           'reset_loop': {'entry_0x10': '&node+0x20 at 0x5bb399e and '
                                        'unrolled twins',
                          'entry_0x8': '1 at 0x5bb3996 and unrolled twins',
                          'node_0x20': '0 at 0x5bb398a and unrolled twins'},
           'stores': {'scalar': '0x5bb3983',
                      'shape': '[node+0x10] = rdi (= zero-extended bpl)',
                      'unrolled': ['0x5bb39c3',
                                   '0x5bb39e5',
                                   '0x5bb3a08',
                                   '0x5bb3a2b']}},
 'heap_free': {'condition': 'count >= 9',
               'site': 'GOT 0x64df4a0 at 0x5bb3bb1'},
 'instructions': {'body': 402,
                  'nop_sites': ['0x5bb3639',
                                '0x5bb3739',
                                '0x5bb397c',
                                '0x5bb39b8',
                                '0x5bb3b64'],
                  'nops': 5,
                  'tail': 44,
                  'total': 446},
 'inviting_prior_packet': {'packet': 192,
                           'pr': 2234,
                           'question': '(a) who writes node +0x10 = 1 (the '
                                       'waker completing this wait and '
                                       "#190's first phase)"},
 'panics': [{'cause': '64 - table shift underflow',
             'col': 45,
             'file': 'parking_lot.rs',
             'line': 352,
             'location': '0x64bd260',
             'site': '0x5bb3bf2'},
            {'cause': 'hash index out of bounds',
             'col': 23,
             'file': 'parking_lot.rs',
             'line': 363,
             'location': '0x64bd290',
             'site': '0x5bb3bff'},
            {'cause': 'shift overflow',
             'col': 5,
             'file': 'parking_lot.rs',
             'line': 352,
             'location': '0x64bd278',
             'site': '0x5bb3c0c'},
            {'cause': '+0x18 accumulator sum add overflow',
             'col': 31,
             'file': 'raw_rwlock.rs',
             'line': 963,
             'location': '0x64bd248',
             'site': '0x5bb3c28'},
            {'cause': 'vector count increment capacity overflow',
             'col': 13,
             'file': 'smallvec lib.rs',
             'line': 1124,
             'location': '0x64bd2c0',
             'site': '0x5bb3c37'},
            {'cause': 'second wake loop empty-remaining index',
             'col': 17,
             'file': 'smallvec lib.rs',
             'line': 2243,
             'location': '0x64bd478',
             'site': '0x5bb3c19'},
            {'cause': 'deadline seconds +1 signed overflow',
             'message': 'overflow when adding duration to instant',
             'message_len': 40,
             'message_va': '0x94a2c1',
             'site': '0x5bb3bd7'}],
 'release': {'cleanup': '0x5bb66b0 via GOT 0x64ec150, landing pad '
                        '0x5bb3bc9',
             'cleanup_condition': '(old&2)==0 AND old>=4',
             'site': '0x5bb3a5e lock xadd [rbx],-1'},
 'return_value': {'heap_path': "rax = free's return value; caller "
                               'consumption not established',
                  'inline_path': 'rax = collected count at 0x5bb3b98'},
 'signature': {'arg0': 'rdi = slot pointer (hashed, and its word is '
                       'rewritten)',
               'arg1': 'esi = grant flag (low byte only; stored at '
                       '[rsp+0x14], used as bpl)'},
 'slot_word_write': {'accumulator': "sum of collected nodes' +0x18 values",
                     'shape': '[slot] = (accumulator if bpl else 0) | '
                              'walk_flag_low_byte',
                     'site': '0x5bb3915',
                     'walk_flag': '[rsp], 0 on mainline; low byte 1 in the '
                                  'skip branch; link-pointer low byte in '
                                  'the abort branch'},
 'upstream': {'head': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
              'note': 'node-115-only main; fork main HEAD '
                      '1f8c67c63ca4794c9689235471c60297f8a5c985 is an '
                      'ancestor'},
 'wake': {'loop': '24-byte stride from r13 base, rbx = r13+0x10',
          'skip': '[entry+0x8] == 2 at 0x5bb3b1b (no path sets flag 2; all '
                  'woken on mainline)',
          'staging_memcpy': '0xb0 bytes, GOT 0x64df508 at 0x5bb3a95, src '
                            '[rsp+0x28], dst [rsp+0xf0]',
          'syscall': 'r15 from GOT 0x64e06b8 at 0x5bb3b07; nr mov edi,202 '
                     'at 0x5bb3b25; op mov edx,0x81 at 0x5bb3b2a; count '
                     'mov ecx,1 at 0x5bb3b2f; call r15 at 0x5bb3b36',
          'word': 'rsi = [rbx] = entry+0x10 = &node+0x20'},
 'walk': {'abort_branch': 'accumulator bit 3 set at a matching node -> '
                          'walk stops at 0x5bb3850',
          'base': '[rsp+0x18] inline, [[rsp+0x18]] heap after grow',
          'count_slots': 'effective count is [rsp+0xd8] unless that value '
                         'is > 9, then [rsp+0x20] (cmovae at '
                         '0x5bb3866-0x5bb386d and 0x5bb3918-0x5bb3923); '
                         'the spill-time field migration is not fully '
                         'resolved and is not claimed',
          'dead_for_known_shapes': 'bit-2 branch never fires for +0x18 in '
                                   '{0, 8, 0x10}; bit-3 abort fires only '
                                   'after an 8-valued node is collected',
          'entry_stride': 24,
          'grow': '0x5bb5450 at 0x5bb381a',
          'inline_capacity': 8,
          'skip_branch': 'accumulator bit 2 set and (node+0x18 & 0xc) != 0 '
                         '-> node skipped, walk flag low byte set to 1 at '
                         '0x5bb3786-0x5bb3788',
          'unlink': '[prev_link] = next at 0x5bb3799, tail fixup '
                    '[rbx+0x10] = prev at 0x5bb37a2'}}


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
        # an FDE byte count, 1700.0 is not an FDE byte total).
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
    if struct.unpack_from("<Q", data, 0x28)[0] % 8:
        raise ValueError("ELF section header table is not exact")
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
    return _packet_dir(PACKET)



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
    siblings.  The old verifier never read the MANIFEST."""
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
    targets over stored objdump output, so a line with a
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













def _validate_tables():
    _path(str(REPO), "repo path"); _path(str(PACKET), "packet path")
    _path(str(DEFAULT_BINARY), "binary path")
    if SLUG != 'RE-001-node115-lu-grant-wake':
        raise ValueError("SLUG table is not exact")
    if type(BINARY_SIZE) is not int or BINARY_SIZE != 105896032:
        raise ValueError("binary size table is not exact")
    # The two digests stay module globals the merged tests patch
    # to a corrupted image's digests, so only their exact
    # spelling is pinned here, never their value.
    for digest, what in ((BINARY_SHA256, "binary digest"),
                         (BODY_SHA256, "FDE digest")):
        if type(digest) is not str or not _DIGEST_RE.match(digest):
            raise ValueError("%s is not exact" % what)
    if (FDE_START, FDE_END, FDE_BYTES, RET_ADDR, BODY_BYTES,
            TAIL_BYTES) != (0x5BB35F0, 0x5BB3C94, 1700, 0x5BB3BC8,
                            1497, 203):
        raise ValueError("FDE table is not exact")
    _range_pair(FDE_START, FDE_END, "FDE range")
    if FDE_END - FDE_START != FDE_BYTES \
            or RET_ADDR + 1 - FDE_START != BODY_BYTES \
            or FDE_END - (RET_ADDR + 1) != TAIL_BYTES:
        raise ValueError("FDE split table is not exact")
    if SPOT_CHECKS != _SPOT_EXACT or len(SPOT_CHECKS) != 28:
        raise ValueError("SPOT_CHECKS table is not exact")
    if len({va for va, _hex, _msg in SPOT_CHECKS}) != 28:
        raise ValueError("SPOT_CHECKS sites are not exact")
    for va, hexstr, msg in SPOT_CHECKS:
        _va(va, "spot-check site"); _label(msg, "spot-check message")
        if not re.fullmatch(r"([0-9a-f]{2})+", hexstr):
            raise ValueError("SPOT_CHECKS spelling is not exact")
        if not FDE_START <= va < va + len(hexstr) // 2 <= FDE_END:
            raise ValueError("spot-check site is outside the FDE")
    if RIP_CHECKS != _RIP_EXACT or len(RIP_CHECKS) != 7:
        raise ValueError("RIP_CHECKS table is not exact")
    for va, end, disp, want, msg in RIP_CHECKS:
        _va(va, "rip site"); _va(end, "rip end"); _va(want, "rip slot")
        _label(msg, "rip message")
        _int(disp, "rip displacement", -(1 << 31), (1 << 31) - 1)
        if not FDE_START <= va < end <= FDE_END or end + disp != want:
            raise ValueError("RIP_CHECKS table is not exact")
    if WANT_ADDENDS != _ADDENDS_EXACT or len(WANT_ADDENDS) != 5:
        raise ValueError("WANT_ADDENDS table is not exact")
    if GLOB_DAT_SLOTS != (0x64DF4A0, 0x64DF508, 0x64E06B8):
        raise ValueError("GLOB_DAT table is not exact")
    if set(GLOB_DAT_SLOTS) & set(WANT_ADDENDS):
        raise ValueError("GOT slot tables overlap")
    if WANT_LOCATIONS != _LOCATIONS_EXACT \
            or len(WANT_LOCATIONS) != 6:
        raise ValueError("WANT_LOCATIONS table is not exact")
    if type(CALL_SITES) is not tuple or len(CALL_SITES) != 18 \
            or list(CALL_SITES) != sorted(set(CALL_SITES)):
        raise ValueError("call table is not exact")
    if type(JUMPS) is not tuple or len(JUMPS) != 59:
        raise ValueError("jump table is not exact")
    for site, target in JUMPS:
        _va(site, "jump site"); _va(target, "jump target")
        if not FDE_START <= site < FDE_END \
                or not FDE_START <= target < FDE_END:
            raise ValueError("jump table is not exact")
    if [site for site, _t in JUMPS] != sorted(
            {site for site, _t in JUMPS}):
        raise ValueError("jump table is not exact")
    for site in CALL_SITES:
        _va(site, "call site")
        if not FDE_START <= site < FDE_END:
            raise ValueError("call site is outside the FDE")
    if RETS != (RET_ADDR,):
        raise ValueError("ret table is not exact")
    if NOP_SITES != (0x5BB3639, 0x5BB3739, 0x5BB397C, 0x5BB39B8,
                     0x5BB3B64):
        raise ValueError("nop table is not exact")
    if EXPECTED_CENSUS != (0, 66, 65, 1):
        raise ValueError("census table is not exact")
    if (TEXT_VA, TEXT_FILE_OFF, TEXT_LEN) != (0x1419300, 0x1418300,
                                         0x4FD7700):
        raise ValueError(".text slice table is not exact")
    if TEXT_VA - TEXT_FILE_OFF != 0x1000:
        raise ValueError(".text slice mapping is not exact")
    if (RELA_OFF, RELA_SIZE, EXPECT_RELA) != (0x6BE8, 0x163CC8,
                                              60723):
        raise ValueError("rela census table is not exact")
    if RELA_SIZE != EXPECT_RELA * 24:
        raise ValueError("rela census size is not exact")
    if (type(MANIFEST_NAMES) is not list or len(MANIFEST_NAMES) != 8
            or len(set(MANIFEST_NAMES)) != 8 or any(
                type(name) is not str or not name
                for name in MANIFEST_NAMES)):
        raise ValueError("MANIFEST_NAMES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered census count, caller FDE, panic fact or
    total is refused instead of the old verifier reading only
    the fde sub-record.  An fde mismatch keeps the merged
    'Exact FDE changed' verdict."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    if rec != EXPECTED_RECORDS:
        if rec.get("fde") != EXPECTED_RECORDS["fde"]:
            raise ValueError(
                "Exact FDE changed: records.json fde is not exact")
        for key in EXPECTED_RECORDS:
            if rec.get(key) != EXPECTED_RECORDS[key]:
                raise ValueError("records.json %s is not exact" % key)
        raise ValueError("records.json is not exact")
    _require(rec["binary"]["size"] == BINARY_SIZE
             and rec["binary"]["artifact"]
             == "artifacts/node/115/hl-node",
             "records binary identity is not exact")
    fde = rec["fde"]
    _require(fde["start"] == hex(FDE_START)
             and fde["end"] == hex(FDE_END)
             and fde["bytes"] == FDE_BYTES
             and fde["ret"] == hex(RET_ADDR)
             and fde["body_bytes"] == BODY_BYTES
             and fde["tail_bytes"] == TAIL_BYTES,
             "Exact FDE changed: records.json disagrees with binary")
    census_rec = rec["census"]
    _require((census_rec["e8_callers"], census_rec["got_sites"],
              census_rec["got_calls"], census_rec["got_jmps"])
             == EXPECTED_CENSUS
             and census_rec["got_slot"] == "0x64e1000"
             and census_rec["distinct_caller_fdes"] == 26
             and len(census_rec["caller_fdes"]) == 26
             and len(set(census_rec["caller_fdes"])) == 26,
             "records census is not exact")
    insn = rec["instructions"]
    _require((insn["body"], insn["tail"], insn["total"],
              insn["nops"]) == (402, 44, 446, 5)
             and [int(s, 16) for s in insn["nop_sites"]]
             == list(NOP_SITES),
             "records instructions are not exact")
    _require(rec["got_slots"] == {
        "0x64df4a0": "GLOB_DAT free",
        "0x64df508": "GLOB_DAT memcpy",
        "0x64e06b8": "GLOB_DAT syscall",
        "0x64e1000": hex(FDE_START),
        "0x64ec148": "0x64fff28", "0x64ec150": "0x5bb66b0",
        "0x64ec158": "0x5bb6400", "0x64ec160": "0x5bb6790"},
        "records GOT slots are not exact")
    locations = {int(p["location"], 16): (p["line"], p["col"])
                 for p in rec["panics"] if "location" in p}
    _require(locations == WANT_LOCATIONS
             and len(rec["panics"]) == 7,
             "records panics are not exact")
    return rec


def _hex_exhibit(raw):
    """Exact hex exhibit, as recorded: lowercase unspaced hex
    wrapped at 64 characters per line (53 full lines plus an
    8-character last line), one trailing newline, 1700 bytes.
    The old reader ran bytes.fromhex over the whitespace-joined
    text, so upper case, embedded spaces and any re-wrapping
    aliased the recorded spelling."""
    raw = _data(raw, "fde35f0.hex")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("fde35f0.hex is not exact ASCII hex") from exc
    if not re.fullmatch(r"([0-9a-f]{64}\n)*[0-9a-f]{8}\n", text):
        raise ValueError(
            "fde35f0.hex is not 64-column lowercase unspaced hex")
    claimed = bytes.fromhex(text.replace("\n", ""))
    if len(claimed) != FDE_BYTES:
        raise ValueError("fde35f0.hex length is not exact")
    return claimed


def _objdump_lines(packet):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing
    reader.  The old verifier never read the exhibit at all."""
    packet = _packet_dir(packet)
    what = "fde35f0.objdump.txt"
    text = _decode_text(_read_file(packet / what, what), what)
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("%s ending is not exact" % what)
    return text[:-1].split("\n")


def _check_packet(packet):
    """Packet exhibit/records identity, without the binary:
    (records, claimed FDE bytes, objdump lines) after exact
    validation.  MANIFEST entry names/order are checked here;
    digest recomputation is check_manifest()'s, so a copied
    packet directory (the merged tamper test) still verifies
    its exhibits exactly."""
    _validate_tables()
    packet = _packet_dir(packet)
    claimed = _hex_exhibit(
        _read_file(packet / "fde35f0.hex", "fde35f0.hex"))
    if hashlib.sha256(claimed).hexdigest() != _BODY_SHA_EXACT:
        raise ValueError("Body reference changed")
    lines = _objdump_lines(packet)
    rows = _exhibit_tuples(lines, FDE_START, FDE_END, claimed)
    _require(len(rows) == 419,
             "fde35f0.objdump.txt strict count is not exact")
    cont_addrs = [int(m.group(1), 16) for m in
                  (_CONT_RE.match(line) for line in lines) if m]
    _require(len(cont_addrs) == 27,
             "fde35f0.objdump.txt continuation count is not exact")
    body_rows = [r for r in rows if int(r[0], 16) < RET_ADDR + 1]
    body_cont = [a for a in cont_addrs if a < RET_ADDR + 1]
    _require(len(body_rows) + len(body_cont) == 402
             and len(rows) - len(body_rows)
             + len(cont_addrs) - len(body_cont) == 44,
             "fde35f0.objdump.txt body/tail counts are not exact")
    calls, jumps, rets = _parse_body(lines, claimed,
                                     FDE_START, FDE_END)
    _require(calls == list(CALL_SITES),
             "fde35f0.objdump.txt call sites are not exact")
    _require(jumps == list(JUMPS),
             "fde35f0.objdump.txt jump sites are not exact")
    _require(rets == list(RETS),
             "fde35f0.objdump.txt ret sites are not exact")
    nop_sites = [int(addr, 16) for addr, _b, mn, op in rows
                 if mn in ("nopl", "nopw") or "nopw" in op]
    _require(nop_sites == list(NOP_SITES),
             "fde35f0.objdump.txt nop sites are not exact")
    comment_targets = 0
    for addr_text, byte_text, _mn, operands in rows:
        match = re.search(r"# ([0-9a-f]+) <", operands)
        if match:
            comment_targets += 1
            shown = bytes.fromhex(byte_text.replace(" ", ""))
            _require(len(shown) >= 4
                     and int(addr_text, 16) + len(shown)
                     + struct.unpack("<i", shown[-4:])[0]
                     == int(match.group(1), 16),
                     "fde35f0.objdump.txt comment target is not "
                     "exact at %s" % addr_text)
    _require(comment_targets == 26,
             "fde35f0.objdump.txt comment targets are not exact")
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    entries = _manifest_entries(_decode_text(
        _read_file(packet / "MANIFEST.sha256", "MANIFEST.sha256"),
        "MANIFEST.sha256"))
    if [name for _digest, name in entries] != MANIFEST_NAMES:
        raise ValueError("MANIFEST.sha256 entries are not exact")
    return records, claimed, lines


def TEXT_OFF(va):
    """File offset of a .text VA: exact int at or above the
    recorded 0x1000 delta.  The old lambda let a bool/float VA
    or a VA below the delta slice the image tail-relatively."""
    if type(va) is not int:
        raise TypeError("TEXT_OFF requires exact int va")
    if va < 0x1000:
        raise ValueError("TEXT_OFF requires va >= 0x1000")
    return va - 0x1000


def _expect(data, va, want, message):
    # An empty want passed vacuously at any va, a str want crashed on
    # .hex() masking the mismatch, and bool va aliased 0x1.
    if type(va) is not int or type(want) is not bytes or not want \
            or type(message) is not str:
        raise TypeError(
            "_expect requires exact int va, non-empty bytes want "
            "and str message")
    if type(data) is not bytes:
        raise TypeError("_expect requires exact bytes data")
    off = TEXT_OFF(va)
    if off > len(data) or len(want) > len(data) - off:
        raise ValueError("%s: %#x escapes the image" % (message, va))
    got = data[off:off + len(want)]
    if got != want:
        raise ValueError("%s: %#x has %s, want %s"
                         % (message, va, got.hex(), want.hex()))


def _rip_target(va, instr_end, disp):
    """Rip-relative target, exact: the old helper ignored va and
    let bool/float operands alias a recorded slot."""
    if type(va) is not int or type(instr_end) is not int \
            or type(disp) is not int:
        raise TypeError(
            "_rip_target requires exact int va, instr_end and disp")
    _va(va, "rip site"); _va(instr_end, "rip end")
    _int(disp, "rip displacement", -(1 << 31), (1 << 31) - 1)
    if instr_end <= va:
        raise ValueError("rip instruction range is not exact")
    target = instr_end + disp
    _va(target, "rip target")
    return target


def parse_sections(data):
    """Return (sections, rela) where sections maps name ->
    (addr, offset, size, type) and rela maps r_offset -> addend
    for R_X86_64_RELATIVE entries.

    Exact bytes only (a bytearray/subclass/memoryview image
    aliased the checked ELF identity, and a memoryview died
    with a bare AttributeError); the section table, name table
    and every SHT_RELA span are validated whole, duplicate
    section names and duplicate relocation offsets are refused
    instead of overwriting earlier entries, and a truncated or
    mis-strided relocation section raises instead of being
    read in unchecked 24-byte strides."""
    if type(data) is not bytes:
        raise ValueError("parse_sections requires exact bytes data")
    sections = _elf_sections(data)
    by_name = {name: (addr, offset, size, typ)
               for name, (typ, addr, offset, size, _entsize)
               in sections.items()}
    rela = {}
    seen_offsets = set()
    for name, (typ, _addr, offset, size, entsize) \
            in sections.items():
        if typ != 4:  # SHT_RELA
            continue
        if size % 24 or (entsize != 24 and size):
            raise ValueError(
                "relocation section %r entry identity is not exact"
                % name)
        for j in range(0, size, 24):
            r_offset, r_info, r_addend = struct.unpack_from(
                "<QQq", data, offset + j)
            if r_offset in seen_offsets:
                raise ValueError(
                    "duplicate relocation offset: %#x" % r_offset)
            seen_offsets.add(r_offset)
            if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                rela[r_offset] = r_addend
    return by_name, rela


def va_to_off(by_name, va):
    """File offset of va through the section table, exact: the
    old helper took any mapping, a bool VA, and the first of
    however many overlapping sections happened to match."""
    if type(by_name) is not dict:
        raise ValueError("va_to_off requires an exact section table")
    _va(va, "virtual address")
    hits = []
    for name, entry in by_name.items():
        _text(name, "section name")
        if type(entry) is not tuple or len(entry) != 4:
            raise ValueError("section table entry is not exact: %r"
                             % (name,))
        addr, offset, size, _stype = entry
        for value, what in ((addr, "addr"), (offset, "offset"),
                            (size, "size"), (_stype, "type")):
            _int(value, "section %s" % what, 0, _U64)
        if addr + size > _U64 + 1:
            raise ValueError("section %r span wraps past u64" % name)
        if addr <= va < addr + size:
            hits.append(offset + (va - addr))
    if not hits or len(set(hits)) != 1:
        raise ValueError("VA %#x not in any section" % va)
    return hits[0]


def census(data, by_name):
    """Every-position scan over .text: 0 direct E8 callers of the
    FDE and 66 GOT-indirect (call/jmp [rip+disp]) sites
    resolving to 0x64e1000.

    The scan semantics are the merged ones exactly (every
    position, range(len(text) - 6)); the image and section
    table are validated first, so a bytearray/subclass image,
    a malformed .text entry or a truncated .text slice is
    refused instead of being scanned silently short."""
    if type(data) is not bytes:
        raise ValueError("census requires exact bytes data")
    if type(by_name) is not dict or ".text" not in by_name:
        raise ValueError("census requires a section table with .text")
    entry = by_name[".text"]
    if type(entry) is not tuple or len(entry) != 4:
        raise ValueError(".text section entry is not exact")
    t_addr, t_off, t_size, _t = entry
    for value, what in ((t_addr, "addr"), (t_off, "offset"),
                        (t_size, "size"), (_t, "type")):
        _int(value, ".text %s" % what, 0, _U64)
    _range_pair(t_addr, t_addr + t_size, ".text range")
    if t_off > len(data) or t_size > len(data) - t_off:
        raise ValueError(".text slice is truncated")
    text = data[t_off:t_off + t_size]
    base = t_addr
    slot = 0x64E1000
    target = FDE_START
    e8 = 0
    got = 0
    got_calls = 0
    got_jmps = 0
    for i in range(len(text) - 6):
        b0 = text[i]
        b1 = text[i + 1]
        if b0 == 0xE8:
            (rel,) = struct.unpack_from("<i", text, i + 1)
            if base + i + 5 + rel == target:
                e8 += 1
        elif b0 == 0xFF and b1 in (0x15, 0x25):
            (disp,) = struct.unpack_from("<i", text, i + 2)
            if base + i + 6 + disp == slot:
                got += 1
                if b1 == 0x15:
                    got_calls += 1
                else:
                    got_jmps += 1
    return e8, got, got_calls, got_jmps


def check_manifest(packet_dir=None):
    """MANIFEST digest identity: the eight recorded entries in
    order, digests recomputed through the symlink-refusing
    reader.  The old verifier never read the MANIFEST at all.
    Returns the entry count."""
    packet = _packet() if packet_dir is None \
        else _packet_dir(packet_dir)
    return _check_manifest(packet)


def verify(data=None):
    """Verify one exact image (or DEFAULT_BINARY read through
    the symlink-refusing reader) and return the merged record
    shape.  Every entry point reads through the one validated
    identity reader: sections, .eh_frame, .rela.dyn, the hex
    and objdump exhibits, records.json and the MANIFEST entry
    identity are parsed exactly in-process."""
    _validate_tables()
    if data is None:
        data = _read_file(DEFAULT_BINARY, "binary")
    if type(data) is not bytes:
        raise ValueError("verify requires exact bytes data")
    digest = hashlib.sha256(data).hexdigest()
    if digest != BINARY_SHA256:
        raise ValueError("digest mismatch: %s" % digest)
    if len(data) != BINARY_SIZE:
        raise ValueError("size mismatch: %d, want %d"
                         % (len(data), BINARY_SIZE))

    fde_off = TEXT_OFF(FDE_START)
    fde = data[fde_off:fde_off + FDE_BYTES]
    if len(fde) != FDE_BYTES or FDE_END - FDE_START != FDE_BYTES:
        raise ValueError("Exact FDE changed: range is not 1700 bytes")
    if hashlib.sha256(fde).hexdigest() != BODY_SHA256:
        raise ValueError("Exact FDE changed: body digest mismatch")
    if data[TEXT_OFF(RET_ADDR)] != 0xC3:
        raise ValueError("ret opcode changed: %#x" % RET_ADDR)
    if RET_ADDR + 1 - FDE_START != BODY_BYTES \
            or FDE_END - (RET_ADDR + 1) != TAIL_BYTES:
        raise ValueError("body/tail split changed")

    # opcode spot checks (checked before the slow census so
    # corruption fails fast)
    for va, hexstr, message in SPOT_CHECKS:
        _expect(data, va, bytes.fromhex(hexstr), message)

    # rip-relative GOT resolutions inside the FDE, displacement
    # read from the image itself: the old check only recomputed
    # end + disp from its own constants and never looked at the
    # instruction bytes.
    for va, end, disp, want, message in RIP_CHECKS:
        shown = struct.unpack_from(
            "<i", data, TEXT_OFF(end - 4))[0]
        if shown != disp or _rip_target(va, end, disp) != want:
            raise ValueError("%s" % message)

    # ELF identity the mappings rely on
    sections = _sections(data)
    if sections[".text"][1:4] != (TEXT_VA, TEXT_FILE_OFF, TEXT_LEN):
        raise ValueError(".text slice is not exact")
    if sections[".rela.dyn"][2:4] != (RELA_OFF, RELA_SIZE):
        raise ValueError(".rela.dyn slice is not exact")
    _eh_typ, eh_addr, eh_off, eh_size, _eh_ent = sections[".eh_frame"]
    fde_set = set(_parse_eh_frame(
        data[eh_off:eh_off + eh_size], eh_addr))
    if (FDE_START, FDE_END) not in fde_set:
        raise ValueError("FDE range missing for grant_wake: %s..%s"
                         % (hex(FDE_START), hex(FDE_END)))

    # relocation addends for the family GOT slots
    by_name, rela = parse_sections(data)
    entries = _rela_entries(data)
    if len(entries) != EXPECT_RELA:
        raise ValueError("rela census is not exact: %d" % len(entries))
    entry_by_offset = {r_offset: (r_info & 0xFFFFFFFF, r_addend)
                       for r_offset, r_info, r_addend in entries}
    for slot, want in WANT_ADDENDS.items():
        if rela.get(slot) != want:
            raise ValueError("relocation changed: slot %#x" % slot)
    for slot in GLOB_DAT_SLOTS:
        if entry_by_offset.get(slot, (None, None))[0] != 6:
            raise ValueError(
                "relocation changed: slot %#x is not GLOB_DAT" % slot)

    # panic Location structs (file, line, col) in .data.rel.ro
    def location(va):
        off = va_to_off(by_name, va)
        if off > len(data) or 24 > len(data) - off:
            raise ValueError("panic location escapes the image: %#x"
                             % va)
        ptr, length, line, col = struct.unpack_from(
            "<QQII", data, off)
        if ptr == 0 or length == 0:
            raise ValueError("panic location is not exact: %#x" % va)
        return (line, col)

    for va, want in WANT_LOCATIONS.items():
        if location(va) != want:
            raise ValueError("panic location changed: %#x" % va)
    msg_off = va_to_off(by_name, 0x94A2C1)
    if data[msg_off:msg_off + 40] \
            != b"overflow when adding duration to instant":
        raise ValueError("deadline overflow message changed")

    # packet references, exact
    _records, claimed, _lines = _check_packet(PACKET)
    if claimed != fde:
        raise ValueError("Body reference changed")

    # caller census (slow pass, last)
    e8, got, got_calls, got_jmps = census(data, by_name)
    if (e8, got, got_calls, got_jmps) != EXPECTED_CENSUS:
        raise ValueError(
            "GOT census changed: e8=%d got=%d calls=%d jmps=%d"
            % (e8, got, got_calls, got_jmps))

    return {
        "fde": {"start": hex(FDE_START), "end": hex(FDE_END),
                "bytes": FDE_BYTES, "body_sha256": BODY_SHA256,
                "ret": hex(RET_ADDR), "body_bytes": BODY_BYTES,
                "tail_bytes": TAIL_BYTES},
        "census": {"e8_callers": e8, "got_sites": got,
                   "got_calls": got_calls, "got_jmps": got_jmps,
                   "got_slot": "0x64e1000"},
    }


def main(argv):
    """Merged shape: optional binary path, JSON record on
    stdout, 0 on success.  Extra arguments, a symlinked or
    absent binary and any identity refusal fail closed with a
    FAIL line and 1 instead of a traceback; the MANIFEST
    digests are recomputed before success is reported."""
    if type(argv) is not list and type(argv) is not tuple:
        print("FAIL: identity reader: argv is not exact")
        return 1
    if len(argv) > 1 or any(type(arg) is not str for arg in argv):
        print("FAIL: identity reader: usage: "
              "node115_lu_grant_wake.py [binary-path]")
        return 1
    try:
        if argv:
            record = verify(_read_file(argv[0], "binary"))
        else:
            record = verify()
        check_manifest()
    except ValueError as exc:
        print("FAIL: identity reader: %s" % exc)
        return 1
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
