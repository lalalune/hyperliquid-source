#!/usr/bin/env python3
"""Static verifier for the node #115 lu grant-wake callers packet.

Answers hyperliquid-source packet #193's (PR #2258) next question: which
caller path grants explicitly (esi = 1), and what unlock or timeout
operation does it belong to. The answer is that no static caller grants
explicitly: all 66 grant-wake GOT sites pass esi = 0, and the 58
mov esi,0x1 sites inside the same 26 caller FDEs all feed other callees.

The worked example is FDE 0x4fb52e0..0x4fb5435: a gate-release operation
(acquire slot 0 -> 8, indexed payload, release 8 -> 0, grant-wake fallback
with esi = 0 on release failure, on both the normal and unwind paths).

This verifier reads bytes only. It never executes the node binary. It
checks the binary digest, the exact FDE bytes, opcode spot checks, ELF
relocation addends for the GOT slots the census uses, the panic Location,
the packet hex reference, the packet records, the 66-site esi census
(every site's xor bytes and rdi-writer bytes, with the site set re-derived
by an every-position byte scan over .text), and the 58-site mov esi,1
census (byte scan inside the 26 caller FDE ranges, each site's next
indirect call resolving to a non-grant GOT slot).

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
in the census, never read the 66 sites' own instruction bytes
or the mov esi,1 bytes, accepted the hex exhibit in any
case/spacing/wrapping bytes.fromhex would take, read only the
fields of records.json it happened to touch, never read the
objdump exhibit or the MANIFEST, and let main() ignore extra
arguments and die with a traceback).
The exhibit is the whole FDE (341 bytes, 91 strict rows,
body 59/tail 32, 7 calls, 10 direct jumps all inside, 1 ret,
0 nop sites): its stored objdump rows tile the range exactly
and their byte columns match the 32-column lowercase hex
exhibit.  .rela.dyn is read in-process (60723 entries,
duplicate offsets refused; the six RELATIVE addends and the
panic Location's file-string addend are required exactly),
the FDE range and all 26 caller FDE ranges are required in
.eh_frame exactly, and the whole-.text census keeps the old
every-position scan semantics with the recorded counts
pinned exactly (0 E8, 66 GOT sites, 65 calls, 1 jmp).
TEXT_OFF(), _expect(), parse_sections(), va_to_off(),
census(), verify() and main() keep their exact merged shapes
and verdicts (parse_sections() now requires exact bytes;
main() fails closed when the binary is absent and recomputes
the MANIFEST digests), and the eight-entry MANIFEST (count
updated 7 -> 8 for the appended identity test) is checked
exactly.  Importing this module mutates nothing and reads
nothing.

Usage: python3 tools/node115_lu_grant_callers.py [binary-path]
"""

import hashlib
import json
import os
import re
import stat
import struct
import sys
from pathlib import Path

SLUG = 'RE-001-node115-lu-grant-callers'
REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / SLUG
DEFAULT_BINARY = REPO / "artifacts" / "node" / "115" / "hl-node"

BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FDE_START = 0x4FB52E0
FDE_END = 0x4FB5435
FDE_BYTES = 341
BODY_SHA256 = "11531754ab1dd77cf9c351f947de43c62bf03221a5a328cb5ab8b23349e96705"
_BODY_SHA_EXACT = BODY_SHA256
RET_ADDR = 0x4FB53BA
BODY_BYTES = 219
TAIL_BYTES = 122

GRANT_FDE = 0x5BB35F0
GRANT_SLOT = 0x64E1000

TEXT_VA, TEXT_FILE_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF = 0x6BE8
RELA_SIZE = 0x163CC8
EXPECT_RELA = 60723
EXPECTED_CENSUS = (0, 66, 65, 1)
MANIFEST_NAMES = [
    "README.md", "EVIDENCE.md", "records.json",
    "fde52e0.hex", "fde52e0.objdump.txt",
    "../../../tools/node115_lu_grant_callers.py",
    "../../../tests/test_node115_lu_grant_callers.py",
    "../../../tests/test_node115_lu_grant_callers_identity.py",
]

# (va, expected hex, message) -- opcode spot checks.
SPOT_CHECKS = [(83579639, 'f0480fb14e10', 'gate acquire cmpxchg changed'),
 (83579818, 'f0480fb10b', 'gate release cmpxchg changed'),
 (83579923, 'f0480fb10b', 'unwind release cmpxchg changed'),
 (83579849, 'ff1521bc5201', 'timed-wait call changed'),
 (83579880, 'ff2512bc5201', 'grant jmp changed'),
 (83579943, 'ff15d3bb5201', 'grant call changed'),
 (83579869, '31f6', 'jmp-site xor changed'),
 (83579941, '31f6', 'unwind grant xor changed'),
 (83579663, 'e80c7ce1ff', 'flag helper call changed'),
 (83579806, 'e8fd32dfff', 'completion helper call changed'),
 (83579911, '0f0b', 'unwind ud2 changed')]

# GOT slot -> RELATIVE addend.
WANT_ADDENDS = {105773552: 97025360,
 105779184: 96150592,
 105779192: 22377056,
 105779200: 96155120,
 105779312: 22389808,
 105779328: 22388352}

_SPOT_EXACT = [(83579639, 'f0480fb14e10', 'gate acquire cmpxchg changed'),
 (83579818, 'f0480fb10b', 'gate release cmpxchg changed'),
 (83579923, 'f0480fb10b', 'unwind release cmpxchg changed'),
 (83579849, 'ff1521bc5201', 'timed-wait call changed'),
 (83579880, 'ff2512bc5201', 'grant jmp changed'),
 (83579943, 'ff15d3bb5201', 'grant call changed'),
 (83579869, '31f6', 'jmp-site xor changed'),
 (83579941, '31f6', 'unwind grant xor changed'),
 (83579663, 'e80c7ce1ff', 'flag helper call changed'),
 (83579806, 'e8fd32dfff', 'completion helper call changed'),
 (83579911, '0f0b', 'unwind ud2 changed')]
_ADDENDS_EXACT = {105773552: 97025360,
 105779184: 96150592,
 105779192: 22377056,
 105779200: 96155120,
 105779312: 22389808,
 105779328: 22388352}
CALL_SITES = (83579663, 83579806, 83579849, 83579905, 83579933, 83579943, 83579951)
JUMPS = ((83579645, 83579835),
 (83579673, 83579811),
 (83579702, 83579713),
 (83579711, 83579758),
 (83579717, 83579886),
 (83579779, 83579811),
 (83579823, 83579866),
 (83579861, 83579651),
 (83579928, 83579938),
 (83579949, 83579930))
RETS = (83579834,)

EXPECTED_RECORDS = {'binary': {'artifact': 'artifacts/node/115/hl-node',
            'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
            'size': 105896032},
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
            'fde_ends': {'0x1546aa0': '0x15472aa',
                         '0x154b3b0': '0x154beb2',
                         '0x154c700': '0x154cd0b',
                         '0x15516f0': '0x1551dee',
                         '0x2a5c2e0': '0x2a5c7e0',
                         '0x2a5c7e0': '0x2a5cc44',
                         '0x2a5cc50': '0x2a5d0f0',
                         '0x2a5d0f0': '0x2a5d696',
                         '0x2a5d6a0': '0x2a5dc22',
                         '0x4524c20': '0x4524e33',
                         '0x4524e40': '0x4524fb1',
                         '0x4fac470': '0x4fac699',
                         '0x4fac710': '0x4fac7db',
                         '0x4fb52e0': '0x4fb5435',
                         '0x4fca1c0': '0x4fca671',
                         '0x4fca680': '0x4fcac02',
                         '0x4fcac10': '0x4fcb113',
                         '0x4fcb120': '0x4fcb584',
                         '0x4fcb590': '0x4fcbe58',
                         '0x4fcbe60': '0x4fcc3a0',
                         '0x4fcc3a0': '0x4fcc804',
                         '0x4fcc810': '0x4fccd50',
                         '0x4fccd50': '0x4fcd1c9',
                         '0x5a628d0': '0x5a630f2',
                         '0x5a82670': '0x5a89535',
                         '0x5ce7380': '0x5ce75a6'},
            'got_calls': 65,
            'got_jmps': 1,
            'got_sites': 66,
            'got_slot': '0x64e1000',
            'got_target': '0x5bb35f0',
            'sites_per_fde': {'0x1546aa0': 2,
                              '0x154b3b0': 3,
                              '0x154c700': 2,
                              '0x15516f0': 2,
                              '0x2a5c2e0': 3,
                              '0x2a5c7e0': 3,
                              '0x2a5cc50': 3,
                              '0x2a5d0f0': 3,
                              '0x2a5d6a0': 3,
                              '0x4524c20': 2,
                              '0x4524e40': 2,
                              '0x4fac470': 2,
                              '0x4fac710': 2,
                              '0x4fb52e0': 2,
                              '0x4fca1c0': 3,
                              '0x4fca680': 3,
                              '0x4fcac10': 3,
                              '0x4fcb120': 3,
                              '0x4fcb590': 3,
                              '0x4fcbe60': 3,
                              '0x4fcc3a0': 3,
                              '0x4fcc810': 3,
                              '0x4fccd50': 3,
                              '0x5a628d0': 2,
                              '0x5a82670': 2,
                              '0x5ce7380': 1}},
 'esi_census': {'call_sites_xor_immediately_before': 65,
                'conclusion': 'no static caller passes esi = 1 to '
                              'grant-wake; the explicit-grant input is '
                              'never exercised by any static caller',
                'jmp_site_xor_in_block': 1,
                'method': 'per-site backward block scan in objdump '
                          'disassembly, plus byte check that the 2 bytes '
                          'immediately before each call site are 31 f6 '
                          "(xor esi,esi); the single jmp site's block xor "
                          'is at 0x4fb53dd; dominance established by a '
                          'full-.text objdump direct-jump-target scan '
                          'showing no grant site is a jump target',
                'sites_with_esi_1': 0},
 'fde': {'body_bytes': 219,
         'body_sha256': '11531754ab1dd77cf9c351f947de43c62bf03221a5a328cb5ab8b23349e96705',
         'bytes': 341,
         'cie': '0039672c',
         'end': '0x4fb5435',
         'ret': '0x4fb53ba',
         'start': '0x4fb52e0',
         'tail_bytes': 122},
 'gate': {'acquire': {'bytes': 'f0480fb14e10',
                      'form': 'lock cmpxchg [rsi+0x10],rcx with rcx=8, '
                              'rax=0: slot 0 -> 8',
                      'on_failure': 'jne 0x4fb53bb: timed-wait retry loop, '
                                    'then jump to payload (no re-acquire)',
                      'site': '0x4fb52f7'},
          'grant_sites_in_fde': [{'got': '0x64e1000',
                                  'kind': 'jmp',
                                  'note': 'normal-path release-failure '
                                          'tail call',
                                  'site': '0x4fb53e8',
                                  'xor_addr': '0x4fb53dd'},
                                 {'got': '0x64e1000',
                                  'kind': 'call',
                                  'note': 'unwind-path release-failure '
                                          'call, then _Unwind_Resume',
                                  'site': '0x4fb5427',
                                  'xor_addr': '0x4fb5425'}],
          'release': {'normal': {'bytes': 'f0480fb10b',
                                 'form': 'lock cmpxchg [rbx],rcx with '
                                         'rcx=0, rax=8: slot 8 -> 0',
                                 'site': '0x4fb53aa'},
                      'on_failure': 'grant-wake tail (normal: jmp '
                                    '0x4fb53e8; unwind: call 0x4fb5427 '
                                    'then _Unwind_Resume), esi = 0',
                      'unwind': {'bytes': 'f0480fb10b',
                                 'form': 'same 8 -> 0 attempt before '
                                         '_Unwind_Resume',
                                 'site': '0x4fb5413'}},
          'timed_wait_call': {'after': 'mov rdi,r14; mov rsi,r15; jmp '
                                       '0x4fb5303 (payload, return value '
                                       'ignored)',
                              'args': 'rdi = slot (rbx = P+0x10), rsi = P '
                                      '(dead on the untimed path), edx = '
                                      '0x3b9aca00 = 10^9 untimed sentinel',
                              'got': '0x64e0ff0',
                              'site': '0x4fb53c9',
                              'target': '0x5bb2440'}},
 'got_slots': {'0x64df9f0': '0x5c87d50',
               '0x64e0ff0': '0x5bb2440',
               '0x64e0ff8': '0x1557260',
               '0x64e1000': '0x5bb35f0',
               '0x64e1070': '0x155a430',
               '0x64e1080': '0x1559e80'},
 'instructions': {'body': 59, 'nops': 0, 'tail': 32, 'total': 91},
 'inviting_prior_packet': {'packet': 193,
                           'pr': 2258,
                           'question': 'which caller path grants '
                                       'explicitly (esi = 1), and what '
                                       'unlock or timeout operation does '
                                       'it belong to — starting from the '
                                       '26 caller FDEs in records.json'},
 'limitations': ['The flag helper 0x4dccf20 (992-byte FDE) and the '
                 'completion helper 0x4da86a0 (443-byte FDE) are direct '
                 'callees used by address only; their internals are not '
                 "decoded, so the payload's selection rule (what the flag "
                 'means, which entry the index names) is described '
                 'mechanically, not semantically.',
                 'The timed-wait call passes rsi = P; on the untimed path '
                 '(edx = 10^9) that argument is dead per #190, so the '
                 'caller does not bother to clear it — this is stated as '
                 'the untimed-path reading, not as a second signature.',
                 'The four tail-block grant sites reach their call through '
                 'a predecessor jne; rdi provenance for those four is the '
                 "predecessor block's mov rdi,[rsp+0x10], not a same-block "
                 'writer.',
                 'The jump-target dominance scan is an objdump-level scan, '
                 'not a verifier byte check; the verifier pins every '
                 "site's bytes, xor bytes, and rdi-writer bytes, and "
                 're-derives the 66-site set by byte scan.',
                 'No runtime behavior is claimed; the node binary was '
                 'never executed.'],
 'mov_esi_1_census': {'by_got_target': {'0x64df9f0': 55,
                                        '0x64e0ff8': 1,
                                        '0x64e1000_grant': 0,
                                        '0x64e1070': 1,
                                        '0x64e1080': 1},
                      'count': 58,
                      'got_resolutions': {'0x64df9f0': '0x5c87d50',
                                          '0x64e0ff8': '0x1557260',
                                          '0x64e1070': '0x155a430',
                                          '0x64e1080': '0x1559e80'},
                      'method': 'every-position byte scan for be 01 00 00 '
                                '00 within the 26 caller FDE ranges, '
                                'cross-checked against objdump-boundary '
                                'resolution; identical 58-site sets',
                      'shared_helper_note': '0x5c87d50 is a 540-byte FDE '
                                            'whose entry tests esi (je at '
                                            '0x5c87d74) and issues a lock '
                                            'cmpxchg; its internals are '
                                            'not decoded here — the census '
                                            'point is only that esi=1 '
                                            'exists in these FDEs but is '
                                            'routed to other callees, '
                                            'never to grant-wake',
                      'sites': [{'fde': '0x1546aa0',
                                 'mov_site': '0x15470f6',
                                 'next_addr': '0x15470fb',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x1546aa0',
                                 'mov_site': '0x1547143',
                                 'next_addr': '0x1547148',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x1546aa0',
                                 'mov_site': '0x1547190',
                                 'next_addr': '0x1547195',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x1546aa0',
                                 'mov_site': '0x15471c5',
                                 'next_addr': '0x15471cf',
                                 'next_got': '0x64e0ff8',
                                 'next_kind': 'call'},
                                {'fde': '0x154b3b0',
                                 'mov_site': '0x154b990',
                                 'next_addr': '0x154b995',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x154b3b0',
                                 'mov_site': '0x154b9f1',
                                 'next_addr': '0x154b9f6',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x154b3b0',
                                 'mov_site': '0x154be06',
                                 'next_addr': '0x154be10',
                                 'next_got': '0x64e1070',
                                 'next_kind': 'call'},
                                {'fde': '0x154c700',
                                 'mov_site': '0x154cbf6',
                                 'next_addr': '0x154cbfb',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x154c700',
                                 'mov_site': '0x154cc42',
                                 'next_addr': '0x154cc4c',
                                 'next_got': '0x64e1080',
                                 'next_kind': 'call'},
                                {'fde': '0x15516f0',
                                 'mov_site': '0x1551ccd',
                                 'next_addr': '0x1551cd2',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x15516f0',
                                 'mov_site': '0x1551d67',
                                 'next_addr': '0x1551d6c',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5c2e0',
                                 'mov_site': '0x2a5c697',
                                 'next_addr': '0x2a5c69c',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5c2e0',
                                 'mov_site': '0x2a5c70e',
                                 'next_addr': '0x2a5c713',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5c7e0',
                                 'mov_site': '0x2a5cb4d',
                                 'next_addr': '0x2a5cb52',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5c7e0',
                                 'mov_site': '0x2a5cbc3',
                                 'next_addr': '0x2a5cbc8',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5cc50',
                                 'mov_site': '0x2a5cfdc',
                                 'next_addr': '0x2a5cfe1',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5cc50',
                                 'mov_site': '0x2a5d053',
                                 'next_addr': '0x2a5d058',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5d0f0',
                                 'mov_site': '0x2a5d58f',
                                 'next_addr': '0x2a5d594',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5d0f0',
                                 'mov_site': '0x2a5d606',
                                 'next_addr': '0x2a5d60b',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5d6a0',
                                 'mov_site': '0x2a5dabe',
                                 'next_addr': '0x2a5dac3',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x2a5d6a0',
                                 'mov_site': '0x2a5db35',
                                 'next_addr': '0x2a5db3a',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4524c20',
                                 'mov_site': '0x4524d71',
                                 'next_addr': '0x4524d76',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4524e40',
                                 'mov_site': '0x4524efd',
                                 'next_addr': '0x4524f02',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fca1c0',
                                 'mov_site': '0x4fca567',
                                 'next_addr': '0x4fca56c',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fca1c0',
                                 'mov_site': '0x4fca5e3',
                                 'next_addr': '0x4fca5e8',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fca680',
                                 'mov_site': '0x4fcaa9e',
                                 'next_addr': '0x4fcaaa3',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fca680',
                                 'mov_site': '0x4fcab15',
                                 'next_addr': '0x4fcab1a',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcb120',
                                 'mov_site': '0x4fcb48d',
                                 'next_addr': '0x4fcb492',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcb120',
                                 'mov_site': '0x4fcb503',
                                 'next_addr': '0x4fcb508',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcb590',
                                 'mov_site': '0x4fcbc26',
                                 'next_addr': '0x4fcbc2b',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcb590',
                                 'mov_site': '0x4fcbc70',
                                 'next_addr': '0x4fcbc75',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcb590',
                                 'mov_site': '0x4fcbcc1',
                                 'next_addr': '0x4fcbcc6',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcbe60',
                                 'mov_site': '0x4fcc263',
                                 'next_addr': '0x4fcc268',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcbe60',
                                 'mov_site': '0x4fcc2da',
                                 'next_addr': '0x4fcc2df',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcc3a0',
                                 'mov_site': '0x4fcc70d',
                                 'next_addr': '0x4fcc712',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcc3a0',
                                 'mov_site': '0x4fcc783',
                                 'next_addr': '0x4fcc788',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcc810',
                                 'mov_site': '0x4fccc12',
                                 'next_addr': '0x4fccc17',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fcc810',
                                 'mov_site': '0x4fccc89',
                                 'next_addr': '0x4fccc8e',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fccd50',
                                 'mov_site': '0x4fcd0d1',
                                 'next_addr': '0x4fcd0d6',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x4fccd50',
                                 'mov_site': '0x4fcd148',
                                 'next_addr': '0x4fcd14d',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a84586',
                                 'next_addr': '0x5a8458b',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a845f0',
                                 'next_addr': '0x5a845f5',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a8463c',
                                 'next_addr': '0x5a84641',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a84688',
                                 'next_addr': '0x5a8468d',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a854a2',
                                 'next_addr': '0x5a854a7',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a86ae1',
                                 'next_addr': '0x5a86ae6',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a86b73',
                                 'next_addr': '0x5a86b78',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a86bb9',
                                 'next_addr': '0x5a86bbe',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a86c11',
                                 'next_addr': '0x5a86c16',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a86c5d',
                                 'next_addr': '0x5a86c62',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a86ca9',
                                 'next_addr': '0x5a86cae',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a88acc',
                                 'next_addr': '0x5a88ad1',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a88b60',
                                 'next_addr': '0x5a88b65',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a88bac',
                                 'next_addr': '0x5a88bb1',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a88bf8',
                                 'next_addr': '0x5a88bfd',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a88c3c',
                                 'next_addr': '0x5a88c41',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a88c80',
                                 'next_addr': '0x5a88c85',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'},
                                {'fde': '0x5a82670',
                                 'mov_site': '0x5a88ce4',
                                 'next_addr': '0x5a88ce9',
                                 'next_got': '0x64df9f0',
                                 'next_kind': 'call'}]},
 'panic': {'form': 'index >= capacity in the entry access; the operation '
                   'family is l1_map entry access',
           'location': {'col': 17,
                        'file': 'base/src/l1_map/entry.rs',
                        'file_string_len': 24,
                        'file_string_va': '0x4402cd',
                        'line': 64,
                        'note': 'file pointer field reads 0 in the file; '
                                'the relocation addend 0x4402cd names the '
                                'string, and len/line/col fields are '
                                'stored inline',
                        'va': '0x649cc08'},
           'message': {'len': 20,
                       'text': 'Out of bounds access',
                       'va': '0x9171a2'},
           'site': '0x4fb53ee',
           'wrapper': '0x64df770'},
 'payload': {'completion_helper': {'form': 'direct E8; rdi = [rsp+0x58], '
                                           'rsi = [rsp+0x38] (copied '
                                           'helper outputs)',
                                   'site': '0x4fb539e',
                                   'target': '0x4da86a0'},
             'decrement': {'completion': 'when the original count <= 1 '
                                         '(count just hit zero, or was '
                                         'zero), copy [rsp+0x10..0x30] to '
                                         '[rsp+0x38..0x58] and call '
                                         '0x4da86a0',
                           'form': '[entry] = count-1 for count >= 1, 0 '
                                   'for count == 0 (saturating, via '
                                   'cmp/adc)'},
             'entry_access': {'bounds': 'index >= capacity (from '
                                        '[rcx+0x18]) falls to the panic '
                                        'path at 0x4fb53ee',
                              'form': '24-byte stride index: entry = base '
                                      '+ 24*idx + 8; [entry] read as the '
                                      'count'},
             'flag_helper': {'form': 'direct E8; out-flag at [rsp+0x8], '
                                     'input rsi = P+0x18, edx = [rdi+0x8]',
                             'gate': 'flag != 1 skips the payload (jne '
                                     '0x4fb53a3 to release)',
                             'site': '0x4fb530f',
                             'target': '0x4dccf20'}},
 'rdi_census': {'lea_static': 13,
                'note': 'rsp_0x10 = 8 same-block + 4 tail-predecessor '
                        '(cmpxchg 8->0 failure fallbacks); rdi provenance '
                        'is a same-block or predecessor-block writer in '
                        'every case',
                'r14': 32,
                'r15': 2,
                'rax': 1,
                'rbx': 6,
                'rsp_0x10': 12},
 'signature': {'arg0': 'rdi = struct pointer; [rdi] = P, slot word at '
                       'P+0x10, helper input at P+0x18',
               'arg1': 'rdi+0x8 dword passed as edx to the flag helper',
               'returns': 'void; the FDE ends in ret after a successful '
                          '8->0 release, or tail-calls grant-wake on '
                          'release failure'},
 'sites': [{'fde': '0x1546aa0',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x15471da',
            'rdi_writer_bytes': '488d3dcf8efa04',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4fa8ecf]        # 64f00b0 '
                              '<__register_atfork@plt+0xfe520>',
            'site': '0x15471e3',
            'site_bytes': 'ff15179ef904',
            'xor_addr': '0x15471e1',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x1546aa0',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x1547293',
            'rdi_writer_bytes': '488d3d168efa04',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4fa8e16]        # 64f00b0 '
                              '<__register_atfork@plt+0xfe520>',
            'site': '0x154729c',
            'site_bytes': 'ff155e9df904',
            'xor_addr': '0x154729a',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x154b3b0',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x154b946',
            'rdi_writer_bytes': '488d3d1348fa04',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4fa4813]        # 64f0160 '
                              '<__register_atfork@plt+0xfe5d0>',
            'site': '0x154b94f',
            'site_bytes': 'ff15ab56f904',
            'xor_addr': '0x154b94d',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x154b3b0',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x154bde7',
            'rdi_writer_bytes': '488d3d7243fa04',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4fa4372]        # 64f0160 '
                              '<__register_atfork@plt+0xfe5d0>',
            'site': '0x154bdf0',
            'site_bytes': 'ff150a52f904',
            'xor_addr': '0x154bdee',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x154b3b0',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x154be9b',
            'rdi_writer_bytes': '488d3dbe42fa04',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4fa42be]        # 64f0160 '
                              '<__register_atfork@plt+0xfe5d0>',
            'site': '0x154bea4',
            'site_bytes': 'ff155651f904',
            'xor_addr': '0x154bea2',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x154c700',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x154cc59',
            'rdi_writer_bytes': '488d3dd034fa04',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4fa34d0]        # 64f0130 '
                              '<__register_atfork@plt+0xfe5a0>',
            'site': '0x154cc62',
            'site_bytes': 'ff159843f904',
            'xor_addr': '0x154cc60',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x154c700',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x154ccb6',
            'rdi_writer_bytes': '488d3d7334fa04',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4fa3473]        # 64f0130 '
                              '<__register_atfork@plt+0xfe5a0>',
            'site': '0x154ccbf',
            'site_bytes': 'ff153b43f904',
            'xor_addr': '0x154ccbd',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x15516f0',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x1551d11',
            'rdi_writer_bytes': '488d3d18e4f904',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4f9e418]        # 64f0130 '
                              '<__register_atfork@plt+0xfe5a0>',
            'site': '0x1551d1a',
            'site_bytes': 'ff15e0f2f804',
            'xor_addr': '0x1551d18',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x15516f0',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x1551ddd',
            'rdi_writer_bytes': '488d3d7ce3f904',
            'rdi_writer_ins': 'lea    rdi,[rip+0x4f9e37c]        # 64f0160 '
                              '<__register_atfork@plt+0xfe5d0>',
            'site': '0x1551de6',
            'site_bytes': 'ff1514f2f804',
            'xor_addr': '0x1551de4',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5c2e0',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_via': 'jne 0x2a5c4d6 -> tail 0x2a5c63f',
            'rdi_writer': '0x2a5c4cc',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'release_cmpxchg': '0x2a5c4d1',
            'site': '0x2a5c641',
            'site_bytes': 'ff15b949a803',
            'xor_addr': '0x2a5c63f',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5c2e0',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x2a5c78d',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x2a5c794',
            'site_bytes': 'ff156648a803',
            'xor_addr': '0x2a5c792',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5c2e0',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x2a5c7b8',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x2a5c7bf',
            'site_bytes': 'ff153b48a803',
            'xor_addr': '0x2a5c7bd',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5c7e0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5caf6',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5cafb',
            'site_bytes': 'ff15ff44a803',
            'xor_addr': '0x2a5caf9',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5c7e0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5cc05',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5cc0a',
            'site_bytes': 'ff15f043a803',
            'xor_addr': '0x2a5cc08',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5c7e0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5cc31',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5cc36',
            'site_bytes': 'ff15c443a803',
            'xor_addr': '0x2a5cc34',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5cc50',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5cf85',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5cf8a',
            'site_bytes': 'ff157040a803',
            'xor_addr': '0x2a5cf88',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5cc50',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5d098',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5d09d',
            'site_bytes': 'ff155d3fa803',
            'xor_addr': '0x2a5d09b',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5cc50',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5d0bc',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5d0c1',
            'site_bytes': 'ff15393fa803',
            'xor_addr': '0x2a5d0bf',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5d0f0',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_via': 'jne 0x2a5d38d -> tail 0x2a5d537',
            'rdi_writer': '0x2a5d383',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'release_cmpxchg': '0x2a5d388',
            'site': '0x2a5d539',
            'site_bytes': 'ff15c13aa803',
            'xor_addr': '0x2a5d537',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5d0f0',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x2a5d64e',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x2a5d655',
            'site_bytes': 'ff15a539a803',
            'xor_addr': '0x2a5d653',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5d0f0',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x2a5d681',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x2a5d688',
            'site_bytes': 'ff157239a803',
            'xor_addr': '0x2a5d686',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5d6a0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5da67',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5da6c',
            'site_bytes': 'ff158e35a803',
            'xor_addr': '0x2a5da6a',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5d6a0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5dbd6',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5dbdb',
            'site_bytes': 'ff151f34a803',
            'xor_addr': '0x2a5dbd9',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x2a5d6a0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x2a5dbfa',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x2a5dbff',
            'site_bytes': 'ff15fb33a803',
            'xor_addr': '0x2a5dbfd',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4524c20',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x4524dc8',
            'rdi_writer_bytes': '488d3d318dfd01',
            'rdi_writer_ins': 'lea    rdi,[rip+0x1fd8d31]        # 64fdb00 '
                              '<__register_atfork@plt+0x10bf70>',
            'site': '0x4524dd1',
            'site_bytes': 'ff1529c2fb01',
            'xor_addr': '0x4524dcf',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4524c20',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x4524e1c',
            'rdi_writer_bytes': '488d3ddd8cfd01',
            'rdi_writer_ins': 'lea    rdi,[rip+0x1fd8cdd]        # 64fdb00 '
                              '<__register_atfork@plt+0x10bf70>',
            'site': '0x4524e25',
            'site_bytes': 'ff15d5c1fb01',
            'xor_addr': '0x4524e23',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4524e40',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x4524f66',
            'rdi_writer_bytes': '488d3d938bfd01',
            'rdi_writer_ins': 'lea    rdi,[rip+0x1fd8b93]        # 64fdb00 '
                              '<__register_atfork@plt+0x10bf70>',
            'site': '0x4524f6f',
            'site_bytes': 'ff158bc0fb01',
            'xor_addr': '0x4524f6d',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4524e40',
            'kind': 'call',
            'rdi_class': 'lea-static',
            'rdi_writer': '0x4524f9a',
            'rdi_writer_bytes': '488d3d5f8bfd01',
            'rdi_writer_ins': 'lea    rdi,[rip+0x1fd8b5f]        # 64fdb00 '
                              '<__register_atfork@plt+0x10bf70>',
            'site': '0x4524fa3',
            'site_bytes': 'ff1557c0fb01',
            'xor_addr': '0x4524fa1',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fac470',
            'kind': 'call',
            'rdi_class': 'rbx',
            'rdi_writer': '0x4fac646',
            'rdi_writer_bytes': '4889df',
            'rdi_writer_ins': 'mov    rdi,rbx',
            'site': '0x4fac64b',
            'site_bytes': 'ff15af495301',
            'xor_addr': '0x4fac649',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fac470',
            'kind': 'call',
            'rdi_class': 'rbx',
            'rdi_writer': '0x4fac664',
            'rdi_writer_bytes': '4889df',
            'rdi_writer_ins': 'mov    rdi,rbx',
            'site': '0x4fac669',
            'site_bytes': 'ff1591495301',
            'xor_addr': '0x4fac667',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fac710',
            'kind': 'call',
            'rdi_class': 'rbx',
            'rdi_writer': '0x4fac7a0',
            'rdi_writer_bytes': '4889df',
            'rdi_writer_ins': 'mov    rdi,rbx',
            'site': '0x4fac7a5',
            'site_bytes': 'ff1555485301',
            'xor_addr': '0x4fac7a3',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fac710',
            'kind': 'call',
            'rdi_class': 'rbx',
            'rdi_writer': '0x4fac7c8',
            'rdi_writer_bytes': '4889df',
            'rdi_writer_ins': 'mov    rdi,rbx',
            'site': '0x4fac7cd',
            'site_bytes': 'ff152d485301',
            'xor_addr': '0x4fac7cb',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fb52e0',
            'kind': 'jmp',
            'rdi_class': 'rbx',
            'rdi_writer': '0x4fb53da',
            'rdi_writer_bytes': '4889df',
            'rdi_writer_ins': 'mov    rdi,rbx',
            'site': '0x4fb53e8',
            'site_bytes': 'ff2512bc5201',
            'xor_addr': '0x4fb53dd',
            'xor_bytes': '31f6',
            'xor_immediately_before': False},
           {'fde': '0x4fb52e0',
            'kind': 'call',
            'rdi_class': 'rbx',
            'rdi_writer': '0x4fb5422',
            'rdi_writer_bytes': '4889df',
            'rdi_writer_ins': 'mov    rdi,rbx',
            'site': '0x4fb5427',
            'site_bytes': 'ff15d3bb5201',
            'xor_addr': '0x4fb5425',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fca1c0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fca50b',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fca510',
            'site_bytes': 'ff15ea6a5101',
            'xor_addr': '0x4fca50e',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fca1c0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fca625',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fca62a',
            'site_bytes': 'ff15d0695101',
            'xor_addr': '0x4fca628',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fca1c0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fca649',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fca64e',
            'site_bytes': 'ff15ac695101',
            'xor_addr': '0x4fca64c',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fca680',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcaa47',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcaa4c',
            'site_bytes': 'ff15ae655101',
            'xor_addr': '0x4fcaa4a',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fca680',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcabb6',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcabbb',
            'site_bytes': 'ff153f645101',
            'xor_addr': '0x4fcabb9',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fca680',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcabda',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcabdf',
            'site_bytes': 'ff151b645101',
            'xor_addr': '0x4fcabdd',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcac10',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_via': 'jne 0x4fcae5e -> tail 0x4fcb00c',
            'rdi_writer': '0x4fcae54',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'release_cmpxchg': '0x4fcae59',
            'site': '0x4fcb00e',
            'site_bytes': 'ff15ec5f5101',
            'xor_addr': '0x4fcb00c',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcac10',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x4fcb09c',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x4fcb0a3',
            'site_bytes': 'ff15575f5101',
            'xor_addr': '0x4fcb0a1',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcac10',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x4fcb0eb',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x4fcb0f2',
            'site_bytes': 'ff15085f5101',
            'xor_addr': '0x4fcb0f0',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcb120',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcb436',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcb43b',
            'site_bytes': 'ff15bf5b5101',
            'xor_addr': '0x4fcb439',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcb120',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcb545',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcb54a',
            'site_bytes': 'ff15b05a5101',
            'xor_addr': '0x4fcb548',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcb120',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcb571',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcb576',
            'site_bytes': 'ff15845a5101',
            'xor_addr': '0x4fcb574',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcb590',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_via': 'jne 0x4fcb97b -> tail 0x4fcbbcc',
            'rdi_writer': '0x4fcb971',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'release_cmpxchg': '0x4fcb976',
            'site': '0x4fcbbce',
            'site_bytes': 'ff152c545101',
            'xor_addr': '0x4fcbbcc',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcb590',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x4fcbd75',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x4fcbd7c',
            'site_bytes': 'ff157e525101',
            'xor_addr': '0x4fcbd7a',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcb590',
            'kind': 'call',
            'rdi_class': 'rsp+0x10',
            'rdi_writer': '0x4fcbe3d',
            'rdi_writer_bytes': '488b7c2410',
            'rdi_writer_ins': 'mov    rdi,QWORD PTR [rsp+0x10]',
            'site': '0x4fcbe44',
            'site_bytes': 'ff15b6515101',
            'xor_addr': '0x4fcbe42',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcbe60',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcc20c',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcc211',
            'site_bytes': 'ff15e94d5101',
            'xor_addr': '0x4fcc20f',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcbe60',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcc332',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcc337',
            'site_bytes': 'ff15c34c5101',
            'xor_addr': '0x4fcc335',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcbe60',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcc378',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcc37d',
            'site_bytes': 'ff157d4c5101',
            'xor_addr': '0x4fcc37b',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcc3a0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcc6b6',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcc6bb',
            'site_bytes': 'ff153f495101',
            'xor_addr': '0x4fcc6b9',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcc3a0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcc7c5',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcc7ca',
            'site_bytes': 'ff1530485101',
            'xor_addr': '0x4fcc7c8',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcc3a0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcc7f1',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcc7f6',
            'site_bytes': 'ff1504485101',
            'xor_addr': '0x4fcc7f4',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcc810',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fccbbb',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fccbc0',
            'site_bytes': 'ff153a445101',
            'xor_addr': '0x4fccbbe',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcc810',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fccd04',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fccd09',
            'site_bytes': 'ff15f1425101',
            'xor_addr': '0x4fccd07',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fcc810',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fccd28',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fccd2d',
            'site_bytes': 'ff15cd425101',
            'xor_addr': '0x4fccd2b',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fccd50',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcd07a',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcd07f',
            'site_bytes': 'ff157b3f5101',
            'xor_addr': '0x4fcd07d',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fccd50',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcd18a',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcd18f',
            'site_bytes': 'ff156b3e5101',
            'xor_addr': '0x4fcd18d',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x4fccd50',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x4fcd1b6',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x4fcd1bb',
            'site_bytes': 'ff153f3e5101',
            'xor_addr': '0x4fcd1b9',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x5a628d0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x5a63026',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x5a6302b',
            'site_bytes': 'ff15cfdfa700',
            'xor_addr': '0x5a63029',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x5a628d0',
            'kind': 'call',
            'rdi_class': 'r14',
            'rdi_writer': '0x5a63088',
            'rdi_writer_bytes': '4c89f7',
            'rdi_writer_ins': 'mov    rdi,r14',
            'site': '0x5a6308d',
            'site_bytes': 'ff156ddfa700',
            'xor_addr': '0x5a6308b',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x5a82670',
            'kind': 'call',
            'rdi_class': 'r15',
            'rdi_writer': '0x5a84afc',
            'rdi_writer_bytes': '4c89ff',
            'rdi_writer_ins': 'mov    rdi,r15',
            'site': '0x5a84b01',
            'site_bytes': 'ff15f9c4a500',
            'xor_addr': '0x5a84aff',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x5a82670',
            'kind': 'call',
            'rdi_class': 'r15',
            'rdi_writer': '0x5a84b36',
            'rdi_writer_bytes': '4c89ff',
            'rdi_writer_ins': 'mov    rdi,r15',
            'site': '0x5a84b3b',
            'site_bytes': 'ff15bfc4a500',
            'xor_addr': '0x5a84b39',
            'xor_bytes': '31f6',
            'xor_immediately_before': True},
           {'fde': '0x5ce7380',
            'kind': 'call',
            'rdi_class': 'rax',
            'rdi_writer': '0x5ce74de',
            'rdi_writer_bytes': '4889c7',
            'rdi_writer_ins': 'mov    rdi,rax',
            'site': '0x5ce74e3',
            'site_bytes': 'ff15179b7f00',
            'xor_addr': '0x5ce74e1',
            'xor_bytes': '31f6',
            'xor_immediately_before': True}],
 'upstream': {'head': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
              'note': 'node-115-only main; base used for this worktree, no '
                      'move past 8fd8db6 at scout time'}}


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
        # This packet records bool facts only as the sites'
        # xor_immediately_before flags; null/float spellings
        # must not alias a recorded fact (341.0 is not an FDE
        # byte total), and _validate_records confines bools
        # to that one field.
        if type(value) is not bool:
            raise ValueError("%s must carry exact dict/list/str/int"
                             "/bool values, not %s"
                             % (what, type(value).__name__))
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
    if SLUG != 'RE-001-node115-lu-grant-callers':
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
            TAIL_BYTES) != (0x4FB52E0, 0x4FB5435, 341, 0x4FB53BA,
                            219, 122):
        raise ValueError("FDE table is not exact")
    _range_pair(FDE_START, FDE_END, "FDE range")
    if FDE_END - FDE_START != FDE_BYTES \
            or RET_ADDR + 1 - FDE_START != BODY_BYTES \
            or FDE_END - (RET_ADDR + 1) != TAIL_BYTES:
        raise ValueError("FDE split table is not exact")
    if (GRANT_FDE, GRANT_SLOT) != (0x5BB35F0, 0x64E1000):
        raise ValueError("grant table is not exact")
    if SPOT_CHECKS != _SPOT_EXACT or len(SPOT_CHECKS) != 11:
        raise ValueError("SPOT_CHECKS table is not exact")
    if len({va for va, _hex, _msg in SPOT_CHECKS}) != 11:
        raise ValueError("SPOT_CHECKS sites are not exact")
    for va, hexstr, msg in SPOT_CHECKS:
        _va(va, "spot-check site"); _label(msg, "spot-check message")
        if not re.fullmatch(r"([0-9a-f]{2})+", hexstr):
            raise ValueError("SPOT_CHECKS spelling is not exact")
        if not FDE_START <= va < va + len(hexstr) // 2 <= FDE_END:
            raise ValueError("spot-check site is outside the FDE")
    if WANT_ADDENDS != _ADDENDS_EXACT or len(WANT_ADDENDS) != 6:
        raise ValueError("WANT_ADDENDS table is not exact")
    if type(CALL_SITES) is not tuple or len(CALL_SITES) != 7 \
            or list(CALL_SITES) != sorted(set(CALL_SITES)):
        raise ValueError("call table is not exact")
    if type(JUMPS) is not tuple or len(JUMPS) != 10:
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
    value, so a tampered census count, caller FDE, site, panic
    fact or total is refused instead of the old verifier reading
    only the fde/sites/census fields it happened to touch.  An
    fde mismatch keeps the merged 'Exact FDE changed' verdict.
    The recorded tables are also cross-recomputed (sites per
    caller FDE, rdi classes, mov-esi-1 GOT histogram, site byte
    displacements resolving to the grant slot)."""
    _json_value(rec, "records.json", True, frozenset(), 0)
    if type(rec) is not dict:
        raise ValueError("records.json must be one JSON object")
    _exact_keys(rec, list(EXPECTED_RECORDS), "records")
    # Bools are recorded only as the 66 sites'
    # xor_immediately_before flags; a bool anywhere else (or an
    # int 1/0 spelling of a flag, which dict equality would
    # alias) is refused.
    def _bool_count(value):
        if type(value) is bool:
            return 1
        if type(value) is dict:
            return sum(_bool_count(v) for v in value.values())
        if type(value) is list:
            return sum(_bool_count(v) for v in value)
        return 0
    _require(_bool_count(rec) == 66
             and type(rec.get("sites")) is list
             and len(rec["sites"]) == 66
             and all(type(e) is dict
                     and type(e.get("xor_immediately_before"))
                     is bool for e in rec["sites"]),
             "records bool facts are not exact")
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
    insn = rec["instructions"]
    _require((insn["body"], insn["tail"], insn["total"],
              insn["nops"]) == (59, 32, 91, 0),
             "records instructions are not exact")
    census_rec = rec["census"]
    _require((census_rec["e8_callers"], census_rec["got_sites"],
              census_rec["got_calls"], census_rec["got_jmps"])
             == EXPECTED_CENSUS
             and census_rec["got_slot"] == hex(GRANT_SLOT)
             and census_rec["got_target"] == hex(GRANT_FDE)
             and census_rec["distinct_caller_fdes"] == 26
             and len(census_rec["caller_fdes"]) == 26
             and len(set(census_rec["caller_fdes"])) == 26
             and sorted(census_rec["fde_ends"])
             == sorted(census_rec["caller_fdes"])
             and sorted(census_rec["sites_per_fde"])
             == sorted(census_rec["caller_fdes"])
             and sum(census_rec["sites_per_fde"].values()) == 66,
             "records census is not exact")
    ends = {int(k, 16): int(v, 16)
            for k, v in census_rec["fde_ends"].items()}
    _require(all(start < end for start, end in ends.items())
             and ends[FDE_START] == FDE_END,
             "records caller FDE ranges are not exact")
    sites = rec["sites"]
    _require(len(sites) == 66, "records sites are not exact")
    per_fde = {}
    rdi_classes = {}
    kinds = {"call": 0, "jmp": 0}
    for entry in sites:
        site = int(entry["site"], 16)
        shown = bytes.fromhex(entry["site_bytes"])
        _require(entry["kind"] in kinds
                 and shown[:2] == (b"\xff\x15"
                                   if entry["kind"] == "call"
                                   else b"\xff\x25")
                 and len(shown) == 6
                 and site + 6 + struct.unpack("<i", shown[2:])[0]
                 == GRANT_SLOT
                 and entry["xor_bytes"] == "31f6"
                 and int(entry["fde"], 16) <= site
                 < ends[int(entry["fde"], 16)],
                 "records site is not exact: %s" % entry["site"])
        if entry["xor_immediately_before"]:
            _require(int(entry["xor_addr"], 16) == site - 2,
                     "records site xor is not exact: %s"
                     % entry["site"])
        kinds[entry["kind"]] += 1
        per_fde[entry["fde"]] = per_fde.get(entry["fde"], 0) + 1
        rdi_classes[entry["rdi_class"]] = \
            rdi_classes.get(entry["rdi_class"], 0) + 1
    _require(kinds == {"call": 65, "jmp": 1}
             and per_fde == census_rec["sites_per_fde"],
             "records site census is not exact")
    _require(rdi_classes == {
        "r14": rec["rdi_census"]["r14"],
        "lea-static": rec["rdi_census"]["lea_static"],
        "rsp+0x10": rec["rdi_census"]["rsp_0x10"],
        "rbx": rec["rdi_census"]["rbx"],
        "r15": rec["rdi_census"]["r15"],
        "rax": rec["rdi_census"]["rax"]},
        "records rdi census is not exact")
    _require((rec["esi_census"]["call_sites_xor_immediately_before"],
              rec["esi_census"]["jmp_site_xor_in_block"],
              rec["esi_census"]["sites_with_esi_1"]) == (65, 1, 0),
             "records esi census is not exact")
    mov = rec["mov_esi_1_census"]
    _require(mov["count"] == 58 and len(mov["sites"]) == 58,
             "records mov esi,1 census is not exact")
    by_got = {}
    for entry in mov["sites"]:
        mov_site = int(entry["mov_site"], 16)
        _require(entry["next_kind"] == "call"
                 and int(entry["next_addr"], 16) - mov_site in (5, 10)
                 and int(entry["fde"], 16) <= mov_site
                 < ends[int(entry["fde"], 16)]
                 and int(entry["next_got"], 16) != GRANT_SLOT,
                 "records mov esi,1 site is not exact: %s"
                 % entry["mov_site"])
        by_got[entry["next_got"]] = by_got.get(entry["next_got"], 0) + 1
    _require(by_got == {k: v for k, v in mov["by_got_target"].items()
                        if v}
             and mov["by_got_target"]["0x64e1000_grant"] == 0
             and mov["got_resolutions"] == {
                 slot: rec["got_slots"][slot]
                 for slot in mov["got_resolutions"]},
             "records mov esi,1 histogram is not exact")
    _require(rec["got_slots"] == {
        hex(slot): hex(addend)
        for slot, addend in WANT_ADDENDS.items()},
        "records GOT slots are not exact")
    panic = rec["panic"]
    _require(panic["location"]["va"] == "0x649cc08"
             and (panic["location"]["line"],
                  panic["location"]["col"]) == (64, 17)
             and panic["message"] == {
                 "va": "0x9171a2", "len": 20,
                 "text": "Out of bounds access"}
             and panic["location"]["file"]
             == "base/src/l1_map/entry.rs"
             and panic["location"]["file_string_va"] == "0x4402cd"
             and panic["location"]["file_string_len"] == 24,
             "records panic is not exact")
    return rec


def _hex_exhibit(raw):
    """Exact hex exhibit, as recorded: lowercase unspaced hex
    wrapped at 32 characters per line (21 full lines plus a
    10-character last line), one trailing newline, 341 bytes.
    The old reader ran bytes.fromhex over the whitespace-joined
    text, so upper case, embedded spaces and any re-wrapping
    aliased the recorded spelling."""
    raw = _data(raw, "fde52e0.hex")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("fde52e0.hex is not exact ASCII hex") from exc
    if not re.fullmatch(r"([0-9a-f]{32}\n)*[0-9a-f]{10}\n", text):
        raise ValueError(
            "fde52e0.hex is not 32-column lowercase unspaced hex")
    claimed = bytes.fromhex(text.replace("\n", ""))
    if len(claimed) != FDE_BYTES:
        raise ValueError("fde52e0.hex length is not exact")
    return claimed


def _objdump_lines(packet):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing
    reader.  The old verifier never read the exhibit at all."""
    packet = _packet_dir(packet)
    what = "fde52e0.objdump.txt"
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
        _read_file(packet / "fde52e0.hex", "fde52e0.hex"))
    if hashlib.sha256(claimed).hexdigest() != _BODY_SHA_EXACT:
        raise ValueError("Body reference changed")
    lines = _objdump_lines(packet)
    rows = _exhibit_tuples(lines, FDE_START, FDE_END, claimed)
    _require(len(rows) == 91,
             "fde52e0.objdump.txt strict count is not exact")
    cont_addrs = [int(m.group(1), 16) for m in
                  (_CONT_RE.match(line) for line in lines) if m]
    _require(len(cont_addrs) == 0,
             "fde52e0.objdump.txt continuation count is not exact")
    body_rows = [r for r in rows if int(r[0], 16) < RET_ADDR + 1]
    _require(len(body_rows) == 59 and len(rows) - len(body_rows) == 32,
             "fde52e0.objdump.txt body/tail counts are not exact")
    calls, jumps, rets = _parse_body(lines, claimed,
                                     FDE_START, FDE_END)
    _require(calls == list(CALL_SITES),
             "fde52e0.objdump.txt call sites are not exact")
    _require(jumps == list(JUMPS),
             "fde52e0.objdump.txt jump sites are not exact")
    _require(rets == list(RETS),
             "fde52e0.objdump.txt ret sites are not exact")
    nop_sites = [int(addr, 16) for addr, _b, mn, op in rows
                 if mn in ("nopl", "nopw") or "nopw" in op]
    _require(nop_sites == [],
             "fde52e0.objdump.txt nop sites are not exact")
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
                     "fde52e0.objdump.txt comment target is not "
                     "exact at %s" % addr_text)
    _require(comment_targets == 7,
             "fde52e0.objdump.txt comment targets are not exact")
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
    grant FDE and 66 GOT-indirect (call/jmp [rip+disp]) sites
    resolving to 0x64e1000.  Returns (e8, got_sites, got_calls,
    got_jmps, site_set).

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
    e8 = 0
    got = 0
    got_calls = 0
    got_jmps = 0
    site_set = set()
    for i in range(len(text) - 6):
        b0 = text[i]
        b1 = text[i + 1]
        if b0 == 0xE8:
            (rel,) = struct.unpack_from("<i", text, i + 1)
            if base + i + 5 + rel == GRANT_FDE:
                e8 += 1
        elif b0 == 0xFF and b1 in (0x15, 0x25):
            (disp,) = struct.unpack_from("<i", text, i + 2)
            if base + i + 6 + disp == GRANT_SLOT:
                got += 1
                site_set.add(base + i)
                if b1 == 0x15:
                    got_calls += 1
                else:
                    got_jmps += 1
    return e8, got, got_calls, got_jmps, site_set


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
        raise ValueError("Exact FDE changed: range is not 341 bytes")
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

    # ELF identity the mappings rely on
    sections = _sections(data)
    if sections[".text"][1:4] != (TEXT_VA, TEXT_FILE_OFF, TEXT_LEN):
        raise ValueError(".text slice is not exact")
    if sections[".rela.dyn"][2:4] != (RELA_OFF, RELA_SIZE):
        raise ValueError(".rela.dyn slice is not exact")
    _eh_typ, eh_addr, eh_off, eh_size, _eh_ent = sections[".eh_frame"]
    fde_set = set(_parse_eh_frame(
        data[eh_off:eh_off + eh_size], eh_addr))

    # relocation addends for the census GOT slots
    by_name, rela = parse_sections(data)
    entries = _rela_entries(data)
    if len(entries) != EXPECT_RELA:
        raise ValueError("rela census is not exact: %d" % len(entries))
    for slot, want in WANT_ADDENDS.items():
        if rela.get(slot) != want:
            raise ValueError("relocation changed: slot %#x" % slot)

    # panic Location struct (file, line, col) in .data.rel.ro;
    # the file pointer field reads 0 in the file and its
    # relocation addend names the string, so the addend is
    # required exactly instead of the stored pointer.
    loc_off = va_to_off(by_name, 0x649CC08)
    if loc_off > len(data) or 24 > len(data) - loc_off:
        raise ValueError("panic location escapes the image: 0x649cc08")
    (_ptr, _len, line, col) = struct.unpack_from(
        "<QQII", data, loc_off)
    if (line, col) != (64, 17):
        raise ValueError("panic location changed: 0x649cc08")
    if rela.get(0x649CC08) != 0x4402CD:
        raise ValueError("panic location relocation changed: 0x649cc08")
    msg_off = va_to_off(by_name, 0x9171A2)
    if data[msg_off:msg_off + 20] != b"Out of bounds access":
        raise ValueError("panic message changed")
    file_off = va_to_off(by_name, 0x4402CD)
    if data[file_off:file_off + 24] != b"base/src/l1_map/entry.rs":
        raise ValueError("panic file string changed")

    # packet references, exact
    record, claimed, _lines = _check_packet(PACKET)
    if claimed != fde:
        raise ValueError("Body reference changed")
    if (FDE_START, FDE_END) not in fde_set:
        raise ValueError("FDE range missing for grant_callers: %s..%s"
                         % (hex(FDE_START), hex(FDE_END)))
    for start_text, end_text in record["census"]["fde_ends"].items():
        if (int(start_text, 16), int(end_text, 16)) not in fde_set:
            raise ValueError(
                "caller FDE range missing in .eh_frame: %s..%s"
                % (start_text, end_text))

    # 66-site esi census: site bytes, xor bytes, rdi-writer
    # bytes, and the site set (re-derived below)
    rec_sites = record["sites"]
    if len(rec_sites) != 66:
        raise ValueError("site count changed: %d" % len(rec_sites))
    for entry in rec_sites:
        site = int(entry["site"], 16)
        want_site = bytes.fromhex(entry["site_bytes"])
        if data[TEXT_OFF(site):TEXT_OFF(site) + 6] != want_site:
            raise ValueError("site bytes changed: %s" % entry["site"])
        xor_addr = int(entry["xor_addr"], 16)
        if data[TEXT_OFF(xor_addr):TEXT_OFF(xor_addr) + 2] \
                != bytes.fromhex("31f6"):
            raise ValueError("site xor changed: %s" % entry["site"])
        w = int(entry["rdi_writer"], 16)
        want = bytes.fromhex(entry["rdi_writer_bytes"])
        if data[TEXT_OFF(w):TEXT_OFF(w) + len(want)] != want:
            raise ValueError("rdi writer changed: %s" % entry["site"])
        if entry["kind"] == "jmp" and entry["site"] != "0x4fb53e8":
            raise ValueError("unexpected jmp site: %s" % entry["site"])

    # caller census (slow pass)
    e8, got, got_calls, got_jmps, site_set = census(data, by_name)
    if e8 != 0 or got != 66 or got_calls != 65 or got_jmps != 1:
        raise ValueError(
            "GOT census changed: e8=%d got=%d calls=%d jmps=%d"
            % (e8, got, got_calls, got_jmps))
    if site_set != set(int(e["site"], 16) for e in rec_sites):
        raise ValueError("GOT site set changed vs records.json")

    # 58-site mov esi,1 census inside the 26 caller FDE ranges
    fde_ends = record["census"]["fde_ends"]
    mov_sites = []
    for fde_s in record["census"]["caller_fdes"]:
        start = int(fde_s, 16)
        end = int(fde_ends[fde_s], 16)
        blob = data[TEXT_OFF(start):TEXT_OFF(end)]
        if len(blob) != end - start:
            raise ValueError("caller FDE slice is truncated: %s" % fde_s)
        i = 0
        while True:
            j = blob.find(b"\xbe\x01\x00\x00\x00", i)
            if j < 0:
                break
            mov_sites.append(start + j)
            i = j + 1
    rec_mov = record["mov_esi_1_census"]["sites"]
    if len(mov_sites) != 58 or len(rec_mov) != 58:
        raise ValueError(
            "mov esi,1 count changed: scan=%d records=%d"
            % (len(mov_sites), len(rec_mov)))
    if set(mov_sites) != set(int(e["mov_site"], 16) for e in rec_mov):
        raise ValueError("mov esi,1 site set changed vs records.json")
    resolutions = record["mov_esi_1_census"]["got_resolutions"]
    for entry in rec_mov:
        mov_site = int(entry["mov_site"], 16)
        if data[TEXT_OFF(mov_site):TEXT_OFF(mov_site) + 5] \
                != b"\xbe\x01\x00\x00\x00":
            raise ValueError(
                "mov esi,1 bytes changed: %s" % entry["mov_site"])
        nxt = int(entry["next_addr"], 16)
        got_slot = int(entry["next_got"], 16)
        if got_slot == GRANT_SLOT:
            raise ValueError(
                "mov esi,1 feeds grant slot: %s" % entry["mov_site"])
        raw = data[TEXT_OFF(nxt):TEXT_OFF(nxt) + 6]
        if len(raw) != 6 or raw[0] != 0xFF or raw[1] != 0x15:
            raise ValueError(
                "mov esi,1 next call changed: %s" % entry["mov_site"])
        (disp,) = struct.unpack_from("<i", raw, 2)
        if nxt + 6 + disp != got_slot:
            raise ValueError(
                "mov esi,1 next GOT changed: %s" % entry["mov_site"])
        if rela.get(got_slot) != int(resolutions[entry["next_got"]], 16):
            raise ValueError(
                "mov esi,1 GOT resolution changed: %s"
                % entry["next_got"])

    return {
        "fde": {"start": hex(FDE_START), "end": hex(FDE_END),
                "bytes": FDE_BYTES, "body_sha256": BODY_SHA256,
                "ret": hex(RET_ADDR), "body_bytes": BODY_BYTES,
                "tail_bytes": TAIL_BYTES},
        "census": {"e8_callers": e8, "got_sites": got,
                   "got_calls": got_calls, "got_jmps": got_jmps,
                   "got_slot": "0x64e1000"},
        "esi_census": {"sites_with_esi_0": 66, "sites_with_esi_1": 0},
        "mov_esi_1_census": {"count": 58, "feeding_grant": 0},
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
              "node115_lu_grant_callers.py [binary-path]")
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
