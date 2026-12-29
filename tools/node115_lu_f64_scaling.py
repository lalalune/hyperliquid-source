#!/usr/bin/env python3
"""Verify the node #115 lu.rs f64-to-scaled-integer conversion packet.

Static only: the node binary is never executed. The checker pins the target
digest, the conversion and caller bodies, the two 4-entry dispatch tables,
the Location records (resolved through RELATIVE relocation addends), the
FDE records, the 4-member skeleton-family site pattern and call counts, and
the observed absence of direct references to the two contextual callers.

Every entry point reads through one validated identity reader
(below): the ELF section table, .eh_frame, .rela.dyn, the hex and
objdump exhibits, records.json and the MANIFEST are parsed exactly
in-process instead of by loose slices and text scraping (the old
verifier imported two helper modules for sections/FDEs, opened the
binary, packet and records by path following symlinks, accepted the
hex exhibits in any case/spacing/wrapping bytes.fromhex() would
take, read records.json with duplicate keys and float/bool/null
spellings aliased, checked only a handful of headline fields out of
it, never checked the MANIFEST, the stored objdumps, the frame
record bytes, the conversion-site bytes or the call-target FDEs,
and let a missing binary die with a traceback).  The exhibits are
the whole conversion FDE (0x15d5cb0..0x15d606b, 955 bytes, 235
strict instructions with 11 continuation lines excluded exactly as
recorded, 17 calls, 27 jumps, the single ret at 0x15d5fa6, 1 ud2)
and the whole caller-context FDE (0x15d6e00..0x15d6ee1, 225 bytes,
60 strict instructions, no continuations, 10 calls, 12 jumps, the
single ret at 0x15d6eba), plus the guard-context hex body
(0x15d6ef0..0x15d6fc4, 212 bytes, no stored objdump): their stored
objdump rows tile the ranges exactly and their byte columns match
the single-line lowercase hex exhibits (no trailing newline, as
recorded).  .rela.dyn is read in-process (60723 entries, duplicate
slots refused), the dispatch tables, Location records, skeleton
family (2/3/10/7 direct E8 calls, 22 total; conversion callers
0x15d5bc7 and 0x15d6e4c; no direct E8 to 0x15d6e00 or 0x15d5b00)
and call-target FDEs are checked exactly, and records.json must
match the recorded identity value for value.  verify(data=None),
main() and the _va_to_offset()/_rela_relative()/_fde_at()/
_read_cstr()/_location_at()/_lea_targets()/_e8_counts() helpers
keep their exact merged shapes and verdicts (including the merged
exact-int _va_to_offset guard, the truncated/conflicting
_rela_relative guards with identical duplicates still allowed, and
the duplicate-FDE _fde_at guard; main() fails closed when the
binary is absent and recomputes the MANIFEST digests), and the
eleven-entry MANIFEST (count updated 10 -> 11 for the appended
identity test; the tool entry digest updated for this reader) is
checked exactly.  Importing this module mutates nothing and reads
nothing.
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



SLUG = "RE-001-node115-lu-f64-scaling"
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / SLUG
PACKET_DIR = PACKET
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
BIN = TARGET
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SHA256 = SHA
_SHA_EXACT = SHA
BINARY_SIZE = 105896032
SIZE = BINARY_SIZE
TEXT_VA, TEXT_OFF, TEXT_LEN = 0x1419300, 0x1418300, 0x4FD7700
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8
EXPECT_RELA = 60723
CONVERSION_START = 0x15D5CB0
CALLER_START = 0x15D6E00
GUARD_START = 0x15D6EF0

OWNERS = {'conversion': (22895792,
                22896747,
                955,
                '1f95e20d63dd2cf0a6633a332a819d502b16a81c7d98f782c202f9f3c7129013',
                235,
                17150064,
                17028612,
                1582000),
 'caller_context': (22900224,
                    22900449,
                    225,
                    'f67421d347a9c24235ab5cde484e63496242931756f23f295e4792ac57bbf425',
                    60,
                    17150616,
                    17028612,
                    1582472),
 'guard_context': (22900464,
                   22900676,
                   212,
                   'e2216cdf32fe765abbb91798b77e4c2a7395777b567114eca2190a3aae06b373',
                   60,
                   17150668,
                   17028612,
                   1582520)}
EXHIBITS = {'conversion': (22895792, 22896747, 955, 235),
 'caller': (22900224, 22900449, 225, 60)}
HEX_FILES = {'conversion': 'conversion.hex',
 'caller_context': 'caller.hex',
 'guard_context': 'guard.hex'}
CALL_SITES = {'conversion': (22896305,
                22896449,
                22896483,
                22896502,
                22896515,
                22896558,
                22896571,
                22896584,
                22896599,
                22896654,
                22896669,
                22896676,
                22896702,
                22896715,
                22896730,
                22896735,
                22896741),
 'caller': (22900262,
            22900274,
            22900284,
            22900300,
            22900346,
            22900363,
            22900373,
            22900418,
            22900425,
            22900444)}
JUMPS = {'conversion': ((22895855, 22895925),
                (22895857, 22895925),
                (22895864, 22896526),
                (22895918, 22895964),
                (22895920, 22896609),
                (22895958, 22896609),
                (22895988, 22895997),
                (22895992, 22896293),
                (22896028, 22896149),
                (22896094, 22896127),
                (22896144, 22896293),
                (22896155, 22896275),
                (22896214, 22896254),
                (22896273, 22896293),
                (22896281, 22896607),
                (22896460, 22896522),
                (22896470, 22896491),
                (22896481, 22896508),
                (22896489, 22896508),
                (22896500, 22896508),
                (22896590, 22896660),
                (22896605, 22896660),
                (22896674, 22896707),
                (22896682, 22896686),
                (22896684, 22896686),
                (22896689, 22896707),
                (22896694, 22896712)),
 'caller': ((22900244, 22900378),
            (22900253, 22900290),
            (22900279, 22900434),
            (22900307, 22900396),
            (22900316, 22900378),
            (22900325, 22900378),
            (22900335, 22900354),
            (22900344, 22900369),
            (22900352, 22900369),
            (22900361, 22900369),
            (22900394, 22900290),
            (22900423, 22900434))}
RETS = {'conversion': (22896550,), 'caller': (22900410,)}
CONTINUATIONS = {'conversion': 11, 'caller': 0}
DISPATCH_TABLES = ((4626920,
  'f6c21601ccc51601bfc5160115c31601',
  ((0, 18268918, 22895838),
   (1, 18269644, 22896564),
   (2, 18269631, 22896551),
   (3, 18268949, 22895869))),
 (4626936,
  '27c31601d8c51601c9c516013fc51601',
  ((0, 18268967, 22895903),
   (1, 18269656, 22896592),
   (2, 18269641, 22896577),
   (3, 18269503, 22896439))))
LOCATION_RECORDS = ((104862344,
  4400833,
  'base/src/lu.rs',
  14,
  63,
  46,
  '00000000000000000e000000000000003f0000002e000000'),
 (104862416,
  4400833,
  'base/src/lu.rs',
  14,
  74,
  57,
  '00000000000000000e000000000000004a00000039000000'),
 (104862392,
  4400833,
  'base/src/lu.rs',
  14,
  75,
  5,
  '00000000000000000e000000000000004b00000005000000'),
 (104861328,
  4518316,
  '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs',
  72,
  962,
  23,
  '00000000000000004800000000000000c203000017000000'))
SKELETON_FAMILY = ((22895792,
  22896747,
  17150064,
  1582000,
  2,
  (22896293, 22896551, 22896564, 22896577, 22896592)),
 (22985696,
  22986651,
  17166536,
  1593464,
  3,
  (22986197, 22986455, 22986468, 22986481, 22986496)),
 (44632656,
  44633611,
  18283748,
  2448644,
  10,
  (44633157, 44633415, 44633428, 44633441, 44633456)),
 (46658400,
  46659355,
  18408560,
  2558132,
  7,
  (46658901, 46659159, 46659172, 46659185, 46659200)))
CENSUS_COUNTS = {22895792: 2, 22985696: 3, 44632656: 10, 46658400: 7}
CALL_TARGETS = {'compare_helper': (105777240, 97463600, 97463600, 97464303),
 'post_scale_helper': (105780128, 97460560, 97460560, 97460969),
 'once_helper': (105773552, 97025360, 97025360, 97025900),
 'drop_helper_a': (105774536, 97422752, 97422752, 97423553),
 'drop_helper_b': (105774520, 97421008, 97421008, 97421397)}
CONVERSION_SITE_BYTES = {22895838: 'f20f1003f20f1143',
 22895903: 'f2410f100631d266',
 22895964: '66480f7ec04889c1',
 22896056: 'b900ca9a3b4889f0',
 22896131: '81fa00ca9a3b400f',
 22896293: '488d0d0cb4e20448'}
MANIFEST_FILES = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'conversion.objdump.txt',
 'caller.objdump.txt',
 'conversion.hex',
 'caller.hex',
 'guard.hex',
 '../../../tools/node115_lu_f64_scaling.py',
 '../../../tests/test_node115_lu_f64_scaling.py',
 '../../../tests/test_node115_lu_f64_scaling_identity.py']
MANIFEST_NAMES = list(MANIFEST_FILES)
CONVERSION_CALLERS = (0x15D5BC7, 0x15D6E4C)
ABSENCE_TARGETS = (0x15D6E00, 0x15D5B00)
LU_SITE_PATTERN = ((75, 5), (63, 46), (63, 46), (74, 57), (74, 57))

_OWNERS_EXACT = {'conversion': (22895792,
                22896747,
                955,
                '1f95e20d63dd2cf0a6633a332a819d502b16a81c7d98f782c202f9f3c7129013',
                235,
                17150064,
                17028612,
                1582000),
 'caller_context': (22900224,
                    22900449,
                    225,
                    'f67421d347a9c24235ab5cde484e63496242931756f23f295e4792ac57bbf425',
                    60,
                    17150616,
                    17028612,
                    1582472),
 'guard_context': (22900464,
                   22900676,
                   212,
                   'e2216cdf32fe765abbb91798b77e4c2a7395777b567114eca2190a3aae06b373',
                   60,
                   17150668,
                   17028612,
                   1582520)}
_EXHIBITS_EXACT = {'conversion': (22895792, 22896747, 955, 235),
 'caller': (22900224, 22900449, 225, 60)}
_HEX_FILES_EXACT = {'conversion': 'conversion.hex',
 'caller_context': 'caller.hex',
 'guard_context': 'guard.hex'}
_CALL_SITES_EXACT = {'conversion': (22896305,
                22896449,
                22896483,
                22896502,
                22896515,
                22896558,
                22896571,
                22896584,
                22896599,
                22896654,
                22896669,
                22896676,
                22896702,
                22896715,
                22896730,
                22896735,
                22896741),
 'caller': (22900262,
            22900274,
            22900284,
            22900300,
            22900346,
            22900363,
            22900373,
            22900418,
            22900425,
            22900444)}
_JUMPS_EXACT = {'conversion': ((22895855, 22895925),
                (22895857, 22895925),
                (22895864, 22896526),
                (22895918, 22895964),
                (22895920, 22896609),
                (22895958, 22896609),
                (22895988, 22895997),
                (22895992, 22896293),
                (22896028, 22896149),
                (22896094, 22896127),
                (22896144, 22896293),
                (22896155, 22896275),
                (22896214, 22896254),
                (22896273, 22896293),
                (22896281, 22896607),
                (22896460, 22896522),
                (22896470, 22896491),
                (22896481, 22896508),
                (22896489, 22896508),
                (22896500, 22896508),
                (22896590, 22896660),
                (22896605, 22896660),
                (22896674, 22896707),
                (22896682, 22896686),
                (22896684, 22896686),
                (22896689, 22896707),
                (22896694, 22896712)),
 'caller': ((22900244, 22900378),
            (22900253, 22900290),
            (22900279, 22900434),
            (22900307, 22900396),
            (22900316, 22900378),
            (22900325, 22900378),
            (22900335, 22900354),
            (22900344, 22900369),
            (22900352, 22900369),
            (22900361, 22900369),
            (22900394, 22900290),
            (22900423, 22900434))}
_RETS_EXACT = {'conversion': (22896550,), 'caller': (22900410,)}
_CONTINUATIONS_EXACT = {'conversion': 11, 'caller': 0}
_DISPATCH_TABLES_EXACT = ((4626920,
  'f6c21601ccc51601bfc5160115c31601',
  ((0, 18268918, 22895838),
   (1, 18269644, 22896564),
   (2, 18269631, 22896551),
   (3, 18268949, 22895869))),
 (4626936,
  '27c31601d8c51601c9c516013fc51601',
  ((0, 18268967, 22895903),
   (1, 18269656, 22896592),
   (2, 18269641, 22896577),
   (3, 18269503, 22896439))))
_LOCATION_RECORDS_EXACT = ((104862344,
  4400833,
  'base/src/lu.rs',
  14,
  63,
  46,
  '00000000000000000e000000000000003f0000002e000000'),
 (104862416,
  4400833,
  'base/src/lu.rs',
  14,
  74,
  57,
  '00000000000000000e000000000000004a00000039000000'),
 (104862392,
  4400833,
  'base/src/lu.rs',
  14,
  75,
  5,
  '00000000000000000e000000000000004b00000005000000'),
 (104861328,
  4518316,
  '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs',
  72,
  962,
  23,
  '00000000000000004800000000000000c203000017000000'))
_SKELETON_FAMILY_EXACT = ((22895792,
  22896747,
  17150064,
  1582000,
  2,
  (22896293, 22896551, 22896564, 22896577, 22896592)),
 (22985696,
  22986651,
  17166536,
  1593464,
  3,
  (22986197, 22986455, 22986468, 22986481, 22986496)),
 (44632656,
  44633611,
  18283748,
  2448644,
  10,
  (44633157, 44633415, 44633428, 44633441, 44633456)),
 (46658400,
  46659355,
  18408560,
  2558132,
  7,
  (46658901, 46659159, 46659172, 46659185, 46659200)))
_CENSUS_COUNTS_EXACT = {22895792: 2, 22985696: 3, 44632656: 10, 46658400: 7}
_CALL_TARGETS_EXACT = {'compare_helper': (105777240, 97463600, 97463600, 97464303),
 'post_scale_helper': (105780128, 97460560, 97460560, 97460969),
 'once_helper': (105773552, 97025360, 97025360, 97025900),
 'drop_helper_a': (105774536, 97422752, 97422752, 97423553),
 'drop_helper_b': (105774520, 97421008, 97421008, 97421397)}
_CONVERSION_SITE_BYTES_EXACT = {22895838: 'f20f1003f20f1143',
 22895903: 'f2410f100631d266',
 22895964: '66480f7ec04889c1',
 22896056: 'b900ca9a3b4889f0',
 22896131: '81fa00ca9a3b400f',
 22896293: '488d0d0cb4e20448'}
_MANIFEST_FILES_EXACT = ['README.md',
 'EVIDENCE.md',
 'records.json',
 'conversion.objdump.txt',
 'caller.objdump.txt',
 'conversion.hex',
 'caller.hex',
 'guard.hex',
 '../../../tools/node115_lu_f64_scaling.py',
 '../../../tests/test_node115_lu_f64_scaling.py',
 '../../../tests/test_node115_lu_f64_scaling_identity.py']

EXPECTED_RECORDS = {'target': 'node #115',
 'target_size': 105896032,
 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
 'base': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
 'owners': [{'role': 'conversion',
             'start': '0x15d5cb0',
             'end': '0x15d606b',
             'file_offset': '0x15d4cb0',
             'bytes': 955,
             'sha256': '1f95e20d63dd2cf0a6633a332a819d502b16a81c7d98f782c202f9f3c7129013',
             'instructions': 235,
             'frames': {'fde': {'va': '0x105b070',
                                'bytes_hex': '5000000070da010038ac5700bb030000042f7312ff410e10420e18420e20420e28420e30410e38470ec00283078c068d058e048f03860203db020e38410e30420e28420e20420e18420e10410e08410ec0020000'},
                        'cie': {'va': '0x103d604',
                                'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000'},
                        'lsda': '0x1823b0'}},
            {'role': 'caller_context',
             'start': '0x15d6e00',
             'end': '0x15d6ee1',
             'file_offset': '0x15d5e00',
             'bytes': 225,
             'sha256': 'f67421d347a9c24235ab5cde484e63496242931756f23f295e4792ac57bbf425',
             'instructions': 60,
             'frames': {'fde': {'va': '0x105b298',
                                'bytes_hex': '3000000098dc010060bb5700e100000004df7212ff420e10420e18410e2083048e038f0202b10e18420e10420e08410e20000000'},
                        'cie': {'va': '0x103d604',
                                'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000'},
                        'lsda': '0x182588'}},
            {'role': 'guard_context',
             'start': '0x15d6ef0',
             'end': '0x15d6fc4',
             'file_offset': '0x15d5ef0',
             'bytes': 212,
             'sha256': 'e2216cdf32fe765abbb91798b77e4c2a7395777b567114eca2190a3aae06b373',
             'instructions': 60,
             'frames': {'fde': {'va': '0x105b2cc',
                                'bytes_hex': '50000000ccdc01001cbc5700d400000004db7212ff420e10420e18420e20410e28440e4083058c048e038f0202510e28410e20420e18420e10420e08410e40480e28410e20420e18420e10420e08430e40000000'},
                        'cie': {'va': '0x103d604',
                                'bytes_hex': '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000'},
                        'lsda': '0x1825b8'}}],
 'dispatch_tables': [{'tag_offset': '0x90',
                      'base': '0x4699e8',
                      'file_offset': '0x4699e8',
                      'raw_hex': 'f6c21601ccc51601bfc5160115c31601',
                      'entries': [{'index': 0,
                                   'offset': 18268918,
                                   'target': '0x15d5cde'},
                                  {'index': 1,
                                   'offset': 18269644,
                                   'target': '0x15d5fb4'},
                                  {'index': 2,
                                   'offset': 18269631,
                                   'target': '0x15d5fa7'},
                                  {'index': 3,
                                   'offset': 18268949,
                                   'target': '0x15d5cfd'}]},
                     {'tag_offset': '0x88',
                      'base': '0x4699f8',
                      'file_offset': '0x4699f8',
                      'raw_hex': '27c31601d8c51601c9c516013fc51601',
                      'entries': [{'index': 0,
                                   'offset': 18268967,
                                   'target': '0x15d5d1f'},
                                  {'index': 1,
                                   'offset': 18269656,
                                   'target': '0x15d5fd0'},
                                  {'index': 2,
                                   'offset': 18269641,
                                   'target': '0x15d5fc1'},
                                  {'index': 3,
                                   'offset': 18269503,
                                   'target': '0x15d5f37'}]}],
 'location_records': [{'slot': '0x6401288',
                       'file_offset': '0x63ff288',
                       'rela_addend': '0x4326c1',
                       'string': 'base/src/lu.rs',
                       'length': 14,
                       'line': 63,
                       'col': 46,
                       'raw_hex': '00000000000000000e000000000000003f0000002e000000'},
                      {'slot': '0x64012d0',
                       'file_offset': '0x63ff2d0',
                       'rela_addend': '0x4326c1',
                       'string': 'base/src/lu.rs',
                       'length': 14,
                       'line': 74,
                       'col': 57,
                       'raw_hex': '00000000000000000e000000000000004a00000039000000'},
                      {'slot': '0x64012b8',
                       'file_offset': '0x63ff2b8',
                       'rela_addend': '0x4326c1',
                       'string': 'base/src/lu.rs',
                       'length': 14,
                       'line': 75,
                       'col': 5,
                       'raw_hex': '00000000000000000e000000000000004b00000005000000'},
                      {'slot': '0x6400e90',
                       'file_offset': '0x63fee90',
                       'rela_addend': '0x44f1ac',
                       'string': '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs',
                       'length': 72,
                       'line': 962,
                       'col': 23,
                       'raw_hex': '00000000000000004800000000000000c203000017000000'}],
 'conversion_sites': [{'site': '0x15d5cde',
                       'arm': 'outer tag 0',
                       'source': '[rbx+0x0]',
                       'publishes_to': '[rbx+0x8]'},
                      {'site': '0x15d5d1f',
                       'arm': 'inner tag 0',
                       'source': '[rbx+0x10]'},
                      {'site': '0x15d5d5c',
                       'operation': 'exponent extract',
                       'encoding': 'shr 0x34 then and 0x7ff'},
                      {'site': '0x15d5db8',
                       'operation': 'scale',
                       'constant': 1000000000,
                       'constant_hex': '0x3b9aca00'},
                      {'site': '0x15d5e03',
                       'operation': 'carry guard',
                       'comparison': 'scaled == 1000000000 then carry'},
                      {'site': '0x15d5ea5',
                       'operation': 'post-scale helper call',
                       'location': 'base/src/lu.rs 75:5'}],
 'exponent_thresholds': ['0x3e0', '0x3ff', '0x433', '0x43f'],
 'output_span': {'start': '[rbx+0x18]', 'end': '[rbx+0x88]', 'bytes': 112},
 'tag_writes': {'offsets': ['0x88', '0x90'], 'values': [1, 2, 3]},
 'skeleton_family': [{'start': '0x15d5cb0',
                      'end': '0x15d606b',
                      'fde_va': '0x105b070',
                      'lsda_va': '0x1823b0',
                      'e8_calls': 2,
                      'lu_sites': ['0x15d5ea5',
                                   '0x15d5fa7',
                                   '0x15d5fb4',
                                   '0x15d5fc1',
                                   '0x15d5fd0']},
                     {'start': '0x15ebbe0',
                      'end': '0x15ebf9b',
                      'fde_va': '0x105f0c8',
                      'lsda_va': '0x185078',
                      'e8_calls': 3,
                      'lu_sites': ['0x15ebdd5',
                                   '0x15ebed7',
                                   '0x15ebee4',
                                   '0x15ebef1',
                                   '0x15ebf00']},
                     {'start': '0x2a90a50',
                      'end': '0x2a90e0b',
                      'fde_va': '0x116fce4',
                      'lsda_va': '0x255d04',
                      'e8_calls': 10,
                      'lu_sites': ['0x2a90c45',
                                   '0x2a90d47',
                                   '0x2a90d54',
                                   '0x2a90d61',
                                   '0x2a90d70']},
                     {'start': '0x2c7f360',
                      'end': '0x2c7f71b',
                      'fde_va': '0x118e470',
                      'lsda_va': '0x2708b4',
                      'e8_calls': 7,
                      'lu_sites': ['0x2c7f555',
                                   '0x2c7f657',
                                   '0x2c7f664',
                                   '0x2c7f671',
                                   '0x2c7f680']}],
 'direct_callers_of_conversion_instance': ['0x15d6e4c', '0x15d5bc7'],
 'call_targets': {'compare_helper': {'got_slot': '0x64e0858',
                                     'target': '0x5cf2d30',
                                     'fde': '0x5cf2d30..0x5cf2fef'},
                  'post_scale_helper': {'got_slot': '0x64e13a0',
                                        'target': '0x5cf2150',
                                        'fde': '0x5cf2150..0x5cf22e9'},
                  'once_helper': {'got_slot': '0x64df9f0',
                                  'target': '0x5c87d50',
                                  'fde': '0x5c87d50..0x5c87f6c'},
                  'drop_helper_a': {'got_slot': '0x64dfdc8',
                                    'target': '0x5ce8da0',
                                    'fde': '0x5ce8da0..0x5ce90c1'},
                  'drop_helper_b': {'got_slot': '0x64dfdb8',
                                    'target': '0x5ce86d0',
                                    'fde': '0x5ce86d0..0x5ce8855'}},
 'scope': 'Static mapping of one 955-byte f64-to-scaled-integer conversion '
          'instance, its two 4-entry dispatch tables, its lu.rs panic '
          'sites, and its 4-member instruction-skeleton family. No Rust '
          'reimplementation, no Duration-type proof, no caller-identity or '
          'full-component gate claim.'}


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
# and the eleven recorded MANIFEST entries.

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
        # an FDE byte count, 955.0 is not a conversion FDE byte total).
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
    """MANIFEST.sha256 identity: the eleven recorded entries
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
    _path(TARGET, "binary path")
    if Path(PACKET).name != SLUG \
            or SLUG != "RE-001-node115-lu-f64-scaling":
        raise ValueError("SLUG/PACKET table is not exact")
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
    if (CONVERSION_START, CALLER_START, GUARD_START) != (
            0x15D5CB0, 0x15D6E00, 0x15D6EF0):
        raise ValueError("owner start table is not exact")
    for table, exact, what in (
            (OWNERS, _OWNERS_EXACT, "OWNERS"),
            (EXHIBITS, _EXHIBITS_EXACT, "EXHIBITS"),
            (HEX_FILES, _HEX_FILES_EXACT, "HEX_FILES"),
            (CALL_SITES, _CALL_SITES_EXACT, "CALL_SITES"),
            (JUMPS, _JUMPS_EXACT, "JUMPS"),
            (RETS, _RETS_EXACT, "RETS"),
            (CONTINUATIONS, _CONTINUATIONS_EXACT, "CONTINUATIONS"),
            (DISPATCH_TABLES, _DISPATCH_TABLES_EXACT,
             "DISPATCH_TABLES"),
            (LOCATION_RECORDS, _LOCATION_RECORDS_EXACT,
             "LOCATION_RECORDS"),
            (SKELETON_FAMILY, _SKELETON_FAMILY_EXACT,
             "SKELETON_FAMILY"),
            (CENSUS_COUNTS, _CENSUS_COUNTS_EXACT, "CENSUS_COUNTS"),
            (CALL_TARGETS, _CALL_TARGETS_EXACT, "CALL_TARGETS"),
            (CONVERSION_SITE_BYTES, _CONVERSION_SITE_BYTES_EXACT,
             "CONVERSION_SITE_BYTES"),
            (MANIFEST_FILES, _MANIFEST_FILES_EXACT,
             "MANIFEST_FILES")):
        if table != exact:
            raise ValueError("%s table is not exact" % what)
    if MANIFEST_NAMES != MANIFEST_FILES:
        raise ValueError("MANIFEST_NAMES table is not exact")
    if list(OWNERS) != ["conversion", "caller_context",
                        "guard_context"]:
        raise ValueError("OWNERS names are not exact")
    for role, (lo, hi, nbytes, sha, ninsn, fde_va, cie_va,
               lsda) in OWNERS.items():
        _label(role, "owner role"); _range_pair(lo, hi, role)
        if nbytes != hi - lo or not _DIGEST_RE.match(sha):
            raise ValueError("owner counts are not exact: %s" % role)
        _int(ninsn, "owner instructions", 1, 1 << 32)
        for va in (fde_va, cie_va, lsda):
            _va(va, "frame address")
        if not TEXT_VA <= lo < hi <= TEXT_VA + TEXT_LEN:
            raise ValueError("owner is outside .text: %s" % role)
    if list(EXHIBITS) != ["conversion", "caller"]:
        raise ValueError("EXHIBITS names are not exact")
    for name, (lo, hi, nbytes, strict) in EXHIBITS.items():
        _label(name, "exhibit name"); _range_pair(lo, hi, name)
        if nbytes != hi - lo:
            raise ValueError("exhibit counts are not exact: %s" % name)
    if EXHIBITS["conversion"] != (
            OWNERS["conversion"][0], OWNERS["conversion"][1], 955,
            OWNERS["conversion"][4]) \
            or EXHIBITS["caller"] != (
                OWNERS["caller_context"][0],
                OWNERS["caller_context"][1], 225,
                OWNERS["caller_context"][4]):
        raise ValueError("exhibit/owner table is not exact")
    if CONTINUATIONS != {"conversion": 11, "caller": 0}:
        raise ValueError("continuation table is not exact")
    if {n: len(r) for n, r in CALL_SITES.items()} != {
            "conversion": 17, "caller": 10}:
        raise ValueError("call table is not exact")
    if {n: len(r) for n, r in JUMPS.items()} != {
            "conversion": 27, "caller": 12}:
        raise ValueError("jump table is not exact")
    if RETS != {"conversion": (0x15D5FA6,),
                "caller": (0x15D6EBA,)}:
        raise ValueError("ret table is not exact")
    for table, what in ((CALL_SITES, "call"), (JUMPS, "jump"),
                        (RETS, "ret")):
        if type(table) is not dict or set(table) != set(EXHIBITS):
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
            if sites != sorted(sites) \
                    or len(set(sites)) != len(sites):
                raise ValueError(what + " table is not exact")
    for base, raw_hex, entries in DISPATCH_TABLES:
        _va(base, "dispatch base")
        if type(raw_hex) is not str \
                or not re.fullmatch(r"[0-9a-f]{32}", raw_hex):
            raise ValueError("dispatch raw bytes are not exact")
        if [e[0] for e in entries] != [0, 1, 2, 3]:
            raise ValueError("dispatch indexes are not exact")
        for index, offset, target in entries:
            _int(offset, "dispatch offset", -(1 << 31), (1 << 31) - 1)
            _va(target, "dispatch target")
            if base + offset != target:
                raise ValueError("dispatch entry is not exact")
            shown = struct.unpack_from(
                "<i", bytes.fromhex(raw_hex), index * 4)[0]
            if shown != offset:
                raise ValueError("dispatch raw entry is not exact")
            if not OWNERS["conversion"][0] <= target \
                    < OWNERS["conversion"][1]:
                raise ValueError("dispatch target is outside "
                                 "conversion")
    for slot, addend, string, length, line, col, raw_hex \
            in LOCATION_RECORDS:
        _va(slot, "Location slot"); _va(addend, "Location addend")
        _label(string, "Location string")
        if length != len(string.encode("utf-8")):
            raise ValueError("Location length is not exact")
        _int(line, "Location line", 1, 1 << 32)
        _int(col, "Location col", 1, 1 << 32)
        raw = bytes.fromhex(raw_hex)
        if len(raw) != 24 or raw[:8] != bytes(8):
            raise ValueError("Location raw bytes are not exact")
        ln, packed = struct.unpack_from("<QQ", raw, 8)
        if ln != length or (packed & 0xFFFFFFFF) != line \
                or (packed >> 32) != col:
            raise ValueError("Location raw fields are not exact")
    if [f[0] for f in SKELETON_FAMILY] != [
            0x15D5CB0, 0x15EBBE0, 0x2A90A50, 0x2C7F360]:
        raise ValueError("skeleton family table is not exact")
    for start, end, fde_va, lsda, calls, sites in SKELETON_FAMILY:
        _range_pair(start, end, "family member")
        _va(fde_va, "family FDE"); _va(lsda, "family LSDA")
        _int(calls, "family calls", 0, 1 << 32)
        if CENSUS_COUNTS.get(start) != calls:
            raise ValueError("census count is not exact")
        if len(sites) != 5 or list(sites) != sorted(sites) \
                or any(not start <= s < end for s in sites):
            raise ValueError("family lu sites are not exact")
    if sum(CENSUS_COUNTS.values()) != 22:
        raise ValueError("census total is not exact")
    if CONVERSION_CALLERS != (0x15D5BC7, 0x15D6E4C) \
            or len(CONVERSION_CALLERS) != CENSUS_COUNTS[
                CONVERSION_START]:
        raise ValueError("conversion caller table is not exact")
    if ABSENCE_TARGETS != (0x15D6E00, 0x15D5B00):
        raise ValueError("absence table is not exact")
    for name, (slot, target, lo, hi) in CALL_TARGETS.items():
        _label(name, "call target name")
        _va(slot, "call target slot"); _range_pair(lo, hi, name)
        if target != lo:
            raise ValueError("call target FDE is not exact")
    for site, shown in CONVERSION_SITE_BYTES.items():
        _va(site, "conversion site")
        if not OWNERS["conversion"][0] <= site \
                < OWNERS["conversion"][1]:
            raise ValueError("conversion site is outside conversion")
        if type(shown) is not str \
                or not re.fullmatch(r"[0-9a-f]{16}", shown):
            raise ValueError("conversion site bytes are not exact")
    if (type(MANIFEST_FILES) is not list
            or len(MANIFEST_FILES) != 11
            or len(set(MANIFEST_FILES)) != 11 or any(
                type(name) is not str or not name
                for name in MANIFEST_FILES)):
        raise ValueError("MANIFEST_FILES table is not exact")


def _validate_records(rec):
    """Exact records identity: exact key sets and every recorded
    value, so a tampered dispatch, Location, family or census fact
    is refused instead of the old verifier reading only a handful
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
    _require(rec["target_sha256"] == BINARY_SHA256
             and rec["target_size"] == BINARY_SIZE
             and [o["role"] for o in rec["owners"]] == list(OWNERS)
             and sum(m["e8_calls"]
                     for m in rec["skeleton_family"]) == 22
             and rec["direct_callers_of_conversion_instance"]
             == [hex(s) for s in reversed(CONVERSION_CALLERS)],
             "records headline is not exact")
    return rec


def _hex_exhibit(raw, name, lo, hi):
    """Exact hex exhibit, as recorded: one lowercase unspaced hex
    line with no trailing newline, pinned length.  The old reader
    bytes.fromhex()ed a path-followed text read, so upper-case,
    spaced, wrapped and newline spellings all aliased the recorded
    spelling."""
    what = "%s.hex" % name
    raw = _data(raw, what)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not exact ASCII hex" % what) from exc
    if not re.fullmatch(r"[0-9a-f]+", text):
        raise ValueError(
            "%s is not one lowercase unspaced hex line" % what)
    claimed = bytes.fromhex(text)
    if len(claimed) != hi - lo:
        raise ValueError("%s length is not exact" % what)
    return claimed


def _stored_lines(packet, name):
    """Stored objdump exhibit lines, exact: one trailing newline,
    no carriage returns, read through the symlink-refusing reader.
    The old verifier never read the stored objdumps at all."""
    packet = _packet_dir(packet)
    what = "%s.objdump.txt" % name
    text = _decode_text(_read_file(packet / what, what), what)
    if not text.endswith("\n") or text.endswith("\n\n") \
            or "\r" in text:
        raise ValueError("%s ending is not exact" % what)
    return text[:-1].split("\n")


def _check_packet(packet):
    """Packet exhibit/records identity, without the binary:
    (records, {role: pinned bytes}, {exhibit: objdump lines})
    after exact validation.  The recorded totals are strict
    mnemonic counts: conversion 235 with its 11 continuation lines
    excluded exactly as recorded, caller 60 with none."""
    _validate_tables()
    packet = _packet_dir(packet)
    records = _validate_records(_read_records(
        _read_file(packet / "records.json", "records.json")))
    pinned = {}
    for role, (lo, hi, _nb, sha, _ninsn, _fde, _cie, _lsda) \
            in OWNERS.items():
        hex_name = HEX_FILES[role]
        claimed = _hex_exhibit(
            _read_file(packet / hex_name, hex_name),
            hex_name[:-4], lo, hi)
        _require(hashlib.sha256(claimed).hexdigest() == sha,
                 "%s digest is not exact" % hex_name)
        pinned[role] = claimed
    all_lines = {}
    for name, (lo, hi, _nb, strict) in EXHIBITS.items():
        role = "conversion" if name == "conversion" \
            else "caller_context"
        claimed = pinned[role]
        lines = _stored_lines(packet, name)
        addrs = _instruction_addrs(lines)
        cont = [line for line in lines if _CONT_RE.match(line)]
        _require(len(addrs) == strict
                 and len(cont) == CONTINUATIONS[name],
                 "%s.objdump.txt strict count is not exact" % name)
        rows = _exhibit_tuples(lines, lo, hi, claimed)
        _require(len(rows) == strict,
                 "%s.objdump.txt row count is not exact" % name)
        _require(min(addrs) == lo and addrs[-1] < hi,
                 "%s.objdump.txt does not span its FDE" % name)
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
        all_lines[name] = lines
    ud2s = [row for row in _exhibit_tuples(
        all_lines["conversion"], *EXHIBITS["conversion"][:2],
        pinned["conversion"]) if row[2] == "ud2"]
    _require(len(ud2s) == 1, "conversion ud2 guard is not exact")
    conv = pinned["conversion"]
    clo = OWNERS["conversion"][0]
    for site, shown in CONVERSION_SITE_BYTES.items():
        _require(conv[site - clo:site - clo + 8].hex() == shown,
                 "conversion site bytes are not exact at %#x" % site)
    # The 10^9 scale constant and carry-guard comparison, as bytes.
    _require(conv[0x15D5DB8 - clo:0x15D5DB8 - clo + 5].hex()
             == "b900ca9a3b"
             and conv[0x15D5E03 - clo:0x15D5E03 - clo + 6].hex()
             == "81fa00ca9a3b",
             "conversion scale constant is not exact")
    return records, pinned, all_lines


def _mapped_offset(sections, va, size, delta, what):
    """File offset of [va, va+size) through a section whose
    address/offset mapping is exactly the recorded delta; the old
    verifier trusted helper section dicts without checking the
    mapping any consulted address relied on."""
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


def _section_dicts(sections):
    """Merged helper shape: section dicts for the helpers below."""
    return [{"name": name, "type": typ, "address": addr,
             "offset": off, "size": size, "entsize": entsize}
            for name, (_nm, typ, addr, off, size, entsize)
            in sections.items()]


def _sec_field(sec, key, what):
    if type(sec) is not dict or key not in sec:
        raise ValueError("%s section is not exact" % what)
    return sec[key]


def _va_to_offset(data, secs, va):
    # Merged exact-int guard, preserved: a bool/float/str va was
    # coerced by the section comparisons, so a malformed address
    # could map into the wrong section instead of failing.
    if type(va) is not int:
        raise TypeError('_va_to_offset requires exact int va')
    _data(data, "image bytes")
    if type(secs) is not list and type(secs) is not tuple:
        raise ValueError("sections must be an exact list/tuple")
    for sec in secs:
        typ = _sec_field(sec, "type", "mapped")
        addr = _sec_field(sec, "address", "mapped")
        size = _sec_field(sec, "size", "mapped")
        off = _sec_field(sec, "offset", "mapped")
        for value, what in ((typ, "section type"),
                            (addr, "section address"),
                            (size, "section size"),
                            (off, "section offset")):
            _int(value, what, 0, _U64)
        if typ != 8 and addr <= va < addr + size:
            result = off + va - addr
            if not 0 <= result < len(data):
                raise ValueError(
                    "mapped offset is outside the image: %#x" % va)
            return result
    raise ValueError(f'No file mapping for VA {va:#x}')


def _rela_relative(data, secs):
    _data(data, "image bytes")
    if type(secs) is not list and type(secs) is not tuple:
        raise ValueError("sections must be an exact list/tuple")
    rela = [s for s in secs
            if type(s) is dict and s.get("name") == ".rela.dyn"]
    if len(rela) != 1:
        raise ValueError('Expected exactly one .rela.dyn section')
    sec = rela[0]
    off = _int(_sec_field(sec, "offset", ".rela.dyn"),
               ".rela.dyn offset", 0, _U64)
    size = _int(_sec_field(sec, "size", ".rela.dyn"),
                ".rela.dyn size", 0, _U64)
    if size % 24:
        # A trailing partial entry is not a relocation record;
        # floor-dividing the count would silently drop it.
        raise ValueError('Truncated .rela.dyn entry')
    if off > len(data) or size > len(data) - off:
        raise ValueError('.rela.dyn span is outside the image')
    out = {}
    for i in range(size // 24):
        slot, info, add = struct.unpack_from(
            '<QQq', data, off + i * 24)
        if info & 0xFFFFFFFF == 8:
            if slot in out and out[slot] != add:
                # Two RELATIVE records for one slot with
                # different addends: last-wins would let the
                # second record spell the Location string the
                # first one bound.
                raise ValueError(
                    f'Conflicting RELATIVE relocations for slot '
                    f'{slot:#x}')
            out[slot] = add
    return out


def _fde_at(fdes, start):
    """The unique FDE at start, or None; duplicates refuse.

    Building a {start: fde} dict lets a second FDE at a
    consulted start silently overwrite the first, so the
    frame/lsda checks below would bind whichever record
    came last instead of the unique extent.
    """
    if type(fdes) is not list and type(fdes) is not tuple:
        raise ValueError("FDEs must be an exact list/tuple")
    _va(start, "FDE start")
    matches = []
    for fde in fdes:
        if type(fde) is not dict or "start" not in fde:
            raise ValueError("FDE record is not exact")
        _va(fde["start"], "FDE start")
        if fde["start"] == start:
            matches.append(fde)
    if len(matches) > 1:
        raise ValueError(f'Duplicate FDE start {start:#x}')
    return matches[0] if matches else None


def _read_cstr(data, secs, va, limit=400):
    _int(limit, "string limit", 1, 1 << 32)
    off = _va_to_offset(data, secs, va)
    end = data.find(b'\x00', off, min(off + limit, len(data)))
    if end < 0:
        raise ValueError(f'Unterminated string at {va:#x}')
    return data[off:end].decode('utf-8')


def _location_at(data, secs, rel, slot):
    """Resolve a .data.rel.ro Location slot via its RELATIVE addend."""
    if type(rel) is not dict:
        raise ValueError("relocations must be an exact dict")
    _va(slot, "Location slot")
    addend = rel.get(slot)
    if addend is None:
        return None
    try:
        string = _read_cstr(data, secs, addend)
        off = _va_to_offset(data, secs, slot)
    except (ValueError, UnicodeDecodeError):
        return None
    if off + 24 > len(data):
        return None
    length, packed = struct.unpack_from('<QQ', data, off + 8)
    return (string, length, packed & 0xFFFFFFFF, packed >> 32)


def _lea_sites(data, secs, start, end):
    """(site, target) RIP-relative lea sites inside [start, end).

    Byte-pattern scan for 48 8d with modrm mod=00 rm=101; a site
    only counts when its displacement lands on a VA inside the
    binary.  Misaligned candidates that do not resolve to a
    recorded Location record are ignored by the callers.
    """
    _range_pair(start, end, "lea range")
    text_off = _va_to_offset(data, secs, start)
    if text_off + (end - start) > len(data):
        raise ValueError("lea range is outside the image")
    body = data[text_off:text_off + (end - start)]
    sites = []
    i = 0
    while True:
        j = body.find(b'\x48\x8d', i)
        if j < 0 or j + 7 > len(body):
            break
        modrm = body[j + 2]
        if (modrm >> 6) == 0 and (modrm & 0x07) == 0x05:
            disp = struct.unpack_from('<i', body, j + 3)[0]
            sites.append((start + j, start + j + 7 + disp))
        i = j + 2
    return sites


def _lea_targets(data, secs, start, end):
    """Resolve RIP-relative lea sites inside [start, end) to VAs."""
    return [target for _site, target
            in _lea_sites(data, secs, start, end)]


def _e8_sites(data, secs, wanted):
    """{target: [sites]} direct-E8 census over .text, exact."""
    _data(data, "image bytes")
    if type(secs) is not list and type(secs) is not tuple:
        raise ValueError("sections must be an exact list/tuple")
    if type(wanted) is not list and type(wanted) is not tuple:
        raise ValueError("census targets must be an exact list")
    for va in wanted:
        _va(va, "census target")
    text = [s for s in secs
            if type(s) is dict and s.get("name") == ".text"]
    if len(text) != 1:
        raise ValueError('Expected exactly one .text section')
    sec = text[0]
    off = _int(_sec_field(sec, "offset", ".text"),
               ".text offset", 0, _U64)
    size = _int(_sec_field(sec, "size", ".text"),
                ".text size", 0, _U64)
    addr = _int(_sec_field(sec, "address", ".text"),
                ".text address", 0, _U64)
    if off > len(data) or size > len(data) - off:
        raise ValueError(".text span is outside the image")
    body = data[off:off + size]
    sites = {va: [] for va in wanted}
    i = 0
    while True:
        j = body.find(b'\xe8', i)
        if j < 0 or j + 5 > len(body):
            break
        disp = struct.unpack_from('<i', body, j + 1)[0]
        tgt = addr + j + 5 + disp
        if tgt in sites:
            sites[tgt].append(addr + j)
        i = j + 1
    return sites


def _e8_counts(data, secs, wanted):
    return {va: len(sites)
            for va, sites in _e8_sites(data, secs, wanted).items()}


def _eh_frame_records(data, sections):
    """(CIEs by VA, FDE dicts) from .eh_frame, parsed in-process.

    The old verifier imported this from a helper module; here the
    CIE augmentation (zPLR: personality/LSDA/FDE encodings), FDE
    pcrel sdata4 starts, LSDA pointers and record tiling are all
    checked exactly, and a CIE/FDE record that does not tile the
    section raises instead of being skipped.
    """
    _data(data, "ELF image")
    if ".eh_frame" not in sections:
        raise ValueError("ELF image has no .eh_frame section")
    _nm, typ, base_va, off, size, _e = sections[".eh_frame"]
    if typ != 1:
        raise ValueError(".eh_frame is not PROGBITS")
    if off > len(data) or size > len(data) - off:
        raise ValueError(".eh_frame span is outside the image")
    frame = data[off:off + size]
    cies, fdes, pos, terminated = {}, [], 0, False
    while pos < len(frame):
        if pos + 4 > len(frame):
            raise ValueError(".eh_frame record header is truncated")
        length = struct.unpack_from("<I", frame, pos)[0]
        if length == 0:
            terminated = True
            if any(frame[pos:]):
                raise ValueError(
                    ".eh_frame terminator has trailing bytes")
            break
        if length == 0xFFFFFFFF:
            raise ValueError(
                ".eh_frame extended length is not exact here")
        if length < 4 or pos + 4 + length > len(frame):
            raise ValueError(".eh_frame record escapes the section")
        rec_end = pos + 4 + length
        cie_delta = struct.unpack_from("<I", frame, pos + 4)[0]
        rec_va = base_va + pos
        if cie_delta == 0:
            body = pos + 8
            if body >= rec_end:
                raise ValueError("CIE record is truncated")
            version = frame[body]
            body += 1
            if version != 1:
                raise ValueError("CIE version is not exact: %r"
                                 % version)
            aug_end = frame.find(b"\x00", body, rec_end)
            if aug_end < 0:
                raise ValueError("CIE augmentation is not "
                                 "NUL-terminated")
            try:
                aug = frame[body:aug_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    "CIE augmentation is not ASCII") from exc
            _text(aug, "CIE augmentation")
            if not aug.startswith("z") \
                    or len(set(aug)) != len(aug) \
                    or set(aug[1:]) - set("PLRbeS"):
                raise ValueError("CIE augmentation is not exact: %r"
                                 % aug)
            body = aug_end + 1
            _code, body = _uleb(frame, body)
            _data_align, body = _sleb(frame, body)
            body += 1  # version-1 return-address register byte
            if body > rec_end:
                raise ValueError("CIE record is truncated")
            alen, body = _uleb(frame, body)
            adata_end = body + alen
            if adata_end > rec_end:
                raise ValueError(
                    "CIE augmentation data escapes record")
            cie = {"va": rec_va, "augmentation": aug,
                   "fde_encoding": None, "lsda_encoding": None,
                   "personality_slot": None,
                   "bytes": frame[pos:rec_end]}
            q = body
            for ch in aug[1:]:
                if ch == "S":
                    continue
                if q >= adata_end:
                    raise ValueError(
                        "CIE augmentation data is truncated")
                enc = frame[q]
                q += 1
                if ch == "R":
                    if enc != 0x1B:
                        raise ValueError(
                            "CIE FDE encoding is not pcrel sdata4")
                    cie["fde_encoding"] = enc
                elif ch == "L":
                    if enc != 0x1B:
                        raise ValueError(
                            "CIE LSDA encoding is not pcrel sdata4")
                    cie["lsda_encoding"] = enc
                elif ch == "P":
                    if enc != 0x9B:
                        raise ValueError(
                            "CIE personality encoding is not exact")
                    if q + 4 > adata_end:
                        raise ValueError(
                            "CIE personality is truncated")
                    rel = struct.unpack_from("<i", frame, q)[0]
                    cie["personality_slot"] = (
                        base_va + q + rel)
                    q += 4
                elif ch == "b":
                    pass
                elif ch == "e":
                    q += 2
            if q != adata_end:
                raise ValueError("CIE augmentation length mismatch")
            if cie["fde_encoding"] is None:
                raise ValueError("CIE lacks an R pointer encoding")
            if rec_va in cies:
                raise ValueError("duplicate CIE at %#x" % rec_va)
            cies[rec_va] = cie
        else:
            cie_va = rec_va + 4 - cie_delta
            cie = cies.get(cie_va)
            if cie is None:
                raise ValueError(
                    "FDE at %#x names no preceding CIE" % rec_va)
            if pos + 16 > rec_end:
                raise ValueError("FDE record is truncated")
            field = pos + 8
            begin = struct.unpack_from("<i", frame, field)[0] \
                + base_va + field
            rng = struct.unpack_from("<I", frame, field + 4)[0]
            _range_pair(begin, begin + rng, "FDE range")
            q = field + 8
            alen, q = _uleb(frame, q)
            adata_end = q + alen
            if adata_end > rec_end:
                raise ValueError("FDE augmentation data escapes "
                                 "record")
            lsda = None
            if cie["lsda_encoding"] is not None:
                if q + 4 > adata_end:
                    raise ValueError("FDE LSDA is truncated")
                lsda = struct.unpack_from("<i", frame, q)[0] \
                    + base_va + q
                _va(lsda, "FDE LSDA")
                q += 4
            if q != adata_end:
                raise ValueError("FDE augmentation length mismatch")
            fdes.append({"fde": rec_va, "cie": cie_va,
                         "start": begin, "end": begin + rng,
                         "lsda": lsda,
                         "bytes": frame[pos:rec_end]})
        pos = rec_end
    if not terminated:
        raise ValueError(".eh_frame lacks a zero terminator")
    return cies, fdes


def _rel32_census_scan(text_bytes, text_va, opcode, target):
    """Every-position rel32 census over .text, bounds-safe."""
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
            if int(cont.group(1), 16) != addr + len(
                    byte_text.split(" ")):
                raise ValueError("objdump continuation does not "
                                 "tile: %r" % (ln,))
            lines[-1] = (addr, byte_text + " " + cont_bytes,
                         mnemonic)
            continue
        parsed = _parse_line(ln)
        if parsed is None:
            raise ValueError("objdump line is not an instruction: "
                             "%r" % (ln,))
        addr_text, byte_text, mnemonic, operands = parsed
        addr = int(addr_text, 16)
        if not start <= addr < stop:
            raise ValueError("objdump instruction outside the "
                             "range: %r" % (ln,))
        lines.append((addr, byte_text,
                      mnemonic + (" " + operands if operands else "")))
    if not lines:
        raise ValueError("objdump output has no instruction")
    return lines



def verify(data=None):
    """Merged shape: verify() reads TARGET, verify(bytes) checks
    those bytes; returns the records dict.  Semantic checks keep
    their merged messages and run before the exact records
    identity, so a tampered body/table/Location/family fact still
    fails at its own check."""
    _validate_tables()
    from_target = data is None
    if from_target:
        data = _read_file(TARGET, "binary")
    else:
        data = _data(data, "binary bytes")
    if len(data) != BINARY_SIZE \
            or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Node #115 digest mismatch')
    packet = _packet_dir(PACKET)
    record = _read_records(
        _read_file(packet / "records.json", "records.json"))
    _exact_keys(record, list(EXPECTED_RECORDS), "records")
    if record["target_sha256"] != SHA:
        raise ValueError('Record target changed')
    if record["target_size"] != len(data):
        raise ValueError('Record target size changed')
    sections = _sections(data)
    text = sections[".text"]
    if (text[2], text[3], text[4]) != (TEXT_VA, TEXT_OFF, TEXT_LEN):
        raise ValueError(".text slice is not the recorded slice")
    rela_sec = sections[".rela.dyn"]
    if (rela_sec[3], rela_sec[4], rela_sec[5]) != (
            RELA_OFF, RELA_SIZE, 24):
        raise ValueError(".rela.dyn slice is not exact")
    secs = _section_dicts(sections)
    cies, fdes = _eh_frame_records(data, sections)
    eh = sections[".eh_frame"]
    ranges = _parse_eh_frame(data[eh[3]:eh[3] + eh[4]], eh[2])
    if ranges != [(f["start"], f["end"]) for f in fdes]:
        raise ValueError(".eh_frame FDE ranges are not exact")
    # Consulted FDE starts resolve uniquely via _fde_at.
    try:
        # Pinned bodies and FDE records.
        hex_for_role = {'conversion': 'conversion.hex',
                        'caller_context': 'caller.hex',
                        'guard_context': 'guard.hex'}
        for owner in record['owners']:
            start, end = int(owner['start'], 16), int(owner['end'], 16)
            body = _hex_exhibit(
                _read_file(packet / hex_for_role[owner['role']],
                           hex_for_role[owner['role']]),
                hex_for_role[owner['role']][:-4], start, end)
            fde = _fde_at(fdes, start)
            if fde is None or fde['end'] != end:
                raise ValueError(
                    f"Exact FDE changed for {owner['role']}")
            if fde['fde'] != int(owner['frames']['fde']['va'], 16):
                raise ValueError(
                    f"FDE record VA changed for {owner['role']}")
            if fde['cie'] != int(owner['frames']['cie']['va'], 16):
                raise ValueError(
                    f"CIE record VA changed for {owner['role']}")
            if fde['lsda'] != int(owner['frames']['lsda'], 16):
                raise ValueError(
                    f"LSDA changed for {owner['role']}")
            if fde['bytes'].hex() != owner['frames']['fde'][
                    'bytes_hex']:
                raise ValueError(
                    f"FDE record bytes changed for {owner['role']}")
            cie = cies.get(fde['cie'])
            if cie is None or cie['bytes'].hex() != owner[
                    'frames']['cie']['bytes_hex']:
                raise ValueError(
                    f"CIE record bytes changed for {owner['role']}")
            if len(body) != owner['bytes'] or hashlib.sha256(
                    body).hexdigest() != owner['sha256']:
                raise ValueError(
                    f"Body reference changed for {owner['role']}")
            off = _va_to_offset(data, secs, start)
            if off != int(owner['file_offset'], 16):
                raise ValueError(
                    f"Body file offset changed for {owner['role']}")
            if data[off:off + len(body)] != body:
                raise ValueError(
                    f"Native body changed for {owner['role']}")

        # Dispatch tables: raw bytes and resolved targets.
        for table in record['dispatch_tables']:
            base = int(table['base'], 16)
            off = _va_to_offset(data, secs, base)
            if off != int(table['file_offset'], 16):
                raise ValueError(
                    f"Dispatch table offset changed at "
                    f"{table['base']}")
            raw = data[off:off + 16]
            if raw.hex() != table['raw_hex']:
                raise ValueError(
                    f"Dispatch table raw bytes changed at "
                    f"{table['base']}")
            for entry in table['entries']:
                value = struct.unpack_from(
                    '<i', raw, entry['index'] * 4)[0]
                if value != entry['offset'] or base + value != int(
                        entry['target'], 16):
                    raise ValueError(
                        f"Dispatch table entry changed at "
                        f"{table['base']}[{entry['index']}]")

        # Location records via RELATIVE addends.
        rel = _rela_relative(data, secs)
        for rec in record['location_records']:
            slot = int(rec['slot'], 16)
            if rel.get(slot) != int(rec['rela_addend'], 16):
                raise ValueError(
                    f"Location relocation changed for {rec['slot']}")
            if _read_cstr(data, secs, rel[slot]) != rec['string']:
                raise ValueError(
                    f"Location string changed for {rec['slot']}")
            off = _va_to_offset(data, secs, slot)
            if off != int(rec['file_offset'], 16):
                raise ValueError(
                    f"Location offset changed for {rec['slot']}")
            length, packed = struct.unpack_from('<QQ', data, off + 8)
            if length != rec['length'] or (
                    packed & 0xFFFFFFFF) != rec['line'] or (
                    packed >> 32) != rec['col']:
                raise ValueError(
                    f"Location fields changed for {rec['slot']}")
            if data[off:off + 24].hex() != rec['raw_hex']:
                raise ValueError(
                    f"Location raw bytes changed for {rec['slot']}")

        # Skeleton family: FDE extents, lu-site pattern, call counts.
        family = record['skeleton_family']
        wanted = [int(m['start'], 16) for m in family]
        sites_by_target = _e8_sites(data, secs, wanted)
        counts = {va: len(s) for va, s in sites_by_target.items()}
        for member in family:
            start, end = int(member['start'], 16), int(
                member['end'], 16)
            fde = _fde_at(fdes, start)
            if fde is None or fde['end'] != end:
                raise ValueError(
                    f"Family FDE changed for {member['start']}")
            if fde['fde'] != int(member['fde_va'], 16) or fde[
                    'lsda'] != int(member['lsda_va'], 16):
                raise ValueError(
                    f"Family frame record changed for "
                    f"{member['start']}")
            if counts[start] != member['e8_calls']:
                raise ValueError(
                    f"Family call count changed for "
                    f"{member['start']}")
            lu_sites, lu_lines = [], []
            for site, tgt in _lea_sites(data, secs, start, end):
                loc = _location_at(data, secs, rel, tgt)
                if loc is not None and loc[0] == 'base/src/lu.rs' \
                        and loc[1] == 14:
                    lu_sites.append(site)
                    lu_lines.append((loc[2], loc[3]))
            from collections import Counter
            if Counter(lu_lines) != Counter(
                    [(75, 5), (63, 46), (63, 46), (74, 57),
                     (74, 57)]):
                raise ValueError(
                    f"Family lu-site pattern changed for "
                    f"{member['start']}")
            if lu_sites != [int(s, 16) for s in member['lu_sites']]:
                raise ValueError(
                    f"Family lu sites changed for {member['start']}")
        if tuple(sites_by_target[CONVERSION_START]) != \
                CONVERSION_CALLERS:
            raise ValueError(
                "Direct callers of conversion instance changed")

        # Observed absence of direct E8 references to the
        # contextual callers.
        absence = _e8_counts(data, secs, [0x15d6e00, 0x15d5b00])
        if absence[0x15d6e00] or absence[0x15d5b00]:
            raise ValueError(
                'Unexpected direct caller appeared for a '
                'contextual caller')
    except (KeyError, TypeError, IndexError, struct.error) as exc:
        raise ValueError(
            "records.json structure is not exact: %r" % (exc,)
        ) from exc
    # Relocations in-process: count pinned, duplicate slots refused.
    entries = _rela_entries(data)
    if len(entries) != EXPECT_RELA:
        raise ValueError(".rela.dyn count is not exact")
    rows = {}
    for offset, info, addend in entries:
        if offset in rows:
            raise ValueError(".rela.dyn has duplicate offsets")
        rows[offset] = (info, addend)
    # Call-target FDEs and GOT slots, exact.
    for name, (slot, target, lo, hi) in CALL_TARGETS.items():
        fde = _fde_at(fdes, target)
        if fde is None or fde["end"] != hi:
            raise ValueError("call target FDE changed for %s" % name)
        info, addend = rows.get(slot, (None, None))
        if info is None:
            raise ValueError(
                "call target GOT slot has no relocation: %s" % name)
        if info & 0xFFFFFFFF == 8 and addend != target:
            raise ValueError(
                "call target GOT addend changed for %s" % name)
    # Stored objdumps regenerate exactly from the binary.  Only
    # when the bytes came from TARGET can objdump read them; a
    # caller-supplied image is checked against the exhibits in
    # _check_packet instead.
    _records, pinned, stored_lines = _check_packet(packet)
    if from_target:
        for name, (lo, hi, _nb, _strict) in EXHIBITS.items():
            role = "conversion" if name == "conversion" \
                else "caller_context"
            stored = [(int(a, 16), b.split(),
                       (mn + (" " + op if op else "")))
                      for a, b, mn, op in _exhibit_tuples(
                          stored_lines[name], lo, hi, pinned[role])]
            regen = [(a, b.split(), m) for a, b, m in
                     _regen_rows(str(TARGET), lo, hi)]
            if stored != regen:
                raise ValueError(
                    "%s objdump regeneration mismatch" % name)
    _validate_records(record)
    return record


def main():
    try:
        record = verify()
        count = _check_manifest(PACKET)
        if count != 11:
            raise ValueError("MANIFEST count %d != 11" % count)
    except (ValueError, AssertionError, OSError) as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        return 1
    owners = ', '.join(
        f"{o['role']} {o['start']}..{o['end']} ({o['bytes']}B)"
        for o in record['owners'])
    print(f'Verified node #115 lu.rs conversion packet: {owners}')
    print(f"Dispatch tables: {len(record['dispatch_tables'])} x 4 "
          f"entries; location records: "
          f"{len(record['location_records'])}; skeleton family: "
          f"{len(record['skeleton_family'])} members, "
          f"{sum(m['e8_calls'] for m in record['skeleton_family'])} "
          f"direct calls")
    return 0


if __name__ == '__main__':
    sys.exit(main())
