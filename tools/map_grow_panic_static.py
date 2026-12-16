#!/usr/bin/env python3
"""Settle the panic side of the S-map grow at 0x4742aa0.

The map-grow packet (tools/map_grow_static.py) reconstructed what the
grow at 0x4742aa0 does on the byte level and recorded, as its closing
open question, what a panic does to the records its in-place fixup marks
0x80.  The question decomposes into three checks, and this tool pins all
three against the boundary bodies, the landing pads and the frame
records:

(a) A landing pad in the grow's own frame.  The grow's FDE at 0xefd040
refers to the cluster-shared CIE at 0xca6ed8, whose augmentation string
is exactly 'zR': it declares neither a personality routine ('P') nor an
LSDA encoding ('L'), and the FDE carries no LSDA pointer.  It is the
only FDE covering 0x4742aa0..0x4743347 and no other FDE overlaps the
range, so no cleanup action of any kind runs in this frame during an
unwind.

(b) Reachability of the marked state by a panic.  The failure tail at
0x4743316 (panic formatter call at 0x4743329, allocation-error call at
0x4743337) is the body's only panic origin, and it is reachable from
exactly four branch sources, all pinned below: the three entry/sizing
checks that jump to the failure stub at 0x4742bd1 (0x4742ab7,
0x4742b5b, 0x4742b9f), the stub's own dispatch branch at 0x4742bd3, and
the null-allocation branch at 0x4742bfb, which lands at 0x474329b and
from there reaches only the tail's allocation-error half.  A raw scan
of the body's bytes for every rel8/rel32 branch to the stub or the
tail finds exactly those sites.  All of them sit before the path split:
no mark exists when any of them can fire, and after the split the
in-place path's only callee is memmove through its slot (0x4742f33)
while the fresh rehash loop and the in-place scan contain no call at
all (the call inventory is the six slot calls pinned below, owned by
the map-grow packet).  The marked state and a panic raised in or
through this frame therefore never coexist, so no drop owner is
needed.  The panic itself is not a process-level noreturn here: the
formatter at 0x1680e80 hands its message and location to the panic
implementation shim at 0x5c826c0 through slot 0x64e1f30, the cluster's
cleanup frames run under a live Rust personality (0x5cad7b0, bound by
the RELATIVE relocation in slot 0x64efa28 of the 'zPLR' CIE), and when
the unwind crosses the grow's frame it reaches the caller 0x474b620,
whose LSDA assigns the grow call site (0x474ba06) the pad at 0x474ba2e
-- which drops only the caller's own pending value and buffer.

(c) Why the sibling grow at 0x4743990 is different.  The sibling's
rehash calls its seeded SipHash callee at 0x4744490 once per record in
both paths (fresh call at 0x4743be4, in-place call at 0x4743d5d; the
callee is identified by the SipHash initial constants it mixes from
0x4522f0 and 0x4511c0).  A per-record call inside the marking window is
exactly what forces landing pads, and its LSDA (at 0x34c4f8) wires
them: the fresh-path range 0x4743bdf..0x4743be9 lands at 0x4743fc0,
which calls the free-pending-allocation helper at 0x4742680 with the
stack descriptor; the in-place range 0x4743d58..0x4743d62 lands at
0x4743fd5, which calls the marked-record cleanup at 0x47425c0; and the
cleanup call itself (range 0x4743fd8..0x4743fe2) lands at 0x4743fea,
the LSDA's only action-bearing pad, which calls the panic-in-cleanup
guard through slot 0x64df4c0 (body 0x1680cab, bound to the string
"panic in a destructor during cleanup").  This grow inlines FNV-1a in
both loops and calls nothing per record, so its frame needed no
personality and carries no LSDA.
"""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from elf_index import sections
from fde_extents import eh_frame_records
from foundation_millis import decode_export, require

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

OWNERS = {
    'map_grow': (0x4742aa0, 0x4743347,
                 'dddec9130ff0171ebc861ae72351d0e4d846e76cbbd9811c5bed'
                 '5d56d0ac4a67'),
    'sibling_grow': (0x4743990, 0x4743ff0,
                     'eeac52dec8e29f0c1c3084ba80545a9b551b44c69b974a60'
                     'f2220d564f961eef'),
    'marked_cleanup': (0x47425c0, 0x4742676,
                       'a27501e59ce2fa4fc610ed13d3da63c01ea578963bec73'
                       'd983d86b584a3e49e4'),
    'pad_helper': (0x4742680, 0x47426d1,
                   'da0038dfd88d2675f82db29375445a91dc3116e140ab87ae0'
                   '2e1c6eac7fb3401'),
}
BOUNDARIES = {
    'prev_body': (0x4742850, 0x4742958,
                  '19805cd457f128d16f1325f9b077f925f5dde1d5246cb637'
                  '4881910ed5b03288'),
    'whole_map_drop': (0x4742960, 0x4742a93,
                       '1aae44edc7f846da821541c9455706506403ae72981926'
                       'a7927dd0aa0a3069e1'),
    'next_body': (0x4743350, 0x474398c,
                  'bc09ee782d62721d2cbc93cc2e52d6f447caebbf7ef36da1'
                  '9f5ae89cfef84ae4'),
    'map_insert': (0x474b620, 0x474ba5d,
                   'f6d9ca4362a1a81c592c33e5e75d6522a738b71a143b4c6b9'
                   'bcb0b1739cd6658'),
    'sibling_hasher': (0x4744490, 0x47445fb,
                       'a63e8df74f90feb19a2edfb54c63f81974bac2b7c325c3'
                       '63bc7fe23f9c757f62'),
    'insert_value_drop': (0x474ac30, 0x474ac5d,
                          'a40c63266a40637f39a94b76a535c5f934ad1679a466'
                          '075465f8f8871e569c87'),
}
SHIMS = {
    'rust_personality': (0x5cad7b0, 0x5cadd4f,
                         'fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee'
                         '91059e8b3679ec92d677'),
    'panic_formatter': (0x1680e80, 0x1680eac,
                        '28fc3434a04bb9e49d5a0164306a5c31abf6bce26425'
                        'd99d27031ac1c9beb2e3'),
    'panic_impl_shim': (0x5c826c0, 0x5c826dd,
                        'ae57c1f06e3254ce7cd3518d42154be71831103b748b6'
                        'f19f74cacc64c5fb766'),
    'alloc_error_adapter': (0x141e251, 0x141e264,
                            '8443a2a6c5074055f5abdf1b4b2041c6434ff00ba2'
                            '3ebfcb33a91176170035b9'),
    'alloc_handler_shim': (0x5c827a0, 0x5c827b3,
                           '0c812a743791010c3c3ec26bb02400d2081851a700c'
                           '58237af89161da151228e'),
    'cleanup_guard': (0x1680cab, 0x1680cbf,
                      '7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d9'
                      '1d8fb1e50be9846e7'),
    'guard_panic_entry': (0x1680e40, 0x1680e5e,
                          '8506c2e60ef3206c2566cee1c87d5709e1a0b465109'
                          '4519c2d07355a9deec427'),
}

ZR_CIE = 0xca6ed8
ZPLR_CIE = 0x103d604
PERSONALITY_SLOT = 0x64efa28
UNWIND_RESUME = 0x63f0a50

# Relocation-derived slot bindings this packet relies on: every value
# is read back out of .rela.dyn at analysis time; nothing here is
# trusted without that read.
SLOT_BINDINGS = {
    0x64df4a0: 0x635de30,   # dealloc shim (map-grow packet)
    0x64df490: 0x141e251,   # allocation-error adapter
    0x64df6b8: 0x1680e80,   # panic formatter
    0x64df4c0: 0x1680cab,   # panic-in-cleanup guard
    0x64df6a8: 0x5c827a0,   # allocation handler shim
    0x64e1f28: 0x1680e40,   # guard's panic entry
    0x64e1f30: 0x5c826c0,   # panic implementation shim
    PERSONALITY_SLOT: 0x5cad7b0,
}
# GLOB_DAT slots the personality reads through, bound by symbol name.
ACCESSOR_SLOTS = {
    0x64eca58: '_Unwind_GetLanguageSpecificData',
    0x64eca60: '_Unwind_GetIPInfo',
    0x64eca68: '_Unwind_GetRegionStart',
}

GUARD_STRING_VA = 0x46e9bd
GUARD_STRING = b'panic in a destructor during cleanup'
PANIC_MESSAGE_VA = 0x49bd80
PANIC_MESSAGE = b'Hash table capacity overflow'

# The SipHash initial-constant blocks the sibling's hasher mixes: the
# four IV words of the string "somepseudorandomlygeneratedbytes", read
# as two 16-byte vectors.
SIPHASH_CONST_A = (0x4522f0, '75657370656d6f736172656e6567796c')
SIPHASH_CONST_B = (0x4511c0, '6d6f646e61726f647365747962646574')

# Call-site tables, decoded from each LSDA blob: (range start, range
# length, landing pad or 0, action).  Addresses are absolute.
SIBLING_LSDA_VA = 0x34c4f8
SIBLING_LSDA_SHA256 = ('3533100047f67ca002e96d6c230f3bec06297b95d72'
                       'cf23b5fd79031b5ea1087')
SIBLING_LSDA_ENTRIES = [
    (0x4743990, 0x24f, 0, 0),
    (0x4743bdf, 0xa, 0x4743fc0, 0),
    (0x4743be9, 0x16f, 0, 0),
    (0x4743d58, 0xa, 0x4743fd5, 0),
    (0x4743d62, 0x276, 0, 0),
    (0x4743fd8, 0xa, 0x4743fea, 1),
    (0x4743fe2, 0xe, 0, 0),
]
INSERT_LSDA_VA = 0x34caf4
INSERT_LSDA_SHA256 = ('f7779adae3e80355c13d4a1a156d4d089fdaf7a4320d33'
                      'e04ff22060062e0b6b')
INSERT_LSDA_ENTRIES = [
    (0x474b620, 0x3ce, 0, 0),
    (0x474b9ee, 0x23, 0x474ba2e, 0),
    (0x474ba31, 0xa, 0x474ba57, 1),
    (0x474ba3b, 0x22, 0, 0),
]
GROW_CALL_SITES = 0x474ba06  # inside the insert range that has a pad

# The grow's complete call inventory: six slot calls and no others
# (owned and pinned instruction-by-instruction by the map-grow packet;
# the sites are re-pinned here because the reachability verdict rests
# on them).
GROW_SLOT_CALLS = {
    0x4742bf2: (0x64df480, 'alloc'),
    0x4742c34: (0x64df750, 'memset'),
    0x4742f33: (0x64df568, 'memmove'),
    0x4743301: (0x64df4a0, 'dealloc'),
    0x4743329: (0x64df6b8, 'panic formatter'),
    0x4743337: (0x64df490, 'allocation error'),
}
# Every branch in the grow body whose target is the failure stub
# (0x4742bd1) or the failure tail (0x4743316): site -> target.
STUB = 0x4742bd1
TAIL = 0x4743316
FAILURE_BRANCHES = {
    0x4742ab7: STUB,
    0x4742b5b: STUB,
    0x4742b9f: STUB,
    0x4742bd3: TAIL,
}
NULL_BRANCH = 0x4742bfb       # je to the null-allocation block
NULL_BLOCK = 0x474329b
PATH_SPLIT = 0x4742c24        # fresh/in-place split (map-grow packet)

# Direct-call censuses over the whole .text.
DIRECT_CALL_CENSUS = {
    0x47425c0: [0x4743fdd],               # cleanup <- sibling pad only
    0x4742680: [0x4743fc8],               # helper <- sibling pad only
    0x4744490: [0x4743be4, 0x4743d5d,     # sibling hasher <- 6 sites
                0x4748984, 0x47491b3,
                0x474a1c3, 0x474ba7e],
}

PINS = [
    # The failure stub and its entry branches.
    (0x4742ab7, '0f8214010000', 'checked-add jb to the failure stub'),
    (0x4742b5b, '7774', 'capacity-cap ja to the failure stub'),
    (0x4742b9f, '7030', 'size-overflow jo to the failure stub'),
    (STUB, '84db', 'stub tests the fallibility byte'),
    (0x4742bd3, '0f853d070000', 'stub jne to the failure tail head'),
    # The null-allocation wiring on the fresh path.
    (NULL_BRANCH, '0f849a060000', 'null allocation je to the null block'),
    (NULL_BLOCK, '84db', 'null block tests the fallibility byte'),
    (0x474329d, '0f858c000000', 'null block jne into the tail half'),
    (0x47432a3, 'b810000000', 'null block loads the empty-table tag'),
    # The failure tail itself.
    (TAIL, '488d3d638ad5fb', 'tail loads the capacity-overflow message'),
    (0x4743324, 'be39000000', 'tail loads the message length 0x39'),
    # The sibling's per-record hasher calls.
    (0x4744490, '534883ec60f30f6f07', 'hasher prologue mixes a record'),
    # The sibling's landing pads.
    (0x4743fc0, '4889c3', 'fresh pad saves the exception object'),
    (0x4743fc3, '488d7c2420', 'fresh pad loads the stack descriptor'),
    (0x4743fd5, '4889c3', 'in-place pad saves the exception object'),
    (0x4743fd8, '488d7c2420', 'in-place pad loads the map descriptor'),
    # The insert's landing pads.
    (0x474ba2e, '4889c3', 'insert pad saves the exception object'),
    (0x474ba31, '488b7c2410', 'insert pad loads the pending value'),
    # The personality's phase check.
    (0x5cad7c6, '83ff01', 'personality tests for the search phase'),
    # The cleanup guard's string load.
    (0x1680caf, '488d3d07dddefe', 'guard loads its panic string'),
    (0x1680cb6, '6a24', 'guard loads the string length 0x24'),
]
DIRECT_CALL_PINS = [
    (0x4743fc8, 0x4742680, 'fresh pad calls the pad helper'),
    (0x4743fdd, 0x47425c0, 'in-place pad calls the marked cleanup'),
    (0x4743be4, 0x4744490, 'sibling fresh path calls the hasher'),
    (0x4743d5d, 0x4744490, 'sibling in-place path calls the hasher'),
    (0x474ba36, 0x474ac30, 'insert pad drops the pending value'),
]
SLOT_CALL_PINS = [
    (0x4743fd0, UNWIND_RESUME, 'fresh pad resumes the unwind'),
    (0x4743fe5, UNWIND_RESUME, 'in-place pad resumes the unwind'),
    (0x474ba52, UNWIND_RESUME, 'insert pad resumes the unwind'),
    (0x4743fea, 0x64df4c0, 'guard pad calls through the guard slot'),
    (0x474ba49, 0x64df4a0, 'insert pad frees through the dealloc slot'),
    (0x474ba57, 0x64df4c0, 'insert guard pad calls the guard slot'),
    (0x1680cb9, 0x64e1f28, 'guard calls its panic entry slot'),
    (0x1680ea6, 0x64e1f30, 'formatter calls the panic-impl slot'),
    (0x141e25e, 0x64df6a8, 'adapter calls the alloc-handler slot'),
    (0x5cad7df, 0x64eca58, 'personality reads the LSDA accessor slot'),
    (0x5cad7f6, 0x64eca60, 'personality reads the IP-info slot'),
    (0x5cad80a, 0x64eca68, 'personality reads the region-start slot'),
]
WINDOWS = [
    ('grow_failure_entry_objdump.txt', 0x4742aa0, 0x4742c40,
     [0x4742ab7, 0x4742b5b, 0x4742b9f, STUB, 0x4742bf2, NULL_BRANCH,
      0x4742c34]),
    ('grow_install_tail_objdump.txt', 0x4743290, 0x4743347,
     [NULL_BLOCK, 0x4743301, TAIL, 0x4743329, 0x4743337]),
    ('sibling_hash_call_fresh_objdump.txt', 0x4743bc8, 0x4743bf0,
     [0x4743bdf, 0x4743be4]),
    ('sibling_hash_call_inplace_objdump.txt', 0x4743d50, 0x4743d70,
     [0x4743d58, 0x4743d5d]),
    ('sibling_pads_objdump.txt', 0x4743f80, 0x4743ff0,
     [0x4743f8f, 0x4743fc0, 0x4743fc8, 0x4743fd0, 0x4743fd5, 0x4743fdd,
      0x4743fe5, 0x4743fea]),
    ('insert_pads_objdump.txt', 0x474ba2e, 0x474ba5d,
     [0x474ba36, 0x474ba49, 0x474ba52, 0x474ba57]),
    ('pad_helper_objdump.txt', 0x4742680, 0x47426d1,
     [0x4742680, 0x47426ca]),
    ('panic_guard_objdump.txt', 0x1680cab, 0x1680cc0,
     [0x1680cab, 0x1680cb9]),
    ('panic_fmt_objdump.txt', 0x1680e80, 0x1680ead,
     [0x1680e80, 0x1680ea6]),
]


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_dict(ACCESSOR_SLOTS, "accessor slots")
    _exact_pinned(ACCESSOR_SLOTS, "accessor slots")
    _exact_dict(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_dict(DIRECT_CALL_CENSUS, "direct call census")
    _exact_pinned(DIRECT_CALL_CENSUS, "direct call census")
    _exact_list(DIRECT_CALL_PINS, "direct call pins")
    _exact_pinned(DIRECT_CALL_PINS, "direct call pins")
    _exact_dict(FAILURE_BRANCHES, "failure branches")
    _exact_pinned(FAILURE_BRANCHES, "failure branches")
    _exact_int(GROW_CALL_SITES, "grow call sites", 1 << 512, -(1 << 512))
    _exact_dict(GROW_SLOT_CALLS, "grow slot calls")
    _exact_pinned(GROW_SLOT_CALLS, "grow slot calls")
    _exact_bytes(GUARD_STRING, "guard string")
    _exact_int(GUARD_STRING_VA, "guard string va", 1 << 512, -(1 << 512))
    _exact_list(INSERT_LSDA_ENTRIES, "insert lsda entries")
    _exact_pinned(INSERT_LSDA_ENTRIES, "insert lsda entries")
    _exact_str(INSERT_LSDA_SHA256, "insert lsda sha256")
    _exact_int(INSERT_LSDA_VA, "insert lsda va", 1 << 512, -(1 << 512))
    _exact_int(NULL_BLOCK, "null block", 1 << 512, -(1 << 512))
    _exact_int(NULL_BRANCH, "null branch", 1 << 512, -(1 << 512))
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_bytes(PANIC_MESSAGE, "panic message")
    _exact_int(PANIC_MESSAGE_VA, "panic message va", 1 << 512, -(1 << 512))
    _exact_int(PATH_SPLIT, "path split", 1 << 512, -(1 << 512))
    _exact_int(PERSONALITY_SLOT, "personality slot", 1 << 512, -(1 << 512))
    _exact_list(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_dict(SHIMS, "shims")
    _exact_pinned(SHIMS, "shims")
    _exact_list(SIBLING_LSDA_ENTRIES, "sibling lsda entries")
    _exact_pinned(SIBLING_LSDA_ENTRIES, "sibling lsda entries")
    _exact_str(SIBLING_LSDA_SHA256, "sibling lsda sha256")
    _exact_int(SIBLING_LSDA_VA, "sibling lsda va", 1 << 512, -(1 << 512))
    _exact_tuple(SIPHASH_CONST_A, "siphash const a")
    _exact_pinned(SIPHASH_CONST_A, "siphash const a")
    _exact_tuple(SIPHASH_CONST_B, "siphash const b")
    _exact_pinned(SIPHASH_CONST_B, "siphash const b")
    _exact_dict(SLOT_BINDINGS, "slot bindings")
    _exact_pinned(SLOT_BINDINGS, "slot bindings")
    _exact_list(SLOT_CALL_PINS, "slot call pins")
    _exact_pinned(SLOT_CALL_PINS, "slot call pins")
    _exact_int(STUB, "stub", 1 << 512, -(1 << 512))
    _exact_int(TAIL, "tail", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(UNWIND_RESUME, "unwind resume", 1 << 512, -(1 << 512))
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")
    _exact_int(ZPLR_CIE, "zplr cie", 1 << 512, -(1 << 512))
    _exact_int(ZR_CIE, "zr cie", 1 << 512, -(1 << 512))

def _sections(data):
    _exact_image_data(data, "data")
    secs = {}
    for section in sections(data):
        secs.setdefault(section['name'], section)
    return secs


def _reader(secs, data):
    _exact_secs_map(secs)
    _exact_image_data(data, "data")
    def read(va, count):
        for name in ('.text', '.eh_frame', '.rodata', '.gcc_except_table',
                     '.data.rel.ro', '.data'):
            section = secs.get(name)
            if section is None:
                continue
            start = section['address']
            if section['type'] != 8 and start <= va < start + section['size']:
                offset = section['offset'] + va - start
                return offset, data[offset:offset + count]
        raise ValueError(f'address {va:#x} is not file-backed')
    return read


def _relocations(secs, data):
    _exact_secs_map(secs)
    _exact_image_data(data, "data")
    rela = secs['.rela.dyn']
    out = {}
    for offset in range(rela['offset'], rela['offset'] + rela['size'], 24):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, offset)
        out[r_offset] = (r_info & 0xffffffff, r_addend, r_info >> 32)
    return out


def _dynsym_names(secs, data):
    _exact_secs_map(secs)
    _exact_image_data(data, "data")
    dynsym, dynstr = secs['.dynsym'], secs['.dynstr']
    names = []
    for index in range(dynsym['size'] // 24):
        st_name, _info, _other, _shndx, _value, _size = \
            struct.unpack_from('<IBBHQQ', data,
                               dynsym['offset'] + index * 24)
        end = data.index(b'\0', dynstr['offset'] + st_name)
        names.append(data[dynstr['offset'] + st_name:end].decode())
    return names


def _slot_bytes(site, slot):
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    disp = slot - (site + 6)
    return b'\xff\x15' + struct.pack('<i', disp)


def _direct_call(site, target):
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    return b'\xe8' + struct.pack('<i', target - (site + 5))


def _branch_to(read, start, body):
    """Every rel8/rel32 branch in the body whose target is the failure
    stub or the failure tail, found by a raw byte scan.  The scan runs
    over raw bytes, so it can in principle report a byte pattern inside
    another instruction; on this body it returns exactly the four
    instruction sites the disassembly shows, and the caller pins each
    site's full encoding, so a false candidate fails the comparison."""
    _exact_callable(read, "read")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    if type(body) not in (bytes, bytearray, memoryview):
        raise ValueError("body must be an exact bytes-like buffer")
    found = {}
    for i in range(len(body) - 1):
        va = start + i
        opcode = body[i]
        target = None
        if opcode in (0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
                      0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
                      0xeb):
            disp = struct.unpack_from('<b', body, i + 1)[0]
            target = va + 2 + disp
        elif opcode == 0x0f and i + 5 < len(body) and \
                0x80 <= body[i + 1] <= 0x8f:
            disp = struct.unpack_from('<i', body, i + 2)[0]
            target = va + 6 + disp
            if target in (STUB, TAIL):
                found[va] = target
            continue
        elif opcode == 0xe9 and i + 4 < len(body):
            disp = struct.unpack_from('<i', body, i + 1)[0]
            target = va + 5 + disp
        if target in (STUB, TAIL):
            found[va] = target
    return found


def _uleb(blob, pos):
    if type(blob) not in (bytes, bytearray, memoryview):
        raise ValueError("blob must be an exact bytes-like buffer")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    result, shift = 0, 0
    while True:
        byte = blob[pos]
        pos += 1
        result |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def _decode_lsda(read, lsda_va, fde_start):
    """Decode one LSDA under the exact header shape the cluster's two
    tables use (lpstart omitted, ttype encoding 0x9b, call-site
    encoding uleb128); anything else fails closed."""
    _exact_callable(read, "read")
    _exact_int(lsda_va, "lsda_va", 1 << 512, -(1 << 512))
    _exact_int(fde_start, "fde_start", 1 << 512, -(1 << 512))
    _off, blob = read(lsda_va, 0x80)
    pos = 0
    lp_enc = blob[pos]
    pos += 1
    if lp_enc != 0xff:
        raise ValueError('unexpected LSDA lpstart encoding')
    tt_enc = blob[pos]
    pos += 1
    if tt_enc != 0x9b:
        raise ValueError('unexpected LSDA ttype encoding')
    tt_base_off, pos = _uleb(blob, pos)
    tt_base = lsda_va + pos + tt_base_off
    cs_enc = blob[pos]
    pos += 1
    if cs_enc != 0x01:
        raise ValueError('unexpected LSDA call-site encoding')
    cs_len, pos = _uleb(blob, pos)
    header_end = pos
    entries = []
    end = header_end + cs_len
    while pos < end:
        start_off, pos = _uleb(blob, pos)
        length, pos = _uleb(blob, pos)
        pad_off, pos = _uleb(blob, pos)
        action, pos = _uleb(blob, pos)
        entries.append((fde_start + start_off, length,
                        fde_start + pad_off if pad_off else 0, action))
    if pos != end:
        raise ValueError('LSDA call-site table overruns its length')
    action_table = lsda_va + end
    raw = blob[:tt_base - lsda_va]
    return {
        'lsda': hex(lsda_va),
        'lpstart_encoding': lp_enc,
        'ttype_encoding': tt_enc,
        'ttype_base': hex(tt_base),
        'call_site_encoding': cs_enc,
        'call_site_table_bytes': cs_len,
        'action_table': hex(action_table),
        'action_table_head_hex': blob[end:end + 2].hex(),
        'raw_bytes_hex': raw.hex(),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'entries': [{'start': hex(s), 'length': ln,
                     'landing_pad': hex(p) if p else None,
                     'action': a} for s, ln, p, a in entries],
    }, entries


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    digest = hashlib.sha256(data).hexdigest()
    require(digest == SHA, 'node115 digest drift')
    secs = _sections(data)
    read = _reader(secs, data)
    relocations = _relocations(secs, data)
    dynsym = _dynsym_names(secs, data)
    _cies, fde_list = eh_frame_records(data)
    fdes = {(f['start'], f['end']): f for f in fde_list}

    def frame_records(a, b, sha, role):
        if (a, b) not in fdes:
            raise ValueError(f'{role} scope FDE changed')
        offset, raw = read(a, b - a)
        body_digest = hashlib.sha256(raw).hexdigest()
        if body_digest != sha:
            raise ValueError(f'{role} body changed')
        rec = fdes[(a, b)]
        records = {}
        for kind in ('fde', 'cie'):
            va = rec[kind]
            n = struct.unpack('<I', read(va, 4)[1])[0] + 4
            records[kind] = {'va': hex(va),
                             'bytes_hex': read(va, n)[1].hex()}
        row = {'role': role, 'start': hex(a), 'end': hex(b),
               'file_offset': hex(offset), 'bytes': b - a,
               'sha256': body_digest, 'frames': records}
        cie = _cies[rec['cie']]
        unwind = {'cie': hex(rec['cie']),
                  'augmentation': cie['augmentation'],
                  'lsda': hex(rec['lsda']) if rec['lsda'] else None,
                  'personality_slot': (hex(cie['personality_slot'])
                                       if cie['personality_slot']
                                       else None),
                  'lsda_encoding': cie['lsda_encoding']}
        return row, unwind

    owners, boundaries, shims = [], [], []
    unwinds = {}
    for role, spec in OWNERS.items():
        row, unwind = frame_records(*spec, role)
        owners.append(row)
        unwinds[role] = unwind
    for role, spec in BOUNDARIES.items():
        row, unwind = frame_records(*spec, role)
        boundaries.append(row)
        unwinds[role] = unwind
    for role, spec in SHIMS.items():
        row, unwind = frame_records(*spec, role)
        shims.append(row)
        unwinds[role] = unwind

    # (a) The grow's frame: plain-'zR' CIE, no LSDA, unique coverage.
    grow_unwind = unwinds['map_grow']
    if grow_unwind != {'cie': hex(ZR_CIE), 'augmentation': 'zR',
                       'lsda': None, 'personality_slot': None,
                       'lsda_encoding': None}:
        raise ValueError('map grow frame is not the plain-zR frame')
    grow_range = OWNERS['map_grow'][:2]
    covering = [(f['start'], f['end']) for f in fde_list
                if f['start'] < grow_range[1] and f['end'] > grow_range[0]]
    if covering != [grow_range]:
        raise ValueError('map grow range coverage changed')
    for role in ('marked_cleanup', 'pad_helper', 'whole_map_drop',
                 'prev_body', 'next_body'):
        if unwinds[role]['cie'] != hex(ZR_CIE) or \
                unwinds[role]['lsda'] is not None:
            raise ValueError(f'{role} left the plain-zR cluster')
    for role in ('sibling_grow', 'map_insert'):
        if unwinds[role]['cie'] != hex(ZPLR_CIE) or \
                unwinds[role]['augmentation'] != 'zPLR' or \
                unwinds[role]['personality_slot'] != \
                hex(PERSONALITY_SLOT) or \
                unwinds[role]['lsda_encoding'] != 0x1b:
            raise ValueError(f'{role} left the personality cluster')

    # The personality binding and its body.
    r_type, r_addend, _sym = relocations[PERSONALITY_SLOT]
    if r_type != 8 or r_addend != SHIMS['rust_personality'][0]:
        raise ValueError('personality relocation changed')
    bindings = {}
    for slot, want in SLOT_BINDINGS.items():
        r_type, r_addend, _sym = relocations[slot]
        if r_addend != want:
            raise ValueError(f'slot {slot:#x} binding changed')
        bindings[hex(slot)] = {'type': r_type, 'addend': hex(r_addend)}
    accessors = {}
    for slot, name in ACCESSOR_SLOTS.items():
        r_type, _addend, sym = relocations[slot]
        if r_type != 6 or dynsym[sym] != name:
            raise ValueError(f'accessor slot {slot:#x} changed')
        accessors[hex(slot)] = name

    # (c) The two LSDA call-site tables.
    sibling_lsda, sibling_entries = _decode_lsda(
        read, SIBLING_LSDA_VA, OWNERS['sibling_grow'][0])
    if sibling_entries != SIBLING_LSDA_ENTRIES or \
            sibling_lsda['sha256'] != SIBLING_LSDA_SHA256 or \
            sibling_lsda['action_table_head_hex'] != '7f00' or \
            unwinds['sibling_grow']['lsda'] != hex(SIBLING_LSDA_VA):
        raise ValueError('sibling LSDA changed')
    insert_lsda, insert_entries = _decode_lsda(
        read, INSERT_LSDA_VA, BOUNDARIES['map_insert'][0])
    if insert_entries != INSERT_LSDA_ENTRIES or \
            insert_lsda['sha256'] != INSERT_LSDA_SHA256 or \
            insert_lsda['action_table_head_hex'] != '7f00' or \
            unwinds['map_insert']['lsda'] != hex(INSERT_LSDA_VA):
        raise ValueError('insert LSDA changed')
    grow_site = [e for e in insert_entries
                 if e[0] <= GROW_CALL_SITES < e[0] + e[1]]
    if grow_site != [INSERT_LSDA_ENTRIES[1]]:
        raise ValueError('grow call site is not in the padded range')

    # Byte pins, direct calls, slot calls.
    for va, want, _label in PINS:
        if read(va, len(bytes.fromhex(want)))[1] != bytes.fromhex(want):
            raise ValueError(f'byte pin changed at {va:#x}')
    for site, target, _label in DIRECT_CALL_PINS:
        if read(site, 5)[1] != _direct_call(site, target):
            raise ValueError(f'direct call changed at {site:#x}')
    for site, second, _label in SLOT_CALL_PINS:
        if second == UNWIND_RESUME:
            want = _direct_call(site, second)
        else:
            want = _slot_bytes(site, second)
        if read(site, len(want))[1] != want:
            raise ValueError(f'slot call changed at {site:#x}')

    # (b) The grow's failure reachability.
    _off, grow_body = read(grow_range[0], grow_range[1] - grow_range[0])
    branches = _branch_to(read, grow_range[0], grow_body)
    if branches != FAILURE_BRANCHES:
        raise ValueError('failure branch census changed')
    if max(FAILURE_BRANCHES) >= PATH_SPLIT or NULL_BRANCH >= PATH_SPLIT:
        raise ValueError('a failure source sits past the path split')
    for site, (slot, _name) in GROW_SLOT_CALLS.items():
        if read(site, 6)[1] != _slot_bytes(site, slot):
            raise ValueError(f'grow slot call changed at {site:#x}')
    _off, message = read(PANIC_MESSAGE_VA, len(PANIC_MESSAGE) + 1)
    if message[:len(PANIC_MESSAGE)] != PANIC_MESSAGE:
        raise ValueError('panic message changed')
    _off, guard_text = read(GUARD_STRING_VA, len(GUARD_STRING) + 1)
    if guard_text[:len(GUARD_STRING)] != GUARD_STRING:
        raise ValueError('cleanup guard string changed')
    for va, want_hex in (SIPHASH_CONST_A, SIPHASH_CONST_B):
        if read(va, 16)[1].hex() != want_hex:
            raise ValueError('SipHash constant block changed')

    # Direct-call censuses over the whole .text.
    text = secs['.text']
    text_bytes = data[text['offset']:text['offset'] + text['size']]
    census = {}
    for target, want in DIRECT_CALL_CENSUS.items():
        sites = []
        for i in range(len(text_bytes) - 4):
            if text_bytes[i] == 0xe8:
                disp = struct.unpack_from('<i', text_bytes, i + 1)[0]
                if text['address'] + i + 5 + disp == target:
                    sites.append(text['address'] + i)
        if sites != want:
            raise ValueError(f'call census changed for {target:#x}')
        census[hex(target)] = [hex(s) for s in sites]

    return {
        'target_sha256': SHA,
        'owners': owners,
        'boundaries': boundaries,
        'shims': shims,
        'unwind': unwinds,
        'slot_bindings': bindings,
        'personality': {'slot': hex(PERSONALITY_SLOT), 'type': 8,
                        'addend': hex(SHIMS['rust_personality'][0]),
                        'accessor_slots': accessors,
                        'unwind_resume': hex(UNWIND_RESUME)},
        'sibling_lsda': sibling_lsda,
        'insert_lsda': insert_lsda,
        'grow_call_site_range': {
            'call': hex(GROW_CALL_SITES),
            'range': [hex(INSERT_LSDA_ENTRIES[1][0]),
                      hex(INSERT_LSDA_ENTRIES[1][0] +
                          INSERT_LSDA_ENTRIES[1][1])],
            'landing_pad': hex(INSERT_LSDA_ENTRIES[1][2])},
        'failure_branches': {hex(k): hex(v)
                             for k, v in sorted(branches.items())},
        'grow_slot_calls': {hex(site): {'slot': hex(slot), 'name': name}
                            for site, (slot, name) in
                            sorted(GROW_SLOT_CALLS.items())},
        'null_branch': hex(NULL_BRANCH),
        'path_split': hex(PATH_SPLIT),
        'direct_call_census': census,
        'siphash_constants': {
            hex(SIPHASH_CONST_A[0]): SIPHASH_CONST_A[1],
            hex(SIPHASH_CONST_B[0]): SIPHASH_CONST_B[1]},
        'guard_string': {'address': hex(GUARD_STRING_VA),
                         'text': GUARD_STRING.decode()},
        'panic_message': {'address': hex(PANIC_MESSAGE_VA),
                          'text': PANIC_MESSAGE.decode()},
        'methods': [
            'FDE/CIE records are re-derived from .eh_frame with the '
            'repository eh_frame_records parser; body extents and '
            'SHA-256 values are pinned for the two grows, the cleanup, '
            'the pad helper, the four boundary bodies and the seven '
            'panic-path shims.',
            'LSDA call-site tables are decoded byte-by-byte under '
            'their pinned header shape (lpstart omitted, ttype '
            'encoding 0x9b, uleb128 call sites) and compared entry '
            'for entry; each blob is also pinned by SHA-256.',
            'The failure-branch census is a raw rel8/rel32 scan of '
            'the grow body for branches to the stub or the tail; '
            'every returned site is additionally pinned by its full '
            'instruction bytes, so a scan artefact cannot pass.',
            'Slot bindings come from .rela.dyn addends read at '
            'analysis time; the personality accessors come from '
            'GLOB_DAT relocations resolved through .dynsym names.',
            'Native objdump/readelf cross-checks run only in '
            'generate().',
        ],
        'verdict': (
            'The grow at 0x4742aa0 has no landing pad of its own: its '
            'only FDE uses the plain-zR CIE at 0xca6ed8 and carries no '
            'LSDA.  None is needed.  The marked state exists only on '
            'the in-place path, whose only callee is memmove through '
            'its slot, and the body\'s only panic origin -- the '
            'failure tail at 0x4743316 -- is reachable solely from '
            'the three pre-split sizing branches to the stub at '
            '0x4742bd1 and from the fresh path\'s null-allocation '
            'branch at 0x4742bfb, states in which no record is '
            'marked.  A panic that does unwind through the frame is '
            'handled one frame up: the insert at 0x474b620 gives the '
            'grow call site the pad at 0x474ba2e, which drops only '
            'the caller\'s pending value and buffer.  The sibling '
            'grow at 0x4743990 differs because its rehash calls the '
            'seeded SipHash callee at 0x4744490 once per record '
            'inside the marking window, so its LSDA wires the '
            'fresh-path pad at 0x4743fc0 to the pad helper at '
            '0x4742680 and the in-place pad at 0x4743fd5 to the '
            'marked-record cleanup at 0x47425c0, with the cleanup '
            'call itself guarded by the panic-in-cleanup pad at '
            '0x4743fea.'),
    }


def _objdump(path, start, end):
    _exact_path_or_text(path, "path")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    return subprocess.check_output(
        ['objdump', '-d', '-M', 'intel', '--insn-width=16',
         f'--start-address={start:#x}', f'--stop-address={end:#x}',
         str(path)]).decode('utf-8')


def generate(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = Path(binary).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('wrong node115 capture')
    report = analyze(data)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
            dir=output, suffix='.elf', delete=False) as handle:
        handle.write(data)
        snapshot = Path(handle.name)
    try:
        native = subprocess.check_output(
            ['readelf', '--debug-dump=frames-interp',
             str(snapshot)]).decode('utf-8')
        lines = []
        for role, (a, b, _) in list(OWNERS.items()) + \
                list(BOUNDARIES.items()) + list(SHIMS.items()):
            rows = [l for l in native.splitlines()
                    if f'pc={a:016x}..{b:016x}' in l]
            if len(rows) != 1:
                raise ValueError('native FDE disagreement')
            lines.extend(rows)
        secs = _sections(data)
        read = _reader(secs, data)
        for name, start, end, sites in WINDOWS:
            asm = _objdump(snapshot, start, end)
            ins = decode_export(asm, start, end,
                                read(start, end - start)[1])
            if not set(sites) <= set(ins):
                raise ValueError(f'{name} evidence site not a '
                                 'native instruction start')
            (output / name).write_bytes(
                asm.replace(str(snapshot),
                            '<authenticated-node115>').encode('utf-8'))
    finally:
        snapshot.unlink()
    (output / 'frames.txt').write_bytes(
        ('\n'.join(lines) + '\n').encode('utf-8'))
    (output / 'records.json').write_bytes(
        (json.dumps(report, indent=2) + '\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    print(json.dumps(analyze(TARGET.read_bytes()), indent=2))
