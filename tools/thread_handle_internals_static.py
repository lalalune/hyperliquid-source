#!/usr/bin/env python3
"""Node 115: what is inside the main-thread handle at ScopeData +0x10?

The packet-cell-context packet (RE-005-node115-packet-cell-context,
PR #3204) pinned the packet cells' context pointer as the std
scoped-thread state (ScopeData, library/std/src/thread/scoped.rs):
its field at A+0x10 is an Arc-style handle to the main thread, the
context release path (0x5bc24b0) decrements the strong count at
[A+0x10]+0x00 and at zero runs the shared thread field-drop glue
0x5c98b40 on the field (slot 0x64dfe58), and the payload drop's
unpark tail xchg's 1 into the word at [A+0x10]+0x28, waking the
thread through the futex syscall iff the old word was -1.  That
packet left the handle's own decomposition as an explicit
boundary ("thread_handle_internals"): beyond the parker state
word at handle +0x28 the allocation was not pinned; its drop glue
was seen to free a (pointer, length) buffer at handle +0x18/+0x20
before the weak-count release, consistent with a name buffer.
PR #3206 pinned that thread::scope itself is not instantiated,
but the handle type's layout question is separate and stayed
open.  This packet closes it from the handle's constructors and
its drop chain:

1.  Constructors.  The handle allocation is exactly 0x30 bytes,
    taken through the libc malloc GOT slot (0x64e1570) at every
    construction.  A binary-wide census of the
    `mov $0x30,%edi; call *malloc-slot` pattern finds exactly 16
    sites: one in each of the 14 spawn bodies PR #3204 pinned,
    one in the current-thread lazy initialiser (0x5c9d1f0, the
    body that also carries the thread/current.rs line 315
    Location and calls the field-drop glue on its own unwind
    path), and one in a sibling unnamed initialiser in the
    scoped-machinery neighborhood (0x5c82fd0).  After the call,
    all 16 sites execute the same store map on the fresh block:
    strong = 1 at +0x00, weak = 1 at +0x08, a thread id at +0x10,
    a (pointer, length) pair at +0x18/+0x20, and a zeroed 4-byte
    word at +0x28.  Nothing is stored at +0x2c: the +0x28 word
    is the last field and the remaining 4 bytes are tail padding
    of the 0x30 block.

2.  The id at +0x10.  Both fully-read constructors mint it
    inline from the same global counter (0x6500050) with a
    lock cmpxchg loop -- ThreadId::new inlined -- whose overflow
    arm calls the panic shim 0x5ca4480, which loads the message
    "failed to generate unique thread ID: bitspace exhausted"
    and the thread/id.rs Location (0x64c3dc0, line 38 col 13).
    The shim has exactly 22 direct callers, one per ThreadId
    minting site, the three constructors among them.

3.  The pair at +0x18/+0x20 is the thread's name.  The named
    variant (the 14 spawn bodies) passes the name string through
    the validator body 0x5ca5760 first (called through slot
    0x64e1568): it scans the (pointer, length) string for an
    interior NUL byte and panics at the thread/thread.rs
    Location (0x64c3e08, line 24 col 40, "thread name may not
    contain interior null bytes") if one is present, otherwise
    returns the pair unchanged, and the constructor stores it.
    The unnamed variant (the two initialisers) stores a zero
    pointer at +0x18 and never stores +0x20 at all -- the main
    thread has no name, and the length word is only ever read
    when the pointer is nonzero (point 4).

4.  Drop chain.  The field-drop glue 0x5c98b40 (108 call sites
    through its slot, 77 distinct owner bodies, every site
    FDE-owned) loads the handle from its argument slot; if the
    +0x18 pointer is nonzero it writes a zero byte at the
    buffer's first byte and, if the +0x20 length is nonzero,
    frees (pointer, length) through the dealloc slot 0x64df4a0;
    it then decrements the weak count at +0x08 and at zero
    tail-jumps to libc free (slot 0x64e20d8) on the whole 0x30
    block -- the free carries no size, which is why the total
    size had to come from the constructors.

Conclusion: the main-thread handle is a 0x30-byte Arc allocation
whose inner layout is {+0x10 thread id, +0x18 name buffer
pointer, +0x20 name buffer length, +0x28 parker state word},
with the Arc strong/weak header at +0x00/+0x08 and 4 bytes of
tail padding at +0x2c.  There are no fields beyond the parker
word PR #3204 pinned; its boundary is closed.
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
from bisect import bisect_right
from pathlib import Path

from artifacts import ROOT

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SIZE = 105896032
TARGET_SHA256 = ('a6e2897cd051213d004802deca416e8eca62b7'
                 'a8278fa39f249e98c3867b5301')
SNAPSHOT = '<authenticated-node115>'
WORK_ITEM = 'RE-005-node115-thread-handle-internals'
OUT = ROOT / 'research/work-items' / WORK_ITEM

RUSTC = '59807616e1fa2540724bfbac14d7976d7e4a3860'

MAIN_CTOR = 0x5c9d1f0
MAIN_CTOR_END = 0x5c9d323
SCOPED_CTOR = 0x5c82fd0
SCOPED_CTOR_END = 0x5c8312c
SPAWN_CTOR = 0x5613a70
SPAWN_CTOR_END = 0x56141ee
GLUE = 0x5c98b40
GLUE_END = 0x5c98b89
VALIDATOR = 0x5ca5760
VALIDATOR_END = 0x5ca58c3
ID_SHIM = 0x5ca4480
ID_SHIM_END = 0x5ca449d

GLUE_SLOT = 0x64dfe58
MALLOC_SLOT = 0x64e1570
FREE_SLOT = 0x64e20d8
DEALLOC_SLOT = 0x64df4a0
ALLOC_ERROR_SLOT = 0x64df490
VALIDATOR_SLOT = 0x64e1568
FUTEX_SLOT = 0x64e06b8
ID_COUNTER = 0x6500050

LOC_CURRENT = 0x64c3a70
LOC_ID = 0x64c3dc0
LOC_THREAD = 0x64c3e08
ID_MESSAGE = b'failed to generate unique thread ID: bitspace exhausted'
ID_MESSAGE_VA = 0x94a088
NAME_MESSAGE = b'thread name may not contain interior null bytes'
NAME_MESSAGE_VA = 0x94a1ad

OWNERS = {
    'main_thread_ctor': (MAIN_CTOR, MAIN_CTOR_END),
    'scoped_region_ctor': (SCOPED_CTOR, SCOPED_CTOR_END),
    'spawn_thread_ctor': (SPAWN_CTOR, SPAWN_CTOR_END),
    'thread_field_drop': (GLUE, GLUE_END),
    'name_validator': (VALIDATOR, VALIDATOR_END),
    'thread_id_panic_shim': (ID_SHIM, ID_SHIM_END),
}
EXPORTED = ('main_thread_ctor', 'scoped_region_ctor',
            'spawn_thread_ctor', 'thread_field_drop',
            'name_validator', 'thread_id_panic_shim')

# The 14 spawn bodies PR #3204 pinned, by FDE start.
SPAWN_STARTS = (
    0x15b6d10, 0x15b73c0, 0x15b7a80, 0x15b80e0,
    0x2d46820, 0x2d46f90, 0x2d47710,
    0x5613a70, 0x56141f0, 0x5614960, 0x56150d0,
    0x5bc2c90, 0x5cd9470, 0x5cf6e80,
)

PINS = {
    # main-thread initialiser: id cmpxchg on the counter global,
    # malloc(0x30), the full store block (note: no +0x20 store),
    # the alloc-error arm (align 8, size 0x30), the unwind-path
    # call through the field-drop slot
    'main_id_cmpxchg': (0x5c9d23a, 'f04c0fb13d0d2e8600'),
    'main_alloc_size': (0x5c9d249, 'bf30000000'),
    'main_alloc_call': (0x5c9d24e, 'ff151c438400'),
    'main_store_block': (
        0x5c9d260,
        '48c7000100000048c740080100000048c7401800000000'
        '4c897810c7402800000000'),
    'main_alloc_error': (
        0x5c9d2f8, 'bf08000000be30000000ff1588218400'),
    'main_unwind_drop_call': (0x5c9d315, 'ff153d2b8400'),
    # scoped-region initialiser: malloc(0x30) and its store block
    'scoped_alloc_size': (0x5c8303d, 'bf30000000'),
    'scoped_store_block': (
        0x5c83054,
        '48c7000100000048c740080100000048c7401800000000'
        '4c897010c7402800000000'),
    # spawn constructor: id cmpxchg, the name-validation call,
    # malloc(0x30), the full store block (name pair stored)
    'spawn_id_cmpxchg': (0x5613b9e, 'f04c0fb13da9c4ee00'),
    'spawn_name_validate_call': (0x5613bba, 'ff15a8d9ec00'),
    'spawn_alloc_size': (0x5613bc6, 'bf30000000'),
    'spawn_alloc_call': (0x5613bcb, 'ff159fd9ec00'),
    'spawn_store_block': (
        0x5613bdd,
        '48c7000100000048c74008010000004889581848896820'
        '4c897810c7402800000000'),
    # field-drop glue: name pointer/length loads, the
    # first-byte zeroing, the dealloc call, the weak decrement,
    # the tail jump to free
    'glue_load_name_ptr': (0x5c98b49, '488b7b18'),
    'glue_load_name_len': (0x5c98b52, '488b7320'),
    'glue_zero_first_byte': (0x5c98b56, 'c60700'),
    'glue_dealloc_call': (0x5c98b60, 'ff153a698400'),
    'glue_weak_decq': (0x5c98b6c, 'f048ff4b08'),
    'glue_free_jmp': (0x5c98b7c, 'ff2556958400'),
    # name validator: input pair loads, the panic message and
    # thread.rs Location lea's on the interior-NUL arm
    'validator_load_base': (0x5ca5769, '488b0f'),
    'validator_load_len': (0x5ca5770, '488b5710'),
    'validator_lea_message': (0x5ca587d, '488d3d2949cafa'),
    'validator_lea_location': (0x5ca588b, '4c8d0576e58100'),
    # ThreadId panic shim: the message and id.rs Location lea's
    'shim_lea_message': (0x5ca4484, '488d3dfd5bcafa'),
    'shim_lea_location': (0x5ca448b, '488d152ef98100'),
}

QUESTION = (
    'The packet-cell-context packet (PR #3204) pinned the packet '
    'cells\' context pointer as std\'s ScopeData and its field at '
    'A+0x10 as the main thread\'s handle, with the parker state '
    'word at handle +0x28 and a (pointer, length) buffer freed '
    'from handle +0x18/+0x20 by the drop glue, but left the '
    'handle\'s own decomposition beyond the parker word '
    'explicitly unpinned (its "thread_handle_internals" '
    'boundary).  What type is the handle allocation, how large '
    'is it, and what are its fields -- in particular, is there '
    'anything beyond the parker word?')

ANSWER = (
    'The handle is a single 0x30-byte heap allocation taken '
    'through the libc malloc slot at every one of its 16 '
    'construction sites (the 14 spawn bodies, the current-thread '
    'lazy initialiser 0x5c9d1f0, and a sibling unnamed '
    'initialiser 0x5c82fd0), laid out as an Arc header and four '
    'inner fields: strong count at +0x00 and weak count at '
    '+0x08 (both initialised to 1), the thread id at +0x10 '
    '(minted inline from the global counter 0x6500050, '
    'ThreadId::new inlined, overflow panicking at thread/id.rs '
    'line 38), the thread name as an owned (pointer, length) '
    'buffer at +0x18/+0x20 (validated for interior NUL bytes by '
    'body 0x5ca5760, panicking at thread/thread.rs line 24; '
    'zero pointer and an unstored length in the two unnamed '
    'constructions), and the parker state word at +0x28 '
    '(initialised to 0).  There is nothing beyond the parker '
    'word: +0x2c..+0x30 is tail padding of the 0x30 block, no '
    'constructor stores there and the drop glue reads nothing '
    'there.  The drop glue 0x5c98b40 frees the name buffer by '
    '(pointer, length) through the dealloc slot, decrements the '
    'weak count, and at zero tail-jumps to libc free on the '
    'whole block.')

BOUNDARIES = {
    'source_names': (
        'Names such as Thread, ThreadId and parker are the std '
        'source names for the mechanisms the artifact itself '
        'names through its thread/current.rs, thread/id.rs and '
        'thread/thread.rs path strings and panic messages; the '
        'binary carries no symbol naming the handle struct.  '
        'What is pinned is the byte layout and the code that '
        'writes and reads each field.  Whether std spells '
        '+0x18/+0x20 as a single Option<Box<str>> field is a '
        'source-level question the bytes do not answer; the code '
        'pins one owned (pointer, length) buffer, validated as '
        'a thread name and freed by size.'),
    'name_first_byte_zero': (
        'The drop glue writes a zero byte at the name buffer\'s '
        'first byte before freeing it.  The binary records no '
        'reason for this (no string, Location or comment names '
        'it); it is recorded as behaviour only.'),
    'empty_name_length': (
        'In the two unnamed constructions the length slot at '
        '+0x20 is never stored, so its word holds whatever the '
        'fresh malloc block contained.  This is safe in the '
        'artifact\'s own terms: the only consumer of +0x20 is '
        'the drop glue, which reads it only when the +0x18 '
        'pointer is nonzero, and every construction that stores '
        'a nonzero pointer also stores the length (census: 14 '
        'named, 2 unnamed, no third variant).'),
    'scoped_region_ctor': (
        'Body 0x5c82fd0 is a second lazy initialiser in the '
        'scoped-machinery neighborhood: it uses the same TLS '
        'slots and id counter as 0x5c9d1f0, constructs the same '
        'unnamed handle, and additionally assembles a 0x30 '
        'packet through the packet allocator slot.  Which entry '
        'points reach it is PR #3206\'s instantiation question '
        'and is not re-derived here; its store map is identical, '
        'so the layout does not depend on the answer.'),
    'park_side': (
        'The park (futex wait) side of the parker is not pinned '
        'by this packet.  The +0x28 word\'s identity as the '
        'parker state word rests on the constructors\' zero '
        'store, its position as the last field, and PR #3204\'s '
        'pinned unpark tail (an xchg of 1 at [A+0x10]+0x28, '
        'waking through futex syscall 202 iff the old word was '
        '-1).  The state names (0 empty, 1 notified, -1 parked) '
        'follow that pinned unpark behaviour.'),
    'other_malloc_site': (
        'One further call goes through the malloc slot (site '
        '0x5c8b956, body 0x5c8b8f0) without the 0x30 size '
        'pattern; it does not construct this layout and is '
        'recorded for census completeness only.'),
}

LIMITS = (
    'Static trace only; no captured code was executed.  The '
    'censuses cover the artifact\'s file bytes, its .rela.dyn '
    'relocations and rip-relative / direct-branch references '
    'in .text; a construction that obtained the 0x30 block '
    'through some other allocator entry would not be a '
    'construction of this handle type as pinned here, because '
    'the drop chain frees the block through libc free.')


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
    _exact_int(ALLOC_ERROR_SLOT, "alloc error slot", 1 << 512, -(1 << 512))
    _exact_str(ANSWER, "answer")
    _exact_dict(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_int(DEALLOC_SLOT, "dealloc slot", 1 << 512, -(1 << 512))
    _exact_tuple(EXPORTED, "exported")
    _exact_pinned(EXPORTED, "exported")
    _exact_int(FREE_SLOT, "free slot", 1 << 512, -(1 << 512))
    _exact_int(FUTEX_SLOT, "futex slot", 1 << 512, -(1 << 512))
    _exact_int(GLUE, "glue", 1 << 512, -(1 << 512))
    _exact_int(GLUE_END, "glue end", 1 << 512, -(1 << 512))
    _exact_int(GLUE_SLOT, "glue slot", 1 << 512, -(1 << 512))
    _exact_int(ID_COUNTER, "id counter", 1 << 512, -(1 << 512))
    _exact_bytes(ID_MESSAGE, "id message")
    _exact_int(ID_MESSAGE_VA, "id message va", 1 << 512, -(1 << 512))
    _exact_int(ID_SHIM, "id shim", 1 << 512, -(1 << 512))
    _exact_int(ID_SHIM_END, "id shim end", 1 << 512, -(1 << 512))
    _exact_dict(LAYOUT, "layout")
    _exact_pinned(LAYOUT, "layout")
    _exact_str(LIMITS, "limits")
    _exact_int(LOC_CURRENT, "loc current", 1 << 512, -(1 << 512))
    _exact_int(LOC_ID, "loc id", 1 << 512, -(1 << 512))
    _exact_int(LOC_THREAD, "loc thread", 1 << 512, -(1 << 512))
    _exact_int(MAIN_CTOR, "main ctor", 1 << 512, -(1 << 512))
    _exact_int(MAIN_CTOR_END, "main ctor end", 1 << 512, -(1 << 512))
    _exact_int(MALLOC_SLOT, "malloc slot", 1 << 512, -(1 << 512))
    _exact_bytes(NAME_MESSAGE, "name message")
    _exact_int(NAME_MESSAGE_VA, "name message va", 1 << 512, -(1 << 512))
    _exact_path(OUT, "out")
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(QUESTION, "question")
    _exact_path(ROOT, "root")
    _exact_str(RUSTC, "rustc")
    _exact_int(SCOPED_CTOR, "scoped ctor", 1 << 512, -(1 << 512))
    _exact_int(SCOPED_CTOR_END, "scoped ctor end", 1 << 512, -(1 << 512))
    _exact_str(SNAPSHOT, "snapshot")
    _exact_int(SPAWN_CTOR, "spawn ctor", 1 << 512, -(1 << 512))
    _exact_int(SPAWN_CTOR_END, "spawn ctor end", 1 << 512, -(1 << 512))
    _exact_tuple(SPAWN_STARTS, "spawn starts")
    _exact_pinned(SPAWN_STARTS, "spawn starts")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_int(VALIDATOR, "validator", 1 << 512, -(1 << 512))
    _exact_int(VALIDATOR_END, "validator end", 1 << 512, -(1 << 512))
    _exact_int(VALIDATOR_SLOT, "validator slot", 1 << 512, -(1 << 512))
    _exact_str(WORK_ITEM, "work item")

def check(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise AssertionError(message)


def sha(raw):
    _exact_image_data(raw, "raw")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------- ELF

class Elf:
    def __init__(self, data):
        if data is not None:
            _exact_image_data(data, "data")
        self.data = data
        d = data
        check(d[:4] == b'\x7fELF' and d[4] == 2, 'not an ELF64')
        phoff = struct.unpack_from('<Q', d, 0x20)[0]
        shoff = struct.unpack_from('<Q', d, 0x28)[0]
        phentsize, phnum = struct.unpack_from('<HH', d, 0x36)
        shentsize, shnum, shstrndx = struct.unpack_from(
            '<HHH', d, 0x3a)
        self.loads = []
        for i in range(phnum):
            p_type, _f, p_off, p_va, _pa, p_filesz, _ms, _al = \
                struct.unpack_from('<IIQQQQQQ', d,
                                   phoff + i * phentsize)
            if p_type == 1:
                self.loads.append((p_va, p_off, p_filesz))
        self.sections = {}
        sh = shoff + shstrndx * shentsize
        str_off = struct.unpack_from('<Q', d, sh + 0x18)[0]
        for i in range(shnum):
            sh = shoff + i * shentsize
            name_off, _t = struct.unpack_from('<II', d, sh)
            addr, off, size = struct.unpack_from('<QQQ', d,
                                                 sh + 0x10)
            end = d.index(b'\0', str_off + name_off)
            name = d[str_off + name_off:end].decode()
            self.sections[name] = (addr, off, size)

    def va2off(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        for p_va, p_off, p_filesz in self.loads:
            if p_va <= va < p_va + p_filesz:
                return p_off + (va - p_va)
        return None

    def off2va(self, off):
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        for p_va, p_off, p_filesz in self.loads:
            if p_off <= off < p_off + p_filesz:
                return p_va + (off - p_off)
        return None

    def read(self, va, n):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        off = self.va2off(va)
        check(off is not None, f'unmapped va {va:#x}')
        return self.data[off:off + n]

    def u64(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        return struct.unpack('<Q', self.read(va, 8))[0]

    def u32(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        return struct.unpack('<I', self.read(va, 4))[0]

    def fdes(self):
        addr, off, size = self.sections['.eh_frame']
        d = self.data
        pos, end_all = off, off + size
        while pos < end_all:
            length = struct.unpack_from('<I', d, pos)[0]
            if length == 0:
                break
            if length == 0xffffffff:
                length = struct.unpack_from('<Q', d, pos + 4)[0]
                hdr = 16
            else:
                hdr = 4
            cie_ptr = struct.unpack_from('<i', d, pos + hdr)[0]
            entry_end = pos + hdr + length
            if cie_ptr != 0:
                field_va = addr + (pos + hdr + 4 - off)
                iloc_rel = struct.unpack_from(
                    '<i', d, pos + hdr + 4)[0]
                irange = struct.unpack_from(
                    '<I', d, pos + hdr + 8)[0]
                iloc = field_va + iloc_rel
                if iloc and irange:
                    yield (iloc, iloc + irange)
            pos = entry_end

    def relocations(self):
        """va -> (type, addend) for every .rela.dyn entry."""
        _addr, off, size = self.sections['.rela.dyn']
        out = {}
        for i in range(size // 24):
            r_off, r_info, r_add = struct.unpack_from(
                '<QQq', self.data, off + i * 24)
            out[r_off] = (r_info & 0xffffffff, r_add)
        return out

    def relocation_symbols(self):
        """va -> dynamic symbol name for symbol relocations."""
        d = self.data
        shoff = struct.unpack_from('<Q', d, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(
            '<HHH', d, 0x3a)

        def shdr(i):
            o = shoff + i * shentsize
            vals = struct.unpack_from('<IIQQQQIIQQ', d, o)
            return {'name': vals[0], 'off': vals[4],
                    'size': vals[5]}
        shstr = shdr(shstrndx)

        def secname(s):
            o = shstr['off'] + s['name']
            e = d.index(b'\0', o)
            return d[o:e].decode()
        secs = {secname(shdr(i)): shdr(i) for i in range(shnum)}
        dsym, dstr = secs['.dynsym'], secs['.dynstr']

        def sym_name(idx):
            o = dsym['off'] + idx * 24
            noff = struct.unpack_from('<I', d, o)[0]
            e = d.index(b'\0', dstr['off'] + noff)
            return d[dstr['off'] + noff:e].decode()
        out = {}
        for secn in ('.rela.dyn', '.rela.plt'):
            if secn not in secs:
                continue
            s = secs[secn]
            for o in range(s['off'], s['off'] + s['size'], 24):
                r_off, r_info, _add = struct.unpack_from(
                    '<QQq', d, o)
                if r_info >> 32:
                    out[r_off] = sym_name(r_info >> 32)
        return out


def find_all(data, pat):
    _exact_image_data(data, "data")
    _exact_image_data(pat, "pat")
    out, i = [], 0
    while True:
        j = data.find(pat, i)
        if j < 0:
            return out
        out.append(j)
        i = j + 1


# ------------------------------------------------------------ censuses

def owners(data, elf):
    _exact_image_data(data, "data")
    _exact_obj(elf, "elf")
    fde = dict()
    for start, end in elf.fdes():
        fde[start] = end
    out = {}
    for role, (start, end) in OWNERS.items():
        check(fde.get(start) == end, f'{role}: FDE extent moved')
        off = elf.va2off(start)
        body = data[off:off + (end - start)]
        out[role] = {'start': hex(start), 'end': hex(end),
                     'offset': off, 'bytes': end - start,
                     'sha256': sha(body)}
    return out


def text_window(elf):
    _exact_obj(elf, "elf")
    _va, off, size = elf.sections['.text']
    return elf.sections['.text'][0], elf.data[off:off + size]


def fde_owner(fdes, starts, va):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    if type(starts) not in (list, tuple):
        raise ValueError("starts must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    i = bisect_right(starts, va) - 1
    if i >= 0 and fdes[i][0] <= va < fdes[i][1]:
        return fdes[i]
    return None


def slot_calls(elf, slot):
    """All ff 15 (call *disp32(%rip)) sites in .text naming slot."""
    _exact_obj(elf, "elf")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    tva, text = text_window(elf)
    sites = []
    for o in find_all(text, b'\xff\x15'):
        if o + 6 <= len(text):
            disp = struct.unpack_from('<i', text, o + 2)[0]
            if tva + o + 6 + disp == slot:
                sites.append(tva + o)
    return sorted(sites)


def direct_xrefs(elf, target):
    """All E8/E9 (call/jmp rel32) sites in .text naming target."""
    _exact_obj(elf, "elf")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    tva, text = text_window(elf)
    sites = []
    for op in (b'\xe8', b'\xe9'):
        for o in find_all(text, op):
            if o + 5 <= len(text):
                rel = struct.unpack_from('<i', text, o + 1)[0]
                if tva + o + 5 + rel == target:
                    sites.append(tva + o)
    return sorted(sites)


def _disp8_store(window, disp):
    """True if window holds a REX 89 /r store with disp8 == disp
    to base register rax (the fresh allocation pointer)."""
    _exact_image_data(window, "window")
    _exact_int(disp, "disp", 1 << 512, -(1 << 512))
    for i in range(len(window) - 3):
        if window[i] in (0x48, 0x4c) and window[i + 1] == 0x89 \
                and window[i + 2] & 0xc7 == 0x40 \
                and window[i + 3] == disp:
            return True
    return False


def construction_census(data, elf):
    _exact_image_data(data, "data")
    _exact_obj(elf, "elf")
    fdes = sorted(elf.fdes())
    starts = [f[0] for f in fdes]
    tva, text = text_window(elf)
    pat = b'\xbf\x30\x00\x00\x00\xff\x15'
    sites = []
    for o in find_all(text, pat):
        disp = struct.unpack_from('<i', text, o + 7)[0]
        if tva + o + 11 + disp == MALLOC_SLOT:
            sites.append(tva + o)
    check(len(sites) == 16, 'malloc(0x30) site count moved')
    records = []
    want_owners = sorted(list(SPAWN_STARTS) + [MAIN_CTOR,
                                               SCOPED_CTOR])
    got_owners = []
    for site in sites:
        call = site + 5
        own = fde_owner(fdes, starts, site)
        check(own is not None, f'malloc site {site:#x} ownerless')
        got_owners.append(own[0])
        woff = elf.va2off(call + 6)
        window = data[woff:woff + 0x30]
        check(b'\x48\xc7\x00\x01\x00\x00\x00' in window,
              f'site {site:#x}: strong store missing')
        check(b'\x48\xc7\x40\x08\x01\x00\x00\x00' in window,
              f'site {site:#x}: weak store missing')
        check(b'\xc7\x40\x28\x00\x00\x00\x00' in window,
              f'site {site:#x}: parker store missing')
        check(_disp8_store(window, 0x10),
              f'site {site:#x}: id store missing')
        named = _disp8_store(window, 0x18) \
            and _disp8_store(window, 0x20)
        unnamed = b'\x48\xc7\x40\x18\x00\x00\x00\x00' in window \
            and not _disp8_store(window, 0x20)
        check(named != unnamed,
              f'site {site:#x}: variant not classifiable')
        records.append({'mov': hex(site), 'call': hex(call),
                        'owner': hex(own[0]),
                        'variant': 'named' if named else 'unnamed'})
    check([hex(s) for s in sorted(got_owners)]
          == [hex(s) for s in want_owners],
          'malloc(0x30) owners are not the expected 16 bodies')
    named = [r for r in records if r['variant'] == 'named']
    unnamed = [r for r in records if r['variant'] == 'unnamed']
    check(len(named) == 14 and len(unnamed) == 2,
          'named/unnamed split moved')
    check(sorted(r['owner'] for r in unnamed)
          == sorted([hex(MAIN_CTOR), hex(SCOPED_CTOR)]),
          'unnamed constructions are not the two initialisers')
    all_malloc = slot_calls(elf, MALLOC_SLOT)
    check(len(all_malloc) == 17, 'malloc slot call count moved')
    other = [s for s in all_malloc
             if s not in {int(r['call'], 16) for r in records}]
    check(len(other) == 1, 'unexpected extra malloc call sites')
    o_own = fde_owner(fdes, starts, other[0])
    return {
        'pattern': 'bf 30 00 00 00 ff 15 <malloc slot>',
        'malloc_slot_call_sites': len(all_malloc),
        'size_0x30_sites': records,
        'named_variant': len(named),
        'unnamed_variant': len(unnamed),
        'other_malloc_call': {
            'site': hex(other[0]),
            'owner': hex(o_own[0]) if o_own else None},
    }


def glue_census(data, elf):
    _exact_image_data(data, "data")
    _exact_obj(elf, "elf")
    fdes = sorted(elf.fdes())
    starts = [f[0] for f in fdes]
    sites = slot_calls(elf, GLUE_SLOT)
    owner_set = set()
    for s in sites:
        own = fde_owner(fdes, starts, s)
        check(own is not None, f'glue site {s:#x} ownerless')
        owner_set.add(own[0])
    check(len(sites) == 108, 'glue call site count moved')
    check(len(owner_set) == 77, 'glue owner count moved')
    return {'slot': hex(GLUE_SLOT), 'target': hex(GLUE),
            'call_sites': len(sites),
            'distinct_owners': len(owner_set),
            'main_ctor_unwind_site': '0x5c9d315',
            'scoped_ctor_unwind_site': '0x5c8311e'}


def id_shim_census(data, elf):
    _exact_image_data(data, "data")
    _exact_obj(elf, "elf")
    fdes = sorted(elf.fdes())
    starts = [f[0] for f in fdes]
    sites = direct_xrefs(elf, ID_SHIM)
    records = []
    for s in sites:
        own = fde_owner(fdes, starts, s)
        check(own is not None, f'id shim caller {s:#x} ownerless')
        records.append({'site': hex(s), 'owner': hex(own[0])})
    check(len(records) == 22, 'id shim caller count moved')
    owner_set = {r['owner'] for r in records}
    for want in (MAIN_CTOR, SCOPED_CTOR, SPAWN_CTOR):
        check(hex(want) in owner_set,
              f'constructor {want:#x} does not call the id shim')
    msg_hits = find_all(data, ID_MESSAGE)
    check(len(msg_hits) == 1
          and elf.off2va(msg_hits[0]) == ID_MESSAGE_VA,
          'ThreadId panic message moved')
    name_hits = find_all(data, NAME_MESSAGE)
    check(len(name_hits) == 1
          and elf.off2va(name_hits[0]) == NAME_MESSAGE_VA,
          'thread-name panic message moved')
    return {'target': hex(ID_SHIM), 'direct_callers': records,
            'count': len(records),
            'id_message': {'text': ID_MESSAGE.decode(),
                           'va': hex(ID_MESSAGE_VA)},
            'name_message': {'text': NAME_MESSAGE.decode(),
                             'va': hex(NAME_MESSAGE_VA),
                             'len': len(NAME_MESSAGE)}}


def locations(data, elf):
    _exact_image_data(data, "data")
    _exact_obj(elf, "elf")
    relocs = elf.relocations()
    out = {}
    for name, loc, line, col in (
            ('current_rs', LOC_CURRENT, 315, 9),
            ('id_rs', LOC_ID, 38, 13),
            ('thread_rs', LOC_THREAD, 24, 40)):
        typ, add = relocs[loc]
        check(typ == 8, f'{name}: Location file ptr not relative')
        off = elf.va2off(add)
        end = data.index(b'\0', off)
        path = data[off:end].decode()
        rec = {'record': hex(loc), 'file': path,
               'len': elf.u64(loc + 8),
               'line': elf.u32(loc + 16),
               'col': elf.u32(loc + 20)}
        check(rec['line'] == line and rec['col'] == col,
              f'{name}: Location line/col moved')
        out[name] = rec
    return out


def slots(data, elf):
    _exact_image_data(data, "data")
    _exact_obj(elf, "elf")
    relocs = elf.relocations()
    syms = elf.relocation_symbols()
    out = {}
    for name, slot in (('thread_field_drop', GLUE_SLOT),
                       ('malloc', MALLOC_SLOT),
                       ('free', FREE_SLOT),
                       ('dealloc', DEALLOC_SLOT),
                       ('alloc_error', ALLOC_ERROR_SLOT),
                       ('name_validator', VALIDATOR_SLOT),
                       ('futex_syscall', FUTEX_SLOT)):
        typ, add = relocs[slot]
        rec = {'slot': hex(slot), 'type': typ}
        if typ == 8:
            rec['target'] = hex(add)
        else:
            rec['symbol'] = syms.get(slot)
        out[name] = rec
    check(out['thread_field_drop']['target'] == hex(GLUE),
          'field-drop slot target moved')
    check(out['malloc']['symbol'] == 'malloc',
          'malloc slot symbol moved')
    check(out['free']['symbol'] == 'free',
          'free slot symbol moved')
    check(out['dealloc']['target'] == '0x635de30',
          'dealloc slot target moved')
    check(out['name_validator']['target'] == hex(VALIDATOR),
          'validator slot target moved')
    check(out['futex_syscall']['symbol'] == 'syscall',
          'futex slot symbol moved')
    return out


def check_pins(data, elf):
    _exact_image_data(data, "data")
    _exact_obj(elf, "elf")
    out = {}
    for name, (va, want) in PINS.items():
        raw = elf.read(va, len(bytes.fromhex(want)))
        check(raw.hex() == want, f'pin {name} moved')
        out[name] = {'va': hex(va), 'bytes': want}
    # both inlined ThreadId cmpxchg loops resolve to the counter
    for name in ('main_id_cmpxchg', 'spawn_id_cmpxchg'):
        va = PINS[name][0]
        raw = elf.read(va, 9)
        disp = struct.unpack_from('<i', raw, 5)[0]
        check(va + 9 + disp == ID_COUNTER,
              f'{name} does not resolve to the id counter')
    return out


LAYOUT = {
    'allocation': {
        'size': '0x30', 'align': 8,
        'allocator': 'libc malloc via slot 0x64e1570',
        'release': 'libc free via slot 0x64e20d8 (no size '
                   'argument), reached from the field-drop glue '
                   'when the weak count reaches zero',
        'alloc_error': 'slot 0x64df490 with (align 8, size '
                       '0x30) in the main initialiser',
    },
    'fields': [
        {'offset': '0x00', 'size': 8, 'name': 'strong count',
         'evidence': 'both read constructors store 1; PR '
                     '#3204\'s context release decrements '
                     '[A+0x10]+0x00 and runs the field-drop '
                     'glue at zero'},
        {'offset': '0x08', 'size': 8, 'name': 'weak count',
         'evidence': 'both read constructors store 1; the '
                     'field-drop glue decrements it (lock decq '
                     'at glue +0x2c) and tail-jumps to free at '
                     'zero'},
        {'offset': '0x10', 'size': 8, 'name': 'thread id',
         'inner_offset': '0x00',
         'evidence': 'stored from the lock cmpxchg loop on '
                     'the global counter 0x6500050 (ThreadId::'
                     'new inlined) in all three read '
                     'constructors; overflow calls the panic '
                     'shim 0x5ca4480 (thread/id.rs line 38)'},
        {'offset': '0x18', 'size': 8,
         'name': 'name buffer pointer', 'inner_offset': '0x08',
         'evidence': 'the 14 spawn constructions store the '
                     'validated name string\'s pointer; the '
                     'two initialisers store 0; the field-drop '
                     'glue loads it and, when nonzero, zeroes '
                     'its first byte and frees it by the +0x20 '
                     'length'},
        {'offset': '0x20', 'size': 8,
         'name': 'name buffer length', 'inner_offset': '0x10',
         'evidence': 'stored by the 14 spawn constructions '
                     'from the validated name string\'s '
                     'length; never stored by the two '
                     'initialisers; consumed only by the '
                     'field-drop glue as the dealloc size, '
                     'only when the +0x18 pointer is nonzero'},
        {'offset': '0x28', 'size': 4,
         'name': 'parker state word', 'inner_offset': '0x18',
         'evidence': 'stored as 0 by every construction; PR '
                     '#3204 pinned the scope payload drop '
                     'xchg\'ing 1 into this word at '
                     '[A+0x10]+0x28 and waking through the '
                     'futex syscall iff the old word was -1'},
        {'offset': '0x2c', 'size': 4, 'name': 'tail padding',
         'evidence': 'no construction stores at +0x2c and '
                     'the drop glue reads nothing there; the '
                     '0x30 allocation ends at +0x30'},
    ],
}


def analyze(data):
    _exact_image_data(data, "data")
    check(len(data) == TARGET_SIZE and sha(data) == TARGET_SHA256,
          'artifact authentication failed')
    elf = Elf(data)
    return {
        'artifact': {'path': 'artifacts/node/115/hl-node',
                     'bytes': TARGET_SIZE, 'sha256': TARGET_SHA256,
                     'snapshot': SNAPSHOT},
        'packet': WORK_ITEM,
        'captured_code_executed': False,
        'question': QUESTION,
        'answer': ANSWER,
        'owners': owners(data, elf),
        'pins': check_pins(data, elf),
        'slots': slots(data, elf),
        'locations': locations(data, elf),
        'thread_id_counter': {'address': hex(ID_COUNTER)},
        'layout': LAYOUT,
        'construction_census': construction_census(data, elf),
        'glue_census': glue_census(data, elf),
        'id_shim_census': id_shim_census(data, elf),
        'boundaries': BOUNDARIES,
        'limits': LIMITS,
    }


# -------------------------------------------------------------- output

def objdump_range(start, end):
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    text = subprocess.run(
        ['objdump', '-d', '--start-address', hex(start),
         '--stop-address', hex(end), str(TARGET)],
        check=True, capture_output=True, text=True).stdout
    return text.replace(str(TARGET), SNAPSHOT, 1)


def exports(role):
    _exact_str(role, "role")
    start, end = OWNERS[role]
    return objdump_range(start, end)


def frame_lines():
    text = subprocess.run(['readelf', '-wf', str(TARGET)],
                          check=True, capture_output=True,
                          text=True).stdout
    wanted = []
    for start, end in OWNERS.values():
        needle = f'pc={start:016x}..{end:016x}'
        wanted += [ln for ln in text.splitlines() if needle in ln]
    check(len(wanted) == len(OWNERS), 'owner frame lines missing')
    return [line + '\n' for line in wanted]


def manifest_lines():
    names = sorted(p.name for p in OUT.iterdir()
                   if p.is_file() and p.name != 'MANIFEST.sha256')
    lines = []
    for name in names:
        digest = sha((OUT / name).read_bytes())
        lines.append(f'{digest}  {name}\n')
    return lines


def generate(data):
    _exact_image_data(data, "data")
    _exact_tables()
    OUT.mkdir(parents=True, exist_ok=True)
    records = analyze(data)
    (OUT / 'records.json').write_text(
        json.dumps(records, indent=1, sort_keys=True) + '\n')
    (OUT / 'frames.txt').write_text(''.join(frame_lines()))
    for role in EXPORTED:
        (OUT / f'{role}.objdump.txt').write_text(exports(role))
    check((OUT / 'README.md').is_file(),
          'README.md must exist before MANIFEST generation')
    (OUT / 'MANIFEST.sha256').write_text(''.join(manifest_lines()))


def main():
    _exact_tables()
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--generate', action='store_true')
    args = parser.parse_args()
    data = TARGET.read_bytes()
    if args.generate:
        generate(data)
        return
    records = analyze(data)
    expected = json.loads((OUT / 'records.json').read_text())
    check(records == expected, 'records.json is stale')
    for role in EXPORTED:
        check((OUT / f'{role}.objdump.txt').read_text()
              == exports(role), f'{role}.objdump.txt is stale')
    check((OUT / 'frames.txt').read_text() == ''.join(frame_lines()),
          'frames.txt is stale')
    check((OUT / 'MANIFEST.sha256').read_text()
          == ''.join(manifest_lines()), 'MANIFEST.sha256 is stale')
    print(json.dumps({'packet': WORK_ITEM, 'matches': True},
                     sort_keys=True))


if __name__ == '__main__':
    main()
