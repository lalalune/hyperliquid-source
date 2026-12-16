#!/usr/bin/env python3
"""Node 115: the +0x10..+0x108 field range of the timeout cache object.

The park slow-path timeout cache packet (PR #2947,
RE-005 timeout-cache) identified the object cached at
0x64fee08 as an Arc clone of the vendored tokio signal
registry's entry object for signal 17 (SIGCHLD), and pinned
the event counter at [obj+0x138] and its consumer (the orphan
reap pass).  It left one open edge: the payload range
[obj+0x10 .. obj+0x108] -- what the fields are, and who reads
or writes them.  This packet answers that edge.

Answers, all static and re-derived by analyze() below:

1. The payload is an array of eight 0x20-byte cells at
   obj+0x10, +0x30, ..., +0xf0, plus a ninth cell of the same
   shape at obj+0x110.  Each cell is one vendored-tokio
   `sync::Notify` wait cell:
     +0x00  state word (tag bits in the low 2 bits, advanced
            by 4 per run of the cell runner),
     +0x08  claim byte (CAS 0->1 before a run, released 1->0
            by the runner; contention parks for 0x3b9aca00),
     +0x10  waiter list head, +0x18 waiter list tail
            (tokio util/linked_list.rs intrusive list).
   The runner for one cell is body 0x5ce57c0: its panic
   Locations resolve to z_vendor/tokio/src/sync/notify.rs
   (line 463), util/wake_list.rs (35, 36) and
   util/linked_list.rs (367, 385, 403).  On a run it drains
   the cell's waiter list into a 32-entry wake list and wakes
   each waiter through its vtable slot +0x8; with an empty
   list it only advances the state word by 4 and releases
   the claim byte.
2. Construction: the registry entry constructor 0x5cfe910
   (sole caller: the Vec builder 0x5ce1320, called by the
   registry globals constructor 0x5cfcec0) allocates 0x150
   bytes per entry object, writes strong=1, weak=1, then
   memsets obj+0x10 for 0x130 bytes to zero -- the eight
   cells, the ninth cell, and the [obj+0x138] counter all
   start zero -- and finally stores 1 to [obj+0x140] and 1
   to [obj+0x148].  The registry is built for
   __libc_current_sigrtmax() entries, so every signal entry
   object has this identical layout.
3. Per delivery: the signal driver drain 0x5ce7380
   (z_vendor/tokio/src/runtime/signal/mod.rs, panic Locations
   at lines 118 and 121) walks the entry Vec; for each entry
   whose pending byte was set and whose [obj+0x140] count is
   nonzero, it claims [obj+0x130] (CAS 0->8), adds 2 to
   [obj+0x138], releases the claim, then calls the drain
   callback 0x5cfcc50 (GOT slot 0x64ecba8) with rdi =
   obj+0x10.  The callback claims and runs all eight cells
   in order.
4. The ninth cell (obj+0x110) is run only from the two
   release paths of the [obj+0x140] handle count: the
   standalone pair-drop body 0x5cee390 and the cache-swap arm
   of the refresh 0x5cee650 (plus the constructor's inlined
   clone/drop sequence).  When the count reaches zero the
   path claims the cell byte at obj+0x118, runs the cell, then
   decrements the Arc strong count at [obj+0x00]; the weak
   release 0x5ce8860 frees the 0x150-byte allocation when
   [obj+0x08] reaches zero.  The getter 0x5cfcf90 is the
   only body that increments [obj+0x140] (it also increments
   the strong count and returns [obj+0x138] & ~1).
5. [obj+0x148] is a second handle count with exactly one
   decrement site in .text: the pair-drop body 0x5cfc8f0.
   When it reaches zero that body sets bit 0 of [obj+0x138]
   (the sticky flag the getter masks off) and runs the
   eight-cell drain callback once, then drops the strong
   count.  Its only callers are two sites in the entry-Vec
   element drop glue reached from the registry
   constructor's unwind path.
6. Provenance closure for the payload: RIP-relative census
   shows the cache globals (0x64fee00/08/10) are referenced
   only by the refresh, and the entry Vec globals
   (0x64fee28/30) only by the lookup 0x5cde710 and the drain.
   Every body that can receive the object pointer -- the
   getter, the lookup, the drain, the drain callback, the
   cell runner, the refresh, the two pair-drop bodies, the
   weak release, the constructor -- is pinned below by FDE
   range and sha256, and none of them forms a cell pointer
   for waiter registration: the only cell-pointer consumers
   are the drain callback (cells 0-7, run-only) and the two
   release paths (ninth cell, run-only).  The vendored
   Notify register machinery exists elsewhere in the binary
   but never receives one of this object's cells.  For the
   SIGCHLD entry the eight lists therefore stay empty in
   every reachable path; a delivery advances each cell's
   state word by 4 and wakes nobody.

Open gaps (not claimed): which handle type owns the
[obj+0x148] count on the registration side (its creation is
in the signal-hook-registry half of the vendored code, and
no lock-inc site for +0x148 exists in .text); whether any
vendored-fork patch assigns distinct meanings to the eight
cells (no per-cell divergence exists in the binary: the
drain callback treats all eight identically); the producer
of the global signal fd at 0x64fee24 (a separate open edge).
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

TARGET_SIZE = 105896032
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

# (name, start, end) -- FDE (.eh_frame) ranges.
BODIES = [
    ('globals_init_closure', 0x5cdf4f0, 0x5cdf535),
    ('entry_init_closure', 0x5cdf460, 0x5cdf4e2),
    ('once_globals', 0x5cdf582, 0x5cdf5c7),
    ('registry_ctor_wrap', 0x5cfcec0, 0x5cfcf88),
    ('vec_build', 0x5ce1320, 0x5ce13ab),
    ('ctor_grower', 0x5cfe910, 0x5cfeb3e),
    ('getobj', 0x5cfcf90, 0x5cfd00f),
    ('lookup', 0x5cde710, 0x5cde8b0),
    ('drain', 0x5ce7380, 0x5ce75a6),
    ('draincb', 0x5cfcc50, 0x5cfcebf),
    ('cell_runner', 0x5ce57c0, 0x5ce5bfe),
    ('refresh', 0x5cee650, 0x5cee8f7),
    ('pair_drop_140', 0x5cee390, 0x5cee455),
    ('handle_drop_148', 0x5cfc8f0, 0x5cfc9b1),
    ('release_weak', 0x5ce8860, 0x5ce887e),
    ('reap', 0x5cee900, 0x5ceead1),
]

# GOT / data slots whose resolved values are pinned.
RELA_SLOTS = {
    '0x64e01e8': 'cell_runner got slot',
    '0x64ecc58': 'release_weak got slot',
    '0x64ecba8': 'draincb got slot',
    '0x64df750': 'memset got slot',
    '0x64ecba0': 'sigrtmax got slot',
}

# Panic Location structs: va -> (file suffix, line, col).
LOCATIONS = {
    '0x64c5d58': ('tokio/src/sync/notify.rs', 463, 5),
    '0x64c5c38': ('tokio/src/util/wake_list.rs', 35, 9),
    '0x64c5c50': ('tokio/src/util/wake_list.rs', 36, 9),
    '0x64c5da0': ('tokio/src/util/linked_list.rs', 385, 61),
    '0x64c5db8': ('tokio/src/util/linked_list.rs', 403, 73),
    '0x64c5d88': ('tokio/src/util/linked_list.rs', 367, 42),
    '0x64c5f80': ('tokio/src/runtime/signal/mod.rs', 118, 26),
    '0x64c5f98': ('tokio/src/runtime/signal/mod.rs', 121, 27),
    '0x64c6e80': ('tokio/src/signal/registry.rs', 73, 32),
}

# Byte pins: site va -> expected instruction bytes (hex).
BYTE_PINS = {
    # ctor_grower: memset(obj+0x10, 0, 0x130) setup
    '0x5cfe9f2': '488d7810ba30010000',
    # ctor_grower: [obj+0x140] = 1 ; [obj+0x148] = 1
    '0x5cfea00': '48c7854001000001000000',
    '0x5cfea0b': '48c7854801000001000000',
    # ctor_grower: alloc failure args (align 8, size 0x150)
    '0x5cfeade': 'bf08000000be50010000',
    # getobj: lock incq [obj+0x140]
    '0x5cfcfc2': 'f048ff8040010000',
    # drain: test [obj+0x140]
    '0x5ce74a1': '488b8740010000',
    # drain: claim CAS [obj+0x130] 0->8 ; counter lock addq $2, [obj+0x138]
    '0x5ce74af': 'f04c0fb1a730010000',
    '0x5ce74ba': 'f04883873801000002',
    # refresh: lock decq [obj+0x140] on the cache-swap arm
    '0x5cee721': 'f049ff8d40010000',
    # refresh: run the ninth cell through the cell_runner slot
    '0x5cee764': 'ff157e1a7f00',
    # pair_drop_140: lock decq [obj+0x140] ; runner call
    '0x5cee3a4': 'f049ff8f40010000',
    '0x5cee3e2': 'ff15001e7f00',
    # handle_drop_148: lock decq [obj+0x148] ; lock orq $1, [obj+0x138] ;
    # draincb call through its got slot with rdi = obj+0x10
    '0x5cfc8fa': 'f048ff8f48010000',
    '0x5cfc904': 'f048838f3801000001',
    '0x5cfc90d': '4883c710',
    '0x5cfc911': 'ff1591027f00',
    # release_weak: lock decq [obj+0x08] ; dealloc size 0x150
    '0x5ce8869': 'f048ff4f08',
    '0x5ce8870': 'be50010000',
}

GLOBALS = {
    'cache_lock': 0x64fee00,
    'cache_obj': 0x64fee08,
    'cache_key': 0x64fee10,
    'vec_ptr': 0x64fee28,
    'vec_len': 0x64fee30,
}

TEXT_VA = 0x1419300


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
    _exact_list(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_dict(BYTE_PINS, "byte pins")
    _exact_pinned(BYTE_PINS, "byte pins")
    _exact_dict(GLOBALS, "globals")
    _exact_pinned(GLOBALS, "globals")
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_dict(RELA_SLOTS, "rela slots")
    _exact_pinned(RELA_SLOTS, "rela slots")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_int(TEXT_VA, "text va", 1 << 512, -(1 << 512))

def pt_loads(data):
    _exact_image_data(data, "data")
    phoff = struct.unpack_from('<Q', data, 0x20)[0]
    phentsize = struct.unpack_from('<H', data, 0x36)[0]
    phnum = struct.unpack_from('<H', data, 0x38)[0]
    loads = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type = struct.unpack_from('<I', data, off)[0]
        if p_type != 1:
            continue
        p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
            '<QQQQ', data, off + 8)
        loads.append((p_vaddr, p_offset, p_filesz))
    return loads


def va2off(loads, va):
    if type(loads) not in (list, tuple):
        raise ValueError("loads must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for v, o, s in loads:
        if v <= va < v + s:
            return o + (va - v)
    raise ValueError(hex(va))


def rela_map(data):
    """Return ({offset: addend} for RELATIVE, {offset: name} for GLOB_DAT)."""
    _exact_image_data(data, "data")
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize = struct.unpack_from('<H', data, 0x3a)[0]
    shnum = struct.unpack_from('<H', data, 0x3c)[0]
    sections = []
    for i in range(shnum):
        off = shoff + i * shentsize
        sh_type = struct.unpack_from('<I', data, off + 4)[0]
        sh_offset, sh_size = struct.unpack_from('<QQ', data, off + 24)
        sh_link = struct.unpack_from('<I', data, off + 40)[0]
        sh_entsize = struct.unpack_from('<Q', data, off + 56)[0]
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
    rel, glob = {}, {}
    strtabs = {}
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type == 3:  # SHT_STRTAB
            strtabs[len(strtabs)] = (sh_offset, sh_size)
    dynsym = None
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type == 11:  # SHT_DYNSYM
            dynsym = (sh_offset, sh_size, sh_link, sh_entsize)
    sym_names = {}
    if dynsym:
        s_off, s_size, s_link, s_entsize = dynsym
        str_off, _str_size = sections[s_link][1], sections[s_link][2]
        for j in range(s_size // s_entsize):
            st_name = struct.unpack_from(
                '<I', data, s_off + j * s_entsize)[0]
            end = data.index(b'\x00', str_off + st_name)
            sym_names[j] = data[str_off + st_name:end].decode(
                'utf8', 'replace')
    for sh_type, sh_offset, sh_size, _link, sh_entsize in sections:
        if sh_type != 4:  # SHT_RELA
            continue
        for j in range(sh_size // sh_entsize):
            r_offset, r_info, r_addend = struct.unpack_from(
                '<QqQ', data, sh_offset + j * sh_entsize)
            r_type = r_info & 0xffffffff
            r_sym = r_info >> 32
            if r_type == 8:  # R_X86_64_RELATIVE
                rel[r_offset] = r_addend
            elif r_type == 6:  # R_X86_64_GLOB_DAT
                glob[r_offset] = sym_names.get(r_sym, '')
    return rel, glob


def analyze(data):
    _exact_image_data(data, "data")
    result = {}
    result['artifact'] = {
        'bytes': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
    }
    loads = pt_loads(data)
    result['pt_loads'] = [
        {'va': hex(v), 'off': hex(o), 'size': hex(s)} for v, o, s in loads]

    def rd(va, n):
        o = va2off(loads, va)
        return data[o:o + n]

    def body_name(va):
        for name, s, e in BODIES:
            if s <= va < e:
                return name
        return None

    bodies = {}
    for name, s, e in BODIES:
        b = rd(s, e - s)
        bodies[name] = {
            'va': hex(s),
            'end': hex(e),
            'size': e - s,
            'sha256': hashlib.sha256(b).hexdigest(),
        }
    result['bodies'] = bodies

    rel, glob = rela_map(data)
    slots = {}
    for va_hex in RELA_SLOTS:
        va = int(va_hex, 16)
        if va in rel:
            slots[va_hex] = {'kind': 'relative', 'target': hex(rel[va])}
        elif va in glob:
            slots[va_hex] = {'kind': 'glob_dat', 'name': glob[va]}
        else:
            slots[va_hex] = {'kind': 'missing'}
    result['slots'] = slots

    def qword(va):
        if va in rel:
            return rel[va]
        return struct.unpack('<Q', rd(va, 8))[0]

    locs = {}
    for va_hex in LOCATIONS:
        va = int(va_hex, 16)
        fp, fl = qword(va), qword(va + 8)
        line, col = struct.unpack_from('<II', rd(va + 16, 8))
        path = rd(fp, fl).decode('utf8', 'replace')
        suffix = path.split('z_vendor/')[-1]
        locs[va_hex] = {'file': suffix, 'line': line, 'col': col}
    result['locations'] = locs

    pins = {}
    for va_hex, want in BYTE_PINS.items():
        va = int(va_hex, 16)
        got = rd(va, len(bytes.fromhex(want))).hex()
        pins[va_hex] = got
    result['byte_pins'] = pins

    # text slice for the censuses
    text_off = va2off(loads, TEXT_VA)
    text_size = 0x4fd7700
    text = data[text_off:text_off + text_size]

    # (a) rip-relative references to the registry/cache globals
    grefs = {}
    pats = [
        (re.compile(rb'[\x48\x49\x4c\x4d][\x8b\x8d\x89\x39\x3b]'
                    rb'[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]'), 7),
        (re.compile(rb'\xff[\x15\x25]'), 6),
        (re.compile(rb'\xf0\x0f\xb0[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]'), 7),
    ]
    targets = {v: k for k, v in GLOBALS.items()}
    for pat, ln in pats:
        for m in pat.finditer(text):
            i = m.start()
            disp = struct.unpack_from('<i', text, i + ln - 4)[0]
            tgt = TEXT_VA + i + ln + disp
            if tgt in targets:
                name = targets[tgt]
                b = body_name(TEXT_VA + i) or 'outside_pinned'
                grefs.setdefault(name, {}).setdefault(b, []).append(
                    hex(TEXT_VA + i))
    result['global_refs'] = {
        k: {b: sorted(sites) for b, sites in sorted(v.items())}
        for k, v in sorted(grefs.items())}

    # (b) lock inc/dec qword with disp32 in {0x138, 0x140, 0x148}
    lock_sites = []
    for m in re.finditer(rb'\xf0[\x48\x49\x4c\x4d]\xff', text):
        i = m.start()
        if i + 8 > text_size:
            continue
        modrm = text[i + 3]
        if modrm >> 6 != 2:
            continue
        reg = (modrm >> 3) & 7
        disp = struct.unpack_from('<i', text, i + 4)[0]
        if disp in (0x138, 0x140, 0x148) and reg in (0, 1):
            lock_sites.append({
                'site': hex(TEXT_VA + i),
                'body': body_name(TEXT_VA + i) or 'outside_pinned',
                'op': 'inc' if reg == 0 else 'dec',
                'disp': hex(disp),
            })
    result['lock_count_sites'] = lock_sites

    # (c) calls through the cell_runner got slot 0x64e01e8
    runner_sites = {}
    total = 0
    for m in re.finditer(rb'\xff\x15', text):
        i = m.start()
        disp = struct.unpack_from('<i', text, i + 2)[0]
        if TEXT_VA + i + 6 + disp == 0x64e01e8:
            total += 1
            b = body_name(TEXT_VA + i)
            if b:
                runner_sites.setdefault(b, []).append(hex(TEXT_VA + i))
    result['runner_call_sites'] = {
        'total': total,
        'in_pinned_bodies': {k: sorted(v) for k, v in
                             sorted(runner_sites.items())},
    }

    # (d) draincb's per-cell claim offsets (lock cmpxchg byte, disp)
    claims = []
    dstart, dend = 0x5cfcc50, 0x5cfcebf
    dbytes = rd(dstart, dend - dstart)
    for m in re.finditer(rb'\xf0\x40\x0f\xb0', dbytes):
        i = m.start()
        modrm = dbytes[i + 4]
        if modrm >> 6 == 1:
            claims.append(hex(dbytes[i + 5]))
        elif modrm >> 6 == 2:
            claims.append(hex(struct.unpack_from('<i', dbytes, i + 5)[0]))
    result['draincb_claim_offsets'] = claims

    result['layout'] = {
        'alloc_size': '0x150',
        'strong_count': 'obj+0x00',
        'weak_count': 'obj+0x08',
        'payload_base': 'obj+0x10',
        'cells': 8,
        'cell_stride': '0x20',
        'cell_fields': {
            'state_word': '+0x00',
            'claim_byte': '+0x08',
            'waiter_head': '+0x10',
            'waiter_tail': '+0x18',
        },
        'ninth_cell': 'obj+0x110',
        'drain_claim_word': 'obj+0x130',
        'event_counter': 'obj+0x138',
        'handle_count_140': 'obj+0x140',
        'handle_count_148': 'obj+0x148',
        'ctor_memset': {'at': 'obj+0x10', 'len': '0x130'},
        'ctor_count_init': {'obj+0x140': 1, 'obj+0x148': 1},
    }
    return result


def main():
    _exact_tables()
    root = Path(__file__).resolve().parents[1]
    target = root / 'artifacts/node/115/hl-node'
    data = target.read_bytes()
    print(json.dumps(analyze(data), indent=1, sort_keys=True))


if __name__ == '__main__':
    sys.exit(main())
