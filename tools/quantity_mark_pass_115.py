#!/usr/bin/env python3
"""Node #115 per-asset mark-quantity pass 0x2c4fe30: model, machine harness, controls and evidence.

The pass takes one perp dex entry (stride 0x510 in the exchange vector), walks its asset slots, resolves each slot's oracle index through
either an ordered map or a ring of 16-byte pairs, reads the index's mark integer from a hashed table, multiplies by the book scale, rounds
half away from zero, saturates to u64 (never below 1), divides by 10**(6 - size decimals), converts the f64 to a 96-bit decimal and
inserts it at the slot key in a local ordered map. The map goes to the sink 0x2c509b0.

`model` is an independent Python statement of that behaviour. `Harness` runs the original bytes in the shared x86-64 interpreter with
hooks for every callee outside the pass and compares event logs and results on every case. Byte patches of the pass and variants of the
model are the negative controls.

    python3 tools/quantity_mark_pass_115.py --out <dir>
"""

import argparse
import hashlib
import json
import math
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantity_pass_x86_115 as cpu  # noqa: E402
from decimal_from_f64_115 import spec_kernel  # noqa: E402

SHA256 = cpu.SHA256
ENTRY = 0x2C4FE30
SINK = 0x2C509B0
INSERT = 0x2DC25D0
GUARD = 0x44E0810
BTREE = 0x35BD660
RINGS = 0x45547E0
KERNEL = 0x5C43C60
DROP_TMP = 0x42320D0
DROP_ERR = 0x2C94F00
DRAIN = 0x2447830
SLOT_DEALLOC, SLOT_FIND, SLOT_ROUND = 0x64DF4A0, 0x64E78B0, 0x64E1890
SLOT_UNWRAP, SLOT_ASSERT, SLOT_ADD, SLOT_MUL, SLOT_INDEX = 0x64DF6A0, 0x64DF830, 0x64DF520, 0x64DF870, 0x64DF848
SLOTS = (SLOT_DEALLOC, SLOT_FIND, SLOT_ROUND, SLOT_UNWRAP, SLOT_ASSERT, SLOT_ADD, SLOT_MUL, SLOT_INDEX)
PANIC_NAMES = {SLOT_UNWRAP: "dex-index", SLOT_ASSERT: "oracle-id", SLOT_ADD: "key-add", SLOT_MUL: "key-mul", SLOT_INDEX: "decimals"}

MIN = 1 << 63
M64 = (1 << 64) - 1
STRIDE = 0x510
SELF = cpu.HEAP_BASE + 0x1000
DEXES = cpu.HEAP_BASE + 0x3000
ARG2 = cpu.HEAP_BASE + 0x6000
ELEMS = cpu.HEAP_BASE + 0x20000
RB = cpu.HEAP_BASE + 0x9000
NAMES = cpu.HEAP_BASE + 0xA000
RINGBUF = cpu.HEAP_BASE + 0xC000
NODE = cpu.HEAP_BASE + 0xE000
OUT = cpu.HEAP_BASE + 0xF000
USED = 0x10000
BIG_USED = 0x70000
OUT_UNTOUCHED = 0xA5A5
HYPE, PURR = b"HYPE", b"PURR"
TABLE = [10.0 ** n for n in range(7)]
SATURATE = float.fromhex("0x1.fffffffffffffp+63")  # 1.844674407370955e19, compared with strictly greater
LIMIT = 2.0 ** 64
BIAS = 2.0 ** 63


class Case:
    def __init__(self):
        self.seed = 0
        self.keys = (0, 0)
        self.scale = 1.0
        self.dexes = []
        self.index = 0
        self.arg2_id = 0
        self.elems = []
        self.marks = {}
        self.rb = (MIN, 0, 0)
        self.tail = bytes(21)
        self.real_kernel = False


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
        if not -(1 << 63) <= value <= (1 << 64):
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
    _exact_int(ARG2, "arg2", 1 << 64, -(1 << 63))
    _exact_float(BIAS, "bias")
    _exact_int(BIG_USED, "big used", 1 << 64, -(1 << 63))
    _exact_int(BTREE, "btree", 1 << 64, -(1 << 63))
    _exact_int(DEXES, "dexes", 1 << 64, -(1 << 63))
    _exact_int(DRAIN, "drain", 1 << 64, -(1 << 63))
    _exact_int(DROP_ERR, "drop err", 1 << 64, -(1 << 63))
    _exact_int(DROP_TMP, "drop tmp", 1 << 64, -(1 << 63))
    _exact_int(ELEMS, "elems", 1 << 64, -(1 << 63))
    _exact_int(ENTRY, "entry", 1 << 64, -(1 << 63))
    _exact_dict(EQUIVALENT_NOTES, "equivalent notes")
    _exact_pinned(EQUIVALENT_NOTES, "equivalent notes")
    _exact_list(FIELD_ROWS, "field rows")
    _exact_pinned(FIELD_ROWS, "field rows")
    _exact_int(GUARD, "guard", 1 << 64, -(1 << 63))
    _exact_bytes(HYPE, "hype")
    _exact_int(INSERT, "insert", 1 << 64, -(1 << 63))
    _exact_int(KERNEL, "kernel", 1 << 64, -(1 << 63))
    _exact_float(LIMIT, "limit")
    _exact_int(M64, "m64", 1 << 64, -(1 << 63))
    _exact_int(MIN, "min", 1 << 64, -(1 << 63))
    _exact_tuple(MUTANTS, "mutants")
    _exact_pinned(MUTANTS, "mutants")
    _exact_int(NAMES, "names", 1 << 64, -(1 << 63))
    _exact_int(NODE, "node", 1 << 64, -(1 << 63))
    _exact_int(OUT, "out", 1 << 64, -(1 << 63))
    _exact_int(OUT_UNTOUCHED, "out untouched", 1 << 64, -(1 << 63))
    _exact_dict(PANIC_NAMES, "panic names")
    _exact_pinned(PANIC_NAMES, "panic names")
    _exact_tuple(PATCHES, "patches")
    _exact_pinned(PATCHES, "patches")
    _exact_bytes(PURR, "purr")
    _exact_int(RB, "rb", 1 << 64, -(1 << 63))
    _exact_dict(REACH, "reach")
    _exact_pinned(REACH, "reach")
    _exact_int(RINGBUF, "ringbuf", 1 << 64, -(1 << 63))
    _exact_int(RINGS, "rings", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_float(SATURATE, "saturate")
    _exact_int(SELF, "self", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
    _exact_int(SINK, "sink", 1 << 64, -(1 << 63))
    _exact_tuple(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_int(SLOT_ADD, "slot add", 1 << 64, -(1 << 63))
    _exact_int(SLOT_ASSERT, "slot assert", 1 << 64, -(1 << 63))
    _exact_int(SLOT_DEALLOC, "slot dealloc", 1 << 64, -(1 << 63))
    _exact_int(SLOT_FIND, "slot find", 1 << 64, -(1 << 63))
    _exact_int(SLOT_INDEX, "slot index", 1 << 64, -(1 << 63))
    _exact_int(SLOT_MUL, "slot mul", 1 << 64, -(1 << 63))
    _exact_int(SLOT_ROUND, "slot round", 1 << 64, -(1 << 63))
    _exact_int(SLOT_UNWRAP, "slot unwrap", 1 << 64, -(1 << 63))
    _exact_int(STRIDE, "stride", 1 << 64, -(1 << 63))
    _exact_list(TABLE, "table")
    _exact_pinned(TABLE, "table", allow_float=True)
    _exact_int(USED, "used", 1 << 64, -(1 << 63))

def u64_cast(x):
    """The saturating f64 -> u64 sequence of the pass for x >= 0 or NaN-free input (see model)."""
    _exact_float(x, "x")
    return M64 if x > SATURATE else int(x)


def round_away(x):
    _exact_float(x, "x")
    if x != x or x in (math.inf, -math.inf):
        return x
    a = abs(x)
    f = math.floor(a)
    r = f + 1.0 if a - f >= 0.5 else float(f)
    return math.copysign(r, x)


def mark_count(mark, scale, mut):
    _exact_int(mark, "mark", 1 << 128, -(1 << 128))
    _exact_float(scale, "scale")
    if type(mut) not in (list, tuple):
        raise ValueError("mut must be an exact list or tuple")
    for _m in mut:
        _exact_str(_m, "mutant")
    prod = float(mark) * scale
    r = round_away(prod)
    if "round_half_even" in mut:
        r = float(round(prod)) if prod == prod and abs(prod) != math.inf else prod
    if "round_floor" in mut and r == r and abs(r) != math.inf:
        r = float(math.floor(prod))
    x = r if r > 0.0 else 0.0
    if x == math.inf:
        x = 0.0
    elif x > LIMIT:
        x = LIMIT
    cast = u64_cast(x) if "no_saturate" not in mut else int(x) & M64
    floor_one = 2 if "floor_two" in mut else 1
    return prod, (cast if cast >= floor_one else floor_one) if "no_floor" not in mut else cast


def model(c, mut=()):
    """Return (events, outcome) the pass must produce for case c."""
    _exact_obj(c, "c")
    if type(mut) not in (list, tuple):
        raise ValueError("mut must be an exact list or tuple")
    for _m in mut:
        _exact_str(_m, "mutant")
    ev = []
    n = len(c.dexes)
    if c.index >= n:
        return ev, ("panic", "dex-index")
    d = c.dexes[c.index]
    ev.append(("guard",))
    ev.append(("guard",))
    code = None
    if d["f378"] == MIN or d["f408"] == MIN + 1:
        code = 0x19E
    elif d["flag58"] != 0 and "ignore_flag58" not in mut:
        code = 0x101
    if code is not None:
        if "swap_codes" in mut:
            code = 0x101 if code == 0x19E else 0x19E
        if c.rb[0] == MIN:
            ev.append(("drain",))
        elif c.rb[0] != 0 or "dealloc_always" in mut:
            ev.append(("dealloc", c.rb[1], c.rb[0] * 24))
        return ev, ("early", code)
    first = c.dexes[0]
    scale0 = (c.scale + -1.0) + 1.0 if "scale_plain" not in mut else c.scale
    inserted = 0
    for i in range(d["count"]):
        if d["id"] * 10000 > M64:
            return ev, ("panic", "key-mul")
        key = d["id"] * 10000 + i
        if key > M64:
            return ev, ("panic", "key-add")
        if d["src"][0] == "btree":
            ev.append(("btree", key))
            v = d["src"][1].get(key)
        else:
            ev.append(("ring", key))
            v = dict((k, val) for k, val in d["src"][3]).get(key)
        if v is None:
            continue
        ev.append(("find", v, c.keys))
        mark = c.marks.get(v, 0)
        if mark == 0:
            continue
        scale = scale0
        if first["id"] == 0 and v <= 0x270F and v < len(c.elems):
            nm, ln = c.elems[v][1], c.elems[v][2]
            if ln == 4 and (nm == HYPE or (nm == PURR and "purr_off" not in mut)):
                scale = 1.0
        prod, count = mark_count(mark, scale, mut)
        ev.append(("round", struct.unpack("<Q", struct.pack("<d", prod))[0]))
        if v // 10000 != first["id"] and "no_id_check" not in mut:
            return ev, ("panic", "oracle-id")
        local = v - (v // 10000) * 10000
        if local >= len(c.elems):
            return ev, ("panic", "oracle-id")
        dec = c.elems[local][0]
        if dec >= 7:
            return ev, ("panic", "decimals")
        div = TABLE[6 - dec] if "dec_off_by_one" not in mut else TABLE[min(6, 7 - dec)]
        q = float(count) / div
        bits = struct.unpack("<Q", struct.pack("<d", q))[0]
        if bits & ((1 << 63) - 1) >= 0x7FF0000000000000:
            ev.append(("drop_err",))
            continue
        expo, frac = (bits >> 52) & 0x7FF, bits & ((1 << 52) - 1)
        positive = 1 if bits >> 63 == 0 else 0
        if "sign_flip" in mut:
            positive ^= 1
        if expo:
            lo, mid, e2 = frac & 0xFFFFFFFF, (frac >> 32) | 0x100000, expo - 1075
        elif frac:
            lo, mid, e2 = frac & 0xFFFFFFFF, frac >> 32, -1074
        else:
            lo = None
        if not mut and not REACH.get("frozen"):
            REACH["zero" if lo is None else "denormal"] += 0 if expo else 1
        if lo is None:
            dec16 = struct.pack("<IIQ", (bits >> 63) << 31, 0, 0)
        else:
            ev.append(("kernel", lo, mid, e2 & 0xFFFFFFFF, positive, 1, 1))
            res = spec_kernel(lo, mid, 0, e2, positive, 1, 0 if "kernel_round_off" in mut else 1)
            if res is None:
                ev.append(("drop_err",))
                continue
            dec16 = struct.pack("<IIQ", *res)
        ev.append(("drop_tmp",))
        ev.append(("insert", key, dec16.hex()))
        inserted += 1
    head = c.tail
    ev.append(("sink", inserted, struct.pack("<QQQQ", *(list(c.rb) + [0])).hex(), (b"\x01" + head).hex(), c.index))
    return ev, ("sink",)


REACH = {"zero": 0, "denormal": 0}

FIELD_ROWS = ["\t".join(r) for r in (
    ("struct", "offset", "width", "use", "first instruction"),
    ("book (rsi)", "0x60", "8+4", "hasher key words passed to the mark table lookup", "0x2c4fece"),
    ("book (rsi)", "0x7a0", "f64", "book scale, formed as (s + -1.0) + 1.0", "0x2c4ffbf"),
    ("book (rsi)", "0x7c8", "8", "pointer to the dex entry vector", "0x2c4fe61"),
    ("book (rsi)", "0x7d0", "8", "dex entry count, bound for the index argument", "0x2c4fe44"),
    ("dex entry", "0x8", "8", "pointer to 32-byte asset metadata rows (first entry only)", "0x2c503b6"),
    ("dex entry", "0x10", "8", "asset slot count; for the first entry also the metadata row count", "0x2c4ffaa"),
    ("dex entry", "0x50", "8", "dex id; slot key is 10000 * id + slot", "0x2c500b6"),
    ("dex entry", "0x58", "8", "nonzero makes the pass return 0x101", "0x2c4ff0c"),
    ("dex entry", "0x148", "table", "oracle index to mark integer table (first entry only)", "0x2c4ffcd"),
    ("dex entry", "0x378", "8", "0x8000000000000000 makes the pass return 0x19e", "0x2c4fee7"),
    ("dex entry", "0x408", "8", "0x8000000000000001 makes the pass return 0x19e", "0x2c4feff"),
    ("dex entry", "0x428", "8", "ring capacity, or 0x8000000000000000 for the ordered-map form", "0x2c500f8"),
    ("dex entry", "0x430", "8", "ring buffer pointer, or ordered-map root", "0x2c50107"),
    ("dex entry", "0x438", "8", "ring head, or ordered-map height", "0x2c50113"),
    ("dex entry", "0x440", "8", "ring length", "0x2c50165"),
    ("metadata row", "0x8", "8", "name pointer (u32 compared with HYPE and PURR)", "0x2c503cd"),
    ("metadata row", "0x10", "8", "name length, must be 4", "0x2c503c1"),
    ("metadata row", "0x1d", "1", "size decimals, below 7", "0x2c502de"),
    ("sink call", "rcx", "32", "moved 32-byte argument r8 (drained or freed on the early exits)", "0x2c50507"),
    ("sink call", "r8", "22", "byte 1 then the first 21 bytes of the third argument", "0x2c50537"),
    ("sink call", "r9", "32", "local map {0, 8, 0, 0} grown by the insert callee; length at +0x18", "0x2c50566"),
    ("sink call", "stack", "8", "the dex entry pointer", "0x2c50566"),
)]


def callee_rows(image):
    _exact_obj(image, "image")
    rows = ["member\tsite\tkind\ttarget\tcount"]
    for name, va in (("root", ENTRY), ("sink", SINK), ("insert", INSERT)):
        start, end = image.exact_fde(va)
        seen = {}
        for row in cpu.decode_range(image, start, end):
            if row.op == "call":
                key = ("direct", row.target)
            elif row.op == "calli":
                key = ("slot", row.a[4])
            else:
                continue
            first, count = seen.get(key, (row.va, 0))
            seen[key] = (first, count + 1)
        for (kind, target), (first, count) in sorted(seen.items(), key=lambda kv: kv[1][0]):
            rows.append("%s\t%#x\t%s\t%#x\t%d" % (name, first, kind, target, count))
        rows.append("%s\tsize\tfde\t%#x\t%d" % (name, start, end - start))
    return rows


def pack_double(x):
    _exact_float(x, "x")
    return struct.unpack("<Q", struct.pack("<d", x))[0]


class Harness:
    def __init__(self, image, patches=None, real_kernel=False):
        self.image = image
        self.real_kernel = real_kernel
        machine = cpu.Machine(image, patches)
        self.machine = machine
        machine.step_limit = 3_000_000
        for target, hook in ((GUARD, self.on_guard), (BTREE, self.on_btree), (RINGS, self.on_ring), (DROP_TMP, self.on_drop_tmp),
                             (INSERT, self.on_insert), (DROP_ERR, self.on_drop_err), (DRAIN, self.on_drain), (SINK, self.on_sink)):
            machine.calls[target] = hook
        if real_kernel:
            machine.real = frozenset((KERNEL,))
        else:
            machine.calls[KERNEL] = self.on_kernel
        hooks = {SLOT_DEALLOC: self.on_dealloc, SLOT_FIND: self.on_find, SLOT_ROUND: self.on_round}
        for slot in (SLOT_UNWRAP, SLOT_ASSERT, SLOT_ADD, SLOT_MUL, SLOT_INDEX):
            hooks[slot] = self.panic_hook(PANIC_NAMES[slot])
        for slot, hook in hooks.items():
            machine.memory.statics[slot] = cpu.MARK_BASE + slot
            machine.slots[cpu.MARK_BASE + slot] = hook
        self.case, self.log = None, []
        self.inserted = 0
        self.node_index = 0

    def expect(self, ok, text):
        if not ok:
            raise cpu.Halt("stub check failed: " + text)

    def panic_hook(self, name):
        def hook(machine):
            raise cpu.Panicked(name)
        return hook

    def on_guard(self, machine):
        self.log.append(("guard",))

    def on_drop_tmp(self, machine):
        self.expect(machine.memory.read(machine.regs[cpu.RDI], 2) == 0xB0, "temporary tag")
        self.log.append(("drop_tmp",))

    def on_drop_err(self, machine):
        self.expect(machine.memory.read(machine.regs[cpu.RDI], 2) == 0xB0, "error tag")
        self.log.append(("drop_err",))

    def on_drain(self, machine):
        machine.memory.write(machine.regs[cpu.RDI], 8, 0)
        self.log.append(("drain",))

    def on_dealloc(self, machine):
        regs = machine.regs
        self.expect(regs[cpu.RDX] & cpu.MASK[4] == 0, "dealloc alignment word")
        self.log.append(("dealloc", regs[cpu.RDI], regs[cpu.RSI]))

    def dex_of(self, address):
        return self.case.dexes[(address - 0x428 - DEXES) // STRIDE]

    def on_btree(self, machine):
        regs, mem = machine.regs, machine.memory
        key = mem.read(regs[cpu.RCX], 8)
        self.log.append(("btree", key))
        found = None
        for d in self.case.dexes:
            if d["src"][0] == "btree" and d["src"][2] == regs[cpu.RSI] and regs[cpu.RDX] == d["src"][3]:
                found = d["src"][1].get(key)
        out = regs[cpu.RDI]
        if found is None:
            mem.write(out, 4, 1)
            return
        slot = self.node_index
        self.node_index += 1
        mem.write(out, 4, 0)
        mem.write(out + 8, 8, NODE)
        mem.write(out + 0x18, 8, slot)
        mem.write(NODE + 0x60 + slot * 8, 8, found)

    def on_ring(self, machine):
        regs, mem = machine.regs, machine.memory
        key = mem.read(regs[cpu.RSI], 8)
        self.log.append(("ring", key))
        d = self.dex_of(regs[cpu.RDI])
        self.expect(d["src"][0] == "ring", "ring owner")
        pairs = d["src"][3]
        hit = [n for n, (k, _) in enumerate(pairs) if k == key]
        if hit:
            regs[cpu.RAX], regs[cpu.RDX] = 0, hit[0]
        else:
            regs[cpu.RAX], regs[cpu.RDX] = 1, 0
        machine.keep_rdx = True

    def on_find(self, machine):
        regs, mem = machine.regs, machine.memory
        self.expect(regs[cpu.RDI] == DEXES + 0x148 and regs[cpu.RCX] == 0, "find table")
        got = (mem.read(regs[cpu.RDX], 8), mem.read(regs[cpu.RDX] + 8, 4))
        self.expect(got == (self.case.keys[0], self.case.keys[1]), "hasher keys")
        v = regs[cpu.RSI]
        self.log.append(("find", v, self.case.keys))
        regs[cpu.RAX] = self.case.marks.get(v, 0)

    def on_round(self, machine):
        bits = machine.xmm[0] & cpu.MASK[8]
        self.log.append(("round", bits))
        x = struct.unpack("<d", struct.pack("<Q", bits))[0]
        machine.xmm_result = pack_double(round_away(x))

    def on_kernel(self, machine):
        regs, mem = machine.regs, machine.memory
        lo, mid, hi = (mem.read(regs[cpu.RSI] + 4 * n, 4) for n in range(3))
        self.expect(hi == 0 and regs[cpu.R8] & 0xFF == 1 and regs[cpu.R9] & 0xFF == 1, "kernel flags")
        e2 = regs[cpu.RDX] & cpu.MASK[4]
        positive = regs[cpu.RCX] & 0xFF
        self.log.append(("kernel", lo, mid, e2, positive, 1, 1))
        signed = e2 - (1 << 32) if e2 >> 31 else e2
        res = spec_kernel(lo, mid, 0, signed, positive, 1, 1)
        out = regs[cpu.RDI]
        if res is None:
            mem.write(out, 4, 0)
        else:
            mem.write(out, 4, 1)
            mem.put_bytes(out + 4, struct.pack("<IIQ", *res))

    def on_insert(self, machine):
        regs, mem = machine.regs, machine.memory
        key = regs[cpu.RDX]
        value = mem.bytes_at(regs[cpu.RCX], 16)
        self.log.append(("insert", key, value.hex()))
        self.inserted += 1
        mem.write(regs[cpu.RSI] + 0x18, 8, self.inserted)

    def on_sink(self, machine):
        regs, mem = machine.regs, machine.memory
        self.expect(regs[cpu.RDX] == 0, "sink third argument")
        rb = mem.bytes_at(regs[cpu.RCX], 32)
        flagged = mem.bytes_at(regs[cpu.R8], 22)
        owner = mem.read(regs[cpu.RSP] + 8, 8)
        mapped = mem.bytes_at(regs[cpu.R9], 32)
        self.expect(struct.unpack("<QQQQ", mapped)[3] == self.inserted, "map length")
        self.log.append(("sink", self.inserted, rb.hex(), flagged.hex(), (owner - DEXES) // STRIDE))
        mem.write(OUT, 2, 0x5151)

    def load(self, c):
        m = self.machine.memory
        m.reset(BIG_USED if len(c.elems) > 64 else USED)
        self.case, self.log, self.inserted, self.node_index = c, [], 0, 0
        w = m.write
        w(SELF + 0x60, 8, c.keys[0])
        w(SELF + 0x68, 4, c.keys[1])
        w(SELF + 0x7A0, 8, pack_double(c.scale))
        w(SELF + 0x7C8, 8, DEXES)
        w(SELF + 0x7D0, 8, len(c.dexes))
        for n, d in enumerate(c.dexes):
            at = DEXES + n * STRIDE
            w(at + 0x10, 8, d["count"])
            w(at + 0x50, 8, d["id"])
            w(at + 0x58, 8, d["flag58"])
            w(at + 0x378, 8, d["f378"])
            w(at + 0x408, 8, d["f408"])
            src = d["src"]
            if src[0] == "btree":
                w(at + 0x428, 8, MIN)
                w(at + 0x430, 8, src[2])
                w(at + 0x438, 8, src[3])
            else:
                cap, head, pairs = src[1], src[2], src[3]
                buf = RINGBUF + n * 0x400
                w(at + 0x428, 8, cap)
                w(at + 0x430, 8, buf)
                w(at + 0x438, 8, head)
                w(at + 0x440, 8, len(pairs))
                for k, (key, val) in enumerate(pairs):
                    pos = (head + k) % cap
                    w(buf + pos * 16, 8, key)
                    w(buf + pos * 16 + 8, 8, val)
        m.put_bytes(ARG2, c.tail)
        w(DEXES + 8, 8, ELEMS)
        for n, (dec, name, ln) in enumerate(c.elems):
            at = ELEMS + n * 32
            w(at + 0x1D, 1, dec)
            w(at + 8, 8, NAMES + n % 64 * 8)
            w(at + 0x10, 8, ln)
            m.put_bytes(NAMES + n % 64 * 8, name)
        m.put_bytes(RB, struct.pack("<QQQQ", *(list(c.rb) + [0])))
        w(OUT, 2, OUT_UNTOUCHED)

    def run(self, c):
        self.load(c)
        mach = self.machine
        try:
            mach.run(ENTRY, {cpu.RDI: OUT, cpu.RSI: SELF, cpu.RDX: ARG2, cpu.RCX: c.index, cpu.R8: RB})
        except cpu.Panicked as stop:
            return self.log, ("panic", str(stop))
        out = mach.memory.read(OUT, 2)
        if out == 0x5151:
            return self.log, ("sink",)
        return self.log, ("early", out)


def gen_case(seed):
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    rng = random.Random(seed * 7919 + 13)
    c = Case()
    c.seed = seed
    c.keys = (rng.getrandbits(64), rng.getrandbits(32))
    c.scale = rng.choice([1.0, 0.5, 2.0, 1e6, 123456.789, 3.7e-5, 1e12, 1e19, 1e-12, 0.0, -2.0, 1e300, math.inf, math.nan,
                          rng.uniform(0.001, 5000.0), 10.0 ** rng.randint(-8, 20), rng.uniform(0.9, 1.1)])
    c.arg2_id = rng.choice([0, 0, 0, 1, 2, 7])
    nel = rng.randint(0, 5)
    names = [HYPE, PURR, b"ETHX", b"BT", b"PURR"]
    c.elems = []
    for _ in range(nel):
        dec = rng.choice([0, 1, 2, 3, 4, 5, 6, 6, 6, 3, 7, 9])
        nm = rng.choice(names)
        ln = 4 if len(nm) == 4 and rng.random() < 0.9 else rng.choice([3, 5, 4])
        c.elems.append((dec, nm.ljust(4, b"x")[:4], ln))
    c.tail = bytes(rng.getrandbits(8) for _ in range(21))
    special = seed % 211 == 3 or seed % 223 == 9
    ndex = 2 if special else rng.choice([1, 1, 2, 3])
    c.dexes = []
    for n in range(ndex):
        did = c.arg2_id if n == 0 else rng.choice([0, 1, 2, 3, 40, 77])
        count = nel if n == 0 else rng.choice([0, 1, 2, 3, 3, 4, 5])
        clean = special and n == 1
        if clean:
            did, count = (1844674407370955, 1700) if seed % 211 == 3 else (1844674407370956, 2)
        keys = [did * 10000 + i for i in range(count)] if did * 10000 < (1 << 64) and count <= 8 else []
        pairs = []
        for k in keys:
            if rng.random() < 0.85:
                local = rng.randrange(max(1, nel + (1 if rng.random() < 0.1 else 0)))
                owner = c.arg2_id if rng.random() < 0.92 else rng.choice([0, 1, 5])
                v = owner * 10000 + local
                if rng.random() < 0.04:
                    v = rng.getrandbits(40)
                pairs.append((k, v))
        for p in pairs:
            if rng.random() < 0.8:
                mag = rng.choice([1, 10, 10 ** 3, 10 ** 6, 10 ** 9, 10 ** 12, 10 ** 15, 10 ** 18, 1 << 63, M64])
                c.marks[p[1]] = rng.randint(1, mag)
        if rng.random() < 0.5:
            src = ("btree", dict(pairs), 0x5000 + 16 * n, rng.randint(0, 3))
        else:
            cap = max(1, len(pairs) + rng.randint(0, 3))
            src = ("ring", cap, rng.randrange(cap), sorted(pairs))
        quiet = clean or rng.random() < 0.8
        c.dexes.append(dict(
            count=count, id=did, flag58=0 if quiet else rng.choice([1, 2, 1 << 40]),
            f378=rng.randrange(1 << 20) if clean or rng.random() > 0.08 else MIN,
            f408=rng.choice([0, 5, MIN, MIN + 2]) if clean or rng.random() > 0.08 else MIN + 1, src=src))
    if special:
        c.index = 1
    else:
        c.index = rng.randrange(len(c.dexes)) if rng.random() < 0.97 else len(c.dexes) + rng.randint(0, 2)
    if rng.random() < 0.5:
        c.rb = (MIN, rng.getrandbits(40), rng.randint(0, 6))
    else:
        c.rb = (rng.choice([0, 0, 3, 8]), rng.getrandbits(40) & ~7, rng.randint(0, 8))
    c.real_kernel = seed % 25 == 0
    if seed % 300 == 7:
        wide(c, rng)
    return c


def wide(c, rng):
    """A first dex with 10000 asset metadata rows so the name probe limit 0x270f is reachable (oracle index 9999)."""
    _exact_obj(c, "c")
    _exact_obj(rng, "rng")
    c.arg2_id = 0
    c.elems = [(rng.choice([2, 3, 4]), b"ETHX", 4) for _ in range(10000)]
    c.elems[9999] = (rng.choice([0, 3, 6]), rng.choice([HYPE, PURR]), 4)
    c.marks = {9999: rng.randint(1, 10 ** 15)}
    c.scale = rng.choice([2.0, 123.5, 0.25, 1e6])
    first = dict(count=10000, id=0, flag58=0, f378=3, f408=0, src=("btree", {}, 0x5000, 0))
    second = dict(count=1, id=5, flag58=0, f378=7, f408=0, src=("btree", {50000: 9999}, 0x5010, 0))
    c.dexes = [first, second]
    c.index = 1


def sig(log, out, skip_kernel=False):
    if type(log) not in (list, tuple):
        raise ValueError("log must be an exact list or tuple")
    if type(out) not in (list, tuple):
        raise ValueError("out must be an exact list or tuple")
    _exact_bool(skip_kernel, "skip_kernel")
    rows = [r for r in log if not (skip_kernel and r[0] == "kernel")]
    return hashlib.sha256(repr((rows, out)).encode()).hexdigest()[:16]


def outcome_name(out):
    if type(out) not in (list, tuple):
        raise ValueError("out must be an exact list or tuple")
    if not out:
        raise ValueError("out must be nonempty")
    _exact_str(out[0], "outcome")
    return out[0] + (":" + str(out[1]) if len(out) > 1 else "")


# (address, byte offset, original byte, replacement byte, meaning)
PATCHES = (
    (0x2C4FE4B, 1, 0x83, 0x82, "dex index bound jae -> jb"),
    (0x2C4FF06, 0, 0x74, 0x75, "sentinel test on +0x408 inverted"),
    (0x2C4FF11, 0, 0x74, 0x75, "busy flag +0x58 test inverted"),
    (0x2C4FEF2, 0, 0x70, 0x71, "None niche test on +0x378 jo -> jno"),
    (0x2C500B1, 1, 0x10, 0x11, "slot key stride 10000 -> 10001"),
    (0x2C500BA, 1, 0x80, 0x81, "key multiply overflow jo -> jno"),
    (0x2C500D0, 1, 0x82, 0x83, "key add carry jb -> jae"),
    (0x2C500E5, 0, 0x74, 0x75, "map-niche skip inside loop inverted"),
    (0x2C50131, 1, 0x84, 0x85, "ordered-map miss test inverted"),
    (0x2C5016C, 1, 0x83, 0x82, "ring length bound jae -> jb"),
    (0x2C5017C, 0, 0x73, 0x72, "ring wrap test inverted"),
    (0x2C501C9, 1, 0x84, 0x85, "dex id zero test inverted"),
    (0x2C50246, 2, 0x5C, 0x58, "u64 cast bias subsd -> addsd"),
    (0x2C50298, 3, 0x01, 0x02, "cast floor 1 -> 2"),
    (0x2C5029C, 3, 0x00, 0x01, "cast floor adc 0 -> 1"),
    (0x2C502B0, 3, 0x0B, 0x0C, "division by 10000 shift 11 -> 12"),
    (0x2C502BC, 1, 0x85, 0x84, "oracle id mismatch test inverted"),
    (0x2C502D0, 1, 0x83, 0x82, "local asset bound jae -> jb"),
    (0x2C502DE, 5, 0x1D, 0x1C, "size decimals byte offset 0x1d -> 0x1c"),
    (0x2C502E4, 3, 0x07, 0x08, "decimals bound 7 -> 8"),
    (0x2C502EE, 1, 0x06, 0x05, "decimals base 6 -> 5"),
    (0x2C50316, 2, 0x03, 0x02, "power table stride 8 -> 4"),
    (0x2C50347, 1, 0x8D, 0x8C, "non-finite test jge -> jl"),
    (0x2C50395, 3, 0x0F, 0x0E, "name probe limit 0x270f -> 0x270e"),
    (0x2C5039C, 1, 0x87, 0x86, "name probe limit branch ja -> jbe"),
    (0x2C503C1, 5, 0x04, 0x05, "name length 4 -> 5"),
    (0x2C503C7, 1, 0x85, 0x84, "name length test inverted"),
    (0x2C50406, 0, 0x74, 0x75, "zero mantissa test inverted"),
    (0x2C50426, 1, 0x99, 0x98, "positive flag setns -> sets"),
    (0x2C50436, 2, 0x01, 0x00, "kernel is64 argument 1 -> 0"),
    (0x2C5043C, 2, 0x01, 0x00, "kernel rounding argument 1 -> 0"),
    (0x2C50458, 1, 0x85, 0x84, "kernel success tag test inverted"),
)

MUTANTS = ("round_half_even", "round_floor", "no_saturate", "floor_two", "no_floor", "ignore_flag58", "swap_codes", "scale_plain",
           "purr_off", "dealloc_always", "no_id_check", "dec_off_by_one", "sign_flip", "kernel_round_off")
# model variants the cases cannot separate, with the reason (checked against the machine, not assumed)
EQUIVALENT_NOTES = {
    0x2C50406: "the zero or denormal exponent branch is dead: the f64 is count / 10**k with count >= 1 and k <= 6, so it is >= 1e-6 and its "
               "exponent field is never 0; the corpus counts zero denormal reaches",
}


def make_patches(image, spec):
    _exact_obj(image, "image")
    if type(spec) not in (list, tuple):
        raise ValueError("spec must be an exact list or tuple")
    patches = {}
    for va, at, old, new, _ in spec:
        offset = image.offset(va + at)
        if image.blob[offset] != old:
            raise cpu.EvidenceError("patch byte mismatch at %#x" % (va + at))
        patches[va + at] = new
    return patches


def run_case(harness, c):
    _exact_obj(harness, "harness")
    _exact_obj(c, "c")
    log, out = harness.run(c)
    return log, out


def compare(harness, c, mut=(), strict=True):
    """Return None if the machine run equals the model, else a short description of the first difference."""
    _exact_obj(harness, "harness")
    _exact_obj(c, "c")
    if type(mut) not in (list, tuple):
        raise ValueError("mut must be an exact list or tuple")
    _exact_bool(strict, "strict")
    try:
        log, out = harness.run(c)
    except cpu.Halt as stop:
        return "halt: %s" % stop
    want_log, want_out = model(c, mut)
    if harness.real_kernel:
        log = [r for r in log if r[0] != "kernel"]
        want_log = [r for r in want_log if r[0] != "kernel"]
    if want_out[0] == "panic" and out[0] == "panic":
        n = len(want_log)
        if out != want_out or log[:n] != want_log:
            return "panic differs: %s vs %s" % (out, want_out)
        return None
    if log != want_log or out != want_out:
        return "differs: machine %s model %s" % (outcome_name(out), outcome_name(want_out))
    return None


def corpus(count):
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    return [gen_case(seed) for seed in range(1, count + 1)]


def write_lines(path, lines):
    _exact_path_or_text(path, "path")
    if type(lines) not in (list, tuple):
        raise ValueError("lines must be an exact list or tuple")
    for _l in lines:
        _exact_str(_l, "line")
    with open(path, "w", newline="\n") as handle:
        for line in lines:
            handle.write(line + "\n")


def static_rows(image):
    _exact_obj(image, "image")
    rows = [("address", "bytes", "meaning")]
    for va, width, meaning in ((0x458DC8, 8, "-1.0 added to the book scale"), (0x4592B0, 8, "+1.0 added back / scale 1.0 for HYPE and PURR"),
                               (0x459090, 8, "2**64 clamp"), (0x459360, 8, "2**63 cast bias"), (0x458D58, 8, "saturation threshold"),
                               (0x459F10, 4, "token name HYPE"), (0x45A1E8, 4, "token name PURR"),
                               (0x5ED748, 56, "powers of ten 10**0..10**6"), (0x4553C4, 12, "zero decimal tail")):
        off = image.offset(va)
        rows.append(("%#x" % va, bytes(image.blob[off:off + width]).hex(), meaning))
    return ["\t".join(r) for r in rows]


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cases", type=int, default=10000)
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    image = cpu.load_image()
    fast, slow = Harness(image), Harness(image, real_kernel=True)
    cases = corpus(args.cases)
    lines, kinds, failures, steps = ["seed\tkernel\tevents\toutcome\tsignature"], {}, [], 0
    for c in cases:
        harness = slow if c.real_kernel else fast
        diff = compare(harness, c)
        log, got = harness.log, None
        if diff:
            failures.append((c.seed, diff))
        want_log, want_out = model(c)
        kinds[outcome_name(want_out)] = kinds.get(outcome_name(want_out), 0) + 1
        shown = [r for r in want_log if not (c.real_kernel and r[0] == "kernel")]
        if c.seed % 2:
            lines.append("%d\t%s\t%d\t%s\t%s" % (c.seed, "real" if c.real_kernel else "stub", len(want_log), outcome_name(want_out),
                                                 sig(want_log, want_out, c.real_kernel)))
        steps += harness.machine.steps - 0
        harness.machine.steps = 0
    if failures:
        raise SystemExit("model and machine differ: %r" % failures[:3])
    write_lines(out / "cases.tsv", lines)
    write_lines(out / "outcome-kinds.tsv", ["outcome\tcases"] + ["%s\t%d" % kv for kv in sorted(kinds.items())])
    write_lines(out / "constants.tsv", static_rows(image))
    # negative controls: byte patches run on the machine, model variants run against the machine's recorded logs
    controls = ["control\tkind\tdetail\tdetected\tfirst_difference"]
    equivalent = ["control\tmeaning\treason"]
    REACH["zero"] = REACH["denormal"] = 0
    for c in cases:
        model(c)
    if REACH["zero"] or REACH["denormal"]:
        raise SystemExit("the dead exponent branch was reached: %r" % REACH)
    reach = dict(REACH)
    REACH["frozen"] = 1
    detected = total = 0
    battery = cases[:1500]
    for va, at, old, new, meaning in PATCHES:
        patched = Harness(image, make_patches(image, [(va, at, old, new, meaning)]))
        hit = ""
        for c in battery:
            if c.real_kernel and not (0x2C50426 <= va <= 0x2C50458):
                continue
            h = patched if not c.real_kernel else Harness(image, patched.machine.patches, real_kernel=True)
            diff = compare(h, c)
            if diff:
                hit = "seed %d %s" % (c.seed, diff[:60])
                break
        total += 1
        detected += bool(hit)
        if not hit and va not in EQUIVALENT_NOTES:
            raise SystemExit("undetected patch without a recorded reason: %#x" % va)
        if not hit:
            equivalent.append("%#x+%d\t%s\t%s" % (va, at, meaning, EQUIVALENT_NOTES[va]))
        controls.append("%#x+%d\tpatch\t%s\t%d\t%s" % (va, at, meaning, bool(hit), hit))
    for name in MUTANTS:
        hit = ""
        for c in cases:
            h = slow if c.real_kernel else fast
            if compare(h, c, (name,)):
                hit = "seed %d" % c.seed
                break
        total += 1
        detected += bool(hit)
        controls.append("%s\tmodel\tvariant of the statement\t%d\t%s" % (name, bool(hit), hit))
    if detected + len(equivalent) - 1 != total:
        raise SystemExit("controls neither detected nor justified")
    write_lines(out / "controls.tsv", controls)
    write_lines(out / "equivalent-mutants.tsv", equivalent)
    write_lines(out / "callees.tsv", callee_rows(image))
    write_lines(out / "fields.tsv", FIELD_ROWS)
    measure = dict(cases=len(cases), sampled_rows=len(lines) - 1, negative_controls=total, negative_detected=detected, equivalent=len(equivalent) - 1,
                   real_kernel_cases=sum(1 for c in cases if c.real_kernel), outcomes=len(kinds),
                   dead_branch_reaches=reach["zero"] + reach["denormal"])
    (out / "measure.json").write_text(json.dumps(measure, indent=1, sort_keys=True) + "\n")
    print(json.dumps(measure, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
