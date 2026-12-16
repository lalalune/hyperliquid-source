#!/usr/bin/env python3
"""Reconstruct the node 115 action router at 0x2bda7c0 and check it against its bytes.

The tool carries (1) an executable model of the router (tag -> variant index,
latency-timer gate, handler choice, argument shape, timer record) and (2) a
small x86-64 interpreter restricted to the instruction forms found in the
router, its 92 arms and its epilogue.  Every case runs the real bytes with
stubbed external calls and compares the recorded call trace, the 128-byte
result copy and the callee-saved registers against the model.  Nothing from
the binary is executed natively and no other program is invoked.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from elf_index import sections


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

ROUTER = 0x2bda7c0
ROUTER_END = 0x2bdb225
JOIN = 0x2bdb167
TABLE = 0x609f00
FLAG_SLOT = 0x64e1028
NOW_FN = 0x5c842e0
RECORD_FN = 0x5c84210
M64 = (1 << 64) - 1

# Handler entry per variant index (arm call targets, read from the arm bytes).
HANDLERS = tuple(int(x, 16) for x in (
    '2c11290 2c05c70 2c12050 2c0ede0 2c1fd40 2c03ed0 2c182b0 2c0da60 2c1c240 2c08ad0 '
    '2c18c40 2c1d070 2c09ff0 2c07730 2c168e0 2c0d190 2c06da0 2c0f350 2c06530 2c08600 '
    '2c1da50 2c13570 2c1df30 2c143d0 2c04e30 2c1aee0 2c1b320 2c0e9a0 2c12c10 2c09980 '
    '2c1edc0 2c03970 2c057b0 2c186f0 2c060b0 2c0a610 2c1f370 2c13e70 2c09400 2c11af0 '
    '2c17dc0 2c103b0 2c0df40 2c1a3f0 2c0ab50 2c14de0 2c07c10 2c08130 2c1e440 2c1f910 '
    '2c19100 2c1b7d0 2c12690 2c08f00 2c0b030 2c15220 2c0ba40 2c10d70 2c19a40 2c139b0 '
    '2c172e0 2c16460 2c17820 2c1cbd0 2c116b0 2c1d590 2c0b5a0 2c068b0 2c1c680 2c1a930 '
    '2c13070 2c0c520 2c1e920 2c1bcb0 2c07260 2c04350 2c048a0 2c0e420 2c15660 2c19f20 '
    '2c16020 2c0fdb0 2c0cb20 2c0d630 2c05370 2c149b0 2c16eb0 2c19610 2c108a0 2c0bfa0 '
    '2c15b40 2c0f810').split())
NO_EXTRA = frozenset((0, 5, 18, 22, 28, 35, 61, 64, 65, 72, 78))   # arms without a tag-pointer fourth argument
# Arms that instead load fourth/fifth arguments by value: index -> ((rcx offset, size), (r8 offset, size) or None)
ARG_LOADS = {18: ((8, 8), (16, 8)), 22: ((16, 8), (24, 8)), 28: ((8, 4), None), 35: ((8, 8), (16, 4)),
             61: ((0x28, 8), None), 65: ((8, 4), None), 78: ((8, 4), None)}
TAG_POINTER = frozenset((20,))
LOCAL_RESULT = 0x7ff000 - 0xf0

REAL = dict(base=0x86, default=20, mask=0x501d, maxbit=14, sentinel=1000000000,
            flag_arg=50, flag_polarity=True, timed_always=False, timed_never=False,
            swap_record=False, skip_second_now=False, handlers=HANDLERS, no_extra=NO_EXTRA, arg_loads=ARG_LOADS,
            tag_pointer=TAG_POINTER)


class Image:
    def __init__(self, data):
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be an exact byte buffer")
        self.parts = []
        for s in sections(data):
            if s['type'] != 8 and s['flags'] & 2 and s['size']:
                self.parts.append((s['address'], data[s['offset']:s['offset'] + s['size']]))
        self.patches = {}

    def byte(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if va in self.patches:
            return self.patches[va]
        for base, blob in self.parts:
            if base <= va < base + len(blob):
                return blob[va - base]
        raise ValueError('unmapped read at %#x' % va)

    def read(self, va, n):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return bytes(self.byte(va + i) for i in range(n))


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
    _exact_dict(ARG_LOADS, "arg loads")
    _exact_pinned(ARG_LOADS, "arg loads")
    _exact_bytes(ARM_ARGS, "arm args")
    _exact_bytes(ARM_PROLOGUE, "arm prologue")
    _exact_bytes(ARM_RCX, "arm rcx")
    _exact_str(DIGEST, "digest")
    _exact_int(FLAG_SLOT, "flag slot", 1 << 512, -(1 << 512))
    _exact_tuple(HANDLERS, "handlers")
    _exact_pinned(HANDLERS, "handlers")
    _exact_int(JOIN, "join", 1 << 512, -(1 << 512))
    _exact_dict(LOAD_FORMS, "load forms")
    _exact_pinned(LOAD_FORMS, "load forms")
    _exact_int(LOCAL_RESULT, "local result", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_tuple(NOWS, "nows")
    _exact_pinned(NOWS, "nows")
    _exact_int(NOW_FN, "now fn", 1 << 512, -(1 << 512))
    if type(NO_EXTRA) is not frozenset:
        raise ValueError("no extra must be an exact frozenset")
    _exact_pinned(NO_EXTRA, "no extra")
    _exact_tuple(PTRS, "ptrs")
    _exact_pinned(PTRS, "ptrs")
    _exact_dict(REAL, "real")
    _exact_pinned(REAL, "real", allow_bool=True)
    _exact_int(RECORD_FN, "record fn", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_int(ROUTER, "router", 1 << 512, -(1 << 512))
    _exact_int(ROUTER_END, "router end", 1 << 512, -(1 << 512))
    _exact_int(TABLE, "table", 1 << 512, -(1 << 512))
    if type(TAG_POINTER) is not frozenset:
        raise ValueError("tag pointer must be an exact frozenset")
    _exact_pinned(TAG_POINTER, "tag pointer")
    _exact_path(TARGET, "target")

def payload_word(k):
    """Deterministic 8-byte word k of the action payload that follows the tag word."""
    _exact_int(k, "k", 1 << 512, -(1 << 512))
    return (0x1122334455667788 + k * 0x0101010101010101) & M64


def payload_at(offset, size):
    """Value a load of `size` bytes at tag pointer + offset sees (offset is a multiple of 8, >= 8)."""
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    return payload_word((offset - 8) // 8) & ((1 << (8 * size)) - 1)


class EmuError(Exception):
    pass


class Emu:
    """Interpreter for the router's instruction subset (flags: CF and ZF only)."""

    def __init__(self, image, tag, flag, nows, ptrs):
        _exact_obj(image, "image")
        _exact_int(tag, "tag", 1 << 512, -(1 << 512))
        if type(flag) not in (int, bool):
            raise ValueError("flag must be an exact flag")
        if type(nows) not in (list, tuple):
            raise ValueError("nows must be an exact list or tuple")
        if type(ptrs) not in (list, tuple):
            raise ValueError("ptrs must be an exact list or tuple")
        self.img = image
        self.mem = {}
        self.r = [0] * 16
        self.cf = self.zf = False
        self.trace = []
        self.visited = set()
        self.flag = flag
        self.nows = list(nows)
        self.rbx_out, self.r_in, self.r_ctx, self.r_tag = ptrs
        # Argument layout: rdi=out, rsi=ctx, rdx=ctx2, rcx=pointer to the tag word.
        self.r[7], self.r[6], self.r[2], self.r[1] = ptrs
        self.w64(self.r_tag, tag)
        for k in range(8):
            self.w64(self.r_tag + 8 + 8 * k, payload_word(k))
        self.r[4] = 0x7ff000
        self.ret_sentinel = 0xdead0000
        self.r[4] -= 8
        self.w64(self.r[4], self.ret_sentinel)
        self.saved = {i: 0x1000 + i * 0x111 for i in (3, 5, 12, 13, 14, 15)}
        for i, v in self.saved.items():
            self.r[i] = v
        # entry args override callee-saved choices made above for rdi/rsi/rdx/rcx only
        self.rip = ROUTER

    def w8(self, a, v):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(v, "v", 1 << 512, -(1 << 512))
        self.mem[a] = v & 0xff

    def r8(self, a):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        if a in self.mem:
            return self.mem[a]
        return self.img.byte(a)

    def rn(self, a, n):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return int.from_bytes(bytes(self.r8(a + i) for i in range(n)), 'little')

    def wn(self, a, v, n):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(v, "v", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        for i, b in enumerate((v & ((1 << (8 * n)) - 1)).to_bytes(n, 'little')):
            self.mem[a + i] = b

    def w64(self, a, v):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(v, "v", 1 << 512, -(1 << 512))
        self.wn(a, v, 8)

    # -- decode helpers
    def u8(self, p):
        _exact_int(p, "p", 1 << 512, -(1 << 512))
        return self.img.byte(p)

    def s8(self, p):
        _exact_int(p, "p", 1 << 512, -(1 << 512))
        v = self.img.byte(p)
        return v - 256 if v > 127 else v

    def s32(self, p):
        _exact_int(p, "p", 1 << 512, -(1 << 512))
        return struct.unpack('<i', self.img.read(p, 4))[0]

    def modrm(self, p, rex, imm=0):
        _exact_int(p, "p", 1 << 512, -(1 << 512))
        _exact_int(rex, "rex", 1 << 512, -(1 << 512))
        _exact_int(imm, "imm", 1 << 512, -(1 << 512))
        m = self.u8(p)
        mod, reg, rm = m >> 6, ((m >> 3) & 7) | ((rex & 4) << 1), m & 7
        p += 1
        if mod == 3:
            return p, reg, ('r', rm | ((rex & 1) << 3))
        if rm == 4:
            sib = self.u8(p)
            p += 1
            base, idx, sc = (sib & 7) | ((rex & 1) << 3), ((sib >> 3) & 7) | ((rex & 2) << 2), sib >> 6
            if (sib & 7) == 5 and mod == 0:
                raise EmuError('sib without base')
            addr = self.r[base] + (0 if idx == 4 else self.r[idx] << sc)
        elif rm == 5 and mod == 0:
            disp = self.s32(p)
            p += 4
            return p, reg, ('m', (p + imm + disp) & M64)
        else:
            addr = self.r[rm | ((rex & 1) << 3)]
        if mod == 1:
            addr += self.s8(p)
            p += 1
        elif mod == 2:
            addr += self.s32(p)
            p += 4
        return p, reg, ('m', addr & M64)

    def get(self, op, size):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if op[0] == 'r':
            return self.r[op[1]] & ((1 << (8 * size)) - 1)
        return self.rn(op[1], size)

    def put(self, op, val, size):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _exact_int(val, "val", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if op[0] == 'r':
            if size == 8:
                self.r[op[1]] = val & M64
            elif size == 4:
                self.r[op[1]] = val & 0xffffffff
            else:
                self.r[op[1]] = (self.r[op[1]] & ~0xff & M64) | (val & 0xff)
        else:
            self.wn(op[1], val, size)

    def cmpflags(self, a, b, size):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(b, "b", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        mask = (1 << (8 * size)) - 1
        a &= mask
        b &= mask
        self.cf = a < b
        self.zf = a == b

    def call(self, target, ret):
        _exact_int(target, "target", 1 << 512, -(1 << 512))
        _exact_int(ret, "ret", 1 << 512, -(1 << 512))
        kind = ('now' if target == NOW_FN else 'record' if target == RECORD_FN else
                'flag' if target == FLAG_SLOT else 'handler' if target in HANDLERS else None)
        if kind is None:
            raise EmuError('unexpected call target %#x' % target)
        r = self.r
        if kind == 'flag':
            self.trace.append(('flag', r[7] & 0xffffffff))
            r[0] = 1 if self.flag else 0
        elif kind == 'now':
            self.trace.append(('now', r[7] & 0xffffffff))
            sec, ns = self.nows.pop(0)
            r[0], r[2] = sec, ns
        elif kind == 'record':
            def pair(a):
                return (self.rn(a, 8), self.rn(a + 8, 4))
            self.trace.append(('record', pair(r[6]), pair(r[2])))
        else:
            self.trace.append(('handler', target, r[7], r[6], r[2], r[1], r[8]))
            seed = target * 0x9e3779b97f4a7c15 & M64
            for i in range(16):
                seed = (seed * 6364136223846793005 + 1442695040888963407) & M64
                self.w64(r[7] + 8 * i, seed)
        for i in (0, 1, 2, 6, 7, 8, 9, 10, 11):
            if not (kind in ('flag', 'now') and i in (0, 2)):
                r[i] = 0xc0c0c0c0 + i
        self.rip = ret

    def step(self):
        p = self.rip
        self.visited.add(p)
        r = self.r
        rex = 0
        b = self.u8(p)
        if 0x40 <= b <= 0x4f:
            rex = b
            p += 1
            b = self.u8(p)
        W = 8 if rex & 8 else 4
        B = (rex & 1) << 3
        p += 1
        if 0x50 <= b <= 0x57:
            r[4] -= 8
            self.w64(r[4], r[(b - 0x50) | B])
        elif 0x58 <= b <= 0x5f:
            r[(b - 0x58) | B] = self.rn(r[4], 8)
            r[4] += 8
        elif b == 0xc3:
            self.rip = self.rn(r[4], 8)
            r[4] += 8
            return
        elif b in (0x81, 0x83):
            n = 4 if b == 0x81 else 1
            p, reg, op = self.modrm(p, rex, n)
            imm = self.s32(p) if n == 4 else self.s8(p)
            p += n
            sub = reg & 7
            a = self.get(op, W)
            if sub == 0:
                self.put(op, a + imm, W)
            elif sub == 5:
                self.cmpflags(a, imm, W)
                self.put(op, a - imm, W)
            elif sub == 7:
                self.cmpflags(a, imm, W)
            else:
                raise EmuError('group1 /%d' % sub)
        elif b in (0x89, 0x8b, 0x8d, 0x01, 0x63, 0x84):
            p, reg, op = self.modrm(p, rex)
            if b == 0x89:
                self.put(op, self.get(('r', reg), W), W)
            elif b == 0x8b:
                self.put(('r', reg), self.get(op, W), W)
            elif b == 0x8d:
                self.put(('r', reg), op[1], W)
            elif b == 0x01:
                self.put(op, self.get(op, W) + self.get(('r', reg), W), W)
            elif b == 0x63:
                v = self.get(op, 4)
                self.put(('r', reg), v - (1 << 32) if v >> 31 else v, 8)
            else:
                self.zf = (self.get(op, 1) & self.get(('r', reg), 1)) == 0
                self.cf = False
        elif b == 0x3d or b == 0x2d:
            imm = self.s32(p)
            p += 4
            a = self.get(('r', 0), W)
            self.cmpflags(a, imm, W)
            if b == 0x2d:
                self.put(('r', 0), a - imm, W)
        elif b == 0x3c:
            self.cmpflags(r[0], self.u8(p), 1)
            p += 1
        elif 0xb8 <= b <= 0xbf:
            r[(b - 0xb8) | B] = struct.unpack('<I', self.img.read(p, 4))[0]
            p += 4
        elif b == 0x0f:
            b2 = self.u8(p)
            p += 1
            if b2 == 0xb6:
                p, reg, op = self.modrm(p, rex)
                self.put(('r', reg), self.get(op, 1), 4)
            elif b2 == 0x43:
                p, reg, op = self.modrm(p, rex)
                v = self.get(op, W) if not self.cf else self.get(('r', reg), W)
                self.put(('r', reg), v, W)
            elif b2 == 0xa3:
                p, reg, op = self.modrm(p, rex)
                self.cf = bool((self.get(op, W) >> (self.get(('r', reg), W) % (8 * W))) & 1)
            elif b2 in (0x28, 0x29):
                p, reg, op = self.modrm(p, rex)
                if op[0] != 'm':
                    raise EmuError('movaps reg-reg')
                xmm = self.xmm.setdefault(reg, 0) if hasattr(self, 'xmm') else None
                if not hasattr(self, 'xmm'):
                    self.xmm = {}
                if b2 == 0x28:
                    self.xmm[reg] = self.rn(op[1], 16)
                else:
                    self.wn(op[1], self.xmm.get(reg, 0), 16)
            else:
                raise EmuError('0f %02x' % b2)
        elif b in (0x73, 0x74, 0x75, 0x77, 0xeb):
            d = self.s8(p)
            p += 1
            take = {0x73: not self.cf, 0x74: self.zf, 0x75: not self.zf,
                    0x77: (not self.cf) and not self.zf, 0xeb: True}[b]
            if take:
                p += d
        elif b == 0xe9:
            d = self.s32(p)
            p += 4 + d
        elif b == 0xe8:
            d = self.s32(p)
            p += 4
            self.call((p + d) & M64, p)
            return
        elif b == 0xff:
            p, reg, op = self.modrm(p, rex)
            sub = reg & 7
            if sub == 2 and op[0] == 'm' and op[1] == FLAG_SLOT:
                self.call(FLAG_SLOT, p)
                return
            if sub == 4 and op[0] == 'r':
                p = r[op[1]]
            else:
                raise EmuError('ff /%d' % sub)
        else:
            raise EmuError('opcode %02x at %#x' % (b, self.rip))
        self.rip = p

    def run(self):
        for _ in range(3000):
            if self.rip == self.ret_sentinel:
                break
            self.step()
        else:
            raise EmuError('step limit')
        out = bytes(self.r8(self.rbx_out + i) for i in range(128))
        saved_ok = all(self.r[i] == v for i, v in self.saved.items()) and self.r[4] == 0x7ff000
        return tuple(self.trace), out, saved_ok


# -- model ---------------------------------------------------------------------

def handler_fill(target):
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    out = bytearray()
    seed = target * 0x9e3779b97f4a7c15 & M64
    for _ in range(16):
        seed = (seed * 6364136223846793005 + 1442695040888963407) & M64
        out += seed.to_bytes(8, 'little')
    return bytes(out[:128])


def accepts(tag, nows, params=REAL):
    """Input domain the reconstruction speaks about (tags with a table slot)."""
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if type(nows) not in (list, tuple):
        raise ValueError("nows must be an exact list or tuple")
    _exact_dict(params, "params")
    if tag >= params['base']:
        if tag - params['base'] >= 92:
            return False
    return all(0 <= ns < params['sentinel'] for _, ns in nows)


def model(tag, flag, nows, ptrs, params=REAL):
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    if type(nows) not in (list, tuple):
        raise ValueError("nows must be an exact list or tuple")
    if type(ptrs) not in (list, tuple):
        raise ValueError("ptrs must be an exact list or tuple")
    _exact_dict(params, "params")
    out_p, ctx, ctx2, tag_p = ptrs
    index = tag - params['base'] if tag >= params['base'] else params['default']
    low = ((tag - params['base']) & 0xff) if tag >= params['base'] else params['default']
    gated = low <= params['maxbit'] and (params['mask'] >> low) & 1
    trace = []
    timed = True
    if gated and not params['timed_always']:
        trace.append(('flag', params['flag_arg']))
        timed = bool(flag) == params['flag_polarity']
    if params['timed_never']:
        timed = False
    nows = list(nows)
    start = None
    if timed:
        trace.append(('now', 1))
        start = nows.pop(0)
    r8 = None
    if index in params['no_extra']:
        spec = params['arg_loads'].get(index)
        if spec is None:
            extra = ('none', tag_p)
        else:
            extra = payload_at(*spec[0])
            r8 = payload_at(*spec[1]) if spec[1] else None
    else:
        extra = tag_p if index in params['tag_pointer'] else tag_p + 8
    target = params['handlers'][index]
    trace.append(('handler', target, LOCAL_RESULT, ctx, ctx2, extra, r8))
    # The epilogue compares the saved start nanoseconds with the sentinel
    # that the untimed path loads, so a timed start never matches it.
    if timed and start[1] != params['sentinel']:
        if not params['skip_second_now']:
            trace.append(('now', 1))
        end = nows.pop(0) if not params['skip_second_now'] else start
        a, b = (start, end) if params['swap_record'] else (end, start)
        trace.append(('record', (a[0], a[1]), (b[0], b[1])))
    return tuple(trace), handler_fill(target)


def compare(real, mod, extra_ok=True):
    """Equality of (trace, result) ignoring rcx for arms that do not set it."""
    if type(real) not in (list, tuple):
        raise ValueError("real must be an exact list or tuple")
    if type(mod) not in (list, tuple):
        raise ValueError("mod must be an exact list or tuple")
    _exact_bool(extra_ok, "extra_ok")
    t1, o1, ok = real
    t2, o2 = mod
    if not ok or o1 != o2 or len(t1) != len(t2):
        return False
    for a, b in zip(t1, t2):
        if a[0] == 'handler':
            if a[:5] != b[:5]:
                return False
            if isinstance(b[5], tuple):
                if a[5] in (b[5][1], b[5][1] + 8):
                    return False
            elif a[5] != b[5]:
                return False
            if b[6] is not None and a[6] != b[6]:
                return False
        elif a != b:
            return False
    return True


# -- cases ----------------------------------------------------------------------

NOWS = (
    ((1700000000, 5), (1700000000, 999999999)),
    ((0, 0), (0, 0)),
    ((1794169131, 123456789), (1794169131, 123456790)),
    ((2**63, 999999999), (2**63 + 1, 0)),
    ((7, 500000000), (8, 499999999)),
    ((2**64 - 1, 1), (0, 2)),
    ((11, 999999999), (11, 999999999)),
    ((100, 0), (99, 5)),
)
PTRS = (
    (0x600000, 0x500000, 0x510000, 0x520000),
    (0x601000, 0x501230, 0x511230, 0x521230),
    (0x7000, 0x8000, 0x9000, 0xa000),
    (0x610000, 0x510008, 0x520008, 0x530008),
)


def valid_tags():
    return list(range(0, 0x86)) + list(range(0x86, 0x86 + 92))


def case_inputs(per_tag):
    _exact_int(per_tag, "per_tag", 1 << 512, -(1 << 512))
    for tag in valid_tags():
        for v in range(per_tag):
            yield tag, v & 1, NOWS[(v // 2 + tag) % len(NOWS)], PTRS[(v * 3 + tag) % len(PTRS)]


def run_real(image, tag, flag, nows, ptrs):
    _exact_obj(image, "image")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    if type(nows) not in (list, tuple):
        raise ValueError("nows must be an exact list or tuple")
    if type(ptrs) not in (list, tuple):
        raise ValueError("ptrs must be an exact list or tuple")
    emu = Emu(image, tag, flag, nows, ptrs)
    res = emu.run()
    return res, emu.visited


def load():
    data = Path(TARGET).read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise SystemExit('input binary digest mismatch')
    return Image(data)


# -- controls ----------------------------------------------------------------------

def model_mutants():
    def tweak(**kw):
        p = dict(REAL)
        p.update(kw)
        return p
    hs = list(HANDLERS)
    swapped = hs[:]
    swapped[3], swapped[4] = swapped[4], swapped[3]
    swapped2 = hs[:]
    swapped2[89], swapped2[91] = swapped2[91], swapped2[89]
    off = hs[:]
    off[19] += 0x10
    out = [
        ('base_minus_one', tweak(base=0x85)), ('base_plus_one', tweak(base=0x87)),
        ('default_19', tweak(default=19)), ('default_21', tweak(default=21)),
        ('maxbit_13', tweak(maxbit=13)), ('gate_bit_15_added', tweak(maxbit=15, mask=REAL['mask'] | (1 << 15))),
        ('sentinel_minus_one', tweak(sentinel=999999999)),
        ('flag_arg_51', tweak(flag_arg=51)), ('flag_inverted', tweak(flag_polarity=False)),
        ('timed_always', tweak(timed_always=True)), ('timed_never', tweak(timed_never=True)),
        ('swap_record', tweak(swap_record=True)), ('skip_second_now', tweak(skip_second_now=True)),
        ('swap_handlers_3_4', tweak(handlers=tuple(swapped))),
        ('swap_handlers_89_91', tweak(handlers=tuple(swapped2))),
        ('handler_19_plus_16', tweak(handlers=tuple(off))),
        ('extra_arg_added_noop', tweak(no_extra=NO_EXTRA - {0})),
        ('arm18_rcx_offset_16', tweak(arg_loads={**ARG_LOADS, 18: ((16, 8), (16, 8))})),
        ('arm28_rcx_widened', tweak(arg_loads={**ARG_LOADS, 28: ((8, 8), None)})),
        ('arm35_r8_widened', tweak(arg_loads={**ARG_LOADS, 35: ((8, 8), (16, 8))})),
        ('arm61_rcx_offset_8', tweak(arg_loads={**ARG_LOADS, 61: ((8, 8), None)})),
        ('arm22_r8_narrowed', tweak(arg_loads={**ARG_LOADS, 22: ((16, 8), (24, 4))})),
        ('tag_pointer_arm_plus8', tweak(tag_pointer=frozenset())),
        ('extra_arg_dropped_last', tweak(no_extra=NO_EXTRA | {91})),
        ('extra_arg_dropped_display', tweak(no_extra=NO_EXTRA | {19})),
    ]
    for bit in (0, 2, 3, 4, 12, 14):
        out.append(('mask_clear_bit_%d' % bit, tweak(mask=REAL['mask'] & ~(1 << bit))))
    for bit in (1, 5, 13):
        out.append(('mask_set_bit_%d' % bit, tweak(mask=REAL['mask'] | (1 << bit))))
    return out


def byte_damage():
    return [
        ('mask_imm', 0x2bda7fc, 0x1d, 0x1f), ('maxbit_cmp', 0x2bda7f5, 0x0e, 0x0d),
        ('flag_edi', 0x2bda806, 0x32, 0x33), ('sentinel_imm', 0x2bda829, 0x3b, 0x3a),
        ('table_entry_5', TABLE + 20, 0xb4, 0xb0), ('sub_base', 0x2bda82f, 0x86, 0x85),
        ('default_ecx', 0x2bda834, 0x14, 0x15), ('arm_extra_imm', 0x2bdad08, 0x08, 0x10),
        ('join_cmp', 0x2bdb169, 0x00, 0x01), ('record_arg_swap', 0x2bdb18a, 0xb4, 0xac),
    ]


ARM_PROLOGUE = bytes.fromhex('4983c708')   # add $8,%r15
ARM_ARGS = bytes.fromhex('4889e7' '4c89ee' '4c89e2')   # mov %rsp,%rdi; mov %r13,%rsi; mov %r12,%rdx
ARM_RCX = bytes.fromhex('4c89f9')   # mov %r15,%rcx
# mov disp8(%r15),%rcx / %ecx / %r8 / %r8d: two-byte head -> (register, size)
LOAD_FORMS = {bytes.fromhex('498b'): ('rcx', 8), bytes.fromhex('418b'): ('rcx', 4),
              bytes.fromhex('4d8b'): ('r8', 8), bytes.fromhex('458b'): ('r8', 4)}


def shape_of(i):
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    if i in ARG_LOADS:
        rcx, r8 = ARG_LOADS[i]
        parts = ['rcx=[%d:%d]' % rcx] + (['r8=[%d:%d]' % r8] if r8 else [])
        return 'loads(%s)' % ','.join(sorted(parts))
    return 'none' if i in NO_EXTRA else 'tag_pointer' if i in TAG_POINTER else 'tag_pointer_plus_8'


def decode_arm(image, index):
    """Decode arm `index` from the jump table by fixed byte patterns.

    Returns (arm_va, handler_va, shape, join_target) where shape is
    'tag_pointer_plus_8' (prologue add then rcx = r15), 'tag_pointer'
    (rcx = r15 only) or 'none'.  Raises ValueError for any other layout.
    """
    _exact_obj(image, "image")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    if not 0 <= index < 92:
        raise ValueError('arm index outside the 92-slot table')
    entry = struct.unpack('<i', image.read(TABLE + 4 * index, 4))[0]
    arm = TABLE + entry
    pos = arm
    plus8 = image.read(pos, 4) == ARM_PROLOGUE
    if plus8:
        pos += 4
    loads = {}
    while image.read(pos, 2) in LOAD_FORMS and image.byte(pos + 2) in (0x4f, 0x47):
        head = image.read(pos, 2)
        reg, size = LOAD_FORMS[head]
        if (reg == 'rcx') != (image.byte(pos + 2) == 0x4f):
            raise ValueError('arm %d has a malformed argument load' % index)
        loads[reg] = (image.byte(pos + 3), size)
        pos += 4
    for part in (ARM_ARGS[:3], ARM_ARGS[3:6], ARM_ARGS[6:]):
        if image.read(pos, 3) != part:
            raise ValueError('arm %d lacks the fixed argument moves' % index)
        pos += 3
    has_rcx = image.read(pos, 3) == ARM_RCX
    if has_rcx:
        pos += 3
    if image.byte(pos) != 0xe8:
        raise ValueError('arm %d has no direct call' % index)
    handler = (pos + 5 + struct.unpack('<i', image.read(pos + 1, 4))[0]) & M64
    pos += 5
    if image.byte(pos) == 0xe9:
        join = (pos + 5 + struct.unpack('<i', image.read(pos + 1, 4))[0]) & M64
    elif pos == JOIN:
        join = pos
    elif image.byte(pos) == 0xeb:
        join = pos + 2 + struct.unpack('<b', image.read(pos + 1, 1))[0]
    else:
        raise ValueError('arm %d does not jump to the join' % index)
    if plus8 and not has_rcx:
        raise ValueError('arm %d adds to r15 without passing it' % index)
    if loads and (plus8 or has_rcx):
        raise ValueError('arm %d mixes loaded and pointer arguments' % index)
    if loads:
        shape = 'loads(%s)' % ','.join('%s=[%d:%d]' % (r, loads[r][0], loads[r][1]) for r in sorted(loads))
    else:
        shape = ('tag_pointer_plus_8' if plus8 else 'tag_pointer') if has_rcx else 'none'
    return arm, handler, shape, join


def verify_arms(image):
    """Check HANDLERS / NO_EXTRA / TAG_POINTER against the arm bytes."""
    _exact_obj(image, "image")
    for i in range(92):
        arm, handler, shape, join = decode_arm(image, i)
        want = shape_of(i)
        if handler != HANDLERS[i] or shape != want or join != JOIN:
            raise SystemExit('arm %d disagrees with the model table' % i)
        if not ROUTER <= arm < ROUTER_END:
            raise SystemExit('arm %d lies outside the router FDE' % i)


def main():
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    image = load()
    verify_arms(image)
    per_tag = 46
    cases = 0
    fails = 0
    visited = {}
    sample = []
    arm_rows = {}
    for n, (tag, flag, nows, ptrs) in enumerate(case_inputs(per_tag)):
        real, seen = run_real(image, tag, flag, nows, ptrs)
        mod = model(tag, flag, nows, ptrs)
        cases += 1
        ok = compare(real, mod)
        fails += not ok
        for a in seen:
            visited[a] = visited.get(a, 0) + 1
        if n % 40 == 0:
            sample.append((n, tag, flag, nows, ptrs, ok, real[0]))
        if tag >= 0x86 and tag - 0x86 not in arm_rows:
            arm_rows[tag - 0x86] = [t for t in real[0] if t[0] == 'handler'][0]
    if fails:
        raise SystemExit('model disagrees with bytes on %d cases' % fails)

    # controls: detection set = every tag x 8 variants
    detect = list(case_inputs(8))
    reals = [run_real(image, *c)[0] for c in detect]
    controls = []
    for name, params in model_mutants():
        hit = any(not compare(r, model(*c, params=params)) for r, c in zip(reals, detect))
        controls.append(('model-mutant', name, hit))
    for name, va, old, new in byte_damage():
        if image.byte(va) != old:
            raise SystemExit('damage anchor %s is not %#x at %#x' % (name, old, va))
        image.patches[va] = new
        hit = False
        for c in detect:
            try:
                res, _ = run_real(image, *c)
            except (EmuError, ValueError, IndexError):
                hit = True
                break
            if not compare(res, model(*c)):
                hit = True
                break
        image.patches.clear()
        controls.append(('byte-damage', name, hit))
    for name, tag, nows in (('tag_just_past_table', 0x86 + 92, NOWS[0]), ('tag_large', 1 << 40, NOWS[1]),
                            ('tag_u64_max', M64, NOWS[2]), ('nanos_equals_sentinel', 0x86, ((1, 1000000000), (2, 0)))):
        controls.append(('out-of-domain', name, not accepts(tag, nows)))
    controls.append(('out-of-domain', 'start_nanos_over_sentinel', not accepts(0x86, ((1, 2000000000), (2, 0)))))
    detected = sum(1 for c in controls if c[2])

    (out / 'arms.tsv').write_text(
        'index\ttag\thandler_va\tfourth_argument\tgated_by_flag_50\n' + ''.join(
            '%d\t%#x\t%#x\t%s\t%d\n' % (
                i, 0x86 + i, HANDLERS[i],
                shape_of(i),
                i in (0, 2, 3, 4, 12, 14))
            for i in range(92)))
    (out / 'coverage.tsv').write_text(
        'instruction_va\tcases_reaching\n' + ''.join('%#x\t%d\n' % (a, visited[a]) for a in sorted(visited)))
    lines = ['case\ttag\tflag\tstart\tend\tpointers\tagree\tcalls\n']
    for n, tag, flag, nows, ptrs, ok, tr in sample:
        lines.append('%d\t%#x\t%d\t%s\t%s\t%s\t%d\t%s\n' % (
            n, tag, flag, nows[0], nows[1], ','.join('%#x' % p for p in ptrs), ok,
            ';'.join('%s' % (t[0] if t[0] != 'handler' else 'handler@%#x' % t[1]) for t in tr)))
    (out / 'cases-sample.tsv').write_text(''.join(lines))
    (out / 'controls.tsv').write_text('kind\tname\tdetected\n' + ''.join('%s\t%s\t%d\n' % (k, n, d) for k, n, d in controls))
    (out / 'summary.json').write_text(json.dumps({
        'router_start': hex(ROUTER), 'router_end': hex(ROUTER_END), 'join': hex(JOIN), 'table': hex(TABLE),
        'binary_sha256': DIGEST, 'arms': 92, 'instructions_reached': len(visited),
        'plus8_argument_arms': 92 - len(NO_EXTRA) - len(TAG_POINTER), 'tag_pointer_arms': len(TAG_POINTER), 'no_argument_arms': len(NO_EXTRA) - len(ARG_LOADS), 'loaded_argument_arms': len(ARG_LOADS), 'flag_gated_indices': [0, 2, 3, 4, 12, 14],
        'sentinel': REAL['sentinel'], 'flag_argument': REAL['flag_arg'], 'cases': cases,
    }, indent=1, sort_keys=True) + '\n')
    (out / 'measure.json').write_text(json.dumps({
        'cases': cases, 'negative_controls': len(controls), 'negative_detected': detected,
    }, indent=1, sort_keys=True) + '\n')
    print('cases', cases, 'controls', len(controls), 'detected', detected)


if __name__ == '__main__':
    main()
