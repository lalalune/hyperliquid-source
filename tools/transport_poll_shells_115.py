#!/usr/bin/env python3
"""Static, digest-bound model of two node #115 transport poll shells.

New independently authored tooling.  It never runs the target: the function
bytes are decoded and interpreted by a small x86-64 subset interpreter, and the
result is compared with a plain Python reconstruction on generated inputs.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_index  # noqa: E402
import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032
WRITE_ALL = 0x5ab3a50          # tcp_stream.rs write-all poll shell
WRITE_ALL_LEN = 320
GATE = 0x5ab6ce0               # tcp write.rs compression-gate poll shell
GATE_LEN = 272
FUNCTIONS = {WRITE_ALL: WRITE_ALL_LEN, GATE: GATE_LEN}
M64 = (1 << 64) - 1
STACK_TOP = 0x70000000
SENTINEL = 0x7ffff000

CALLEE_WRITE = 0x5cdfa50       # cursor writer called by WRITE_ALL
CALLEE_ERR = 0x4ece740         # io::Error conversion called by WRITE_ALL
CALLEE_GATE = 0x5ab5be0        # inner poll called by GATE
CALLEE_DROP = 0x5a59590        # inner drop called by GATE
UNWIND_RESUME = 0x63f0a50
SLOT_CONST_ERR = 0x64e0750     # GOT slot: io::Error constructor (kind, msg, len)
SLOT_PANICS = (0x64df848, 0x64e1360, 0x64e1368, 0x64df4c0)

CF, ZF = 1, 2


class Fault(Exception):
    pass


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
    _exact_tuple(BAD_STATES, "bad states")
    _exact_pinned(BAD_STATES, "bad states")
    _exact_int(BASE, "base", 1 << 512, -(1 << 512))
    _exact_int(CALLEE_DROP, "callee drop", 1 << 512, -(1 << 512))
    _exact_int(CALLEE_ERR, "callee err", 1 << 512, -(1 << 512))
    _exact_int(CALLEE_GATE, "callee gate", 1 << 512, -(1 << 512))
    _exact_int(CALLEE_WRITE, "callee write", 1 << 512, -(1 << 512))
    _exact_int(CASES_PER_FUNCTION, "cases per function", 1 << 512, -(1 << 512))
    _exact_int(CF, "cf", 1 << 512, -(1 << 512))
    _exact_int(CONTROL_CASES, "control cases", 1 << 512, -(1 << 512))
    _exact_tuple(CORRUPTIONS, "corruptions")
    _exact_pinned(CORRUPTIONS, "corruptions")
    _exact_int(COUNTER, "counter", 1 << 512, -(1 << 512))
    _exact_int(CTX, "ctx", 1 << 512, -(1 << 512))
    _exact_str(DIGEST, "digest")
    _exact_tuple(EDGE, "edge")
    _exact_pinned(EDGE, "edge")
    _exact_tuple(EDGE_FIELDS, "edge fields")
    _exact_pinned(EDGE_FIELDS, "edge fields")
    _exact_dict(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_int(GATE, "gate", 1 << 512, -(1 << 512))
    _exact_int(GATE_LEN, "gate len", 1 << 512, -(1 << 512))
    _exact_tuple(GATE_MUTATIONS, "gate mutations")
    _exact_pinned(GATE_MUTATIONS, "gate mutations")
    _exact_dict(GENERATORS, "generators")
    _exact_dict(HOOK_ARGS, "hook args")
    _exact_pinned(HOOK_ARGS, "hook args")
    _exact_int(LOC_GATE_STATE, "loc gate state", 1 << 512, -(1 << 512))
    _exact_int(LOC_SLICE, "loc slice", 1 << 512, -(1 << 512))
    _exact_int(LOC_STATE, "loc state", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_int(MSG_ZERO, "msg zero", 1 << 512, -(1 << 512))
    _exact_int(OWNER, "owner", 1 << 512, -(1 << 512))
    _exact_tuple(PADS, "pads")
    _exact_pinned(PADS, "pads", allow_bool=True)
    _exact_int(PAD_CASES, "pad cases", 1 << 512, -(1 << 512))
    _exact_tuple(PANIC_ARGS, "panic args")
    _exact_pinned(PANIC_ARGS, "panic args")
    _exact_path(ROOT, "root")
    _exact_int(SAMPLE_ROWS, "sample rows", 1 << 512, -(1 << 512))
    _exact_dict(SEEDS, "seeds")
    _exact_pinned(SEEDS, "seeds")
    _exact_int(SENTINEL, "sentinel", 1 << 512, -(1 << 512))
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_int(SLOT_CONST_ERR, "slot const err", 1 << 512, -(1 << 512))
    _exact_tuple(SLOT_PANICS, "slot panics")
    _exact_pinned(SLOT_PANICS, "slot panics")
    _exact_int(STACK_TOP, "stack top", 1 << 512, -(1 << 512))
    _exact_dict(STATE_AT, "state at")
    _exact_pinned(STATE_AT, "state at")
    _exact_path(TARGET, "target")
    _exact_int(UNWIND_RESUME, "unwind resume", 1 << 512, -(1 << 512))
    _exact_int(WRITE_ALL, "write all", 1 << 512, -(1 << 512))
    _exact_int(WRITE_ALL_LEN, "write all len", 1 << 512, -(1 << 512))
    _exact_tuple(WRITE_MUTATIONS, "write mutations")
    _exact_pinned(WRITE_MUTATIONS, "write mutations")
    _exact_int(ZF, "zf", 1 << 512, -(1 << 512))

def require(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def authenticate(data):
    _exact_image_data(data, "data")
    require(len(data) == SIZE, 'target size')
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'target digest')


class Image:
    """File-backed view of the binary; NOBITS sections are excluded."""

    def __init__(self, data):
        _exact_image_data(data, "data")
        self.data = data
        self.secs = [s for s in elf_index.sections(data)
                     if s['type'] != 8 and s['address'] and s['size']]
        self.patch = {}

    def offset(self, va, size=1):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        for s in self.secs:
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise ValueError('VA is not file backed: %#x' % va)

    def read(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        o = self.offset(va, size)
        raw = bytearray(self.data[o:o + size])
        for i in range(size):
            if va + i in self.patch:
                raw[i] = self.patch[va + i]
        return bytes(raw)


def function_extents(data):
    """Return {start: end} for the FDEs named in FUNCTIONS, from .eh_frame."""
    _exact_image_data(data, "data")
    result = fde_extents.fde_extents(data)
    fdes = result[1] if isinstance(result, tuple) else result
    if isinstance(fdes, dict):
        fdes = fdes.get('fdes', fdes.get('records', []))
    out = {}
    for f in fdes:
        if f['start'] in FUNCTIONS:
            out[f['start']] = f['end']
    return out


# ---------------------------------------------------------------- decoding

def sx(value, bits):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    return value - (1 << bits) if value >> (bits - 1) else value


class Insn:
    __slots__ = ('va', 'raw', 'length', 'op', 'a', 'b', 'c', 'size', 'text')

    def __init__(self, va, raw, op, size=8, a=None, b=None, c=None):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_image_data(raw, "raw")
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        if type(b) is bool or type(b) is float or (isinstance(b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("b must be exact")
        if type(c) is bool or type(c) is float or (isinstance(c, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(c) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("c must be exact")
        self.va, self.raw, self.length = va, raw, len(raw)
        self.op, self.size, self.a, self.b, self.c = op, size, a, b, c


def decode(code, va):
    """Decode one instruction of the subset that the two functions use."""
    _exact_image_data(code, "code")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    p = 0
    pfx66 = pf2 = lock = False
    while code[p] in (0x66, 0xf2, 0xf3, 0xf0):
        pfx66 |= code[p] == 0x66
        pf2 |= code[p] == 0xf2
        lock |= code[p] == 0xf0
        p += 1
    rex = 0
    if 0x40 <= code[p] <= 0x4f:
        rex = code[p]
        p += 1
    w, r, x, b = (rex >> 3) & 1, (rex >> 2) & 1, (rex >> 1) & 1, rex & 1
    op = code[p]
    p += 1
    osz = 8 if w else (2 if pfx66 else 4)

    def modrm():
        nonlocal p
        m = code[p]
        p += 1
        mod, reg, rm = m >> 6, ((m >> 3) & 7) | (r << 3), m & 7
        if mod == 3:
            return ('r', rm | (b << 3)), reg
        base = index = None
        scale = 1
        disp = 0
        if rm == 4:
            sib = code[p]
            p += 1
            scale = 1 << (sib >> 6)
            idx = ((sib >> 3) & 7) | (x << 3)
            index = None if idx == 4 else idx
            sb = sib & 7
            if sb == 5 and mod == 0:
                raise ValueError('absolute SIB base is outside the subset')
            base = sb | (b << 3)
        elif rm == 5 and mod == 0:
            disp = sx(struct.unpack_from('<I', code, p)[0], 32)
            p += 4
            return ('m', 'rip', None, 1, disp), reg
        else:
            base = rm | (b << 3)
        if mod == 1:
            disp = sx(code[p], 8)
            p += 1
        elif mod == 2:
            disp = sx(struct.unpack_from('<I', code, p)[0], 32)
            p += 4
        return ('m', base, index, scale, disp), reg

    def imm(n):
        nonlocal p
        v = int.from_bytes(code[p:p + n], 'little')
        p += n
        return v

    def done(*args, **kw):
        return Insn(va, bytes(code[:p]), *args, **kw)

    if 0x50 <= op <= 0x57:
        return done('push', 8, ('r', (op - 0x50) | (b << 3)))
    if 0x58 <= op <= 0x5f:
        return done('pop', 8, ('r', (op - 0x58) | (b << 3)))
    if op in (0x01, 0x03, 0x29, 0x31, 0x39, 0x85, 0x89, 0x8b, 0x20, 0x88, 0x63, 0x8d):
        rm, reg = modrm()
        names = {0x01: 'add', 0x03: 'add', 0x29: 'sub', 0x31: 'xor', 0x39: 'cmp',
                 0x85: 'test', 0x89: 'mov', 0x8b: 'mov', 0x20: 'and', 0x88: 'mov',
                 0x63: 'movslq', 0x8d: 'lea'}
        size = 1 if op in (0x20, 0x88) else osz
        if op in (0x03, 0x8b, 0x63, 0x8d):
            dst, src = ('r', reg), rm
        else:
            dst, src = rm, ('r', reg)
        if op == 0x63:
            size = 8
        if op == 0x8d:
            size = 8
        return done(names[op], size, dst, src, lock)
    if op in (0xc6, 0xc7):
        rm, reg = modrm()
        require(reg & 7 == 0, 'C6/C7 extension')
        size = 1 if op == 0xc6 else osz
        v = imm(1 if op == 0xc6 else (2 if size == 2 else 4))
        if size == 8:
            v = sx(v, 32) & M64
        return done('mov', size, rm, ('i', v))
    if op == 0xf6:
        rm, reg = modrm()
        require(reg & 7 == 0, 'F6 extension')
        return done('test', 1, rm, ('i', imm(1)))
    if op == 0x83:
        rm, reg = modrm()
        v = sx(imm(1), 8) & ((1 << (8 * osz)) - 1)
        name = {0: 'add', 7: 'cmp'}[reg & 7]
        return done(name, osz, rm, ('i', v), lock)
    if op == 0x3d:
        v = imm(4)
        return done('cmp', osz, ('r', 0), ('i', sx(v, 32) & ((1 << (8 * osz)) - 1)))
    if op == 0xa8:
        return done('test', 1, ('r', 0), ('i', imm(1)))
    if 0xb8 <= op <= 0xbf:
        return done('mov', 4, ('r', (op - 0xb8) | (b << 3)), ('i', imm(4)))
    if op == 0xe8:
        d = sx(imm(4), 32)
        return done('call', 8, ('i', (va + p + d) & M64))
    if op == 0xeb:
        d = sx(imm(1), 8)
        return done('jmp', 8, ('i', (va + p + d) & M64))
    if op in (0x72, 0x74, 0x75):
        d = sx(imm(1), 8)
        return done({0x72: 'jb', 0x74: 'je', 0x75: 'jne'}[op], 8, ('i', (va + p + d) & M64))
    if op == 0xc3:
        return done('ret')
    if op == 0xcc:
        return done('int3')
    if op == 0xff:
        rm, reg = modrm()
        if reg & 7 == 2:
            return done('callm', 8, rm)
        if reg & 7 == 4:
            return done('jmpm', 8, rm)
        raise ValueError('FF extension')
    if op == 0x0f:
        op2 = code[p]
        p += 1
        if op2 == 0x0b:
            return done('ud2')
        if op2 == 0x1f:
            modrm()
            return done('nop')
        if op2 == 0xb6:
            rm, reg = modrm()
            return done('movzx8', 4, ('r', reg), rm)
        if op2 in (0x92, 0x93):
            rm, reg = modrm()
            return done('setb' if op2 == 0x92 else 'setae', 1, rm)
        if op2 in (0x10, 0x11):
            rm, reg = modrm()
            width = 8 if pf2 else 16
            if op2 == 0x10:
                return done('xload', width, ('x', reg), rm)
            return done('xstore', width, rm, ('x', reg))
    raise ValueError('instruction outside the subset at %#x' % va)


# ------------------------------------------------------------- interpreter

class Machine:
    """Byte-addressed sparse memory plus the registers the subset touches."""

    def __init__(self, image, hooks, mem):
        if image is not None:
            _exact_obj(image, "image")
        if type(hooks) is bool or type(hooks) is float or (isinstance(hooks, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(hooks) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("hooks must be exact")
        if type(mem) is bool or type(mem) is float or (isinstance(mem, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mem) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("mem must be exact")
        self.image, self.hooks, self.mem = image, hooks, mem
        self.reg = [0] * 16
        self.xmm = [0, 0]
        self.flags = 0
        self.log = []
        self.cache = {}
        self.counts = None

    # memory ----------------------------------------------------------
    def load(self, addr, size):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        addr &= M64
        if STACK_TOP - 0x1000 <= addr < STACK_TOP + 0x10:
            out = 0
            for i in range(size):
                out |= self.mem.get(addr + i, 0) << (8 * i)
            return out
        out = 0
        for i in range(size):
            if addr + i in self.mem:
                out |= self.mem[addr + i] << (8 * i)
                continue
            try:
                out |= self.image.read(addr + i, 1)[0] << (8 * i)
            except ValueError:
                raise Fault('unmapped read %#x' % (addr + i))
        return out

    def store(self, addr, size, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        addr &= M64
        stack = STACK_TOP - 0x1000 <= addr < STACK_TOP + 0x10
        for i in range(size):
            if not stack and addr + i not in self.mem:
                raise Fault('unmapped write %#x' % (addr + i))
            self.mem[addr + i] = (value >> (8 * i)) & 0xff

    def ea(self, op, nxt):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        if type(nxt) is bool or type(nxt) is float or (isinstance(nxt, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(nxt) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("nxt must be exact")
        _, base, index, scale, disp = op
        if base == 'rip':
            return (nxt + disp) & M64
        a = self.reg[base] + disp
        if index is not None:
            a += self.reg[index] * scale
        return a & M64

    def get(self, op, size, nxt):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if type(nxt) is bool or type(nxt) is float or (isinstance(nxt, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(nxt) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("nxt must be exact")
        kind = op[0]
        if kind == 'i':
            return op[1] & ((1 << (8 * size)) - 1)
        if kind == 'r':
            return self.reg[op[1]] & ((1 << (8 * size)) - 1)
        if kind == 'm':
            return self.load(self.ea(op, nxt), size)
        raise Fault('operand')

    def put(self, op, size, value, nxt):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        if type(nxt) is bool or type(nxt) is float or (isinstance(nxt, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(nxt) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("nxt must be exact")
        value &= (1 << (8 * size)) - 1
        if op[0] == 'r':
            i = op[1]
            if size >= 4:
                self.reg[i] = value
            else:
                mask = (1 << (8 * size)) - 1
                self.reg[i] = (self.reg[i] & ~mask & M64) | value
        elif op[0] == 'm':
            self.store(self.ea(op, nxt), size, value)
        else:
            raise Fault('operand')

    def fetch(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        ins = self.cache.get(va)
        if ins is None:
            ins = decode(self.image.read(va, 16), va)
            self.cache[va] = ins
        return ins

    def setflags(self, result, size, carry):
        if type(result) is bool or type(result) is float or (isinstance(result, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(result) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("result must be exact")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if type(carry) is bool or type(carry) is float or (isinstance(carry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(carry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("carry must be exact")
        bits = 8 * size
        mask = (1 << bits) - 1
        self.flags = (CF if carry else 0) | (ZF if result & mask == 0 else 0)

    # execution -------------------------------------------------------
    def push(self, v):
        _exact_int(v, "v", 1 << 512, -(1 << 512))
        self.reg[4] = (self.reg[4] - 8) & M64
        self.store(self.reg[4], 8, v)

    def pop(self):
        v = self.load(self.reg[4], 8)
        self.reg[4] = (self.reg[4] + 8) & M64
        return v

    def call(self, target):
        _exact_int(target, "target", 1 << 512, -(1 << 512))
        hook = self.hooks.get(target)
        if hook is None:
            raise Fault('call to unmodelled target %#x' % target)
        self.log.append((hook.__name__, self.reg[7], self.reg[6], self.reg[2], self.reg[1]))
        out = hook(self)
        if out == 'noreturn':
            raise Fault('noreturn:%s' % hook.__name__)
        if out is not None:
            self.reg[0], self.reg[2] = out[0] & M64, out[1] & M64

    def run(self, entry, limit=4000):
        _exact_int(entry, "entry", 1 << 512, -(1 << 512))
        _exact_int(limit, "limit", 1 << 512, -(1 << 512))
        va = entry
        for _ in range(limit):
            ins = self.fetch(va)
            nxt = va + ins.length
            op = ins.op
            if self.counts is not None:
                self.counts[va] = self.counts.get(va, 0) + 1
            if op == 'push':
                self.push(self.reg[ins.a[1]])
            elif op == 'pop':
                self.reg[ins.a[1]] = self.pop()
            elif op in ('mov', 'movzx8', 'movslq'):
                size = ins.size
                if op == 'movzx8':
                    self.put(ins.a, 4, self.get(ins.b, 1, nxt), nxt)
                elif op == 'movslq':
                    self.put(ins.a, 8, sx(self.get(ins.b, 4, nxt), 32) & M64, nxt)
                else:
                    self.put(ins.a, size, self.get(ins.b, size, nxt), nxt)
            elif op == 'lea':
                self.put(ins.a, 8, self.ea(ins.b, nxt), nxt)
            elif op in ('add', 'sub', 'cmp', 'xor', 'and', 'test'):
                s = ins.size
                mask = (1 << (8 * s)) - 1
                x = self.get(ins.a, s, nxt)
                y = self.get(ins.b, s, nxt)
                if op == 'add':
                    r = x + y
                    carry = r > mask
                elif op in ('sub', 'cmp'):
                    r = x - y
                    carry = x < y
                elif op == 'xor':
                    r, carry = x ^ y, False
                else:
                    r, carry = x & y, False
                self.setflags(r, s, carry)
                if op not in ('cmp', 'test'):
                    self.put(ins.a, s, r, nxt)
            elif op == 'setb':
                self.put(ins.a, 1, 1 if self.flags & CF else 0, nxt)
            elif op == 'setae':
                self.put(ins.a, 1, 0 if self.flags & CF else 1, nxt)
            elif op == 'xload':
                width = ins.size
                if ins.b[0] == 'm':
                    v = self.load(self.ea(ins.b, nxt), width)
                else:
                    raise Fault('xmm register move')
                self.xmm[ins.a[1]] = v
            elif op == 'xstore':
                self.store(self.ea(ins.a, nxt), ins.size, self.xmm[ins.b[1]] & ((1 << (8 * ins.size)) - 1))
            elif op == 'jmp':
                nxt = ins.a[1]
            elif op in ('jb', 'je', 'jne'):
                take = {'jb': bool(self.flags & CF), 'je': bool(self.flags & ZF),
                        'jne': not self.flags & ZF}[op]
                if take:
                    nxt = ins.a[1]
            elif op == 'jmpm':
                nxt = self.get(ins.a, 8, nxt)
            elif op == 'call':
                self.push(nxt)
                self.call(ins.a[1])
                self.pop()
            elif op == 'callm':
                slot = self.ea(ins.a, nxt)
                self.push(nxt)
                self.call(slot)
                self.pop()
            elif op == 'ret':
                ret = self.pop()
                if ret != SENTINEL:
                    raise Fault('return to unexpected address')
                return 'ret'
            elif op in ('ud2', 'int3'):
                raise Fault('trap:%s' % op)
            elif op == 'nop':
                pass
            else:
                raise Fault('unhandled op %s' % op)
            va = nxt
        raise Fault('step limit')


def mix(*values):
    for _v in values:
        _exact_int(_v, "value", 1 << 512, -(1 << 512))
    h = 0xcbf29ce484222325
    for v in values:
        h = ((h ^ (v & M64)) * 0x100000001b3) & M64
    return h


# --------------------------------------------------------------------------
# Case-supplied models of the callees.  They are shared by the interpreter run
# and by the reconstruction, so the comparison isolates the shell logic.

class Script:
    """Deterministic callee behaviour for one case."""

    def __init__(self, steps, inner):
        if type(steps) is bool or type(steps) is float or (isinstance(steps, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(steps) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("steps must be exact")
        if type(inner) is bool or type(inner) is float or (isinstance(inner, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(inner) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("inner must be exact")
        self.steps = list(steps)
        self.inner = inner
        self.i = 0

    def next_step(self):
        if self.i >= len(self.steps):
            return (0, 0, 0)
        self.i += 1
        return self.steps[self.i - 1]


def cursor_write(mem_get, mem_put, script, stream, cursor):
    """Model of 0x5cdfa50: returns (pending_flag, error); may advance pos."""
    _exact_callable(mem_get, "mem_get")
    _exact_callable(mem_put, "mem_put")
    if type(script) is bool or type(script) is float or (isinstance(script, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(script) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("script must be exact")
    if type(stream) is bool or type(stream) is float or (isinstance(stream, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(stream) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("stream must be exact")
    if type(cursor) is bool or type(cursor) is float or (isinstance(cursor, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cursor) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cursor must be exact")
    pending, err, adv = script.next_step()
    if not pending and not err:
        pos = mem_get(cursor + 0x10, 8)
        mem_put(cursor + 0x10, 8, (pos + adv) & M64)
    return (1 if pending else 0) | (mix(stream, cursor) & 0xfe00), err


def const_error(kind, msg, length):
    _exact_int(kind, "kind", 1 << 512, -(1 << 512))
    _exact_int(msg, "msg", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    return mix(0xe1, kind, msg, length)


def convert_error(err):
    if type(err) is bool or type(err) is float or (isinstance(err, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(err) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("err must be exact")
    return mix(0xc0, err)


def make_hooks(script):
    if type(script) is bool or type(script) is float or (isinstance(script, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(script) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("script must be exact")
    def h_cursor(m):
        flag, err = cursor_write(lambda a, s: m.load(a, s), lambda a, s, v: m.store(a, s, v),
                                 script, m.reg[7], m.reg[2])
        return flag, err

    def h_convert(m):
        return convert_error(m.reg[7]), m.reg[2]

    def h_inner(m):
        return script.inner

    def h_drop(m):
        return (m.reg[0], m.reg[2])

    def h_resume(m):
        raise Fault('resume')

    def h_const(m):
        return const_error(m.reg[7], m.reg[6], m.reg[2]), m.reg[2]

    hooks = {CALLEE_WRITE: h_cursor, CALLEE_ERR: h_convert, CALLEE_GATE: h_inner,
             CALLEE_DROP: h_drop, UNWIND_RESUME: h_resume}
    h_cursor.__name__ = 'cursor_write'
    h_convert.__name__ = 'convert_error'
    h_inner.__name__ = 'inner_poll'
    h_drop.__name__ = 'inner_drop'
    h_resume.__name__ = 'unwind_resume'
    h_const.__name__ = 'const_error'
    hooks[SLOT_CONST_ERR] = h_const
    for slot in SLOT_PANICS:
        def make(slot):
            def h(m):
                return 'noreturn'
            h.__name__ = 'panic_%x' % slot
            return h
        hooks[slot] = make(slot)
    return hooks


# --------------------------------------------------------- reconstruction

LOC_SLICE = 0x64bad88
LOC_STATE = 0x64bb068
LOC_GATE_STATE = 0x64bb1b8
MSG_ZERO = 0x94d48e
HOOK_ARGS = {'cursor_write': (7, 6, 2), 'convert_error': (7,), 'inner_poll': (7,),
             'inner_drop': (7,), 'unwind_resume': (7,), 'const_error': (7, 6, 2)}
PANIC_ARGS = (7,)


class Mem:
    """Mapped-byte memory used by the reconstruction (same fault rules)."""

    def __init__(self, mem):
        if type(mem) is bool or type(mem) is float or (isinstance(mem, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mem) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("mem must be exact")
        self.mem = mem

    def load(self, addr, size):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        out = 0
        for i in range(size):
            if addr + i not in self.mem:
                raise Fault('unmapped read %#x' % (addr + i))
            out |= self.mem[addr + i] << (8 * i)
        return out

    def store(self, addr, size, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        for i in range(size):
            if addr + i not in self.mem:
                raise Fault('unmapped write %#x' % (addr + i))
            self.mem[addr + i] = (value >> (8 * i)) & 0xff


def panic(log, slot, loc):
    if type(log) not in (list, tuple):
        raise ValueError("log must be an exact list or tuple")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    if type(loc) is bool or type(loc) is float or (isinstance(loc, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(loc) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("loc must be exact")
    log.append(('panic_%x' % slot, loc))
    raise Fault('noreturn:panic_%x' % slot)


def write_all_poll(mem, base, cx, script, log, mutation=None):
    """Reconstruction of 0x5ab3a50: poll a write-all future over a cursor."""
    if type(mem) is bool or type(mem) is float or (isinstance(mem, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mem) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("mem must be exact")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(cx, "cx", 1 << 512, -(1 << 512))
    if type(script) is bool or type(script) is float or (isinstance(script, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(script) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("script must be exact")
    if type(log) not in (list, tuple):
        raise ValueError("log must be an exact list or tuple")
    if mutation is not None:
        _exact_str(mutation, "mutation")
    state = mem.load(base + 0x40, 1)
    if state == 0:
        owner = mem.load(base, 8)
        counter_at = mem.load(owner + 0x60, 8) + 0x10
        n = mem.load(base + 0x10, 8)
        if mutation != 'no-counter':
            mem.store(counter_at, 8, (mem.load(counter_at, 8) + n) & M64)
        mem.store(base + 0x18, 8, mem.load(base, 8))
        if mutation != 'no-buf-copy':
            mem.store(base + 0x20, 8, mem.load(base + 8, 8))
        mem.store(base + 0x28, 8, n)
        mem.store(base + 0x30, 8, 1 if mutation == 'pos-init' else 0)
        if mutation != 'len-skip':
            mem.store(base + 0x38, 8, n)
        length, pos = n, (1 if mutation == 'pos-init' else 0)
    elif state == 3:
        length, pos = mem.load(base + 0x28, 8), mem.load(base + 0x30, 8)
    elif state == 1:
        panic(log, 0x64e1368, LOC_STATE)
    elif state == 2:
        panic(log, 0x64e1360, LOC_STATE)
    else:
        raise Fault('state outside jump table')
    while True:
        if length < pos:
            panic(log, 0x64df848, LOC_SLICE)
        remaining = (length - pos) & M64
        if remaining == 0:
            mem.store(base + 0x40, 1, 1)
            return 0, (0 if mutation == 'ready-rdx' else pos)
        stream = mem.load(base + 0x18, 8)
        log.append(('cursor_write', stream, cx, base + 0x20))
        flag, err = cursor_write(mem.load, mem.store, script, stream, base + 0x20)
        if flag & 1:
            mem.store(base + 0x40, 1, 1 if mutation == 'pending-state' else 3)
            return 2, err
        if err == 0:
            length, pos = mem.load(base + 0x28, 8), mem.load(base + 0x30, 8)
            if length < pos:
                panic(log, 0x64df848, LOC_SLICE)
            if ((length - pos) & M64 < remaining) if mutation == 'progress-eq' else ((length - pos) & M64 != remaining):
                continue
            kind = 0x24 if mutation == 'kind' else 0x25
            msg = MSG_ZERO + 1 if mutation == 'msg' else MSG_ZERO
            log.append(('const_error', kind, msg, 9))
            err = const_error(kind, msg, 9)
        log.append(('convert_error', err))
        mem.store(base + 0x40, 1, 1)
        return 1, convert_error(err)


def gate_poll(mem, base, script, log, mutation=None):
    """Reconstruction of 0x5ab6ce0: size/option gate, then poll the inner body."""
    if type(mem) is bool or type(mem) is float or (isinstance(mem, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mem) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("mem must be exact")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    if type(script) is bool or type(script) is float or (isinstance(script, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(script) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("script must be exact")
    if type(log) not in (list, tuple):
        raise ValueError("log must be an exact list or tuple")
    if mutation is not None:
        _exact_str(mutation, "mutation")
    state = mem.load(base + 0x310, 1)
    if state == 0:
        n = mem.load(base + 0x20, 8)
        ctx = mem.load(base + 0x10, 8)
        field = mem.load(ctx + (0x94 if mutation == 'ctx-wrong' else 0x90), 4)
        threshold = 0x400 if mutation == 'threshold' else 0x401
        bound = 0xffff if mutation == 'bound' else 0xfffe
        shifted = (field + 0xfffff060) & (0xffffffff if mutation == 'width' else 0xffff)
        flag = int(n >= threshold and shifted < bound)
        if mutation == 'swap-conjunct':
            flag = int(n >= threshold or shifted < bound)
        mem.store(base + 0x28, 8, mem.load(base, 8))
        mem.store(base + 0x30, 8, mem.load(base + 8, 8))
        mem.store(base + 0x38, 16, mem.load(base + 0x10, 16))
        mem.store(base + 0x48, 8, n + 1 & M64 if mutation == 'n-store' else n)
        mem.store(base + 0x308, 1, flag)
        if mutation != 'no-flag-clear':
            mem.store(base + 0x309, 1, 0)
    elif state == 1:
        panic(log, 0x64e1368, LOC_GATE_STATE)
    elif state == 2:
        panic(log, 0x64e1360, LOC_GATE_STATE)
    elif state != 3:
        raise Fault('state outside jump table')
    log.append(('inner_poll', base + 0x28))
    rax, rdx = script.inner
    if rax & 1:
        mem.store(base + 0x310, 1, 3)
        return (0 if mutation == 'pending-ret' else 1), rdx
    if mutation != 'no-drop':
        log.append(('inner_drop', base + 0x28))
    mem.store(base + 0x310, 1, 1)
    return rax, rdx


# ------------------------------------------------------------------- cases

class Rng:
    def __init__(self, seed):
        _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        self.s = seed & M64 or 1

    def next(self):
        x = self.s
        x ^= (x << 13) & M64
        x ^= x >> 7
        x ^= (x << 17) & M64
        self.s = x
        return x

    def below(self, n):
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return self.next() % n

    def pick(self, seq):
        if type(seq) is bool or type(seq) is float or (isinstance(seq, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(seq) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("seq must be exact")
        return seq[self.below(len(seq))]


BASE = 0x10000000
OWNER = 0x20000000
COUNTER = 0x30000000
CTX = 0x40000000
EDGE = (0, 1, 2, 7, 8, 0x400, 0x401, 0x402, 0xffff, 0x10000, 0xffffffff, 1 << 32,
        (1 << 63) - 1, 1 << 63, M64 - 1, M64)
EDGE_FIELDS = (0, 3998, 3999, 4000, 3997, 0xffff, 0x10000 + 3998, 0x10000 + 3999,
               0x7fffffff, 0xffffffff, 0xf060, 0x10f5e, 0x10f5f, 0x1f5e)


def put_bytes(mem, addr, size, value):
    if type(mem) is bool or type(mem) is float or (isinstance(mem, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mem) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("mem must be exact")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    for i in range(size):
        mem[addr + i] = (value >> (8 * i)) & 0xff


def write_case(r):
    _exact_obj(r, "r")
    state = r.pick((0, 0, 3, 3, 3, 1, 2))
    n = r.pick(EDGE) if r.below(3) == 0 else r.below(1 << r.pick((3, 8, 16, 32, 63)))
    pos = 0
    if state == 3:
        pos = r.pick((0, n, (n + 1) & M64, r.below(n + 1), r.below(8)))
    steps = []
    for _ in range(r.pick((1, 2, 3, 4))):
        kind = r.below(6)
        adv = r.below(min(n, 1 << 20) + 2) if r.below(2) else r.pick((0, 1, 2))
        if r.below(6) == 0:
            adv = r.pick((M64, M64 - 1, M64 - 3))
        if kind == 0:
            steps.append((1, 0, 0))
        elif kind == 1:
            steps.append((0, r.next() | 1, adv))
        elif kind == 2:
            steps.append((0, 0, 0))
        else:
            steps.append((0, 0, adv if r.below(8) else r.next()))
    mem = {}
    put_bytes(mem, BASE, 0x48, 0)
    put_bytes(mem, BASE, 8, OWNER)
    for off in (8, 0x18, 0x20, 0x38):
        put_bytes(mem, BASE + off, 8, r.next())
    put_bytes(mem, BASE + 0x10, 8, r.next() if state == 3 else n)
    put_bytes(mem, BASE + 0x28, 8, n if state == 3 else r.next())
    put_bytes(mem, BASE + 0x30, 8, pos if state == 3 else r.next())
    put_bytes(mem, BASE + 0x40, 1, state)
    put_bytes(mem, OWNER + 0x60, 8, COUNTER)
    put_bytes(mem, COUNTER + 0x10, 8, r.pick((0, 5, M64, r.next())))
    return dict(fn=WRITE_ALL, mem=mem, cx=r.next(), steps=steps, inner=(0, 0), state=state)


def gate_case(r):
    _exact_obj(r, "r")
    state = r.pick((0, 0, 0, 3, 3, 1, 2))
    n = r.pick(EDGE) if r.below(2) == 0 else r.below(1 << r.pick((4, 10, 12, 20, 40)))
    field = r.pick(EDGE_FIELDS) if r.below(2) == 0 else r.below(1 << 32)
    inner = (r.pick((0, 1, 2, 3, r.next())), r.next())
    mem = {}
    put_bytes(mem, BASE, 0x318, 0)
    for off in range(0, 0x50, 8):
        put_bytes(mem, BASE + off, 8, r.next())
    put_bytes(mem, BASE + 0x10, 8, CTX)
    put_bytes(mem, BASE + 0x20, 8, n)
    put_bytes(mem, BASE + 0x310, 1, state)
    put_bytes(mem, BASE + 0x308, 2, r.next())
    put_bytes(mem, CTX, 0x98, 0)
    put_bytes(mem, CTX + 0x90, 4, field)
    return dict(fn=GATE, mem=mem, cx=0, steps=[(0, 0, 0)], inner=inner, state=state)


def hook_log(machine_log):
    if type(machine_log) not in (list, tuple):
        raise ValueError("machine_log must be an exact list or tuple")
    out = []
    for name, rdi, rsi, rdx, _rcx in machine_log:
        regs = {7: rdi, 6: rsi, 2: rdx}
        out.append((name,) + tuple(regs[i] for i in HOOK_ARGS.get(name, PANIC_ARGS)))
    return out


def observe(kind, mem, rax, rdx, log, extra=''):
    _exact_str(kind, "kind")
    if type(mem) is bool or type(mem) is float or (isinstance(mem, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mem) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("mem must be exact")
    _exact_int(rax, "rax", 1 << 512, -(1 << 512))
    _exact_int(rdx, "rdx", 1 << 512, -(1 << 512))
    if type(log) not in (list, tuple):
        raise ValueError("log must be an exact list or tuple")
    if type(extra) is bool or type(extra) is float or (isinstance(extra, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(extra) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("extra must be exact")
    return (kind, rax, rdx, tuple(sorted(mem.items())), tuple(log), extra)


def run_original(image, case, cache=None, counts=None):
    """Interpret the captured bytes on one case."""
    _exact_obj(image, "image")
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if cache is not None:
        if type(cache) is bool or type(cache) is float or (isinstance(cache, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cache) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cache must be exact")
    if counts is not None:
        if type(counts) is bool or type(counts) is float or (isinstance(counts, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(counts) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("counts must be exact")
    mem = dict(case['mem'])
    script = Script(case['steps'], case['inner'])
    m = Machine(image, make_hooks(script), mem)
    if cache is not None:
        m.cache = cache
    m.counts = counts
    m.reg[7], m.reg[6] = BASE, case['cx']
    for i in (1, 2, 8, 9, 10, 11, 13):
        m.reg[i] = 0x1111111100000000 + i
    m.reg[3], m.reg[12], m.reg[14], m.reg[15] = 0x33, 0x1212, 0x1414, 0x1515
    initial = list(m.reg)
    m.reg[4] = STACK_TOP
    m.push(SENTINEL)
    try:
        end = m.run(case['fn'])
    except Fault as f:
        end = str(f)
    except (ValueError, IndexError, KeyError, struct.error) as e:
        end = 'decode:%s' % type(e).__name__
    extra = ''
    if end == 'ret':
        saved = all(m.reg[i] == initial[i] for i in (3, 12, 14, 15))
        extra = '' if saved and m.reg[4] == STACK_TOP else 'abi'
    clean = {a: v for a, v in m.mem.items() if not STACK_TOP - 0x1000 <= a < STACK_TOP + 0x10}
    return observe(end, clean, m.reg[0] if end == 'ret' else 0, m.reg[2] if end == 'ret' else 0,
                   hook_log(m.log), extra)


def run_model(case, mutation=None):
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if mutation is not None:
        _exact_str(mutation, "mutation")
    mem = Mem(dict(case['mem']))
    script = Script(case['steps'], case['inner'])
    log = []
    rax = rdx = 0
    try:
        if case['fn'] == WRITE_ALL:
            rax, rdx = write_all_poll(mem, BASE, case['cx'], script, log, mutation)
        else:
            rax, rdx = gate_poll(mem, BASE, script, log, mutation)
        end = 'ret'
    except Fault as f:
        end = str(f)
    return observe(end, mem.mem, rax & M64 if end == 'ret' else 0,
                   rdx & M64 if end == 'ret' else 0, log, '')


# ------------------------------------------------------- unwind landing pads

# (function, pad VA, drops the inner object first)
PADS = ((WRITE_ALL, 0x5ab3b5d, False), (WRITE_ALL, 0x5ab3b69, False), (WRITE_ALL, 0x5ab3b75, False),
        (GATE, 0x5ab6db9, False), (GATE, 0x5ab6dcb, True))
PAD_CASES = 300
STATE_AT = {WRITE_ALL: 0x40, GATE: 0x310}


def pad_case(function, pad, drop, r):
    if type(function) is bool or type(function) is float or (isinstance(function, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(function) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("function must be exact")
    if type(pad) is bool or type(pad) is float or (isinstance(pad, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(pad) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("pad must be exact")
    if type(drop) is bool or type(drop) is float or (isinstance(drop, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(drop) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("drop must be exact")
    _exact_obj(r, "r")
    mem = {}
    put_bytes(mem, BASE, 0x318, 0)
    put_bytes(mem, BASE + STATE_AT[function], 1, r.below(256))
    return dict(fn=function, pad=pad, drop=drop, mem=mem, exc=r.next(), state=0)


def run_pad_original(image, case, cache=None, counts=None):
    """Enter a landing pad with rax = exception object, rbx = base, r12 = inner."""
    _exact_obj(image, "image")
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if cache is not None:
        if type(cache) is bool or type(cache) is float or (isinstance(cache, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cache) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cache must be exact")
    if counts is not None:
        if type(counts) is bool or type(counts) is float or (isinstance(counts, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(counts) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("counts must be exact")
    mem = dict(case['mem'])
    m = Machine(image, make_hooks(Script([], (0, 0))), mem)
    if cache is not None:
        m.cache = cache
    m.counts = counts
    m.reg[3], m.reg[0], m.reg[12] = BASE, case['exc'], BASE + 0x28
    m.reg[4] = STACK_TOP
    try:
        end = m.run(case['pad'])
    except Fault as f:
        end = str(f)
    except (ValueError, IndexError, KeyError, struct.error) as e:
        end = 'decode:%s' % type(e).__name__
    clean = {a: v for a, v in m.mem.items() if not STACK_TOP - 0x1000 <= a < STACK_TOP + 0x10}
    return observe(end, clean, 0, 0, hook_log(m.log), '')


def run_pad_model(case, mutation=None):
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if mutation is not None:
        _exact_str(mutation, "mutation")
    mem = Mem(dict(case['mem']))
    log = []
    if case['drop']:
        log.append(('inner_drop', BASE + 0x28))
    mem.store(BASE + STATE_AT[case['fn']], 1, 3 if mutation == 'pad-state' else 2)
    log.append(('unwind_resume', case['exc']))
    return observe('resume', mem.mem, 0, 0, log, '')


# ----------------------------------------------------------------- driver

CASES_PER_FUNCTION = 6000
CONTROL_CASES = 1500
SAMPLE_ROWS = 160
SEEDS = {WRITE_ALL: 0x5ab3a50, GATE: 0x5ab6ce0}
GENERATORS = {WRITE_ALL: write_case, GATE: gate_case}
WRITE_MUTATIONS = ('no-counter', 'pending-state', 'kind', 'msg', 'progress-eq', 'pos-init',
                   'ready-rdx', 'no-buf-copy', 'len-skip')
GATE_MUTATIONS = ('threshold', 'bound', 'width', 'swap-conjunct', 'pending-ret',
                  'no-flag-clear', 'no-drop', 'n-store', 'ctx-wrong')
# (name, function, absolute VA, replacement byte)
CORRUPTIONS = (
    ('jb-to-jae', WRITE_ALL, 0x5ab3ab6, 0x73),
    ('je-to-jne', WRITE_ALL, 0x5ab3ab8, 0x75),
    ('pending-test-bit', WRITE_ALL, 0x5ab3aca, 0x02),
    ('error-return-code', WRITE_ALL, 0x5ab3b0d, 0x02),
    ('pending-return-code', WRITE_ALL, 0x5ab3b24, 0x03),
    ('pending-state-byte', WRITE_ALL, 0x5ab3b22, 0x04),
    ('lock-add-to-sub', WRITE_ALL, 0x5ab3a82, 0x29),
    ('error-kind', WRITE_ALL, 0x5ab3af4, 0x26),
    ('error-length', WRITE_ALL, 0x5ab3aef, 0x08),
    ('threshold-imm', GATE, 0x5ab6d10, 0x02),
    ('bound-imm', GATE, 0x5ab6d30, 0xfd),
    ('setae-to-setb', GATE, 0x5ab6d15, 0x92),
    ('field-displacement', GATE, 0x5ab6d28, 0x94),
    ('done-state-byte', GATE, 0x5ab6d8c, 0x04),
    ('pending-state-byte', GATE, 0x5ab6d75, 0x04),
    ('flag-store-disp', GATE, 0x5ab6d4c, 0x09),
)
BAD_STATES = (4, 5, 127, 255)


def validate_case(case):
    """Reject inputs outside the proved domain (state byte beyond the jump table)."""
    _exact_dict(case, "case")
    if case['state'] not in (0, 1, 2, 3):
        raise ValueError('state byte outside the four-entry jump table')
    return case


def case_stream(function, count):
    if type(function) is bool or type(function) is float or (isinstance(function, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(function) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("function must be exact")
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    rng = Rng(SEEDS[function])
    for index in range(count):
        yield index, GENERATORS[function](rng)


def first_difference(function, count, left, right):
    """Index of the first case where left(case) != right(case), else -1."""
    if type(function) is bool or type(function) is float or (isinstance(function, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(function) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("function must be exact")
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    if type(left) is bool or type(left) is float or (isinstance(left, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(left) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("left must be exact")
    if type(right) is bool or type(right) is float or (isinstance(right, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(right) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("right must be exact")
    for index, case in case_stream(function, count):
        try:
            a = left(case)
        except (Fault, ValueError, IndexError, KeyError, struct.error):
            return index
        if a != right(case):
            return index
    return -1


def outcome_class(case, obs):
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if type(obs) is bool or type(obs) is float or (isinstance(obs, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obs) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("obs must be exact")
    end = obs[0]
    if end.startswith('noreturn:panic_'):
        end = end.split(':')[1]
    rax = obs[1]
    if end == 'ret':
        if case['fn'] == WRITE_ALL:
            return 'ret-%d' % rax if rax in (0, 1, 2) else 'ret-other'
        return 'ret-pending' if case['state'] != 9 and obs[3] and rax == 1 and \
            dict(obs[3]).get(BASE + 0x310) == 3 else 'ret-ready'
    return end


def disassemble(image, start, length):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    out, va = [], start
    while va < start + length:
        ins = decode(image.read(va, 16), va)
        out.append(ins)
        va += ins.length
    require(va == start + length, 'instruction boundary at function end')
    return out


def jump_table(image, table_va, first, last):
    """Targets of the signed-relative jump table that fall inside the function."""
    _exact_obj(image, "image")
    _exact_int(table_va, "table_va", 1 << 512, -(1 << 512))
    _exact_int(first, "first", 1 << 512, -(1 << 512))
    _exact_int(last, "last", 1 << 512, -(1 << 512))
    out = []
    for i in range(16):
        target = (table_va + sx(struct.unpack('<I', image.read(table_va + 4 * i, 4))[0], 32)) & M64
        if not first <= target < last:
            break
        out.append(target)
    return out


def run(target=TARGET):
    _exact_path_or_text(target, "target")
    data = Path(target).read_bytes()
    authenticate(data)
    image = Image(data)
    fdes = {f['start']: f for f in fde_extents.fde_extents(data)[1] if f['start'] in FUNCTIONS}
    require(set(fdes) == set(FUNCTIONS), 'both functions have FDEs')
    extents = {}
    for start, f in fdes.items():
        pad = image.read(f['end'], f['next_index_upper_bound'] - f['end'])
        require(set(pad) <= {0xcc}, 'int3 padding after FDE end')
        extents[start] = f['end'] - start
    insns = {s: disassemble(image, s, extents[s]) for s in FUNCTIONS}
    tables = {}
    for s in FUNCTIONS:
        lea = next(i for i in insns[s] if i.op == 'lea' and i.b[1] == 'rip')
        table_va = (lea.va + lea.length + lea.b[4]) & M64
        tables[s] = (table_va, jump_table(image, table_va, s, s + extents[s]))
        require(len(tables[s][1]) == 4, 'four jump-table states')
    counts = {s: {} for s in FUNCTIONS}
    classes = {s: {} for s in FUNCTIONS}
    samples = {s: [] for s in FUNCTIONS}
    cache = {}
    total = mismatches = 0
    for function in FUNCTIONS:
        for index, case in case_stream(function, CASES_PER_FUNCTION):
            validate_case(case)
            a = run_original(image, case, cache, counts[function])
            b = run_model(case)
            total += 1
            mismatches += a != b
            cls = outcome_class(case, a)
            classes[function][cls] = classes[function].get(cls, 0) + 1
            if index < SAMPLE_ROWS:
                samples[function].append((index, case, a))
    rng = Rng(0x7e)
    for function, pad, drop in PADS:
        for _ in range(PAD_CASES):
            case = pad_case(function, pad, drop, rng)
            total += 1
            mismatches += run_pad_original(image, case, cache, counts[function]) != run_pad_model(case)
    require(mismatches == 0, 'reconstruction differs from the captured bytes')
    controls = run_controls(image, data)
    return dict(data=data, image=image, extents=extents, insns=insns, tables=tables,
                counts=counts, classes=classes, samples=samples, total=total,
                mismatches=mismatches, controls=controls)


def run_controls(image, data):
    _exact_obj(image, "image")
    _exact_image_data(data, "data")
    rows = []

    def add(name, kind, detected, where):
        rows.append((name, kind, bool(detected), where))

    pairs = [(WRITE_ALL, m) for m in WRITE_MUTATIONS] + [(GATE, m) for m in GATE_MUTATIONS]
    for function, mutation in pairs:
        cache = {}
        at = first_difference(function, CONTROL_CASES,
                              lambda c: run_original(image, c, cache),
                              lambda c, mu=mutation: run_model(c, mu))
        add('%s:%s' % ('write-all' if function == WRITE_ALL else 'gate', mutation),
            'reconstruction-mutant', at >= 0, at)
    for name, function, va, byte in CORRUPTIONS:
        broken = Image(data)
        broken.patch[va] = byte
        at = first_difference(function, CONTROL_CASES,
                              lambda c, b=broken: run_original(b, c, {}),
                              run_model)
        add('%s:%s' % ('write-all' if function == WRITE_ALL else 'gate', name),
            'byte-corruption', at >= 0, at)
    pad_rng = Rng(0x51)
    for function, pad, drop in PADS[:1] + PADS[3:]:
        case = pad_case(function, pad, drop, pad_rng)
        add('pad-%x-state-mutant' % pad, 'reconstruction-mutant',
            run_pad_original(image, case, {}) != run_pad_model(case, 'pad-state'), -1)
    for function, pad, va, byte in ((WRITE_ALL, 0x5ab3b5d, 0x5ab3b60, 0x03),
                                    (GATE, 0x5ab6dcb, 0x5ab6ddc, 0x03)):
        broken = Image(data)
        broken.patch[va] = byte
        case = pad_case(function, pad, pad == 0x5ab6dcb, pad_rng)
        add('pad-%x-byte-corruption' % pad, 'byte-corruption',
            run_pad_original(broken, case, {}) != run_pad_model(case), -1)
    for state in BAD_STATES:
        case = write_case(Rng(7))
        case['state'] = state
        try:
            validate_case(case)
            rejected = False
        except ValueError:
            rejected = True
        add('state-byte-%d' % state, 'out-of-domain', rejected, -1)
    bad = bytearray(data)
    bad[len(bad) // 2] ^= 1
    try:
        authenticate(bytes(bad))
        add('flipped-bit', 'bad-digest', False, -1)
    except ValueError:
        add('flipped-bit', 'bad-digest', True, -1)
    try:
        authenticate(data[:-1])
        add('truncated-file', 'bad-digest', False, -1)
    except ValueError:
        add('truncated-file', 'bad-digest', True, -1)
    shifted = write_case(Rng(9))
    put_bytes(shifted['mem'], BASE + 0x40, 1, 0)
    shifted['state'] = 0
    shifted['fn'] = WRITE_ALL + 3
    obs = run_original(image, shifted, {})
    add('entry-off-boundary', 'range', obs[0].startswith('decode:') or obs != run_model(
        dict(shifted, fn=WRITE_ALL)), -1)
    unmapped = write_case(Rng(11))
    unmapped['mem'] = {a: v for a, v in unmapped['mem'].items() if a < BASE + 0x40}
    unmapped['state'] = 0
    obs = run_original(image, unmapped, {})
    add('missing-owner-memory', 'range', obs[0].startswith('unmapped'), -1)
    return rows


def hexa(v):
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    return '0x%x' % v


def emit(out, result):
    _exact_path_or_text(out, "out")
    if type(result) is bool or type(result) is float or (isinstance(result, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(result) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("result must be exact")
    out.mkdir(parents=True, exist_ok=True)
    extents, insns, tables = result['extents'], result['insns'], result['tables']
    name = {WRITE_ALL: 'write-all', GATE: 'gate'}

    def write(filename, header, rows):
        with open(out / filename, 'w', newline='\n') as f:
            f.write(header + '\n')
            for row in rows:
                f.write('\t'.join(str(c) for c in row) + '\n')

    rows = []
    for s in FUNCTIONS:
        for i in insns[s]:
            rows.append((name[s], hexa(i.va), i.raw.hex(), i.op,
                         result['counts'][s].get(i.va, 0)))
    write('instructions.tsv', 'function\tva\tbytes\top\texecuted', rows)
    rows = []
    for s in FUNCTIONS:
        table_va, targets = tables[s]
        for state, target in enumerate(targets):
            rows.append((name[s], state, hexa(table_va + 4 * state), hexa(target),
                         ('start', 'resumed-after-return', 'resumed-after-panic', 'repoll')[state]))
    write('state-table.tsv', 'function\tstate\tslot_va\ttarget_va\tmeaning', rows)
    rows = []
    for s in FUNCTIONS:
        for index, case, obs in result['samples'][s]:
            rows.append((name[s], index, case['state'], hexa(case['cx']), len(case['steps']),
                         outcome_class(case, obs), hexa(obs[1]), hexa(obs[2]),
                         ','.join(e[0] for e in obs[4])))
    write('cases-sample.tsv', 'function\tcase\tstate\tcx\tcallee_steps\toutcome\trax\trdx\tcalls', rows)
    rows = []
    for s in FUNCTIONS:
        for cls in sorted(result['classes'][s]):
            rows.append((name[s], cls, result['classes'][s][cls]))
    write('outcome-classes.tsv', 'function\toutcome\tcases', rows)
    rows = [(i, n, k, 'detected' if d else 'MISSED', w) for i, (n, k, d, w) in
            enumerate(result['controls'])]
    write('controls.tsv', 'id\tcontrol\tkind\tresult\tfirst_difference_case', rows)
    controls = result['controls']
    covered = {name[s]: [sum(1 for i in insns[s] if result['counts'][s].get(i.va, 0)),
                         len(insns[s])] for s in FUNCTIONS}
    summary = dict(
        binary_sha256=DIGEST, binary_size=SIZE,
        functions={name[s]: dict(start=hexa(s), bytes=extents[s],
                                 instructions=len(insns[s]),
                                 jump_table=hexa(tables[s][0]),
                                 state_targets=[hexa(t) for t in tables[s][1]])
                   for s in FUNCTIONS},
        cases_per_function=CASES_PER_FUNCTION, pad_cases=PAD_CASES * len(PADS), cases=result['total'],
        mismatches=result['mismatches'], instructions_executed=covered,
        callee_models=dict(cursor_write=hexa(CALLEE_WRITE), convert_error=hexa(CALLEE_ERR),
                           inner_poll=hexa(CALLEE_GATE), inner_drop=hexa(CALLEE_DROP)))
    with open(out / 'summary.json', 'w', newline='\n') as f:
        json.dump(summary, f, indent=1, sort_keys=True)
        f.write('\n')
    with open(out / 'measure.json', 'w', newline='\n') as f:
        json.dump(dict(cases=result['total'], negative_controls=len(controls),
                       negative_detected=sum(1 for c in controls if c[2])),
                  f, indent=1, sort_keys=True)
        f.write('\n')
    names = sorted(p.name for p in out.iterdir()
                   if p.is_file() and p.name not in ('MANIFEST.sha256', 'README.md'))
    return names


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', required=True, type=Path)
    args = ap.parse_args(argv)
    result = run()
    for name in emit(args.out, result):
        print(name)
    missed = [c for c in result['controls'] if not c[2]]
    print('cases', result['total'], 'controls', len(result['controls']), 'missed', len(missed))
    return 1 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
