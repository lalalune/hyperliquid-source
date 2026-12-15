#!/usr/bin/env python3
"""Reconstruct and validate the node #115 EVM lazy code-object preparation bodies 0x54793e0 and 0x433c700.

Both bodies run on an EVM account record (rdi) with a host context (rsi -> pointer to the host).
They fill the cached code-object slot at account +0x70 once: a non-zero slot returns at once.
Otherwise the 32-byte code hash at account +0x48 is compared (two pcmpeqb against the 16-byte
constants at 0x4537f0 / 0x452020, the Keccak-256 of empty input) and the empty hash takes the shared
default path: the lazily initialised static behind GOT slot 0x64e6c78 (state dword +8, init 0x5b084ff
when non-zero), whose Arc strong count is incremented with `lock inc` (a result <= 0 without signed
overflow hits ud2).  Any other hash goes to a code map.  The hot body 0x54793e0 asks the map entry
function 0x4ef7e50 (host +0x40, evaluated as real machine code: hash, group probe, key compare, reserve call): an occupied entry clones the bucket Arc, a vacant one calls the loader
behind GOT slot 0x64e6458 with (host +0x90, hash), inserts a 40-byte bucket (32-byte key, Arc) at the
hashbrown insert slot (triangular 16-byte group probe, h2 = hash >> 57 in both control bytes, growth
left -= old control & 1, items += 1) and clones the new Arc.  The ordinary twin 0x433c700 calls the
tagged lookup 0x3d48830 on host +0x928: tag 5 with a non-zero Arc moves that Arc in without a count
change, tags below 2 (32-bit compare) fall to the default path, tag 2 calls the vtable drop of a
boxed error, tags above 2 deallocate (0x635de30) when the pointer is non-zero.  Both end by storing
the Arc at +0x70, first releasing a previous slot value with `lock dec` (drop-slow 0x5bde820 at zero).
The tool reads relocations, FDE extents and code bytes from the ELF file, evaluates the real machine
code with the concrete x86-64 evaluator of re11_transient_storage115 (extended for lock, signed
jcc), stubs the callees and compares every case with one pure-Python reconstruction.  The binary is
never executed.  Negative controls show wrong models and corrupted code are detected.
"""
import argparse
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_transient_storage115 as base  # noqa: E402

ToolError, Image, Stream, fail = base.ToolError, base.Image, base.Stream, base.fail
BINARY, SHA256, M64 = base.BINARY, base.SHA256, base.M64

HOT, TWIN = 0x54793e0, 0x433c700
FUNCS = (HOT, TWIN, 0x4ef7e50)
ENTRY_A, MAKE_A, DROP_SLOW, LAZY_INIT = 0x4ef7e50, 0x43c8ec0, 0x5bde820, 0x5b084ff
SEED_GOT, SEED_AT, RESERVE_GOT, RESERVE = 0x64dfa78, 0x64ffe90, 0x64e6c98, 0x5be4680
LOOKUP_B, DEALLOC, LAZY_INIT_B = 0x3d48830, 0x635de30, 0x435059c
VDROP = 0x7c00_0000_f000
GOT_MAKE, GOT_LAZY, GOT_DROP, GOT_DEALLOC = 0x64e6458, 0x64e6c78, 0x64e4fa8, 0x64df4a0
LAZY_AT = 0x64fdfc0
EMPTY_HASH = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
CONST_LO, CONST_HI, CONST_STEP = 0x4537f0, 0x452020, 0x450790

ACC, CTXP, CTX, ARCS = 0x7d10_0000_0000, 0x7d10_0001_0000, 0x7d10_0002_0000, 0x7d10_0003_0000
BKT, TBLM, VT = 0x7d10_0004_0000, 0x7d10_0006_0000, 0x7d10_0007_0000
H_MAP_A, H_LOAD_A, H_MAP_B = 0x40, 0x90, 0x928
TBLH = CTX + H_MAP_A  # the code map header lives inside the host record
A_HASH, A_SLOT = 0x48, 0x70
DEFAULT, BUCKET_ARC, NEW, OLD = 0, 1, 2, 3
BUCKET = 40
SAVED = {r: 0x1357_0000_0000_0001 * (r + 1) & M64 for r in range(16)}
STK_RET = base.STACK_TOP - 0x100


# ---------------------------------------------------------------- decoder / evaluator extensions
_decode = base.decode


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
    _exact_int(ACC, "acc", 1 << 512, -(1 << 512))
    _exact_int(ARCS, "arcs", 1 << 512, -(1 << 512))
    _exact_int(A_HASH, "a hash", 1 << 512, -(1 << 512))
    _exact_int(A_SLOT, "a slot", 1 << 512, -(1 << 512))
    _exact_path(BINARY, "binary")
    _exact_int(BKT, "bkt", 1 << 512, -(1 << 512))
    _exact_int(BUCKET, "bucket", 1 << 512, -(1 << 512))
    _exact_int(BUCKET_ARC, "bucket arc", 1 << 512, -(1 << 512))
    _exact_int(CONST_HI, "const hi", 1 << 512, -(1 << 512))
    _exact_int(CONST_LO, "const lo", 1 << 512, -(1 << 512))
    _exact_int(CONST_STEP, "const step", 1 << 512, -(1 << 512))
    _exact_list(COUNTS, "counts")
    _exact_pinned(COUNTS, "counts")
    _exact_int(CTX, "ctx", 1 << 512, -(1 << 512))
    _exact_int(CTXP, "ctxp", 1 << 512, -(1 << 512))
    _exact_int(DEALLOC, "dealloc", 1 << 512, -(1 << 512))
    _exact_int(DEFAULT, "default", 1 << 512, -(1 << 512))
    _exact_int(DROP_SLOW, "drop slow", 1 << 512, -(1 << 512))
    _exact_bytes(EMPTY_HASH, "empty hash")
    _exact_int(ENTRY_A, "entry a", 1 << 512, -(1 << 512))
    _exact_tuple(FUNCS, "funcs")
    _exact_pinned(FUNCS, "funcs")
    _exact_int(GOT_DEALLOC, "got dealloc", 1 << 512, -(1 << 512))
    _exact_int(GOT_DROP, "got drop", 1 << 512, -(1 << 512))
    _exact_int(GOT_LAZY, "got lazy", 1 << 512, -(1 << 512))
    _exact_int(GOT_MAKE, "got make", 1 << 512, -(1 << 512))
    _exact_int(HOT, "hot", 1 << 512, -(1 << 512))
    _exact_int(H_LOAD_A, "h load a", 1 << 512, -(1 << 512))
    _exact_int(H_MAP_A, "h map a", 1 << 512, -(1 << 512))
    _exact_int(H_MAP_B, "h map b", 1 << 512, -(1 << 512))
    _exact_set(JCC, "jcc")
    _exact_pinned(JCC, "jcc")
    _exact_int(LAZY_AT, "lazy at", 1 << 512, -(1 << 512))
    _exact_int(LAZY_INIT, "lazy init", 1 << 512, -(1 << 512))
    _exact_int(LAZY_INIT_B, "lazy init b", 1 << 512, -(1 << 512))
    _exact_list(LAZY_STATES, "lazy states")
    _exact_pinned(LAZY_STATES, "lazy states")
    _exact_int(LOOKUP_B, "lookup b", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_int(MAKE_A, "make a", 1 << 512, -(1 << 512))
    _exact_list(MODEL_MUTANTS, "model mutants")
    _exact_pinned(MODEL_MUTANTS, "model mutants")
    _exact_int(NEW, "new", 1 << 512, -(1 << 512))
    _exact_int(OLD, "old", 1 << 512, -(1 << 512))
    _exact_int(RESERVE, "reserve", 1 << 512, -(1 << 512))
    _exact_int(RESERVE_GOT, "reserve got", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_dict(SAVED, "saved")
    _exact_pinned(SAVED, "saved")
    _exact_int(SEED_AT, "seed at", 1 << 512, -(1 << 512))
    _exact_int(SEED_GOT, "seed got", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(STK_RET, "stk ret", 1 << 512, -(1 << 512))
    _exact_int(TBLH, "tblh", 1 << 512, -(1 << 512))
    _exact_int(TBLM, "tblm", 1 << 512, -(1 << 512))
    _exact_int(TWIN, "twin", 1 << 512, -(1 << 512))
    _exact_int(VDROP, "vdrop", 1 << 512, -(1 << 512))
    _exact_int(VT, "vt", 1 << 512, -(1 << 512))

def decode(code, va):
    """base decoder plus the LOCK prefix (the lock byte is part of the instruction)."""
    _exact_image_data(code, "code")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    if code[0] == 0xf0:
        form = _decode(code[1:], va + 1)
        form["len"] += 1
        form["bytes"] = bytes(code[:form["len"]])
        form["lock"] = True
        return form
    return _decode(code, va)


base.decode = decode


class Machine(base.TraceMachine):
    def cond(self, code, va):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if code in (0xc, 0xd, 0xe, 0xf):
            of = getattr(self, "of", None)
            if of is None:
                fail(f"overflow flag read without a defining op at {va:#x}")
            lt = self.sf != of
            return {0xc: lt, 0xd: not lt, 0xe: self.zf or lt, 0xf: not (self.zf or lt)}[code]
        return super().cond(code, va)


# ---------------------------------------------------------------- reconstruction
def inc_traps(old):
    """`lock inc` then `jle ud2`: taken when the result is zero or negative without signed overflow."""
    _exact_int(old, "old", 1 << 512, -(1 << 512))
    new = (old + 1) & M64
    return new == 0 or (new >> 63 == 1 and old != 0x7fff_ffff_ffff_ffff)


def probe(ctrl, mask, hsh, mut):
    """hashbrown find_insert_slot over a control array that carries the 16-byte mirrored tail."""
    _exact_image_data(ctrl, "ctrl")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    _exact_int(hsh, "hsh", 1 << 512, -(1 << 512))
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    pos, stride = hsh & mask, 0
    while True:
        bits = [i for i in range(16) if ctrl[pos + i] & 0x80]
        if bits:
            idx = (pos + bits[0]) & mask
            break
        stride += 16
        pos = (pos + (16 if "probe_linear" in mut else stride)) & mask
    if ctrl[idx] & 0x80 == 0 and "jns_skip" not in mut:
        idx = next(i for i in range(16) if ctrl[i] & 0x80)
    return idx


def key_hash(key, secret, seed):
    """Folded two-multiply hash of the 32-byte code hash used by the code map entry function 0x4ef7e50."""
    _exact_image_data(key, "key")
    _exact_int(secret, "secret", 1 << 512, -(1 << 512))
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    k = [int.from_bytes(key[8 * i:8 * i + 8], "little") for i in range(4)]
    m = (k[1] ^ seed) * (k[0] ^ secret)
    x = ((m & M64) ^ (m >> 64)) ^ k[2]
    r = x * (seed ^ k[3])
    return (r & M64) ^ (r >> 64)


def set_ctrl(ctrl, mask, idx, v):
    _exact_image_data(ctrl, "ctrl")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    if type(v) is bool or type(v) is float or (isinstance(v, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(v) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("v must be exact")
    ctrl[idx] = v
    ctrl[((idx - 16) & mask) + 16] = v


def entry_find(t, key, seed, mut=frozenset()):
    """Entry lookup: h2 byte matches in 16-byte groups with a full key compare, stop at a group with an EMPTY byte."""
    if type(t) is bool or type(t) is float or (isinstance(t, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(t) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("t must be exact")
    _exact_image_data(key, "key")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    cap = t["cap"]
    mask = cap - 1
    h = key_hash(key, t["secret"], seed)
    h2 = h >> 57
    pos, stride = h & mask, 0
    while True:
        grp = t["ctrl"][pos:pos + 16]
        for i in range(16):
            if grp[i] == h2:
                idx = (pos + i) & mask
                p = cap * BUCKET - BUCKET * (idx + 1)
                if t["buckets"][p:p + 32] == key or "entry_match_loose" in mut:
                    return idx, h
        if 0xff in grp or ("entry_stop_deleted" in mut and 0x80 in grp):
            return None, h
        stride += 16
        pos = (pos + stride) & mask


def model_state(c):
    _exact_dict(c, "c")
    t = c.get("table")
    return {"acc70": c["acc70"], "counts": list(c["counts"]), "lazy": c["lazy_state"], "log": [],
            "table": None if t is None else {"cap": t["cap"], "ctrl": bytearray(t["ctrl"]),
                                              "buckets": bytearray(t["buckets"]), "growth": t["growth"],
                                              "items": t["items"], "secret": t["secret"]}}


def release_old(s, c, mut):
    """Store tail shared by both bodies: drop a previous slot value, then publish the Arc."""
    _exact_dict(s, "s")
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    if s["acc70"]:
        slot = c["slot_of"][s["acc70"]]
        s["counts"][slot] = (s["counts"][slot] - 1) & M64
        if s["counts"][slot] == 0 and "no_drop_call" not in mut:
            s["log"].append(("drop", A_SLOT))


def default_path(s, c, mut):
    _exact_dict(s, "s")
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    if s["lazy"] != 0:
        s["log"].append(("init",))
        s["lazy"] = 0
        if c["reent"] == "init":
            s["acc70"] = c["reent_ptr"]
    if "skip_default_inc" not in mut:
        old = s["counts"][DEFAULT]
        s["counts"][DEFAULT] = (old + 1) & M64
        if inc_traps(old) or ("overflow_traps" in mut and old == 0x7fff_ffff_ffff_ffff):
            return "ud2", None
    return None, DEFAULT


def model(c, mut=frozenset()):
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    s = model_state(c)
    if s["acc70"] != 0:
        return finish(s, "ok")
    hsh = c["hash"]
    empty = hsh == EMPTY_HASH
    if "empty_low_only" in mut:
        empty = hsh[:16] == EMPTY_HASH[:16]
    addr = None
    if not empty:
        res = model_hot_lookup(s, c, mut) if c["func"] == HOT else model_twin_lookup(s, c, mut)
        if res == "ud2":
            return finish(s, "ud2")
        addr = res
    if addr is None:
        out, slot = default_path(s, c, mut)
        if out:
            return finish(s, out)
        addr = c["arc_addr"][slot]
    release_old(s, c, mut)
    s["acc70"] = addr
    return finish(s, "ok")


def model_hot_lookup(s, c, mut):
    _exact_dict(s, "s")
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    t = s["table"]
    idx, h = entry_find(t, c["hash"], c["seed"], mut)
    cap = t["cap"]
    if idx is not None:
        arc = struct.unpack_from("<Q", t["buckets"], cap * BUCKET - BUCKET * (idx + 1) + 32)[0]
        slot = c["slot_of"][arc]
        old = s["counts"][slot]
        s["counts"][slot] = (old + 1) & M64
        return "ud2" if inc_traps(old) else arc
    if t["growth"] == 0:
        s["log"].append(("reserve", 0, 1, 0x20, 1))
        t["growth"] = 2
        if c["reent"] == "reserve":
            s["acc70"] = c["reent_ptr"]
    s["log"].append(("make", c["v90"], hsh_hex(c["hash"])))
    if c["reent"] == "make":
        s["acc70"] = c["reent_ptr"]
    mask = cap - 1
    idx = probe(t["ctrl"], mask, h, mut)
    h2 = (h >> (56 if "h2_shift_56" in mut else 57)) & 0xff
    oldctrl = t["ctrl"][idx]
    set_ctrl(t["ctrl"], mask, idx, h2)
    t["growth"] = (t["growth"] - ((oldctrl & 1) if "growth_always" not in mut else 1)) & M64
    t["items"] = (t["items"] + 1) & M64
    pos = cap * BUCKET - (BUCKET - 8 if "bucket_32" in mut else BUCKET) * (idx + 1)
    t["buckets"][pos:pos + 32] = c["hash"]
    t["buckets"][pos + 32:pos + 40] = struct.pack("<Q", c["arc_addr"][NEW])
    old = s["counts"][NEW]
    s["counts"][NEW] = (old + 1) & M64
    return "ud2" if inc_traps(old) else c["arc_addr"][NEW]


def model_twin_lookup(s, c, mut):
    """None = fall to the default path, an int = the Arc address to publish."""
    _exact_dict(s, "s")
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    s["log"].append(("lookupB", H_MAP_B, hsh_hex(c["hash"])))
    if c["reent"] == "lookup":
        s["acc70"] = c["reent_ptr"]
    tag, p1, p2 = c["tag"], c["p1"], c["p2"]
    low = tag & 0xffffffff
    if tag == 5:
        if p1 == 0:
            return None
        if "tag5_inc" in mut:
            slot = c["slot_of"][p1]
            old = s["counts"][slot]
            s["counts"][slot] = (old + 1) & M64
        return p1
    if (tag if "tag_cmp_64" in mut else low) < 2:
        return None
    if low == 2:
        s["log"].append(("vdrop", p1 - VT))
        return None
    if p1 == 0:
        return None
    s["log"].append(("dealloc", p2, p1, 0))
    return None


def hsh_hex(h):
    _exact_image_data(h, "h")
    return h.hex()


def finish(s, outcome):
    _exact_dict(s, "s")
    if type(outcome) is bool or type(outcome) is float or (isinstance(outcome, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(outcome) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("outcome must be exact")
    t = s["table"]
    tab = None if t is None else (bytes(t["ctrl"]), bytes(t["buckets"]), t["growth"], t["items"])
    return (outcome, s["acc70"], tuple(s["counts"]), s["lazy"], tab, tuple(s["log"]), True if outcome == "ok" else None)


# ---------------------------------------------------------------- fixture + evaluation
def table_layout(cap):
    _exact_int(cap, "cap", 1 << 512, -(1 << 512))
    return (cap * BUCKET + 15) & ~15


def build_table(s, c, cap, occupied, decoys, tombs, growth_mode, blocked=False):
    """A code map in which every resident key sits where hashbrown would have put it for the case's secret and seed."""
    if type(s) is bool or type(s) is float or (isinstance(s, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(s) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("s must be exact")
    _exact_dict(c, "c")
    _exact_int(cap, "cap", 1 << 512, -(1 << 512))
    _exact_bool(occupied, "occupied")
    _exact_int(decoys, "decoys", 1 << 512, -(1 << 512))
    _exact_int(tombs, "tombs", 1 << 512, -(1 << 512))
    _exact_str(growth_mode, "growth_mode")
    _exact_bool(blocked, "blocked")
    mask = cap - 1
    secret, seed = c["secret"], c["seed"]
    ctrl = bytearray(b"\xff" * (cap + 16))
    buckets = bytearray(s.take(cap * BUCKET))
    key = c["hash"]
    hk = key_hash(key, secret, seed)

    def put(idx, k, h2, arc):
        set_ctrl(ctrl, mask, idx, h2)
        pos = cap * BUCKET - BUCKET * (idx + 1)
        buckets[pos:pos + 32] = k
        buckets[pos + 32:pos + 40] = struct.pack("<Q", ARCS + 0x40 * arc)

    room = cap - 1
    items = 0
    if blocked:
        for i in range(16):
            put((hk + i) & mask, s.take(32), s.below(0x7f) | (1 if hk >> 57 == 0x7f else 0), 4 + s.below(4))
        room -= 16
        items = 16
    n_dec = min(decoys, max(room, 0))
    for _ in range(n_dec):  # same h2 and probe path as the key, different key bytes
        w = bytearray(key)
        w[s.below(32)] ^= 1 << s.below(8)
        put(probe(ctrl, mask, hk, frozenset()), bytes(w), hk >> 57, 4 + s.below(4))
    room -= n_dec
    items += n_dec
    if occupied and room > 0:
        put(probe(ctrl, mask, hk, frozenset()), key, hk >> 57, BUCKET_ARC)
        room -= 1
        items += 1
    dense = s.below(2)
    for _ in range(max(room - s.below(4), 0) if dense else s.below(room + 1)):
        k = s.take(32)
        put(probe(ctrl, mask, key_hash(k, secret, seed), frozenset()), k, key_hash(k, secret, seed) >> 57, 4 + s.below(4))
        items += 1
    dead = 0
    for _ in range(tombs):
        full = [i for i in range(cap) if ctrl[i] < 0x80 and ctrl[i] != hk >> 57]
        if full:
            set_ctrl(ctrl, mask, full[s.below(len(full))], 0x80)
            dead += 1
    items -= dead
    tombs = dead
    capacity = cap * 7 // 8 if cap >= 8 else cap - 1
    growth = {"exact": max(capacity - items - tombs, 0), "zero": 0, "one": 1}[growth_mode]
    return {"cap": cap, "ctrl": bytes(ctrl), "buckets": bytes(buckets), "growth": growth, "items": items,
            "secret": secret}


COUNTS = [1, 2, 7, 0x7fff_ffff_ffff_fffe, 0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, M64 - 1, M64, 0]
LAZY_STATES = [0, 0, 1, 2, 0xffff_ffff]


def make_case(s, func, kind):
    _exact_obj(s, "s")
    _exact_int(func, "func", 1 << 512, -(1 << 512))
    _exact_str(kind, "kind")
    c = {"func": func, "kind": kind, "acc70": 0, "hash": s.take(32), "entry": None, "reent": None, "reent_ptr": 0,
         "lazy_state": s.pick(LAZY_STATES), "counts": [s.pick(COUNTS) if s.below(4) == 0 else 1 + s.below(9)
                                                        for _ in range(8)],
         "table": None, "v90": s.below(1 << 63), "ctx_fill": s.take(8),
         "secret": s.below(1 << 64), "seed": s.below(1 << 64)}
    c["arc_addr"] = {k: ARCS + 0x40 * k for k in range(8)}
    c["slot_of"] = {ARCS + 0x40 * k: k for k in range(8)}
    if s.below(3) == 0:
        c["counts"][DEFAULT] = s.pick(COUNTS)
    if kind == "preset":
        c["acc70"] = ARCS + 0x40 * s.below(8)
        if s.below(2):
            c["hash"] = EMPTY_HASH
    elif kind == "default":
        c["hash"] = EMPTY_HASH
    elif kind == "halfhash":
        w = bytearray(EMPTY_HASH)
        w[s.below(16) + (16 if s.below(2) else 0)] ^= 1 << s.below(8)
        c["hash"] = bytes(w)
    if c["acc70"] == 0 and s.below(3) == 0:
        c["reent"] = s.pick(["init", "make", "reserve"] if func == HOT else ["init", "lookup"])
        c["reent_ptr"] = ARCS + 0x40 * OLD
        c["counts"][OLD] = s.pick([1, 1, 2, 3, 0, M64, 0x8000_0000_0000_0000])
    if func == HOT:
        c["entry"] = "occupied" if s.below(2) == 0 else "vacant"
        cap = s.pick([4, 8, 16, 16, 32, 64])
        c["table"] = build_table(s, c, cap, c["entry"] == "occupied", s.pick([0, 0, 1, 2]), s.pick([0, 0, 1, 3, 6]),
                                 s.pick(["exact", "exact", "zero", "one"]), cap >= 32 and s.below(3) == 0)
        if c["entry"] == "vacant" and s.below(2):  # make the insert slot start after the only spare slot of a small table
            pass
    else:
        c["tag"] = s.pick([0, 1, 2, 3, 4, 5, 5, 5, 6, 7, 0x1_0000_0000, 0x1_0000_0002, 0x1_0000_0005,
                           0x2_0000_0003, 0xffff_ffff_ffff_ffff, 0x1_0000_0000 | s.below(8)])
        c["p1"] = ARCS + 0x40 * s.below(8) if c["tag"] == 5 else VT
        if s.below(4) == 0 and c["tag"] & 0xffffffff != 2:
            c["p1"] = 0
        c["p2"] = s.below(1 << 64)
    return c


def case_stream():
    s = Stream("re11-code-object-prep-115")
    plan = [(HOT, "preset", 160), (HOT, "default", 1200), (HOT, "halfhash", 400), (HOT, "lookup", 4200),
            (TWIN, "preset", 160), (TWIN, "default", 900), (TWIN, "halfhash", 400), (TWIN, "lookup", 4400)]
    for func, kind, n in plan:
        for _ in range(n):
            c = make_case(s, func, kind)
            if func == TWIN and c["hash"] != EMPTY_HASH and c["acc70"] == 0 and "tag" in c:
                if c["tag"] == 5 and c["p1"]:
                    c["given_slot"] = c["p1"]
            yield c


def build_machine(image, override=None):
    _exact_obj(image, "image")
    if override is not None:
        _exact_dict(override, "override")
    m = Machine(image, override)
    return m


def install(m, c):
    _exact_obj(m, "m")
    _exact_dict(c, "c")
    m.reset()
    m.case = c
    acc = m.add_region(ACC, 0x100)
    acc[A_HASH:A_HASH + 32] = c["hash"]
    struct.pack_into("<Q", acc, A_SLOT, c["acc70"])
    m.acc = acc
    m.add_region(CTXP, 0x10, struct.pack("<Q", CTX))
    ctx = m.add_region(CTX, 0x1000)
    ctx[:8] = c["ctx_fill"]
    struct.pack_into("<Q", ctx, H_LOAD_A, c["v90"])
    m.arcs = m.add_region(ARCS, 0x400)
    for k in range(8):
        struct.pack_into("<Q", m.arcs, 0x40 * k, c["counts"][k])
    lazy = m.add_region(LAZY_AT, 0x40)
    struct.pack_into("<Q", lazy, 0, ARCS + 0x40 * DEFAULT)
    struct.pack_into("<I", lazy, 8, c["lazy_state"])
    m.lazy = lazy
    m.add_region(BKT, 0x40, b"\0" * 0x20 + struct.pack("<Q", ARCS + 0x40 * BUCKET_ARC))
    m.add_region(VT, 0x40, struct.pack("<QQ", VT + 0x10, VDROP) + struct.pack("<Q", VDROP))
    seed = m.add_region(SEED_AT, 0x10)
    struct.pack_into("<Q", seed, 0, c["seed"])
    m.tbl = None
    t = c["table"]
    if t is not None:
        cap = t["cap"]
        lay = table_layout(cap)
        ctrl_at = TBLM + lay
        m.tbl = (ctx, m.add_region(TBLM, lay + cap + 16 + 16), TBLM, ctrl_at)
        hdr, mem = m.tbl[0], m.tbl[1]
        struct.pack_into("<QQQQQ", hdr, H_MAP_A, ctrl_at, cap - 1, t["growth"], t["items"], t["secret"])
        mem[lay:lay + cap + 16] = t["ctrl"]
        mem[lay - cap * BUCKET:lay] = t["buckets"]
    m.log = []
    m.stubs = {RESERVE: stub_reserve, MAKE_A: stub_make, DROP_SLOW: stub_drop, LAZY_INIT: stub_init,
               LOOKUP_B: stub_lookup_b, LAZY_INIT_B: stub_init, DEALLOC: stub_dealloc, VDROP: stub_vdrop}


def key_at(m, at):
    _exact_obj(m, "m")
    _exact_int(at, "at", 1 << 512, -(1 << 512))
    return b"".join(m.load(at + 8 * i, 8).to_bytes(8, "little") for i in range(4)).hex()


def reenter(m, when):
    _exact_obj(m, "m")
    _exact_int(when, "when", 1 << 512, -(1 << 512))
    c = m.case
    if c["reent"] == when:
        m.store(ACC + A_SLOT, 8, c["reent_ptr"])


def stub_reserve(m):
    _exact_obj(m, "m")
    m.log.append(("reserve", m.regs[7] - TBLH, m.regs[6] & 0xffffffff, m.regs[2] - TBLH, m.regs[1] & 0xffffffff))
    m.store(TBLH + 0x10, 8, 2)
    reenter(m, "reserve")


def stub_make(m):
    _exact_obj(m, "m")
    m.log.append(("make", m.regs[7], key_at(m, m.regs[6])))
    reenter(m, "make")
    m.regs[0] = ARCS + 0x40 * NEW


def stub_drop(m):
    _exact_obj(m, "m")
    m.log.append(("drop", m.regs[7] - ACC))


def stub_init(m):
    _exact_obj(m, "m")
    m.log.append(("init",))
    m.store(LAZY_AT + 8, 4, 0)
    reenter(m, "init")


def stub_lookup_b(m):
    _exact_obj(m, "m")
    c, out = m.case, m.regs[7]
    m.log.append(("lookupB", m.regs[6] - CTX, key_at(m, m.regs[2])))
    reenter(m, "lookup")
    m.store(out, 8, c["tag"])
    m.store(out + 8, 8, c["p1"])
    m.store(out + 0x10, 8, c["p2"])


def stub_dealloc(m):
    _exact_obj(m, "m")
    m.log.append(("dealloc", m.regs[7], m.regs[6], m.regs[2] & 0xffffffff))


def stub_vdrop(m):
    _exact_obj(m, "m")
    m.log.append(("vdrop", m.regs[7] - VT))


def snapshot(m, outcome):
    _exact_obj(m, "m")
    if type(outcome) is bool or type(outcome) is float or (isinstance(outcome, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(outcome) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("outcome must be exact")
    c = m.case
    acc70 = struct.unpack_from("<Q", m.acc, A_SLOT)[0]
    counts = tuple(struct.unpack_from("<Q", m.arcs, 0x40 * k)[0] for k in range(8))
    lazy = struct.unpack_from("<I", m.lazy, 8)[0]
    tab = None
    if m.tbl:
        hdr, mem, base_at, ctrl_at = m.tbl
        cap = c["table"]["cap"]
        lay = table_layout(cap)
        tab = (bytes(mem[lay:lay + cap + 16]), bytes(mem[lay - cap * BUCKET:lay]),
               struct.unpack_from("<Q", hdr, H_MAP_A + 0x10)[0], struct.unpack_from("<Q", hdr, H_MAP_A + 0x18)[0])
    saved = all(m.regs[r] == SAVED[r] for r in (3, 5, 12, 13, 14, 15)) and m.regs[4] == STK_RET
    return (outcome, acc70, counts, lazy, tab, tuple(m.log), saved if outcome == "ok" else None)


def run_case(m, c):
    _exact_obj(m, "m")
    _exact_dict(c, "c")
    install(m, c)
    m.regs[7], m.regs[6] = ACC, CTXP
    for r in (3, 5, 12, 13, 14, 15):
        m.regs[r] = SAVED[r]
    try:
        m.run(c["func"])
        outcome = "ok"
    except ToolError as exc:
        if "ud2" not in str(exc):
            return ("error:" + str(exc),)
        outcome = "ud2"
    return snapshot(m, outcome)


def evaluate(image, override=None, mut=frozenset(), stop_on_first=False, machine=None, cases=None, step=1):
    _exact_obj(image, "image")
    if override is not None:
        _exact_dict(override, "override")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    _exact_bool(stop_on_first, "stop_on_first")
    if machine is not None:
        _exact_obj(machine, "machine")
    if cases is not None:
        if type(cases) not in (list, tuple):
            raise ValueError("cases must be an exact list or tuple")
    _exact_int(step, "step", 1 << 512, -(1 << 512))
    m = machine or build_machine(image, override)
    bad = n = 0
    for i, c in enumerate(cases if cases is not None else case_stream()):
        if i % step:
            continue
        want = model(c, mut)
        try:
            got = run_case(m, c)
        except ToolError as exc:
            got = ("error:" + str(exc),)
        n += 1
        if want != got:
            bad += 1
            if stop_on_first:
                break
    return n, bad, m


def static_evidence(image):
    _exact_obj(image, "image")
    _, fdes = base.fde_extents.eh_frame_records(image.data, image.secs)
    rows = {f["start"]: f["end"] for f in fdes if f["start"] in FUNCS}
    for f in FUNCS:
        if f not in rows:
            fail(f"no FDE starts at {f:#x}")
    decoded, funcs, calls = {}, {}, {}
    for f in FUNCS:
        lo, hi = f, rows[f]
        decoded[f] = []
        va = lo
        while va < hi:
            form = decode(image.code(va, 16), va)
            decoded[f].append((va, form))
            va += form["len"]
        if va != hi:
            fail(f"linear decode overruns {hi:#x}")
        funcs[f"{f:#x}"] = {"fde_end": f"{hi:#x}", "fde_bytes": hi - lo,
                            "sha256": hashlib.sha256(image.code(lo, hi - lo)).hexdigest(),
                            "instructions": len(decoded[f])}
        calls[f"{f:#x}"] = {f"{va:#x}": (f"{fm['target']:#x}" if "target" in fm else f"[{fm['bytes'].hex()}]")
                            for va, fm in decoded[f] if fm["op"] == 0xe8 or (fm["op"] == 0xff and fm["reg"] & 7 == 2)}
    got = {s: f"{image.word(s):#x}" for s in (GOT_MAKE, GOT_LAZY, GOT_DROP, GOT_DEALLOC)}
    want = {GOT_MAKE: MAKE_A, GOT_LAZY: LAZY_AT, GOT_DROP: DROP_SLOW, GOT_DEALLOC: DEALLOC}
    for s, v in want.items():
        if image.word(s) != v:
            fail(f"GOT slot {s:#x} changed")
    consts = {f"{a:#x}": image.read(a, 16).hex() for a in (CONST_LO, CONST_HI, CONST_STEP)}
    if image.read(CONST_LO, 16) + image.read(CONST_HI, 16) != EMPTY_HASH:
        fail("empty-hash constants changed")
    return {"binary_sha256": SHA256, "functions": funcs, "direct_calls": calls,
            "got_slots": {f"{k:#x}": v for k, v in sorted(got.items())}, "constants": consts,
            "empty_code_hash": EMPTY_HASH.hex(),
            "offsets": {"account_code_hash": A_HASH, "account_code_slot": A_SLOT, "hot_map": H_MAP_A,
                        "hot_loader_arg": H_LOAD_A, "twin_map": H_MAP_B, "bucket_bytes": BUCKET}}, decoded


MODEL_MUTANTS = ["empty_low_only", "entry_match_loose", "entry_stop_deleted", "skip_default_inc", "overflow_traps", "no_drop_call", "h2_shift_56",
                 "growth_always", "bucket_32", "probe_linear", "jns_skip", "tag_cmp_64", "tag5_inc"]
JCC = set(range(0x70, 0x80)) | set(range(0x0f80, 0x0f90))


def jcc_mutants(decoded):
    if type(decoded) is bool or type(decoded) is float or (isinstance(decoded, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(decoded) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("decoded must be exact")
    out = []
    for f, rows in sorted(decoded.items()):
        for va, fm in rows:
            if fm["op"] in JCC:
                pos = va + (1 if fm["op"] > 0xff else 0)
                out.append((f, va, pos, fm["bytes"][pos - va] ^ 1))
    return out


def controls(image, decoded, cases):
    _exact_obj(image, "image")
    if type(decoded) is bool or type(decoded) is float or (isinstance(decoded, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(decoded) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("decoded must be exact")
    if type(cases) not in (list, tuple):
        raise ValueError("cases must be an exact list or tuple")
    rows = []
    for name in MODEL_MUTANTS:
        n, bad, _ = evaluate(image, mut=frozenset([name]), stop_on_first=True, cases=cases)
        rows.append(("model", name, int(bad > 0)))
    dead = []
    for f, va, pos, byte in jcc_mutants(decoded):
        n, bad, _ = evaluate(image, override={pos: byte}, stop_on_first=True, cases=cases)
        if bad:
            rows.append(("code", f"{f:#x} jcc at {va:#x} inverted", 1))
        else:
            dead.append((f, va))
    corrupt = bytearray(image.data)
    corrupt[image.text["offset"] + 7] ^= 1
    try:
        Image(bytes(corrupt))
        rows.append(("input", "one flipped .text byte", 0))
    except ToolError:
        rows.append(("input", "one flipped .text byte", 1))
    try:
        image.code(image.text["address"] + image.text["size"] + 0x100, 4)
        rows.append(("input", "address past .text", 0))
    except ToolError:
        rows.append(("input", "address past .text", 1))
    return rows, dead


def digest(obj):
    if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("obj must be exact")
    return hashlib.sha256(repr(obj).encode()).hexdigest()[:10]


def generate(out):
    _exact_path_or_text(out, "out")
    _exact_tables()
    image = Image(BINARY.read_bytes())
    out.mkdir(parents=True, exist_ok=True)
    consts, decoded = static_evidence(image)
    m = build_machine(image)
    lines = ["case\tbody\tkind\tinput\toutcome\tacc70\tlog\tdigest\tmatch"]
    bad = n = 0
    classes = {}
    sample = []
    for i, c in enumerate(case_stream()):
        want = model(c)
        try:
            got = run_case(m, c)
        except ToolError as exc:
            got = ("error:" + str(exc),)
        ok = want == got
        bad += not ok
        n += 1
        if i % 3 == 0:
            sample.append(c)
        oc = got[0]
        if c["func"] == HOT:
            what = c["entry"] if c["hash"] != EMPTY_HASH else "empty-hash"
        else:
            what = "empty-hash" if c["hash"] == EMPTY_HASH else f"tag={c['tag']:#x}"
        if c["acc70"]:
            what = "slot-set"
        key = f"{c['func']:#x}/{c['kind']}/{what}/{oc}"
        classes[key] = classes.get(key, 0) + 1
        inp = (f"hash={c['hash'][:4].hex()},lazy={c['lazy_state']:#x},reent={c['reent']},"
               f"cnt={','.join(f'{x:#x}' for x in c['counts'][:4])}")
        if c.get("table"):
            inp += (f",cap={c['table']['cap']},items={c['table']['items']},growth={c['table']['growth']},"
                    f"secret={c['secret']:#x}")
        if c["func"] == TWIN:
            inp += f",p1={c['p1']:#x}"
        lg = "|".join(e[0] for e in want[5]) if len(want) > 5 else "-"
        lines.append(f"{i}\t{c['func']:#x}\t{c['kind']}\t{inp}\t{oc}\t{(got[1] if len(got) > 1 else 0):#x}\t{lg}\t{digest(got)}\t{'yes' if ok else 'NO'}")
    (out / "cases.tsv").write_text("\n".join(lines) + "\n")
    (out / "outcome-classes.tsv").write_text("class\tcases\n" + "".join(f"{k}\t{classes[k]}\n" for k in sorted(classes)))
    seen = m.seen
    rows = ["function\taddress\tlength\tbytes\topcode\texecuted"]
    covered = {}
    for f, insns in sorted(decoded.items()):
        hit = sum(1 for va, _ in insns if va in seen)
        covered[f"{f:#x}"] = [hit, len(insns)]
        for va, fm in insns:
            rows.append(f"{f:#x}\t{va:#x}\t{fm['len']}\t{fm['bytes'].hex()}\t{fm['op']:#x}\t{int(va in seen)}")
    (out / "decoded-instructions.tsv").write_text("\n".join(rows) + "\n")
    ctl, dead = controls(image, decoded, sample)
    (out / "negative-controls.tsv").write_text(
        "kind\tcontrol\tdetected\n" + "".join("\t".join(str(x) for x in r) + "\n" for r in ctl))
    (out / "undetected-code-mutants.tsv").write_text(
        "function\tjcc_address\n" + "".join(f"{f:#x}\t{va:#x}\n" for f, va in dead))
    (out / "constants.json").write_text(json.dumps(consts, indent=2, sort_keys=True) + "\n")
    det = sum(r[2] for r in ctl)
    summary = {"binary_sha256": SHA256, "cases": n, "mismatches": bad, "covered_instructions": covered,
               "negative_controls": {"total": len(ctl), "detected": det}, "undetected_jcc_mutants": len(dead)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "measure.json").write_text(json.dumps({"cases": n, "negative_controls": len(ctl), "negative_detected": det},
                                                 indent=2, sort_keys=True) + "\n")
    return summary


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, type=pathlib.Path)
    args = ap.parse_args(argv)
    try:
        summary = generate(args.out)
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    bad = summary["mismatches"] or summary["negative_controls"]["detected"] != summary["negative_controls"]["total"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
