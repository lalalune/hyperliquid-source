#!/usr/bin/env python3
"""Reconstruct and validate the node #115 state-file writer pair 0x422ed40 / 0x422f030 and its result plumbing.

Observed contract (all from machine code; role names are inferences):
  writer(rdi = value, rsi = path ptr, rdx = path len, rcx = extra) -> rax
  1. a path of exactly nine bytes "/dev/null" returns 0 before any other work;
  2. 0x5cab560-style resolver (GOT 0x64e0938) is asked about the path with the 0x26-byte request {ptr, len, tag 6, flags 0x0201,
     is_abs}; result tag 9 carries the normalised string, anything else routes to the text serializer;
  3. extension rule (last '.', '..' and hidden-dot rejected, 3 bytes equal "rmp" ignoring ASCII case via 0x159fca0) picks the binary
     serializer; every other string uses the text serializer with a freshly allocated 0x80-byte buffer;
  4. binary branch: empty Vec {cap 0, ptr 1, len 0}, options {vec ptr, dword 0x1000400, byte 0}; word0 == i64::MIN|4 is Ok.
     Twin A calls 0x3c13960, twin B calls 0x38c20b0 (run here as real code, see below);
  5. text branch: Vec {cap 0x80, ptr, len 0}, options {vec ptr, 0x7c809e, 2, 0, 0}; allocation failure ends in the noreturn handler;
     rax != 0 is an error pointer, cap == i64::MIN is the niche error arm;
  6. write phase: precheck GOT 0x64e0028(path); on 0 the write GOT 0x64e09e8(buf, len, path, extra) result is returned;
     the Vec buffer is freed when cap != 0;
  7. error arms go through the context wrappers 0x422f670 (boxed error, tag 0 = owned buffer, tag 1 = nested) and 0x422f740
     (inline error, word0 niche encoding), which are reconstructed as units too.
The twin 0x422f030 differs from 0x422ed40 only in the two serializer calls (0x38c20b0 / 0x38c2230 for 0x3c13960 / 0x3c136f0).
The three-field struct serializer 0x38c20b0 is reconstructed as a unit and run for real inside twin B.
The tool runs the real machine code with the concrete evaluator of tools/re16_state_materialize115.py (imports and unowned callees are
stubs that scramble caller-saved registers) and compares each case with the pure-Python models, including the call trace.
The binary is never executed.
"""
import argparse
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re16_state_materialize115 as mat  # noqa: E402

BINARY, SHA256, M64 = mat.BINARY, mat.SHA256, mat.M64
ToolError, Boundary, fail = mat.ToolError, mat.Boundary, mat.fail

_decode = mat.decode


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
    _exact_int(ARGS_AT, "args at", 1 << 512, -(1 << 512))
    _exact_path(BINARY, "binary")
    _exact_list(BYTE_MUTANTS, "byte mutants")
    _exact_pinned(BYTE_MUTANTS, "byte mutants")
    _exact_tuple(CHECKED, "checked")
    _exact_pinned(CHECKED, "checked")
    _exact_int(CTXB, "ctxb", 1 << 512, -(1 << 512))
    _exact_bytes(DEVNULL, "devnull")
    _exact_int(E, "e", 1 << 512, -(1 << 512))
    _exact_int(E670, "e670", 1 << 512, -(1 << 512))
    _exact_int(E740, "e740", 1 << 512, -(1 << 512))
    _exact_dict(ENDS, "ends")
    _exact_pinned(ENDS, "ends")
    _exact_int(EQ_NOCASE, "eq nocase", 1 << 512, -(1 << 512))
    _exact_int(ERR_AT, "err at", 1 << 512, -(1 << 512))
    _exact_int(EW, "ew", 1 << 512, -(1 << 512))
    _exact_tuple(EXTS, "exts")
    _exact_pinned(EXTS, "exts")
    _exact_int(EXT_AT, "ext at", 1 << 512, -(1 << 512))
    _exact_int(FMT_AT, "fmt at", 1 << 512, -(1 << 512))
    _exact_dict(FRAME, "frame")
    _exact_pinned(FRAME, "frame")
    _exact_int(GOT_670, "got 670", 1 << 512, -(1 << 512))
    _exact_int(GOT_740, "got 740", 1 << 512, -(1 << 512))
    _exact_dict(HELPERS, "helpers")
    _exact_pinned(HELPERS, "helpers")
    _exact_int(JSON_TAG_AT, "json tag at", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_int(MIN64, "min64", 1 << 512, -(1 << 512))
    _exact_dict(MODEL_MUTANTS, "model mutants")
    _exact_pinned(MODEL_MUTANTS, "model mutants")
    _exact_dict(NAMEOF, "nameof")
    _exact_pinned(NAMEOF, "nameof")
    _exact_tuple(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_int(NORM_AT, "norm at", 1 << 512, -(1 << 512))
    _exact_int(OKW, "okw", 1 << 512, -(1 << 512))
    _exact_int(OUT_AT, "out at", 1 << 512, -(1 << 512))
    _exact_int(PATH_AT, "path at", 1 << 512, -(1 << 512))
    _exact_dict(PER_UNIT, "per unit")
    _exact_pinned(PER_UNIT, "per unit")
    _exact_int(PRE, "pre", 1 << 512, -(1 << 512))
    _exact_int(REGION, "region", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_list(SAVED, "saved")
    _exact_pinned(SAVED, "saved")
    _exact_tuple(SAVED_REGS, "saved regs")
    _exact_pinned(SAVED_REGS, "saved regs")
    _exact_int(SER, "ser", 1 << 512, -(1 << 512))
    _exact_int(SER_IN_W, "ser in w", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOT, "slot")
    _exact_pinned(SLOT, "slot")
    _exact_tuple(STEMS, "stems")
    _exact_pinned(STEMS, "stems")
    _exact_dict(STUB, "stub")
    _exact_pinned(STUB, "stub")
    _exact_tuple(SUBOFF, "suboff")
    _exact_pinned(SUBOFF, "suboff")
    _exact_tuple(TAGS, "tags")
    _exact_pinned(TAGS, "tags")
    _exact_int(VALUE, "value", 1 << 512, -(1 << 512))
    _exact_int(VEC_AT, "vec at", 1 << 512, -(1 << 512))
    _exact_int(VT_AT, "vt at", 1 << 512, -(1 << 512))
    _exact_int(WA, "wa", 1 << 512, -(1 << 512))
    _exact_int(WB, "wb", 1 << 512, -(1 << 512))
    _exact_list(WRITER_MUT, "writer mut")
    _exact_pinned(WRITER_MUT, "writer mut")

def decode16(code, va):
    """mat.decode plus the 66-prefixed 16-bit immediates of c7 /0 and 81 /n."""
    _exact_image_data(code, "code")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    form = _decode(code, va)
    if form["op"] in (0xc7, 0x81) and form["p66"]:
        at = form["len"] - 4
        form["imm"] = struct.unpack_from("<h", code, at)[0]
        form["len"] = at + 2
        form["bytes"] = bytes(code[:form["len"]])
    return form


mat.decode = decode16

MIN64 = 1 << 63
OKW = MIN64 | 4                      # the Ok marker of the serializer result words
WA, WB, EW, E670, E740, SER = 0x422ed40, 0x422f030, 0x422f024, 0x422f670, 0x422f740, 0x38c20b0
PRE, CTXB = 0x15020f0, 0x43034f0
ENDS = {WA: 0x422f024, WB: 0x422f314, E670: 0x422f735, E740: 0x422f7f9, SER: 0x38c2224, PRE: 0x15021c2, CTXB: 0x430352a}
E = mat.ENTRY_SP
FRAME = {WA: -0xd0, WB: -0xd0, E670: -0x40, E740: -0x40, SER: -0x50, PRE: -0x90, CTXB: -0x30}   # body rsp relative to the entry rsp
SER_IN_W = FRAME[WB] - 0x50                                           # 0x38c20b0 frame when called from the writer
SLOT = {"resolve": 0x64e0938, "alloc": 0x64df480, "alloc_err": 0x64df498, "dealloc": 0x64df4a0, "pre": 0x64e0028,
        "write": 0x64e09e8, "lookup": 0x64e09b0, "convert": 0x64dfca8, "exists": 0x64e0928, "mkdir": 0x64e0940,
        "format": 0x64df6e8}
STUB = {"rmp_a": 0x3c13960, "json_a": 0x3c136f0, "json_b": 0x38c2230, "ctx": 0x43034f0, "drop_inner": 0x4232440,
        "w670": E670, "w740": E740, "hdr_plain": 0x3d50270, "hdr_named": 0x3d4f6d0, "name": 0x41c6110, "sub": 0x36c5b50}
EQ_NOCASE, EXT_AT, JSON_TAG_AT = 0x159fca0, 0x4659e5, 0x7c809e
FMT_AT, VT_AT, GOT_670, GOT_740 = 0x44e417, 0x46dd7f0, 0x64e01a8, 0x64e0a48
NAMES = ((0x7a1422, 0xd), (0x7a142f, 0xe), (0x7a143d, 0xc))
SUBOFF = (0, 0x810, 0x1020)
PATH_AT, NORM_AT, ERR_AT, OUT_AT, VEC_AT, ARGS_AT = (0x7d00_0100_0000, 0x7d00_0300_0000, 0x7d00_0400_0000, 0x7d00_0500_0000,
                                                       0x7d00_0600_0000, 0x7d00_0700_0000)
VALUE = 0x7d00_0800_0000
REGION = 0x100
PER_UNIT = {WA: 2800, WB: 2800, E670: 2400, E740: 2400, SER: 2800, PRE: 2600, CTXB: 1600}
SAVED_REGS, SAVED = mat.SAVED_REGS, mat.SAVED
DEVNULL = b"/dev/null"
NAMEOF = {WA: "writer_a", WB: "writer_b", E670: "wrap_boxed", E740: "wrap_inline", SER: "struct3", PRE: "precheck", CTXB: "context_builder"}
HELPERS = {EQ_NOCASE: "eq_ignore_ascii_case", 0x3c13960: "rmp_serialize_a", 0x3c136f0: "text_serialize_a",
           0x38c2230: "text_serialize_b", 0x43034f0: "context_wrap", 0x4232440: "drop_nested", 0x4232760: "drop_nested_cleanup",
           0x42327b0: "drop_boxed_cleanup", 0x3d50270: "header_plain", 0x3d4f6d0: "header_named", 0x41c6110: "field_name",
           0x36c5b50: "field_value", SER: "struct3", E670: "wrap_boxed", E740: "wrap_inline", 0x63f0a50: "_Unwind_Resume",
           0x635de30: "dealloc", 0x5cab560: "resolve", 0x6355830: "alloc", PRE: "precheck", CTXB: "context_builder", 0x1500b90: "precheck_error_wrap", 0x4303130: "context_tail",
           0x43030c0: "wrap_error", 0x141e3a0: "format",
           0x15024a0: "write_buffer", 0x141e264: "alloc_error", 0x1680cab: "cold_stub"}


def A(v):
    if type(v) is bool or type(v) is float or (isinstance(v, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(v) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("v must be exact")
    return ("abs", v & M64)


def S(base, off):
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return ("stack", base + off)


def sym(v):
    if type(v) is bool or type(v) is float or (isinstance(v, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(v) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("v must be exact")
    for base, tag in ((PATH_AT, "path"), (NORM_AT, "norm"), (ERR_AT, "err"), (OUT_AT, "out"), (VEC_AT, "vec"),
                      (ARGS_AT, "args")):
        if base <= v < base + REGION:
            return (tag, v - base)
    if mat.STACK_TOP - 0x10000 <= v < mat.STACK_TOP:
        return ("stack", v - E)
    return ("abs", v)


class NoReturn(Exception):
    pass


# ---------------------------------------------------------------- cases
def rnd(s):
    _exact_obj(s, "s")
    return int.from_bytes(s.take(8), "little")


def small_or_big(s):
    _exact_obj(s, "s")
    return s.pick((0, 1, 2, 0x20, 0x80, 0xffff)) if s.below(2) else rnd(s) >> s.below(64)


def vec_word_triple(s):
    _exact_obj(s, "s")
    cap = s.pick((0, 0, 1, 0x80, MIN64, MIN64 + 1, M64)) if s.below(3) else small_or_big(s)
    return (cap, rnd(s), small_or_big(s))


EXTS = (b"rmp", b"RMP", b"rMp", b"Rmp", b"rmP", b"rm", b"rmpx", b"xrmp", b"json", b"", b"r.p", b"rmq", b"smp", b"rnp", b"toml", b"mp")
STEMS = (b"state", b"a", b"x/y", b"/abs/state", b"dir.d/f", b"", b"..", b".", b"...", b"a.b", b"a.rmp", b"./s", b"../s", b".hid")
TAGS = (9, 9, 9, 9, 0, 1, 6, 8, 10, 0x109)


def pick_norm(s):
    _exact_obj(s, "s")
    k = s.below(8)
    if k == 0:
        return s.pick((b"..", b".", b"", b"...", b".rmp", b".RMP", b"a.", b"a..", b"x.rmp.", b"..rmp", b"a.rmp.rmp"))
    if k == 3:
        return bytes(s.pick(b"abc./rmpRMP") for _ in range(s.below(9)))
    if k == 2:
        return s.pick(STEMS) + s.pick(EXTS)
    return s.pick(STEMS) + b"." + s.pick(EXTS)


def struct_case(s, flag):
    _exact_obj(s, "s")
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    return {"flag": flag, "hdr": (s.pick((2, 2, 2, 2, 2, 2, 2, 0, 1, 3)) if s.below(8) else rnd(s), rnd(s)),
            "names": [(2, rnd(s)) if s.below(4) else (s.pick((0, 1, 3, rnd(s))), rnd(s)) for _ in range(3)],
            "subs": [(OKW, rnd(s), rnd(s)) if s.below(4) else (s.pick((MIN64, MIN64 | 5, 0, rnd(s))), rnd(s), rnd(s))
                     for _ in range(3)],
            "vecs": [vec_word_triple(s) for _ in range(3)]}


def writer_case(s, idx):
    _exact_obj(s, "s")
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    pick = idx % 16
    path = s.pick((b"/node/state.rmp", b"state.rmp", b"", b"/", b"/x", b"rel/s.json", b"\xff/a", b"a", DEVNULL, DEVNULL,
                   b"/dev/nulL", b"/dev/nul", b"/dev/null0", b"xdev/null", b"/dev/nulx"))
    if pick in (0, 1):
        path = DEVNULL
    elif s.below(3) == 0:
        path = bytes(s.take(s.below(20)))
    c = {"idx": idx, "path": path, "extra": rnd(s), "tag": s.pick(TAGS) if pick != 4 else 9, "norm": pick_norm(s)}
    if pick in (5, 6, 7, 8):
        c["norm"], c["tag"] = s.pick(STEMS) + b"." + s.pick((b"rmp", b"RMP", b"rMp")), 9
    if pick in (9, 10):
        c["norm"], c["tag"] = s.pick(STEMS) + b"." + s.pick((b"json", b"rm", b"rmpx", b"xrmp", b"")), 9
    ok = s.below(3) != 0 if pick not in (5, 6) else pick == 5
    c["ser"] = (OKW if ok else s.pick((MIN64, MIN64 | 5, 0, rnd(s), M64)), rnd(s), rnd(s))
    c["vec_ser"] = vec_word_triple(s)
    c["s"] = struct_case(s, 1)
    c["alloc"] = 0 if pick == 11 else (rnd(s) | 0x1000)
    c["jerr"] = 0 if (s.below(3) and pick != 12) else rnd(s) | 1
    c["jvec"] = vec_word_triple(s)
    if pick == 13:
        c["jerr"], c["jvec"] = 0, (MIN64, c["jvec"][1], c["jvec"][2])
    c["pre"] = 0 if (s.below(4) or pick == 14) else rnd(s) | 1
    c["wr"] = rnd(s) if s.below(3) else 0
    c["w670"], c["w740"] = rnd(s), rnd(s)
    c["words"] = (s.pick(TAGS), 0)
    return c


def err_case(s, idx, boxed):
    _exact_obj(s, "s")
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    _exact_bool(boxed, "boxed")
    first = (s.pick((0, 1, 2, 3, 5)) if s.below(2) else rnd(s) >> s.below(64)) if boxed else \
        s.pick((0, 1, 2, 3, 4, 5, MIN64, MIN64 + 1, MIN64 + 2, MIN64 + 3, MIN64 + 4, MIN64 + 5, M64, rnd(s), rnd(s) | MIN64,
                rnd(s) >> 1))
    return {"idx": idx, "slot": rnd(s), "err": [first, rnd(s), rnd(s) if s.below(3) else 0, rnd(s), rnd(s)],
            "ctx": rnd(s)}


def ser_case(s, idx):
    _exact_obj(s, "s")
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    c = struct_case(s, s.pick((1, 1, 1, 0, 2, 0x7f, 0xff)))
    c["idx"], c["vec0"], c["out0"] = idx, vec_word_triple(s), (rnd(s), rnd(s), rnd(s))
    return c


def pre_case(s, idx):
    _exact_obj(s, "s")
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    path = s.pick((b"", b"/", b"/a/b", b"rel", b"/node/state.rmp", b"x")) if s.below(3) else bytes(s.take(s.below(14)))
    return {"idx": idx, "path": path, "norm": b"", "tag": s.pick((7, 8, 9, 9, 6, 10, 0, 1, 0xff, 0x107, 0x208, 0x309, rnd(s))),
            "look": 0 if s.below(3) == 0 else rnd(s) | 1,
            "conv": (s.pick((0, 1, 2, 0x1_0000_0001, 0x1_0000_0000, rnd(s))), rnd(s), small_or_big(s)),
            "ex": s.pick((0, 1, 0x100, 0xff, rnd(s) | 1, rnd(s) & ~0xff)), "mk": 0 if s.below(2) else rnd(s) | 1, "wrapret": rnd(s)}


def ctxb_case(s, idx):
    _exact_obj(s, "s")
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    return {"idx": idx, "a": rnd(s), "b": rnd(s) if idx % 2 else rnd(s) & ~1, "wrapret": rnd(s)}


def all_cases(fn, count):
    _exact_int(fn, "fn", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    s = mat.Stream(f"re16-state-writer-115-{fn:x}")
    for k in range(count):
        yield (writer_case(s, k) if fn in (WA, WB) else err_case(s, k, fn == E670) if fn in (E670, E740) else
               pre_case(s, k) if fn == PRE else ctxb_case(s, k) if fn == CTXB else ser_case(s, k))


# ---------------------------------------------------------------- reconstruction
def ext_of(norm, mut=frozenset()):
    _exact_image_data(norm, "norm")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    n = len(norm)
    if n == 2 and norm == b".." and "no_dotdot" not in mut:
        return None
    i = n
    while True:
        if i == 0:
            return None
        i -= 1
        if norm[i] == (0x2e if "dot_char" not in mut else 0x2f):
            break
    if i == 0 and "hidden_ok" not in mut:
        return None
    return norm[i + 1:]


def model_ser(c, R, args_sym, dword, vec_in, mut=frozenset()):
    """0x38c20b0: header, three named fields, early exit on the first failure.  Returns (events, out words, vec or None)."""
    _exact_dict(c, "c")
    _exact_int(R, "R", 1 << 512, -(1 << 512))
    if type(args_sym) is bool or type(args_sym) is float or (isinstance(args_sym, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(args_sym) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("args_sym must be exact")
    _exact_int(dword, "dword", 1 << 512, -(1 << 512))
    if type(vec_in) is bool or type(vec_in) is float or (isinstance(vec_in, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(vec_in) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("vec_in must be exact")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    ev, flag, vec = [], c["flag"], None
    plain = (flag == 0) != ("hdr_swapped" in mut)
    ev.append(("hdr_plain" if plain else "hdr_named", S(R, 8), args_sym, A(3), dword, vec_in))
    if c["hdr"][0] != 2:
        return ev, (MIN64, c["hdr"][0], c["hdr"][1]), vec
    for k in range(3):
        if flag == 1 or "names_always" in mut:
            ev.append(("name", args_sym, A(NAMES[k][0]), A(NAMES[k][1])))
            if c["names"][k][0] != 2:
                return ev, (MIN64, c["names"][k][0], c["names"][k][1]), vec
        ev.append(("sub", S(R, 8), A(VALUE + SUBOFF[k]), args_sym))
        vec = c["vecs"][k] if "vec_not_updated" not in mut else vec
        if c["subs"][k][0] != OKW:
            return ev, c["subs"][k], vec
    return ev, (OKW, None, None), vec


def model_writer(c, fn, mut=frozenset()):
    """Returns (events, rax or None for the noreturn arm)."""
    _exact_dict(c, "c")
    if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fn must be exact")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    R, path = FRAME[fn], c["path"]
    n = len(path)
    ev = []
    if n == 9 and path == DEVNULL and "devnull_off" not in mut:
        return ev, 0
    is_abs = int(n != 0 and path[0] == 0x2f) if "abs_always" not in mut else 1
    ev.append(("resolve", S(R, 0), S(R, 0x38), ("req", ("path", 0), n, 6, 0x0201, is_abs)))
    rmp = False
    if c["tag"] & 0xff == 9:
        e = ext_of(c["norm"], mut)
        if e is not None:
            ev.append(("eq_nocase", len(e), EXT_AT, 3))
            rmp = len(e) == 3 and (e == b"rmp" if "case_sensitive" in mut else e.lower() == b"rmp")
    if "rmp_swapped" in mut:
        rmp = not rmp
    wr_ptr = ("path", 0)
    if rmp:
        args = ("opts", S(R, 0), 0x1000400, 0, (0, 1, 0))
        if fn == WA:
            ev.append(("rmp_ser", S(R, 0x38), A(VALUE), S(R, 0x88), args))
            out, vec = c["ser"], c["vec_ser"]
        else:
            ev2, out3, vecs = model_ser(c["s"], SER_IN_W, S(R, 0x88), 0x1000400, (0, 1, 0), mut)
            ev += ev2
            out, vec = out3, vecs if vecs is not None else (0, 1, 0)
        if (out[0] != OKW) == ("ok_inverted" not in mut):
            cap, ptr, _ = vec
            if cap:
                ev.append(("dealloc", A(ptr), A(cap), A(0)))
            ev.append(("w740", S(R, 0x78), S(R, 0x38), (("path", 0), n), tuple(out)))
            return ev, c["w740"]
        cap, ptr, ln = vec
    else:
        ev.append(("alloc", A(0x80)))
        if c["alloc"] == 0:
            ev.append(("alloc_err", A(1), A(0x80)))
            return ev, None
        ev.append(("text_ser", A(VALUE), S(R, 0x38), ("opts", S(R, 0), JSON_TAG_AT, 2, 0, 0), (0x80, c["alloc"], 0)))
        cap, ptr, ln = c["jvec"]
        if c["jerr"]:
            if cap:
                ev.append(("dealloc", A(ptr), A(cap), A(0)))
            ev.append(("w670", S(R, 0x78), A(c["jerr"]), (("path", 0), n)))
            return ev, c["w670"]
        if cap == MIN64:
            ev.append(("w670", S(R, 0x78), A(ptr), (("path", 0), n)))
            return ev, c["w670"]
    ev.append(("pre", wr_ptr, A(n)))
    rax = c["pre"]
    if rax == 0 or "pre_ignored" in mut:
        ev.append(("write", A(ptr), A(ln), wr_ptr, A(n), A(c["extra"])))
        rax = c["wr"]
    if cap and "free_skipped" not in mut:
        ev.append(("dealloc", A(ptr), A(cap), A(0)))
    return ev, rax


def model_wrap(c, boxed, mut=frozenset()):
    _exact_dict(c, "c")
    _exact_bool(boxed, "boxed")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    R = FRAME[E670 if boxed else E740]
    ev = [("ctx", A(FMT_AT), S(R, 8), (A(c["slot"]), A(VT_AT), S(R, 0) if boxed else ("err", 0), A(c["got"])))]
    w, p, q = c["err"][:3]
    if boxed:
        if (w == 1) != ("boxed_tag_swapped" in mut):
            ev.append(("drop_inner", ("err", 8)))
        elif w == 0 and (q or "boxed_cap_ignored" in mut):
            ev.append(("dealloc", A(p), A(q), A(0)))
        ev.append(("dealloc", ("err", 0), A(0x28), A(0)))
        return ev, c["ctx"]
    cls = (w ^ MIN64) if w & MIN64 else 4
    if (cls - 1) & M64 < 3:
        return ev, c["ctx"]
    if cls == 0 and "niche_zero_ignored" not in mut:
        ev.append(("drop_inner", ("err", 0x10)))
        return ev, c["ctx"]
    if w or "inline_cap_ignored" in mut:
        ev.append(("dealloc", A(p), A(w), A(0)))
    return ev, c["ctx"]


WRITER_MUT = ["no_dotdot", "dot_char", "hidden_ok", "case_sensitive", "abs_always", "rmp_swapped", "devnull_off", "ok_inverted",
              "pre_ignored", "free_skipped"]
def model_pre(c, mut=frozenset()):
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    R, path = FRAME[PRE], c["path"]
    n = len(path)
    ev = [("resolve", S(R, 0x40), S(R, 0), ("req", ("path", 0), n, 6, 0x0201, int(n != 0 and path[0] == 0x2f)))]
    ptr, ln = ("path", 0), n
    lo, hi = (7, 9) if "window" not in mut else (7, 8)
    if lo <= c["tag"] & 0xff <= hi:
        ev.append(("lookup", S(R, 0)))
        if c["look"]:
            ev.append(("convert", S(R, 0), A(c["look"])))
            if (c["conv"][0] & 0xffffffff == 1) == ("convert_ignored" in mut):
                ptr, ln = A(c["conv"][1]), c["conv"][2]
    ev.append(("exists", ptr, A(ln)))
    if c["ex"] & 0xff and "exists_ignored" not in mut:
        return ev, 0
    ev.append(("mkdir", S(R, 0x40), ptr, A(ln), (0x1ff, 1)))
    if c["mk"] == 0:
        return ev, 0
    ev.append(("wrap_err", S(R, 0), A(c["mk"])))
    return ev, c["wrapret"]


def model_ctxb(c, mut=frozenset()):
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    R = FRAME[CTXB]
    if (c["b"] & 1) != ("bit_swapped" in mut):
        return [("tail", A(c["a"]), A(c["b"] >> 1 if "no_shift" not in mut else c["b"]))], c["wrapret"]
    return [("fmt", S(R, 8), A(c["a"]), A(c["b"])), ("wrap", S(R, 8))], c["wrapret"]


MODEL_MUTANTS = {PRE: ["window", "convert_ignored", "exists_ignored"], CTXB: ["bit_swapped", "no_shift"], WA: WRITER_MUT, WB: WRITER_MUT, E670: ["boxed_cap_ignored", "boxed_tag_swapped"],
                 E740: ["niche_zero_ignored", "inline_cap_ignored"], SER: ["names_always", "hdr_swapped", "vec_not_updated"]}


# ---------------------------------------------------------------- harness
def install(m, fn, c, rec):
    _exact_obj(m, "m")
    if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fn must be exact")
    _exact_dict(c, "c")
    if type(rec) not in (list, tuple):
        raise ValueError("rec must be an exact list or tuple")
    rel = m.image.relative

    def stub(target, f):
        m.stubs[target] = f

    def args_of(a):
        return (sym(m.load(a, 8)), m.load(a + 8, 4), m.load(a + 0xc, 1))

    def junk_ret(mm, v):
        mat.clobber(mm, v)

    def resolve(mm):
        out, req = mm.regs[7], mm.regs[6]
        rec.append(("resolve", sym(out), sym(req), ("req", sym(mm.load(req, 8)), mm.load(req + 8, 8), mm.load(req + 0x10, 1),
                                                    mm.load(req + 0x38, 2), mm.load(req + 0x3a, 1))))
        mm.store(out, 8, c["tag"])
        mm.store(out + 8, 8, NORM_AT)
        mm.store(out + 16, 8, len(c["norm"]))
        junk_ret(mm, out)

    def set_vec(mm, base, trip):
        for k, v in enumerate(trip):
            mm.store(base + 8 * k, 8, v)

    def rmp_a(mm):
        out, a = mm.regs[7], mm.regs[2]
        vec = mm.load(a, 8)
        rec.append(("rmp_ser", sym(out), sym(mm.regs[6]), sym(a), ("opts", sym(mm.load(a, 8)), mm.load(a + 8, 4), mm.load(a + 0xc, 1),
                                                                       tuple(mm.load(vec + 8 * k, 8) for k in range(3)))))
        set_vec(mm, out, c["ser"])
        set_vec(mm, vec, c["vec_ser"])
        junk_ret(mm, out)

    def alloc(mm):
        rec.append(("alloc", sym(mm.regs[7])))
        junk_ret(mm, c["alloc"])

    def alloc_err(mm):
        rec.append(("alloc_err", sym(mm.regs[7]), sym(mm.regs[6])))
        raise NoReturn()

    def text_ser(mm):
        a = mm.regs[6]
        vec = mm.load(a, 8)
        rec.append(("text_ser", sym(mm.regs[7]), sym(a), ("opts", sym(mm.load(a, 8)), mm.load(a + 8, 8), mm.load(a + 16, 8),
                                                         mm.load(a + 0x18, 8), mm.load(a + 0x20, 1)),
                    tuple(mm.load(vec + 8 * k, 8) for k in range(3))))
        set_vec(mm, vec, c["jvec"])
        junk_ret(mm, c["jerr"])

    def pre(mm):
        rec.append(("pre", sym(mm.regs[7]), sym(mm.regs[6])))
        junk_ret(mm, c["pre"])

    def write(mm):
        rec.append(("write", sym(mm.regs[7]), sym(mm.regs[6]), sym(mm.regs[2]), sym(mm.regs[1]), sym(mm.regs[8])))
        junk_ret(mm, c["wr"])

    def dealloc(mm):
        rec.append(("dealloc", sym(mm.regs[7]), sym(mm.regs[6]), sym(mm.regs[2])))
        junk_ret(mm, 0)

    def w_stub(label, key):
        def f(mm):
            r = mm.regs[6]
            rec.append((label, sym(mm.regs[7]), sym(r), (sym(mm.load(R_W + 0x78, 8)), mm.load(R_W + 0x80, 8))) +
                       ((tuple(mm.load(r + 8 * k, 8) for k in range(3)),) if label == "w740" else ()))
            junk_ret(mm, c[key])
        return f

    def ctx(mm):
        blk = mm.regs[6]
        rec.append(("ctx", sym(mm.regs[7]), sym(blk), tuple(sym(mm.load(blk + 8 * k, 8)) for k in range(4))))
        junk_ret(mm, c["ctx"])

    def drop_inner(mm):
        rec.append(("drop_inner", sym(mm.regs[7])))
        junk_ret(mm, 0)

    counters = {"name": 0, "sub": 0}
    sc = c["s"] if "s" in c else c

    def hdr(label):
        def f(mm):
            out = mm.regs[7]
            a = mm.regs[6]
            vec = mm.load(a, 8)
            rec.append((label, sym(out), sym(a), sym(mm.regs[2] & 0xffffffff), mm.load(a + 8, 4),
                        tuple(mm.load(vec + 8 * k, 8) for k in range(3))))
            mm.store(out, 8, sc["hdr"][0])
            mm.store(out + 8, 8, sc["hdr"][1])
            junk_ret(mm, 0)
        return f

    def name(mm):
        k = counters["name"] = counters["name"] + 1
        rec.append(("name", sym(mm.regs[7]), sym(mm.regs[6]), sym(mm.regs[2] & 0xffffffff)))
        junk_ret(mm, sc["names"][k - 1][0])
        mm.regs[2] = sc["names"][k - 1][1]

    def sub(mm):
        k = counters["sub"] = counters["sub"] + 1
        out, a = mm.regs[7], mm.regs[2]
        rec.append(("sub", sym(out), sym(mm.regs[6]), sym(a)))
        set_vec(mm, mm.load(a, 8), sc["vecs"][k - 1])
        set_vec(mm, out, sc["subs"][k - 1])
        junk_ret(mm, out)

    if fn == PRE:
        def conv(mm):
            rec.append(("convert", sym(mm.regs[7]), sym(mm.regs[6])))
            for k, v in enumerate(c["conv"]):
                mm.store(mm.regs[7] + 8 * k, 8, v)
            junk_ret(mm, 0)

        def look(mm):
            rec.append(("lookup", sym(mm.regs[7])))
            junk_ret(mm, c["look"])

        def exists(mm):
            rec.append(("exists", sym(mm.regs[7]), sym(mm.regs[6])))
            junk_ret(mm, c["ex"])

        def mkdir(mm):
            o = mm.regs[7]
            rec.append(("mkdir", sym(o), sym(mm.regs[6]), sym(mm.regs[2]), (mm.load(o, 4), mm.load(o + 4, 1))))
            junk_ret(mm, c["mk"])

        def wrap_err(mm):
            rec.append(("wrap_err", sym(mm.regs[7]), sym(mm.regs[6])))
            junk_ret(mm, c["wrapret"])

        stub(rel[SLOT["convert"]], conv)
        stub(rel[SLOT["lookup"]], look)
        stub(rel[SLOT["exists"]], exists)
        stub(rel[SLOT["mkdir"]], mkdir)
        stub(0x1500b90, wrap_err)
    if fn == CTXB:
        def fmt(mm):
            rec.append(("fmt", sym(mm.regs[7]), sym(mm.regs[6]), sym(mm.regs[2])))
            junk_ret(mm, 0)

        def wrap(mm):
            rec.append(("wrap", sym(mm.regs[7])))
            junk_ret(mm, c["wrapret"])

        def tail(mm):
            rec.append(("tail", sym(mm.regs[7]), sym(mm.regs[6])))
            junk_ret(mm, c["wrapret"])

        stub(rel[SLOT["format"]], fmt)
        stub(0x43030c0, wrap)
        stub(0x4303130, tail)
    stub(rel[SLOT["resolve"]], resolve)
    stub(rel[SLOT["alloc"]], alloc)
    stub(rel[SLOT["alloc_err"]], alloc_err)
    stub(rel[SLOT["dealloc"]], dealloc)
    stub(rel[SLOT["pre"]], pre)
    stub(rel[SLOT["write"]], write)
    if fn != CTXB:
        stub(STUB["ctx"], ctx)
    stub(STUB["drop_inner"], drop_inner)
    stub(STUB["hdr_plain"], hdr("hdr_plain"))
    stub(STUB["hdr_named"], hdr("hdr_named"))
    stub(STUB["name"], name)
    stub(STUB["sub"], sub)
    R_W = E + FRAME[WA]
    if fn in (WA, WB):
        stub(STUB["w670"], w_stub("w670", "w670"))
        stub(STUB["w740"], w_stub("w740", "w740"))
        stub(STUB["rmp_a"], rmp_a)
        stub(STUB["json_a"], text_ser)
        stub(STUB["json_b"], text_ser)


class EqTrace(mat.TraceMachine):
    """TraceMachine that notes the arguments of the real 0x159fca0 call as a trace row."""

    def __init__(self, image, code_override=None):
        _exact_obj(image, "image")
        if code_override is not None:
            _exact_dict(code_override, "code_override")
        super().__init__(image, code_override)
        self.rec = []

    SHL5 = {0x159fdb9: (9, bytes.fromhex("41c0e105")), 0x159fdd1: (10, bytes.fromhex("41c0e205"))}

    def step(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if va in self.SHL5 and va not in self.override:
            reg, want = self.SHL5[va]
            if self.image.code(va, 4) != want:
                fail(f"shl r{reg}b, 5 moved at {va:#x}")
            self.regs[reg] = (self.regs[reg] & ~0xff) | ((self.regs[reg] << 5) & 0xff)
            return va + 4
        if va == EQ_NOCASE:
            self.rec.append(("eq_nocase", self.regs[6], self.regs[2], self.regs[1]))
        return super().step(va)


def run_case(m, fn, c):
    _exact_obj(m, "m")
    if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fn must be exact")
    _exact_dict(c, "c")
    m.reset()
    rec = []
    m.rec = rec
    install(m, fn, c, rec)
    m.regions[0][2][:] = bytes([mat.STACK_FILL]) * len(m.regions[0][2])
    for k, v in zip(SAVED_REGS, SAVED):
        m.regs[k] = v
    out_words = vec_words = None
    if fn in (WA, WB):
        m.add_region(PATH_AT, REGION, c["path"])
        m.add_region(NORM_AT, REGION, c["norm"])
        m.regs[7], m.regs[6], m.regs[2], m.regs[1] = VALUE, PATH_AT, len(c["path"]), c["extra"]
    elif fn == PRE:
        m.add_region(PATH_AT, REGION, c["path"])
        m.regs[7], m.regs[6] = PATH_AT, len(c["path"])
    elif fn == CTXB:
        m.regs[7], m.regs[6], m.regs[2] = c["a"], c["b"], mat.JUNK
    elif fn in (E670, E740):
        m.add_region(ERR_AT, REGION, b"".join(v.to_bytes(8, "little") for v in c["err"]))
        m.regs[7], m.regs[6] = c["slot"], ERR_AT
    else:
        m.add_region(ARGS_AT, REGION, VEC_AT.to_bytes(8, "little") + bytes(3) + bytes([c["flag"]]) + bytes(0xec))
        m.add_region(VEC_AT, REGION, b"".join(v.to_bytes(8, "little") for v in c["vec0"]))
        m.add_region(OUT_AT, REGION, b"".join(v.to_bytes(8, "little") for v in c["out0"]))
        m.regs[7], m.regs[6], m.regs[2] = OUT_AT, VALUE, ARGS_AT
    try:
        m.run(fn, limit=6000)
    except NoReturn:
        return {"calls": rec, "ret": None, "regs_ok": True}
    got = {"calls": rec, "ret": m.regs[0],
           "regs_ok": [m.regs[k] for k in SAVED_REGS] == SAVED and m.regs[4] == E}
    if fn == SER:
        got["out"] = tuple(m.load(OUT_AT + 8 * k, 8) for k in range(3))
        got["vec"] = tuple(m.load(VEC_AT + 8 * k, 8) for k in range(3))
    return got


def expected(fn, c, mut=frozenset()):
    """(events, ret, out, vec) from the pure models."""
    if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fn must be exact")
    _exact_dict(c, "c")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    if fn in (WA, WB):
        ev, ret = model_writer(c, fn, mut)
        return ev, ret, None, None
    if fn == PRE:
        return model_pre(c, mut) + (None, None)
    if fn == CTXB:
        return model_ctxb(c, mut) + (None, None)
    if fn in (E670, E740):
        c = dict(c, got=c["got"])
        ev, ret = model_wrap(c, fn == E670, mut)
        return ev, ret, None, None
    ev, out, vec = model_ser(c, FRAME[SER], ("args", 0), c["flag"] << 24, c["vec0"], mut)
    out = tuple(out[k] if out[k] is not None else c["out0"][k] for k in range(3))
    return ev, OUT_AT, out, vec if vec is not None else c["vec0"]


def compare(fn, want, got):
    if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fn must be exact")
    if type(want) is bool or type(want) is float or (isinstance(want, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(want) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("want must be exact")
    if type(got) is bool or type(got) is float or (isinstance(got, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(got) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("got must be exact")
    ev, ret, out, vec = want
    if got["ret"] != ret and not (ret is None and got["ret"] is None):
        return False
    if not got["regs_ok"] or got["calls"] != ev:
        return False
    return fn != SER or (got["out"] == out and got["vec"] == vec)


def got_const(image, fn):
    _exact_obj(image, "image")
    if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fn must be exact")
    if fn not in (E670, E740):
        return None
    slot = GOT_670 if fn == E670 else GOT_740
    return image.relative.get(slot, int.from_bytes(image.read(slot, 8), "little"))


def evaluate(image, fn, count, override=None, mut=frozenset(), stop_on_first=False, keep=None):
    _exact_obj(image, "image")
    if fn is not None:
        if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("fn must be exact")
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    if override is not None:
        _exact_dict(override, "override")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    _exact_bool(stop_on_first, "stop_on_first")
    if keep is not None:
        _exact_callable(keep, "keep")
    m = EqTrace(image, override)
    bad = n = 0
    classes = {}
    const = got_const(image, fn)
    for i, c in enumerate(all_cases(fn, count)):
        if const is not None:
            c["got"] = const
        try:
            want = expected(fn, c, mut)
            got = run_case(m, fn, c)
            ok = compare(fn, want, got)
        except (ToolError, KeyError) as exc:
            got, ok = {"error": f"{type(exc).__name__}: {exc}", "calls": [], "ret": None}, False
        except Boundary as exc:
            got, ok = {"error": f"reached {exc.kind} stub", "calls": [], "ret": None}, False
        n += 1
        bad += not ok
        key = "error" if "error" in got else ">".join(r[0] for r in got["calls"] if r[0] not in ("dealloc", "eq_nocase")) or "early"
        classes[key] = classes.get(key, 0) + 1
        if keep is not None:
            keep(i, c, got, ok)
        if stop_on_first and not ok:
            break
    return n, bad, classes, m


# ---------------------------------------------------------------- static evidence
CHECKED = (
    (0x422ed6a, "48 83 fa 09", "writer A: whole-path length 9 for the /dev/null shortcut"),
    (0x422ed70, "48 b8 2f 64 65 76 2f 6e 75 6c", "writer A: immediate '/dev/nul' (little endian)"),
    (0x422ed82, "48 83 f1 6c", "writer A: ninth byte 'l'"),
    (0x422edac, "c6 44 24 48 06", "writer A: resolver request tag byte 6"),
    (0x422edb5, "66 c7 44 24 70 01 02", "writer A: request flags word 0x0201"),
    (0x422edcd, "80 3c 24 09", "writer A: resolver result tag 9"),
    (0x422ede1, "48 83 f8 02", "writer A: reject length-2 strings equal to .."),
    (0x422ede7, "66 81 39 2e 2e", "writer A: two-byte compare with 0x2e2e"),
    (0x422ee10, "80 79 fe 2e", "writer A: backward scan for '.'"),
    (0x422ee2f, "b9 03 00 00 00", "writer A: extension length argument 3"),
    (0x422ee5f, "c7 84 24 90 00 00 00 00 04 00 01", "writer A: binary options dword 0x1000400"),
    (0x422ee8c, "48 b8 00 00 00 00 00 00 00 80", "writer A: i64::MIN constant of the Ok marker"),
    (0x422ee96, "48 83 c8 04", "writer A: Ok marker is i64::MIN | 4"),
    (0x422eeae, "bf 80 00 00 00", "writer A: text buffer size 0x80"),
    (0x422eee9, "48 c7 44 24 48 02 00 00 00", "writer A: text options field 2"),
    (0x422ef21, "48 f7 d8", "writer A: neg cap, jo = cap == i64::MIN"),
    (0x422f06a, "49 33 07", "writer B: same /dev/null compare"),
    (0x422f172, "e8", "writer B: binary serializer call opcode"),
    (0x422f6bb, "48 83 f8 01", "wrap_boxed: tag 1 = nested error"),
    (0x422f6e6, "be 28 00 00 00", "wrap_boxed: box size 0x28"),
    (0x422f790, "b9 04 00 00 00", "wrap_inline: default class 4"),
    (0x422f795, "48 0f 48 ca", "wrap_inline: cmovs picks word0 ^ i64::MIN for negative words"),
    (0x422f79d, "48 83 fa 03", "wrap_inline: classes 1..3 own nothing"),
    (0x1502116, "c6 44 24 10 06", "precheck: resolver request tag byte 6"),
    (0x150211f, "66 c7 44 24 38 01 02", "precheck: request flags word 0x0201"),
    (0x1502139, "04 f9 3c 03", "precheck: result tags 7..9 (add 0xf9; cmp 3)"),
    (0x1502159, "83 3c 24 01", "precheck: converted record dword == 1 keeps the original path"),
    (0x1502182, "c7 44 24 40 ff 01 00 00", "precheck: directory mode 0x1ff"),
    (0x150218a, "c6 44 24 44 01", "precheck: recursive flag byte 1"),
    (0x43034f6, "f6 c2 01 75 21", "context builder: bit 0 of the second argument selects the tail call"),
    (0x38c20d0, "80 7a 0b 00", "struct3: options flag byte at +0xb == 0 selects the plain header"),
    (0x38c2125, "41 80 7e 0b 01", "struct3: flag byte == 1 emits field names"),
)

BYTE_MUTANTS = [   # (function, va, old, new, what); the twin B offset is +0x2f0
    (WA, 0x422ed6d, 0x09, 0x0a, "A: /dev/null length 9 -> 10"),
    (WA, 0x422ed9a, 0x2f, 0x2e, "A: abs byte '/' -> '.'"),
    (WA, 0x422edb0, 0x06, 0x05, "A: request tag 6 -> 5"),
    (WA, 0x422edba, 0x01, 0x03, "A: request flags low byte"),
    (WA, 0x422edbb, 0x02, 0x04, "A: request flags high byte"),
    (WA, 0x422ede4, 0x02, 0x03, "A: dotdot length 2 -> 3"),
    (WA, 0x422edea, 0x2e, 0x2d, "A: dotdot byte"),
    (WA, 0x422ee13, 0x2e, 0x2f, "A: scan byte '.' -> '/'"),
    (WA, 0x422ee30, 0x03, 0x04, "A: extension length 3 -> 4"),
    (WA, 0x422ee3b, 0x74, 0x75, "A: extension mismatch je -> jne"),
    (WA, 0x422ee41, 0x00, 0x01, "A: binary vec cap 0 -> 1"),
    (WA, 0x422ee4a, 0x01, 0x02, "A: binary vec ptr 1 -> 2"),
    (WA, 0x422ee69, 0x01, 0x00, "A: options flag byte 1 -> 0"),
    (WA, 0x422ee67, 0x04, 0x05, "A: options dword byte"),
    (WA, 0x422ee95, 0x80, 0x00, "A: MIN constant high byte"),
    (WA, 0x422ee99, 0x04, 0x05, "A: Ok marker | 4 -> | 5"),
    (WA, 0x422ee9e, 0x85, 0x84, "A: serializer Ok test jne -> je"),
    (WA, 0x422eeaf, 0x80, 0x81, "A: buffer size 0x80 -> 0x81"),
    (WA, 0x422eebd, 0x84, 0x85, "A: alloc null test je -> jne"),
    (WA, 0x422eec6, 0x80, 0x81, "A: initial cap 0x80 -> 0x81"),
    (WA, 0x422eeee, 0x02, 0x03, "A: text options field 2 -> 3"),
    (WA, 0x422eeff, 0x00, 0x01, "A: text options byte 0 -> 1"),
    (WA, 0x422ef13, 0x75, 0x74, "A: text error test jne -> je"),
    (WA, 0x422ef24, 0x70, 0x71, "A: cap niche jo -> jno"),
    (WA, 0x422ef3a, 0x75, 0x74, "A: precheck jne -> je"),
    (WA, 0x422ef54, 0x74, 0x75, "A: cap free test je -> jne"),
    (WA, 0x422ef83, 0x74, 0x75, "A: error-path cap test je -> jne"),
    (WA, 0x422efa5, 0x40, 0x38, "A: error word 1 slot"),
    (E670, 0x422f6be, 0x01, 0x02, "boxed: tag 1 -> 2"),
    (E670, 0x422f6bf, 0x74, 0x75, "boxed: tag 1 je -> jne"),
    (E670, 0x422f6c4, 0x75, 0x74, "boxed: tag 0 jne -> je"),
    (E670, 0x422f6e7, 0x28, 0x29, "boxed: box size 0x28 -> 0x29"),
    (E740, 0x422f791, 0x04, 0x03, "inline: default class 4 -> 3"),
    (E740, 0x422f797, 0x48, 0x49, "inline: cmovs -> cmovns"),
    (E740, 0x422f7a0, 0x03, 0x04, "inline: class window 3 -> 4"),
    (E740, 0x422f7a1, 0x73, 0x72, "inline: jae -> jb"),
    (E740, 0x422f7ae, 0x75, 0x74, "inline: class 0 jne -> je"),
    (E740, 0x422f7c4, 0x74, 0x75, "inline: word0 zero je -> jne"),
    (PRE, 0x150211a, 0x06, 0x05, "precheck: request tag 6 -> 5"),
    (PRE, 0x1502124, 0x01, 0x03, "precheck: flags low byte"),
    (PRE, 0x1502125, 0x02, 0x04, "precheck: flags high byte"),
    (PRE, 0x1502105, 0x2f, 0x2e, "precheck: abs byte '/' -> '.'"),
    (PRE, 0x1502100, 0x74, 0x75, "precheck: empty path je -> jne"),
    (PRE, 0x150213a, 0xf9, 0xfa, "precheck: tag window base"),
    (PRE, 0x150213c, 0x03, 0x04, "precheck: tag window width"),
    (PRE, 0x150213d, 0x73, 0x72, "precheck: window jae -> jb"),
    (PRE, 0x150214b, 0x74, 0x75, "precheck: lookup null je -> jne"),
    (PRE, 0x150215c, 0x01, 0x02, "precheck: converted dword compare 1 -> 2"),
    (PRE, 0x150215d, 0x74, 0x75, "precheck: converted je -> jne"),
    (PRE, 0x1502180, 0x75, 0x74, "precheck: exists jne -> je"),
    (PRE, 0x1502186, 0xff, 0xfe, "precheck: mode low byte"),
    (PRE, 0x1502187, 0x01, 0x02, "precheck: mode high byte"),
    (PRE, 0x150218e, 0x01, 0x00, "precheck: recursive flag 1 -> 0"),
    (PRE, 0x15021a3, 0x75, 0x74, "precheck: mkdir error jne -> je"),
    (CTXB, 0x43034f8, 0x01, 0x02, "context builder: bit test 1 -> 2"),
    (CTXB, 0x43034f9, 0x75, 0x74, "context builder: tail jne -> je"),
    (CTXB, 0x4303504, 0x08, 0x10, "context builder: buffer offset 8 -> 0x10"),
    (SER, 0x38c20d2, 0x0b, 0x0a, "struct3: flag byte offset 0xb -> 0xa"),
    (SER, 0x38c20d4, 0x74, 0x75, "struct3: flag zero je -> jne"),
    (SER, 0x38c20df, 0x03, 0x04, "struct3: header element count 3 -> 4"),
    (SER, 0x38c20f0, 0x02, 0x03, "struct3: header ok tag 2 -> 3"),
    (SER, 0x38c2129, 0x01, 0x02, "struct3: named flag 1 -> 2"),
    (SER, 0x38c2134, 0x0d, 0x0e, "struct3: first name length"),
    (SER, 0x38c2179, 0x0e, 0x0f, "struct3: second name length"),
    (SER, 0x38c21b5, 0x0c, 0x0d, "struct3: third name length"),
    (SER, 0x38c215e, 0x04, 0x05, "struct3: Ok marker | 4 -> | 5"),
    (SER, 0x38c218e, 0x10, 0x20, "struct3: second field offset 0x810 -> 0x820"),
    (SER, 0x38c21ca, 0x20, 0x30, "struct3: third field offset 0x1020 -> 0x1030"),
]


def slot_users(image, slot):
    _exact_obj(image, "image")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    t, d = image.text, image.data
    base, hi, out = t["address"] - t["offset"], t["offset"] + t["size"] - 6, []
    for sig in (b"\xff\x15", b"\xff\x25"):
        pos = d.find(sig, t["offset"], hi)
        while pos != -1:
            if pos + base + 6 + struct.unpack_from("<i", d, pos + 2)[0] == slot:
                out.append(pos + base)
            pos = d.find(sig, pos + 1, hi)
    return sorted(out)


def static_evidence(image):
    _exact_obj(image, "image")
    info = {"binary_sha256": SHA256, "functions": {}, "checked_bytes": {}, "constants": {}}
    calls, decoded_all = [], {}
    rows = mat.fde_rows(image, list(ENDS))
    for fn in ENDS:
        lo, hi = rows[fn]
        if hi != ENDS[fn]:
            fail(f"FDE end of {fn:#x} moved")
        decoded = mat.sweep_padded(image, lo, hi)
        decoded_all[fn] = decoded
        callers = mat.caller_scan(image, fn)
        info["functions"][f"{fn:#x}"] = {"role": NAMEOF[fn], "fde_end": f"{hi:#x}", "fde_bytes": hi - lo,
                                         "sha256": hashlib.sha256(image.code(lo, hi - lo)).hexdigest(),
                                         "instructions": sum(1 for _, f in decoded if f is not None),
                                         "direct_callers": [f"{v:#x}" for v in callers[0]],
                                         "relative_addends": [f"{v:#x}" for v in callers[1]]}
        for va, kind, target in mat.call_sites(decoded, lo, hi):
            tgt = image.relative.get(target) if kind == "got" else target
            calls.append({"fn": NAMEOF[fn], "site": f"{va:#x}", "kind": kind, "slot": f"{target:#x}" if kind == "got" else "-",
                          "target": f"{tgt:#x}" if tgt is not None else "reg",
                          "role": HELPERS.get(tgt, "register call" if kind == "register" else "other"),
                          "slot_users": len(slot_users(image, target)) if kind == "got" else 0})
    for va, hx, what in CHECKED:
        want = bytes.fromhex(hx)
        if image.code(va, len(want)) != want:
            fail(f"expected bytes changed at {va:#x}")
        info["checked_bytes"][f"{va:#x}"] = {"bytes": want.hex(), "meaning": what}
    if image.read(EXT_AT, 3) != b"rmp":
        fail("extension constant is not rmp")
    info["constants"] = {"extension": {"va": f"{EXT_AT:#x}", "text": "rmp"}, "devnull": DEVNULL.decode(),
                         "text_options_tag": image.read(JSON_TAG_AT, 2).hex(),
                         "field_names": {f"{a:#x}": image.read(a, ln).hex() for a, ln in NAMES},
                         "helper_slots": {f"{s:#x}": f"{image.relative[s]:#x}" for s in SLOT.values()},
                         "context_template_prefix": image.read(FMT_AT, 8).hex()}
    return info, calls, decoded_all


# ---------------------------------------------------------------- controls
def controls(image):
    _exact_obj(image, "image")
    rows = []
    for fn in MODEL_MUTANTS:
        for name in MODEL_MUTANTS[fn]:
            n, bad, _, _ = evaluate(image, fn, 400, mut=frozenset([name]), stop_on_first=True)
            rows.append(("model", f"{NAMEOF[fn]}:{name}", int(bad > 0)))
    for fn, va, old, new, what in BYTE_MUTANTS:
        targets = [(fn, va)] + ([(WB, va + (WB - WA))] if fn == WA else [])
        for f2, v2 in targets:
            if image.code(v2, 1)[0] != old:
                fail(f"byte mutant at {v2:#x} does not start from {old:#04x}")
            n, bad, _, _ = evaluate(image, f2, 400, override={v2: new}, stop_on_first=True)
            rows.append(("code", f"{v2:#x}={new:#04x} {what}", int(bad > 0)))
    corrupt = bytearray(image.data)
    corrupt[image.text["offset"] + 7] ^= 1
    for label, fn in (("input", lambda: mat.Image(bytes(corrupt))),
                      ("input-range", lambda: image.code(image.text["address"] + image.text["size"] + 0x100, 4)),
                      ("extension-range", lambda: image.read(0x7fff_ffff_f000, 3))):
        try:
            fn()
            rows.append(("input", label, 0))
        except ToolError:
            rows.append(("input", label, 1))
    return rows


# ---------------------------------------------------------------- output
def describe(c, fn):
    _exact_dict(c, "c")
    if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fn must be exact")
    if fn in (WA, WB):
        return f"{len(c['path'])}\t{c['norm'].hex()}\t{c['tag'] & 0xff}"
    if fn == PRE:
        return f"{len(c['path'])}\t{c['tag'] & 0xff}\t{int(c['look'] != 0)}{c['conv'][0] & 0xffffffff:x}"
    if fn == CTXB:
        return f"{c['b'] & 1}\t-\t-"
    if fn == SER:
        return f"{c['flag']}\t{c['hdr'][0]}\t{sum(1 for x in c['names'] if x[0] == 2)}{sum(1 for x in c['subs'] if x[0] == OKW)}"
    return f"{c['err'][0]:x}\t{c['err'][2] != 0}\t-"


def generate(out):
    _exact_path_or_text(out, "out")
    _exact_tables()
    image = mat.Image(BINARY.read_bytes())
    ev, call_rows, decoded = static_evidence(image)
    out.mkdir(parents=True, exist_ok=True)
    total = bad_total = 0
    class_lines = ["unit\ttrace_shape\tcases"]
    flow = ["unit\ttrace_shape\tstep\tevent"]
    instr = ["unit\taddress\tbytes\texecuted"]
    hit = [0, 0]
    with open(out / "cases.tsv", "w") as cf:
        cf.write("unit\tcase\ta\tb\tc\tclass\tcalls\trax\tmatch\n")
        for fn in ENDS:
            first = {}

            def keep(i, c, got, ok, fn=fn, first=first):
                shape = "error" if "error" in got else ">".join(r[0] for r in got["calls"] if r[0] not in ("dealloc", "eq_nocase")) \
                    or "early"
                ret = got.get("ret")
                cf.write(f"{NAMEOF[fn]}\t{i}\t{describe(c, fn)}\t{shape}\t{len(got['calls'])}\t"
                         f"{'noreturn' if ret is None else format(ret, 'x')}\t{'yes' if ok else 'NO'}\n")
                if shape not in first:
                    first[shape] = got["calls"]

            n, bad, classes, m = evaluate(image, fn, PER_UNIT[fn], keep=keep)
            total += n
            bad_total += bad
            for k in sorted(classes):
                class_lines.append(f"{NAMEOF[fn]}\t{k}\t{classes[k]}")
            for shape in sorted(first):
                for k, row in enumerate(first[shape]):
                    flow.append(f"{NAMEOF[fn]}\t{shape}\t{k}\t{row}")
            for va, f in decoded[fn]:
                if f is None:
                    continue
                run = int(va in m.seen)
                instr.append(f"{NAMEOF[fn]}\t{va:#x}\t{f['bytes'].hex()}\t{run}")
                hit[0] += run
                hit[1] += 1
    (out / "outcome-classes.tsv").write_text("\n".join(class_lines) + "\n")
    (out / "flow.tsv").write_text("\n".join(flow) + "\n")
    (out / "instructions.tsv").write_text("\n".join(instr) + "\n")
    (out / "calls.tsv").write_text(
        "fn\tsite\tkind\tslot\ttarget\trole\tslot_users\n"
        + "".join("\t".join(str(r[k]) for k in ("fn", "site", "kind", "slot", "target", "role", "slot_users")) + "\n"
                  for r in call_rows))
    (out / "constants.json").write_text(json.dumps(ev, indent=2, sort_keys=True) + "\n")
    ctl = controls(image)
    (out / "negative-controls.tsv").write_text(
        "kind\tcontrol\tdetected\n" + "".join("\t".join(str(x) for x in r) + "\n" for r in ctl))
    summary = {"binary_sha256": SHA256, "cases": total, "mismatches": bad_total, "instructions_executed": hit[0],
               "instructions_total": hit[1],
               "negative_controls": {"total": len(ctl), "detected": sum(r[2] for r in ctl)}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "measure.json").write_text(json.dumps(
        {"cases": total, "negative_controls": len(ctl), "negative_detected": sum(r[2] for r in ctl)}, sort_keys=True) + "\n")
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
