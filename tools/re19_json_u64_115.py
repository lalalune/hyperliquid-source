#!/usr/bin/env python3
"""Reconstruct and validate the node #115 serde_json unsigned-integer reader 0x3ef2dc0 and its digit parser 0x3ef2440.

0x3ef2dc0(de) skips JSON whitespace, then dispatches on the next byte: '-' consumes it and parses a negative number,
an ASCII digit parses a positive number, anything else asks the type-mismatch helper 0x3ef2ab0 for an error.  The number
itself comes from 0x3ef2440(out, de, positive), which reads one digit run into a u64 accumulator (overflow past
18446744073709551615 and every fraction/exponent tail are delegated to boundaries), rejects a leading zero followed by a
digit, and returns a ParserNumber-like pair (tag 0 float, 1 unsigned, 2 signed, 3 error).  The reader maps that pair to
Ok(u64) or one of three error constructors.  All code bytes, constants, vtable targets and relocations are read from the
ELF file; the real machine code is evaluated by the concrete x86-64 evaluator of the merged materializer tool with the
callees stubbed at their call interface, and every case is compared with the pure-Python model below, including the
ordered call trace.  The binary is never executed.  Names (reader, number parser, error constructors) are inferences
from the code shape, not from strings.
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

BINARY = mat.BINARY
SHA256 = mat.SHA256
ToolError = mat.ToolError
fail = mat.fail
M64 = mat.M64

READER = 0x3ef2dc0       # deserialize an unsigned integer
NUMBER = 0x3ef2440       # parse one integer / start of a number
NUMBER_TAIL = 0x3ef20f0  # fraction / exponent / finishing boundary (stub)
ERR_AT = 0x3ef1a90       # error constructor at the current index
ERR_PEEK = 0x3ef3450     # error constructor at the unclamped index
MISMATCH = 0x3ef2ab0     # peek-and-report-type-mismatch (stub)
FIX_POS = 0x4671240      # attach a position to an error that has none
SLOT_UNSIGNED = 0x64e0900
SLOT_SIGNED = 0x64e0910
SLOT_LONG = 0x64e1340
SLOT_PANIC = 0x64df520
SLOT_MAKE = 0x64e0b08    # builds the final error from (code pointer, position)
SLOT_FREE = 0x64df4a0    # releases the position-less error object
POSITION = 0x5c56920     # position helper (stub)
ARENA_AT = 0x7a30_0000_0000

DE_AT = 0x7a00_0000_0000
DATA_AT = 0x7a10_0000_0000
OUT_AT = 0x7a20_0000_0000
JUNK = 0xdead_beef_0bad_f00d
SAVED = (0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555,
         0x6666666666666666)
SAVED_REGS = (3, 5, 12, 13, 14, 15)
GUARD = 0x5a
CASES = 12000
SAMPLE = 1200
WS = (0x20, 0x09, 0x0a, 0x0d)
NEAR = (b"1844674407370955160", b"1844674407370955161", b"1844674407370955162", b"18446744073709551615",
        b"18446744073709551616", b"184467440737095516150", b"184467440737095516159", b"9223372036854775807",
        b"9223372036854775808", b"99999999999999999999", b"18446744073709551619", b"10000000000000000000")


# ---------------------------------------------------------------- static facts from the ELF bytes
def rip_target(image, va, disp_at, length):
    _exact_obj(image, "image")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(disp_at, "disp_at", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    disp = struct.unpack("<i", image.code(disp_at, 4))[0]
    return (va + length + disp) & M64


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
    _exact_int(ARENA_AT, "arena at", 1 << 512, -(1 << 512))
    _exact_path(BINARY, "binary")
    _exact_tuple(BYTE_MUTANTS, "byte mutants")
    _exact_pinned(BYTE_MUTANTS, "byte mutants")
    _exact_int(CASES, "cases", 1 << 512, -(1 << 512))
    _exact_int(DATA_AT, "data at", 1 << 512, -(1 << 512))
    _exact_int(DE_AT, "de at", 1 << 512, -(1 << 512))
    _exact_int(ERR_AT, "err at", 1 << 512, -(1 << 512))
    _exact_int(ERR_PEEK, "err peek", 1 << 512, -(1 << 512))
    _exact_int(FIX_POS, "fix pos", 1 << 512, -(1 << 512))
    _exact_int(GUARD, "guard", 1 << 512, -(1 << 512))
    _exact_int(JUNK, "junk", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_int(MISMATCH, "mismatch", 1 << 512, -(1 << 512))
    _exact_tuple(MODEL_MUTANTS, "model mutants")
    _exact_pinned(MODEL_MUTANTS, "model mutants")
    _exact_tuple(NEAR, "near")
    _exact_pinned(NEAR, "near")
    _exact_int(NUMBER, "number", 1 << 512, -(1 << 512))
    _exact_int(NUMBER_TAIL, "number tail", 1 << 512, -(1 << 512))
    _exact_int(OUT_AT, "out at", 1 << 512, -(1 << 512))
    _exact_int(POSITION, "position", 1 << 512, -(1 << 512))
    _exact_int(READER, "reader", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_int(SAMPLE, "sample", 1 << 512, -(1 << 512))
    _exact_tuple(SAVED, "saved")
    _exact_pinned(SAVED, "saved")
    _exact_tuple(SAVED_REGS, "saved regs")
    _exact_pinned(SAVED_REGS, "saved regs")
    _exact_str(SHA256, "sha256")
    _exact_int(SLOT_FREE, "slot free", 1 << 512, -(1 << 512))
    _exact_int(SLOT_LONG, "slot long", 1 << 512, -(1 << 512))
    _exact_int(SLOT_MAKE, "slot make", 1 << 512, -(1 << 512))
    _exact_int(SLOT_PANIC, "slot panic", 1 << 512, -(1 << 512))
    _exact_int(SLOT_SIGNED, "slot signed", 1 << 512, -(1 << 512))
    _exact_int(SLOT_UNSIGNED, "slot unsigned", 1 << 512, -(1 << 512))
    _exact_tuple(WS, "ws")
    _exact_pinned(WS, "ws")

def constants(image):
    _exact_obj(image, "image")
    mask = struct.unpack("<Q", image.code(READER + 0x21, 8))[0]
    limit = struct.unpack("<Q", image.code(NUMBER + 0x74, 8))[0]
    consts = {
        "whitespace_mask": mask,
        "whitespace_bytes": [b for b in range(64) if mask >> b & 1],
        "accumulator_limit_before_last_digit": limit,
        "accumulator_limit_equal": limit + 1,
        "last_digit_max_at_equal": image.code(NUMBER + 0xe2, 1)[0],
        "vtable_float": rip_target(image, 0x3ef2ec9, 0x3ef2ecc, 7),
        "vtable_peek": rip_target(image, 0x3ef2eee, 0x3ef2ef1, 7),
        "vtable_signed": rip_target(image, 0x3ef2f1f, 0x3ef2f22, 7),
        "eof_code": image.code(READER + 0x5a, 1)[0],
        "bad_digit_code": image.code(NUMBER + 0x173, 1)[0],
        "leading_zero_code": image.code(NUMBER + 0x4b, 1)[0],
        "decoder_index_offset": image.code(0x3ef345a, 1)[0],
        "decoder_length_offset": image.code(0x3ef3462, 1)[0],
        "error_line_offset": image.code(0x467124a, 1)[0],
        "error_object_size": image.code(0x467125d, 1)[0],
        "number_eof_code": image.code(NUMBER + 0x12d, 1)[0],
        "panic_slot_target": image.relative[SLOT_PANIC],
    }
    for name, slot in (("slot_unsigned", SLOT_UNSIGNED), ("slot_signed", SLOT_SIGNED), ("slot_long", SLOT_LONG)):
        consts[name + "_target"] = image.relative[slot]
    return consts


# ---------------------------------------------------------------- environment shared by model and machine stubs
class Env:
    """Deterministic callee results; both the model and the stubs call it, so the traces are directly comparable.

    Error objects are 0x28-byte records handed out from an arena: word 0 holds the error code, word 3 the line
    (zero means "no position yet").  The real error-constructor code reads these words.
    """

    def __init__(self, case):
        _exact_dict(case, "case")
        self.case = case
        self.trace = []
        self.objs = {}
        self.n = 0
        self.size = len(case["data"])

    def new(self, code, line):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(line, "line", 1 << 512, -(1 << 512))
        ptr = ARENA_AT + 0x40 * self.n
        self.n += 1
        self.objs[ptr] = (code & M64, line)
        return ptr

    def pos(self, ptr, length, limit):
        _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
        _exact_int(length, "length", 1 << 512, -(1 << 512))
        _exact_int(limit, "limit", 1 << 512, -(1 << 512))
        self.trace.append(("pos", ptr, length, limit))
        return 0x5000_0000_0000 | limit

    def make(self, code, pos):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(pos, "pos", 1 << 512, -(1 << 512))
        self.trace.append(("make", code, pos))
        return self.new(code, (pos & 0xffff) + 1)

    def free(self, ptr, size, align):
        _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(align, "align", 1 << 512, -(1 << 512))
        self.trace.append(("free", ptr, size, align))

    def err(self, kind, code, idx):
        """Model of 0x3ef1a90 ("at": clamps idx + 1 to the length) and 0x3ef3450 ("peek": uses idx as is)."""
        _exact_str(kind, "kind")
        _exact_image_data(code, "code")
        _exact_int(idx, "idx", 1 << 512, -(1 << 512))
        limit = min(idx + 1, self.size) if kind == "at" else idx
        return self.make(code, self.pos(DATA_AT, self.size, limit))

    def fix(self, err, idx):
        """Model of 0x4671240: an error without a line gets one through 0x3ef3450, then the old object is freed."""
        if type(err) is bool or type(err) is float or (isinstance(err, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(err) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("err must be exact")
        _exact_int(idx, "idx", 1 << 512, -(1 << 512))
        if err not in self.objs:  # only reachable by a deliberately wrong model
            return err ^ 1
        code, line = self.objs[err]
        if line:
            return err
        new = self.err("peek", code, idx)
        self.free(err, 0x28, 0)
        return new

    def number(self, positive, sig, idx):
        _exact_int(positive, "positive", 1 << 512, -(1 << 512))
        _exact_int(sig, "sig", 1 << 512, -(1 << 512))
        _exact_int(idx, "idx", 1 << 512, -(1 << 512))
        self.trace.append(("number", positive, sig, idx))
        return self.case["pn"]

    def long(self, positive, sig, idx):
        _exact_int(positive, "positive", 1 << 512, -(1 << 512))
        _exact_int(sig, "sig", 1 << 512, -(1 << 512))
        _exact_int(idx, "idx", 1 << 512, -(1 << 512))
        self.trace.append(("long", positive, sig, idx))
        return self.case["long"]

    def peek(self, vtable, idx):
        _exact_int(vtable, "vtable", 1 << 512, -(1 << 512))
        _exact_int(idx, "idx", 1 << 512, -(1 << 512))
        self.trace.append(("peek", vtable, idx))
        return self.new(vtable, 0)

    def unexpected(self, slot, tag, payload, vtable):
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        _exact_int(tag, "tag", 1 << 512, -(1 << 512))
        if type(payload) is bool or type(payload) is float or (isinstance(payload, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(payload) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("payload must be exact")
        _exact_int(vtable, "vtable", 1 << 512, -(1 << 512))
        self.trace.append(("unexpected", slot, tag, payload, vtable))
        return self.new(slot << 8 | tag ^ payload << 16, 0)


# ---------------------------------------------------------------- the reconstruction
def model_number(env, data, idx, positive, k, mut=frozenset()):
    """0x3ef2440: returns (tag, value, idx)."""
    _exact_obj(env, "env")
    _exact_image_data(data, "data")
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    _exact_int(positive, "positive", 1 << 512, -(1 << 512))
    _exact_dict(k, "k")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    n = len(data)
    if idx >= n:
        code = k["number_eof_code"] + (1 if "eof_code" in mut else 0)
        return 3, env.err("peek", code, idx + (1 if "b_eof_idx_plus" in mut else 0)), idx
    first = data[idx]
    idx += 1
    digit = (lambda b: 0x30 <= b <= 0x39) if "digit_wide" not in mut else (lambda b: 0x30 <= b <= 0x3a)
    first_zero = 0x31 if "zero_is_31" in mut else 0x30
    if first == first_zero:
        if idx < n and digit(data[idx]):
            code = k["leading_zero_code"] - (1 if "leading_zero_code" in mut else 0)
            if "zero_digit_ok" in mut:
                return env.number(positive, 0, idx) + (idx,)
            return 3, env.err("at", code, idx), idx
        sig = 1 if "zero_sig" in mut else 0
        tag, val = env.number(positive ^ (1 if "positive_inverted" in mut else 0), sig, idx)
        return tag, val, idx
    if not 0x31 <= first <= 0x39:
        kind = "at" if "b_bad_at" in mut else "peek"
        return 3, env.err(kind, k["bad_digit_code"], idx), idx
    sig = 0 if "first_digit_lost" in mut else first - 0x30
    limit = k["accumulator_limit_before_last_digit"] + (1 if "limit_plus" in mut else 0)
    while True:
        if idx >= n or not digit(data[idx]):
            break
        d = data[idx] - 0x30
        low = sig < limit if "limit_strict" in mut else sig <= limit
        last = d <= k["last_digit_max_at_equal"] + (1 if "last_plus" in mut else 0) - (2 if "last_minus" in mut else 0)
        if low or (sig == limit + 1 and last):
            idx += 1 + (1 if "idx_skew" in mut else 0)
            sig = sig * 10 + d
            if sig > M64:
                if not mut:
                    raise ToolError("unreachable accumulator carry reached")
                sig &= M64
            continue
        flag, val = env.long(positive, sig, idx)
        if (flag == 0) != ("long_inverted" in mut):
            return (1 if "float_tag1" in mut else 0), val, idx
        return 3, val, idx
    tag, val = env.number(positive, sig + (1 if "sig_plus" in mut else 0), idx)
    return tag, val, idx


def model_reader(env, data, idx, k, mut=frozenset()):
    """0x3ef2dc0: returns (rax, rdx, idx)."""
    _exact_obj(env, "env")
    _exact_image_data(data, "data")
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    _exact_dict(k, "k")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    n = len(data)
    mask = k["whitespace_mask"] | (1 << 0x0b if "mask_vt" in mut else 0)
    if "mask_no_tab" in mut:
        mask &= ~(1 << 9)
    pos = idx
    while True:
        if pos >= n:
            code = k["eof_code"] + (1 if "reader_eof_code" in mut else 0)
            return 1, env.err("at", code, idx), idx
        b = data[pos]
        if b <= 0x2d and mask >> b & 1:
            pos += 1
            idx = pos
            continue
        break
    if b == 0x2d and "minus_other" not in mut:
        if "minus_kept" not in mut:
            idx = pos + 1
        tag, val, idx = model_number(env, data, idx, 0, k, mut)
        positive_path = False
    elif 0x30 <= b <= 0x39 or ("digit_wide_reader" in mut and b == 0x3a):
        tag, val, idx = model_number(env, data, idx, 1 if "positive_zero" not in mut else 0, k, mut)
        positive_path = True
    else:
        err = env.peek(k["vtable_peek"] + (8 if "vtable_peek" in mut else 0), idx)
        if "skip_fix" in mut:
            return 1, err, idx
        return 1, env.fix(err, idx), idx
    if tag == 3:
        if "fix_on_error" in mut:
            return 1, env.fix(val, idx), idx
        return 1, val, idx
    unsigned_ok = tag == 1 if "tag_swap" not in mut else tag == 2
    if tag == 2 and "neg_never_err" in mut:
        return 0, val, idx
    if unsigned_ok or (tag == 2 and not val >> 63 and "neg_always_err" not in mut):
        return 0, val, idx
    if tag == 2:
        slot = SLOT_SIGNED if "float_slot_signed" not in mut else SLOT_UNSIGNED
        err = env.unexpected(slot, 2, val, k["vtable_signed"])
    else:
        slot = SLOT_UNSIGNED if "float_slot_signed" not in mut else SLOT_SIGNED
        err = env.unexpected(slot, 3, val, k["vtable_float"])
    del positive_path
    if "no_fix_after_unexpected" in mut:
        return 1, err, idx
    return 1, env.fix(err, idx), idx


# ---------------------------------------------------------------- machine harness
def clobber(mm, ret):
    _exact_obj(mm, "mm")
    _exact_int(ret, "ret", 1 << 512, -(1 << 512))
    for r in (1, 2, 6, 7, 8, 9, 10, 11):
        mm.regs[r] = JUNK
    mm.regs[0] = ret
    mm.xmm = [JUNK | JUNK << 64] * 16


def install(m, env, k):
    _exact_obj(m, "m")
    _exact_obj(env, "env")
    _exact_dict(k, "k")
    img = m.image
    de_idx = lambda mm: mm.load(DE_AT + 0x28, 8)  # noqa: E731

    def sync(mm, ptr):
        code, line = env.objs[ptr]
        mm.store(ptr, 8, code)
        mm.store(ptr + 0x18, 8, line)
        return ptr

    def position(mm):
        clobber(mm, env.pos(mm.regs[7], mm.regs[6], mm.regs[2]))

    def make(mm):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(pos, "pos", 1 << 512, -(1 << 512))
        clobber(mm, sync(mm, env.make(mm.load(mm.regs[7], 8), mm.regs[6])))

    def free(mm):
        _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(align, "align", 1 << 512, -(1 << 512))
        env.free(mm.regs[7], mm.regs[6], mm.regs[2] & 0xffffffff)
        clobber(mm, 0)

    def number(mm):
        _exact_int(positive, "positive", 1 << 512, -(1 << 512))
        _exact_int(sig, "sig", 1 << 512, -(1 << 512))
        _exact_int(idx, "idx", 1 << 512, -(1 << 512))
        out = mm.regs[7]
        if mm.regs[6] != DE_AT:
            fail("number tail called without the decoder")
        tag, val = env.number(mm.regs[2] & 0xffffffff, mm.regs[1], de_idx(mm))
        mm.store(out, 8, tag)
        mm.store(out + 8, 8, val)
        clobber(mm, out)

    def long_slot(mm):
        out = mm.regs[7]
        flag, val = env.long(mm.regs[2] & 0xffffffff, mm.regs[1], de_idx(mm))
        mm.store(out, 1, flag)
        mm.store(out + 8, 8, val)
        clobber(mm, out)

    def mismatch(mm):
        clobber(mm, sync(mm, env.peek(mm.regs[2], de_idx(mm))))

    def unexpected(slot):
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        _exact_int(tag, "tag", 1 << 512, -(1 << 512))
        if type(payload) is bool or type(payload) is float or (isinstance(payload, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(payload) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("payload must be exact")
        _exact_int(vtable, "vtable", 1 << 512, -(1 << 512))
        def f(mm):
            at = mm.regs[7]
            clobber(mm, sync(mm, env.unexpected(slot, mm.load(at, 1), mm.load(at + 8, 8), mm.regs[2])))
        return f

    m.stubs[NUMBER_TAIL] = number
    m.stubs[MISMATCH] = mismatch
    m.stubs[POSITION] = position
    m.stubs[img.relative[SLOT_MAKE]] = make
    m.stubs[img.relative[SLOT_FREE]] = free
    for slot, fn in ((SLOT_UNSIGNED, unexpected(SLOT_UNSIGNED)), (SLOT_SIGNED, unexpected(SLOT_SIGNED)),
                     (SLOT_LONG, long_slot)):
        m.stubs[img.relative[slot]] = fn
    m.stubs[img.relative[SLOT_PANIC]] = "panic"


def setup(m, case):
    _exact_obj(m, "m")
    _exact_dict(case, "case")
    m.reset()
    env = Env(case)
    install(m, env, constants_cache[0])
    data = case["data"]
    de = bytearray(0x60)
    struct.pack_into("<QQQ", de, 0x18, DATA_AT, len(data), case["idx"])
    m.add_region(DE_AT, 0x60, bytes(de))
    m.add_region(ARENA_AT, 0x40 * 64)
    m.add_region(DATA_AT, len(data) + 16, data + bytes([GUARD]) * 16)
    for r, v in zip(SAVED_REGS, SAVED):
        m.regs[r] = v
    return env


constants_cache = [None]


def finish(m, extra):
    _exact_obj(m, "m")
    _exact_dict(extra, "extra")
    de_idx = m.load(DE_AT + 0x28, 8)
    ok = [m.regs[r] for r in SAVED_REGS] == list(SAVED) and m.regs[4] == mat.STACK_TOP - 0x100
    return dict(extra, idx=de_idx, regs_ok=ok)


def run_reader(m, case):
    _exact_obj(m, "m")
    _exact_dict(case, "case")
    env = setup(m, case)
    m.regs[7] = DE_AT
    m.run(READER, limit=20000)
    return finish(m, {"rax": m.regs[0], "rdx": m.regs[2], "trace": env.trace})


def run_number(m, case):
    _exact_obj(m, "m")
    _exact_dict(case, "case")
    env = setup(m, case)
    m.add_region(OUT_AT, 0x40, bytes([0xcc]) * 0x40)
    m.regs[7], m.regs[6], m.regs[2] = OUT_AT, DE_AT, case["positive"] | JUNK << 8 & M64
    m.run(NUMBER, limit=20000)
    return finish(m, {"rax": m.regs[0], "tag": m.load(OUT_AT, 8), "val": m.load(OUT_AT + 8, 8), "trace": env.trace})


def expect(case, mut=frozenset()):
    _exact_dict(case, "case")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    k = constants_cache[0]
    env = Env(case)
    if case["entry"] == "reader":
        rax, rdx, idx = model_reader(env, case["data"], case["idx"], k, mut)
        return {"rax": rax, "rdx": rdx, "trace": env.trace, "idx": idx, "regs_ok": True}
    tag, val, idx = model_number(env, case["data"], case["idx"], case["positive"], k, mut)
    return {"rax": OUT_AT, "tag": tag, "val": val, "trace": env.trace, "idx": idx, "regs_ok": True}


def run_case(m, case):
    _exact_obj(m, "m")
    _exact_dict(case, "case")
    return run_reader(m, case) if case["entry"] == "reader" else run_number(m, case)


# ---------------------------------------------------------------- cases
class Rng:
    def __init__(self, seed):
        _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        self.s = seed or 1

    def next(self):
        s = self.s
        s ^= s >> 12
        s ^= s << 25 & M64
        s ^= s >> 27
        self.s = s
        return s * 0x2545F4914F6CDD1D & M64

    def below(self, n):
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return self.next() % n

    def pick(self, seq):
        if type(seq) is bool or type(seq) is float or (isinstance(seq, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(seq) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("seq must be exact")
        return seq[self.below(len(seq))]


def digits(rng, lo, hi):
    _exact_obj(rng, "rng")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    return bytes(0x30 + rng.below(10) for _ in range(lo + rng.below(hi - lo + 1)))


def token(rng, mode):
    _exact_obj(rng, "rng")
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    ws = bytes(rng.pick(WS) for _ in range(rng.below(4)))
    if mode == 0:
        return ws + digits(rng, 1, 22) + bytes(rng.below(256) for _ in range(rng.below(3)))
    if mode == 1:
        return ws + b"-" + digits(rng, 1, 21) + bytes(rng.below(256) for _ in range(rng.below(2)))
    if mode == 2:
        edge = (0x2f, 0x3a, 0x2c, 0x2e, 0x2b, 0x0b, 0x0c, 0x08, 0x21, 0x40, 0x80, 0xff)
        return ws + bytes([rng.pick(edge) if rng.below(2) else rng.below(256)]) + digits(rng, 0, 4)
    if mode == 3:
        return ws
    if mode == 4:
        return ws + rng.pick(NEAR) + rng.pick((b"", b"0", b".5", b"e3", b" ", b"9"))
    if mode == 5:
        return ws + rng.pick((b"0", b"00", b"01", b"0.5", b"0e1", b"-0", b"-00", b"-01", b"0 ", b"09")) \
            + digits(rng, 0, 2)
    if mode == 6:
        return bytes(rng.below(256) for _ in range(rng.below(13)))
    if mode == 7:
        return ws + rng.pick((b"-", b"-x", b"- 1", b"--1", b"-+1", b"+1", b".5", b"e5", b"\x0b1", b"\x0c1", b"1"))
    return ws + digits(rng, 1, 3) + rng.pick((b"", b".", b"e", b"E+", b",", b"}", b"\xff", b":", b"/", b"\x00"))


def make_case(idx):
    _exact_int(idx, "idx", 1 << 512, -(1 << 512))
    rng = Rng(0x9e3779b97f4a7c15 ^ idx * 0x100000001b3 ^ 0x19)
    entry = "reader" if idx % 2 == 0 else "number"
    mode = (idx // 2) % 9
    body = token(rng, mode)
    prefix = bytes(rng.below(256) for _ in range(rng.below(3)))
    data = prefix + body
    start = len(prefix) if rng.below(8) else rng.below(len(data) + 1)
    if entry == "number" and start == len(prefix) and rng.below(8):
        while start < len(data) and data[start] in WS + (0x2d,):
            start += 1
    pn = (rng.below(4), rng.next() if rng.below(3) else rng.below(100))
    return {"id": idx, "entry": entry, "mode": mode, "data": data, "idx": start, "positive": rng.below(2),
            "pn": pn, "long": (rng.below(2), rng.next())}


def all_cases(count=CASES):
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    for i in range(count):
        yield make_case(i)


def compare(want, got):
    if type(want) is bool or type(want) is float or (isinstance(want, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(want) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("want must be exact")
    if type(got) is bool or type(got) is float or (isinstance(got, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(got) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("got must be exact")
    return want == got


# ---------------------------------------------------------------- negative controls
MODEL_MUTANTS = (
    "mask_vt", "mask_no_tab", "eof_code", "reader_eof_code", "leading_zero_code", "limit_plus", "limit_strict",
    "last_plus", "last_minus", "minus_kept", "minus_other", "neg_always_err", "neg_never_err", "float_slot_signed",
    "skip_fix", "fix_on_error", "b_eof_idx_plus", "b_bad_at", "zero_digit_ok", "zero_sig", "positive_inverted",
    "first_digit_lost", "idx_skew", "long_inverted", "sig_plus", "vtable_peek", "tag_swap", "float_tag1",
    "no_fix_after_unexpected", "digit_wide", "zero_is_31", "positive_zero")
BYTE_MUTANTS = (
    (0x3ef24b4, 0x98, 0x99), (0x3ef2522, 0x05, 0x04), (0x3ef246b, 0x30, 0x31), (0x3ef247d, 0xd0, 0xd1),
    (0x3ef2df8, 0x2d, 0x2c), (0x3ef2de2, 0x26, 0x2e), (0x3ef2e1a, 0x05, 0x06), (0x3ef2e63, 0x03, 0x02),
    (0x3ef2ea4, 0x01, 0x00), (0x3ef2eaf, 0x78, 0x79), (0x3ef2e7d, 0x0a, 0x09), (0x3ef2e89, 0x01, 0x00),
    (0x3ef2518, 0x76, 0x72), (0x3ef24ab, 0x09, 0x08), (0x3ef2503, 0x74, 0x75), (0x3ef248b, 0x0d, 0x0c),
    (0x3ef2538, 0x74, 0x75), (0x3ef256d, 0x05, 0x06),
    (0x467124b, 0x00, 0x01), (0x467124c, 0x75, 0x74), (0x467125d, 0x28, 0x29), (0x3ef1a9f, 0x74, 0x75),
    (0x3ef1aa3, 0xc2, 0xca), (0x3ef1ab1, 0x43, 0x42), (0x3ef345a, 0x28, 0x20), (0x3ef3462, 0x20, 0x18))


def first_mismatch(m, cases, mut=frozenset()):
    _exact_obj(m, "m")
    if type(cases) is bool or type(cases) is float or (isinstance(cases, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cases) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cases must be exact")
    if type(mut) is not frozenset:
        raise ValueError("mut must be an exact frozenset")
    for _n in mut:
        _exact_str(_n, "mut entry")
    for case in cases:
        try:
            got = run_case(m, case)
        except (ToolError, mat.Boundary) as exc:
            return case["id"], "error: " + str(exc)[:40]
        if got != expect(case, mut):
            return case["id"], "mismatch"
    return None, "clean"


def controls(image, cases):
    _exact_obj(image, "image")
    if type(cases) is bool or type(cases) is float or (isinstance(cases, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cases) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cases must be exact")
    rows = []
    base = mat.Machine(image)
    for name in MODEL_MUTANTS:
        at, how = first_mismatch(base, cases, frozenset([name]))
        rows.append(("model-mutant", name, int(at is not None), at if at is not None else "-"))
    for va, old, new in BYTE_MUTANTS:
        if old == new:
            continue
        have = image.code(va, 1)[0]
        if have != old:
            raise ToolError(f"byte mutant at {va:#x} expects {old:#x}, file has {have:#x}")
        mm = mat.Machine(image, code_override={va: new})
        at, how = first_mismatch(mm, cases)
        rows.append(("byte-mutant", f"{va:#x}:{old:#04x}->{new:#04x}", int(at is not None), at if at is not None else "-"))
    bad = bytearray(image.data)
    bad[len(bad) // 2] ^= 1
    try:
        mat.Image(bytes(bad))
        found = 0
    except ToolError:
        found = 1
    rows.append(("input", "corrupted binary byte rejected by digest", found, "-"))
    try:
        image.code(image.text["address"] + image.text["size"], 4)
        found = 0
    except ToolError:
        found = 1
    rows.append(("input", "address past .text rejected", found, "-"))
    try:
        mm = mat.Machine(image)
        mm.add_region(DE_AT, 0x60, bytes(0x60))
        mm.regs[7] = DE_AT
        mm.run(0x3ef3000, limit=50)
        found = 0
    except (ToolError, mat.Boundary, KeyError, IndexError, struct.error):
        found = 1
    rows.append(("input", "start inside another function without its frame fails", found, "-"))
    return rows


# ---------------------------------------------------------------- generation
def generate(out):
    _exact_path_or_text(out, "out")
    _exact_tables()
    image = mat.Image(BINARY.read_bytes())
    k = constants(image)
    constants_cache[0] = k
    out.mkdir(parents=True, exist_ok=True)
    m = mat.Machine(image)
    digest = hashlib.sha256()
    bad = 0
    rows = ["case\tentry\tmode\tstart\tpositive\tinput_hex\tresult\tcalls\tfinal_idx\tmatch"]
    classes = {}
    cases = []
    for case in all_cases():
        got = run_case(m, case)
        want = expect(case)
        ok = compare(want, got)
        bad += not ok
        if case["entry"] == "reader":
            res = "ok" if want["rax"] == 0 else "err"
        else:
            res = f"tag{want['tag']}"
        key = f"{case['entry']}/{res}"
        classes[key] = classes.get(key, 0) + 1
        digest.update(repr((case["id"], got)).encode())
        if case["id"] < SAMPLE:
            rows.append(f"{case['id']}\t{case['entry']}\t{case['mode']}\t{case['idx']}\t{case['positive']}\t"
                        f"{case['data'].hex()}\t{res}\t{','.join(c[0] for c in got['trace'])}\t{got['idx']}\t"
                        f"{'yes' if ok else 'NO'}")
        if case["id"] < 2400:
            cases.append(case)
    (out / "cases.tsv").write_text("\n".join(rows) + "\n")
    (out / "outcome-classes.tsv").write_text(
        "class\tcases\n" + "".join(f"{key}\t{classes[key]}\n" for key in sorted(classes)))
    (out / "constants.json").write_text(json.dumps(k, indent=2, sort_keys=True) + "\n")
    ctl = controls(image, cases)
    (out / "negative-controls.tsv").write_text(
        "kind\tcontrol\tdetected\tfirst_case\n" + "".join("\t".join(str(x) for x in r) + "\n" for r in ctl))
    total = sum(classes.values())
    summary = {"binary_sha256": SHA256, "cases": total, "mismatches": bad, "outcome_digest": digest.hexdigest(),
               "negative_controls": len(ctl), "negative_detected": sum(r[2] for r in ctl)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "measure.json").write_text(json.dumps(
        {"cases": total, "negative_controls": len(ctl), "negative_detected": sum(r[2] for r in ctl)},
        indent=2, sort_keys=True) + "\n")
    return summary


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--out", required=True, type=pathlib.Path)
    args = ap.parse_args(argv)
    try:
        summary = generate(args.out)
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 1 if summary["mismatches"] or summary["negative_detected"] != summary["negative_controls"] else 0


if __name__ == "__main__":
    sys.exit(main())
