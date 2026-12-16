#!/usr/bin/env python3
"""Bind what the node #115 bucket_guard constants do (RE-008, after the bucket_guard names).

The bucket_guard getters (0x26d4660, 0x3704070, 0x4770930, 0x51eaff0) take
a closure with a name and two f64 pointers, a and b. This tool binds:

1. the getter vacant path: *a goes to the observer constructor in xmm0;
   after it returns, the getter writes 1 at +0x0 and *b at +0x8, copies
   0x238 bytes, writes 10 at +0x238 and copies +0x240..+0x25f, so the
   stored value differs from the constructed one in exactly +0x0, +0x8 and
   +0x238 (the constructor wrote 0, nothing and 1000);
2. the constructor: it multiplies its xmm0 input by the selector 0x15474d0
   (configuration byte +0x48 indexes the table 0x4671d0, mapped in
   RE-015-scheduled-observer-115) and stores the result at +0x218;
3. the record entry 0x1547530 (rbx = observer): no operand with base rbx
   (or r11) and displacement 0x8 or 0x218, in any encoding, over its whole
   FDE; one with 0x238, a compare against the count +0x58 that gates a call
   to 0x1570f30 (time + 600.0 s) whose 12-byte result is overwritten before
   the window record reaches the writer 0x14c3370;
4. the 50 bucket_guard record calls: each passes the getter's return in rdi
   and count 1 in esi.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; FDE ends are exclusive.
"""
import argparse
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-bucket-guard-constants-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

RECORD = (0x1547530, 0x1548ba3)
CTOR = (0x1548bb0, 0x1548f3d)
SELECT = 0x15474d0
ROLL = (0x1570f30, 0x157104e)
WRITER = 0x14c3370
TABLE = 0x4671d0
SLOTS = {0x64e1008: SELECT, 0x64e1010: RECORD[0], 0x64e1018: ROLL[0], 0x64e1020: CTOR[0]}
MEMCPY_GOT = 0x64df508
SECONDS = 0x459568  # binary64 600.0

# getter: FDE, closure loads, a spill/reload offset, a reload, lea rdi, constructor call,
# X (constructed value at [rsp+X]), D (stored value at [rsp+D]), b register
GETTERS = (
    (0x26d4660, (0x26d4660, 0x26d47fb), 0x26d46ae, 0x00, 0x26d46f8, 0x26d46f1, 0x26d4700, 0x58, 0x2b8, 'r14'),
    (0x3704070, (0x3704070, 0x370420b), 0x37040be, 0x00, 0x3704108, 0x3704101, 0x3704110, 0x58, 0x2b8, 'r14'),
    (0x4770930, (0x4770930, 0x4770c21), 0x4770982, 0x58, 0x47709cd, 0x47709c6, 0x47709d6, 0x60, 0x2c8, 'r15'),
    (0x51eaff0, (0x51eaff0, 0x51eb18b), 0x51eb03e, 0x00, 0x51eb088, 0x51eb081, 0x51eb090, 0x58, 0x2b8, 'r14'),
)
GETTER_CALLS = {0x26d4660: 11, 0x3704070: 8, 0x4770930: 1, 0x51eaff0: 30}

CTOR_PINS = (
    (0x1548bc7, 'f20f11442410'),              # movsd [rsp+0x10], xmm0 (input a)
    (0x1548cb6, 'ff154c83f904'),              # call [0x64e1008] -> selector 0x15474d0
    (0x1548cbc, 'f20f10542410'),              # movsd xmm2, [rsp+0x10]
    (0x1548cc2, 'f20f59d0'),                  # mulsd xmm2, xmm0
    (0x1548d25, 'f20f11542410'),              # movsd [rsp+0x10], xmm2
    (0x1548dcc, 'f20f10442410'),              # movsd xmm0, [rsp+0x10]
    (0x1548dd2, 'f2410f118618020000'),        # movsd [r14+0x218], xmm0
    (0x1548e12, '49c70600000000'),            # mov qword [r14], 0
    (0x1548e30, '49c78638020000e8030000'),    # mov qword [r14+0x238], 1000
)
SELECT_PINS = (
    (0x15474d5, '488b1d3c94f904'),            # mov rbx, [0x64e0918]
    (0x15474e3, '0fb64348'),                  # movzx eax, byte [rbx+0x48]
    (0x15474e7, '488d0de2fcf1fe'),            # lea rcx, [0x4671d0]
    (0x15474ee, 'f20f1004c1'),                # movsd xmm0, [rcx+rax*8]
)
RECORD_PINS = (
    (0x154754d, '4889fb'),                    # mov rbx, rdi
    (0x1547f47, '4c8b6358'),                  # mov r12, [rbx+0x58]
    (0x1547f4b, '4983fc0a'),                  # cmp r12, 10
    (0x1547f4f, '0f8202070000'),              # jb 0x1548657 (no window record)
    (0x15486ee, '4c3ba338020000'),            # cmp r12, [rbx+0x238]
    (0x15486f5, '761b'),                      # jbe 0x1548712
    (0x15486f7, '488dbc24d8000000'),          # lea rdi, [rsp+0xd8]
    (0x15486ff, '488d742460'),                # lea rsi, [rsp+0x60]
    (0x1548704, 'f20f10055c0ef1fe'),          # movsd xmm0, [0x459568]
    (0x154870c, 'ff150689f904'),              # call [0x64e1018] -> 0x1570f30
    (0x1548764, '48898424d8000000'),          # mov [rsp+0xd8], rax
    (0x1548771, 'f20f118424e0000000'),        # movsd [rsp+0xe0], xmm0
    (0x15489bb, 'e8b0a9f7ff'),                # call 0x14c3370 (writer)
)
ROLL_PINS = (
    (0x1570f37, '4889fb'),                    # mov rbx, rdi
    (0x157103a, '894308'),                    # mov [rbx+0x8], eax
    (0x1571040, '488903'),                    # mov [rbx], rax
)
DEAD = (0x1548712, 0x1548764)  # no [rsp+0xd8..0xe3] operand between the call's return and the overwrite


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
    _exact_tuple(CTOR, "ctor")
    _exact_pinned(CTOR, "ctor")
    _exact_tuple(CTOR_PINS, "ctor pins")
    _exact_pinned(CTOR_PINS, "ctor pins")
    _exact_tuple(DEAD, "dead")
    _exact_pinned(DEAD, "dead")
    _exact_tuple(GETTERS, "getters")
    _exact_pinned(GETTERS, "getters")
    _exact_dict(GETTER_CALLS, "getter calls")
    _exact_pinned(GETTER_CALLS, "getter calls")
    _exact_int(MEMCPY_GOT, "memcpy got", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_tuple(RECORD, "record")
    _exact_pinned(RECORD, "record")
    _exact_tuple(RECORD_PINS, "record pins")
    _exact_pinned(RECORD_PINS, "record pins")
    _exact_str(RELATIVE, "relative")
    _exact_tuple(ROLL, "roll")
    _exact_pinned(ROLL, "roll")
    _exact_tuple(ROLL_PINS, "roll pins")
    _exact_pinned(ROLL_PINS, "roll pins")
    _exact_path(ROOT, "root")
    _exact_int(SECONDS, "seconds", 1 << 512, -(1 << 512))
    _exact_int(SELECT, "select", 1 << 512, -(1 << 512))
    _exact_tuple(SELECT_PINS, "select pins")
    _exact_pinned(SELECT_PINS, "select pins")
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_int(TABLE, "table", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(WRITER, "writer", 1 << 512, -(1 << 512))

def read_va(data, va, size):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return off, data[off:off + size]


def pinned(data, pin):
    _exact_image_data(data, "data")
    if type(pin) not in (list, tuple):
        raise ValueError("pin must be an exact list or tuple")
    va, text = pin
    raw = bytes.fromhex(text)
    if read_va(data, va, len(raw))[1] != raw:
        raise ValueError(f'instruction at {va:#x} changed')
    return raw


def rip(data, pin, imm=0):
    """Target of a rip-relative operand whose disp32 sits imm bytes before the instruction end."""
    _exact_image_data(data, "data")
    if type(pin) not in (list, tuple):
        raise ValueError("pin must be an exact list or tuple")
    _exact_int(imm, "imm", 1 << 512, -(1 << 512))
    raw = pinned(data, pin)
    return pin[0] + len(raw) + struct.unpack_from('<i', raw, len(raw) - 4 - imm)[0]


def relocations(data):
    _exact_image_data(data, "data")
    rel = {}
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        for va, info, addend in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if info & 0xffffffff == 8:
                rel[va] = addend
    return rel


def frame(fdes, va):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    rows = [(f['start'], f['end']) for f in fdes if f['start'] <= va < f['end']]
    if len(rows) != 1:
        raise ValueError(f'expected one FDE at {va:#x}')
    return rows[0]


def direct_calls(data, targets):
    _exact_image_data(data, "data")
    if type(targets) not in (list, tuple):
        raise ValueError("targets must be an exact list or tuple")
    sec = next(s for s in sections(data) if s['name'] == '.text')
    base, raw = sec['address'], data[sec['offset']:sec['offset'] + sec['size']]
    out, start = {t: [] for t in targets}, 0
    while True:
        i = raw.find(b'\xe8', start)
        if i < 0 or i + 5 > len(raw):
            return out
        start = i + 1
        target = base + i + 5 + struct.unpack_from('<i', raw, i + 1)[0]
        if target in out:
            out[target].append(base + i)


def base_operands(raw, base, disp):
    """Every byte offset that could start a ModRM [base+disp] operand (base 3 = rbx/r11, 4 = rsp SIB).

    The scan runs over every offset, not over decoded instructions, so it
    over-reports and never misses: a real operand must contain these bytes.
    """
    _exact_image_data(raw, "raw")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(disp, "disp", 1 << 512, -(1 << 512))
    hits = []
    for i in range(len(raw) - 6):
        m = raw[i]
        if base == 3:
            if m & 0xC7 in (0x43, 0x83):
                mod, at = m >> 6, i + 1
            elif m & 0xC7 in (0x44, 0x84) and raw[i + 1] & 7 == 3:
                mod, at = m >> 6, i + 2
            else:
                continue
        else:
            if m & 0xC7 not in (0x44, 0x84) or raw[i + 1] != 0x24:
                continue
            mod, at = m >> 6, i + 2
        value = raw[at] if mod == 1 else struct.unpack_from('<I', raw, at)[0]
        if value in disp:
            hits.append(i)
    return hits


def le32(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return struct.pack('<I', value).hex()


def bind_getter(data, fdes, row):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    if type(row) not in (list, tuple):
        raise ValueError("row must be an exact list or tuple")
    getter, fde, loads, spill, reload, lea, ctor, x, d, breg = row
    if frame(fdes, getter) != fde:
        raise ValueError(f'FDE of {getter:#x} changed')
    sp = 'f20f110424' if spill == 0 else f'f20f114424{spill:02x}'
    rl = 'f20f100424' if spill == 0 else f'f20f104424{spill:02x}'
    bload = {'r14': '4c8b7610', 'r15': '4c8b7e10'}[breg]
    bread = {'r14': 'f2410f1006', 'r15': 'f2410f1007'}[breg]
    pins = (
        (loads, '488b4e08'), (loads + 4, bload), (loads + 8, 'f20f1001'), (loads + 12, sp),  # a = *[rsi+8]; b ptr
        (reload, rl), (lea, f'488d7c24{x:02x}'),
        (ctor + 0x06, bread),
        (ctor + 0x0b, f'48c74424{x:02x}01000000'),          # +0x0 = 1
        (ctor + 0x14, f'f20f114424{x + 8:02x}'),            # +0x8 = b
        (ctor + 0x1a, '488dbc24' + le32(d)), (ctor + 0x22, f'488d7424{x:02x}'),
        (ctor + 0x27, 'ba38020000'),                         # memcpy 0x238 bytes
        (ctor + 0x32, '0f108424' + le32(x + 0x240)), (ctor + 0x3a, '0f108c24' + le32(x + 0x250)),
        (ctor + 0x42, '0f118424' + le32(d + 0x240)), (ctor + 0x4a, '0f118c24' + le32(d + 0x250)),
        (ctor + 0x52, '48c78424' + le32(d + 0x238) + '0a000000'),  # +0x238 = 10
    )
    for pin in pins:
        pinned(data, pin)
    if rip(data, (ctor, 'ff15' + read_va(data, ctor + 2, 4)[1].hex())) != 0x64e1020:
        raise ValueError(f'constructor call at {ctor:#x} changed')
    if rip(data, (ctor + 0x2c, 'ff15' + read_va(data, ctor + 0x2e, 4)[1].hex())) != MEMCPY_GOT:
        raise ValueError(f'memcpy call at {ctor + 0x2c:#x} changed')
    return {'getter': hex(getter), 'constructed_at': f'rsp+{x:#x}', 'stored_at': f'rsp+{d:#x}',
            'a_to_constructor': hex(reload), 'b_register': breg,
            'writes': {'+0x0': 1, '+0x8': 'b', '+0x238': 10},
            'copied': ['+0x0..+0x237 after the +0x0 and +0x8 writes', '+0x240..+0x25f'],
            'pins': [hex(p[0]) for p in pins] + [hex(ctor), hex(ctor + 0x2c)]}


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    rel = relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'slot {slot:#x} no longer relocates to {target:#x}')
    for start, end in (RECORD, CTOR, ROLL):
        if frame(fdes, start) != (start, end):
            raise ValueError(f'FDE {start:#x} changed')
    for pin in CTOR_PINS + SELECT_PINS + RECORD_PINS + ROLL_PINS:
        pinned(data, pin)
    if rip(data, CTOR_PINS[1]) != 0x64e1008 or rip(data, RECORD_PINS[9]) != 0x64e1018:
        raise ValueError('slot call changed')
    if rip(data, SELECT_PINS[2]) != TABLE:
        raise ValueError('factor table changed')
    if rip(data, RECORD_PINS[8]) != SECONDS or struct.unpack('<d', read_va(data, SECONDS, 8)[1])[0] != 600.0:
        raise ValueError('rollover seconds changed')
    if 0x15489bb + 5 + struct.unpack_from('<i', pinned(data, RECORD_PINS[12]), 1)[0] != WRITER:
        raise ValueError('writer call changed')

    _, rec = read_va(data, RECORD[0], RECORD[1] - RECORD[0])
    scan = {f'{d:#x}': [hex(RECORD[0] + i) for i in base_operands(rec, 3, {d})] for d in (0x8, 0x218, 0x238)}
    if scan != {'0x8': [], '0x218': [], '0x238': ['0x15486f0']}:
        raise ValueError(f'record operand scan changed: {scan}')
    _, gap = read_va(data, DEAD[0], DEAD[1] - DEAD[0])
    if base_operands(gap, 4, set(range(0xd8, 0xe4))):
        raise ValueError('rollover result read before overwrite')
    getters = [bind_getter(data, fdes, row) for row in GETTERS]

    census = direct_calls(data, set(GETTER_CALLS))
    records = []
    for getter, calls in sorted(census.items()):
        if len(calls) != GETTER_CALLS[getter]:
            raise ValueError(f'getter {getter:#x} call census changed')
        for call in calls:
            _, window = read_va(data, call + 5, 0x30)
            at = next((i for i in range(len(window) - 6) if window[i:i + 2] == b'\xff\x15' and
                       call + 5 + i + 6 + struct.unpack_from('<i', window, i + 2)[0] == 0x64e1010), None)
            if at is None:
                raise ValueError(f'no record call after {call:#x}')
            before = window[:at]
            if b'\xbe\x01\x00\x00\x00' not in before or b'\x48\x89\xc7' not in before:
                raise ValueError(f'record call after {call:#x} lost rdi = getter result or esi = 1')
            records.append({'getter_call': hex(call), 'record_call': hex(call + 5 + at), 'count': 1})
    return {
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'slots': {hex(k): hex(v) for k, v in SLOTS.items()},
        'getters': getters,
        'constructor': {'fde': [hex(CTOR[0]), hex(CTOR[1])], 'a_times_factor_at': '+0x218',
                        'factor': {'selector': hex(SELECT), 'config_byte': '+0x48', 'table': hex(TABLE),
                                   'mapped_in': 'RE-015-scheduled-observer-115'},
                        'zero_at': '+0x0', 'limit_default': {'+0x238': 1000},
                        'pins': [hex(p[0]) for p in CTOR_PINS]},
        'record': {'fde': [hex(RECORD[0]), hex(RECORD[1])], 'observer_register': 'rbx',
                   'rbx_operand_modrm_bytes': scan,
                   'count_gate': {'count': '+0x58', 'minimum': 10, 'at': '0x1547f4b', 'skip_to': '0x1548657'},
                   'limit_compare': {'at': '0x15486ee', 'call_when_count_above': '+0x238',
                                     'callee': hex(ROLL[0]), 'seconds': 600.0, 'result': 'rsp+0xd8',
                                     'overwritten_at': ['0x1548764', '0x1548771'],
                                     'no_read_between': [hex(DEAD[0]), hex(DEAD[1])],
                                     'writer_call': '0x15489bb'},
                   'pins': [hex(p[0]) for p in RECORD_PINS]},
        'rollover_helper': {'fde': [hex(ROLL[0]), hex(ROLL[1])], 'stores': {'0x157103a': 'dword [rdi+0x8]', '0x1571040': 'qword [rdi]'},
                            'bytes_written': 12},
        'record_calls': {'total': len(records), 'by_getter': {hex(g): len(c) for g, c in sorted(census.items())},
                         'count_argument': sorted({r['count'] for r in records}), 'sites': records},
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(f"getters={len(result['getters'])} record_calls={result['record_calls']['total']} "
          f"scan={result['record']['rbx_operand_modrm_bytes']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
