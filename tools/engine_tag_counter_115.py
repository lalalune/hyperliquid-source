#!/usr/bin/env python3
"""Bind the node #115 engine value tag, the height assert and the 3.0 s gate (stage 82).

Continues #6064 (the 'abci_engine' singleton fill) and #6081 (the shared
height counter checked by the step wrappers when engine dword +0x0 is 2).
This tool binds:

1. The fill 0x38c6590 is reached only through slot 0x64e80e8 (three slot
   calls: 0x2d2760c, 0x5a08fbc, 0x5a6c104). It keeps the input tag: when the
   input dword +0x0 is 2 it copies a local whose first qword is 2 (0x38c65a1),
   otherwise it copies the input itself. Its output +0x0 is that copy, so the
   output tag is 2 exactly when the input tag is 2. It registers 'abci_engine'
   (11 bytes) with "true" (4) when the tag is 2, else "false" (5).
2. Every input that reaches the three fill calls has tag 2:
   - fast engine value: qword 2 at rsp+0xe20 (0x5a6c0e0), passed at 0x5a6c104;
   - slow (layout-A) input: qword 2 at rsp+0x1240 (0x5a6c3b6, #6081), passed
     to 0x5a08f80 at 0x5a6c5f8, which calls the fill at 0x5a08fbc with the
     same rsi;
   - catch-up shim input: qword 2 at rsp+0x200 (0x2b1e1d9), passed to the
     shim 0x2d275d0 at 0x2b1e1f8, which calls the fill at 0x2d2760c.
   So every engine value built here has tag 2 and runs the wrapper check.
3. The wrapper mismatch slot 0x64e1e68 is relocated to 0x167bbeb, a
   two-pointer trampoline that calls slot 0x64e1810 (relocated to 0x1680d35);
   0x1680d35 loads "assertion `left" templates (0x4338f7, 0x4317ce). The
   wrappers pass edi = 0, ecx = 0 and Location l1/src/abci/engine.rs:262:17,
   i.e. an equality assertion that panics (inference: assert_eq).
4. In the fast_height read body 0x4fc1660, when wait + hold > 3.0 s, it reads
   the byte at root cell 0x64f06c0 +0x48 (slot 0x64e0918) and, when that byte
   is in the set {14, 15, 19, 20, 21, 22, 32} (mask 0x10078c000), forces the
   lazy cell 0x64f01c0 (state 0x64f01d8) through slot 0x64df9f0 and returns
   (jmp 0x4fc18fd). No string is loaded on this path.

The captured binary is not executed. objdump and readelf are not started.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import (SHA256, direct_calls, fixed, frame, read_va,
                                 relative_relocations, rip_target, text)

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-engine-tag-counter-115'

FILL = 0x38c6590
FILL_SLOT = 0x64e80e8
FILL_CALLS = [0x2d2760c, 0x5a08fbc, 0x5a6c104]
SHIM = 0x2d275d0
A_BUILDER = 0x5a08f80
ASSERT_SLOT = 0x64e1e68
ASSERT_TRAMP = 0x167bbeb
ASSERT_INNER_SLOT = 0x64e1810
ASSERT_INNER = 0x1680d35
LOC_ENGINE = 0x64b7fb0
READ_BODY = 0x4fc1660
ROOT_SLOT = 0x64e0918
ROOT_CELL = 0x64f06c0
LAZY_STATE = 0x64f01d8
ONCE_SLOT = 0x64df9f0
THRESHOLD = 0x459608
MASK = 0x10078c000
STRINGS = {
    0x459fd8: b'true',
    0x7a145d: b'false',
    0x7a14dc: b'abci_engine',
    0x4338f7: b'\x10assertion `left',
}

FIXED = {
    # fill 0x38c6590: tag pass-through and the singleton value
    0x38c65a1: '48c744240802000000',        # mov qword [rsp+8], 2
    0x38c65aa: '833e02',                    # cmp dword [rsi], 2
    0x38c65ad: '751a',                      # jne (copy the input)
    0x38c65bc: 'ba20040000',                # mov edx, 0x420
    0x38c65f1: '4983fc02',                  # cmp r12, 2
    0x38c65f5: '410f94c6',                  # sete r14b
    0x38c65f9: '4983f605',                  # xor r14, 5   (len 4 or 5)
    0x38c6624: '480f44f0',                  # cmove rsi, rax ("true")
    0x38c6640: 'ba0b000000',                # mov edx, 11  ("abci_engine")
    0x38c6667: 'ba20040000',                # mov edx, 0x420
    0x38c666c: '4889df',                    # mov rdi, rbx (output +0x0)
    # tag-2 inputs at the three paths
    0x5a6c0e0: '48c78424200e000002000000',  # fast: mov [rsp+0xe20], 2
    0x5a6c0fc: '488db424200e0000',          # lea rsi, [rsp+0xe20]
    0x5a6c3b6: '48c784244012000002000000',  # slow: mov [rsp+0x1240], 2
    0x2b1e1d9: '48c7842400020000' '02000000',  # catch-up: mov [rsp+0x200], 2
    0x2b1e1ed: '4c8da42400020000',          # lea r12, [rsp+0x200]
    0x2b1e1f5: '4c89e6',                    # mov rsi, r12
    # wrapper assert arguments
    0x5a0563a: '31ff',                      # xor edi, edi
    0x5a0563c: '31c9',                      # xor ecx, ecx
    0x5a06e6f: '31ff',                      # xor edi, edi
    # 3.0 s gate in 0x4fc1660
    0x4fc18ca: '8b4350',                    # mov eax, [rbx+0x50]
    0x4fc18d5: '0fb64348',                  # movzx eax, byte [rbx+0x48]
    0x4fc18d9: '4883f820',                  # cmp rax, 0x20
    0x4fc18df: '48b900c0780001000000',      # movabs rcx, 0x10078c000
    0x4fc18e9: '480fa3c1',                  # bt rcx, rax
}
REFERENCES = (
    (0x38c6616, b'\x48\x8d\x05', 7, 0x459fd8),
    (0x38c661d, b'\x48\x8d\x35', 7, 0x7a145d),
    (0x38c6634, b'\x48\x8d\x35', 7, 0x7a14dc),
    (0x2d2760c, b'\xff\x15', 6, FILL_SLOT),
    (0x5a08fbc, b'\xff\x15', 6, FILL_SLOT),
    (0x5a6c104, b'\xff\x15', 6, FILL_SLOT),
    (0x2b1e1f8, b'\xe8', 5, SHIM),
    (0x5a6c5f8, b'\xe8', 5, A_BUILDER),
    (0x5a0563e, b'\xff\x15', 6, ASSERT_SLOT),
    (0x5a06e73, b'\xff\x15', 6, ASSERT_SLOT),
    (0x5a05623, b'\x4c\x8d\x0d', 7, LOC_ENGINE),
    (0x167bc1a, b'\xff\x15', 6, ASSERT_INNER_SLOT),
    (0x1680db6, b'\x48\x8d\x3d', 7, 0x4338f7),
    (0x4fc18b9, b'\x66\x0f\x2e\x05', 8, THRESHOLD),
    (0x4fc18c3, b'\x48\x8b\x1d', 7, ROOT_SLOT),
    (0x4fc18ef, b'\x8b\x05', 6, LAZY_STATE),
    (0x4fc1b45, b'\x48\x8d\x3d', 7, LAZY_STATE),
    (0x4fc1b64, b'\xff\x15', 6, ONCE_SLOT),
    (0x4fc1b6a, b'\xe9', 5, 0x4fc18fd),
)
RELOCATIONS = {
    FILL_SLOT: FILL,
    ASSERT_SLOT: ASSERT_TRAMP,
    ASSERT_INNER_SLOT: ASSERT_INNER,
    ROOT_SLOT: ROOT_CELL,
}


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
    _exact_int(ASSERT_INNER, "assert inner", 1 << 512, -(1 << 512))
    _exact_int(ASSERT_INNER_SLOT, "assert inner slot", 1 << 512, -(1 << 512))
    _exact_int(ASSERT_SLOT, "assert slot", 1 << 512, -(1 << 512))
    _exact_int(ASSERT_TRAMP, "assert tramp", 1 << 512, -(1 << 512))
    _exact_int(A_BUILDER, "a builder", 1 << 512, -(1 << 512))
    _exact_int(FILL, "fill", 1 << 512, -(1 << 512))
    _exact_list(FILL_CALLS, "fill calls")
    _exact_pinned(FILL_CALLS, "fill calls")
    _exact_int(FILL_SLOT, "fill slot", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(LAZY_STATE, "lazy state", 1 << 512, -(1 << 512))
    _exact_int(LOC_ENGINE, "loc engine", 1 << 512, -(1 << 512))
    _exact_int(MASK, "mask", 1 << 512, -(1 << 512))
    _exact_int(ONCE_SLOT, "once slot", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(READ_BODY, "read body", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_path(ROOT, "root")
    _exact_int(ROOT_CELL, "root cell", 1 << 512, -(1 << 512))
    _exact_int(ROOT_SLOT, "root slot", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(SHIM, "shim", 1 << 512, -(1 << 512))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(THRESHOLD, "threshold", 1 << 512, -(1 << 512))

def slot_calls(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    base, code = text(data)
    out = []
    for m in re.finditer(rb'\xff\x15', code):
        i = m.start()
        if i + 6 <= len(code) and base + i + 6 + struct.unpack_from('<i', code, i + 2)[0] == slot:
            out.append(base + i)
    return out


def location(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    ptr = relative_relocations(data).get(va)
    if ptr is None:
        raise ValueError(f'Location {va:#x} has no relocation')
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    return read_va(data, ptr, length).decode(), line, col


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCATIONS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    for va, expect in STRINGS.items():
        if read_va(data, va, len(expect)) != expect:
            raise ValueError(f'string at {va:#x} changed')
    threshold, = struct.unpack('<d', read_va(data, THRESHOLD, 8))
    if threshold != 3.0:
        raise ValueError('threshold changed')
    fill_calls = slot_calls(data, FILL_SLOT)
    if fill_calls != FILL_CALLS:
        raise ValueError('fill call census changed')
    if direct_calls(data, FILL):
        raise ValueError('fill gained a direct caller')
    if direct_calls(data, SHIM) != [0x2b1e1f8] or direct_calls(data, A_BUILDER) != [0x5a6c5f8]:
        raise ValueError('builder census changed')
    if [frame(fdes, v) for v in FILL_CALLS] != [SHIM, A_BUILDER, 0x5a6bfb0]:
        raise ValueError('fill caller frames changed')
    assert_calls = slot_calls(data, ASSERT_SLOT)
    loc = location(data, LOC_ENGINE)
    if loc != ('l1/src/abci/engine.rs', 262, 17):
        raise ValueError('engine Location changed')
    levels = [i for i in range(64) if (MASK >> i) & 1]
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'fill': {
            'fn': hex(FILL),
            'slot': hex(FILL_SLOT),
            'slot_calls': [hex(v) for v in fill_calls],
            'tag': 'input dword +0x0 == 2 -> output from a local whose first qword is 2; else output = copy of the input (0x420 bytes); output +0x0 tag == input tag',
            'singleton': "'abci_engine' (11) = 'true' (4) when tag 2, else 'false' (5)",
        },
        'tag_sources': {
            'fast': '0x5a6c0e0 qword 2 at rsp+0xe20 -> fill at 0x5a6c104',
            'slow_layout_A': '0x5a6c3b6 qword 2 at rsp+0x1240 -> 0x5a08f80 (0x5a6c5f8) -> fill at 0x5a08fbc',
            'catch_up': '0x2b1e1d9 qword 2 at rsp+0x200 -> shim 0x2d275d0 (0x2b1e1f8) -> fill at 0x2d2760c',
        },
        'mismatch': {
            'slot': hex(ASSERT_SLOT),
            'target': hex(ASSERT_TRAMP),
            'inner': '%s via slot %s; loads %s' % (hex(ASSERT_INNER), hex(ASSERT_INNER_SLOT), STRINGS[0x4338f7][1:].decode()),
            'slot_calls': [hex(v) for v in assert_calls],
            'args': 'edi = 0, ecx = 0, r9 = Location %s %s:%d:%d' % ((hex(LOC_ENGINE),) + loc),
        },
        'slow_lock_gate': {
            'fn': hex(READ_BODY),
            'threshold_s': threshold,
            'root_cell': '%s via slot %s, byte +0x48 (state dword +0x50)' % (hex(ROOT_CELL), hex(ROOT_SLOT)),
            'mask': hex(MASK),
            'levels': levels,
            'action': 'force lazy cell 0x64f01c0 (state %s) through slot %s, then return (no string loaded)' % (hex(LAZY_STATE), hex(ONCE_SLOT)),
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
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
    print('fill slot calls=%s' % result['fill']['slot_calls'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
