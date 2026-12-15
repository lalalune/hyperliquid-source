#!/usr/bin/env python3
"""Bind the node #115 simulate-panic stop checks and the writers of their fields (86th stage).

Continues #6090, which found that the begin functions 0x5483850 (layout A) and
0x5483f50 (layout B) panic with "explicit panic" at l1/src/simulate_panic.rs
when a byte (A +0x39b0, B +0x4520) is set, the new height equals a stored
height (A +0x39a8, B +0x4518) and box byte +0xb9a (B +0x170a) is not 3.
This tool binds:

1. every reference to the simulate_panic.rs Location 0x6492ef0 in .text: six
   panic sites with "explicit panic" (0x7db393, 14 bytes) in six functions:
   the two begin functions, the quorum-entry builders 0x54897e0 (A) and
   0x5486720 (B) from #6046, and 0x2bdf270 and 0x2c71eb0; three sites test
   bit 0 of the byte, three test the byte == 0;
2. every store to A +0x39a8/+0x39b0 and B +0x4518/+0x4520 through a non-stack
   base: the clone 0x55ea030 copies both fields (load 0x55f1ce3/0x55f1cf2,
   store 0x55f27c2/0x55f27d1), and three stores write the byte value 2
   (0x2addc04, 0x2cc1ced, 0x3c1296f); nothing stores to the B offsets;
3. box byte +0xb9a: one store in .text (0x2fc32ad in 0x2fc21d0); immediate
   compares of the byte are against 2 or 3 only.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import SHA256, RELATIVE, TARGET, fixed, frame, read_va, relative_relocations, rip_target, text

PACKET = ROOT / 'research/work-items/RE-008-simulate-panic-height-115'

LOCATION = 0x6492ef0
MESSAGE = 0x7db393
PANIC_SLOT = 0x64df730
STOP_A = (0x39a8, 0x39b0)
STOP_B = (0x4518, 0x4520)
SELECTOR = (0xb9a, 0x170a)

CHECK_FUNCTIONS = {
    0x5483850: 'begin A (#6090)',
    0x5483f50: 'begin B (#6090)',
    0x54897e0: 'quorum entries A (#6046)',
    0x5486720: 'quorum entries B (#6046)',
    0x2bdf270: 'layout A function 0x2bdf270',
    0x2c71eb0: 'layout A function 0x2c71eb0',
}

FIXED = {
    # begin A: bit 0 of +0x39b0, +0x39a8 == new height, +0xb9a != 3 -> panic
    0x5483903: '41f685b039000001', 0x548390b: '7417', 0x548390d: '493b95a8390000',
    0x5483916: '4180bd9a0b000003', 0x548391e: '0f85bb050000',
    # begin B: same with +0x4520 / +0x4518 / +0x170a
    0x5484003: '41f685204500000' + '1', 0x548400b: '7417', 0x548400d: '493b9518450000',
    0x5484016: '4180bd0a17000003', 0x548401e: '0f85db050000',
    # quorum entries A: byte == 0, then height compare
    0x548bfc9: '4180bc24b039000000', 0x548bfd2: '7407', 0x548bfdb: '498b8c24a8390000',
    0x548bfed: '4180bc249a0b000003', 0x548bff9: '0f858f040000',
    # quorum entries B
    0x5488ed4: '80bd2045000000', 0x5488edb: '7406', 0x5488ee3: '488b8d18450000',
    0x5488ef3: '80bd0a17000003', 0x5488efd: '0f8595040000',
    # 0x2bdf270: bit 0 test
    0x2bdf30d: 'f683b039000001', 0x2bdf317: '483bbba8390000', 0x2bdf325: '80bb9a0b000003',
    # 0x2c71eb0: byte == 0 test
    0x2c7444e: '4180beb039000000', 0x2c74456: '7526', 0x2c7445c: '4180be9a0b000003',
    0x2c74469: '493b96a8390000',
    # panic argument loads
    0x5483eed: 'be0e000000', 0x548460d: 'be0e000000', 0x548c495: 'be0e000000',
    0x548939f: 'be0e000000', 0x2bdf897: 'be0e000000', 0x2c74756: 'be0e000000',
    # clone copies both fields
    0x55f1ce3: '410fb687b0390000', 0x55f1cf2: '498b87a8390000',
    0x55f27c2: '498986a8390000', 0x55f27d1: '418886b0390000',
    # byte value 2 stores
    0x2addc04: 'c683b039000002', 0x2cc1ced: '41c686b039000002', 0x3c1296f: '41c68424b039000002',
    # the one store of +0xb9a
    0x2fc32a8: '0fb6442407', 0x2fc32ad: '88839a0b0000',
}
REFERENCES = (
    (0x5483edf, b'\x48\x8d\x3d', 7, MESSAGE), (0x5483ee6, b'\x48\x8d\x15', 7, LOCATION),
    (0x5483ef2, b'\xff\x15', 6, PANIC_SLOT),
    (0x54845ff, b'\x48\x8d\x3d', 7, MESSAGE), (0x5484606, b'\x48\x8d\x15', 7, LOCATION),
    (0x5484612, b'\xff\x15', 6, PANIC_SLOT),
    (0x548c48e, b'\x48\x8d\x15', 7, LOCATION), (0x548c49a, b'\x48\x8d\x3d', 7, MESSAGE),
    (0x548c4a1, b'\xff\x15', 6, PANIC_SLOT),
    (0x5489398, b'\x48\x8d\x15', 7, LOCATION), (0x54893a4, b'\x48\x8d\x3d', 7, MESSAGE),
    (0x2bdf889, b'\x48\x8d\x3d', 7, MESSAGE), (0x2bdf890, b'\x48\x8d\x15', 7, LOCATION),
    (0x2bdf89c, b'\xff\x15', 6, PANIC_SLOT),
    (0x2c7474f, b'\x48\x8d\x15', 7, LOCATION), (0x2c7475b, b'\x48\x8d\x3d', 7, MESSAGE),
    (0x2c74762, b'\xff\x15', 6, PANIC_SLOT),
)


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
    _exact_dict(CHECK_FUNCTIONS, "check functions")
    _exact_pinned(CHECK_FUNCTIONS, "check functions")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(LOCATION, "location", 1 << 512, -(1 << 512))
    _exact_int(MESSAGE, "message", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PANIC_SLOT, "panic slot", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_tuple(SELECTOR, "selector")
    _exact_pinned(SELECTOR, "selector")
    _exact_str(SHA256, "sha256")
    _exact_tuple(STOP_A, "stop a")
    _exact_pinned(STOP_A, "stop a")
    _exact_tuple(STOP_B, "stop b")
    _exact_pinned(STOP_B, "stop b")
    _exact_path(TARGET, "target")

def location_refs(data):
    """Every RIP-relative lea (48 8d /r, mod=00 rm=101) in .text that targets the Location."""
    _exact_image_data(data, "data")
    base, code = text(data)
    out = []
    for m in re.finditer(rb'\x48\x8d', code):
        i = m.start()
        if i + 7 > len(code) or (code[i + 2] & 0xc7) != 0x05:
            continue
        if base + i + 7 + struct.unpack_from('<i', code, i + 3)[0] == LOCATION:
            out.append(base + i)
    return out


def field_stores(data, disp):
    """mov [base+disp32], r/imm (88/89/c6/c7, mod=10) with or without SIB, excluding rsp/rbp bases."""
    _exact_image_data(data, "data")
    _exact_int(disp, "disp", 1 << 512, -(1 << 512))
    base, code = text(data)
    hits = set()
    needle = struct.pack('<I', disp)
    for m in re.finditer(re.escape(needle), code):
        d = m.start()
        for sib in (False, True):
            k = d - (3 if sib else 2)  # opcode index
            if k < 0:
                continue
            op, modrm = code[k], code[k + 1]
            if op not in (0x88, 0x89, 0xc6, 0xc7) or modrm >> 6 != 2:
                continue
            rex = code[k - 1] if k >= 1 and 0x40 <= code[k - 1] <= 0x4f else 0
            if sib:
                if modrm & 7 != 4:
                    continue
                b = (code[k + 2] & 7) | ((rex & 1) << 3)
            else:
                if modrm & 7 == 4:
                    continue
                b = (modrm & 7) | ((rex & 1) << 3)
            if b in (4, 5):  # rsp, rbp
                continue
            hits.add(base + (k - 1 if rex else k))
    return sorted(hits)


def immediate_compares(data, disp):
    """cmp byte [base+disp32], imm8 (80 /7, mod=10, no SIB or SIB), non-rsp base: immediate -> count."""
    _exact_image_data(data, "data")
    _exact_int(disp, "disp", 1 << 512, -(1 << 512))
    base, code = text(data)
    counts = {}
    for m in re.finditer(re.escape(struct.pack('<I', disp)), code):
        d = m.start()
        for sib in (False, True):
            k = d - (3 if sib else 2)
            if k < 0 or code[k] != 0x80:
                continue
            modrm = code[k + 1]
            if modrm >> 6 != 2 or (modrm >> 3) & 7 != 7 or ((modrm & 7) == 4) != sib:
                continue
            rex = code[k - 1] if 0x40 <= code[k - 1] <= 0x4f else 0
            b = ((code[k + 2] if sib else modrm) & 7) | ((rex & 1) << 3)
            if b == 4:
                continue
            imm = code[d + 4]
            counts[imm] = counts.get(imm, 0) + 1
    return {hex(k): v for k, v in sorted(counts.items())}


def location(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 24)
    rel = relative_relocations(data)
    ptr = rel.get(va, struct.unpack_from('<Q', raw, 0)[0])
    length, line, col = struct.unpack_from('<QII', raw, 8)
    return read_va(data, ptr, length).decode(), line, col


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    if read_va(data, MESSAGE, 14) != b'explicit panic':
        raise ValueError('panic message changed')
    path, line, col = location(data, LOCATION)
    if (path, line, col) != ('l1/src/simulate_panic.rs', 10, 13):
        raise ValueError('Location changed')
    refs = location_refs(data)
    owners = sorted({frame(fdes, v) for v in refs})
    if len(refs) != 6 or owners != sorted(CHECK_FUNCTIONS):
        raise ValueError('Location reference census changed')
    stores = {hex(d): [hex(v) for v in field_stores(data, d)] for d in STOP_A + STOP_B + SELECTOR}
    expect = {'0x39a8': ['0x55f27c2'], '0x39b0': ['0x2addc04', '0x2cc1ced', '0x3c1296f', '0x55f27d1'],
              '0x4518': [], '0x4520': [], '0xb9a': ['0x2fc32ad'], '0x170a': []}
    if stores != expect:
        raise ValueError('store census changed')
    if frame(fdes, 0x55f27c2) != 0x55ea030 or frame(fdes, 0x2fc32ad) != 0x2fc21d0:
        raise ValueError('store owner changed')
    compares = {hex(d): immediate_compares(data, d) for d in SELECTOR}
    if set(compares['0xb9a']) != {'0x2', '0x3'} or set(compares['0x170a']) != {'0x2', '0x3'}:
        raise ValueError('selector compare census changed')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'panic': {'message': hex(MESSAGE) + ' "explicit panic" (14 bytes)',
                  'location': '%s %s:%d:%d' % (hex(LOCATION), path, line, col),
                  'slot': hex(PANIC_SLOT)},
        'check_sites': [
            {'function': hex(f), 'role': r, 'location_ref': hex(next(v for v in refs if frame(fdes, v) == f))}
            for f, r in sorted(CHECK_FUNCTIONS.items())],
        'byte_tests': {
            'bit0_set': ['0x5483903 (A +0x39b0)', '0x5484003 (B +0x4520)', '0x2bdf30d (A +0x39b0)'],
            'equals_zero': ['0x548bfc9 (A +0x39b0)', '0x5488ed4 (B +0x4520)', '0x2c7444e (A +0x39b0)'],
            'all_then': 'height == stored height (A +0x39a8 / B +0x4518) and selector byte != 3 -> panic',
        },
        'field_stores_non_stack': stores,
        'store_owners': {'0x55f27c2/0x55f27d1': '0x55ea030 (copies from loads 0x55f1ce3/0x55f1cf2)',
                         '0x2addc04': hex(frame(fdes, 0x2addc04)), '0x2cc1ced': hex(frame(fdes, 0x2cc1ced)),
                         '0x3c1296f': hex(frame(fdes, 0x3c1296f)), '0x2fc32ad': '0x2fc21d0'},
        'byte_value_2_stores': ['0x2addc04', '0x2cc1ced', '0x3c1296f'],
        'selector_immediate_compares': compares,
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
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
    print('check sites=%d stop-field stores=%s' % (len(result['check_sites']), result['field_stores_non_stack']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
