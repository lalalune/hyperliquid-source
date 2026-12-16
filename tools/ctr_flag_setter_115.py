#!/usr/bin/env python3
"""Bind the node #115 call that sets the per-key action's ctr flag (stage 98).

Stage 97 (#6207) found that inside the per-key action 0x5582180 the local flag
[rsp+0x28] becomes 1 only after the call to 0x55817e0 at 0x5583117, and that
Locus ctr (box +0xab0) is incremented when the flag is set and [rsp+0x58] is
not zero. This tool binds:

1. the call site: the caller builds a one-word key record [rsp+0xb0] = 2,
   passes ecx = 0 and r9 = &record, calls 0x55817e0 and then stores 1 into the
   flag without testing any result, so the flag means "0x55817e0 has run",
   not "it succeeded";
2. 0x55817e0: a tag in [r9] selects the key (2 → the 20-byte key passed in
   rdx); it tests the key against the Locus blp collection at box +0x6c8
   (vector form when the first word is 0x8000000000000000, otherwise a map);
   a key already present skips to the tail; otherwise it calls 0x5609fb0
   with r8d = 3, then slot 0x64e7180 on Locus blp (+0x670) and, when that
   returns true, 0x5609fb0 again with r8d = 0; every path ends in 0x5580d10
   (the move_token helper); results other than 0x1a2 are dropped via
   0x5630000, so the function returns nothing to its caller;
3. 0x5580d10 formats "move_token to_spot: " and "move_token from_spot: " and
   records Locations l1/src/qtys/impl_wei.rs:6:1 and impl_ntl.rs:70:1 through
   the registry slot 0x64e4ea8 (#6056);
4. [rsp+0x58] is the per-key action's r8 argument (stored once at 0x55821af),
   so the ctr increment condition from #6206 (r8 != 0) and #6207
   ([rsp+0x58] != 0) are the same test.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import SHA256, RELATIVE, TARGET, direct_calls, fixed, frame, read_va, relative_relocations, rip_target

PACKET = ROOT / 'research/work-items/RE-008-ctr-flag-setter-115'

SETTER = 0x55817e0
KEY_ACTION = 0x5582180
CHECK = 0x5609fb0
MOVE_TOKEN = 0x5580d10
DROP = 0x5630000
BLP_SLOT = 0x64e7180
REGISTRY_SLOT = 0x64e4ea8
OK_TAG = 0x1a2

FIXED = {
    # call site in the per-key action 0x5582180
    0x55821af: '4c89442458',                 # mov [rsp+0x58], r8           (r8 argument)
    0x55830e5: '48c78424b000000002000000',   # mov qword [rsp+0xb0], 2      (key tag)
    0x558310a: '31c9',                       # xor ecx, ecx
    0x558310c: '4c8d8c24b0000000',           # lea r9, [rsp+0xb0]
    0x5583120: 'b001',                       # mov al, 1                    (no result test)
    0x5583122: '89442428',                   # mov [rsp+0x28], eax          (flag = 1)
    0x5583256: '48837c245800',               # cmp qword [rsp+0x58], 0
    0x558325c: '0f95c0',                     # setne al
    0x558325f: '84442428',                   # test [rsp+0x28], al
    0x5583273: '498b85b00a0000',             # mov rax, [r13+0xab0]         (Locus ctr)
    0x558327a: '48ffc0',                     # inc rax
    0x5583284: '480f44c1',                   # cmove rax, rcx               (saturate)
    0x5583288: '498985b00a0000',             # mov [r13+0xab0], rax
    # 0x55817e0
    0x5581800: '48bd0000000000000080',       # movabs rbp, 0x8000000000000000
    0x558180a: '498b01',                     # mov rax, [r9]                (key tag)
    0x5581810: '4883ea02',                   # sub rdx, 2
    0x5581819: '480f43ca',                   # cmovae rcx, rdx
    0x558184e: '4939afc8060000',             # cmp [r15+0x6c8], rbp         (blp vector form?)
    0x5581897: '48895c2430',                 # mov [rsp+0x30], rbx          (tag 2: key = rdx)
    0x558193d: '41b803000000',               # mov r8d, 3
    0x558194b: '66817c2430a201',             # cmp word [rsp+0x30], 0x1a2
    0x55819e1: '498dbf70060000',             # lea rdi, [r15+0x670]         (Locus blp)
    0x5581a31: '4531c0',                     # xor r8d, r8d
    0x5581bf9: '4c896c2408',                 # tail: mov [rsp+8], r13
    0x5581c19: '4531c0',                     # xor r8d, r8d
    0x5581aba: '41b803000000',               # mov r8d, 3                   (non-tag-2 path)
    0x5581b74: '41b803000000',               # mov r8d, 3                   (after map lookup)
    0x5581c21: '66817c2430a201',             # cmp word [rsp+0x30], 0x1a2
}
CALLS = (
    # (instruction va, target)
    (0x5583117, SETTER),
    (0x5581946, CHECK),
    (0x5581a37, CHECK),
    (0x5581c1c, MOVE_TOKEN),
    (0x55819bd, DROP),
    (0x5581c93, DROP),
)
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x55819ed, b'\xff\x15', 6, BLP_SLOT),
    (0x5581455, b'\x48\x8d\x35', 7, 0x432bcb),     # "move_token to_spot: "
    (0x558152a, b'\x48\x8d\x35', 7, 0x438c95),     # "move_token from_spot: "
    (0x55811f4, b'\x48\x8d\x35', 7, 0x6487478),    # Location impl_wei.rs:6:1
    (0x55811ff, b'\xff\x15', 6, REGISTRY_SLOT),
    (0x5581604, b'\x48\x8d\x35', 7, 0x64a9918),    # Location impl_ntl.rs:70:1
    (0x5581611, b'\xff\x15', 6, REGISTRY_SLOT),
)
STRINGS = {
    0x432bcb: b'\x14move_token to_spot: ',
    0x438c95: b'\x16move_token from_spot: ',
}
LOCATIONS = {
    0x6487478: (b'l1/src/qtys/impl_wei.rs', 6, 1),
    0x64a9918: (b'l1/src/qtys/impl_ntl.rs', 70, 1),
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
    _exact_int(BLP_SLOT, "blp slot", 1 << 512, -(1 << 512))
    _exact_tuple(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(CHECK, "check", 1 << 512, -(1 << 512))
    _exact_int(DROP, "drop", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(KEY_ACTION, "key action", 1 << 512, -(1 << 512))
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_int(MOVE_TOKEN, "move token", 1 << 512, -(1 << 512))
    _exact_int(OK_TAG, "ok tag", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_int(REGISTRY_SLOT, "registry slot", 1 << 512, -(1 << 512))
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SETTER, "setter", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")

def location(data, rel, va):
    _exact_image_data(data, "data")
    _exact_dict(rel, "rel")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    ptr = rel[va]
    n, line, col = __import__('struct').unpack('<QII', read_va(data, va + 8, 16))
    return read_va(data, ptr, n), line, col


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, target in CALLS:
        if rip_target(data, va, b'\xe8', 5) != target:
            raise ValueError(f'call at {va:#x} changed')
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, expect in STRINGS.items():
        if read_va(data, va, len(expect)) != expect:
            raise ValueError(f'string at {va:#x} changed')
    rel = relative_relocations(data)
    for va, expect in LOCATIONS.items():
        if location(data, rel, va) != expect:
            raise ValueError(f'location at {va:#x} changed')
    if rel.get(BLP_SLOT) != 0x369b360:
        raise ValueError('blp slot relocation changed')
    if frame(fdes, 0x5583117) != KEY_ACTION or frame(fdes, 0x5581c1c) != SETTER:
        raise ValueError('frame layout changed')
    setter_calls = direct_calls(data, SETTER)
    check_calls = [v for v in direct_calls(data, CHECK) if frame(fdes, v) == SETTER]
    if check_calls != [0x5581946, 0x5581a37, 0x5581ac0, 0x5581b7d]:
        raise ValueError('check call census changed')
    if len(setter_calls) != 4 or 0x5583117 not in setter_calls:
        raise ValueError('setter call census changed')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'call_site': {
            'site': hex(0x5583117),
            'args': 'r9 = &[rsp+0xb0] with qword 2 (key tag), ecx = 0',
            'flag_store': hex(0x5583120) + ' mov al,1 / ' + hex(0x5583122) + ' mov [rsp+0x28],eax (no result test)',
            'ctr_condition': '[rsp+0x58] (= r8 argument, stored at %s) != 0 and flag set; saturating inc of box +0xab0'
                             % hex(0x55821af),
        },
        'setter': {
            'fn': hex(SETTER),
            'direct_calls': [hex(v) for v in setter_calls],
            'caller_frames': sorted({hex(frame(fdes, v)) for v in setter_calls}),
            'key_tag': '[r9] - 2 with floor 1 selects the path; tag 2 → key = rdx (%s)' % hex(0x5581897),
            'membership': 'box +0x6c8 == 0x8000000000000000 → vector form (+0x6d0/+0x6d8); else map; present → tail',
            'check_calls': [hex(v) for v in check_calls],
            'check_r8': {hex(0x5581946): 3, hex(0x5581a37): 0, hex(0x5581ac0): 3, hex(0x5581b7d): 3},
            'blp_slot': hex(BLP_SLOT) + ' -> 0x369b360 on Locus blp (+0x670); true → second check',
            'tail': hex(0x5581c1c) + ' call move_token ' + hex(MOVE_TOKEN),
            'results': 'non-%s results dropped through %s; nothing returned to the caller' % (hex(OK_TAG), hex(DROP)),
        },
        'move_token': {
            'fn': hex(MOVE_TOKEN),
            'strings': [s[1:].decode() for s in STRINGS.values()],
            'registry_locations': ['%s:%d:%d' % (p.decode(), l, c) for p, l, c in LOCATIONS.values()],
        },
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
    print('setter calls=%d' % len(result['setter']['direct_calls']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
