#!/usr/bin/env python3
"""Bind where node #115 keeps the boxed output-setter result (15th stage).

The 14th stage found that 0x548ce30 places the 0xb70-byte output-setter result
at +0x7c0 of a new 0x4e38-byte allocation (the box) and returns it to
0x5a6bfb0 at 0x5a6c0af. This tool binds what 0x5a6bfb0 does with the box:

1. it reads box +0x28 and stores it in a new 0x18-byte {1, 1, value} block;
2. it builds a 0x470-byte value with the box at +0x450, that block at +0x458,
   the constant 0xf6401a at +0x460 and zero bytes at +0x468..+0x46d, and
   passes the box-holding value to 0x5a08720, which reloads the box from
   +0x450 and tests box +0x28 % 10000 == 0 (multiply 0xd288ce703afb7e91,
   ror 4, unsigned compare below 0x68db8bac710cc);
3. it passes the 0x470-byte value with the 16-byte name "fast_abci_engine"
   and Location 0x64b89d0 (node/src/node.rs:608:9) to 0x567bd50, which copies
   it to +0x6b0 of a 0xb28-byte result (tag qword 0 at +0x6a8) and stores
   1_000_000_000 at +0x128; the box pointer is therefore at result +0xb00;
4. it copies that result to +0x10 of a 0xb38-byte {1, 1, ...} allocation
   (box pointer at +0xb10) and calls 0x4f1b280 on allocation +0x140 with the
   11-byte name "fast_height" and Location 0x64b89e8 (node/src/node.rs:623:40).

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-output-setter-state-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

ENGINE_NAME = (0x4519a0, b'fast_abci_engine')
HEIGHT_NAME = (0x93afb9, b'fast_height')
SOURCE = (0x44aca3, b'node/src/node.rs')
LOCATIONS = {0x64b89d0: (608, 9), 0x64b89e8: (623, 40)}
MAGIC, LIMIT = 0xd288ce703afb7e91, 0x68db8bac710cc

FIXED = {
    # 0x548ce30: box allocation, returned in rax
    0x548d82f: 'bf384e0000',                  # mov edi, 0x4e38
    0x548d847: 'ba384e0000',                  # mov edx, 0x4e38
    0x548d84f: '4989c6',                      # mov r14, rax
    0x548d868: '4c89f0',                      # mov rax, r14
    # 0x5a6bfb0: box +0x28 into a {1, 1, value} block
    0x5a6c0af: '4989c6',                      # mov r14, rax              (box)
    0x5a6c0b2: '4c8b7828',                    # mov r15, [rax+0x28]
    0x5a6c0b6: 'bf18000000',                  # mov edi, 0x18
    0x5a6c0cd: '48c70001000000',              # mov qword [rax], 1
    0x5a6c0d4: '48c7400801000000',            # mov qword [rax+8], 1
    0x5a6c0dc: '4c897810',                    # mov [rax+0x10], r15
    # the 0x470-byte value at rsp+0x1240
    0x5a6c10a: '4c89b42490160000',            # mov [rsp+0x1690], r14     (+0x450 box)
    0x5a6c11a: '4c89a42498160000',            # mov [rsp+0x1698], r12     (+0x458 block)
    0x5a6c122: '4c8db42440120000',            # lea r14, [rsp+0x1240]
    0x5a6c132: 'ba50040000',                  # mov edx, 0x450
    0x5a6c140: '48c78424a01600001a40f600',    # mov qword [rsp+0x16a0], 0xf6401a (+0x460)
    0x5a6c112: 'c68424ac16000000',            # mov byte [rsp+0x16ac], 0  (+0x46c)
    0x5a6c14c: 'c78424a816000000000000',      # mov dword [rsp+0x16a8], 0 (+0x468)
    0x5a6c157: 'c68424ad16000000',            # mov byte [rsp+0x16ad], 0  (+0x46d)
    0x5a6c1c4: '488db42440120000',            # lea rsi, [rsp+0x1240]
    0x5a6c1cc: 'ba70040000',                  # mov edx, 0x470
    0x5a6c214: 'b910000000',                  # mov ecx, 16               (name length)
    # 0x567bd50: tag 0 + value at +0x6a8, 1e9 at +0x128
    0x567bd70: '48c784242006000000000000',    # mov qword [rsp+0x620], 0
    0x567bd7c: '488dbc2428060000',            # lea rdi, [rsp+0x628]
    0x567bd84: 'ba70040000',                  # mov edx, 0x470
    0x567c0c7: '498dbda8060000',              # lea rdi, [r13+0x6a8]
    0x567c0ce: '488db42420060000',            # lea rsi, [rsp+0x620]
    0x567c0dd: 'ba78040000',                  # mov edx, 0x478
    0x567c165: '41c78528010000' + '00ca9a3b', # mov dword [r13+0x128], 1000000000
    # 0x5a6bfb0: {1, 1, result} allocation and fast_height
    0x5a6c2be: '48c784244012000001000000', # mov qword [rsp+0x1240], 1
    0x5a6c2ca: '48c784244812000001000000', # mov qword [rsp+0x1248], 1
    0x5a6c2de: 'ba280b0000',                  # mov edx, 0xb28
    0x5a6c2ec: 'bf380b0000',                  # mov edi, 0xb38
    0x5a6c331: '48c78424501200000b000000',    # mov qword [rsp+0x1250], 11
    0x5a6c34c: '4881c740010000',              # add rdi, 0x140
    # 0x5a08720: box reload and % 10000 test
    0x5a08737: '488bb650040000',              # mov rsi, [rsi+0x450]
    0x5a0873e: '4c8b7e28',                    # mov r15, [rsi+0x28]
    0x5a0874c: '490fafc7',                    # imul rax, r15
    0x5a08750: '48c1c804',                    # ror rax, 4
    0x5a0875e: '4839c8',                      # cmp rax, rcx
    0x5a08761: '7222',                        # jb 0x5a08785
}
IMMEDIATES = {0x5a08742: (b'\x48\xb8', MAGIC), 0x5a08754: (b'\x48\xb9', LIMIT)}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x548d834, b'\xff\x15', 6, 0x64df480),       # allocator slot
    (0x548d852, b'\xff\x15', 6, 0x64df508),       # memcpy slot
    (0x5a6c0aa, b'\xe8', 5, 0x548ce30),
    (0x5a6c16a, b'\xe8', 5, 0x5a08720),
    (0x5a6c1ea, b'\x48\x8d\x05', 7, 0x64b89d0),
    (0x5a6c1f5, b'\x48\x8d\x15', 7, ENGINE_NAME[0]),
    (0x5a6c21c, b'\xe8', 5, 0x567bd50),
    (0x5a6c322, b'\x48\x8d\x05', 7, HEIGHT_NAME[0]),
    (0x5a6c353, b'\x4c\x8d\x05', 7, 0x64b89e8),
    (0x5a6c364, b'\xe8', 5, 0x4f1b280),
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
    _exact_tuple(ENGINE_NAME, "engine name")
    _exact_pinned(ENGINE_NAME, "engine name")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_tuple(HEIGHT_NAME, "height name")
    _exact_pinned(HEIGHT_NAME, "height name")
    _exact_dict(IMMEDIATES, "immediates")
    _exact_pinned(IMMEDIATES, "immediates")
    _exact_int(LIMIT, "limit", 1 << 64, -(1 << 63))
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_int(MAGIC, "magic", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_tuple(SOURCE, "source")
    _exact_pinned(SOURCE, "source")
    _exact_path(TARGET, "target")

def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return data[off:off + size]


def rip_target(data, va, prefix, length):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_bytes(prefix, "prefix")
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    raw = read_va(data, va, length)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    return va + length + struct.unpack_from('<i', raw, len(prefix))[0]


def relative_relocations(data):
    _exact_data(data)
    _exact_tables()
    rel = {}
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        if sec['size'] % 24:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        for va, info, addend in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if info & 0xffffffff == 8:
                rel[va] = addend
    return rel


def location(data, rel, va):
    _exact_data(data)
    _exact_rel(rel)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    if rel.get(va) != SOURCE[0]:
        raise ValueError(f'Location {va:#x} file pointer changed')
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    if length != len(SOURCE[1]):
        raise ValueError(f'Location {va:#x} file length changed')
    return line, col


def divisor(magic, limit):
    """x * magic rotated right by 4 is below limit exactly when x % (16 * inverse) == 0."""
    _exact_int(magic, "magic", 1 << 128, -(1 << 128))
    _exact_int(limit, "limit", 1 << 128, -(1 << 128))
    odd = pow(magic, -1, 1 << 64)
    n = odd << 4
    if limit != (2**64 - 1) // n + 1:
        raise ValueError('divisibility limit changed')
    return n


def divisible(x):
    _exact_int(x, "x", 1 << 128, -(1 << 128))
    v = (x * MAGIC) & (2**64 - 1)
    v = ((v >> 4) | (v << 60)) & (2**64 - 1)
    return v < LIMIT


def bind(data):
    _exact_data(data)
    _exact_tables()
    for va, expect in FIXED.items():
        if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
            raise ValueError(f'instruction at {va:#x} changed')
    for va, (prefix, value) in IMMEDIATES.items():
        if read_va(data, va, 10) != prefix + struct.pack('<Q', value):
            raise ValueError(f'immediate at {va:#x} changed')
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, text in (ENGINE_NAME, HEIGHT_NAME, SOURCE):
        if read_va(data, va, len(text)) != text:
            raise ValueError(f'string at {va:#x} changed')
    rel = relative_relocations(data)
    locs = {va: location(data, rel, va) for va in LOCATIONS}
    if locs != LOCATIONS:
        raise ValueError('Location line or column changed')
    n = divisor(MAGIC, LIMIT)
    samples = {x: divisible(x) for x in (0, 1, 5000, 9999, 10000, 20000, 123450000, 123456789)}
    if any(v != (x % n == 0) for x, v in samples.items()):
        raise ValueError('divisibility predicate disagrees')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'box': {
            'allocation': '0x548ce30 allocates 0x4e38 bytes (0x548d82f) and returns the pointer (0x548d868)',
            'setter_result_at': '+0x7c0 (stage 14); setter +0xae0/+0xb18 at box +0x12a0/+0x12d8',
            'height_block': '0x5a6c0b2 reads box +0x28 into a new 0x18-byte {1, 1, value} block',
        },
        'engine_value': {
            'size': '0x470',
            'fields': {'+0x450': 'box', '+0x458': '{1, 1, box+0x28} block', '+0x460': hex(0xf6401a),
                       '+0x468': 'dword 0', '+0x46c': 'byte 0', '+0x46d': 'byte 0'},
            'check': '0x5a08720 reloads the box from +0x450 (0x5a08737) and tests box +0x28 %% %d == 0' % n,
            'divisibility_samples': {str(k): v for k, v in samples.items()},
        },
        'runner': {
            'builder': '0x567bd50',
            'name': '%s %r (ecx = %d)' % (hex(ENGINE_NAME[0]), ENGINE_NAME[1].decode(), len(ENGINE_NAME[1])),
            'location': '%s %s:%d:%d' % ((hex(0x64b89d0), SOURCE[1].decode()) + locs[0x64b89d0]),
            'layout': 'result 0xb28 bytes: tag qword 0 at +0x6a8, engine value at +0x6b0, '
                      '1000000000 at +0x128; box pointer at +0xb00',
        },
        'shared': {
            'allocation': '0xb38 bytes: {1, 1} then the runner at +0x10; box pointer at +0xb10',
            'fast_height': '0x4f1b280 on allocation +0x140 with %s %r and %s %s:%d:%d'
                           % ((hex(HEIGHT_NAME[0]), HEIGHT_NAME[1].decode(), hex(0x64b89e8), SOURCE[1].decode())
                              + locs[0x64b89e8]),
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_result(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    result = bind(binary.read_bytes())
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
    print(result['engine_value']['check'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
