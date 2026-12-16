#!/usr/bin/env python3
"""Bind the node #115 per-user p.p and D item layouts.

Continues #6223. The per-user value 0x3beac00 has two sequences whose items
were not mapped: p.p (0x48-byte items, written by 0x4634470) and D (0x18-byte
items, written by 0x45fa240). This tool binds, from the bytes:

1. both item writers write each item as a JSON pair [key, value];
2. p.p: key = u64 at item+0 (0x37be790), value = struct at item+8
   (0x448ae20) with fields s, l, M, f, e;
3. the f struct (0x448b410): a (+0x0), o (+0x8), c (+0x10), each i64;
4. D: key = item+0 written as a quoted string through Display 0x44dbf10,
   which jumps through the date slot 0x64e1158; value = struct at item+8
   (0x3674da0) with fields a (+0x0) and c (+0x8), each u64;
5. the integer writers: 0x37be790 and 0x4301950 (u64, 20-digit buffer),
   0x46ef430 (u32, 10-digit buffer), 0x41d5380 (i64, from #6223).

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
PACKET = ROOT / 'research/work-items/RE-008-user-state-items-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

PP_ITEMS = 0x4634470
PP_VALUE = 0x448ae20
F_STRUCT = 0x448b410
D_ITEMS = 0x45fa240
D_KEY = 0x46f3a10
D_VALUE = 0x3674da0
I64_WRITER = 0x41d5380
U64_KEY = 0x37be790
U64_E = 0x4301950
U32_M = 0x46ef430

# (lea rsi va, name address, name byte)
NAMES = {
    0x448af18: (0x7d082f, b's'),
    0x448af87: (0x7d0946, b'l'),
    0x448afff: (0x7d13c1, b'M'),
    0x448b06d: (0x7d13cd, b'f'),
    0x448b0f3: (0x7d0bd9, b'e'),
    0x448b4c5: (0x7d098e, b'a'),
    0x448b52e: (0x7d0929, b'o'),
    0x448b59a: (0x7d0c8d, b'c'),
    0x3674e0e: (0x79d2d7, b'a'),
    0x3674f4b: (0x79d2d8, b'c'),
}
# direct calls: (call va, target)
CALLS = {
    0x4664aab: PP_ITEMS,     # p.p sequence -> item writer (#6223)
    0x464d19b: D_ITEMS,      # D sequence -> item writer (#6223)
    0x4634781: U64_KEY,      # p.p key
    0x463482d: PP_VALUE,     # p.p value
    0x448af6f: I64_WRITER,   # s
    0x448afdc: 0x420a0d0,    # l
    0x448b010: 0x4648d30,    # M
    0x4648d7f: U32_M,        # M value
    0x448b0c3: F_STRUCT,     # f
    0x448b107: 0x4649110,    # e
    0x4649160: U64_E,        # e value
    0x448b51b: I64_WRITER,   # f.a
    0x448b587: I64_WRITER,   # f.o
    0x448b5ef: I64_WRITER,   # f.c
    0x45fa54d: D_KEY,        # D key
    0x45fa60d: D_VALUE,      # D value
    0x3674e20: 0x465f980,    # D value a (u64 writer, #6223)
    0x3674f5d: 0x465f980,    # D value c
}
# rip-relative references: (va, prefix, length, target)
RIP = (
    (0x37be7c0, b'\x4c\x8d\x05', 7, 0x7a1643),   # digit table
    (0x46f3a79, b'\x48\x8d\x05', 7, 0x44dbf10),  # D key Display
    (0x46f3a9b, b'\xff\x15', 6, 0x64df6f0),      # core::fmt::write slot
    (0x44dbf19, b'\xff\x25', 6, 0x64e1158),      # date writer slot
)
FIXED = {
    # p.p item writer 0x4634470
    0x46344c8: '48b9398ee3388ee3388e',  # movabs rcx,0x8e38e38e38e38e39   /9
    0x463451d: 'c604305b',              # '['
    0x46345a5: '488d4848',              # lea rcx,[rax+0x48]             next item
    0x46345ae: '488d5008',              # lea rdx,[rax+0x8]              value
    0x46345d3: '4889442458',            # [rsp+0x58] = item
    0x46345e0: '4889542460',            # [rsp+0x60] = item+8
    0x4634775: '498b3c24',              # rdi = serializer
    0x4634779: '488b442458',            # rax = item
    0x463477e: '488b30',                # rsi = [item]                   key u64
    0x4634820: '488b7c2460',            # rdi = item+8                   value
    0x46348f2: '42c604385d',            # ']'
    # p.p value 0x448ae20
    0x448ae31: '8b4f04',                # ecx = dword [+0x4]             l
    0x448ae34: '83f114',                # xor ecx,0x14
    0x448ae39: '0b0f',                  # or ecx, dword [+0x0]
    0x448ae3f: '488b4f20',              # f +0x20
    0x448ae43: '480b4f18',              # f +0x18
    0x448ae59: '4c8b7310',              # s +0x10
    0x448ae5d: '448b4338',              # M +0x38 (dword)
    0x448ae61: '488b5328',              # f +0x28
    0x448ae65: '488b4b30',              # e +0x30
    0x448ae82: '4183f814',              # cmp r8d,0x14                   M default
    0x448aed2: 'c604017b',              # '{'
    0x448affb: '488d4b38',              # lea rcx,[rbx+0x38]             M
    0x448b08e: '488d7b18',              # lea rdi,[rbx+0x18]             f
    0x448b0ef: '4883c330',              # add rbx,0x30                   e
    # f struct 0x448b410
    0x448b42f: '4c8b27',                # a = [+0x0]
    0x448b432: '488b4f08',              # o = [+0x8]
    0x448b436: '488b4710',              # c = [+0x10]
    # l writer head
    0x420a0e5: '833f01',                # cmp dword [rdi],0x1            tag
    # M and e value loads
    0x4648d76: '8b3b',                  # mov edi,dword [rbx]            u32
    0x4649156: '488b3b',                # mov rdi,qword [rbx]            u64
    # D item writer 0x45fa240
    0x45fa375: '488d4818',              # lea rcx,[rax+0x18]             next item
    0x45fa37e: '488d5008',              # lea rdx,[rax+0x8]
    0x45fa3a3: '4889442460',            # [rsp+0x60] = item
    0x45fa3b0: '4889542458',            # [rsp+0x58] = item+8
    0x45fa540: '488b7c2460',            # rdi = item                     key
    0x45fa600: '488b7c2458',            # rdi = item+8                   value
    0x46f3ab5: 'c6043022',              # closing '"' of the key
    # D value 0x3674da0
    0x3674dbf: '4c8b2f',                # a = [+0x0]
    0x3674dc2: '4c8b7f08',              # c = [+0x8]
    0x3674de7: 'c604017b',              # '{'
    0x3674f47: '4883c308',              # add rbx,0x8                    c
    # integer writers
    0x37be79e: '41bc14000000',          # 20-digit buffer
    0x37be7a4: '4881fe10270000',        # cmp rsi,0x2710
    0x4301951: 'b814000000',            # 20-digit buffer
    0x4301968: '49b84b598638d6c56d34',  # movabs r8,0x346dc5d63886594b
    0x46ef431: 'b80a000000',            # 10-digit buffer
    0x46ef447: 'ba5917b7d1',            # mov edx,0xd1b71759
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
    _exact_dict(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(D_ITEMS, "d items", 1 << 512, -(1 << 512))
    _exact_int(D_KEY, "d key", 1 << 512, -(1 << 512))
    _exact_int(D_VALUE, "d value", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(F_STRUCT, "f struct", 1 << 512, -(1 << 512))
    _exact_int(I64_WRITER, "i64 writer", 1 << 512, -(1 << 512))
    _exact_dict(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_path(PACKET, "packet")
    _exact_int(PP_ITEMS, "pp items", 1 << 512, -(1 << 512))
    _exact_int(PP_VALUE, "pp value", 1 << 512, -(1 << 512))
    _exact_str(RELATIVE, "relative")
    _exact_tuple(RIP, "rip")
    _exact_pinned(RIP, "rip")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(U32_M, "u32 m", 1 << 512, -(1 << 512))
    _exact_int(U64_E, "u64 e", 1 << 512, -(1 << 512))
    _exact_int(U64_KEY, "u64 key", 1 << 512, -(1 << 512))

def read_va(data, va, size):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    hits = [s for s in sections(data)
            if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(hits) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = hits[0]['offset'] + va - hits[0]['address']
    return data[off:off + size]


def rip_target(data, va, prefix, length):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    if type(prefix) not in (bytes, bytearray, memoryview):
        raise ValueError("prefix must be an exact byte buffer")
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    raw = read_va(data, va, length)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    return va + length + struct.unpack_from('<i', raw, len(prefix))[0]


def bind(data):
    _exact_image_data(data, "data")
    _exact_tables()
    for va, expect in FIXED.items():
        if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
            raise ValueError(f'instruction at {va:#x} changed')
    for va, (target, name) in NAMES.items():
        if rip_target(data, va, b'\x48\x8d\x35', 7) != target:
            raise ValueError(f'name load at {va:#x} changed')
        if read_va(data, target, 1) != name:
            raise ValueError(f'field name at {target:#x} changed')
    for va, target in CALLS.items():
        if rip_target(data, va, b'\xe8', 5) != target:
            raise ValueError(f'call at {va:#x} changed')
    for va, prefix, length, target in RIP:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va in (U64_KEY, U64_E, U32_M):
        if b'\xf7\xd9' in read_va(data, va, 0x20):
            raise ValueError(f'unsigned formatter {va:#x} gained a negate')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'p_p_item': {
            'writer': hex(PP_ITEMS),
            'size': '0x48',
            'shape': '[key, value]',
            'key': {'offset': '+0x0', 'type': 'u64', 'writer': hex(U64_KEY)},
            'value': {'offset': '+0x8', 'writer': hex(PP_VALUE)},
        },
        'p_p_value_fields': {
            's': {'offset': '+0x10', 'type': 'i64', 'writer': hex(I64_WRITER), 'skip': 'value == 0'},
            'l': {'offset': '+0x0', 'type': 'tagged (dword tag +0x0, payload +0x4)', 'writer': '0x420a0d0',
                  'skip': 'dword +0x0 == 0 and dword +0x4 == 0x14'},
            'M': {'offset': '+0x38', 'type': 'u32', 'writer': '0x4648d30 -> ' + hex(U32_M), 'skip': 'value == 0x14'},
            'f': {'offset': '+0x18', 'type': 'struct {a, o, c}', 'writer': hex(F_STRUCT),
                  'skip': '+0x18, +0x20 and +0x28 all 0'},
            'e': {'offset': '+0x30', 'type': 'u64', 'writer': '0x4649110 -> ' + hex(U64_E), 'skip': 'value == 0'},
        },
        'f_fields': {
            'a': {'offset': '+0x0', 'type': 'i64', 'skip': 'value == 0'},
            'o': {'offset': '+0x8', 'type': 'i64', 'skip': 'value == 0'},
            'c': {'offset': '+0x10', 'type': 'i64', 'skip': 'value == 0'},
        },
        'd_item': {
            'writer': hex(D_ITEMS),
            'size': '0x18',
            'shape': '[key, value]',
            'key': {'offset': '+0x0', 'type': 'quoted string from Display 0x44dbf10 (date slot 0x64e1158)',
                    'writer': hex(D_KEY)},
            'value': {'offset': '+0x8', 'writer': hex(D_VALUE)},
        },
        'd_value_fields': {
            'a': {'offset': '+0x0', 'type': 'u64', 'writer': '0x465f980', 'skip': 'value == 0'},
            'c': {'offset': '+0x8', 'type': 'u64', 'writer': '0x465f980', 'skip': 'value == 0'},
        },
        'integer_writers': {
            hex(U64_KEY): 'unsigned 20-digit (u64)',
            hex(U64_E): 'unsigned 20-digit (u64)',
            hex(U32_M): 'unsigned 10-digit (u32)',
            hex(I64_WRITER): 'signed (i64), from #6223',
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path_or_text(output, "output")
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
    if type(argv) is not list or any(type(_a) is not str for _a in argv):
        raise ValueError("argv must be an exact list of exact text")
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('p_p_value=' + ','.join(result['p_p_value_fields'])
          + ' d_value=' + ','.join(result['d_value_fields']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
