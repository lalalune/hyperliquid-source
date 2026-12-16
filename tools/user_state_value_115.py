#!/usr/bin/env python3
"""Bind the node #115 per-user state value written for each user_to_state entry.

Continues #6221. Clearinghouse.user_states.user_to_state writes each entry as a
[key, value] pair, and the value goes through the pretty JSON serializer
0x3beac00. This tool binds, from the bytes:

1. the six fields 0x3beac00 writes, each skipped when it holds its default:
   u (+0x48) i64, p (+0x0) struct, D (+0x28) sequence, l (+0x68) date-time,
   S (+0x50) struct, r (+0x60) u64;
2. the p struct (0x4206910): p (+0x0) a two-slice sequence of 0x48-byte items
   and n (+0x20) u64;
3. the D sequence (0x464d090): a two-slice sequence of 0x18-byte items;
4. the S struct (0x36752b0): s (+0x0) u64 and r (+0x8) u64;
5. the integer writers: 0x41d5380 negates negative inputs (signed), 0x46ef580
   does not (unsigned);
6. the l writer: core::fmt::write with Display 0x46dd720, which calls the date
   slot 0x64e1158 and then writes 'T'.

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
PACKET = ROOT / 'research/work-items/RE-008-user-state-value-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

VALUE = 0x3beac00
P_STRUCT = 0x4206910
D_SEQ = 0x464d090
S_STRUCT = 0x36752b0
I64_WRITER = 0x41d5380
U64_FORMAT = 0x46ef580
L_WRITER = 0x4592eb0
L_DISPLAY = 0x46dd720

# (va, name bytes) for each field-name load: lea rsi,[rip+d] then mov edx,1
NAMES = {
    0x3bead84: (0x7ba759, b'u'),
    0x3beae25: (0x7b9bbb, b'p'),
    0x3beaec0: (0x7bad69, b'D'),
    0x3beaf05: (0x7b9af7, b'l'),
    0x3beaf93: (0x7bad6a, b'S'),
    0x3beb013: (0x7b9b44, b'r'),
    0x42069fe: (0x7c828e, b'p'),
    0x4206a37: (0x7c89f4, b'n'),
    0x367531e: (0x79cc47, b's'),
    0x367545b: (0x79c5d3, b'r'),
}
# direct calls: (call va, target)
CALLS = {
    0x3beaddf: I64_WRITER,   # u
    0x3beae7e: P_STRUCT,     # p
    0x3beaed4: D_SEQ,        # D
    0x3beaf6f: L_WRITER,     # l
    0x3beafe9: S_STRUCT,     # S
    0x3beb027: 0x465f980,    # r
    0x4206a12: 0x46649a0,    # p.p
    0x4206a4b: 0x4648c20,    # p.n
    0x4648c70: U64_FORMAT,   # p.n value
    0x465f9d0: U64_FORMAT,   # r value
    0x3675330: 0x465f980,    # S.s
    0x367546d: 0x4654de0,    # S.r
    0x4654e2f: U64_FORMAT,   # S.r value
    0x4664aab: 0x4634470,    # p.p sequence
    0x464d19b: 0x45fa240,    # D sequence
}
# rip-relative loads: (va, prefix, length, target)
RIP = (
    (0x4592f05, b'\x48\x8d\x05', 7, L_DISPLAY),
    (0x4592f27, b'\xff\x15', 6, 0x64df6f0),
    (0x46dd733, b'\xff\x15', 6, 0x64e1158),
)
FIXED = {
    0x3beac14: '488b4748',          # mov rax,[rdi+0x48]         u
    0x3bead75: '4885ff',            # test rdi,rdi               skip u when 0
    0x3beac5b: '498d7d28',          # lea rdi,[r13+0x28]         D
    0x3beac88: 'b91a40f600',        # mov ecx,0xf6401a           l default date
    0x3beac9f: '490b4d50',          # or rcx,[r13+0x50]          S non-zero
    0x3beacc2: '498b4d60',          # mov rcx,[r13+0x60]         r
    0x3beaf26: '498d5d68',          # lea rbx,[r13+0x68]         l
    0x3beafb4: '498d7d50',          # lea rdi,[r13+0x50]         S
    0x3beb00f: '4983c560',          # add r13,0x60               r
    0x41d5391: '48f7d9',            # neg rcx                    signed
    0x41d5394: '480f48ce',          # cmovs rcx,rsi
    0x46ef580: '53b814000000',      # push rbx; mov eax,0x14     unsigned, no neg
    0x4206a33: '4883c320',          # add rbx,0x20               p.n
    0x4664a54: '488d0cc9',          # lea rcx,[rcx+rcx*8]        0x48 items
    0x4664a58: '488d3cca',          # lea rdi,[rdx+rcx*8]
    0x464d144: '488d0c49',          # lea rcx,[rcx+rcx*2]        0x18 items
    0x464d148: '488d3cca',          # lea rdi,[rdx+rcx*8]
    0x3675457: '4883c308',          # add rbx,0x8                S.r
    0x46dd744: 'be54000000',        # mov esi,'T'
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
    _exact_int(D_SEQ, "d seq", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(I64_WRITER, "i64 writer", 1 << 512, -(1 << 512))
    _exact_int(L_DISPLAY, "l display", 1 << 512, -(1 << 512))
    _exact_int(L_WRITER, "l writer", 1 << 512, -(1 << 512))
    _exact_dict(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_path(PACKET, "packet")
    _exact_int(P_STRUCT, "p struct", 1 << 512, -(1 << 512))
    _exact_str(RELATIVE, "relative")
    _exact_tuple(RIP, "rip")
    _exact_pinned(RIP, "rip")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(S_STRUCT, "s struct", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(U64_FORMAT, "u64 format", 1 << 512, -(1 << 512))
    _exact_int(VALUE, "value", 1 << 512, -(1 << 512))

def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_str(name, "name")
    # A native byte buffer: str/list spellings never alias. No
    # copy: the image is ~106 MB, so return the buffer itself
    # (a multi-byte memoryview is viewed as underlying bytes).
    if isinstance(value, (bytes, bytearray)):
        return value
    if isinstance(value, memoryview):
        return value.cast("B")
    raise ValueError("%s must be a bytes-like buffer" % name)


def _bounded(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    # An address/range argument, not a native field: a spelling
    # that would wrap reads a different location, so refuse it
    # instead of masking.
    if type(value) is not int or value < 0 or value >= (1 << 64):
        raise ValueError("%s must be an exact address" % name)
    return value


def read_va(data, va, size):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    data = _bytes_like(data, "binary image")
    va = _bounded(va, "virtual address")
    size = _bounded(size, "read size")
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
    prefix = _bytes_like(prefix, "instruction prefix")
    length = _bounded(length, "instruction length")
    if len(prefix) > length:
        raise ValueError("instruction prefix longer than length")
    raw = read_va(data, va, length)
    if bytes(raw[:len(prefix)]) != bytes(prefix):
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
    if b'\xf7' in read_va(data, U64_FORMAT, 0x10):
        raise ValueError('unsigned formatter gained a negate')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'value_serializer': hex(VALUE),
        'fields': {
            'u': {'offset': '+0x48', 'type': 'i64', 'writer': hex(I64_WRITER), 'skip': 'value == 0'},
            'p': {'offset': '+0x0', 'type': 'struct {p, n}', 'writer': hex(P_STRUCT), 'skip': 'p.p empty and n == 0'},
            'D': {'offset': '+0x28', 'type': 'two-slice sequence of 0x18-byte items', 'writer': hex(D_SEQ), 'skip': 'empty'},
            'l': {'offset': '+0x68', 'type': 'date-time (date, then T, then time)', 'writer': hex(L_WRITER), 'skip': 'date 0xf6401a and +0x6c == 0 and +0x70 == 0'},
            'S': {'offset': '+0x50', 'type': 'struct {s: u64 +0x0, r: u64 +0x8}', 'writer': hex(S_STRUCT), 'skip': 'both words 0'},
            'r': {'offset': '+0x60', 'type': 'u64', 'writer': '0x465f980', 'skip': 'value == 0'},
        },
        'p_struct': {
            'p': {'offset': '+0x0', 'type': 'two-slice sequence of 0x48-byte items', 'writer': '0x46649a0 -> 0x4634470'},
            'n': {'offset': '+0x20', 'type': 'u64', 'writer': '0x4648c20 -> 0x46ef580'},
        },
        'integer_writers': {
            hex(I64_WRITER): 'signed: neg rcx / cmovs at 0x41d5391',
            hex(U64_FORMAT): 'unsigned: no neg in the first 0x10 bytes',
        },
        'l_display': hex(L_DISPLAY) + ': date slot 0x64e1158, then mov esi,0x54 (T)',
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
    print('fields=' + ','.join(result['fields']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
