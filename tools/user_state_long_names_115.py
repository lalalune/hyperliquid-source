#!/usr/bin/env python3
"""Long field names for the node #115 position item and its f struct (stage 109).

Continues open PRs #6224 (position item {s, l, M, f, e} and f = {a, o, c})
and #6226 (field l = enum Leverage). Those PRs read the serde writers, which
use only one-letter keys. This tool reads the Debug formatters of the same
types, which carry the Rust field names, and binds them to the serde keys by
field offset:

1. the position item Debug body 0x44dbc30 calls slot 0x64e1ef0 (0x167f960,
   a five-field Debug helper; the name is an inference from the call shape)
   with the struct name "Position" and five (name, value, vtable) groups.
   The tool decodes the argument pushes and reads each field name, the
   value offset from the item base and the vtable size;
2. the position JSON writer 0x448ae20 (from #6224/#6226) writes the keys
   s, l, M, f and e from the same five offsets;
3. the f vtable's Debug body 0x44e85c0 writes "CumFunding" with three
   fields at +0x0, +0x8 and +0x10; the f writer 0x448b410 writes a, o and c
   from the same offsets;
4. the l vtable's Debug body 0x44e7cc0 writes "Isolated" {leverage +0x4,
   raw_usd +0x8} for tag 1 and "Cross" otherwise, the same names as the
   serde alias tables 0x6483c28/0x6483c68 that #6226 read.

The per-user value {u, p, D, l, S, r}, S {s, r} and D {a, c} are not bound:
no Debug formatter that names them was found (see the README limits).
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
from freeze_snapshot_115 import fixed, frame, read_va, relative_relocations, rip_target, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-user-state-long-names-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

POSITION_DEBUG = 0x44dbc30
FIELD5_SLOT, FIELD5 = 0x64e1ef0, 0x167f960
FIELD_SLOT, FIELD = 0x64dfad0, 0x167d950
POSITION_JSON = 0x448ae20
CUM_JSON = 0x448b410
CUM_DEBUG = 0x44e85c0
LEVERAGE_DEBUG = 0x44e7cc0
LEVERAGE_JSON = 0x420a0d0

# The argument set-up and call in the Position Debug body.
POSITION_WINDOW = (0x44dbc3e, 0x44dbcd7)

FIXED = {
    # Position Debug body: item base r10 = **rdi
    0x44dbc3e: '488b0f',                # mov rcx, [rdi]
    0x44dbc41: '4c8b11',                # mov r10, [rcx]
    # Position JSON writer 0x448ae20 (rbx = item)
    0x448ae2e: '4889fb',                # mov rbx, rdi
    0x448ae59: '4c8b7310',              # mov r14, [rbx+0x10]             (s)
    0x448af6c: '4c89f6',                # mov rsi, r14                    (s value)
    0x448afd6: '4889df',                # mov rdi, rbx                    (l at +0x0)
    0x448affb: '488d4b38',              # lea rcx, [rbx+0x38]             (M)
    0x448b08e: '488d7b18',              # lea rdi, [rbx+0x18]             (f)
    0x448b0ef: '4883c330',              # add rbx, 0x30                   (e)
    0x448b104: '4889d9',                # mov rcx, rbx                    (e value)
    # f JSON writer 0x448b410 (rdi = f)
    0x448b42f: '4c8b27',                # mov r12, [rdi]                  (a)
    0x448b432: '488b4f08',              # mov rcx, [rdi+0x8]
    0x448b436: '488b4710',              # mov rax, [rdi+0x10]
    0x448b440: '4889442418',            # mov [rsp+0x18], rax             (c)
    0x448b44f: '48894c2420',            # mov [rsp+0x20], rcx             (o)
    0x448b518: '4c89e6',                # mov rsi, r12                    (a value)
    0x448b524: '4c8b742420',            # mov r14, [rsp+0x20]             (o value)
    0x448b584: '4c89f6',                # mov rsi, r14
    0x448b590: '4c8b742418',            # mov r14, [rsp+0x18]             (c value)
    0x448b5ec: '4c89f6',                # mov rsi, r14
    # CumFunding Debug body 0x44e85c0 (r15 = rdi = f)
    0x44e85d0: '4989ff',                # mov r15, rdi
    0x44e85d3: '488d5f08',              # lea rbx, [rdi+0x8]
    0x44e85d7: '488d4710',              # lea rax, [rdi+0x10]
    0x44e85db: '4889442418',            # mov [rsp+0x18], rax
    0x44e85ee: 'ba0a000000',            # mov edx, 10                     ("CumFunding")
    0x44e861e: 'ba08000000',            # mov edx, 8
    0x44e8626: '4c89f9',                # mov rcx, r15                    (+0x0)
    0x44e8636: 'ba0a000000',            # mov edx, 10
    0x44e863e: '4889d9',                # mov rcx, rbx                    (+0x8)
    0x44e8655: '488d4c2418',            # lea rcx, [rsp+0x18]             (+0x10, by reference)
    0x44e865a: 'ba0c000000',            # mov edx, 12
    0x44e862c: '41ffd5',                # call r13
    0x44e8644: '41ffd5',                # call r13
    0x44e8662: '41ffd5',                # call r13
    # Leverage Debug body 0x44e7cc0
    0x44e7cce: '833f01',                # cmp dword [rdi], 1
    0x44e7cd1: '0f8593000000',          # jne 0x44e7d6a                   (Cross)
    0x44e7cd7: '4c8d7704',              # lea r14, [rdi+0x4]
    0x44e7cdb: '4883c708',              # add rdi, 0x8
    0x44e7cf2: 'ba08000000',            # mov edx, 8                      ("Isolated")
    0x44e7d22: 'ba08000000',            # mov edx, 8                      ("leverage")
    0x44e7d2a: '4c89f1',                # mov rcx, r14                    (+0x4)
    0x44e7d3e: '488d4c2430',            # lea rcx, [rsp+0x30]             (+0x8, by reference)
    0x44e7d43: 'ba07000000',            # mov edx, 7                      ("raw_usd")
    0x44e7d6a: '4883c704',              # add rdi, 0x4                    (Cross payload)
    0x44e7d85: 'ba05000000',            # mov edx, 5                      ("Cross")
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x44dbcd7, b'\xff\x15', 6, FIELD5_SLOT),
    (0x448af18, b'\x48\x8d\x35', 7, 0x7d082f),   # "s"
    (0x448af87, b'\x48\x8d\x35', 7, 0x7d0946),   # "l"
    (0x448afdc, b'\xe8', 5, LEVERAGE_JSON),
    (0x448afff, b'\x48\x8d\x35', 7, 0x7d13c1),   # "M"
    (0x448b06d, b'\x48\x8d\x35', 7, 0x7d13cd),   # "f"
    (0x448b0c3, b'\xe8', 5, CUM_JSON),
    (0x448b0f3, b'\x48\x8d\x35', 7, 0x7d0bd9),   # "e"
    (0x448b4c5, b'\x48\x8d\x35', 7, 0x7d098e),   # "a"
    (0x448b52e, b'\x48\x8d\x35', 7, 0x7d0929),   # "o"
    (0x448b59a, b'\x48\x8d\x35', 7, 0x7d0c8d),   # "c"
    (0x44e85e7, b'\x48\x8d\x35', 7, 0x7d2578),   # "CumFunding"
    (0x44e8604, b'\x48\x8d\x35', 7, 0x459428),   # "all_time"
    (0x44e8612, b'\x4c\x8b\x2d', 7, FIELD_SLOT),
    (0x44e862f, b'\x48\x8d\x35', 7, 0x7d2582),   # "since_open"
    (0x44e8647, b'\x48\x8d\x35', 7, 0x7d258c),   # "since_change"
    (0x44e7ceb, b'\x48\x8d\x35', 7, 0x459480),   # "Isolated"
    (0x44e7d08, b'\x48\x8d\x35', 7, 0x458f18),   # "leverage"
    (0x44e7d16, b'\x4c\x8b\x3d', 7, FIELD_SLOT),
    (0x44e7d30, b'\x48\x8d\x35', 7, 0x7d3347),   # "raw_usd"
    (0x44e7d7e, b'\x48\x8d\x35', 7, 0x7d3342),   # "Cross"
)
RELOCATIONS = {FIELD5_SLOT: FIELD5, FIELD_SLOT: FIELD}
STRINGS = {
    0x7d082f: b's', 0x7d0946: b'l', 0x7d13c1: b'M', 0x7d13cd: b'f', 0x7d0bd9: b'e',
    0x7d098e: b'a', 0x7d0929: b'o', 0x7d0c8d: b'c',
    0x7d2578: b'CumFunding', 0x459428: b'all_time', 0x7d2582: b'since_open',
    0x7d258c: b'since_change', 0x459480: b'Isolated', 0x458f18: b'leverage',
    0x7d3347: b'raw_usd', 0x7d3342: b'Cross',
}
# Serde key -> item offset, from the writers pinned above.
POSITION_KEYS = {'s': 0x10, 'l': 0x0, 'M': 0x38, 'f': 0x18, 'e': 0x30}
CUM_KEYS = {'a': 0x0, 'o': 0x8, 'c': 0x10}
POSITION_DEBUG_NAMES = {0x10: 'szi', 0x0: 'leverage', 0x38: 'margin_table_id', 0x18: 'cum_funding', 0x30: 'entry_ntl'}
CUM_DEBUG_FIELDS = (('all_time', 0x0), ('since_open', 0x8), ('since_change', 0x10))

REG = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
       'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')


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
    _exact_int(CUM_DEBUG, "cum debug", 1 << 512, -(1 << 512))
    _exact_tuple(CUM_DEBUG_FIELDS, "cum debug fields")
    _exact_pinned(CUM_DEBUG_FIELDS, "cum debug fields")
    _exact_int(CUM_JSON, "cum json", 1 << 512, -(1 << 512))
    _exact_dict(CUM_KEYS, "cum keys")
    _exact_pinned(CUM_KEYS, "cum keys")
    _exact_int(FIELD, "field", 1 << 512, -(1 << 512))
    _exact_int(FIELD5, "field5", 1 << 512, -(1 << 512))
    _exact_int(FIELD5_SLOT, "field5 slot", 1 << 512, -(1 << 512))
    _exact_int(FIELD_SLOT, "field slot", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(LEVERAGE_DEBUG, "leverage debug", 1 << 512, -(1 << 512))
    _exact_int(LEVERAGE_JSON, "leverage json", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(POSITION_DEBUG, "position debug", 1 << 512, -(1 << 512))
    _exact_dict(POSITION_DEBUG_NAMES, "position debug names")
    _exact_pinned(POSITION_DEBUG_NAMES, "position debug names")
    _exact_int(POSITION_JSON, "position json", 1 << 512, -(1 << 512))
    _exact_dict(POSITION_KEYS, "position keys")
    _exact_pinned(POSITION_KEYS, "position keys")
    _exact_tuple(POSITION_WINDOW, "position window")
    _exact_pinned(POSITION_WINDOW, "position window")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_tuple(REG, "reg")
    _exact_pinned(REG, "reg")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")

def decode_field5(data):
    """Decode the Position Debug argument set-up into (struct name, fields).

    Only the encodings in the pinned window are accepted; any other byte stops
    the decode. Register values are ('const', va), ('item', off), ('ref', off)
    or ('imm', n)."""
    _exact_image_data(data, "data")
    start, end = POSITION_WINDOW
    code = read_va(data, start, end - start + 6)
    regs, stack, spill, i = {}, [], None, 0
    while start + i < end:
        b = code[i:i + 7]
        rex = b[0] if 0x40 <= b[0] <= 0x4f else 0
        j = 1 if rex else 0
        op = b[j]
        if op == 0x8d and b[j + 1] & 0xc7 == 0x05:          # lea r, [rip+d32]
            r = ((rex & 4) << 1) | (b[j + 1] >> 3 & 7)
            regs[REG[r]] = ('const', start + i + j + 6 + struct.unpack_from('<i', b, j + 2)[0])
            i += j + 6
        elif op == 0x8d and b[j + 1] >> 6 == 1 and b[j + 1] & 7 != 4:  # lea r, [base+d8]
            r = ((rex & 4) << 1) | (b[j + 1] >> 3 & 7)
            base = REG[((rex & 1) << 3) | (b[j + 1] & 7)]
            if base != 'r10':
                raise ValueError(f'unexpected base at {start + i:#x}')
            regs[REG[r]] = ('item', b[j + 2])
            i += j + 3
        elif b[:5] == bytes.fromhex('4c8d742408'):           # lea r14, [rsp+8] -> spilled slot
            regs['r14'] = ('ref', spill)
            i += 5
        elif b[:4] == bytes.fromhex('48890c24'):             # mov [rsp], rcx
            spill = regs['rcx'][1]
            i += 4
        elif b[:3] in (bytes.fromhex('488b0f'), bytes.fromhex('4c8b11'),
                       bytes.fromhex('4889c7')) or b[:4] == bytes.fromhex('4883ec08'):
            i += 3 if b[:3] != bytes.fromhex('4883ec') else 4
        elif op == 0xba and not rex:                          # mov edx, imm32
            regs['rdx'] = ('imm', struct.unpack_from('<I', b, 1)[0])
            i += 5
        elif rex == 0x41 and op == 0xb8:                      # mov r8d, imm32
            regs['r8'] = ('imm', struct.unpack_from('<I', b, 2)[0])
            i += 6
        elif op == 0x6a and not rex:                          # push imm8
            stack.append(('imm', b[1]))
            i += 2
        elif 0x50 <= op <= 0x57 and rex in (0, 0x41):         # push r
            name = REG[((rex & 1) << 3) | (op - 0x50)]
            stack.append(('item', 0) if name == 'r10' else regs[name])
            i += j + 1
        else:
            raise ValueError(f'unexpected instruction at {start + i:#x}')
    args = [regs['rcx'], regs['r8'], regs['r9']] + stack[::-1]
    if regs['rsi'][0] != 'const' or regs['rdx'][0] != 'imm' or len(args) != 20:
        raise ValueError('Position Debug arguments changed')
    name = read_va(data, regs['rsi'][1], regs['rdx'][1]).decode()
    fields = []
    for k in range(5):
        fname, flen, value, vtable = args[4 * k: 4 * k + 4]
        if fname[0] != 'const' or flen[0] != 'imm' or vtable[0] != 'const' or value[0] not in ('item', 'ref'):
            raise ValueError('Position Debug field %d changed' % k)
        size = struct.unpack('<Q', read_va(data, vtable[1] + 8, 8))[0]
        fields.append({'name': read_va(data, fname[1], flen[1]).decode(), 'offset': value[1],
                       'by_reference': value[0] == 'ref', 'vtable': vtable[1], 'size': size})
    return name, fields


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
    for va, owner in ((0x44dbcd7, POSITION_DEBUG), (0x448b0ef, POSITION_JSON), (0x448b5ec, CUM_JSON),
                      (0x44e8662, CUM_DEBUG), (0x44e7d7e, LEVERAGE_DEBUG)):
        if frame(fdes, va) != owner:
            raise ValueError(f'{va:#x} left its function')

    name, fields = decode_field5(data)
    if name != 'Position':
        raise ValueError('Position Debug struct name changed')
    by_offset = {f['offset']: f for f in fields}
    if len(by_offset) != 5 or set(by_offset) != set(POSITION_KEYS.values()):
        raise ValueError('Position Debug offsets do not match the serde writer')
    if {off: f['name'] for off, f in by_offset.items()} != POSITION_DEBUG_NAMES:
        raise ValueError('Position Debug field names changed')
    vt_fmt = {f['name']: rel.get(f['vtable'] + 0x18) for f in fields}
    if vt_fmt['leverage'] != LEVERAGE_DEBUG or vt_fmt['cum_funding'] != CUM_DEBUG:
        raise ValueError('field vtables changed')
    calls = slot_calls(data, FIELD5_SLOT)

    position = {key: {'long': by_offset[off]['name'], 'offset': hex(off), 'debug_value_size': by_offset[off]['size']}
                for key, off in POSITION_KEYS.items()}
    cum = {key: {'long': dict((o, n) for n, o in CUM_DEBUG_FIELDS)[off], 'offset': hex(off)}
           for key, off in CUM_KEYS.items()}
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'user-state',
        'position_item': {
            'debug_body': hex(POSITION_DEBUG),
            'debug_struct_name': name,
            'debug_call': '0x44dbcd7 via slot %s -> %s (five-field Debug helper; inference from the call shape)'
                          % (hex(FIELD5_SLOT), hex(FIELD5)),
            'debug_fields_in_order': [{'name': f['name'], 'offset': hex(f['offset']), 'by_reference': f['by_reference'],
                                       'vtable': hex(f['vtable']), 'vtable_size': f['size'],
                                       'vtable_fmt': hex(rel.get(f['vtable'] + 0x18, 0))} for f in fields],
            'serde_writer': hex(POSITION_JSON),
            'short_to_long': position,
        },
        'f_struct': {
            'debug_body': '%s (vtable fmt of the cum_funding field)' % hex(CUM_DEBUG),
            'debug_struct_name': 'CumFunding',
            'serde_writer': '%s (called at 0x448b0c3 with rdi = item + 0x18)' % hex(CUM_JSON),
            'short_to_long': cum,
        },
        'leverage_cross_check': {
            'debug_body': '%s (vtable fmt of the leverage field)' % hex(LEVERAGE_DEBUG),
            'tag_1': 'Isolated {leverage: +0x4, raw_usd: +0x8}',
            'other_tag': 'Cross(+0x4)',
            'serde_aliases_6226': {'l': 'leverage', 'u': 'raw_usd', 'C': 'Cross', 'I': 'Isolated'},
        },
        'field5_slot_calls': [hex(v) for v in calls],
        'not_bound': ['per-user value {u, p, D, l, S, r}', 'S {s, r}', 'D {a, c}'],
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
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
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
    table = {k: v['long'] for k, v in result['position_item']['short_to_long'].items()}
    table.update({'f.' + k: v['long'] for k, v in result['f_struct']['short_to_long'].items()})
    print('position %s' % table)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
