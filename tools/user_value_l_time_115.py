#!/usr/bin/env python3
"""Node #115: per-user value field `l` is read as a formatted date and time string.

Open PR #6239 showed that the first per-user value visitor 0x1a212f0 reads
field `l` through 0x17ce890 and passes the 4-byte name `Time`. Open PR #6582
showed the same for the second visitor 0x30bcb40, which reads `l` through
0x2f6fa30. This tool checks what those two decoders do with the value.

1. Both visitors call their `l` decoder with the name `Time` (0x459f78,
   length 4): 0x1a221f0 calls 0x17ce890, 0x30bd6cf calls 0x2f6fa30.
2. Both decoders have an unwind extent of 0xa00 bytes. At offset 0x10 each
   compares the name length with 10 and the name with `_ExtStruct`, the
   MessagePack extension newtype name. `Time` is not that name, so `Time` is
   the newtype name the caller passes, not a value.
3. At offset 0x150 each decoder reads the value through slot 0x64dfec0. The
   slot has one R_X86_64_RELATIVE relocation, to the reader 0x14b93c0.
4. 0x14b93c0 dispatches markers 0xc0..0xe0 through the table 0x463358. The
   f32 marker 0xca goes to 0x14b93e5, which reads 4 bytes and calls
   0x155d7e0. That function widens the float, stores tag 3 (an unexpected
   float) and passes the expected-text vtable 0x63fe1f0.
5. The entry 0x63fe208 (vtable + 0x18) has one R_X86_64_RELATIVE relocation,
   to 0x1560950. That function loads 0x457c60 with length 0x20: the text
   `a formatted date and time string`.

So an f32 in field `l` is rejected, and the error says the field expects a
formatted date and time string. Other markers (f64, strings, integers) are
not covered here.

The tool only compares fixed bytes at fixed addresses, branch and call
targets, RIP-relative references, relocations, function extents from
.eh_frame_hdr, and strings. The captured binary is not executed. objdump and
readelf are not started. Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections, unwind_index

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-user-value-l-time-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

FIRST_VISITOR = 0x1a212f0
SECOND_VISITOR = 0x30bcb40
FIRST_L = 0x17ce890
SECOND_L = 0x2f6fa30
DECODER_EXTENT = 0xa00
NAME_TIME = 0x459f78
SLOT = 0x64dfec0
READER = 0x14b93c0
TABLE = 0x463358
F32_ARM = 0x14b93e5
F32_VISIT = 0x155d7e0
EXPECTED_VTABLE = 0x63fe1f0
EXPECTED_ENTRY = 0x63fe208
EXPECTED_FN = 0x1560950
EXPECTED_TEXT = 0x457c60
TEXT = b'a formatted date and time string'

# Same bytes at these offsets of both decoders.
DECODER_PINS = {   # offset -> (bytes, meaning)
    0x10: ('4883f90a', 'name length compared with 10'),
    0x16: ('48b85f45787453747275', "name compared with '_ExtStru'"),
    0x27: ('4881f163740000', "name compared with 'ct'"),
    0x150: ('ff15', 'value read through a slot'),
}
PINS = {   # address -> (bytes, meaning)
    0x14b93c5: ('418d8040ffffff83f820', 'marker range 0xc0..0xe0'),
    0x155d7e8: ('f30f5ac0', 'f32 widened to f64'),
    0x155d7f2: ('c644243803', 'unexpected float (tag 3)'),
    0x1560962: ('ba20000000', 'expected text length 0x20'),
}
# call site -> (caller function, decoder)
CALLS = {0x1a221f0: (FIRST_VISITOR, FIRST_L), 0x30bd6cf: (SECOND_VISITOR, SECOND_L)}
# lea site -> target
LEAS = {0x1a221e9: NAME_TIME, 0x30bd6c8: NAME_TIME, 0x14b93d5: TABLE,
        0x155d801: EXPECTED_VTABLE, 0x156095b: EXPECTED_TEXT}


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
    _exact_int(DECODER_EXTENT, "decoder extent", 1 << 512, -(1 << 512))
    _exact_dict(DECODER_PINS, "decoder pins")
    _exact_pinned(DECODER_PINS, "decoder pins")
    _exact_int(EXPECTED_ENTRY, "expected entry", 1 << 512, -(1 << 512))
    _exact_int(EXPECTED_FN, "expected fn", 1 << 512, -(1 << 512))
    _exact_int(EXPECTED_TEXT, "expected text", 1 << 512, -(1 << 512))
    _exact_int(EXPECTED_VTABLE, "expected vtable", 1 << 512, -(1 << 512))
    _exact_int(F32_ARM, "f32 arm", 1 << 512, -(1 << 512))
    _exact_int(F32_VISIT, "f32 visit", 1 << 512, -(1 << 512))
    _exact_int(FIRST_L, "first l", 1 << 512, -(1 << 512))
    _exact_int(FIRST_VISITOR, "first visitor", 1 << 512, -(1 << 512))
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(NAME_TIME, "name time", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_int(READER, "reader", 1 << 512, -(1 << 512))
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SECOND_L, "second l", 1 << 512, -(1 << 512))
    _exact_int(SECOND_VISITOR, "second visitor", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(SLOT, "slot", 1 << 512, -(1 << 512))
    _exact_int(TABLE, "table", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_bytes(TEXT, "text")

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


def rel_target(data, va, length):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    return va + length + struct.unpack('<i', read_va(data, va + length - 4, 4))[0]


def relocation(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    rela = [s for s in sections(data) if s['name'] == '.rela.dyn']
    if len(rela) != 1 or rela[0]['size'] % 24:
        raise ValueError('invalid relocation table')
    hits = []
    for off in range(rela[0]['offset'], rela[0]['offset'] + rela[0]['size'], 24):
        where, info, addend = struct.unpack_from('<QQq', data, off)
        if where == slot:
            hits.append((info, addend))
    if len(hits) != 1 or hits[0][0] != 8:
        raise ValueError(f'slot {slot:#x} has no single relative relocation')
    return hits[0][1]


def pin_check(data):
    _exact_image_data(data, "data")
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')
    for func in (FIRST_L, SECOND_L):
        for off, (want, meaning) in DECODER_PINS.items():
            raw = bytes.fromhex(want)
            if read_va(data, func + off, len(raw)) != raw:
                raise ValueError(f'decoder {func:#x} offset {off:#x} changed ({meaning})')


def calls(data):
    _exact_image_data(data, "data")
    out = {}
    for site, (_, target) in CALLS.items():
        if read_va(data, site, 1) != b'\xe8' or rel_target(data, site, 5) != target:
            raise ValueError(f'call at {site:#x} is not to {target:#x}')
        out[hex(site)] = hex(target)
    for site in (0x1a221d9, 0x30bd6b8):
        if read_va(data, site, 5) != bytes.fromhex('b904000000'):
            raise ValueError(f'name length at {site:#x} is not 4')
    return out


def leas(data):
    _exact_image_data(data, "data")
    for site, target in LEAS.items():
        if read_va(data, site, 3)[1:2] != b'\x8d' or rel_target(data, site, 7) != target:
            raise ValueError(f'lea at {site:#x} is not to {target:#x}')
    if read_va(data, NAME_TIME, 4) != b'Time':
        raise ValueError(f'string at {NAME_TIME:#x} is not Time')
    if read_va(data, EXPECTED_TEXT, len(TEXT)) != TEXT:
        raise ValueError(f'string at {EXPECTED_TEXT:#x} is not the expected text')


def value_path(data):
    _exact_image_data(data, "data")
    for func in (FIRST_L, SECOND_L):
        if rel_target(data, func + 0x150, 6) != SLOT:
            raise ValueError(f'decoder {func:#x} value read is not through slot {SLOT:#x}')
    if relocation(data, SLOT) != READER:
        raise ValueError(f'slot {SLOT:#x} is not relocated to {READER:#x}')
    entry = TABLE + 4 * (0xca - 0xc0)
    if TABLE + struct.unpack('<i', read_va(data, entry, 4))[0] != F32_ARM:
        raise ValueError(f'table entry for 0xca is not {F32_ARM:#x}')
    if read_va(data, 0x14b9412, 1) != b'\xe8' or rel_target(data, 0x14b9412, 5) != F32_VISIT:
        raise ValueError(f'f32 arm does not call {F32_VISIT:#x}')
    if relocation(data, EXPECTED_ENTRY) != EXPECTED_FN:
        raise ValueError(f'entry {EXPECTED_ENTRY:#x} is not relocated to {EXPECTED_FN:#x}')


def extents(data):
    _exact_image_data(data, "data")
    _, entries = unwind_index(data)
    starts = [e['start'] for e in entries]
    size = {}
    for func in (FIRST_L, SECOND_L, READER, F32_VISIT, EXPECTED_FN, FIRST_VISITOR, SECOND_VISITOR):
        i = bisect.bisect_left(starts, func)
        if i == len(starts) or starts[i] != func:
            raise ValueError(f'no unwind entry starts at {func:#x}')
        size[func] = entries[i]['next_index_upper_bound'] - func
    for func in (FIRST_L, SECOND_L):
        if size[func] != DECODER_EXTENT:
            raise ValueError(f'decoder {func:#x} extent is not {DECODER_EXTENT:#x}')
    for site, (func, _) in CALLS.items():
        if not func <= site < func + size[func]:
            raise ValueError(f'site {site:#x} is not in function {func:#x}')
    return {hex(f): hex(s) for f, s in size.items()}


def bind(data):
    _exact_image_data(data, "data")
    _exact_tables()
    pin_check(data)
    leas(data)
    value_path(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'callers': calls(data),
        'newtype_name': 'Time',
        'decoders': {hex(FIRST_L): '#6239', hex(SECOND_L): '#6582'},
        'decoder_checks': {hex(off): m for off, (_, m) in sorted(DECODER_PINS.items())},
        'value_read': {'slot': hex(SLOT), 'reader': hex(READER), 'offset_in_decoder': '0x150'},
        'f32': {'table': hex(TABLE), 'arm': hex(F32_ARM), 'visit': hex(F32_VISIT),
                'unexpected_tag': 3, 'expected_vtable': hex(EXPECTED_VTABLE),
                'expected_fn': hex(EXPECTED_FN)},
        'expected_text': TEXT.decode(),
        'not_covered': ['f64 and other markers', 'field u'],
        'extents': extents(data),
        'pins': len(PINS) + 2 * len(DECODER_PINS),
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
    print(f"pins={result['pins']} text={result['expected_text']!r}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
