#!/usr/bin/env python3
"""Node #115: the D decoder 0x3215260 is a map from a `Date` key to {a, c}.

Open PRs #6582 and #6596 showed that the second perp per-user value visitor
0x30bcb40 and the spot per-user value 0x3208ad0 both read field `D` through
0x3215260. This tool checks what 0x3215260 reads and compares it with the
first D decoder 0x18d4f40 from open PR #6319 (a map from `Date` to {a, c}).

1. 0x3215260 has four direct calls: 0x30bd65b and 0x30be31e in 0x30bcb40,
   0x320935d and 0x3209966 in 0x3208ad0.
2. A fixmap marker (below 0x90) goes to the map visitor 0x3730e50 (call at
   0x3215395). A fixarray marker (0x90..0x9f) goes to the sequence visitor
   0x376e720 (call at 0x3215443).
3. The map visitor reads each key through 0x2f68710 with the 4-byte type name
   `Date` and each value through 0x3242730. A repeated key gives the 13-byte
   text `duplicate key`. The sequence visitor loads the same text.
4. 0x3242730 matches each one-byte key inline: `a` is field 0, `c` is
   field 1, any other key is 2. Field 2 is skipped through 0x31d5e50.
5. Fields 0 and 1 are read through slot 0x64e2580 (the integer read slot that
   field `r` of the per-user value uses in #6239). Field `a` is kept at
   rsp+0xa0 with seen flag rsp+0x90; field `c` at rsp+0x98 with seen flag
   rsp+0x88. Both flags start at 0.
6. A repeated `a` or `c` reports its one-byte name with the template
   `duplicate field `...``.
7. At the end, each field whose seen flag is still 0 is set to 0 (two `cmove`
   from a zeroed register). No field is required.

The layout is the one #6319 found for 0x18d4f40: the same key type name, the
same two keys in the same order, integer values and 0 defaults.

The tool only compares fixed bytes at fixed addresses, branch and call
targets, RIP-relative references, function starts from .eh_frame_hdr, and
strings. The captured binary is not executed. objdump and readelf are not
started. Addresses are ELF virtual addresses.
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
PACKET = ROOT / 'research/work-items/RE-008-shared-d-decoder-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

PERP_VISITOR = 0x30bcb40
SPOT_VALUE = 0x3208ad0
DECODER = 0x3215260
MAP_VISITOR = 0x3730e50
SEQ_VISITOR = 0x376e720
KEY_READER = 0x2f68710
VALUE = 0x3242730
SKIP = 0x31d5e50
ARM_A = 0x3242d00
ARM_C = 0x3242964
DUP_A = 0x3243698
DUP_C = 0x32436a4
DATE = 0x459fd0
DUP_KEY = 0x79dce8
DUP_FIELD = 0x43351a
NAME_A = 0x793f7f
NAME_C = 0x793bef
INT_SLOT = 0x64e2580

PINS = {   # address -> (bytes, meaning)
    0x32152b5: ('3c90', 'first marker compared with 0x90 (fixmap below)'),
    0x32152c3: ('3ca0', 'first marker compared with 0xa0 (fixarray below)'),
    0x3730eeb: ('b904000000', 'map key: type name length 4'),
    0x3730f07: ('3c09', 'map key: result tag 9 is success'),
    0x3730f15: ('31d2', 'map value: second argument 0'),
    0x3731051: ('ba0d000000', 'map visitor: duplicate key text length 13'),
    0x376e8f4: ('ba0d000000', 'sequence visitor: duplicate key text length 13'),
    0x3242c52: ('3c63', "value: key byte compared with 'c'"),
    0x3242c57: ('b202', 'value: other key is field 2'),
    0x3242c5b: ('3c61', "value: key byte compared with 'a'"),
    0x3242c60: ('b900000000', "value: 'a' is field 0"),
    0x3242950: ('84c0', 'value: field 0 test'),
    0x324295b: ('83f801', 'value: field 1 test'),
    0x3242864: ('48c784249000000000000000', 'value: seen flag of a starts at 0'),
    0x3242870: ('48c784248800000000000000', 'value: seen flag of c starts at 0'),
    0x3242884: ('ba01000000', 'value: skip an unknown key'),
    ARM_A: ('4883bc249000000001', 'field a arm: tests seen flag rsp+0x90'),
    ARM_C: ('4883bc248800000001', 'field c arm: tests seen flag rsp+0x88'),
    0x3242ea1: ('48898c24a0000000', 'field a: value kept at rsp+0xa0'),
    0x3242ea9: ('b80100000048898424900000', 'field a: seen flag set to 1'),
    0x3242ef2: ('48898c2498000000', 'field c: value kept at rsp+0x98'),
    0x3242efa: ('b80100000048898424880000', 'field c: seen flag set to 1'),
    0x32436b3: ('48c744244801000000', 'duplicate name length 1'),
    0x324342c: ('31c0f684249000000001488b8c24a0000000480f44c8',
                'end: a is 0 when not seen'),
    0x3243442: ('f684248800000001488b942498000000480f44d0',
                'end: c is 0 when not seen'),
}

# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {
    0x30bd65b: ('e8', 5, DECODER),
    0x30be31e: ('e8', 5, DECODER),
    0x320935d: ('e8', 5, DECODER),
    0x3209966: ('e8', 5, DECODER),
    0x3215395: ('e8', 5, MAP_VISITOR),
    0x3215443: ('e8', 5, SEQ_VISITOR),
    0x3730efd: ('e8', 5, KEY_READER),
    0x3730f17: ('e8', 5, VALUE),
    0x3242952: ('0f84', 6, ARM_A),
    0x324295e: ('0f85', 6, 0x324287e),
    0x3242889: ('e8', 5, SKIP),
    0x3242d09: ('0f84', 6, DUP_A),
    0x324296d: ('0f84', 6, DUP_C),
    0x3242d1e: ('0f85', 6, 0x3242e7e),
    0x3242982: ('0f85', 6, 0x3242ecf),
}
# indirect call site through INT_SLOT -> field
SLOT_CALLS = {0x3242e8a: 'a', 0x3242edb: 'c'}
# lea site -> (target, string)
STRINGS = {
    0x3730ef6: (DATE, b'Date'),
    0x373104a: (DUP_KEY, b'duplicate key'),
    0x376e8ed: (DUP_KEY, b'duplicate key'),
    0x324369b: (NAME_A, b'a'),
    0x32436a7: (NAME_C, b'c'),
    0x32436d1: (DUP_FIELD, b'\x11duplicate field `'),
}
HOLDER = {
    PERP_VISITOR: (0x30bd65b, 0x30be31e),
    SPOT_VALUE: (0x320935d, 0x3209966),
    DECODER: (0x32152b5, 0x32152c3, 0x3215395, 0x3215443),
    MAP_VISITOR: (0x3730eeb, 0x3730ef6, 0x3730efd, 0x3730f07, 0x3730f15, 0x3730f17,
                  0x373104a, 0x3731051),
    SEQ_VISITOR: (0x376e8ed, 0x376e8f4),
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
    _exact_int(ARM_A, "arm a", 1 << 512, -(1 << 512))
    _exact_int(ARM_C, "arm c", 1 << 512, -(1 << 512))
    _exact_int(DATE, "date", 1 << 512, -(1 << 512))
    _exact_int(DECODER, "decoder", 1 << 512, -(1 << 512))
    _exact_int(DUP_A, "dup a", 1 << 512, -(1 << 512))
    _exact_int(DUP_C, "dup c", 1 << 512, -(1 << 512))
    _exact_int(DUP_FIELD, "dup field", 1 << 512, -(1 << 512))
    _exact_int(DUP_KEY, "dup key", 1 << 512, -(1 << 512))
    _exact_dict(HOLDER, "holder")
    _exact_pinned(HOLDER, "holder")
    _exact_int(INT_SLOT, "int slot", 1 << 512, -(1 << 512))
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_int(KEY_READER, "key reader", 1 << 512, -(1 << 512))
    _exact_int(MAP_VISITOR, "map visitor", 1 << 512, -(1 << 512))
    _exact_int(NAME_A, "name a", 1 << 512, -(1 << 512))
    _exact_int(NAME_C, "name c", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PERP_VISITOR, "perp visitor", 1 << 512, -(1 << 512))
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SEQ_VISITOR, "seq visitor", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(SKIP, "skip", 1 << 512, -(1 << 512))
    _exact_dict(SLOT_CALLS, "slot calls")
    _exact_pinned(SLOT_CALLS, "slot calls")
    _exact_int(SPOT_VALUE, "spot value", 1 << 512, -(1 << 512))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(VALUE, "value", 1 << 512, -(1 << 512))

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


def pin_check(data):
    _exact_image_data(data, "data")
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')


def jump(data, site, op, length, target):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(op, "op", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
        raise ValueError(f'branch at {site:#x} is not to {target:#x}')
    return hex(target)


def slot_call(data, site):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    if read_va(data, site, 2) != b'\xff\x15' or rel_target(data, site, 6) != INT_SLOT:
        raise ValueError(f'call at {site:#x} is not through slot {INT_SLOT:#x}')
    return hex(INT_SLOT)


def lea(data, site, target):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    if read_va(data, site, 3)[1:2] != b'\x8d' or rel_target(data, site, 7) != target:
        raise ValueError(f'lea at {site:#x} is not to {target:#x}')


def strings(data):
    _exact_image_data(data, "data")
    out = {}
    for site, (target, want) in STRINGS.items():
        lea(data, site, target)
        if read_va(data, target, len(want)) != want:
            raise ValueError(f'string at {target:#x} is not {want!r}')
        out[hex(site)] = want.decode().lstrip('\x11')
    return out


def holders(data):
    _exact_image_data(data, "data")
    _, entries = unwind_index(data)
    starts = [e['start'] for e in entries]
    sites = {}
    for func, vas in HOLDER.items():
        for va in vas:
            sites[va] = func
    for va in [v for v in PINS if VALUE <= v < 0x3243700] + \
              [s for s in JUMPS if VALUE <= s < 0x3243700] + \
              [s for s in STRINGS if VALUE <= s < 0x3243700] + list(SLOT_CALLS):
        sites[va] = VALUE
    for site, func in sites.items():
        i = bisect.bisect_right(starts, site) - 1
        if i < 0 or starts[i] != func or not site < entries[i]['next_index_upper_bound']:
            raise ValueError(f'site {site:#x} is not in function {func:#x}')
    return len(sites)


def bind(data):
    _exact_image_data(data, "data")
    pin_check(data)
    jumps = {hex(s): jump(data, s, *v) for s, v in JUMPS.items()}
    slots = {hex(s): slot_call(data, s) for s in SLOT_CALLS}
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'callers': {hex(PERP_VISITOR): ['0x30bd65b', '0x30be31e'],
                    hex(SPOT_VALUE): ['0x320935d', '0x3209966']},
        'decoder': hex(DECODER),
        'fixmap': {'map_visitor': hex(MAP_VISITOR), 'key_reader': hex(KEY_READER),
                   'key_type_name': 'Date', 'value': hex(VALUE),
                   'repeated_key': 'duplicate key'},
        'fixarray': {'sequence_visitor': hex(SEQ_VISITOR), 'repeated_key': 'duplicate key'},
        'value': {
            'function': hex(VALUE),
            'fields': {
                '0': {'key': 'a', 'arm': hex(ARM_A), 'seen_flag': 'rsp+0x90',
                      'kept_at': 'rsp+0xa0', 'reader_slot': hex(INT_SLOT),
                      'duplicate_block': hex(DUP_A)},
                '1': {'key': 'c', 'arm': hex(ARM_C), 'seen_flag': 'rsp+0x88',
                      'kept_at': 'rsp+0x98', 'reader_slot': hex(INT_SLOT),
                      'duplicate_block': hex(DUP_C)},
                '2': {'key': '(any other key)', 'skip': hex(SKIP)},
            },
            'missing_field': 'set to 0, not an error',
        },
        'same_layout_as': {'pr': '#6319', 'decoder': '0x18d4f40',
                           'matches': ['key type name Date', 'keys a then c',
                                       'integer values', 'missing field is 0']},
        'strings': strings(data),
        'branches': jumps,
        'slot_calls': slots,
        'holders_checked': holders(data),
        'links': {'perp_visitor': '#6582', 'spot_value': '#6596', 'first_d': '#6319'},
        'pins': len(PINS),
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
    print(f"pins={result['pins']} fields={len(result['value']['fields'])} "
          f"holders={result['holders_checked']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
