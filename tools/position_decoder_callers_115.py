#!/usr/bin/env python3
"""Node #115 callers of the second MessagePack position decoder 0x32d3c90.

Open PR #6580 found that 0x32d3c90 is a second MessagePack position decoder
(success tag 9) and named its two direct callers, 0x318126c and 0x372f3ae,
without mapping them. This tool checks:

1. 0x372f3ae is in 0x372f280, the map-form visitor. For each entry it reads
   the key through 0x2f48380 with the name `Perp` (4), then the value
   through 0x32d3c90. Entries are 0x48 bytes (`lea rcx,[rbx+rbx*8]`, store
   at `[rax+rcx*8]`).
2. 0x318126c is in 0x3180b40. Its only direct caller is 0x37b7b6e in
   0x37b7a80, the array-form visitor, which calls it once per element.
3. Both visitors have one direct caller, 0x314bba0. It reads one
   MessagePack marker: fixmap (below 0x90) goes to 0x372f280, fixarray
   (0x90 to 0x9f) goes to 0x37b7a80. So the two callers are the map form
   and the array form of one map decoder, 0x314bba0.
4. 0x314bba0 has two direct callers, both in 0x3184540. That function reads
   its keys with 0x2fd31e0 (result tag 9). 0x2fd31e0 maps the 1-byte key
   `p` and the 16-byte key `perp_to_position` to index 0, `n` and
   `n_open_positions` to index 1, and any other key to 2. These are the
   keys of the per-user `p` field decoder 0x191bf90 in #6239, so 0x3184540
   is a second decoder of the same `p` value.
5. One call to 0x314bba0 (0x318480b) runs after a not-seen check against
   0x8000000000000001; the other (0x3184deb) runs after a non-zero length
   check.
6. 0x3184540 has two direct callers, at 0x30bd552 and 0x30be015, both in
   0x30bcb40. They are counted, not mapped.

The tool only compares fixed bytes at fixed addresses, branch and call
targets, function starts from .eh_frame_hdr, a count of direct `call rel32`
instructions in .text, and strings. The captured binary is not executed.
objdump and readelf are not started. Addresses are ELF virtual addresses.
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
PACKET = ROOT / 'research/work-items/RE-008-position-decoder-callers-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

DECODER = 0x32d3c90
MAP_VISITOR = 0x372f280
SEQ_VISITOR = 0x37b7a80
ELEMENT = 0x3180b40
MAP_DECODER = 0x314bba0
P_DECODER = 0x3184540
P_MATCHER = 0x2fd31e0
P_MATCHER_END = 0x2fd3319
UPPER = 0x30bcb40

PINS = {   # address -> (bytes, meaning)
    0x372f305: ('488d0cdb4c8924c844896cc808', 'map visitor: entry index * 9 * 8 (0x48-byte entries)'),
    0x372f37a: ('488d7c2450488b742448488d1545add2fce8f08f81ff0fb64424503c090f854c010000'
                '4c8b642458488d7c2450488b74244831d2e8dd48baff448b6c24504183fd02',
                'map visitor: key read with name Perp (4), tag 9, then value via 0x32d3c90'),
    0x314bbf5: ('3c90730a240f4189c0e99b0000003ca0730a240f4189c0e93b010000',
                'map decoder: below 0x90 -> map form, below 0xa0 -> array form'),
    0x314bcc2: ('4889742450895c2458488d7c2428488d742450e8a6355e00',
                'map form: call 0x372f280'),
    0x314bd70: ('4889742450895c2458488d7c2428488d742450e8f8bc6600',
                'array form: call 0x37b7a80'),
    0x37b7b61: ('488dbc24000100004c89fe31d2e8cd8f9cff448bac24080100004183fd02',
                'array visitor: element via 0x3180b40'),
    0x318125f: ('488dbc24c00000004889de31d2e81f2a1500', 'element: value via 0x32d3c90'),
    0x3184aea: ('488d7c24384c89ee4c89fae8e6e6e4ff807c2438097555',
                'p decoder: key via 0x2fd31e0, tag 9'),
    0x31847e9: ('48b801000000000000804839442418488d7c24380f8509120000410fb656244c89f6'
                'e89073fcff',
                'p decoder: not-seen check, then call 0x314bba0'),
    0x3184dd6: ('85ed0f842b030000410fb65624488d7c24384c89f6e8b06dfcff',
                'p decoder: non-zero length check, then call 0x314bba0'),
}

# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {0x372f38b: ('e8', 5, 0x2f48380), 0x372f3ae: ('e8', 5, DECODER),
         0x314bbf7: ('73', 2, 0x314bc03), 0x314bbfe: ('e9', 5, 0x314bc9e),
         0x314bc0c: ('e9', 5, 0x314bd4c),
         0x314bcd5: ('e8', 5, MAP_VISITOR), 0x314bd83: ('e8', 5, SEQ_VISITOR),
         0x37b7b6e: ('e8', 5, ELEMENT), 0x318126c: ('e8', 5, DECODER),
         0x3184af5: ('e8', 5, P_MATCHER),
         0x318480b: ('e8', 5, MAP_DECODER), 0x3184deb: ('e8', 5, MAP_DECODER)}
# lea site -> (address, length, text)
LEAS = {0x372f384: (0x45a0d0, 4, 'Perp')}
# call site -> function that holds it (from .eh_frame_hdr)
HOLDERS = {0x372f3ae: MAP_VISITOR, 0x318126c: ELEMENT, 0x37b7b6e: SEQ_VISITOR,
           0x314bcd5: MAP_DECODER, 0x314bd83: MAP_DECODER,
           0x318480b: P_DECODER, 0x3184deb: P_DECODER, 0x3184af5: P_DECODER,
           0x30bd552: UPPER, 0x30be015: UPPER}
# function -> its direct `call rel32` sites in .text
CALLERS = {DECODER: (0x318126c, 0x372f3ae), MAP_VISITOR: (0x314bcd5,),
           SEQ_VISITOR: (0x314bd83,), ELEMENT: (0x37b7b6e,),
           MAP_DECODER: (0x318480b, 0x3184deb), P_DECODER: (0x30bd552, 0x30be015)}
# key text -> field index the matcher returns
P_KEYS = {'p': 0, 'n': 1, 'perp_to_position': 0, 'n_open_positions': 1}
MATCHER_BYTES = (
    '4883fa10742683fa010f85210100000fb6063c6e0f94c1b20228ca31c93c700fb6c20f44c188'
    '4701c60709c30fb60683f86e0f849800000083f8700f85ef000000807e01650f85e5000000807e'
    '02720f85db000000807e03700f85d1000000807e045f0f85c7000000807e05740f85bd000000807e'
    '066f0f85b3000000807e075f0f85a9000000807e08700f859f000000807e096f0f8595000000807e'
    '0a730f858b000000807e0b690f8581000000807e0c74757b807e0d697575807e0e6f756f807e0f6e'
    '756931c0884701c60709c3807e015f755a807e026f7554807e0370754e807e04657548807e056e75'
    '42807e065f753c807e07707536807e086f7530807e0973752a807e0a697524807e0b74751e807e0c'
    '697518807e0d6f7512807e0e6e750cb001807e0f730f84f5feffffb002884701c60709c3')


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
    _exact_dict(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_int(DECODER, "decoder", 1 << 64, -(1 << 63))
    _exact_int(ELEMENT, "element", 1 << 64, -(1 << 63))
    _exact_dict(HOLDERS, "holders")
    _exact_pinned(HOLDERS, "holders")
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(MAP_DECODER, "map decoder", 1 << 64, -(1 << 63))
    _exact_int(MAP_VISITOR, "map visitor", 1 << 64, -(1 << 63))
    _exact_str(MATCHER_BYTES, "matcher bytes")
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_int(P_DECODER, "p decoder", 1 << 64, -(1 << 63))
    _exact_dict(P_KEYS, "p keys")
    _exact_pinned(P_KEYS, "p keys")
    _exact_int(P_MATCHER, "p matcher", 1 << 64, -(1 << 63))
    _exact_int(P_MATCHER_END, "p matcher end", 1 << 64, -(1 << 63))
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SEQ_VISITOR, "seq visitor", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(UPPER, "upper", 1 << 64, -(1 << 63))

def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    hits = [s for s in sections(data)
            if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(hits) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = hits[0]['offset'] + va - hits[0]['address']
    return data[off:off + size]


def rel_target(data, va, length):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    width = 1 if length == 2 else 4
    fmt = '<b' if width == 1 else '<i'
    return va + length + struct.unpack(fmt, read_va(data, va + length - width, width))[0]


def pin_check(data):
    _exact_data(data)
    _exact_tables()
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')
    raw = bytes.fromhex(MATCHER_BYTES)
    if len(raw) != P_MATCHER_END - P_MATCHER or read_va(data, P_MATCHER, len(raw)) != raw:
        raise ValueError(f'instruction bytes changed at {P_MATCHER:#x} (p key matcher)')


def matcher_keys(data):
    """Spell the 16-byte keys from the compare bytes of 0x2fd31e0."""
    _exact_data(data)
    _exact_tables()
    body = read_va(data, P_MATCHER, P_MATCHER_END - P_MATCHER)
    # `cmp eax,imm8` for the first byte: n is tested first (je to the second run), then p
    firsts = [body[i + 2] for i in range(len(body) - 2) if body[i:i + 2] == b'\x83\xf8']
    if firsts != [ord('n'), ord('p')]:
        raise ValueError('first-byte compares of the long keys changed')
    runs, run = [], []
    for i in range(len(body) - 3):
        if body[i:i + 2] == b'\x80\x7e':
            idx, ch = body[i + 2], body[i + 3]
            if idx == 1 and run:
                runs.append(run)
                run = []
            run.append((idx, ch))
    runs.append(run)
    if len(runs) != 2 or any([i for i, _ in r] != list(range(1, 16)) for r in runs):
        raise ValueError('long-key compare runs changed')
    # first run belongs to p, second to n
    spelled = ['p' + bytes(c for _, c in runs[0]).decode(),
               'n' + bytes(c for _, c in runs[1]).decode()]
    if spelled != ['perp_to_position', 'n_open_positions']:
        raise ValueError(f'long keys spell {spelled}, not perp_to_position / n_open_positions')
    return {k: P_KEYS[k] for k in ('p', 'n', 'perp_to_position', 'n_open_positions')}


def jumps(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (op, length, target) in JUMPS.items():
        if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
            raise ValueError(f'branch at {site:#x} is not to {target:#x}')
        out[hex(site)] = hex(target)
    return out


def leas(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (addr, length, text) in LEAS.items():
        if read_va(data, site + 1, 1) != b'\x8d' or rel_target(data, site, 7) != addr:
            raise ValueError(f'lea at {site:#x} is not to {addr:#x}')
        if read_va(data, addr, length) != text.encode():
            raise ValueError(f'string at {addr:#x} is not {text!r}')
        out[hex(site)] = {'address': hex(addr), 'text': text}
    return out


def holders(data):
    _exact_data(data)
    _exact_tables()
    _, entries = unwind_index(data)
    starts = [e['start'] for e in entries]
    out = {}
    for site, func in HOLDERS.items():
        i = bisect.bisect_right(starts, site) - 1
        if i < 0 or starts[i] != func or not site < entries[i]['next_index_upper_bound']:
            raise ValueError(f'call site {site:#x} is not in function {func:#x}')
        out[hex(site)] = hex(func)
    return out


def callers(data):
    _exact_data(data)
    _exact_tables()
    text = [s for s in sections(data) if s['name'] == '.text' and s['type'] != 8]
    if len(text) != 1:
        raise ValueError('expected one .text section')
    sec = text[0]
    body = data[sec['offset']:sec['offset'] + sec['size']]
    base = sec['address']
    found = {f: [] for f in CALLERS}
    pos = body.find(b'\xe8')
    while 0 <= pos <= len(body) - 5:
        target = base + pos + 5 + struct.unpack_from('<i', body, pos + 1)[0]
        if target in found:
            found[target].append(base + pos)
        pos = body.find(b'\xe8', pos + 1)
    out = {}
    for func, want in CALLERS.items():
        if tuple(found[func]) != want:
            raise ValueError(f'direct callers of {func:#x} are '
                             f'{[hex(x) for x in found[func]]}, not {[hex(x) for x in want]}')
        out[hex(func)] = [hex(x) for x in want]
    return out


def bind(data):
    _exact_data(data)
    _exact_tables()
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'decoder': hex(DECODER),
        'map_form': {'visitor': hex(MAP_VISITOR), 'key_name': 'Perp', 'entry_bytes': 0x48},
        'array_form': {'visitor': hex(SEQ_VISITOR), 'element': hex(ELEMENT)},
        'map_decoder': {'function': hex(MAP_DECODER),
                        'fixmap': hex(MAP_VISITOR), 'fixarray': hex(SEQ_VISITOR)},
        'p_decoder': {'function': hex(P_DECODER), 'key_matcher': hex(P_MATCHER),
                      'ok_tag': 9, 'keys': matcher_keys(data), 'other_key': 2,
                      'map_decoder_calls': {'0x318480b': 'after not-seen check',
                                            '0x3184deb': 'after non-zero length check'}},
        'upper_boundary': {'function': hex(UPPER), 'mapped': False},
        'branches': jumps(data),
        'leas': leas(data),
        'holders': holders(data),
        'direct_callers': callers(data),
        'links': {'second_msgpack_decoder': '#6580', 'p_field_first_decoder': '#6239'},
        'pins': len(PINS) + 1,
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
    print(f"pins={result['pins']} map_decoder={result['map_decoder']['function']} "
          f"p_decoder={result['p_decoder']['function']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
