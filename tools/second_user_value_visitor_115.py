#!/usr/bin/env python3
"""Node #115 function 0x30bcb40: a second visitor of the per-user value.

Open PR #6581 found that 0x30bcb40 holds both direct calls to 0x3184540, a
second decoder of the per-user `p` value, and left 0x30bcb40 unmapped. This
tool checks:

1. 0x30bcb40 reads each key through slot 0x64dfca8. For a 1-byte key it
   subtracts 0x44 ('D'), bounds the result to 0x31 and jumps through table
   0x6857e0. A second path (0x30bd16f) does the same through table
   0x685718. In both tables `u` gives index 0 (`xor eax,eax`), `p` 1, `D` 2,
   `l` 3, `S` 4 and `r` 5 (`mov al,k`). Every other character, and every key
   that is not 1 byte long, gives 6.
2. The index selects an arm through table 0x6858a8:
   0 u: `call 0x2f6b730` with the 4-byte name `Ntli`, result tag 9;
   1 p: `call 0x3184540` (0x30bd552) after a not-seen check;
   2 D: `call 0x3215260`;
   3 l: `call 0x2f6fa30` with the 4-byte name `Time`, result tag 9;
   4 S: `call 0x31c32d0`, result tag 9;
   5 r: `call [0x64e2580]`;
   6 other: `call 0x31d5e50` (skip), result tag 9.
3. A repeated key goes to a `duplicate field` error that names the key:
   `p`, `D`, `r`, `u`, `l` or `S`.
4. The key order and names are those of the per-user value visitor 0x1a212f0
   in #6239 (u 0, p 1, D 2, l 3, S 4, r 5), and the `r` arm uses the same
   integer slot 0x64e2580. So 0x30bcb40 is a second visitor of the same
   per-user value, built for the tag-9 result type of #6580 and #6581.
5. The second call to 0x3184540 (0x30be015) is also in 0x30bcb40. It is
   counted, not mapped. 0x30bcb40 has one direct caller, 0x3314f4e in
   0x3314a40, which is counted, not mapped.

The tool only compares fixed bytes at fixed addresses, jump-table entries,
branch and call targets, RIP-relative slot and string references, function
starts from .eh_frame_hdr, a count of direct `call rel32` instructions in
.text, and strings. The captured binary is not executed. objdump and readelf
are not started. Addresses are ELF virtual addresses.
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
PACKET = ROOT / 'research/work-items/RE-008-second-user-value-visitor-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

VISITOR = 0x30bcb40
P_DECODER = 0x3184540
UPPER = 0x3314a40
KEY_TABLES = (0x6857e0, 0x685718)
KEY_BASE, KEY_SPAN = 0x44, 0x32
FIELD_TABLE = 0x6858a8
OTHER = 6
NAMES = ('u', 'p', 'D', 'l', 'S', 'r')

PINS = {   # address -> (bytes, meaning)
    0x30bd0fb: ('ff15a72b420383bc24f0000000017546b0064183fc010f8500040000410fb60f83c1bc'
                '83f931488b7c24080f87f0030000488d15ad865cfd48630c8a4801d1ffe1',
                'key via slot 0x64dfca8; default index 6; 1-byte key - 0x44 through 0x6857e0'),
    0x30bd51c: ('0fb6c0488d0d82835cfd486304814801c8ffe0',
                'index in al through field table 0x6858a8'),
    0x30bce79: ('b904000000488dbc24f00000004c89f6488d1508d239fde89be8eaff0fb68424f0000000'
                '4883f809488b7c24080f85d6150000',
                'u arm: name Ntli (4), call 0x2f6b730, tag 9'),
    0x30bd52f: ('48b801000000000000804839c50f85ca1500004889c5488dbc24f00000004c89f631d2'
                'e8e96f0c00',
                'p arm: not-seen check, call 0x3184540'),
    0x30bd636: ('48b8010000000000008048394424500f8557150000410fb65624488dbc24f00000004c89'
                'f6e8007c1500',
                'D arm: not-seen check, call 0x3215260'),
    0x30bd6b8: ('b904000000488dbc24f00000004c89f6488d15a9c839fde85c23ebff0fb68424f0000000'
                '4883f809488b7c24080f85060f0000',
                'l arm: name Time (4), call 0x2f6fa30, tag 9'),
    0x30bd5f9: ('4883bc2478010000010f84ed170000488dbc24f00000004c89f631d2e8b65c10000fb684'
                '24f00000004883f809488b7c24080f8430f7ffff',
                'S arm: seen check, call 0x31c32d0, tag 9'),
    0x30bd789: ('0fb6d10fb6c8488dbc24f00000004c89f6ff15e04d4203',
                'r arm: call through slot 0x64e2580'),
    0x30bd5cc: ('488dbc24f00000004c89f6ba01000000e86f88110080bc24f000000009488b7c24080f84'
                '9af7ffff',
                'other key: call 0x31d5e50, tag 9'),
}

# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {0x30bce90: ('e8', 5, 0x2f6b730), 0x30bd552: ('e8', 5, P_DECODER),
         0x30bd65b: ('e8', 5, 0x3215260), 0x30bd6cf: ('e8', 5, 0x2f6fa30),
         0x30bd615: ('e8', 5, 0x31c32d0), 0x30bd5dc: ('e8', 5, 0x31d5e50),
         0x30be015: ('e8', 5, P_DECODER)}
# indirect call site -> slot
SLOTS = {0x30bd0fb: 0x64dfca8, 0x30bd79a: 0x64e2580}
# lea site -> (address, length, text)
LEAS = {0x30bce89: (0x45a098, 4, 'Ntli'), 0x30bd6c8: (0x459f78, 4, 'Time'),
        0x30beb81: (0x43351a, 18, '\x11duplicate field `'),
        0x30beb47: (0x7939dc, 1, 'p'), 0x30bebdd: (0x794ccb, 1, 'D'),
        0x30bec6e: (0x793504, 1, 'r'), 0x30bed04: (0x7936ed, 1, 'u'),
        0x30bed9a: (0x7932e9, 1, 'l'), 0x30bee30: (0x7948ff, 1, 'S')}
# field index -> arm start (from FIELD_TABLE)
ARMS = {0: 0x30bce6a, 1: 0x30bd52f, 2: 0x30bd636, 3: 0x30bd6aa,
        4: 0x30bd5f9, 5: 0x30bd70e, 6: 0x30bd5cc}
# call site -> function that holds it (from .eh_frame_hdr)
HOLDERS = {0x30bd0fb: VISITOR, 0x30bd552: VISITOR, 0x30be015: VISITOR,
           0x30bd79a: VISITOR, 0x3314f4e: UPPER}
# function -> its direct `call rel32` sites in .text
CALLERS = {P_DECODER: (0x30bd552, 0x30be015), VISITOR: (0x3314f4e,)}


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
    _exact_dict(ARMS, "arms")
    _exact_pinned(ARMS, "arms")
    _exact_dict(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_int(FIELD_TABLE, "field table", 1 << 512, -(1 << 512))
    _exact_dict(HOLDERS, "holders")
    _exact_pinned(HOLDERS, "holders")
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_int(KEY_BASE, "key base", 1 << 512, -(1 << 512))
    _exact_int(KEY_SPAN, "key span", 1 << 512, -(1 << 512))
    _exact_tuple(KEY_TABLES, "key tables")
    _exact_pinned(KEY_TABLES, "key tables")
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_tuple(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_int(OTHER, "other", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_int(P_DECODER, "p decoder", 1 << 512, -(1 << 512))
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_path(TARGET, "target")
    _exact_int(UPPER, "upper", 1 << 512, -(1 << 512))
    _exact_int(VISITOR, "visitor", 1 << 512, -(1 << 512))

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
    width = 1 if length == 2 else 4
    fmt = '<b' if width == 1 else '<i'
    return va + length + struct.unpack(fmt, read_va(data, va + length - width, width))[0]


def table_entry(data, table, index):
    _exact_image_data(data, "data")
    _exact_int(table, "table", 1 << 512, -(1 << 512))
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    return table + struct.unpack('<i', read_va(data, table + 4 * index, 4))[0]


def pin_check(data):
    _exact_image_data(data, "data")
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')


def key_index(data, target):
    """Index an entry of a key table selects: `xor eax,eax` -> 0, `mov al,k` -> k,
    any other first instruction -> the default index 6 already in al."""
    _exact_image_data(data, "data")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    head = read_va(data, target, 2)
    if head == b'\x31\xc0':
        return 0
    if head[0] == 0xb0:
        return head[1]
    return OTHER


def key_tables(data):
    _exact_image_data(data, "data")
    out = {}
    for table in KEY_TABLES:
        found = {}
        for i in range(KEY_SPAN):
            k = key_index(data, table_entry(data, table, i))
            if k != OTHER:
                found[chr(KEY_BASE + i)] = k
        want = {name: i for i, name in enumerate(NAMES)}
        if found != want:
            raise ValueError(f'key table {table:#x} gives {found}, not {want}')
        out[hex(table)] = found
    return out


def field_table(data):
    _exact_image_data(data, "data")
    out = {}
    for index, arm in ARMS.items():
        got = table_entry(data, FIELD_TABLE, index)
        if got != arm:
            raise ValueError(f'field table {FIELD_TABLE:#x} entry {index} is {got:#x}, not {arm:#x}')
        out[str(index)] = hex(arm)
    return out


def jumps(data):
    _exact_image_data(data, "data")
    out = {}
    for site, (op, length, target) in JUMPS.items():
        if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
            raise ValueError(f'branch at {site:#x} is not to {target:#x}')
        out[hex(site)] = hex(target)
    return out


def slots(data):
    _exact_image_data(data, "data")
    out = {}
    for site, slot in SLOTS.items():
        if read_va(data, site, 2) != b'\xff\x15' or rel_target(data, site, 6) != slot:
            raise ValueError(f'indirect call at {site:#x} is not through {slot:#x}')
        out[hex(site)] = hex(slot)
    return out


def leas(data):
    _exact_image_data(data, "data")
    out = {}
    for site, (addr, length, text) in LEAS.items():
        if read_va(data, site + 1, 1) != b'\x8d' or rel_target(data, site, 7) != addr:
            raise ValueError(f'lea at {site:#x} is not to {addr:#x}')
        if read_va(data, addr, length) != text.encode():
            raise ValueError(f'string at {addr:#x} is not {text!r}')
        out[hex(site)] = {'address': hex(addr), 'text': text}
    return out


def holders(data):
    _exact_image_data(data, "data")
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
    _exact_image_data(data, "data")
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
    _exact_image_data(data, "data")
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'visitor': hex(VISITOR),
        'keys': key_tables(data),
        'other_key_index': OTHER,
        'field_table': {'address': hex(FIELD_TABLE), 'arms': field_table(data)},
        'fields': {'0': {'key': 'u', 'reader': '0x2f6b730', 'name': 'Ntli'},
                   '1': {'key': 'p', 'reader': hex(P_DECODER)},
                   '2': {'key': 'D', 'reader': '0x3215260'},
                   '3': {'key': 'l', 'reader': '0x2f6fa30', 'name': 'Time'},
                   '4': {'key': 'S', 'reader': '0x31c32d0'},
                   '5': {'key': 'r', 'reader_slot': '0x64e2580'},
                   '6': {'key': None, 'reader': '0x31d5e50', 'note': 'skip'}},
        'ok_tag': 9,
        'branches': jumps(data),
        'slots': slots(data),
        'leas': leas(data),
        'holders': holders(data),
        'direct_callers': callers(data),
        'upper_boundary': {'function': hex(UPPER), 'mapped': False},
        'links': {'second_p_decoder': '#6581', 'first_user_value_visitor': '#6239'},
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
    print(f"pins={result['pins']} visitor={result['visitor']} "
          f"keys={result['keys']['0x6857e0']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
