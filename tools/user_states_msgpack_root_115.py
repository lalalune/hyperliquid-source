#!/usr/bin/env python3
"""Node #115: the MessagePack path above the user_states reader 0x3274e70.

Open PR #6584 showed that the second per-user value visitor 0x30bcb40 is
reached through user_states (0x3274e70, field 1) and user_to_state
(0x32daf90, field 0). It left the only direct caller of 0x3274e70
(0x389a09e in 0x3899fe0) unmapped. This tool checks the three functions above
it, one direct call at a time:

1. 0x3899fe0 reads a sequence. It caps the first allocation at 0x329 entries
   of 0x510 bytes, and for each element calls 0x3274e70, the visitor that
   holds user_states. So each element is one value of that struct.
2. 0x2f4d3e0, the only direct caller of 0x3899fe0, takes the name
   `Clearinghouses` (14 bytes) from its callers. A MessagePack array
   (0x90..0x9f) goes to 0x3899fe0. A map (0x80..0x8f) goes to 0x384c960,
   which reports `invalid type`.
3. 0x332c430 calls 0x2f4d3e0 with that name for field 1 (table 0x73da1c,
   entry 1 -> 0x332d10f). A second `cls` in the input is reported as a
   duplicate field with the 3-byte name `cls` (0x794e8d). Entry 16 of the
   same table skips the value through 0x31d5e50, so fields 0 to 15 are named
   fields. The 48 bytes at 0x794e8a hold sixteen 3-byte names, starting
   `ctx`, `cls`.

So the MessagePack reader reaches the per-user values through
cls[i].user_states.user_to_state. That the 16-field struct is Locus is an
inference from its field names and field count. The two callers of 0x332c430
(0x2fd78dc in 0x2fd7260 and 0x32cb193 in 0x32caf70) are counted, not mapped.

The tool only compares fixed bytes at fixed addresses, jump-table entries,
branch and call targets, RIP-relative references, one relocation, function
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
PACKET = ROOT / 'research/work-items/RE-008-user-states-msgpack-root-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

CLEARINGHOUSE = 0x3274e70  # holds user_states, field 1 (#6584)
SEQUENCE = 0x3899fe0
NEWTYPE = 0x2f4d3e0
MAP_ERROR = 0x384c960
STRUCT = 0x332c430
FIELD_TABLE = 0x73da1c
NAMES = 0x794e8a
NAME_BLOCK = 'ctxclssclftrustchnpdluaRblpqusctruacvlthcmpmumsc'

PINS = {   # address -> (bytes, meaning)
    0x3899ff6: ('8b6e0881fd2903000041bf29030000440f42fd85ed',
                'sequence: first capacity min(len, 0x329)'),
    0x389a014: ('4969df10050000', 'allocation capacity * 0x510'),
    0x389a060: ('4969fd1005000048037c2408ba10050000488db42448',
                'per element: store 0x510 bytes at index * 0x510'),
    0x389a091: ('488dbc24580a00004c89fe31d2e8cdad9dff',
                'per element: call 0x3274e70'),
    0x2f4d4ae: ('80f990731d80e10f89cae9f1000000',
                'newtype reader: fixmap -> 0x2f4d5ae'),
    0x2f4d4d0: ('80f9a0732b80e10f89cae951010000',
                'newtype reader: fixarray -> 0x2f4d630'),
    0x2f4d5b1: ('0fb74e226685c90f8438080000b00866ffc966894e220f84620400004989f6'
                '488d7c2440488db424c8000000e87ef38f00',
                'map form: depth check, call 0x384c960'),
    0x2f4d630: ('0fb6ea0fb746226685c00f84c307000066ffc86689462274794989f64889b424'
                'c800000089ac24d0000000488d7c2440488db424c8000000e873c99400',
                'array form: depth check, call 0x3899fe0'),
    0x384c9a3: ('488d05a6d6cd004889442430488d35c426c0fc488d542418e8809d7fff',
                'map form: invalid type, call 0x3046740'),
    0x332c7b0: ('488dbc24f00200004c89feff15f7751b03',
                'struct visitor: key through slot 0x64e3db8'),
    0x332c7d1: ('0fb68424f1020000488d0d3c1241fd486304814801c8ffe0',
                'struct visitor: field index through table 0x73da1c'),
    0x332d10f: ('4c39ac24d80100000f85e92b0000b90e000000488dbc24700c00004c89fe'
                '488d158b524afde8a702c2ff',
                'field 1 arm: not-seen check, name length 0xe, call 0x2f4d3e0'),
    0x332dba4: ('488d1514484afd488dbc2400060000b90e0000004c89fee820f8c1ff',
                'array form of the struct: same name, call 0x2f4d3e0'),
    0x332fd06: ('488d05805146fd48898424f002000048c78424f802000003',
                'field 1 duplicate: name 0x794e8d, length 3'),
    0x332ca10: ('488dbc24700c00004c89feba01000000e82b94eaff',
                'field 16 arm: skip through 0x31d5e50'),
}

# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {0x389a09e: ('e8', 5, CLEARINGHOUSE),
         0x2f4d4b8: ('e9', 5, 0x2f4d5ae), 0x2f4d4da: ('e9', 5, 0x2f4d630),
         0x2f4d5dd: ('e8', 5, MAP_ERROR), 0x2f4d668: ('e8', 5, SEQUENCE),
         0x384c9bb: ('e8', 5, 0x3046740),
         0x332d117: ('0f85', 6, 0x332fd06), 0x332d134: ('e8', 5, NEWTYPE),
         0x332dbbb: ('e8', 5, NEWTYPE), 0x332ca20: ('e8', 5, 0x31d5e50)}
# lea site -> (address, text or None for a pointer-only reference)
LEAS = {0x332d12d: (0x7d23bf, 'Clearinghouses'),
        0x332dba4: (0x7d23bf, 'Clearinghouses'),
        0x332fd06: (0x794e8d, 'cls'),
        0x384c9af: (0x44f07a, '\x0einvalid type: ')}
# relocated pointer -> target (struct visitor key reader)
RELOCS = {0x64e3db8: 0x33de700}
# (table, index) -> target
TABLES = {(FIELD_TABLE, 1): 0x332d10f, (FIELD_TABLE, 16): 0x332ca10}
# call site -> function that holds it (from .eh_frame_hdr)
HOLDERS = {0x389a09e: SEQUENCE, 0x2f4d668: NEWTYPE, 0x2f4d5dd: NEWTYPE,
           0x332d134: STRUCT, 0x332dbbb: STRUCT, 0x2fd78dc: 0x2fd7260,
           0x32cb193: 0x32caf70}
# function -> its direct `call rel32` sites in .text
CALLERS = {CLEARINGHOUSE: (0x389a09e,), SEQUENCE: (0x2f4d668,),
           MAP_ERROR: (0x2f4d5dd,), NEWTYPE: (0x332d134, 0x332dbbb),
           STRUCT: (0x2fd78dc, 0x32cb193)}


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
    _exact_dict(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_int(CLEARINGHOUSE, "clearinghouse", 1 << 512, -(1 << 512))
    _exact_int(FIELD_TABLE, "field table", 1 << 512, -(1 << 512))
    _exact_dict(HOLDERS, "holders")
    _exact_pinned(HOLDERS, "holders")
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(MAP_ERROR, "map error", 1 << 512, -(1 << 512))
    _exact_int(NAMES, "names", 1 << 512, -(1 << 512))
    _exact_str(NAME_BLOCK, "name block")
    _exact_int(NEWTYPE, "newtype", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCS, "relocs")
    _exact_pinned(RELOCS, "relocs")
    _exact_path(ROOT, "root")
    _exact_int(SEQUENCE, "sequence", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(STRUCT, "struct", 1 << 512, -(1 << 512))
    _exact_dict(TABLES, "tables")
    _exact_pinned(TABLES, "tables")
    _exact_path(TARGET, "target")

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


def jumps(data):
    _exact_image_data(data, "data")
    out = {}
    for site, (op, length, target) in JUMPS.items():
        if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
            raise ValueError(f'branch at {site:#x} is not to {target:#x}')
        out[hex(site)] = hex(target)
    return out


def leas(data):
    _exact_image_data(data, "data")
    out = {}
    for site, (addr, text) in LEAS.items():
        if read_va(data, site, 3)[1:2] != b'\x8d' or rel_target(data, site, 7) != addr:
            raise ValueError(f'lea at {site:#x} is not to {addr:#x}')
        if text is not None and read_va(data, addr, len(text)) != text.encode():
            raise ValueError(f'string at {addr:#x} is not {text!r}')
        out[hex(site)] = {'address': hex(addr), 'text': text}
    return out


def names(data):
    _exact_image_data(data, "data")
    got = read_va(data, NAMES, len(NAME_BLOCK))
    if got != NAME_BLOCK.encode():
        raise ValueError(f'name block at {NAMES:#x} is {got!r}')
    return [NAME_BLOCK[i:i + 3] for i in range(0, len(NAME_BLOCK), 3)]


def relocations(data):
    _exact_image_data(data, "data")
    secs = [s for s in sections(data) if s['name'] == '.rela.dyn' and s['type'] == 4]
    if len(secs) != 1 or secs[0]['size'] % 24:
        raise ValueError('unsupported dynamic relocation section')
    body = data[secs[0]['offset']:secs[0]['offset'] + secs[0]['size']]
    found = {}
    for off, info, addend in struct.iter_unpack('<QQq', body):
        if off in RELOCS:
            if off in found or info != 8:
                raise ValueError(f'ambiguous or non-relative relocation at {off:#x}')
            found[off] = addend
    out = {}
    for off, target in RELOCS.items():
        if found.get(off) != target:
            raise ValueError(f'relocation at {off:#x} is not to {target:#x}')
        out[hex(off)] = hex(target)
    return out


def tables(data):
    _exact_image_data(data, "data")
    out = {}
    for (table, index), target in TABLES.items():
        got = table_entry(data, table, index)
        if got != target:
            raise ValueError(f'table {table:#x} entry {index} is {got:#x}, not {target:#x}')
        out[f'{table:#x}[{index}]'] = hex(target)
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
    _exact_tables()
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'chain': [
            {'function': hex(STRUCT), 'field': 1, 'name': 'cls',
             'calls': hex(NEWTYPE), 'type_name': 'Clearinghouses'},
            {'function': hex(NEWTYPE), 'array_form': hex(SEQUENCE),
             'map_form': hex(MAP_ERROR), 'map_form_error': 'invalid type'},
            {'function': hex(SEQUENCE), 'element': hex(CLEARINGHOUSE),
             'first_capacity_cap': hex(0x329), 'entry_bytes': hex(0x510)},
            {'function': hex(CLEARINGHOUSE), 'field': 1, 'name': 'user_states',
             'proven_in': '#6584'},
        ],
        'struct_field_names': names(data),
        'struct_named_fields': 16,
        'tables': tables(data),
        'branches': jumps(data),
        'leas': leas(data),
        'relocations': relocations(data),
        'holders': holders(data),
        'direct_callers': callers(data),
        'upper_boundary': {'function': hex(STRUCT),
                           'callers': ['0x2fd78dc', '0x32cb193'], 'mapped': False},
        'struct_is_locus': 'inference from field names and count',
        'links': {'user_states_chain': '#6584', 'json_writer_path': '#6577'},
        'pins': len(PINS),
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
    print(f"pins={result['pins']} path=cls[i].user_states.user_to_state "
          f"names={len(result['struct_field_names'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
