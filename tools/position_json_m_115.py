#!/usr/bin/env python3
"""Node #115 position field M in the JSON reader: 0 is rejected and missing M is 20.

Open PR #6577 found that the per-user value has a pretty JSON writer and a
JSON reader 0x402e7c0 whose field matcher 0x4455890 gives the position keys
the same indices as the MessagePack decoder (#6453). Open PR #6456 found
that the MessagePack decoder rejects an M of 0 and reads a missing M as 20.
This tool checks the same two rules in the JSON reader:

1. After the matcher, 0x402e7c0 jumps through table 0x7c01c0 by field
   index. Index 2 (M) goes to 0x402eb63. That arm treats a stored 0 as
   "not seen" (`cmp dword [rsp+0x50],0`) and reports a second M as a
   duplicate field with the name `M`.
2. After `:`, the arm calls the M value reader 0x3ef32a0 and keeps the
   4-byte result at rsp+0x50. The sequence form reads its third element
   with the same function.
3. 0x3ef32a0 parses a JSON number with 0x3ef2440. A positive or negative
   integer passes only in the range 1..0xffffffff (the same range test as
   the MessagePack u64 and i64 arms). Any other integer, 0 included, goes
   to slot 0x64e0910 with Unexpected tag 1 (unsigned) or 2 (signed); any
   other number goes to slot 0x64e0900 with tag 3. Both calls pass the
   expected vtable 0x646c050. Its format entry (0x646c068) is relocated
   to 0x38dbaa0, which writes `a nonzero u32`. The MessagePack decoder in
   #6456 uses the same vtable.
4. At the end of the map, a 0 (not seen) M becomes 0x14 (20). The sequence
   form also starts M at 0x14. The result stores M at +0x38.

The tool only compares fixed bytes at fixed addresses, jump-table entries,
branch and call targets, relocation values and strings. The captured binary
is not executed. objdump and readelf are not started. Addresses are ELF
virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-position-json-m-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

READER = 0x402e7c0
MATCHER = 0x4455890
FIELD_TABLE = 0x7c01c0
FIELD_ARMS = (0x402ea75, 0x402ec1b, 0x402eb63, 0x402ebbd, 0x402eaec, 0x402ec73)
M_ARM = 0x402eb63
M_READ = 0x3ef32a0
NUMBER = 0x3ef2440
INVALID_VALUE_SLOT = 0x64e0910
INVALID_TYPE_SLOT = 0x64e0900
EXPECTED_VTABLE = 0x646c050
EXPECTED_FMT_SLOT = 0x646c068
EXPECTED_FMT = 0x38dbaa0
M_DEFAULT = 0x14

PINS = {   # address -> (bytes, meaning)
    0x402ea4b: ('488d7c2430e83b6e4200807c2430010f84330400000fb6442431488d0d541779fc'
                '486304814801c8ffe0',
                'reader: call matcher 0x4455890; jump by field index through 0x7c01c0'),
    0x402eb63: ('837c2450000f856e060000',
                'M arm: 0 means not seen; else duplicate field'),
    0x402ecec: ('4883fe3a0f85ab0400004885c00f84470500004989442428488d7c24084c89e6e8'
                '8f45ecff837c2408010f8488fbffff8b44240c89442450e9a7fcffff',
                'M arm after ":": call 0x3ef32a0; tag 1 is an error; keep u32 at rsp+0x50'),
    0x402eeb3: ('b9140000008b54242c0f44d18954242c448b6424504585e4440f44e1',
                'end of map: M 0 (not seen) -> 0x14'),
    0x402ef42: ('b91400000041bc14000000',
                'sequence form: M starts as 0x14'),
    0x402ef75: ('488b742430488d7c2408e81c43ecff837c2408010f84c9000000448b64240c',
                'sequence form: element read with 0x3ef32a0'),
    0x402f0be: ('44896338',
                'result: M stored at +0x38'),
    0x3ef3343: ('e8f8f0ffff488b4c24284883f9037541488b442430',
                'M read: parse number with 0x3ef2440; kind 3 passes an error'),
    0x3ef3394: ('488b44243083f901742783f902754748b900000000ffffffff488d140848ffc148'
                '39ca73224889442418c644241002eb6248b900000000ffffffff488d140848ffc1'
                '4839ca724289430431c089034883c4385b415ec3',
                'M read: unsigned and signed pass only 1..0xffffffff; signed failure is tag 2'),
    0x3ef33ea: ('4889442418c644241003488d15558c5702488d7c2410488d74240fff15f5d45e02',
                'M read: other number is tag 3, expected vtable 0x646c050, slot 0x64e0900'),
    0x3ef341d: ('4889442418c644241001488d15228c5702488d7c2410488d74240fff15d2d45e02',
                'M read: unsigned failure is tag 1, expected vtable 0x646c050, slot 0x64e0910'),
    0x38dbaa0: ('488b3e488b4608488b4018488d35fb9606fdba0d000000ffe0',
                'expected text: a nonzero u32 (13)'),
}

# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {0x402ea50: ('e8', 5, MATCHER), 0x402eb68: ('0f85', 6, 0x402f1dc),
         0x402ed0c: ('e8', 5, M_READ), 0x402ef7f: ('e8', 5, M_READ),
         0x3ef3343: ('e8', 5, NUMBER)}
# rip-relative call site -> slot
SLOT_CALLS = {0x3ef3405: INVALID_TYPE_SLOT, 0x3ef3438: INVALID_VALUE_SLOT}
RELOCATED = {INVALID_VALUE_SLOT: 0x5c54c30, INVALID_TYPE_SLOT: 0x5c54bd0,
             EXPECTED_FMT_SLOT: EXPECTED_FMT}
# lea site -> (address, length, text or None for a non-string target)
LEAS = {0x402f1dc: (0x7c26e9, 1, 'M'), 0x38dbaab: (0x9451ad, 13, 'a nonzero u32'),
        0x3ef33f4: (EXPECTED_VTABLE, 0, None), 0x3ef3427: (EXPECTED_VTABLE, 0, None)}
# Second matcher 0x4455970 (caller 0x32d3c90): the same key code, a different ok tag.
SECOND = {'leverage_compare': (0x44558d8, 0x44559b8, 13),
          'szi_compare': (0x44558f0, 0x44559d0, 21),
          'entry_ntl_compare': (0x445590e, 0x44559ee, 26),
          'ok_tag': {0x44558d4: 'c60000', 0x44559b4: 'c60009'}}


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
    _exact_int(EXPECTED_FMT, "expected fmt", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_FMT_SLOT, "expected fmt slot", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_VTABLE, "expected vtable", 1 << 64, -(1 << 63))
    _exact_tuple(FIELD_ARMS, "field arms")
    _exact_pinned(FIELD_ARMS, "field arms")
    _exact_int(FIELD_TABLE, "field table", 1 << 64, -(1 << 63))
    _exact_int(INVALID_TYPE_SLOT, "invalid type slot", 1 << 64, -(1 << 63))
    _exact_int(INVALID_VALUE_SLOT, "invalid value slot", 1 << 64, -(1 << 63))
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_dict(KIND_TESTS, "kind tests")
    _exact_pinned(KIND_TESTS, "kind tests")
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(MATCHER, "matcher", 1 << 64, -(1 << 63))
    _exact_int(M_ARM, "m arm", 1 << 64, -(1 << 63))
    _exact_int(M_DEFAULT, "m default", 1 << 64, -(1 << 63))
    _exact_int(M_READ, "m read", 1 << 64, -(1 << 63))
    _exact_int(NUMBER, "number", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_bytes(RANGE, "range")
    _exact_dict(RANGE_TESTS, "range tests")
    _exact_pinned(RANGE_TESTS, "range tests")
    _exact_int(READER, "reader", 1 << 64, -(1 << 63))
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATED, "relocated")
    _exact_pinned(RELOCATED, "relocated")
    _exact_path(ROOT, "root")
    _exact_dict(SECOND, "second")
    _exact_pinned(SECOND, "second")
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOT_CALLS, "slot calls")
    _exact_pinned(SLOT_CALLS, "slot calls")
    _exact_path(TARGET, "target")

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


def pin_check(data):
    _exact_data(data)
    _exact_tables()
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')


def field_table(data):
    _exact_data(data)
    _exact_tables()
    arms = tuple(FIELD_TABLE + struct.unpack('<i', read_va(data, FIELD_TABLE + 4 * i, 4))[0]
                 for i in range(len(FIELD_ARMS)))
    if arms != FIELD_ARMS:
        raise ValueError('field table 0x7c01c0 changed')
    if arms[2] != M_ARM:
        raise ValueError('field index 2 (M) does not go to the M arm')
    return {str(i): hex(a) for i, a in enumerate(arms)}


def jumps(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (op, length, target) in JUMPS.items():
        if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
            raise ValueError(f'branch at {site:#x} is not to {target:#x}')
        out[hex(site)] = hex(target)
    return out


def slots(data):
    _exact_data(data)
    _exact_tables()
    rel = relative_relocations(data)
    out = {}
    for site, slot in SLOT_CALLS.items():
        raw = read_va(data, site, 6)
        if raw[:2] != b'\xff\x15' or site + 6 + struct.unpack('<i', raw[2:])[0] != slot:
            raise ValueError(f'call at {site:#x} is not through slot {slot:#x}')
        out[hex(site)] = hex(slot)
    for slot, target in RELOCATED.items():
        if rel.get(slot) != target:
            raise ValueError(f'slot {slot:#x} is not relocated to {target:#x}')
        out[hex(slot)] = hex(target)
    return out


def leas(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (addr, length, text) in LEAS.items():
        if read_va(data, site + 1, 1) != b'\x8d' or rel_target(data, site, 7) != addr:
            raise ValueError(f'lea at {site:#x} is not to {addr:#x}')
        if text is not None and read_va(data, addr, length) != text.encode():
            raise ValueError(f'string at {addr:#x} is not {text!r}')
        out[hex(site)] = {'address': hex(addr), 'text': text}
    return out


def second_matcher(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for name, value in SECOND.items():
        if name == 'ok_tag':
            for site, raw in value.items():
                if read_va(data, site, 3) != bytes.fromhex(raw):
                    raise ValueError(f'ok tag changed at {site:#x}')
            continue
        first, second, length = value
        if read_va(data, first, length) != read_va(data, second, length):
            raise ValueError(f'{name}: the two matchers differ')
        out[name] = 'same bytes'
    out['ok_tag'] = {'0x4455890': 0, '0x4455970': 9}
    return out


RANGE = bytes.fromhex('48b900000000ffffffff488d140848ffc14839ca')
# kind -> (range test site, branch site, branch opcode, branch length, target, meaning)
RANGE_TESTS = {1: (0x3ef33c5, 0x3ef33d9, '72', 2, 0x3ef341d, 'below the range -> tag 1 error'),
               2: (0x3ef33a3, 0x3ef33b7, '73', 2, 0x3ef33db, 'in the range -> keep the u32')}
KIND_TESTS = {0x3ef3399: ('83f901', 0x3ef339c, '74', 2, 0x3ef33c5),
              0x3ef339e: ('83f902', 0x3ef33a1, '75', 2, 0x3ef33ea)}


def m_read_range(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (cmp, br, op, length, target) in KIND_TESTS.items():
        if read_va(data, site, 3) != bytes.fromhex(cmp) or read_va(data, br, 1) != bytes.fromhex(op) \
                or rel_target(data, br, length) != target:
            raise ValueError(f'number kind test changed at {site:#x}')
    for kind, (site, br, op, length, target, meaning) in RANGE_TESTS.items():
        if read_va(data, site, len(RANGE)) != RANGE:
            raise ValueError(f'kind {kind}: range test changed at {site:#x}')
        if read_va(data, br, 1) != bytes.fromhex(op) or rel_target(data, br, length) != target:
            raise ValueError(f'kind {kind}: range branch at {br:#x} changed')
        out[str(kind)] = meaning
    return out


def bind(data):
    _exact_data(data)
    _exact_tables()
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'reader': hex(READER),
        'field_table': field_table(data),
        'm_arm': {'arm': hex(M_ARM), 'not_seen': 0, 'duplicate_name': 'M',
                  'value_read': hex(M_READ), 'default': M_DEFAULT, 'stored_at': '+0x38'},
        'm_read': {'number_parse': hex(NUMBER), 'accepts': '1..0xffffffff',
                   'range_tests': m_read_range(data),
                   'rejects': {'integer outside 1..0xffffffff (0 included)':
                               'slot 0x64e0910, Unexpected tag 1 or 2',
                               'other number': 'slot 0x64e0900, Unexpected tag 3'},
                   'expected': 'vtable 0x646c050 -> 0x38dbaa0 writes "a nonzero u32"'},
        'branches': jumps(data),
        'slots': slots(data),
        'leas': leas(data),
        'second_matcher': second_matcher(data),
        'same_as_msgpack': {'not_seen': 0, 'default': M_DEFAULT,
                            'expected_vtable': hex(EXPECTED_VTABLE), 'range': '1..0xffffffff'},
        'links': {'json_writer_reader': '#6577', 'msgpack_m_rules': '#6456'},
        'pins': len(PINS),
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
    print(f"pins={result['pins']} m_arm={result['m_arm']['arm']} "
          f"default={result['m_arm']['default']:#x} accepts={result['m_read']['accepts']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
