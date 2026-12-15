#!/usr/bin/env python3
"""Node #115: SpotClearinghouse field `user_states` is a sequenced map of a
20-byte key to a three-field value {b, D, S}.

Open PR #6594 showed that arm 1 (`user_states`) of the SpotClearinghouse
visitor 0x31b5450 calls 0x31541c0 at 0x31b62de. Open PR #6584 showed that the
perp Clearinghouse field `user_states` is read by 0x32daf90, a visitor for
`struct UserStates with 6 elements` whose field `user_to_state` is a sequenced
map. This tool checks what 0x31541c0 reads:

1. A fixmap marker (below 0x90) goes to 0x45dffb0. That function builds an
   `invalid type` error (tag 0xb) through visitor table 0x6490a30. The table
   slot 0x6490a48 is relocated to 0x46dd930, which writes the 15-byte text
   `a sequenced map`. A fixarray marker (0x90..0x9f) goes to 0x46fa510.
2. 0x46fa510 caps its first allocation at 0x2762 entries of 0x70 bytes and
   reads each element through 0x32a82b0.
3. 0x32a82b0 reads one pair from an array: an empty array is an error, the
   key is read through 0x32e36c0 with length 0x14 (the same key reader as
   #6584 and #6591), an array with only one element is an error, and the value
   is read through 0x3208ad0.
4. 0x3208ad0 reads each key through slot 0x64dfca8 and matches it inline:
   `b` is field 0, `D` is field 1, `S` is field 2, any other key is 3. It jumps
   through table 0x6e6eb4. Arm 0 calls 0x31a73f0, arm 1 calls 0x3215260, arm 2
   calls 0x31c32d0, and arm 3 calls the skip reader 0x31d5e50. A repeated key
   reports the one-byte name with the template `duplicate field `...``.
   0x3215260 and 0x31c32d0 are the same D and S decoders that the second
   per-user value visitor 0x30bcb40 calls (#6582).
5. 0x3208ad0 has no load of the template `missing field `...`` (0x4325c4).

The tool only compares fixed bytes at fixed addresses, jump-table entries,
branch and call targets, RIP-relative references, relocations, function
starts from .eh_frame_hdr, and strings. The captured binary is not executed.
objdump and readelf are not started. Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections, unwind_index

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-spot-user-states-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

SCL = 0x31b5450
SCL_CALL = 0x31b62de
DECODER = 0x31541c0
MAP_REFUSAL = 0x45dffb0
VISITOR_TABLE = 0x6490a30
EXPECTING_SLOT = 0x6490a48
EXPECTING = 0x46dd930
EXPECTED_TEXT = 0x7de6ec
SEQUENCE = 0x46fa510
PAIR = 0x32a82b0
KEY_READER = 0x32e36c0
VALUE = 0x3208ad0
KEY_SLOT = 0x64dfca8
KEY_CALL = 0x3208fb8
FIELD_TABLE = 0x6e6eb4
DUP_TEMPLATE = 0x43351a
MISSING_TEMPLATE = 0x4325c4
PERP_USER_STATES = 0x32daf90
PERP_RECORD = 0x64645c0
PERP_RECORD_LEA = 0x32dbf0f
PERP_TEXT = b'struct UserStates with 6 elements'

PINS = {   # address -> (bytes, meaning)
    0x3154217: ('3c90730a', 'first marker compared with 0x90 (fixmap below)'),
    0x3154225: ('3ca0730a', 'first marker compared with 0xa0 (fixarray below)'),
    0x45dffb8: ('c64424380b', 'map refusal: invalid-type tag 0xb'),
    0x46dd942: ('ba0f000000', 'expected text length 15'),
    0x46fa52a: ('4181fe62270000', 'sequence: first allocation capped at 0x2762'),
    0x46fa578: ('4c6bfb70', 'sequence: entry size 0x70'),
    0x32a845c: ('85ed0f84', 'pair: empty array test'),
    0x32a8496: ('48c784241001000014000000', 'pair: key length 0x14'),
    0x32a879b: ('83fd010f84', 'pair: one-element array test'),
    0x3208fca: ('83fd01', 'value: key length compared with 1'),
    0x3208fd8: ('83f944', "value: key byte compared with 'D'"),
    0x3208fe1: ('83f953', "value: key byte compared with 'S'"),
    0x3208fea: ('83f962', "value: key byte compared with 'b'"),
    0x3208ff3: ('31c0', "value: 'b' is field 0"),
    0x320930e: ('b001', "value: 'D' is field 1"),
    0x32092f5: ('b002', "value: 'S' is field 2"),
    0x3208fc8: ('b003', 'value: other key is field 3'),
}
# index -> (arm, decoder call site, decoder)
ARMS = {
    0: (0x3208d46, 0x3208d6b, 0x31a73f0),
    1: (0x3209338, 0x320935d, 0x3215260),
    2: (0x32093df, 0x32093fb, 0x31c32d0),
    3: (0x32093b4, 0x32093c4, 0x31d5e50),
}
# index -> (key, duplicate branch site, opcode, duplicate block, name lea, template lea)
DUPLICATES = {
    0: ('b', 0x3208d55, '0f85', 0x320a551, 0x320a588, 0x320a5b9),
    1: ('D', 0x3209347, '0f85', 0x320a4c8, 0x320a4ff, 0x320a530),
    2: ('S', 0x32093e8, '0f84', 0x320a43f, 0x320a476, 0x320a4a7),
}
# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {
    SCL_CALL: ('e8', 5, DECODER),
    0x31542fe: ('e8', 5, MAP_REFUSAL),
    0x31543a9: ('e8', 5, SEQUENCE),
    0x46fa65b: ('e8', 5, PAIR),
    0x32a84bf: ('e8', 5, KEY_READER),
    0x32a87c3: ('e8', 5, VALUE),
    0x3208fdb: ('0f84', 6, 0x320930e),
    0x3208fe4: ('0f84', 6, 0x32092f5),
    0x3208fed: ('0f85', 6, 0x3209325),
}
HOLDER = {DECODER: (0x3154217, 0x3154225, 0x31542fe, 0x31543a9),
          MAP_REFUSAL: (0x45dffb8, 0x45dffcb), EXPECTING: (0x46dd93b, 0x46dd942),
          SEQUENCE: (0x46fa52a, 0x46fa578, 0x46fa65b),
          PAIR: (0x32a845c, 0x32a8496, 0x32a84bf, 0x32a879b, 0x32a87c3),
          SCL: (SCL_CALL,), PERP_USER_STATES: (PERP_RECORD_LEA,)}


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
    _exact_int(DECODER, "decoder", 1 << 512, -(1 << 512))
    _exact_dict(DUPLICATES, "duplicates")
    _exact_pinned(DUPLICATES, "duplicates")
    _exact_int(DUP_TEMPLATE, "dup template", 1 << 512, -(1 << 512))
    _exact_int(EXPECTED_TEXT, "expected text", 1 << 512, -(1 << 512))
    _exact_int(EXPECTING, "expecting", 1 << 512, -(1 << 512))
    _exact_int(EXPECTING_SLOT, "expecting slot", 1 << 512, -(1 << 512))
    _exact_int(FIELD_TABLE, "field table", 1 << 512, -(1 << 512))
    _exact_dict(HOLDER, "holder")
    _exact_pinned(HOLDER, "holder")
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_int(KEY_CALL, "key call", 1 << 512, -(1 << 512))
    _exact_int(KEY_READER, "key reader", 1 << 512, -(1 << 512))
    _exact_int(KEY_SLOT, "key slot", 1 << 512, -(1 << 512))
    _exact_int(MAP_REFUSAL, "map refusal", 1 << 512, -(1 << 512))
    _exact_int(MISSING_TEMPLATE, "missing template", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PAIR, "pair", 1 << 512, -(1 << 512))
    _exact_int(PERP_RECORD, "perp record", 1 << 512, -(1 << 512))
    _exact_int(PERP_RECORD_LEA, "perp record lea", 1 << 512, -(1 << 512))
    _exact_bytes(PERP_TEXT, "perp text")
    _exact_int(PERP_USER_STATES, "perp user states", 1 << 512, -(1 << 512))
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SCL, "scl", 1 << 512, -(1 << 512))
    _exact_int(SCL_CALL, "scl call", 1 << 512, -(1 << 512))
    _exact_int(SEQUENCE, "sequence", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(VALUE, "value", 1 << 512, -(1 << 512))
    _exact_int(VISITOR_TABLE, "visitor table", 1 << 512, -(1 << 512))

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
    _exact_str(op, "op")
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
        raise ValueError(f'branch at {site:#x} is not to {target:#x}')
    return hex(target)


def lea(data, site, target=None):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    if target is not None:
        _exact_int(target, "target", 1 << 512, -(1 << 512))
    if read_va(data, site, 3)[1:2] != b'\x8d':
        raise ValueError(f'no lea at {site:#x}')
    got = rel_target(data, site, 7)
    if target is not None and got != target:
        raise ValueError(f'lea at {site:#x} is not to {target:#x}')
    return got


def text(data, va, want):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_image_data(want, "want")
    if read_va(data, va, len(want)) != want:
        raise ValueError(f'string at {va:#x} is not {want!r}')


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


def map_refusal(data):
    _exact_image_data(data, "data")
    lea(data, 0x45dffcb, VISITOR_TABLE)
    if relocation(data, EXPECTING_SLOT) != EXPECTING:
        raise ValueError(f'slot {EXPECTING_SLOT:#x} is not relocated to {EXPECTING:#x}')
    lea(data, 0x46dd93b, EXPECTED_TEXT)
    text(data, EXPECTED_TEXT, b'a sequenced map')
    return {'function': hex(MAP_REFUSAL), 'tag': 11, 'visitor_table': hex(VISITOR_TABLE),
            'expecting': hex(EXPECTING), 'expected': 'a sequenced map'}


def key_read(data):
    _exact_image_data(data, "data")
    if read_va(data, KEY_CALL, 2) != b'\xff\x15' or rel_target(data, KEY_CALL, 6) != KEY_SLOT:
        raise ValueError(f'call at {KEY_CALL:#x} is not through slot {KEY_SLOT:#x}')
    return {'site': hex(KEY_CALL), 'slot': hex(KEY_SLOT), 'relocated_to': hex(relocation(data, KEY_SLOT))}


def table_entry(data, index):
    _exact_image_data(data, "data")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    return FIELD_TABLE + struct.unpack('<i', read_va(data, FIELD_TABLE + 4 * index, 4))[0]


def fields(data):
    _exact_image_data(data, "data")
    text(data, DUP_TEMPLATE, b'\x11duplicate field `')
    lea(data, 0x3208ff8, FIELD_TABLE)
    out = {}
    for index, (arm, csite, decoder) in ARMS.items():
        if table_entry(data, index) != arm:
            raise ValueError(f'field table entry {index} is not {arm:#x}')
        jump(data, csite, 'e8', 5, decoder)
        out[str(index)] = {'arm': hex(arm), 'decoder': hex(decoder)}
        if index in DUPLICATES:
            key, dsite, op, block, nlea, tlea = DUPLICATES[index]
            jump(data, dsite, op, 6, block)
            text(data, lea(data, nlea), key.encode())
            if read_va(data, nlea + 12, 9) != bytes.fromhex('48c744247801000000'):
                raise ValueError(f'duplicate block {block:#x} does not store length 1')
            lea(data, tlea, DUP_TEMPLATE)
            out[str(index)].update({'key': key, 'duplicate_block': hex(block)})
        else:
            out[str(index)]['key'] = '(any other key)'
    return out


def no_missing(data):
    _exact_image_data(data, "data")
    _, entries = unwind_index(data)
    starts = [e['start'] for e in entries]
    i = bisect.bisect_left(starts, VALUE)
    if starts[i] != VALUE:
        raise ValueError(f'{VALUE:#x} is not a function start')
    code = read_va(data, VALUE, entries[i]['next_index_upper_bound'] - VALUE)
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        site = VALUE + m.start()
        if site + 7 + struct.unpack('<i', code[m.start() + 3:m.start() + 7])[0] == MISSING_TEMPLATE:
            raise ValueError(f'missing-field template loaded at {site:#x}')
    return {'function': hex(VALUE), 'missing_template_loads': 0}


def perp_side(data):
    _exact_image_data(data, "data")
    lea(data, PERP_RECORD_LEA, PERP_RECORD)
    target = relocation(data, PERP_RECORD)
    if struct.unpack('<Q', read_va(data, PERP_RECORD + 8, 8))[0] != len(PERP_TEXT):
        raise ValueError(f'record {PERP_RECORD:#x} has the wrong length')
    text(data, target, PERP_TEXT)
    return {'function': hex(PERP_USER_STATES), 'struct_name': PERP_TEXT.decode(), 'link': '#6584'}


def holders(data):
    _exact_image_data(data, "data")
    _, entries = unwind_index(data)
    starts = [e['start'] for e in entries]
    sites = {}
    for func, vas in HOLDER.items():
        for va in vas:
            sites[va] = func
    for va in list(PINS)[9:] + [KEY_CALL] + [s for s in JUMPS if s >= 0x3208000 and s < 0x320b000]:
        sites[va] = VALUE
    for arm, csite, _ in ARMS.values():
        sites[arm] = sites[csite] = VALUE
    for _, dsite, _, block, nlea, tlea in DUPLICATES.values():
        for va in (dsite, block, nlea, tlea):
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
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'spot_clearinghouse': {'index': 1, 'key': 'user_states', 'visitor': hex(SCL),
                               'call': hex(SCL_CALL)},
        'decoder': hex(DECODER),
        'fixmap': map_refusal(data),
        'fixarray': {'sequence': hex(SEQUENCE), 'first_allocation_cap': 0x2762,
                     'entry_size': 0x70, 'element': hex(PAIR)},
        'pair': {'function': hex(PAIR), 'key_reader': hex(KEY_READER), 'key_length': 20,
                 'value': hex(VALUE), 'empty_array': 'error', 'one_element': 'error'},
        'value': {'key_read': key_read(data), 'field_table': hex(FIELD_TABLE),
                  'fields': fields(data), 'missing_field_errors': no_missing(data)},
        'perp_user_states': perp_side(data),
        'branches': jumps,
        'holders_checked': holders(data),
        'links': {'spot_clearinghouse': '#6594', 'perp_user_states': '#6584',
                  'second_per_user_visitor': '#6582'},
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
