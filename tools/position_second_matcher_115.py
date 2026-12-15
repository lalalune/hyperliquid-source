#!/usr/bin/env python3
"""Node #115 second position key matcher 0x4455970: a second MessagePack position decoder.

Open PR #6579 found that 0x4455970 has the same key compares as the JSON
position matcher 0x4455890 and only a different success tag (9, not 0),
and named its one caller 0x32d3c90 without mapping it. This tool checks:

1. The two matchers are the same 0xd4 bytes except two jump-table lea
   displacements and six success-tag bytes (`mov byte [rax],0` vs
   `mov byte [rax],9`). The two pairs of jump tables (11 and 0x27 entries)
   send each key length and first byte to the same function offset.
2. 0x32d3c90 reads MessagePack markers (fixmap 0x80, fixarray 0x90,
   fixstr 0xa0, other markers from 0xc0). For a map key it calls the
   slot 0x64dfca8 on the key bytes. Result tag 1 sends the key to
   0x2fc4d70; any other result sends it to 0x4455970. Every callee result
   in this function is tested with `cmp al,9`, so 9 is the success tag of
   this decoder's result type.
3. After the key, the function jumps through table 0x722690 by field
   index: 0 s (Szi decoder, name `Szi`), 1 l, 2 M, 3 f, 4 e (name `Ntl`),
   5 skip the value. These are the indices of the MessagePack decoder in
   #6453 and the JSON reader in #6579.
4. The M arm reports a second M as a duplicate field named `M`. It reads
   the value with 0x4483100, which passes the name `MarginTableId` (13)
   to 0x2f6e330. That function reads the integer through slot 0x64e25d8.
   The slot is relocated to 0x34861d0, the integer read that #6456 found
   for the first MessagePack decoder (it rejects 0 as `a nonzero u32`).
5. At the end of the map, an M of 0 (not seen) becomes 0x14 (20), and an
   l that was not seen becomes tag 0 with 0x14.
6. 0x32d3c90 has two direct callers. One, 0x372f3ae, first reads a key
   through 0x2f48380 with the name `Perp`.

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
PACKET = ROOT / 'research/work-items/RE-008-position-second-matcher-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

DECODER = 0x32d3c90
JSON_MATCHER = 0x4455890
SECOND_MATCHER = 0x4455970
MATCHER_SIZE = 0xd4
TABLE_LEAS = {0x10: 11, 0x2f: 0x27}   # matcher offset of a jump-table lea -> entries
OK_TAGS = 6
BYTES_MATCHER = 0x2fc4d70
FIELD_TABLE = 0x722690
FIELD_ARMS = (0x32d3f65, 0x32d4097, 0x32d4007, 0x32d4036, 0x32d3fb6, 0x32d3e80)
FIELD_NAMES = ('s', 'l', 'M', 'f', 'e', 'other')
M_ARM = 0x32d4007
M_READ = 0x4483100
M_NEWTYPE = 0x2f6e330
INT_SLOT = 0x64e25d8
INT_READ = 0x34861d0
KEY_SLOT = 0x64dfca8
KEY_SLOT_TARGET = 0x16815e0
M_DEFAULT = 0x14

PINS = {   # address -> (bytes, meaning)
    0x32d42fc: ('ff15a6b9200383bc24b00000000175244889e74889ee4c89e2e8560acfff803c2409'
                '752d0fb644240188442451c644245009eb5c488bb424b8000000488b9424c0000000'
                '4c89ed4c89efe825161801',
                'key: slot 0x64dfca8; tag 1 -> 0x2fc4d70, else -> 0x4455970'),
    0x32d3f44: ('ff158e0721030fb64424503c090f851f0a00000fb6442451496304844c01e0ffe0',
                'after the key: tag 9 is success; jump by field index through r12'),
    0x32d438f: ('4c8d25fae244fd', 'r12 = field table 0x722690'),
    0x32d3f65: ('4883bc24d8000000010f843c1100004c89f6b9030000004c89ef488d15da4b4ffd'
                'e8459ac9ff',
                's arm: duplicate check; value read with name Szi (3)'),
    0x32d3fb6: ('4883bc24e0000000010f84f41000004c89f6b9030000004c89ef488d15e47450fd'
                'e86413c9ff',
                'e arm: duplicate check; value read with name Ntl (3)'),
    0x32d4007: ('837c2448000f85b91000004c89f64c89efe8e3f01a010fb604243c090f85950e0000'
                '8b44240489442448e964feffff',
                'M arm: 0 means not seen; read with 0x4483100; keep u32 at rsp+0x48'),
    0x32d4c4f: ('b914000000448b9c24ec000000440f44d90f44e8448b7424484585f6440f44f1',
                'end of map: l not seen -> tag 0 with 0x14; M 0 (not seen) -> 0x14'),
    0x32d3e80: ('4c89ef4c89f6ba01000000e8c01ff0ff803c2409',
                'index 5: skip one value'),
    0x4483100: ('488d1518f434fcb90d000000e91fb2aefe',
                'M read: name MarginTableId (13), jump to 0x2f6e330'),
    0x2f6e45d: ('ff15754157030fb604248b4c24043c09750f894b04c60309',
                'M newtype: integer read through slot 0x64e25d8; keep u32 on tag 9'),
    0x318125f: ('488dbc24c00000004889de31d2e81f2a1500', 'caller 1: call 0x32d3c90'),
    0x372f384: ('488d1545add2fce8f08f81ff0fb64424503c090f854c0100004c8b642458'
                '488d7c2450488b74244831d2e8dd48baff',
                'caller 2: key read with name Perp, then call 0x32d3c90'),
}

# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {0x32d4315: ('e8', 5, BYTES_MATCHER), 0x32d4346: ('e8', 5, SECOND_MATCHER),
         0x32d3f6e: ('0f84', 6, 0x32d50b0), 0x32d3fbf: ('0f84', 6, 0x32d50b9),
         0x32d400c: ('0f85', 6, 0x32d50cb), 0x32d403f: ('0f84', 6, 0x32d50c2),
         0x32d409f: ('0f85', 6, 0x32d50d4),
         0x32d4018: ('e8', 5, M_READ), 0x32d3f86: ('e8', 5, 0x2f6d9d0),
         0x32d3fd7: ('e8', 5, 0x2f65340), 0x32d3e8b: ('e8', 5, 0x31d5e50),
         0x448310c: ('e9', 5, M_NEWTYPE),
         0x318126c: ('e8', 5, DECODER), 0x372f3ae: ('e8', 5, DECODER),
         0x372f38b: ('e8', 5, 0x2f48380)}
# rip-relative call site -> slot
SLOT_CALLS = {0x32d42fc: KEY_SLOT, 0x2f6e45d: INT_SLOT}
RELOCATED = {INT_SLOT: INT_READ, KEY_SLOT: KEY_SLOT_TARGET}
# lea site -> (address, length, text or None for a non-string target)
LEAS = {0x32d438f: (FIELD_TABLE, 0, None),
        0x32d3f7f: (0x7c8b60, 3, 'Szi'), 0x32d3fd0: (0x7db4bb, 3, 'Ntl'),
        0x4483100: (0x7d251f, 13, 'MarginTableId'), 0x372f384: (0x45a0d0, 4, 'Perp'),
        0x32d50b0: (0x793170, 1, 's'), 0x32d50b9: (0x79367a, 1, 'e'),
        0x32d50c2: (0x7932e4, 1, 'f'), 0x32d50cb: (0x793e6c, 1, 'M'),
        0x32d50d4: (0x7932e9, 1, 'l')}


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
    _exact_int(BYTES_MATCHER, "bytes matcher", 1 << 64, -(1 << 63))
    _exact_int(DECODER, "decoder", 1 << 64, -(1 << 63))
    _exact_tuple(FIELD_ARMS, "field arms")
    _exact_pinned(FIELD_ARMS, "field arms")
    _exact_tuple(FIELD_NAMES, "field names")
    _exact_pinned(FIELD_NAMES, "field names")
    _exact_int(FIELD_TABLE, "field table", 1 << 64, -(1 << 63))
    _exact_int(INT_READ, "int read", 1 << 64, -(1 << 63))
    _exact_int(INT_SLOT, "int slot", 1 << 64, -(1 << 63))
    _exact_int(JSON_MATCHER, "json matcher", 1 << 64, -(1 << 63))
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_int(KEY_SLOT, "key slot", 1 << 64, -(1 << 63))
    _exact_int(KEY_SLOT_TARGET, "key slot target", 1 << 64, -(1 << 63))
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(MATCHER_SIZE, "matcher size", 1 << 64, -(1 << 63))
    _exact_int(M_ARM, "m arm", 1 << 64, -(1 << 63))
    _exact_int(M_DEFAULT, "m default", 1 << 64, -(1 << 63))
    _exact_int(M_NEWTYPE, "m newtype", 1 << 64, -(1 << 63))
    _exact_int(M_READ, "m read", 1 << 64, -(1 << 63))
    _exact_int(OK_TAGS, "ok tags", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATED, "relocated")
    _exact_pinned(RELOCATED, "relocated")
    _exact_path(ROOT, "root")
    _exact_int(SECOND_MATCHER, "second matcher", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOT_CALLS, "slot calls")
    _exact_pinned(SLOT_CALLS, "slot calls")
    _exact_dict(TABLE_LEAS, "table leas")
    _exact_pinned(TABLE_LEAS, "table leas")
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


def table_arms(data, func, lea_offset, count):
    _exact_data(data)
    _exact_int(func, "func", 1 << 128, -(1 << 128))
    _exact_int(lea_offset, "lea_offset", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    table = rel_target(data, func + lea_offset, 7)
    return tuple(table + struct.unpack('<i', read_va(data, table + 4 * i, 4))[0] - func
                 for i in range(count))


def matchers(data):
    _exact_data(data)
    _exact_tables()
    first = read_va(data, JSON_MATCHER, MATCHER_SIZE)
    second = read_va(data, SECOND_MATCHER, MATCHER_SIZE)
    diff = [i for i in range(MATCHER_SIZE) if first[i] != second[i]]
    tags = []
    for i in diff:
        if any(off + 3 <= i < off + 7 for off in TABLE_LEAS):
            continue
        if first[i - 2:i + 1] != b'\xc6\x00\x00' or second[i - 2:i + 1] != b'\xc6\x00\x09':
            raise ValueError(f'matchers differ at {JSON_MATCHER + i:#x} outside the ok tag')
        tags.append(i)
    if len(tags) != OK_TAGS:
        raise ValueError(f'matchers have {len(tags)} ok tag differences, not {OK_TAGS}')
    tables = {}
    for off, count in TABLE_LEAS.items():
        a = table_arms(data, JSON_MATCHER, off, count)
        if a != table_arms(data, SECOND_MATCHER, off, count):
            raise ValueError(f'jump table at matcher +{off:#x} sends a key to a different place')
        tables[hex(off)] = count
    return {'size': hex(MATCHER_SIZE), 'ok_tag_bytes': len(tags), 'same_jump_tables': tables,
            'json_ok_tag': 0, 'second_ok_tag': 9}


def field_table(data):
    _exact_data(data)
    _exact_tables()
    arms = tuple(FIELD_TABLE + struct.unpack('<i', read_va(data, FIELD_TABLE + 4 * i, 4))[0]
                 for i in range(len(FIELD_ARMS)))
    if arms != FIELD_ARMS:
        raise ValueError('field table 0x722690 changed')
    return {str(i): {'field': FIELD_NAMES[i], 'arm': hex(a)} for i, a in enumerate(arms)}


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


def bind(data):
    _exact_data(data)
    _exact_tables()
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'decoder': hex(DECODER),
        'format': 'MessagePack markers 0x80 fixmap, 0x90 fixarray, 0xa0 fixstr, 0xc0..',
        'matchers': matchers(data),
        'key_path': {'slot': hex(KEY_SLOT), 'tag_1': hex(BYTES_MATCHER),
                     'otherwise': hex(SECOND_MATCHER)},
        'field_table': field_table(data),
        'm_arm': {'arm': hex(M_ARM), 'not_seen': 0, 'duplicate_name': 'M',
                  'value_read': hex(M_READ), 'newtype': hex(M_NEWTYPE),
                  'name': 'MarginTableId', 'integer_slot': hex(INT_SLOT),
                  'integer_read': hex(INT_READ), 'default': M_DEFAULT},
        'l_default': {'tag': 0, 'leverage': M_DEFAULT},
        'callers': {'0x318126c': 'call only', '0x372f3ae': 'after key read 0x2f48380 (Perp)'},
        'branches': jumps(data),
        'slots': slots(data),
        'leas': leas(data),
        'links': {'json_m_rules_and_second_matcher': '#6579', 'msgpack_m_rules': '#6456',
                  'msgpack_long_keys': '#6453'},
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
    print(f"pins={result['pins']} decoder={result['decoder']} "
          f"m_default={result['m_arm']['default']:#x} integer_read={result['m_arm']['integer_read']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
