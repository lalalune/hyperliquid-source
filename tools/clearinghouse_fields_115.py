#!/usr/bin/env python3
"""Bind the node #115 Clearinghouse and PerpMeta serde field tables (stage 104).

Continues #6207 and the stage 103 PR. The Clearinghouse serializer 0x4482170 writes
19 named fields; each name is loaded by `lea rsi,[rip+...]` with its length in
`mov edx, imm`, and each value comes from rbx (the 0x510-byte Locus cls element)
plus a fixed displacement. Four fields are written through one-field helpers that
load their own name. The field matcher 0x445dd80 returns the same index as the
serialization position (0..18, 0x13 = unknown). The PerpMeta serializer 0x3c40400
writes 5 fields of `meta` (+0x0 of the element).

The captured binary is not executed. objdump and readelf are not started.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from freeze_snapshot_115 import SHA256, read_va

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-clearinghouse-fields-115'

CH_SERIALIZER = 0x4482170
CH_MATCHER = 0x445dd80
META_SERIALIZER = 0x3c40400

# name, name-load VA, length, offset-instruction VA, offset-instruction bytes, offset,
# matcher index-store VA, index-store bytes, index
CLEARINGHOUSE = (
    ('meta', 0x44821c1, 4, 0x448220d, '4889df', 0x0, 0x445e0e4, '31c9', 0),
    ('user_states', 0x4482226, 11, 0x4482244, '488d7b60', 0x60, 0x445e018, 'b101', 1),
    ('oracle', 0x448228c, 6, 0x44822aa, '488dbb48010000', 0x148, 0x445dfea, 'b102', 2),
    ('total_net_deposit', 0x44822f5, 17, 0x4482341, '488bb3a8040000', 0x4a8, 0x445e0f8, 'b103', 3),
    ('total_non_bridge_deposit', 0x448235c, 24, 0x4482355, '488d8bb0040000', 0x4b0, 0x445de60, 'b104', 4),
    ('perform_auto_deleveraging', 0x448238a, 25, 0x4482383, '488d8b08050000', 0x508, 0x445ddf2, 'b105', 5),
    ('adl_shortfall_remaining', 0x44823b8, 23, 0x44823b1, '488d8bb8040000', 0x4b8, 0x445dee5, 'b106', 6),
    ('bridge2_withdraw_fee', 0x44823e6, 20, 0x44823df, '488d8bc0040000', 0x4c0, 0x445e0ee, 'b107', 7),
    ('daily_exchange_scaled_and_raw_vlms', 0x44f46e8, 34, 0x4482403, '488db3f8020000', 0x2f8, 0x445df95, 'b108', 8),
    ('halted_assets', 0x448242c, 13, 0x4482425, '488d8bc8040000', 0x4c8, 0x445deae, 'b109', 9),
    ('override_max_signed_distances_from_oracle', 0x448245a, 41, 0x4482453, '488d8b18030000', 0x318,
     0x445dfc7, 'b10a', 10),
    ('max_withdraw_leverage', 0x44f4908, 21, 0x4482477, '488db309050000', 0x509, 0x445de29, 'b10b', 11),
    ('last_set_global_time', 0x44824a0, 20, 0x4482499, '488d8bf0040000', 0x4f0, 0x445e078, 'b10c', 12),
    ('lnsgt', 0x44824ce, 5, 0x44824c7, '488d8bfc040000', 0x4fc, 0x445de80, 'b10d', 13),
    ('usdc_ntl_scale', 0x44f40c8, 14, 0x44824eb, '488db3e0040000', 0x4e0, 0x445df35, 'b10e', 14),
    ('isolated_external', 0x4482514, 17, 0x448250d, '488d8b38030000', 0x338, 0x445e102, 'b10f', 15),
    ('isolated_oracle', 0x448253e, 15, 0x4482537, '488d8b58030000', 0x358, 0x445df63, 'b110', 16),
    ('moh', 0x44f3d14, 3, 0x4482557, '488db378030000', 0x378, 0x445ddbb, 'b111', 17),
    ('znfn', 0x4482578, 4, 0x4482571, '4881c3e8040000', 0x4e8, 0x445df07, 'b112', 18),
)
# helpers called by the serializer that load the name themselves: call site -> helper
HELPER_CALLS = {0x448240d: 0x44f46e0, 0x4482481: 0x44f4900, 0x44824f5: 0x44f40c0, 0x4482561: 0x44f3d00}
UNKNOWN_STORE = (0x445e0da, 'b113')

# name, name-load VA, length, offset-instruction VA, bytes, offset
PERP_META = (
    ('universe', 0x3c40450, 8, 0x3c40461, '4889d9', 0x0),
    ('pdi', 0x3c4047d, 3, 0x3c404cf, '488b7350', 0x50),
    ('marginTableIdToMarginTable', 0x3c404e1, 26, 0x3c404dd, '488d4b30', 0x30),
    ('collateralToken', 0x3c40507, 15, 0x3c40503, '488d4b58', 0x58),
    ('collateralTokenName', 0x3c4052d, 19, 0x3c40529, '4883c318', 0x18),
)
META_CALL = (0x4482213, META_SERIALIZER)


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
    _exact_int(CH_MATCHER, "ch matcher", 1 << 512, -(1 << 512))
    _exact_int(CH_SERIALIZER, "ch serializer", 1 << 512, -(1 << 512))
    _exact_tuple(CLEARINGHOUSE, "clearinghouse")
    _exact_pinned(CLEARINGHOUSE, "clearinghouse")
    _exact_dict(HELPER_CALLS, "helper calls")
    _exact_pinned(HELPER_CALLS, "helper calls")
    _exact_tuple(META_CALL, "meta call")
    _exact_pinned(META_CALL, "meta call")
    _exact_int(META_SERIALIZER, "meta serializer", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_tuple(PERP_META, "perp meta")
    _exact_pinned(PERP_META, "perp meta")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_tuple(UNKNOWN_STORE, "unknown store")
    _exact_pinned(UNKNOWN_STORE, "unknown store")

def fixed(data, va, expect):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(expect, "expect")
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def rip_lea_target(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 7)
    if raw[:3] != b'\x48\x8d\x35':
        raise ValueError(f'name load at {va:#x} changed')
    return va + 7 + struct.unpack_from('<i', raw, 3)[0]


def call_target(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 5)
    if raw[0] != 0xe8:
        raise ValueError(f'call at {va:#x} changed')
    return va + 5 + struct.unpack_from('<i', raw, 1)[0]


def name_at(data, lea_va, length):
    _exact_image_data(data, "data")
    _exact_int(lea_va, "lea_va", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    target = rip_lea_target(data, lea_va)
    length_insn = read_va(data, lea_va + 7, 12)
    if bytes([0xba]) + struct.pack('<I', length) not in length_insn:
        raise ValueError(f'name length near {lea_va:#x} changed')
    return target, read_va(data, target, length).decode()


def bind(data, fdes=None):
    _exact_image_data(data, "data")
    if fdes is not None:
        if type(fdes) not in (list, tuple):
            raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    clearinghouse = []
    for (name, lea_va, length, off_va, off_bytes, offset, idx_va, idx_bytes, index) in CLEARINGHOUSE:
        target, text = name_at(data, lea_va, length)
        if text != name:
            raise ValueError(f'field name at {target:#x} changed')
        fixed(data, off_va, off_bytes)
        fixed(data, idx_va, idx_bytes)
        clearinghouse.append({'index': index, 'name': name, 'name_va': hex(target), 'offset': hex(offset),
                              'offset_insn': hex(off_va), 'matcher_store': hex(idx_va)})
    for site, helper in HELPER_CALLS.items():
        if call_target(data, site) != helper:
            raise ValueError(f'helper call at {site:#x} changed')
    fixed(data, *UNKNOWN_STORE)
    if call_target(data, META_CALL[0]) != META_CALL[1]:
        raise ValueError('meta serializer call changed')
    perp_meta = []
    for (name, lea_va, length, off_va, off_bytes, offset) in PERP_META:
        target, text = name_at(data, lea_va, length)
        if text != name:
            raise ValueError(f'PerpMeta name at {target:#x} changed')
        fixed(data, off_va, off_bytes)
        perp_meta.append({'name': name, 'name_va': hex(target), 'offset': hex(offset), 'offset_insn': hex(off_va)})
    indices = [row['index'] for row in clearinghouse]
    if indices != list(range(19)):
        raise ValueError('matcher indices no longer follow serialization order')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'clearinghouse': {
            'serializer': hex(CH_SERIALIZER), 'matcher': hex(CH_MATCHER),
            'unknown_index': '0x13 at ' + hex(UNKNOWN_STORE[0]),
            'name_helpers': {hex(k): hex(v) for k, v in HELPER_CALLS.items()},
            'fields': clearinghouse,
        },
        'perp_meta': {'serializer': hex(META_SERIALIZER), 'called_at': hex(META_CALL[0]),
                      'element_offset': '0x0 (Clearinghouse.meta)', 'fields': perp_meta},
        'cross_checks': {
            '+0x8/+0x10 (#6207 list, len)': 'meta.universe Vec (ptr +0x8, len +0x10)',
            '+0x50 (#6207 index check)': 'meta.pdi',
            '+0x58 (stage 103)': 'meta.collateralToken',
            '+0x4a8 (#6213 move_token balance)': 'total_net_deposit',
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    result = bind(data)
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
    print('clearinghouse fields=%d perp_meta fields=%d' % (
        len(result['clearinghouse']['fields']), len(result['perp_meta']['fields'])))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
