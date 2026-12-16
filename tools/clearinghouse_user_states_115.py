#!/usr/bin/env python3
"""Bind the node #115 Clearinghouse.user_states struct and its per-user entries (stage 105).

Continues #6218 and #6219. The Clearinghouse serializer 0x4482170 passes
`lea rdi,[rbx+0x60]` (user_states) to 0x446b620. That serializer writes six
named fields of a 0xe8-byte struct, each value taken from rbx (user_states)
plus a fixed displacement; two fields go through one-field helpers that load
their own name. Field user_to_state (+0x0) is written by 0x4663f30 as a JSON
array of [key, value] pairs over 0x98-byte entries: the key is the 20 bytes
at entry +0x80 (hex-encoded into a 0x2a-byte buffer by 0x3ee7590) and the
value is entry +0x0 written by 0x3beac00, which emits six one-letter fields.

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
PACKET = ROOT / 'research/work-items/RE-008-clearinghouse-user-states-115'

US_SERIALIZER = 0x446b620
ENTRY_SERIALIZER = 0x4663f30
VALUE_SERIALIZER = 0x3beac00
CALLER = (0x4482244, '488d7b60', 0x4482279)   # Clearinghouse: lea rdi,[rbx+0x60]; call 0x446b620

# name, name-lea VA, length, offset-insn VA, offset-insn bytes, offset, value-call VA, callee
USER_STATES = (
    ('user_to_state', 0x446b671, 13, 0x446b680, '4889d9', 0x0, 0x446b683, ENTRY_SERIALIZER),
    ('users_with_positions', 0x446b69b, 20, 0x446b6b9, '488db3b0000000', 0xb0, 0x446b6f1, 0x4614d00),
    ('check_all_users_for_liquidatables', 0x446b715, 33, 0x446b70e, '488d8be0000000', 0xe0, 0x446b724,
     0x4649840),
    ('asset_to_oi_szi', 0x446b73b, 15, 0x446b734, '488d8b90000000', 0x90, 0x446b74a, 0x4664840),
)
# fields written by helpers that load their own name: helper, name-lea VA, length, arg insn, bytes, offset, call
HELPER_FIELDS = (
    ('open_order_tracker', 0x44f4610, 0x44f4624, 18, 0x446b754, '488d7348', 0x48, 0x446b75b),
    ('ar', 0x44f4ad0, 0x44f4ae4, 2, 0x446b765, '4881c3c8000000', 0xc8, 0x446b772),
)

# user_to_state entries: stride, key offset, key length, hex buffer, key call, value call
ENTRY_FIXED = {
    0x4663fd1: '4869c398000000',   # imul rax,rbx,0x98   (entry stride)
    0x4664112: '480580000000',     # add rax,0x80        (key at entry +0x80)
    0x4664192: 'be2a000000',       # mov esi,0x2a        (hex buffer: '0x' + 40 digits)
    0x4664197: 'b914000000',       # mov ecx,0x14        (key length 20)
}
ENTRY_CALLS = {0x46641ae: 0x3ee7590, 0x466425d: VALUE_SERIALIZER}

# per-user value: name, name-lea VA, offset-insn VA, bytes, offset, value-call VA, callee
VALUE_FIELDS = (
    ('u', 0x3bead84, 0x3beac14, '488b4748', 0x48, 0x3beaddf, 0x41d5380),
    ('p', 0x3beae25, 0x3beae78, '4c89ef', 0x0, 0x3beae7e, 0x4206910),
    ('D', 0x3beaec0, 0x3beac5b, '498d7d28', 0x28, 0x3beaed4, 0x464d090),
    ('l', 0x3beaf05, 0x3beaf26, '498d5d68', 0x68, 0x3beaf6f, 0x4592eb0),
    ('S', 0x3beaf93, 0x3beafb4, '498d7d50', 0x50, 0x3beafe9, 0x36752b0),
    ('r', 0x3beb013, 0x3beb00f, '4983c560', 0x60, 0x3beb027, 0x465f980),
)
VALUE_FIXED = {
    0x3bead78: '4c8b6c2460',   # mov r13,[rsp+0x60]  (entry base reloaded)
    0x3bead7d: '4c8b742468',   # mov r14,[rsp+0x68]  (entry +0x28)
    0x3beadda: '488b742448',   # mov rsi,[rsp+0x48]  (u value = entry +0x48)
    0x3beaed1: '4c89f1',       # mov rcx,r14         (D value)
    0x3beb024: '4c89e9',       # mov rcx,r13         (r value = entry +0x60)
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
    _exact_tuple(CALLER, "caller")
    _exact_pinned(CALLER, "caller")
    _exact_dict(ENTRY_CALLS, "entry calls")
    _exact_pinned(ENTRY_CALLS, "entry calls")
    _exact_dict(ENTRY_FIXED, "entry fixed")
    _exact_pinned(ENTRY_FIXED, "entry fixed")
    _exact_int(ENTRY_SERIALIZER, "entry serializer", 1 << 512, -(1 << 512))
    _exact_tuple(HELPER_FIELDS, "helper fields")
    _exact_pinned(HELPER_FIELDS, "helper fields")
    _exact_path(PACKET, "packet")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_tuple(USER_STATES, "user states")
    _exact_pinned(USER_STATES, "user states")
    _exact_int(US_SERIALIZER, "us serializer", 1 << 512, -(1 << 512))
    _exact_tuple(VALUE_FIELDS, "value fields")
    _exact_pinned(VALUE_FIELDS, "value fields")
    _exact_dict(VALUE_FIXED, "value fixed")
    _exact_pinned(VALUE_FIXED, "value fixed")
    _exact_int(VALUE_SERIALIZER, "value serializer", 1 << 512, -(1 << 512))

def fixed(data, va, expect):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(expect, "expect")
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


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
    raw = read_va(data, lea_va, 7)
    if raw[:3] != b'\x48\x8d\x35':
        raise ValueError(f'name load at {lea_va:#x} changed')
    target = lea_va + 7 + struct.unpack_from('<i', raw, 3)[0]
    if bytes([0xba]) + struct.pack('<I', length) not in read_va(data, lea_va + 7, 14):
        raise ValueError(f'name length near {lea_va:#x} changed')
    return target, read_va(data, target, length).decode()


def bind(data, fdes=None):
    _exact_image_data(data, "data")
    if fdes is not None:
        if type(fdes) not in (list, tuple):
            raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    fixed(data, CALLER[0], CALLER[1])
    if call_target(data, CALLER[2]) != US_SERIALIZER:
        raise ValueError('user_states serializer call changed')
    fields = []
    for (name, lea_va, length, off_va, off_bytes, offset, call_va, callee) in USER_STATES:
        target, text = name_at(data, lea_va, length)
        if text != name:
            raise ValueError(f'field name at {target:#x} changed')
        fixed(data, off_va, off_bytes)
        if call_target(data, call_va) != callee:
            raise ValueError(f'value call at {call_va:#x} changed')
        fields.append({'name': name, 'name_va': hex(target), 'offset': hex(offset), 'offset_insn': hex(off_va),
                       'value_fn': hex(callee)})
    for (name, helper, lea_va, length, off_va, off_bytes, offset, call_va) in HELPER_FIELDS:
        target, text = name_at(data, lea_va, length)
        if text != name:
            raise ValueError(f'helper field name at {target:#x} changed')
        fixed(data, off_va, off_bytes)
        if call_target(data, call_va) != helper:
            raise ValueError(f'helper call at {call_va:#x} changed')
        fields.append({'name': name, 'name_va': hex(target), 'offset': hex(offset), 'offset_insn': hex(off_va),
                       'value_fn': hex(helper) + ' (helper writes name)'})
    for va, expect in ENTRY_FIXED.items():
        fixed(data, va, expect)
    for va, callee in ENTRY_CALLS.items():
        if call_target(data, va) != callee:
            raise ValueError(f'entry call at {va:#x} changed')
    for va, expect in VALUE_FIXED.items():
        fixed(data, va, expect)
    values = []
    for (name, lea_va, off_va, off_bytes, offset, call_va, callee) in VALUE_FIELDS:
        target, text = name_at(data, lea_va, 1)
        if text != name:
            raise ValueError(f'value field name at {target:#x} changed')
        fixed(data, off_va, off_bytes)
        if call_target(data, call_va) != callee:
            raise ValueError(f'value field call at {call_va:#x} changed')
        values.append({'name': name, 'name_va': hex(target), 'offset': hex(offset), 'offset_insn': hex(off_va),
                       'value_fn': hex(callee)})
    offsets = sorted(int(f['offset'], 16) for f in fields)
    if offsets != [0x0, 0x48, 0x90, 0xb0, 0xc8, 0xe0]:
        raise ValueError('user_states offsets changed')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'caller': {'site': hex(CALLER[0]), 'insn': 'lea rdi,[rbx+0x60]', 'call': hex(CALLER[2]),
                   'serializer': hex(US_SERIALIZER)},
        'user_states_size': hex(0x148 - 0x60),
        'user_states_fields': sorted(fields, key=lambda f: int(f['offset'], 16)),
        'user_to_state': {
            'writer': hex(ENTRY_SERIALIZER), 'entry_stride': '0x98', 'key_offset': '0x80', 'key_len': 20,
            'key_encoder': '0x3ee7590 (hex into 0x2a-byte buffer)', 'value_offset': '0x0',
            'value_serializer': hex(VALUE_SERIALIZER), 'form': 'JSON array of [key, value] pairs',
        },
        'per_user_value_fields': values,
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
    print(f"user_states_fields={len(result['user_states_fields'])} value_fields={len(result['per_user_value_fields'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
