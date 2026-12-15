#!/usr/bin/env python3
"""Extract the node #115 SetDisplayName wire-name to payload-decoder edge.

This digest-specific static profile reads ELF bytes, relocations and unwind
records. It does not execute or emulate the captured node.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import fde_extents

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts/node/115/hl-node'
FUNCTIONS = {
    'action_decoder': (0x2b817d0, 0x2b84365),
    'type_name_matcher': (0x2ba0a70, 0x2ba1aef),
    'payload_decoder': (0x20647f0, 0x2064ffc),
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
    _exact_path(BINARY, "binary")
    _exact_str(DIGEST, "digest")
    _exact_dict(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_path(ROOT, "root")

def va_to_offset(data, secs, va, size=1):
    _exact_image_data(data, "data")
    _exact_secs(secs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    hits = [s for s in secs if s['type'] != 8 and s['address'] <= va
            and va + size <= s['address'] + s['size']]
    if len(hits) != 1:
        raise ValueError(f'{va:#x}+{size:#x} lacks one file-backed section')
    s = hits[0]
    return s['offset'] + va - s['address']


def read_va(data, secs, va, size):
    _exact_image_data(data, "data")
    _exact_secs(secs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    off = va_to_offset(data, secs, va, size)
    return data[off:off + size]


def rela_dyn(data, secs):
    _exact_image_data(data, "data")
    _exact_secs(secs)
    matches = [s for s in secs if s['name'] == '.rela.dyn']
    if len(matches) != 1:
        raise ValueError('Expected one .rela.dyn')
    sec = matches[0]
    if sec['type'] != 4 or sec['size'] % 24:
        raise ValueError('Unsupported .rela.dyn layout')
    off = sec['offset']
    return [struct.unpack_from('<QQq', data, p)
            for p in range(off, off + sec['size'], 24)]


def rel32_target(data, secs, call_va):
    _exact_image_data(data, "data")
    _exact_secs(secs)
    _exact_int(call_va, "call_va", 1 << 128, -(1 << 128))
    raw = read_va(data, secs, call_va, 5)
    if raw[0] != 0xe8:
        raise ValueError(f'{call_va:#x} is not a direct call')
    return call_va + 5 + struct.unpack_from('<i', raw, 1)[0]


def extract(data):
    _exact_image_data(data, "data")
    _exact_tables()
    digest = hashlib.sha256(data).hexdigest()
    if digest != DIGEST:
        raise ValueError(f'Unexpected node #115 digest: {digest}')
    secs = sections(data)
    _, fdes, _ = fde_extents(data)
    fde_by_start = {row['start']: row for row in fdes}
    for name, (start, end) in FUNCTIONS.items():
        row = fde_by_start.get(start)
        if row is None or row['end'] != end:
            raise ValueError(f'{name} FDE boundary mismatch')

    # The outer Action decoder switches on the byte index returned by the
    # content name matcher. Its relative jump table is rooted at 0x607028.
    table_base, index = 0x607028, 19
    table_slot = table_base + index * 4
    rel = struct.unpack('<i', read_va(data, secs, table_slot, 4))[0]
    action_arm = table_base + rel
    if action_arm != 0x2b8367b:
        raise ValueError(f'Unexpected index-19 target: {action_arm:#x}')

    # Length 14 selects the arm that contains the overlapping name compares.
    matcher_table_base, matcher_length = 0x608540, 14
    matcher_table_slot = matcher_table_base + (matcher_length - 4) * 4
    matcher_rel = struct.unpack('<i', read_va(data, secs, matcher_table_slot, 4))[0]
    matcher_arm = matcher_table_base + matcher_rel
    if matcher_arm != 0x2ba0d30:
        raise ValueError(f'Unexpected length-14 matcher arm: {matcher_arm:#x}')
    # Exact compare is two overlapping 8-byte constants for the 14-byte name.
    compare_start = 0x2ba0d54
    cmp = read_va(data, secs, compare_start, 0x22)
    first = struct.unpack_from('<Q', cmp, 2)[0].to_bytes(8, 'little')
    second = struct.unpack_from('<Q', cmp, 0x0f)[0].to_bytes(8, 'little')
    recovered_name = first + second[2:]
    branch_va = compare_start + 0x1e
    branch_bytes = read_va(data, secs, branch_va, 6)
    if branch_bytes[:2] != b'\x0f\x84':
        raise ValueError('SetDisplayName compare does not end in expected JE')
    compare_target = branch_va + 6 + struct.unpack_from('<i', branch_bytes, 2)[0]
    if recovered_name != b'setDisplayName' or compare_target != 0x2ba19af:
        raise ValueError('SetDisplayName matcher arm mismatch')
    ordinal_store = read_va(data, secs, compare_target, 4)
    if ordinal_store != bytes.fromhex('c6400113'):
        raise ValueError('Matcher arm does not store variant index 19')

    # Read the selected Action decoder arm and its payload descriptor.
    arm_bytes = read_va(data, secs, action_arm, 0x4b)
    call_va = action_arm + 0x21
    call_target = rel32_target(data, secs, call_va)
    if call_target != 0x20647f0:
        raise ValueError(f'Unexpected payload decoder: {call_target:#x}')
    # Fixed RIP displacements in the arm identify the type name and field list.
    if arm_bytes[:7] != bytes.fromhex('488d153da9a6fd'):
        raise ValueError('SetDisplayNameAction literal LEA changed')
    if arm_bytes[7:14] != bytes.fromhex('4c8d0567bd8a03'):
        raise ValueError('SetDisplayName field-descriptor LEA changed')
    type_name_va = action_arm + 7 + struct.unpack_from('<i', arm_bytes, 3)[0]
    fields_va = action_arm + 14 + struct.unpack_from('<i', arm_bytes, 10)[0]
    if type_name_va != 0x5edfbf or fields_va != 0x642f3f0:
        raise ValueError('Action type/field descriptor target mismatch')
    type_name = read_va(data, secs, type_name_va, len(b'SetDisplayNameAction'))
    if type_name != b'SetDisplayNameAction':
        raise ValueError('Action type name literal mismatch')

    # The first 16-byte field descriptor contains a RELATIVE relocation to
    # "displayName" and its byte length. Relocations are kept as data; they
    # are not applied to or written into the captured ELF.
    relocations = rela_dyn(data, secs)
    descriptor_len = struct.unpack('<Q', read_va(data, secs, fields_va + 8, 8))[0]
    field_relocs = [(offset, info, addend) for offset, info, addend in relocations
                    if offset == fields_va and (info >> 32) == 0 and (info & 0xffffffff) == 8]
    if len(field_relocs) != 1 or descriptor_len != 11:
        raise ValueError('Expected one RELATIVE field-name relocation and length 11')
    field_name_va = field_relocs[0][2]
    field_name = read_va(data, secs, field_name_va, descriptor_len)
    if field_name != b'displayName':
        raise ValueError('Unexpected SetDisplayName field name')

    # The action decoder stores the established internal discriminant after
    # the payload helper returns on the selected normal path.
    tag_store_va = action_arm + 0x41
    tag_store = read_va(data, secs, tag_store_va, 6)
    if tag_store[:2] != b'\x41\xbe' or struct.unpack_from('<I', tag_store, 2)[0] != 0x99:
        raise ValueError('Selected arm no longer stores internal tag 0x99')
    output_tag_store = read_va(data, secs, 0x2b84278, 8)
    output_alloc_size = read_va(data, secs, 0x2b842f5, 5)
    output_copy_size = read_va(data, secs, 0x2b84310, 5)
    output_pointer_return = read_va(data, secs, 0x2b8431e, 5)
    output_ret = read_va(data, secs, 0x2b84334, 1)
    if output_tag_store != bytes.fromhex('4c89b424e8010000'):
        raise ValueError('Common output path no longer saves the selected tag')
    if output_alloc_size != bytes.fromhex('bff0000000') or output_copy_size != bytes.fromhex('baf0000000'):
        raise ValueError('Common output path no longer allocates/copies 0xf0 bytes')
    if output_pointer_return != bytes.fromhex('31c04889da') or output_ret != b'\xc3':
        raise ValueError('Common output path no longer returns the allocated object pointer')

    edges = [
        ('wire name', '0x2ba0d54', '0x2ba19af', '14-byte setDisplayName compare; writes index 19'),
        ('length switch', hex(matcher_table_slot), hex(matcher_arm), 'length 14 signed-relative table entry'),
        ('variant table', hex(table_slot), hex(action_arm), 'index 19 signed-relative table entry'),
        ('payload helper', hex(action_arm + 0x21), hex(call_target), 'direct call from selected Action arm'),
        ('field descriptor', hex(fields_va), hex(field_name_va), 'R_X86_64_RELATIVE addend; displayName length 11'),
        ('internal action tag', hex(tag_store_va), '0x99', 'normal path after payload helper'),
        ('allocated Action object', 'offset 0', '0x99 / size 0xf0', 'first qword is tag; returned pointer in rdx'),
    ]
    functions = []
    for name, (start, end) in FUNCTIONS.items():
        functions.append((name, hex(start), hex(end), end - start,
                          hashlib.sha256(read_va(data, secs, start, end-start)).hexdigest()))
    windows = [
        ('name_compare_and_ordinal', compare_start, compare_start + 0x22),
        ('matcher_length14_table_entry', matcher_table_slot, matcher_table_slot + 4),
        ('action_decoder_switch', 0x2b81870, 0x2b81880),
        ('action_index19_table_entry', table_slot, table_slot + 4),
        ('selected_action_arm', action_arm, action_arm + 0x4b),
        ('payload_map_sequence_head', 0x20647f0, 0x206481c),
        ('payload_sequence_key_setup', 0x2064889, 0x20648b4),
        ('action_output_tag_store', 0x2b84278, 0x2b84280),
        ('action_output_allocation', 0x2b842f5, 0x2b842fa),
        ('action_output_copy_size', 0x2b84310, 0x2b84315),
        ('action_output_pointer_return', 0x2b8431e, 0x2b84323),
        ('action_output_return', 0x2b84334, 0x2b84335),
    ]
    return {
        'binary_sha256': digest,
        'wire_name': recovered_name.decode(), 'variant_index': index,
        'matcher_length_arm': hex(matcher_arm),
        'action_arm': hex(action_arm), 'action_type': type_name.decode(),
        'field_name': field_name.decode(), 'field_name_length': descriptor_len,
        'payload_helper': hex(call_target), 'payload_helper_fde': [hex(FUNCTIONS['payload_decoder'][0]), hex(FUNCTIONS['payload_decoder'][1])],
        'internal_tag': '0x99', 'action_output_size': 0xf0, 'action_output_pointer_register': 'rdx',
        'limitations': 'Static edge evidence only; does not reconstruct every malformed-input branch or prove runtime reachability beyond the observed decoder/dispatch bytes.',
    }, edges, functions, windows, data, secs


def write_tsv(path, header, rows):
    _exact_path(path, "path")
    if type(header) not in (list, tuple):
        raise ValueError("header must be an exact list or tuple")
    for _h in header:
        _exact_str(_h, "header")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    _exact_value(rows, "rows")
    with path.open('w', newline='') as f:
        w = csv.writer(f, delimiter='\t', lineterminator='\n')
        w.writerow(header)
        w.writerows(rows)


def generate(binary, out):
    _exact_path(binary, "binary")
    _exact_path(out, "out")
    _exact_tables()
    data = binary.read_bytes()
    summary, edges, functions, windows, data, secs = extract(data)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    write_tsv(out / 'edges.tsv', ['edge', 'from', 'to', 'observation'], edges)
    write_tsv(out / 'functions.tsv', ['role', 'start_va', 'end_va', 'fde_extent_bytes', 'body_sha256'], functions)
    win_rows = []
    for name, start, end in windows:
        raw = read_va(data, secs, start, end-start)
        win_rows.append((name, hex(start), hex(end), len(raw), raw.hex()))
    write_tsv(out / 'windows.tsv', ['name', 'start_va', 'end_va', 'bytes', 'hex'], win_rows)
    manifest = []
    for path in sorted(p for p in out.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'):
        manifest.append(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}')
    (out / 'MANIFEST.sha256').write_text('\n'.join(manifest) + '\n')
    return summary


def main():
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument('--binary', type=Path, default=BINARY)
    ap.add_argument('--out', type=Path, default=ROOT / 'research/work-items/RE-010-display-name-wire-decode-115')
    args = ap.parse_args()
    print(json.dumps(generate(args.binary, args.out), indent=2))


if __name__ == '__main__':
    main()
