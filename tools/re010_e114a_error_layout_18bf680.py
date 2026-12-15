#!/usr/bin/env python3
"""Verify one E114A payload helper's fixed 40-byte result envelope."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = ROOT / 'artifacts/node/115/hl-node'
DISPATCH_ARMS = ROOT / 'research/work-items/RE-010-variant-payload-dispatch-115/arms.tsv'
TARGET_SIZE = 105_896_032
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE_BODIES = {
    0x18bf680: (0x18bf6f6, '9da3454c4d7a9b1973b0b8de193d7693e3b2b8ad6d824e48ecb4b970fb6a36bb'),
    0x18be120: (0x18be1ba, '1843d78f492ce208e9a206c7f17e56e5a81e9d88fe9a463346655d81943e8a00'),
    0x141e3a0: (0x141e538, 'aa4d4d0611c533e38c65e1577c0426b5163846c01225556743d4d4345cadd1fe'),
}
EXPECTED_RELOCATIONS = {
    0x64df480: (8, 0, 0x6355830),
    0x64df498: (8, 0, 0x141e264),
    0x64df4a0: (8, 0, 0x635de30),
    0x64df6a0: (8, 0, 0x1680c30),
    0x64df6e8: (8, 0, 0x141e3a0),
    0x64df6f0: (8, 0, 0x1680500),
    0x64dfed0: (8, 0, 0x5c4f380),
    0x64df508: (6, 7, 0),
}
RODATA_WITNESS = (0x44f07a, bytes.fromhex(
    '0e696e76616c696420747970653a20c00b2c20657870656374656420c0002f68'))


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
    _exact_path(DISPATCH_ARMS, "dispatch arms")
    _exact_dict(EXPECTED_RELOCATIONS, "expected relocations")
    _exact_pinned(EXPECTED_RELOCATIONS, "expected relocations")
    _exact_dict(FDE_BODIES, "fde bodies")
    _exact_pinned(FDE_BODIES, "fde bodies")
    _exact_tuple(RODATA_WITNESS, "rodata witness")
    _exact_pinned(RODATA_WITNESS, "rodata witness")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))

def require(ok, message):
    _exact_bool(ok, "ok")
    _exact_str(message, "message")
    if not ok:
        raise ValueError(message)


def section_at(all_sections, name):
    if type(all_sections) not in (list, tuple):
        raise ValueError("all_sections must be an exact list or tuple")
    _exact_value(all_sections, "all_sections")
    _exact_str(name, "name")
    return next(s for s in all_sections if s['name'] == name and s['type'] != 8)


def read_at(data, section, address, size):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    _exact_value(section, "section")
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    require(section['address'] <= address and address + size <= section['address'] + section['size'],
            f'{address:#x}: witness outside {section["name"]}')
    start = section['offset'] + address - section['address']
    return data[start:start + size]


def relocations(data, all_sections):
    _exact_image_data(data, "data")
    if type(all_sections) not in (list, tuple):
        raise ValueError("all_sections must be an exact list or tuple")
    _exact_value(all_sections, "all_sections")
    section = next(s for s in all_sections if s['name'] == '.rela.dyn')
    require(section['size'] % 24 == 0, '.rela.dyn has a non-RELA64 size')
    found = {}
    for offset in range(section['offset'], section['offset'] + section['size'], 24):
        slot, info, addend = struct.unpack_from('<QQq', data, offset)
        if slot in EXPECTED_RELOCATIONS:
            found[slot] = (info & 0xffffffff, info >> 32, addend)
    for slot, expected in EXPECTED_RELOCATIONS.items():
        require(found.get(slot) == expected,
                f'relocation mismatch at {slot:#x}: observed {found.get(slot)!r}, expected {expected!r}')
    return {hex(slot): {'type': values[0], 'symbol_index': values[1], 'addend': hex(values[2])}
            for slot, values in sorted(found.items())}


def extract(data, *, expected_digest=TARGET_SHA256):
    _exact_image_data(data, "data")
    if expected_digest is not None:
        _exact_str(expected_digest, "expected_digest")
    _exact_tables()
    digest = hashlib.sha256(data).hexdigest()
    if expected_digest is not None:
        require(len(data) == TARGET_SIZE and digest == expected_digest,
                f'target size/SHA-256 mismatch: size={len(data)}, sha256={digest}')
    all_sections = sections(data)
    text = section_at(all_sections, '.text')
    rodata = section_at(all_sections, '.rodata')
    _, fdes = eh_frame_records(data, all_sections)
    extent_map = {fde['start']: fde['end'] for fde in fdes}
    bodies = {}
    for start, (end, expected_body_hash) in FDE_BODIES.items():
        require(extent_map.get(start) == end,
                f'FDE mismatch at {start:#x}: observed {extent_map.get(start)!r}, expected {end:#x}')
        body = read_at(data, text, start, end - start)
        body_hash = hashlib.sha256(body).hexdigest()
        require(body_hash == expected_body_hash,
                f'body digest mismatch at {start:#x}: {body_hash}')
        bodies[hex(start)] = {'end': hex(end), 'size': len(body), 'sha256': body_hash,
                              'bytes': body.hex()}
    literal = read_at(data, rodata, RODATA_WITNESS[0], len(RODATA_WITNESS[1]))
    require(literal == RODATA_WITNESS[1], 'rodata witness mismatch at 0x44f07a')
    relocation_evidence = relocations(data, all_sections)
    arm_lines = DISPATCH_ARMS.read_text(encoding='utf-8').splitlines()
    e114a_helper_variants = sorted({int(line.split('\t')[1]) for line in arm_lines[1:]
                                    if line.split('\t')[0] == 'E114A' and '18bf680~' in line})
    expected_variants = [2, 7, 8, 12, 14, 16, 17, 19, 20, 21, 70, 71, 75, 92, 100, 102, 109]
    require(e114a_helper_variants == expected_variants,
            f'E114A dispatch crosswalk changed: {e114a_helper_variants!r}')
    return {
        'target': {'release': 115, 'size': len(data), 'sha256': digest},
        'component': 'action-dispatch',
        'question': 'What 40-byte result envelope does E114A helper 0x18bf680 write, and what formatter path constructs its inner object?',
        'fdes': bodies,
        'relocations': relocation_evidence,
        'dispatch_crosswalk': {
            'evidence_file': 'research/work-items/RE-010-variant-payload-dispatch-115/arms.tsv',
            'helper': '0x18bf680',
            'variants': e114a_helper_variants,
            'count': len(e114a_helper_variants),
        },
        'rodata': {'address': hex(RODATA_WITNESS[0]), 'bytes': literal.hex()},
        'observations': [
            {'address': '0x18bf680', 'fact': 'The helper receives an output pointer, passes output+8 to 0x18be120, then stores the 64-bit value 1 at output+0 and returns the original output pointer.'},
            {'address': 'research/work-items/RE-010-variant-payload-dispatch-115/arms.tsv', 'fact': 'The verified E114A dispatch table maps 17 variants (2, 7, 8, 12, 14, 16, 17, 19, 20, 21, 70, 71, 75, 92, 100, 102 and 109) to this same helper.'},
            {'address': '0x18be120', 'fact': 'The inner constructor writes byte tag 6 at its output base and writes three qwords at offsets +8, +16 and +24 from local values; the resulting inner object occupies 32 bytes.'},
            {'address': '0x18be175', 'fact': 'On the tagged-length branch, the three qwords are length, pointer (or empty sentinel 1), and length; nonempty input is allocated and copied through the observed relocation slots.'},
            {'address': '0x18be137', 'fact': 'On the even-pointer branch, the constructor delegates initialization to the function pointer loaded from GOT slot 0x64df6e8, then copies three qwords from its local record.'},
            {'address': '0x64df6e8', 'fact': 'The R_X86_64_RELATIVE relocation resolves this slot to 0x141e3a0, whose complete FDE is included below.'},
            {'address': '0x141e3a0', 'fact': 'The relocated helper receives an output record, the saved format-text pointer and the descriptor; it allocates a string buffer, passes the buffer plus format/descriptor to slot 0x64df6f0, then copies its three-qword string record to the caller output.'},
            {'address': '0x64df6f0', 'fact': 'The formatter call slot relocates to 0x1680500; this packet records the call boundary and does not claim that callee body.'},
            {'address': '0x18bf6d5', 'fact': 'The helper supplies rodata address 0x44f07a and a descriptor record to the inner constructor; the witnessed bytes begin with the tagged format text `invalid type: ... expected ...`.'},
        ],
        'inference': [
            'Combining the two functions, the bounded output layout is an outer 8-byte value 1 followed by a 32-byte object whose first byte is 6 and whose remaining bytes contain three constructor-produced qwords. These bytes are observed; source-level enum/type names are not established.',
            'For the tagged-length branch, the three qwords have the observed length/pointer/length dataflow. Their Rust-level ownership or semantic field names are not claimed.',
        ],
        'unresolved': [
            'The implementation behind formatter slot 0x64df6f0 and exact formatted output bytes for supplied descriptor values.',
            'The source-level E114A payload type and meaning of the outer value 1 / inner tag 6.',
            'The complete formatting result bytes and runtime reachability of this helper.',
        ],
        'scope': 'Partial static helper result-layout evidence only; no payload type naming, full action path, Rust implementation, runtime execution, or component gate is claimed.',
    }


def main():
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument('--target', type=Path, default=TARGET)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    result = extract(args.target.read_bytes())
    rendered = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding='utf-8')
    else:
        print(rendered, end='')


if __name__ == '__main__':
    main()
