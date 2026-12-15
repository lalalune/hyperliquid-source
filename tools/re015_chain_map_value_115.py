#!/usr/bin/env python3
"""Bind one node #115 hyperliquidChain map value to its codec tag byte source."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER_FDE = (0x2406120, 0x24064e4)
CALL_SITE = 0x24062c7
CODEC = 0x2674b80
KEY_VA = 0x455a90
KEY = b'hyperliquidChain'
VALUE_FLOW = (0x2406277, 0x24062cc)
VALUE_FLOW_HEX = (
    '498d773041807e1b01753f498b0e498b46104839c10f84ae010000'
    '498b5608c60402b048ffc0498946104829c14883f90f0f86bf010000'
    '0f1005dbf704fe0f1104024883c010498946104889e74c89f2e8b4e82600'
)
KEY_PATH_EDGES = (
    # (instruction VA, instruction bytes, displacement offset, length, target)
    (0x2406280, '753f', 1, 2, 0x24062c1),
    (0x240628c, '0f84ae010000', 2, 6, 0x2406440),
    (0x24062a8, '0f86bf010000', 2, 6, 0x240646d),
)
CAPACITY_PATHS = {
    0x2406440: {
        'end': 0x240646d,
        'bytes': 'ba01000000b90100000041b8010000004c89f74989f54889c6'
                 'e8f27bf1ff4c89ee498b0e498b4610e925feffff',
        'call': 0x2406459,
        'rejoin': 0x2406468,
        'expected_rejoin': 0x2406292,
        'save_rsi': 0x2406453,
        'restore_rsi': 0x240645e,
    },
    0x240646d: {
        'end': 0x240649b,
        'bytes': 'ba10000000b90100000041b8010000004c89f74989f54889c6'
                 'e8c57bf1ff4c89ee498b5608498b4610e913feffff',
        'call': 0x2406486,
        'rejoin': 0x2406496,
        'expected_rejoin': 0x24062ae,
        'save_rsi': 0x2406480,
        'restore_rsi': 0x240648b,
    },
}
TEXT = {
    0x2406277: '498d7730',          # rsi = caller field base + 0x30
    0x240627b: '41807e1b01',        # cmp byte [r14+0x1b], 1
    0x2406280: '753f',              # skip key prefix and join serializer call
    0x2406296: 'c60402b0',          # append fixstr(16)
    0x24062ae: '0f1005dbf704fe',    # load key bytes
    0x24062b5: '0f110402',          # append key bytes
    0x24062c1: '4889e7',            # codec arg 1: scratch result
    0x24062c4: '4c89f2',            # codec arg 3: output vector
    0x24062c7: 'e8b4e82600',         # direct serializer call
    0x2674b87: '0fb60e',             # codec reads byte [rsi] as tag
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
    _exact_tuple(CALLER_FDE, "caller fde")
    _exact_pinned(CALLER_FDE, "caller fde")
    _exact_int(CALL_SITE, "call site", 1 << 512, -(1 << 512))
    _exact_dict(CAPACITY_PATHS, "capacity paths")
    _exact_pinned(CAPACITY_PATHS, "capacity paths")
    _exact_int(CODEC, "codec", 1 << 512, -(1 << 512))
    _exact_bytes(KEY, "key")
    _exact_tuple(KEY_PATH_EDGES, "key path edges")
    _exact_pinned(KEY_PATH_EDGES, "key path edges")
    _exact_int(KEY_VA, "key va", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_dict(TEXT, "text")
    _exact_pinned(TEXT, "text")
    _exact_tuple(VALUE_FLOW, "value flow")
    _exact_pinned(VALUE_FLOW, "value flow")
    _exact_str(VALUE_FLOW_HEX, "value flow hex")

def load_codec():
    _exact_tables()
    path = ROOT / 'tools/re015_chain_codec_115.py'
    spec = importlib.util.spec_from_file_location('chain_codec_115', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def extract(data, authenticate=True):
    _exact_image_data(data, "data")
    _exact_bool(authenticate, "authenticate")
    _exact_tables()
    digest = hashlib.sha256(data).hexdigest()
    if authenticate and digest != TARGET_SHA256:
        raise ValueError(f'target digest mismatch: {digest}')
    secs = sections(data)

    def read_va(va, size, section_name):
        matches = [s for s in secs if s['name'] == section_name and s['type'] != 8
                   and s['address'] <= va and va + size <= s['address'] + s['size']]
        if len(matches) != 1:
            raise ValueError(f'{va:#x}: no unique file-backed {section_name} mapping')
        sec = matches[0]
        off = sec['offset'] + va - sec['address']
        return data[off:off + size]

    observed = {}
    for va, hx in TEXT.items():
        raw = read_va(va, len(bytes.fromhex(hx)), '.text')
        if raw.hex() != hx:
            raise ValueError(f'{va:#x}: instruction bytes changed ({raw.hex()})')
        observed[va] = raw
    flow = read_va(VALUE_FLOW[0], len(bytes.fromhex(VALUE_FLOW_HEX)), '.text')
    if flow.hex() != VALUE_FLOW_HEX:
        raise ValueError('value-source-to-call instruction span changed')
    key_path_edges = []
    for va, hx, disp_offset, insn_len, expected_target in KEY_PATH_EDGES:
        raw = flow[va - VALUE_FLOW[0]:va - VALUE_FLOW[0] + insn_len]
        if raw.hex() != hx:
            raise ValueError(f'{va:#x}: key-path branch bytes changed')
        branch_target = va + insn_len + int.from_bytes(raw[disp_offset:], 'little', signed=True)
        if branch_target != expected_target:
            raise ValueError(f'{va:#x}: key-path branch target changed: {branch_target:#x}')
        key_path_edges.append({'instruction': va, 'bytes_hex': raw.hex(),
                               'target': branch_target})
    capacity_paths = []
    for start, spec in CAPACITY_PATHS.items():
        path_bytes = read_va(start, len(bytes.fromhex(spec['bytes'])), '.text')
        if path_bytes.hex() != spec['bytes']:
            raise ValueError(f'{start:#x}: capacity-fallback instruction span changed')
        save_offset = spec['save_rsi'] - start
        restore_offset = spec['restore_rsi'] - start
        if path_bytes[save_offset:save_offset + 3].hex() != '4989f5':
            raise ValueError(f'{spec["save_rsi"]:#x}: source pointer is not saved in r13')
        if path_bytes[restore_offset:restore_offset + 3].hex() != '4c89ee':
            raise ValueError(f'{spec["restore_rsi"]:#x}: source pointer is not restored from r13')
        call_offset = spec['call'] - start
        call_bytes = path_bytes[call_offset:call_offset + 5]
        call_target = spec['call'] + 5 + struct.unpack('<i', call_bytes[1:])[0]
        if call_target != 0x231e050:
            raise ValueError(f'{spec["call"]:#x}: capacity helper target changed: {call_target:#x}')
        branch_offset = spec['rejoin'] - start
        branch = path_bytes[branch_offset:branch_offset + 5]
        rejoin_target = spec['rejoin'] + 5 + struct.unpack('<i', branch[1:])[0]
        if rejoin_target != spec['expected_rejoin']:
            raise ValueError(f'{spec["rejoin"]:#x}: capacity path rejoin changed: {rejoin_target:#x}')
        capacity_paths.append({'start': start, 'end': spec['end'],
                               'bytes_hex': path_bytes.hex(),
                               'sha256': hashlib.sha256(path_bytes).hexdigest(),
                               'save_rsi': spec['save_rsi'], 'save_rsi_bytes': '4989f5',
                               'restore_rsi': spec['restore_rsi'], 'restore_rsi_bytes': '4c89ee',
                               'call_site': spec['call'], 'call_target': call_target,
                               'rejoin_site': spec['rejoin'],
                               'rejoin_target': rejoin_target})

    call = observed[CALL_SITE]
    target = CALL_SITE + len(call) + struct.unpack('<i', call[1:])[0]
    if target != CODEC:
        raise ValueError(f'call target changed: {target:#x}')
    branch = observed[0x2406280]
    branch_target = 0x2406280 + len(branch) + int.from_bytes(branch[1:], 'little', signed=True)
    if branch_target != 0x24062c1:
        raise ValueError(f'nonmatching path no longer joins serializer call: {branch_target:#x}')
    key_load = observed[0x24062ae]
    key_target = 0x24062ae + len(key_load) + struct.unpack('<i', key_load[3:])[0]
    if key_target != KEY_VA:
        raise ValueError(f'key address changed: {key_target:#x}')
    if read_va(KEY_VA, len(KEY), '.rodata') != KEY:
        raise ValueError('key bytes changed')

    _, fdes = eh_frame_records(data, secs)
    owner = [f for f in fdes if f['start'] <= CALL_SITE < f['end']]
    if len(owner) != 1 or (owner[0]['start'], owner[0]['end']) != CALLER_FDE:
        raise ValueError('caller FDE changed or ambiguous')

    codec = load_codec()
    native = codec.build(data)
    if not native['summary']['reconstruction_matches_all']:
        raise ValueError('chain codec reconstruction does not match target')
    names = [codec.recon_serialize(tag, 64, 0)[0].decode('latin1')
             for tag in range(4)]
    expected_names = ['\xa5Local', '\xa7Sandbox', '\xa7Testnet', '\xa7Mainnet']
    if names != expected_names:
        raise ValueError(f'codec values differ: {names!r}')

    return {
        'target': {'release': 115, 'sha256': digest,
                   'coordinate': 'ELF virtual address'},
        'caller': {'fde': {'start': owner[0]['start'], 'end': owner[0]['end']},
                   'serializer_call_site': CALL_SITE, 'call_target': target},
        'key_prefix_gate': {'compare_instruction': 0x240627b,
                            'tested_byte_offset': 0x1b,
                            'writes_key_prefix_if_byte_equals': 1,
                            'branch_instruction': 0x2406280,
                            'unequal_target': branch_target,
                            'both_paths_reach_serializer_call': True},
        'key_path_edges': key_path_edges,
        'map_entry': {'key': KEY.decode(), 'key_va': KEY_VA,
                      'fixstr_marker_site': 0x2406296,
                      'fixstr_marker': 0xb0,
                      'value_source': {'base_register_at_call': 'r15',
                                       'byte_offset': 0x30,
                                       'pointer_setup_site': 0x2406277,
                                       'codec_input': 'first byte at [rsi]'},
                      'codec_entry': CODEC,
                      'tag_values': [{'tag': tag, 'wire_bytes_hex': names[tag][1:].encode('ascii').hex(),
                                      'wire_name': names[tag][1:]}
                                     for tag in range(4)]},
        'value_flow_span': {'start': VALUE_FLOW[0], 'end': VALUE_FLOW[1],
                            'bytes_hex': flow.hex(),
                            'sha256': hashlib.sha256(flow).hexdigest()},
        'capacity_fallback_paths': capacity_paths,
        'limits': ['The containing FDE is not claimed to be a complete source-function boundary.',
                   'The caller record owner and origin of r15+0x30 are unresolved.',
                   'The byte at r14+0x1b is recorded as a branch predicate only; its source-level meaning is unknown.',
                   'The tag-to-name mapping is inherited from the separately verified chain-codec packet; this packet does not connect it to the global chain selector or a live network.',
                   'Tag bytes outside 0 through 3 are not modeled or claimed.'],
    }


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--binary', type=Path, default=TARGET)
    args = parser.parse_args(argv)
    report = extract(args.binary.read_bytes())
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"verified key={report['map_entry']['key']} source=r15+0x30 tags=4")


if __name__ == '__main__':
    main()
