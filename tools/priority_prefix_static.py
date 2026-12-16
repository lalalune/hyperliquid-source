#!/usr/bin/env python3
"""RE-003: a static three-byte fixture certificate, never captured-code execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-003-node115-priority-prefix'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OWNERS = [(0x1839480, 0x1839913, 0x641eec0),
          (0x2fbf570, 0x2fbfa03, 0x64644c0),
          (0x48117a0, 0x4811c33, 0x64998d8)]
PREFIX_SIZE = 0x169
PREFIX_SHA = 'b4091a331954a0ae3179501a2950606f7214e9df48ae684be0062a652f0913c2'
EPILOGUE = bytes.fromhex('4883c4485b415c415d415e415f5dc3')
BRANCHES = {0x14: (0x84, 0x169), 0x21: (0x84, 0x169),
            0x36: (0x84, 0x486), 0x79: (0x84, 0x188),
            0x82: (0x84, 0x1ce), 0x93: (0x84, 0x486),
            0xcc: (0x84, 0x1e7), 0xd5: (0x84, 0x235),
            0xe6: (0x84, 0x486), 0xfc: (0x85, 0x26d),
            0x11b: (0x85, 0x31b), 0x127: (0x85, 0x38c)}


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
    _exact_dict(BRANCHES, "branches")
    _exact_pinned(BRANCHES, "branches")
    _exact_bytes(EPILOGUE, "epilogue")
    _exact_list(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_path(PACKET, "packet")
    _exact_str(PREFIX_SHA, "prefix sha")
    _exact_int(PREFIX_SIZE, "prefix size", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_path(TARGET, "target")

def read(data, va, n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    matches = [s for s in sections(data) if s['type'] != 8
               and s['address'] <= va and va + n <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError('expected one file-backed mapping')
    s = matches[0]
    off = s['offset'] + va - s['address']
    return off, bytes(data[off:off+n])


def numeric_certificate(prefix):
    """Algebra on the two captured bit tests, not an instruction interpreter."""
    if type(prefix) not in (bytes, bytearray, memoryview):
        raise ValueError("prefix must be an exact bytes-like buffer")
    _exact_tables()
    addend = struct.unpack_from('<Q', prefix, 0x53)[0]
    gates = []
    for shift_offset, threshold_offset in [(0x62, 0x65), (0xb5, 0xb8)]:
        shift = prefix[shift_offset]
        threshold = struct.unpack_from('<I', prefix, threshold_offset)[0]
        accepted = []
        for value in range(256):
            # CVTSI2SD of these zero-extended u8s is exact binary64.
            bits = struct.unpack('<Q', struct.pack('<d', value))[0]
            shifted = ((bits + addend) & ((1 << 64) - 1)) >> shift
            if ((bits >> 63 == 0) and shifted < threshold) or bits == 0:
                accepted.append(value)
        gates.append({'addend': hex(addend), 'shift': shift, 'threshold': threshold,
                      'accepted_u8': accepted})
    return gates


def transfer_certificate(prefix):
    if type(prefix) not in (bytes, bytearray, memoryview):
        raise ValueError("prefix must be an exact bytes-like buffer")
    edges = {}
    for site, (opcode, _) in BRANCHES.items():
        raw = prefix[site:site+6]
        if raw[:2] != bytes([0x0f, opcode]):
            raise ValueError('prefix conditional opcode changed')
        edges[site] = site + 6 + struct.unpack_from('<i', raw, 2)[0]
    if prefix[0x164] != 0xe9:
        raise ValueError('prefix epilogue jump opcode changed')
    edges[0x164] = 0x169 + struct.unpack_from('<i', prefix, 0x165)[0]
    return edges


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    _, fs, _ = fde_extents(data)
    frames = {(f['start'], f['end']): f for f in fs}
    relsec = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    rels = {a: (i, v) for a, i, v in struct.iter_unpack('<QQq', data[relsec['offset']:relsec['offset']+relsec['size']])}
    owners = []
    text = b'struct PriorityRateDelayParams with 6 elements'
    for start, end, slot in OWNERS:
        if (start, end) not in frames:
            raise ValueError('priority prefix FDE changed')
        off, body = read(data, start, end-start)
        prefix = body[:PREFIX_SIZE]
        gates = numeric_certificate(prefix)
        if any(g['accepted_u8'] != list(range(256)) for g in gates):
            raise ValueError('numeric gate excludes a u8 value')
        edges = transfer_certificate(prefix)
        if edges != {**{s: d for s, (_, d) in BRANCHES.items()}, 0x164: 0x25e}:
            raise ValueError('prefix transfer destination changed')
        if hashlib.sha256(prefix).hexdigest() != PREFIX_SHA or body[0x25e:0x26d] != EPILOGUE:
            raise ValueError('prefix dataflow or epilogue changed')
        info, string_va = rels.get(slot, (None, None))
        if info != 8 or read(data, slot+8, 8)[1] != struct.pack('<Q', len(text)) or read(data, string_va, len(text))[1] != text:
            raise ValueError('priority diagnostic relocation/text changed')
        # Three different missing-prefix branches bind the same diagnostic.
        diagnostic_leas = []
        for relative in [0x16d, 0x1d2, 0x239]:
            code = body[relative:relative+7]
            if code[:3] != b'\x48\x8d\x15' or start+relative+7+struct.unpack_from('<i',code,3)[0] != slot:
                raise ValueError('priority diagnostic LEA changed')
            diagnostic_leas.append(hex(start+relative))
        raw_frames = {}
        for kind in ['fde', 'cie']:
            va = frames[(start, end)][kind]
            n = struct.unpack('<I', read(data, va, 4)[1])[0] + 4
            raw_frames[kind] = {'va': hex(va), 'bytes_hex': read(data, va, n)[1].hex()}
        owners.append({'start': hex(start), 'end': hex(end), 'file_offset': hex(off),
                       'bytes': len(body), 'body_sha256': hashlib.sha256(body).hexdigest(),
                       'diagnostic_slot': hex(slot), 'diagnostic_string_va': hex(string_va),
                       'diagnostic_leas': diagnostic_leas, 'frames': raw_frames,
                       'numeric_gates': [{k:v for k,v in g.items() if k != 'accepted_u8'} | {'accepted_u8_count':len(g['accepted_u8']), 'accepted_u8_range':[0,255]} for g in gates], 'transfers_relative_to_start': {hex(a):hex(b) for a,b in edges.items()}})
    return {'target_sha256': SHA, 'owners': owners, 'prefix_sha256': PREFIX_SHA,
            'input_form': 'non-null cursor p; end p+3; finite item counter <= u64::MAX-3; valid nonaliasing buffers',
            'number_of_three_u8_value_combinations': 256**3,
            'defined_output': {'qword+0x0': 0, 'qword+0x10': 0, 'byte+0x38': 0,
                               'f64+0x20': 'first u8', 'f64+0x28': 'second u8', 'f64+0x30': 'third u8'},
            'unspecified_output': ['+0x8..+0xf (incoming XMM4 low bits)', '+0x18..+0x1f (incoming XMM0 low bits)', 'padding/other bytes'],
            'incoming_state_after_local_path': 'cursor p+3; counter c+3',
            'calls_on_certified_path': 0, 'captured_code_executed': False,
            'limits': 'Static normal local path only. No Rust type/Option ABI, wire codec, semantic field names, API acceptance, caller reachability, general suffix/default/helper behavior, clone identity outside measured ranges, or progress gate.'}


def generate(binary, output):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    data = binary.read_bytes()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('expected pinned node115')
    report = analyze(data)
    output.mkdir(parents=True, exist_ok=True)
    lines = []
    with tempfile.TemporaryDirectory() as directory:
        snap = Path(directory) / 'node115.elf'
        snap.write_bytes(data)
        frames = subprocess.check_output(['readelf', '-wf', str(snap)], text=True)
        for start, end, slot in OWNERS:
            matched = [l for l in frames.splitlines() if f'pc={start:016x}..{end:016x}' in l]
            if len(matched) != 1:
                raise ValueError('native priority FDE disagreement')
            lines.extend(matched)
            asm = subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16', f'--start-address={start:#x}',f'--stop-address={end:#x}',str(snap)],text=True)
            ins = decode_export(asm, start, end, read(data,start,end-start)[1])
            observed = {}
            for line in asm.splitlines():
                if re.match(r'^\s*[0-9a-f]+:', line):
                    at = int(line.split(':',1)[0],16)
                    observed[at-start] = line.split('\t')[-1].split()[0]
            prefix_transfers = {a for a,op in observed.items() if a<PREFIX_SIZE and op.startswith(('j','loop','call','ret'))}
            if prefix_transfers != set(BRANCHES) | {0x164} or observed.get(0x26c) != 'ret':
                raise ValueError('native prefix transfer set changed')
            if not {start+0x16d,start+0x1d2,start+0x239,start+0x25e} <= set(ins):
                raise ValueError('priority evidence boundary disagreement')
            (output/f'{start:x}.objdump.txt').write_bytes(asm.replace(str(snap),'<authenticated-node115>').encode('utf-8'))
    (output/'frames.txt').write_bytes(('\n'.join(lines)+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=TARGET)
    p.add_argument('--output',type=Path,default=ROOT/'work/priority-prefix115')
    args=p.parse_args()
    result=generate(args.binary,args.output)
    print(json.dumps({'owners':len(result['owners']), 'certified_input_value_combinations':256**3, 'executed':False}))
