#!/usr/bin/env python3
"""RE-001: selected node115 byte-fed first-value rejection; no target execution."""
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
PACKET = ROOT / 'research/work-items/RE-001-node115-u8-rejection'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES = {'config': (0x186d0f0, 0x186d3a1), 'change': (0x18500a0, 0x18503fc),
          'enum_u8': (0x2751700, 0x2751772), 'option_u8': (0x26502f0, 0x2650362),
          'carrier': (0x18be120, 0x18be1ba), 'length': (0x17fbb40, 0x17fbb9d),
          'expect_enum': (0x2773d10, 0x2773d29), 'expect_option': (0x26a1410, 0x26a1429)}
RELATIVE = {0x643a610: 0x2773d10, 0x6436ae8: 0x26a1410,
            0x64dfed0: 0x5c4f380, 0x64df6e8: 0x141e3a0,
            0x641f450: 0x5cbd5d, 0x641f200: 0x5cb11e}
CALLS = {0x186d16c: 0x2751700, 0x18500f5: 0x26502f0,
         0x2751764: 0x18be120, 0x2650354: 0x18be120,
         0x17fbb8f: 0x18be120, 0x18500d6: 0x17fbb40}
CONTROLS = {
    0x186d0fe: '4c8b2e4d85ed74094c8b7e084d39fd7523',
    0x186d10f: '488d153a23bb04488d0d73fdba0431f6',
    0x186d12d: 'e90eeaf8ff',
    0x186d132: '48897c2408498d6d0148892e4c8b66104983fcff0f8448020000',
    0x186d151: '410fb645004989f648894c241048894e10',
    0x186d171: '0fb64424180fb67424193c090f85b4000000',
    0x186d237: '660f1044241a0f104c2428488b4c24080f114910660f114102880140887101',
    0x18500b1: '4c8b264d85e474094c8b6e084d39ec751b',
    0x18500c2: '488d7b08488d1533f1bc04488d0dbccdbc0431f6',
    0x18500dd: '4c8b7e104983ffff0f84cd020000410fb63424488d7c2410',
    0x18500fa: '0fb64424100fb66c24113c09742f',
    0x1850108: '0f104424120f104c24200f114b180f11430a88430840886b0948c70302000000',
    0x2751708: '400fb6c64889442440c644243801',
    0x2751720: '488d05d18ece03',
    0x2751736: '488b0593e7d803',
    0x2751758: '488d351bd9cffd488d542418',
    0x26502f8: '400fb6c64889442440c644243801',
    0x2650310: '488d05b967de03',
    0x2650326: '488b05a3fbe803',
    0x2650348: '488d352bed dffd488d542418'.replace(' ', ''),
    0x18be183: '488b44241048894318488b042448894308488b44240848894310',
    0x18be1a0: '4883c4185b415c415e415fc3',
    0x2773d1b: '488d35ba4905feba18000000ffe0',
    0x26a141b: '488d35b430f5fdba06000000ffe0',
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
    _exact_dict(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_dict(CONTROLS, "controls")
    _exact_pinned(CONTROLS, "controls")
    _exact_path(PACKET, "packet")
    _exact_dict(RANGES, "ranges")
    _exact_pinned(RANGES, "ranges")
    _exact_dict(RELATIVE, "relative")
    _exact_pinned(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_path(TARGET, "target")

def read(data, va, n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    matches = [s['offset'] + va - s['address'] for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError('expected unique file-backed mapping')
    off = matches[0]
    return off, bytes(data[off:off + n])


def tag_constants(data):
    _exact_image_data(data, "data")
    raw = read(data, 0x18be19d, 3)[1]
    if raw[:2] != b'\xc6\x03':
        raise ValueError('carrier tag-store opcode changed')
    compares = []
    for va in [0x186d17b, 0x1850104]:
        code = read(data, va, 2)[1]
        if code[0] != 0x3c:
            raise ValueError('caller comparison opcode changed')
        compares.append(code[1])
    return raw[2], compares


def constructor_graph(data):
    """A static basic-block supergraph; calls model normal fallthrough only."""
    _exact_image_data(data, "data")
    def destination(site, opcode):
        raw = read(data, site, 2)[1]
        if raw[0] != opcode:
            raise ValueError('carrier branch opcode changed')
        return site + 2 + struct.unpack('<b', raw[1:])[0]
    edges = {0x18be120: [0x18be137, destination(0x18be135, 0x75)],
             0x18be137: [destination(0x18be143, 0xeb)],
             0x18be145: [0x18be14a, destination(0x18be148, 0x74)],
             0x18be14a: [0x18be15b, destination(0x18be159, 0x74)],
             0x18be15b: [destination(0x18be16d, 0xeb)],
             0x18be16f: [0x18be175], 0x18be175: [0x18be183],
             0x18be183: [0x18be19d], 0x18be19d: [0x18be1a0],
             0x18be1a0: [], 0x18be1ac: []}
    if any(v not in edges for vs in edges.values() for v in vs):
        raise ValueError('carrier branch leaves declared basic-block certificate')
    return edges


def has_path(edges, start, end, blocked=None):
    _exact_dict(edges, "edges")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    if blocked is not None:
        _exact_int(blocked, "blocked", 1 << 512, -(1 << 512))
    pending, seen = [start], set()
    while pending:
        v = pending.pop()
        if v == blocked or v in seen:
            continue
        if v == end:
            return True
        seen.add(v)
        pending.extend(edges[v])
    return False


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    _, frames, _ = fde_extents(data)
    mapping = {(f['start'], f['end']): f for f in frames}
    if any(pair not in mapping for pair in RANGES.values()):
        raise ValueError('rejection scope FDE changed')
    tag, comparisons = tag_constants(data)
    if tag != 6 or comparisons != [9, 9]:
        raise ValueError('first-value rejection tag relation changed')
    graph = constructor_graph(data)
    if not has_path(graph, 0x18be120, 0x18be1a0) or has_path(graph, 0x18be120, 0x18be1a0, 0x18be19d):
        raise ValueError('normal-return path bypasses carrier tag write')
    for va, value in CONTROLS.items():
        expected = bytes.fromhex(value)
        if read(data, va, len(expected))[1] != expected:
            raise ValueError(f'rejection instruction changed at {va:#x}')
    for site, target in CALLS.items():
        raw = read(data, site, 5)[1]
        if raw[0] != 0xe8 or site + 5 + struct.unpack_from('<i', raw, 1)[0] != target:
            raise ValueError('rejection direct call changed')
    sec = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    rels = {a: (i, v) for a, i, v in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']])}
    if any(rels.get(a) != (8, v) for a, v in RELATIVE.items()):
        raise ValueError('rejection type/format relocation changed')
    literals = [(0x7c86dc, b'enum ReferenceOracleMode'), (0x5f44d6, b'option'),
                (0x44f07a, b'\x0einvalid type: \xc0\x0b, expected \xc0\0')]
    for va, text in literals:
        if read(data, va, len(text))[1] != text:
            raise ValueError('rejection expectation/template changed')
    diagnostics = []
    for slot, name in [(0x641f450, 'ReferenceOracleConfig'), (0x641f200, 'UnvalidatedReferenceOracleConfigChange')]:
        text = f'struct {name} with 5 elements'.encode()
        if read(data, slot + 8, 8)[1] != struct.pack('<Q', len(text)) or read(data, RELATIVE[slot], len(text))[1] != text:
            raise ValueError('named owner diagnostic changed')
        diagnostics.append({'slot': hex(slot), 'string_va': hex(RELATIVE[slot]), 'text': text.decode()})
    ranges = {}
    for name, (start, end) in RANGES.items():
        off, body = read(data, start, end - start)
        f, frame_raw = mapping[(start, end)], {}
        for key in ['fde', 'cie']:
            va = f[key]
            n = struct.unpack('<I', read(data, va, 4)[1])[0] + 4
            frame_raw[key] = {'va': hex(va), 'bytes_hex': read(data, va, n)[1].hex()}
        ranges[name] = {'start': hex(start), 'end': hex(end), 'file_offset': hex(off),
                        'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest(), 'frame_records': frame_raw}
    return {'target_sha256': SHA, 'ranges': ranges, 'diagnostics': diagnostics,
            'constructor_normal_return_tag': tag, 'caller_continuation_comparisons': comparisons,
            'constructor_graph': {hex(k): [hex(v) for v in values] for k, values in graph.items()},
            'carrier_store_dominates_observed_return': True,
            'relative_bindings': {hex(a): hex(v) for a, v in RELATIVE.items()},
            'instruction_controls': {hex(a): v for a, v in CONTROLS.items()},
            'direct_calls': {hex(a): hex(v) for a, v in CALLS.items()},
            'config_failure_output_byte0': 6, 'change_failure_output_word0': 2,
            'change_failure_inner_byte8': 6, 'captured_binary_executed': False,
            'limits': 'Only these two byte-fed entrypoints under valid input/output buffers and ABI-preserving normal helper returns. No general config decoder, oracle policy, all caller reachability, formatted error text, allocation/unwind/indirect closure, Rust type ABI or positive codec equivalence. No gates.'}


def generate(binary, output):
    _exact_path(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = binary.read_bytes()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('expected pinned node115')
    report = analyze(data)
    output.mkdir(parents=True, exist_ok=True)
    frame_lines = []
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory) / 'node115.elf'
        snapshot.write_bytes(data)
        frames = subprocess.check_output(['readelf', '-wf', str(snapshot)], text=True)
        for name, (start, end) in RANGES.items():
            chosen = [l for l in frames.splitlines() if f'pc={start:016x}..{end:016x}' in l]
            if len(chosen) != 1:
                raise ValueError('native rejection FDE confirmation failed')
            frame_lines.append(f'{name} {chosen[0]}')
            asm = subprocess.check_output(['objdump', '-d', '-M', 'intel', '--insn-width=16',
                                          f'--start-address={start:#x}', f'--stop-address={end:#x}', str(snapshot)], text=True)
            ins = decode_export(asm, start, end, read(data, start, end - start)[1])
            sites = {a for a in CONTROLS if start <= a < end} | {a for a in CALLS if start <= a < end}
            if not sites <= set(ins):
                raise ValueError('rejection controls must start decoded instructions')
            if name in ['carrier', 'enum_u8', 'option_u8', 'length']:
                mnemonics = {int(line.split(':', 1)[0], 16): line.split('\t')[-1].split()[0]
                             for line in asm.splitlines() if re.match(r'^\s*[0-9a-f]+:', line)}
                branches = {a for a, op in mnemonics.items() if op.startswith(('j', 'loop'))}
                returns = {a for a, op in mnemonics.items() if op.startswith('ret')}
                if name == 'carrier':
                    if branches != {0x18be135, 0x18be143, 0x18be148, 0x18be159, 0x18be16d} or returns != {0x18be1ab}:
                        raise ValueError('carrier transfer certificate changed')
                else:
                    expected_return = {'enum_u8': 0x2751771, 'option_u8': 0x2650361, 'length': 0x17fbb9c}[name]
                    calls = {a for a, op in mnemonics.items() if op == 'call'}
                    if branches or returns != {expected_return} or calls != {a for a in CALLS if start <= a < end}:
                        raise ValueError('straight-line rejection helper certificate changed')
            (output / f'{name}.objdump.txt').write_bytes(asm.replace(str(snapshot), '<authenticated-node115>').encode('utf-8'))
    (output / 'frames.txt').write_bytes(('\n'.join(frame_lines) + '\n').encode('utf-8'))
    (output / 'records.json').write_bytes((json.dumps(report, indent=2) + '\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--output', type=Path, default=ROOT / 'work/u8-rejection-115')
    args = parser.parse_args()
    report = generate(args.binary, args.output)
    print(json.dumps({'functions': len(report['ranges']), 'bytes': sum(x['bytes'] for x in report['ranges'].values()), 'executed': False}))
