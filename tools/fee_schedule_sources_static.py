#!/usr/bin/env python3
"""RE-001: sources of the node115 fee-schedule gate's ordered slices.

Follow-up to `fee_schedule_gate_static.py` (RE-001-node115-fee-schedule-gate).
That packet decodes nine ordering predicates over local slices but binds only
each slice's element 0. This tool decodes, from captured bytes, which input
fields every later element of each slice comes from:

* the 48-byte record list at input+0x08/+0x10, walked by a five-state
  jump-table loop that appends record fields to six local vectors;
* the 16-byte record list at input+0x20/+0x28, appended by three
  vectorised extend loops (body, remainder and unrolled paths).

No captured code is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import fee_schedule_gate_static as gate
from fee_schedule_gate_static import require, code, rel32, rel8, SHA, SIZE, CALLER

PACKET = gate.ROOT/'research/work-items/RE-001-node115-fee-schedule-sources'
JUMP_TABLE = 0x799c8c
STATES = 5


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
    _exact_int(JUMP_TABLE, "jump table", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_dict(SLICE8_BINDING, "slice8 binding")
    _exact_pinned(SLICE8_BINDING, "slice8 binding")
    _exact_int(STATES, "states", 1 << 512, -(1 << 512))

def match(data, va, template):
    """Match hex `template` ('..' = wildcard byte); return the wildcard bytes."""
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(template, "template")
    parts = [template[i:i+2] for i in range(0, len(template), 2)]
    raw = code(data, va, len(parts))
    wild = bytearray()
    for p, b in zip(parts, raw):
        if p == '..':
            wild.append(b)
        else:
            require(int(p, 16) == b, f'template mismatch at {va:#x}')
    return bytes(wild)


def disp(b):
    _exact_image_data(b, "b")
    return struct.unpack('<b', b)[0] if len(b) == 1 else struct.unpack('<i', b)[0]


def stack_store(data, va):
    """movsd [rsp+d],xmmN (disp8 or disp32); returns (xmm, d)."""
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    b = code(data, va, 9)
    require(b[:3] == bytes.fromhex('f20f11'), f'expected movsd store at {va:#x}')
    modrm = b[3]
    require(b[4] == 0x24 and modrm & 0xc7 in (0x44, 0x84), f'expected rsp store at {va:#x}')
    d = b[5] if modrm & 0xc0 == 0x40 else struct.unpack_from('<i', b, 5)[0]
    return (modrm >> 3) & 7, d


def stack_load_xmm0(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    b = code(data, va, 9)
    require(b[:5] in (bytes.fromhex('f20f104424'), bytes.fromhex('f20f108424')), f'expected movsd xmm0,[rsp+d] at {va:#x}')
    return b[5] if b[3] == 0x44 else struct.unpack_from('<i', b, 5)[0]


def tier_loop(data):
    """Decode record fields, the dispatch states and each state's vector/value."""
    _exact_image_data(data, "data")
    # List base and stride: rcx = [input+0x08]; end = rcx + len*3*16; next = rcx+0x30.
    match(data, 0x36a1df7, '488b4310')                   # rax = [input+0x10] (len)
    match(data, 0x36a1e0c, '488b4908')                   # rcx = [input+0x08] (ptr)
    match(data, 0x36a1e10, '488d0440' '48c1e004')         # len*3 << 4
    stride = struct.unpack('<b', match(data, 0x36a1e48, '4883c1..'))[0]
    require(stride == 0x30 and 3*16 == stride, 'tier stride changed')
    # Per-record field loads (rcx = record) and the stack slots they reach.
    fields = {}
    off = disp(match(data, 0x36a1e76, '488b41..'))
    slot = disp(match(data, 0x36a1e7a, '48898424........'))
    fields[off] = {'kind': 'u64', 'slot': slot}
    require(match(data, 0x36a1e82, 'f20f1009') == b'', 'record +0 load changed')
    s1, d1 = stack_store(data, 0x36a1ef3)
    s2, d2 = stack_store(data, 0x36a1efc)
    require(s1 == s2 == 1, 'record +0 store changed')
    fields[0] = {'kind': 'f64', 'slot': d2, 'copy_slot': d1}
    for load, store in [(0x36a1e86, 0x36a1e8b), (0x36a1e91, 0x36a1e96), (0x36a1e9f, 0x36a1ea4), (0x36a1ec4, 0x36a1ec9)]:
        off = disp(match(data, load, 'f20f1041..'))
        x, d = stack_store(data, store)
        require(x == 0, 'record field store register changed')
        fields[off] = {'kind': 'f64', 'slot': d}
    # Dispatch: index = state>=4 ? 4 : state; state' = min(state,3)+1.
    match(data, 0x36a1ead, '31d2' '4883fa03' 'b803000000' '480f42c2')
    match(data, 0x36a1ed2, '48ffc0' '4883fa04' 'b900000000' '410f43cf' '0fb6c9' '48634c8d00' '4801e9')
    require(match(data, 0x36a1e23, '41bf..000000') == b'\x04', 'saturating state changed')
    table = rel32(0x36a1e31, code(data, 0x36a1e31, 7), 7)
    require(table == JUMP_TABLE, 'jump table base changed')
    match(data, 0x36a1f3c, '4983fe03' 'b803000000' '490f42c6' '48ffc0' '4983fe04' '450f43f7' '410fb6ce' '48634c8d00' '4801e9')
    targets = [JUMP_TABLE+x for x in struct.unpack('<5i', code(data, JUMP_TABLE, 20))]
    default_header = disp(match(data, 0x36a1e29, '4c8dac24........'))   # r13
    require(match(data, 0x36a1ef0, '4d89ec') == b'' and match(data, 0x36a1f63, '4d89ec') == b'', 'default vector changed')
    require(stack_load_xmm0(data, 0x36a1f66) == fields[0]['copy_slot']
            and stack_store(data, 0x36a1f6f) == (0, fields[0]['slot']), 'state-0 value reload changed')
    states = []
    for i, t in enumerate(targets):
        if t == 0x36a1f10:
            states.append({'state': i, 'target': hex(t), 'vector_header': default_header, 'value_slot': fields[0]['slot']})
            continue
        if t in (0x36a1f77, 0x36a1f90, 0x36a1fb0):
            require(match(data, t, '4989c6') == b'', 'state prologue changed')
            header = disp(match(data, t+3, '4c8da424........'))
            value = stack_load_xmm0(data, t+11)
            states.append({'state': i, 'target': hex(t), 'vector_header': header, 'value_slot': value})
            continue
        require(t == 0x36a1ff0, 'unexpected jump-table target')
        # Final state: push the u64 to the vector at [rsp+0x60], then the f64 at
        # [rsp+0x248] to the vector whose len lives at [rsp+0x58] (header 0x48).
        h = disp(match(data, t, '488b5c24..'))-0x10
        require(disp(match(data, t+5, '483b5c24..')) == h, 'u64 vector capacity test changed')
        require(disp(match(data, 0x36a2007, '488b4424..')) == h+8, 'u64 vector pointer changed')
        u64 = disp(match(data, 0x36a200c, '488b8c24........'))
        match(data, 0x36a2014, '48890cd8')
        lenslot = disp(match(data, 0x36a2020, '4c8b7424..'))
        require(disp(match(data, 0x36a2025, '4c3b7424..')) == lenslot-0x10, 'f64 vector capacity test changed')
        require(disp(match(data, 0x36a1e4c, '488b4424..')) == lenslot-8, 'f64 vector pointer changed')
        f64 = stack_load_xmm0(data, 0x36a1e51)
        match(data, 0x36a1e5a, 'f2420f1104f0')
        require(disp(match(data, 0x36a1e63, '4c897424..')) == lenslot, 'f64 vector length store changed')
        states.append({'state': i, 'target': hex(t), 'pushes': [{'vector_header': h, 'value_slot': u64, 'kind': 'u64'},
                                                                 {'vector_header': lenslot-0x10, 'value_slot': f64, 'kind': 'f64'}]})
    # The generic push writes [rsp+8] to vector r12: len +0x10, cap +0, ptr +8.
    match(data, 0x36a1f10, '498b5c2410' '493b1c24')
    match(data, 0x36a1f24, '498b442408' 'f20f10442408' 'f20f1104d8' '48ffc3' '49895c2410')
    match(data, 0x36a1fd0, 'f20f11442408' '498b5c2410' '493b1c24')
    by_slot = {v['slot']: off for off, v in fields.items()}
    by_slot[fields[0]['copy_slot']] = 0
    appends = []
    for s in states:
        for p in s.get('pushes', [s]):
            require(p['value_slot'] in by_slot, 'appended value slot is not a decoded record field')
            appends.append({'state': s['state'], 'vector_header': hex(p['vector_header']),
                            'pointer_slot': hex(p['vector_header']+8), 'record_field': hex(by_slot[p['value_slot']])})
    # Per-record state sequence from the decoded constants: index = min(state, 4)
    # (cmovae to r15d=4), next = min(state, 3) + 1; state 4 ends the record.
    clamp_next, clamp_index = 3, 4
    seq, state = [], 0
    while True:
        index = clamp_index if state >= clamp_index else state
        seq.append(index)
        if targets[index] == 0x36a1ff0:
            break
        state = min(state, clamp_next) + 1
        require(len(seq) <= STATES, 'dispatch does not terminate per record')
    return {'list': {'pointer': 'input+0x08', 'length': 'input+0x10', 'stride': stride},
            'state_sequence_per_record': seq,
            'fields': {hex(k): {'kind': v['kind'], 'slot': hex(v['slot'])} for k, v in sorted(fields.items())},
            'jump_table': hex(JUMP_TABLE), 'state_targets': [hex(t) for t in targets],
            'appends_per_record_in_state_order': appends}


def mm_extends(data):
    """Three extends over the 16-byte list at input+0x20 (ptr) / +0x28 (len)."""
    _exact_image_data(data, "data")
    match(data, 0x36a20ad, '488bac2438010000')        # rbp = spilled input
    require(disp(match(data, 0x36a20b5, '488b5d..')) == 0x20 and disp(match(data, 0x36a20b9, '4c8b7d..')) == 0x28, 'second list binding changed')
    groups = []
    # (vector header, body, base lea, remainder load, unrolled pre-add site, unrolled first load)
    for header, body, base_lea, rem, pre in [(0x18, 0x36a2150, 0x36a213a, 0x36a21b0, 0x36a21f7),
                                             (0x30, 0x36a22e0, 0x36a22d7, 0x36a2340, 0x36a2387),
                                             (0xe8, 0x36a2c83, 0x36a2c7d, 0x36a2ccb, None)]:
        lea = code(data, base_lea, 4)
        require(lea[:3] in (bytes.fromhex('488d7b'), bytes.fromhex('488d53')), 'vector base changed')
        base = lea[3]
        raw = code(data, body, 19)
        require(raw[:3] == bytes.fromhex('f20f10') and raw[5:8] == bytes.fromhex('660f16') and raw[10:13] == bytes.fromhex('f20f10')
                and raw[15:18] == bytes.fromhex('660f16'), 'vector body changed')
        ds = [disp(raw[4:5]), disp(raw[9:10]), disp(raw[14:15]), 0]
        require([b-a for a, b in zip(ds, ds[1:])] == [16, 16, 16], 'vector body stride changed')
        body_fields = sorted({(base+d) % 16 for d in ds})
        # Remainder path.
        if header == 0xe8:
            match(data, rem, 'f20f1006')                    # movsd xmm0,[rsi]; rsi = list + i*16
            match(data, 0x36a2cbf, '48c1e604' '4801de')
            require(disp(match(data, 0x36a2cda, '4883c6..')) == 16, 'remainder stride changed')
            rem_field = 0
        else:
            match(data, rem, 'f2430f100450')               # movsd xmm0,[r8+r10*2]; r10 starts at ...
            r10 = struct.unpack('<I', match(data, rem-0x18, '41ba........'))[0]
            require(disp(match(data, rem+0x10, '4983c2..')) == 8, 'remainder stride changed')
            rem_field = 2*r10
        # Unrolled path: base (+8 pre-add or not) + 2*r8 - 0x30, r8 starting at 0x18.
        if pre is None:
            match(data, 0x36a2d09, '4801d3')                # rbx += i*16, no pre-add
            r8 = struct.unpack('<I', match(data, 0x36a2d0f, 'be........'))[0]
            d0 = disp(match(data, 0x36a2d16, 'f20f104473..'))
            unrolled_field = (2*r8 + d0) % 16
        else:
            add = disp(match(data, pre, '4883c1..'))
            r8 = struct.unpack('<I', match(data, pre+0x7, '41b8........'))[0]
            d0 = disp(match(data, pre+0x19, 'f2420f104441..'))
            unrolled_field = (add + 2*r8 + d0) % 16
        groups.append({'vector_header': hex(header), 'pointer_slot': hex(header+8),
                       'body_fields_mod16': body_fields, 'remainder_field': rem_field, 'unrolled_field': unrolled_field})
    return {'list': {'pointer': 'input+0x20', 'length': 'input+0x28', 'stride': 16}, 'extends': groups}


def seeds_for_mm_slices(data):
    """Element 0 of the two vectors extended with the 16-byte list's +8 field."""
    _exact_image_data(data, "data")
    out = []
    for load_va, slot_store_va, seed_load_va, ptr_va, header in [(0x36a1c42, 0x36a1c47, 0x36a2054, 0x36a206a, 0x18),
                                                                  (0x36a1c5e, 0x36a1c66, 0x36a208c, 0x36a209f, 0x30)]:
        b = code(data, load_va, 8)
        require(b[:3] == bytes.fromhex('f20f10') and b[3] in (0x47, 0x87), 'seed input load changed')
        field = b[4] if b[3] == 0x47 else struct.unpack_from('<i', b, 4)[0]
        _, slot = stack_store(data, slot_store_va)
        require(stack_load_xmm0(data, seed_load_va) == slot, 'seed slot reload changed')
        require(disp(match(data, ptr_va, '48894424..')) == header+8, 'seed vector pointer changed')
        out.append({'vector_header': hex(header), 'element0': f'input+{field:#x}', 'via_slot': hex(slot)})
    return out


# Slice 8 is checked through registers r14 (pointer) / rbx (length); these sites
# tie them to the vector whose header is [rsp+0xe8] ({cap, ptr, len}).
SLICE8_BINDING = {0x36a23ff: '4989c6', 0x36a2402: '48c70000000000', 0x36a2415: '48898424f0000000',
                  0x36a2429: '41bd01000000', 0x36a242f: '4584e4' '0f846c050000',
                  0x36a29c4: '4c8bb424f0000000', 0x36a29cc: '4c8bac24f8000000',
                  0x36a2c73: '4901c5', 0x36a2ce3: '4929fd', 0x36a2d51: '4929d5',
                  0x36a2cf8: '0f873af7ffff', 0x36a2d54: 'e9dff6ffff',
                  0x36a243c: '4c89ac24f8000000', 0x36a2484: '4d89ef', 0x36a24d0: '4d89ef',
                  0x36a24e3: '4d89ef', 0x36a260e: '4c89fb', 0x36a27f6: '498d4608'}


def slice8_binding(data):
    _exact_image_data(data, "data")
    for va, hexa in SLICE8_BINDING.items():
        match(data, va, hexa)
    return {'pointer': 'r14 = [rsp+0xf0] (header 0xe8), reloaded after growth at 0x36a29c4',
            'length': 'rbx = r15 = r13, the element count stored to [rsp+0xf8] at 0x36a243c',
            'element0': '+0.0 bit pattern (u64 0 stored at 0x36a2402)',
            'empty_second_list': 'r12b set: the extend at 0x36a29a4 is skipped (test r12b at 0x36a242f)'}


def certificate(data):
    _exact_image_data(data, "data")
    return {'tier_loop': tier_loop(data), 'second_list': mm_extends(data), 'mm_slice_seeds': seeds_for_mm_slices(data),
            'slice8_registers': slice8_binding(data)}


def slice_sources(cert, gate_cert):
    """Join decoded appends with the gate packet's slice pointer slots."""
    _exact_dict(cert, "cert")
    _exact_dict(gate_cert, "gate_cert")
    appended = {a['pointer_slot']: f"tier[i]+{a['record_field']}"
                for a in cert['tier_loop']['appends_per_record_in_state_order']}
    for g in cert['second_list']['extends']:
        fs = set(g['body_fields_mod16']) | {g['remainder_field'], g['unrolled_field']}
        appended[g['pointer_slot']] = f'second[i]+{fs.pop():#x}' if len(fs) == 1 else 'INCONSISTENT'
    out = []
    for i, loop in enumerate(gate_cert['loops'], 1):
        p = loop['source']['pointer']
        key = '0xf0' if p == 'r14' else p.replace('rsp+', '')
        out.append({'slice': i, 'pointer': p, 'appended': appended.get(key)})
    out.append({'slice': 9, 'pointer': 'rsp+0x50', 'appended': appended.get('0x50')})
    return out


def model_slices(schedule, sources, seeds):
    """Build slices 1..9 from a synthetic schedule using the decoded sources."""
    _exact_dict(schedule, "schedule")
    if type(sources) not in (list, tuple):
        raise ValueError("sources must be an exact list or tuple")
    _exact_dict(seeds, "seeds")
    def field(src, rec):
        lst, off = src.split('+')
        return rec[int(off, 16)]
    slices = {}
    for s in sources:
        lst = 'tiers' if s['appended'].startswith('tier') else 'second'
        slices[s['slice']] = [seeds[s['slice']](schedule)] + [field(s['appended'], r) for r in schedule[lst]]
    return slices


def gate_passes(schedule, gate_cert, sources):
    """Claimed ordering/range gate over a synthetic schedule (normal path only)."""
    _exact_dict(schedule, "schedule")
    _exact_dict(gate_cert, "gate_cert")
    if type(sources) not in (list, tuple):
        raise ValueError("sources must be an exact list or tuple")
    seeds = {1: lambda s: s['in'][0x68], 2: lambda s: s['in'][0x70], 3: lambda s: s['in'][0x78],
             4: lambda s: s['in'][0x80], 5: lambda s: s['in'][0x70], 6: lambda s: s['in'][0x80],
             7: lambda s: 0, 8: lambda s: 0.0, 9: lambda s: 1.0}
    sl = model_slices(schedule, sources, seeds)
    for i, loop in enumerate(gate_cert['loops'], 1):
        if not gate.loop_passes(loop, sl[i]):
            return False
    if gate.helper_any(gate_cert['helper'], gate_cert['helper_window_size'], sl[9]):
        return False
    if not gate.pair_passes(gate_cert['pairs'], schedule['stake']):
        return False
    return all(gate.range_passes(r, schedule['in'][off]) for r, off in zip(gate_cert['ranges'], (0x88, 0x90)))


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    require(len(data) == SIZE and hashlib.sha256(data).hexdigest() == SHA, 'expected pinned node115')
    return _analyze(data)


def _analyze(data):
    _exact_image_data(data, "data")
    cert = certificate(data)
    gate_report = gate._analyze(data)            # pins both FDE bodies, Location, seeds, failure return
    sources = slice_sources(cert, gate_report['certificate'])
    require(all(s['appended'] and s['appended'] != 'INCONSISTENT' for s in sources), 'slice source unresolved')
    return {'target_sha256': SHA, 'caller': [hex(CALLER[0]), hex(CALLER[1])],
            'caller_sha256': gate.BODY_SHA[CALLER], 'depends_on_packet': 'RE-001-node115-fee-schedule-gate',
            'certificate': cert, 'slice_sources': sources,
            'captured_code_executed': False,
            'call_between_construction_and_checks': '0x3d3b6c0 at 0x36a2651 receives the addresses of vector headers 0x88/0xa0/0xb8/0xd0 and begin/end pairs of slices 5, 6, 9 and 8; the slices equal the constructed contents only if it does not mutate them (not proved here)',
            'limits': 'Normal-path, ABI-preserving calls assumed (vector growth helpers 0x64e6148/0x64e8d58/0x43bd910 are opaque and assumed to keep {cap,ptr,len} with existing elements). Alias/overlap fallbacks of the extend loops are reached only through the same three paths decoded here. No source names, no 0x3d3b6c0 gate, no success path.'}


def generate(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = binary.read_bytes()
    require(len(data) == SIZE and hashlib.sha256(data).hexdigest() == SHA, 'expected pinned node115')
    report = analyze(data)
    output.mkdir(parents=True, exist_ok=True)
    import subprocess, tempfile
    with tempfile.TemporaryDirectory() as directory:
        snap = Path(directory)/'node115.elf'
        snap.write_bytes(data)
        for name, (a, b) in {'tier_loop': (0x36a1df7, 0x36a2040), 'second_list': (0x36a2040, 0x36a2438),
                             'maker_extend': (0x36a29a4, 0x36a2a0d), 'maker_extend_tail': (0x36a2c56, 0x36a2d59)}.items():
            asm = subprocess.check_output(['objdump', '-d', '-M', 'intel', '--insn-width=16',
                                           f'--start-address={a:#x}', f'--stop-address={b:#x}', str(snap)], text=True)
            gate.decode_export(asm, a, b, code(data, a, b-a))
            (output/f'{name}.objdump.txt').write_bytes(asm.replace(str(snap), '<authenticated-node115>').encode('utf-8'))
    (output/'jump-table.txt').write_bytes(('VA 0x799c8c .rodata, five int32 entries relative to the table base\n' +
                                           code(data, JUMP_TABLE, 20).hex() + '\n' +
                                           '\n'.join(report['certificate']['tier_loop']['state_targets']) + '\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report, indent=2)+'\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, default=gate.TARGET)
    p.add_argument('--output', type=Path, default=gate.ROOT/'work/fee-schedule-sources115')
    args = p.parse_args()
    r = generate(args.binary, args.output)
    print(json.dumps({'slices': len(r['slice_sources']), 'executed': False}))
