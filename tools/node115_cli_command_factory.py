#!/usr/bin/env python3
"""RE-012: static Node115 declaration/validator producer record; never run the ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from elf_index import sections
from fde_extents import eh_frame_records
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-cli-command-factory'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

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



def _exact_tables():
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(TARGET, "target")

def require(ok, message):
    _exact_condition(ok, message)
    if not ok:
        raise ValueError(message)

def read_va(blob, secs, address, size):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_int(address, "address")
    _exact_int(size, "size", 1 << 64)
    _exact_tables()
    require(isinstance(size, int) and size >= 0, 'invalid extent')
    candidates = [s for s in secs if s['type'] != 8 and s['address'] <= address
                  and address + size <= s['address'] + s['size']]
    require(len(candidates) == 1, 'not uniquely file-backed')
    p = candidates[0]['offset'] + address - candidates[0]['address']
    return blob[p:p + size]

def instruction(blob, secs, spec, address, exact=True):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_spec(spec)
    _exact_str(address, "address")
    _exact_bool(exact, "exact")
    _exact_tables()
    row = spec['witnesses'][address]
    original = bytes.fromhex(row['bytes'])
    actual = read_va(blob, secs, int(address, 16), len(original))
    prefix = 2 if original[:2] == b'\xff\x15' else 3
    require(actual == original if exact else actual[:prefix] == original[:prefix],
            'instruction shape at ' + address)
    return actual

def derive_declarations(blob, secs, spec):
    """Static displacement/immediate reads, not an instruction interpreter."""
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_spec(spec)
    _exact_tables()
    result = []
    for d in spec['arguments']:
        raw = instruction(blob, secs, spec, d['pointerDefinition'], False)
        require(len(raw) == 7, 'LEA extent')
        pointer = int(d['pointerDefinition'], 16) + 7 + struct.unpack('<i', raw[-4:])[0]
        length = int.from_bytes(instruction(blob, secs, spec, d['lengthStore'], False)[-4:], 'little')
        require(0 < length <= 32, 'name length')
        name = read_va(blob, secs, pointer, length)
        require(name == d['name'].encode('ascii'), 'declaration name')
        instruction(blob, secs, spec, d['pointerStore'])
        flags = int.from_bytes(instruction(blob, secs, spec, d['settings']['site'], False)[-4:], 'little')
        require(flags == int(d['settings']['raw'], 0), 'declaration flags')
        raw = instruction(blob, secs, spec, d['registration'], False)
        require(len(raw) == 6 and raw[:2] == b'\xff\x15', 'registration opcode')
        slot = int(d['registration'], 16) + 6 + struct.unpack('<i', raw[2:])[0]
        require(slot == 0x64e1cf0, 'registration slot')
        result.append({'command': d['command']['name'], 'argument': name.decode('ascii'),
                       'registration': d['registration'], 'namePointer': hex(pointer),
                       'nameLength': length, 'rawFlags': hex(flags),
                       'requiredNameAppendBit': bool(flags & 1),
                       'globalBit': bool(flags & 8)})
    require(len(result) == 24, 'declaration count')
    return result

def derive_commands(blob, secs, spec):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_spec(spec)
    _exact_tables()
    result = []
    for c in spec['commands']:
        data = bytearray(c['length'])
        covered = set()
        for w in c['writes']:
            instruction(blob, secs, spec, w['site'])
            raw = instruction(blob, secs, spec, w['source'])
            width = len(bytes.fromhex(w['bytes']))
            if w['sourceRIPTarget'] is not None:
                require(len(raw) == 7, 'literal load extent')
                target = int(w['source'], 16) + 7 + struct.unpack('<i', raw[-4:])[0]
                value = read_va(blob, secs, target, width)
            else:
                value = raw[-width:]
            require(value == bytes.fromhex(w['bytes']), 'literal data')
            offset = w['offset']
            require(0 <= offset <= len(data) - width, 'literal store extent')
            data[offset:offset + width] = value
            covered.update(range(offset, offset + width))
        require(len(covered) == len(data) and data == c['text'].encode('ascii'), 'command literal')
        result.append({'name': data.decode('ascii'), 'length': len(data),
                       'allocationCall': c['allocationCall'], 'writes': c['writes']})
    require(len(result) == 14, 'command count')
    return result

def derive_validators(blob, secs, spec):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_spec(spec)
    _exact_tables()
    expected_slots = {int(w['slot'], 16) for d in spec['validators']
                      for v in d['validatorCandidates'] for w in v['writers']}
    writers = {slot: [] for slot in expected_slots}
    for sec in secs:
        if sec['type'] != 4:
            continue
        require(sec['size'] % 24 == 0, 'RELA extent')
        for p in range(sec['offset'], sec['offset'] + sec['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', blob, p)
            if slot in writers:
                writers[slot].append((info, addend))
    result = []
    for d in spec['validators']:
        bindings = []
        for v in d['validatorCandidates']:
            instruction(blob, secs, spec, v['load'])
            va = int(v['vtable'], 16)
            require(struct.unpack('<3Q', read_va(blob, secs, va, 24)) == (0, 0, 1), 'vtable header')
            methods = []
            for w in v['writers']:
                require(writers[int(w['slot'], 16)] == [(8, int(w['addend'], 16))], 'vtable RELA writer')
                methods.append({'slot': w['slot'], 'target': w['addend']})
            require(len(methods) == 3, 'method count')
            bindings.append({'vtable': v['vtable'], 'methods': methods})
        result.append({'command': d['command'], 'argument': d['argument'], 'bindings': bindings})
    require(sum(len(d['bindings']) for d in result) == 20, 'validator binding count')
    return result

def lsda_table(blob, secs, function):
    """Decode retained LSDA header and call-site table, not action/type semantics."""
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_dict(function, "function")
    _exact_value(function, "function")
    _exact_tables()
    if function['lsda'] is None:
        return None
    va = int(function['lsda'], 16)
    sec = next(s for s in secs if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
    start = sec['offset'] + va - sec['address']
    end = sec['offset'] + sec['size']
    pos = start
    def byte():
        nonlocal pos
        require(pos < end, 'LSDA byte extent')
        value = blob[pos]
        pos += 1
        return value
    def uleb():
        value = shift = 0
        while True:
            require(shift <= 63, 'LSDA ULEB overflow')
            part = byte()
            value |= (part & 127) << shift
            if not part & 128:
                return value
            shift += 7
    require(byte() == 255, 'LSDA omitted LPStart required')
    type_encoding = byte()
    require(type_encoding in (255, 155), 'LSDA type encoding')
    type_offset = None if type_encoding == 255 else uleb()
    encoding_va = va + pos - start
    require(byte() == 1, 'LSDA call-site encoding')
    size = uleb()
    table_end = pos + size
    require(table_end <= end, 'LSDA table extent')
    sites = []
    base = int(function['start'], 16)
    limit = int(function['end'], 16)
    while pos < table_end:
        a, length, landing, action = uleb(), uleb(), uleb(), uleb()
        require(pos <= table_end and base + a + length <= limit, 'LSDA call-site range')
        require(not landing or base <= base + landing < limit, 'LSDA landing range')
        sites.append({'start': hex(base + a), 'end': hex(base + a + length),
                      'landing': hex(base + landing) if landing else None, 'action': action})
    require(pos == table_end, 'LSDA table end')
    return {'va': function['lsda'], 'callSiteEncodingVA': hex(encoding_va),
            'typeEncoding': type_encoding, 'typeOffset': type_offset,
            'headerAndCallSiteBytes': pos - start,
            'sha256': hashlib.sha256(blob[start:pos]).hexdigest(), 'sites': sites,
            'limits': 'Type/action chains and arbitrary callee unwinding not interpreted.'}

def derive_functions(blob, secs, spec):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_spec(spec)
    _exact_tables()
    _, fdes = eh_frame_records(blob, secs)
    result = []
    for expected in spec['functions']:
        matching = [f for f in fdes if f['start'] == int(expected['start'], 16)]
        require(len(matching) == 1, 'FDE start multiplicity')
        actual = matching[0]
        for key in ('fde', 'cie', 'start', 'end', 'lsda'):
            require(actual[key] == (None if expected[key] is None else int(expected[key], 16)), 'FDE ' + key)
        raw = read_va(blob, secs, actual['start'], actual['end'] - actual['start'])
        require(hashlib.sha256(raw).hexdigest() == expected['bodySHA256'], 'body identity')
        result.append(dict(expected, exceptionTable=lsda_table(blob, secs, expected)))
    return result

def collect(blob, spec):
    _exact_image_data(blob, "blob")
    _exact_spec(spec)
    _exact_tables()
    require(len(blob) == spec['targetBytes'] and hashlib.sha256(blob).hexdigest() == TARGET
            and spec['targetSHA256'] == TARGET, 'target identity')
    secs = sections(blob)
    return {'schema': 1, 'targetSHA256': TARGET, 'functions': derive_functions(blob, secs, spec),
            'commands': derive_commands(blob, secs, spec),
            'arguments': derive_declarations(blob, secs, spec),
            'validators': derive_validators(blob, secs, spec),
            'literalData': [{'va': hex(va), 'length': size, 'bytes': read_va(blob, secs, va, size).hex(), 'text': read_va(blob, secs, va, size).decode('ascii')} for va, size in [(0x479018,38),(0x47903e,29),(0x47905b,38),(0x478fe8,41),(0x453ab0,16)]],
            'limits': 'Static producer record. Construction-order command association is supported by retained call-site dataflow; full parser/default/help behavior, address/IP grammar, allocation/formatter/error trait closure, arbitrary aliases, Rust ABI/build and node equivalence remain open. No gate changes; no target execution or emulation.'}

def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact', type=Path, default=ROOT / 'artifacts/node/115/hl-node')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    spec = json.loads((PACKET / 'spec.json').read_text(encoding='utf8'))
    record = collect(args.artifact.read_bytes(), spec)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n', encoding='utf8', newline=chr(10))
    print('Node115 declaration record: 14 commands / 24 registrations / 20 validator bindings')

if __name__ == '__main__':
    main()
