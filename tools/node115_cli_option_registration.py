#!/usr/bin/env python3
"""Extract the digest-bound Node115 option-registration contract without execution."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from elf_index import sections
from fde_extents import eh_frame_records

TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_BYTES = 105896032
ROOT = Path(__file__).resolve().parents[1]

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
    _exact_path(ROOT, "root")
    _exact_int(TARGET_BYTES, "target bytes", 1 << 64, -(1 << 63))
    _exact_str(TARGET_SHA256, "target sha256")

def require(condition, message):
    _exact_condition(condition, message)
    if not condition:
        raise ValueError(message)

class Image:
    def __init__(self, data, verify_identity=True):
        _exact_image_data(data)
        _exact_bool(verify_identity, "verify identity")
        _exact_tables()
        self.data = data
        if verify_identity:
            require(len(data) == TARGET_BYTES and hashlib.sha256(data).hexdigest() == TARGET_SHA256, 'sole Node115 identity')
        self.sections = sections(data)
        self.cies, self.fdes = eh_frame_records(data, self.sections)

    def offset(self, va, size):
        _exact_int(va, "address")
        _exact_int(size, "size", 1 << 64)
        matches = [s['offset'] + va - s['address'] for s in self.sections
                   if s['type'] != 8 and s['address'] <= va
                   and va + size <= s['address'] + s['size']]
        require(size >= 0 and len(matches) == 1, 'unique file-backed VA')
        return matches[0]

    def read(self, va, size):
        _exact_int(va, "address")
        _exact_int(size, "size", 1 << 64)
        p = self.offset(va, size)
        return self.data[p:p + size]

    def relative_writers(self, slot):
        _exact_int(slot, "slot")
        writers = []
        for s in self.sections:
            if s['name'] != '.rela.dyn':
                continue
            require(s['size'] % 24 == 0, 'RELA size')
            for p in range(s['offset'], s['offset'] + s['size'], 24):
                address, info, addend = struct.unpack_from('<QQq', self.data, p)
                if address == slot:
                    writers.append((info & 0xffffffff, info >> 32, addend))
        return writers

def lsda_table(image, function):
    _exact_image(image)
    _exact_fde(function)
    _exact_tables()
    if function['lsda'] is None:
        return None
    va = function['lsda']
    start = image.offset(va, 1)
    section = next(s for s in image.sections if s['type'] != 8
                   and s['address'] <= va < s['address'] + s['size'])
    end = section['offset'] + section['size']
    pos = start

    def byte():
        nonlocal pos
        require(pos < end, 'LSDA byte bounds')
        value = image.data[pos]
        pos += 1
        return value

    def uleb():
        value = shift = 0
        while True:
            require(shift <= 63, 'LSDA ULEB width')
            part = byte()
            value |= (part & 127) << shift
            if not part & 128:
                require(value < 1 << 64, 'LSDA ULEB overflow')
                return value
            shift += 7

    require(byte() == 255, 'LSDA omitted LPStart')
    type_encoding = byte()
    require(type_encoding in (255, 155), 'LSDA type encoding')
    type_offset = None if type_encoding == 255 else uleb()
    if type_offset is not None:
        require(pos + type_offset <= end, 'LSDA type-table bounds')
    encoding_va = va + pos - start
    require(byte() == 1, 'LSDA call-site encoding')
    table_size = uleb()
    table_end = pos + table_size
    require(table_end <= end, 'LSDA table bounds')
    sites = []
    previous_end = function['start']
    while pos < table_end:
        offset, length, landing, action = uleb(), uleb(), uleb(), uleb()
        low = function['start'] + offset
        high = low + length
        require(pos <= table_end and previous_end <= low <= high <= function['end'],
                'LSDA ordered call interval')
        require(not landing or function['start'] <= function['start'] + landing < function['end'],
                'LSDA landing interval')
        sites.append({'start': hex(low), 'end': hex(high),
                      'landing': hex(function['start'] + landing) if landing else None,
                      'action': action})
        previous_end = high
    require(pos == table_end, 'LSDA exact table end')
    return {'va': hex(va), 'callSiteEncodingVA': hex(encoding_va),
            'typeEncoding': type_encoding, 'typeOffset': type_offset,
            'raw': bytes(image.data[start:pos]).hex(), 'sites': sites,
            'limits': 'Action/type chains and arbitrary callee unwinding remain unresolved.'}

def derive(image, spec):
    _exact_image(image)
    _exact_spec(spec)
    _exact_tables()
    require(spec['targetSHA256'] == TARGET_SHA256 and spec['targetBytes'] == TARGET_BYTES, 'spec target')
    ranges = []
    for row in spec['functions']:
        start, end = int(row['start'], 16), int(row['end'], 16)
        actual = [f for f in image.fdes if f['start'] == start and f['end'] == end]
        require(len(actual) == 1 and end - start == row['bytes'], 'function FDE range')
        body = image.read(start, end - start)
        ranges.append({'start': row['start'], 'end': row['end'], 'bytes': len(body),
                       'sha256': hashlib.sha256(body).hexdigest(), 'fde': actual[0],
                       'cie': image.cies[actual[0]['cie']], 'exceptionTable': lsda_table(image, actual[0])})
    facts = []
    formats = {'u8': ('<B', 1), 'u16': ('<H', 2), 'u32': ('<I', 4), 'i32': ('<i', 4)}
    for row in spec['facts']:
        site = int(row['site'], 16)
        prefix = bytes.fromhex(row['prefix'])
        require(image.read(site, len(prefix)) == prefix, 'fact opcode: ' + row['name'])
        if row['kind'] == 'bytes4':
            value = image.read(site + len(prefix), 4).hex()
        else:
            require(row['kind'] in formats, 'fact kind')
            fmt, size = formats[row['kind']]
            value = struct.unpack(fmt, image.read(site + len(prefix), size))[0]
        require(value == row['expected'], 'fact operand: ' + row['name'])
        facts.append({'name': row['name'], 'site': row['site'], 'value': value,
                      'observation': row['observation']})
    calls = []
    for row in spec['calls']:
        site = int(row['site'], 16)
        if row['form'] == 'direct':
            require(image.read(site, 1) == b'\xe8', 'direct call opcode')
            target = site + 5 + struct.unpack('<i', image.read(site + 1, 4))[0]
        else:
            require(row['form'] == 'rip' and image.read(site, 2) == b'\xff\x15', 'RIP call opcode')
            target = site + 6 + struct.unpack('<i', image.read(site + 2, 4))[0]
        require(target == int(row['target'], 16), 'call binding')
        calls.append(dict(row, actualTarget=hex(target)))
    for row in spec['relativeWriters']:
        expected = (8, 0, int(row['target'], 16))
        require(image.relative_writers(int(row['slot'], 16)) == [expected], 'unique RELATIVE writer')
    by_name = {f['name']: f['value'] for f in facts}
    a, b = bytes.fromhex(by_name['version-first']), bytes.fromhex(by_name['version-overlap'])
    require(a[-1:] == b[:1], 'overlapping version literal')
    version = (a + b[1:]).decode('ascii')
    require(version == 'version' and bytes.fromhex(by_name['help-literal']) == b'help', 'special long names')
    return {'targetSHA256': TARGET_SHA256, 'task': 'RE-012', 'component': 'node-runtime',
            'functions': ranges, 'facts': facts, 'calls': calls,
            'relativeWriters': spec['relativeWriters'], 'versionLiteral': version,
            'capturedExecution': False, 'normalizationMasks': [], 'componentGate': False,
            'limits': spec['limits']}

def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=ROOT / 'artifacts/node/115/hl-node')
    parser.add_argument('--spec', type=Path, default=ROOT / 'research/work-items/RE-012-node115-cli-option-registration/spec.json')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = derive(Image(args.target.read_bytes()), json.loads(args.spec.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + '\n', encoding='utf8')

if __name__ == '__main__':
    main()
