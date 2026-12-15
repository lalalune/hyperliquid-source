#!/usr/bin/env python3
"""RE-012 static common output-option producer, bound exclusively to node115."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-cli-common-settings'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_BYTES = 105896032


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
    _exact_int(TARGET_BYTES, "target bytes", 1 << 64, -(1 << 63))
    _exact_str(TARGET_SHA256, "target sha256")

def require(condition, message):
    _exact_condition(condition, message)
    if not condition:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        _exact_image_data(data)
        _exact_tables()
        self.data = data
        self.sections = sections(data)
        self.cies, self.fdes = eh_frame_records(data, self.sections)
        self.relocations = {}
        for section in self.sections:
            if section['name'] != '.rela.dyn':
                continue
            require(section['size'] % 24 == 0, 'RELA entry width')
            for pos in range(section['offset'], section['offset'] + section['size'], 24):
                slot, info, addend = struct.unpack_from('<QQq', data, pos)
                self.relocations.setdefault(slot, []).append(
                    {'slot': hex(slot), 'type': info & 0xffffffff,
                     'symbol': info >> 32, 'addend': hex(addend)})

    def offset(self, va, size):
        _exact_int(va, "address")
        _exact_int(size, "size", 1 << 64)
        matches = [section['offset'] + va - section['address']
                   for section in self.sections if section['type'] != 8
                   and section['address'] <= va
                   and va + size <= section['address'] + section['size']]
        require(len(matches) == 1 and size >= 0, 'unambiguous mapped interval')
        return matches[0]

    def read(self, va, size):
        _exact_int(va, "address")
        _exact_int(size, "size", 1 << 64)
        start = self.offset(va, size)
        return self.data[start:start + size]

    def fde(self, start, end):
        _exact_int(start, "start")
        _exact_int(end, "end")
        matches = [f for f in self.fdes if f['start'] == start]
        require(len(matches) == 1 and matches[0]['end'] == end, 'FDE extent')
        return matches[0]

    def relative(self, va, opcode):
        _exact_int(va, "address")
        _exact_bytes(opcode, "opcode")
        raw = self.read(va, len(opcode) + 4)
        require(raw.startswith(opcode), 'relative instruction opcode')
        return va + len(raw) + struct.unpack_from('<i', raw, len(opcode))[0]

    def writer(self, slot, target):
        _exact_int(slot, "slot")
        _exact_int(target, "target")
        actual = self.relocations.get(slot, [])
        require(actual == [{'slot': hex(slot), 'type': 8, 'symbol': 0,
                            'addend': hex(target)}], 'exact RELATIVE writer')
        return actual[0]


def validate_anchors(image, spec):
    _exact_image(image)
    _exact_spec(spec)
    _exact_tables()
    for anchor in spec['anchors']:
        require(image.read(int(anchor['va'], 16), len(bytes.fromhex(anchor['hex'])))
                == bytes.fromhex(anchor['hex']), 'anchor: ' + anchor['label'])


def splice(chunks, size):
    _exact_list(chunks, "chunks")
    for chunk in chunks:
        _exact_tuple(chunk, "chunk", 2)
        _exact_int(chunk[0], "chunk offset")
        _exact_image_data(chunk[1], "chunk data")
    _exact_int(size, "size")
    _exact_tables()
    result = [None] * size
    for offset, data in chunks:
        require(offset >= 0 and offset + len(data) <= size, 'comparison chunk bounds')
        for index, value in enumerate(data, offset):
            require(result[index] is None or result[index] == value,
                    'comparison overlap')
            result[index] = value
    require(all(value is not None for value in result), 'complete comparison bytes')
    return bytes(result).decode('ascii')


def style_names(image):
    _exact_image(image)
    _exact_tables()
    # Original complete comparison operands, not guessed zero-terminated pools.
    return [
        splice([(0, image.read(0x565985e, 4)),
                (3, image.read(0x5659865, 4))], 7),
        splice([(0, image.read(0x5659877, 8)),
                (6, image.read(0x5659884, 8))], 14),
        splice([(0, image.read(0x450640, 16)),
                (5, image.read(0x454130, 16))], 21),
    ]


def read_options(image, spec):
    _exact_image(image)
    _exact_spec(spec)
    _exact_tables()
    validate_anchors(image, spec)
    options = []
    for expected in spec['options']:
        va = int(expected['nameWriter'], 16)
        raw = image.read(va, 7)
        require(raw[:3] in (b'\x48\x8d\x05', b'\x4c\x8d\x3d'),
                'option-name RIP LEA')
        name_va = va + 7 + struct.unpack_from('<i', raw, 3)[0]
        length_raw = image.read(int(expected['lengthWriter'], 16), 12)
        require(length_raw[:4] == b'\x48\xc7\x84\x24', 'name-length store')
        length = struct.unpack_from('<I', length_raw, 8)[0]
        name = image.read(name_va, length).decode('ascii')
        require(name == expected['longName'], 'exact long option name')
        flag_raw = image.read(int(expected['flagWriter'], 16), 11)
        require(flag_raw[:3] == b'\xc7\x84\x24', 'flag store')
        flags = struct.unpack_from('<I', flag_raw, 7)[0]
        require(flags == expected['flags'], 'initial option flags')
        call = int(expected['registration'], 16)
        require(image.relative(call, b'\xff\x15') == 0x64e1cf0,
                'argument-registration call slot')
        options.append({'order': len(options) + 1, 'longName': name,
                        'literalVA': hex(name_va), 'length': length,
                        'initialFlags': hex(flags), 'registration': hex(call)})
    image.writer(0x64e1cf0, 0x1638840)
    require(len(options) == 14, 'complete local registration count')
    return options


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
    encoding_va = va + pos - start
    require(byte() == 1, 'LSDA call-site encoding')
    table_size = uleb()
    table_end = pos + table_size
    require(table_end <= end, 'LSDA table bounds')
    sites = []
    while pos < table_end:
        offset, length, landing, action = uleb(), uleb(), uleb(), uleb()
        require(pos <= table_end and function['start'] + offset + length <= function['end'],
                'LSDA call interval')
        require(not landing or function['start'] <= function['start'] + landing < function['end'],
                'LSDA landing interval')
        sites.append({'start': hex(function['start'] + offset),
                      'end': hex(function['start'] + offset + length),
                      'landing': hex(function['start'] + landing) if landing else None,
                      'action': action})
    require(pos == table_end, 'LSDA exact table end')
    return {'va': hex(va), 'callSiteEncodingVA': hex(encoding_va),
            'typeEncoding': type_encoding, 'typeOffset': type_offset,
            'raw': image.data[start:pos].hex(), 'sites': sites,
            'limits': 'Action/type chains and arbitrary callee unwinding remain unresolved.'}


def derive(image, spec):
    _exact_image(image)
    _exact_spec(spec)
    _exact_tables()
    require(spec['targetSHA256'] == TARGET_SHA256 and spec['targetBytes'] == TARGET_BYTES,
            'sole node115 identity')
    options = read_options(image, spec)
    functions = []
    for entry in spec['functions']:
        start, end = int(entry['start'], 16), int(entry['end'], 16)
        fde = image.fde(start, end)
        raw = image.read(start, end - start)
        functions.append({'name': entry['name'], 'start': hex(start), 'end': hex(end),
                          'bytes': len(raw), 'fileOffset': hex(image.offset(start, len(raw))),
                          'sha256': hashlib.sha256(raw).hexdigest(), 'raw': raw.hex(),
                          'fde': fde, 'cie': image.cies[fde['cie']],
                          'exceptionTable': lsda_table(image, fde)})
    vtables = []
    for table, targets in [(0x64aacf8, [0x561fb30, 0x564e0f0, 0x564e0f0]),
                           (0x64aa908, [0x5620110, 0x5659830, 0x5659830])]:
        require(image.read(table, 24) == struct.pack('<QQQ', 0, 0, 1), 'validator vtable header')
        vtables.append({'va': hex(table), 'header': [0, 0, 1],
                        'writers': [image.writer(table + 24 + index * 8, target)
                                    for index, target in enumerate(targets)]})
    require(style_names(image) == ['actions', 'recent-actions', 'actions-and-responses'],
            'exact validator comparison strings')
    # Both observed storage branches write the same alias entry and false byte.
    alias = image.read(0x92adf4, 13).decode('ascii')
    require(alias == 'serve-eth-rpc', 'exact alias string')
    require(image.relative(0x5658d67, b'\x48\x8d\x0d') == 0x92adf4
            and image.relative(0x5658dc6, b'\x48\x8d\x15') == 0x92adf4,
            'both alias pointer writers')
    require(image.relative(0x565945e, b'\x48\x8d\x05') == 0x92aca0
            and image.read(0x92aca0, 7) == b'actions', 'style internal name')
    require(image.relative(0x56594c9, b'\x48\x8d\x05') == 0x92acb8
            and image.read(0x92acb8, 5) == b'0.1.0', 'returned App version')
    naming = [row for rows in image.relocations.values() for row in rows
              if row['addend'] == '0x5656bf0']
    require(naming == [{'slot': '0x64ebcc8', 'type': 8, 'symbol': 0,
                        'addend': '0x5656bf0'}], 'complete actual constructor naming writers')
    callers = []
    factory = image.fde(0x564e1a0, 0x56544a9)
    for site in (0x564e250, 0x564e336):
        require(image.relative(site, b'\xff\x15') == 0x64ebcc8, 'factory call')
        callers.append({'site': hex(site), 'bytes': image.read(site, 6).hex(),
                        'ownerFDE': factory, 'ownership': 'Prior PR2497 context, not new coverage.'})
    return {'schemaVersion': 1, 'targetSHA256': TARGET_SHA256,
            'options': options, 'functions': functions, 'vtables': vtables,
            'alias': {'name': alias, 'length': 13, 'entryByte': 0,
                      'sites': ['0x5658d67', '0x5658dc6'],
                      'interpretation': 'Hidden alias correspondence to licensed Clap, not a vendor-version or parser-equivalence claim.'},
            'style': {'internalName': 'actions', 'longName': 'replica-cmds-style',
                      'acceptedComparisons': style_names(image),
                      'successFirstQword': '0x8000000000000000',
                      'errorText': image.read(0x94a8dc, 26).decode('ascii')},
            'constructorNamingRelocations': naming, 'factoryCallSites': callers,
            'masks': [], 'capturedExecution': False,
            'limits': ['No Rust implementation, parser equivalence, stable ABI or whole-node gate.',
                       'Shared registration, allocation, memcpy, drop and grammar helpers retain their separate boundaries.',
                       'No arbitrary input/output aliasing or concurrent-mutation contract is inferred.']}


def collect(data, spec):
    _exact_image_data(data)
    _exact_spec(spec)
    _exact_tables()
    require(len(data) == TARGET_BYTES and hashlib.sha256(data).hexdigest() == TARGET_SHA256,
            'target size/SHA256')
    return derive(Image(data), spec)


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=ROOT / 'artifacts/node/115/hl-node')
    parser.add_argument('--spec', type=Path, default=PACKET / 'spec.json')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    records = collect(args.target.read_bytes(), json.loads(args.spec.read_text(encoding='utf-8')))
    args.output.write_text(json.dumps(records, indent=2) + '\n', encoding='utf-8', newline='\n')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, struct.error, KeyError) as error:
        print('node115-cli-common-settings: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
