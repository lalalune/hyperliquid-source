#!/usr/bin/env python3
"""Authenticate the bounded node115 startup line-count evidence; never run the ELF.

Uses the repository's MIT ELF, FDE, native-export and LSDA parsers.  This is a
packet-specific static verifier, not a recovered runtime or instruction engine.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export
from node115_cli_command_factory import lsda_table

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032
WHITE = [*range(9, 14), 32, 0x85, 0xa0, 0x1680, *range(0x2000, 0x200b),
         0x2028, 0x2029, 0x202f, 0x205f, 0x3000]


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
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_str(TARGET, "target")
    _exact_list(WHITE, "white")
    _exact_pinned(WHITE, "white")

def require(ok, message):
    _exact_bool(ok, "ok")
    _exact_str(message, "message")
    if not ok:
        raise ValueError(message)


def load(path):
    _exact_path(path, "path")
    return json.loads(Path(path).read_text(encoding='utf-8'))


def span(blob, secs, address, size):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    require(isinstance(size, int) and size >= 0, 'invalid read size')
    found = [s for s in secs if s['type'] != 8 and s['address'] <= address
             and address + size <= s['address'] + s['size']]
    require(len(found) == 1, 'nonunique or absent file-backed VA')
    offset = found[0]['offset'] + address - found[0]['address']
    require(offset + size <= len(blob), 'truncated file-backed read')
    return bytes(blob[offset:offset + size])


def relocations(blob, secs):
    """Raw RELA writers and dynamic names; never apply runtime relocations."""
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    sym = next(s for s in secs if s['name'] == '.dynsym')
    strings = next(s for s in secs if s['name'] == '.dynstr')
    names = blob[strings['offset']:strings['offset'] + strings['size']]
    result = {}
    for sec in secs:
        if sec['type'] != 4:
            continue
        require(sec['size'] % 24 == 0, 'RELA entry extent')
        for p in range(sec['offset'], sec['offset'] + sec['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', blob, p)
            symbol = info >> 32
            name = None
            if symbol:
                require(symbol * 24 + 24 <= sym['size'], 'dynamic symbol extent')
                n = struct.unpack_from('<I', blob, sym['offset'] + symbol * 24)[0]
                require(n < len(names), 'dynamic symbol string extent')
                stop = names.find(b'\0', n)
                require(stop >= n, 'unterminated dynamic name')
                name = bytes(names[n:stop]).decode('ascii')
            require(slot not in result, 'multiple RELA writers')
            result[slot] = {'slot': hex(slot), 'fileOffset': hex(p),
                            'info': hex(info), 'type': info & 0xffffffff,
                            'addend': hex(addend), 'symbol': name}
    return result


def contract(blob, spec):
    """Check selected semantic obligations independently of whole-body hashes.

    Displacements/immediates are read from actual instruction bytes.  This does
    not evaluate instructions, execute the target, or infer arbitrary CFGs.
    """
    _exact_image_data(blob, "blob")
    _exact_dict(spec, "spec")
    secs = sections(blob)
    rels = relocations(blob, secs)
    for group, rows in spec['obligations'].items():
        for row in rows:
            raw = bytes.fromhex(row['raw'])
            require(span(blob, secs, int(row['va'], 16), len(raw)) == raw,
                    'semantic obligation: ' + group + ' at ' + row['va'])
    for row in spec['literals']:
        raw = span(blob, secs, int(row['va'], 16), row['size'])
        require(raw.hex() == row['raw'], 'literal/table: ' + row['label'])
    for row in spec['bindings']:
        actual = rels.get(int(row['slot'], 16))
        require(actual is not None and actual['type'] == 8
                and actual['addend'] == row['target'] and actual['symbol'] is None,
                'relative binding: ' + row['slot'])
    declarations = []
    for site, store, expected in [(0x1500e89, 0x1500e95, b'wc'),
                                   (0x1500e9e, 0x1500eaa, b'-l')]:
        code = span(blob, secs, site, 7)
        require(code[:3] == b'\x48\x8d\x05', 'command LEA shape')
        va = site + 7 + struct.unpack('<i', code[3:])[0]
        code = span(blob, secs, store, 9)
        require(code[:4] == b'\x48\xc7\x44\x24', 'command length-store shape')
        length = struct.unpack('<I', code[-4:])[0]
        require(length == len(expected) and span(blob, secs, va, length) == expected,
                'command declaration')
        declarations.append({'va': hex(va), 'length': length, 'hex': expected.hex()})
    references = []
    width_table = bytes([1] * 128 + [0] * 66 + [2] * 30 + [3] * 16 + [4] * 5 + [0] * 11)
    for site, opcode, address, expected in [
            (0x15b052f, b'\x48\x8d\x0d', 0x468cca, b' '),
            (0x1536743, b'\x48\x8d\x35', 0x466adc, b'/bin/sh'),
            (0x1536767, b'\x48\x8d\x35', 0x466ada, b'-c'),
            (0x168160b, b'\x4c\x8d\x15', 0x46ebe7, width_table),
            (0x595b750, b'\x8b\x05', 0x459e84, b'.lz4')]:
        size = len(opcode) + 4
        code = span(blob, secs, site, size)
        require(code[:len(opcode)] == opcode, 'data reference opcode')
        target = site + size + struct.unpack('<i', code[-4:])[0]
        require(target == address and span(blob, secs, target, len(expected)) == expected,
                'data reference: ' + hex(site))
        references.append({'site':hex(site), 'target':hex(target), 'bytes':len(expected),
                           'dataSha256':hashlib.sha256(expected).hexdigest()})
    # Derive the whitespace set from the target table and actual ASCII mask.
    mask = int.from_bytes(span(blob, secs, 0x1500f46, 10)[2:], 'little')
    table_va = int(rels[0x64dfc30]['addend'], 16)
    table = span(blob, secs, table_va, 256)
    white = sorted({*[i for i in range(64) if mask >> i & 1],
                    *[i for i, x in enumerate(table) if x & 1],
                    *[0x2000 + i for i, x in enumerate(table) if x & 2],
                    0x1680, 0x3000})
    require(white == WHITE, 'derived whitespace set')
    call = span(blob, secs, 0x595bb9c, 6)
    require(call[:2] == b'\xff\x15', 'startup caller call shape')
    slot = 0x595bba2 + struct.unpack('<i', call[2:])[0]
    require(slot == 0x64e0958 and int(rels[slot]['addend'], 16) == 0x1500e50,
            'startup caller edge')
    stub = span(blob, secs, 0x63f0a50, 6)
    require(stub[:2] == b'\xff\x25', 'unwind PLT shape')
    slot = 0x63f0a56 + struct.unpack('<i', stub[2:])[0]
    require(rels[slot]['symbol'] == '_Unwind_Resume', 'unwind import')
    return {'commandDeclarations': declarations, 'dataReferences':references, 'separatorHex': '20',
            'whitespaceCodepoints': [hex(x) for x in white],
            'caller': {'site': '0x595bb9c', 'slot': '0x64e0958', 'target': '0x1500e50'},
            'unwind': {'stub': '0x63f0a50', 'writer': rels[slot]},
            'limits': 'Static obligations, not a runtime or behavioral oracle.'}


def frame_bytes(blob, secs, va):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    length = struct.unpack('<I', span(blob, secs, va, 4))[0]
    require(0 < length < 65536, 'bounded DWARF32 record')
    return {'va': hex(va), 'raw': span(blob, secs, va, length + 4).hex()}


def checked_frame(by_range, scope):
    _exact_dict(by_range, "by_range")
    _exact_dict(scope, "scope")
    found = by_range.get((int(scope['start'], 16), int(scope['end'], 16)), [])
    require(len(found) == 1, 'complete FDE extent or multiplicity')
    require(found[0] == scope['fde'], 'FDE record identity')
    return found[0]


def checked_native_frame(blob, secs, frame, headers):
    _exact_image_data(blob, "blob")
    _exact_secs(secs)
    _exact_dict(frame, "frame")
    _exact_str(headers, "headers")
    start, end = frame['start'], frame['end']
    lines = [line for line in headers.splitlines()
             if 'pc=' + format(start, '016x') + '..' + format(end, '016x') in line]
    require(len(lines) == 1, 'independent native FDE header')
    match = re.fullmatch(r'([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+) FDE cie=([0-9a-f]+) pc=([0-9a-f]+)\.\.([0-9a-f]+)', lines[0])
    require(match is not None, 'native FDE header syntax')
    offset, length, pointer, cie, a, b = [int(x, 16) for x in match.groups()]
    section = next(s for s in secs if s['name'] == '.eh_frame')
    require(offset == frame['fde'] - section['address']
            and length == struct.unpack('<I', span(blob, secs, frame['fde'], 4))[0]
            and pointer == frame['fde'] + 4 - frame['cie']
            and cie == frame['cie'] - section['address'] and (a, b) == (start, end),
            'native FDE offset/length/CIE identity')


def collect(blob, packet=PACKET):
    _exact_image_data(blob, "blob")
    _exact_path(packet, "packet")
    # Identity precedes ELF parsing, output creation and every evidence read.
    require(len(blob) == SIZE and hashlib.sha256(blob).hexdigest() == TARGET,
            'node115 identity mismatch')
    spec = load(packet / 'spec.json')
    require(spec['target'] == TARGET, 'packet target')
    secs = sections(blob)
    _, frames, _ = fde_extents(blob)
    by_range = {}
    for f in frames:
        by_range.setdefault((f['start'], f['end']), []).append(f)
    rels = relocations(blob, secs)
    headers = (packet / 'fdes.readelf.txt').read_text(encoding='utf-8')
    bodies = []
    for scope in spec['scopes']:
        start, end = int(scope['start'], 16), int(scope['end'], 16)
        require(0 < end - start <= 32768, 'bounded body extent')
        f = checked_frame(by_range, scope)
        body = span(blob, secs, start, end - start)
        require(hashlib.sha256(body).hexdigest() == scope['bodySha256'], 'whole body hash')
        text = (packet / scope['export']).read_text(encoding='utf-8')
        rows = decode_export(text, start, end, body)
        require(len(rows) == scope['instructions'], 'instruction denominator')
        checked_native_frame(blob, secs, f, headers)
        calls = []
        for pc, code in rows.items():
            if len(code) == 5 and code[0] in (0xe8, 0xe9):
                target = pc + 5 + struct.unpack('<i', code[1:])[0]
                if start <= target < end and code[0] == 0xe9:
                    continue
                calls.append({'site': hex(pc), 'opcode': code[:1].hex(), 'target': hex(target)})
            elif len(code) == 6 and code[:2] in (b'\xff\x15', b'\xff\x25'):
                slot = pc + 6 + struct.unpack('<i', code[2:])[0]
                calls.append({'site': hex(pc), 'opcode': code[:2].hex(),
                              'slot': hex(slot), 'writer': rels.get(slot)})
        lsda = lsda_table(blob, secs, {'start': hex(start), 'end': hex(end),
                                    'lsda': hex(f['lsda']) if f['lsda'] is not None else None})
        if lsda:
            lsda['raw'] = span(blob, secs, int(lsda['va'], 16), lsda['headerAndCallSiteBytes']).hex()
        bodies.append({'start': hex(start), 'end': hex(end), 'role': scope['role'],
                       'contextReused': scope['contextReused'], 'bytes': len(body),
                       'sha256': hashlib.sha256(body).hexdigest(), 'instructions': len(rows),
                       'fde': f, 'rawFDE': frame_bytes(blob, secs, f['fde']),
                       'rawCIE': frame_bytes(blob, secs, f['cie']), 'lsda': lsda,
                       'callsAndTailJumps': calls,
                       'limits': 'E8/E9/FF15/FF25 edges only; register-indirect targets not resolved.'})
    facts = contract(blob, spec)
    new = [x for x in bodies if not x['contextReused']]
    return {'schema': 1, 'target': TARGET, 'sourceBase': spec['sourceBase'],
            'coordinates': 'ELF virtual addresses before load bias; no operand normalization',
            'bodies': bodies, 'contract': facts,
            'metrics': {'newStaticFDEs': len(new), 'newStaticBytes': sum(x['bytes'] for x in new),
                        'reusedContextFDEs': len(bodies) - len(new),
                        'compiledCodeComparisons': 0, 'gateChanges': 0},
            'capturedExecution': False, 'emulation': False,
            'limits': 'No source ABI, allocator/process/error-object closure or whole-node equivalence.'}


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=ROOT / 'artifacts/node/115/hl-node')
    parser.add_argument('--write-records', action='store_true', help='write deterministic packet records after authentication')
    parser.add_argument('--output', type=Path, help='optional verification summary JSON')
    args = parser.parse_args(argv)
    result = collect(args.target.read_bytes())
    if args.write_records:
        (PACKET / 'records.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8', newline='\n')
    else:
        require(result == load(PACKET / 'records.json'), 'static snapshot differs')
    summary = {'status': 'passed', 'target': TARGET, **result['metrics'],
               'capturedExecution': False, 'emulation': False}
    if args.output:
        args.output.write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps(summary, sort_keys=True))


if __name__ == '__main__':
    main()
