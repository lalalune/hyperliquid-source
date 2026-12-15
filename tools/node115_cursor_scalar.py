#!/usr/bin/env python3
"""Bind the node #115 cursor scalar reader, without executing the capture."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032
START, END = 0x1621dc0, 0x1621e4c
TEXT_START, TEXT_END, TEXT_FILE = 0x1419300, 0x63f0a00, 0x1418300
FDE, CIE = 0xcbe624, 0xca6ed8
CALLERS = (0x162284c, 0x16228cf, 0x1622aa1, 0x1622b2d, 0x1622d9f, 0x1622f38, 0x1622fb5)
# Exact opcode/operand forms accepted by this deliberately narrow decoder.
# The semantic strings are Intel syntax and the sequence covers the entire FDE.
INSTRUCTIONS = (
    ('488b37', 'mov    rsi,QWORD PTR [rdi]'),
    ('483b7708', 'cmp    rsi,QWORD PTR [rdi+0x8]'),
    ('7414', 'je     1621ddd'),
    ('488d4601', 'lea    rax,[rsi+0x1]'),
    ('488907', 'mov    QWORD PTR [rdi],rax'),
    ('0fb616', 'movzx  edx,BYTE PTR [rsi]'),
    ('84d2', 'test   dl,dl'),
    ('7809', 'js     1621de0'),
    ('b801000000', 'mov    eax,0x1'),
    ('c3', 'ret'),
    ('31c0', 'xor    eax,eax'),
    ('c3', 'ret'),
    ('89d1', 'mov    ecx,edx'),
    ('83e11f', 'and    ecx,0x1f'),
    ('488d4602', 'lea    rax,[rsi+0x2]'),
    ('488907', 'mov    QWORD PTR [rdi],rax'),
    ('440fb64e01', 'movzx  r9d,BYTE PTR [rsi+0x1]'),
    ('4183e13f', 'and    r9d,0x3f'),
    ('b801000000', 'mov    eax,0x1'),
    ('80fadf', 'cmp    dl,0xdf'),
    ('763a', 'jbe    1621e39'),
    ('4c8d4603', 'lea    r8,[rsi+0x3]'),
    ('4c8907', 'mov    QWORD PTR [rdi],r8'),
    ('440fb64602', 'movzx  r8d,BYTE PTR [rsi+0x2]'),
    ('41c1e106', 'shl    r9d,0x6'),
    ('4183e03f', 'and    r8d,0x3f'),
    ('4509c8', 'or     r8d,r9d'),
    ('80faf0', 'cmp    dl,0xf0'),
    ('7227', 'jb     1621e42'),
    ('488d5604', 'lea    rdx,[rsi+0x4]'),
    ('488917', 'mov    QWORD PTR [rdi],rdx'),
    ('0fb65603', 'movzx  edx,BYTE PTR [rsi+0x3]'),
    ('83e107', 'and    ecx,0x7'),
    ('c1e112', 'shl    ecx,0x12'),
    ('41c1e006', 'shl    r8d,0x6'),
    ('83e23f', 'and    edx,0x3f'),
    ('4409c2', 'or     edx,r8d'),
    ('09ca', 'or     edx,ecx'),
    ('c3', 'ret'),
    ('c1e106', 'shl    ecx,0x6'),
    ('4409c9', 'or     ecx,r9d'),
    ('89ca', 'mov    edx,ecx'),
    ('c3', 'ret'),
    ('c1e10c', 'shl    ecx,0xc'),
    ('4109c8', 'or     r8d,ecx'),
    ('4489c2', 'mov    edx,r8d'),
    ('c3', 'ret'),
)
FDE_BYTES = bytes.fromhex('1000000050770100943796008c00000000000000')
CIE_BYTES = bytes.fromhex('1400000000000000017a5200017810011b0c070890010000')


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
    _exact_tuple(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_bytes(CIE_BYTES, "cie bytes")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_bytes(FDE_BYTES, "fde bytes")
    _exact_tuple(INSTRUCTIONS, "instructions")
    _exact_pinned(INSTRUCTIONS, "instructions")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_FILE, "text file", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

def decode(body):
    """Decode only the exact instruction forms and immediates bound by this packet."""
    _exact_image_data(body, "body")
    _exact_tables()
    rows, pos, starts, targets = [], 0, set(), []
    for encoding, operation in INSTRUCTIONS:
        expected = bytes.fromhex(encoding)
        actual = body[pos:pos + len(expected)]
        if actual != expected:
            raise ValueError('unknown or changed instruction at %#x' % (START + pos))
        addr = START + pos
        starts.add(addr)
        row = {'address': addr, 'bytes': actual.hex(), 'instruction': operation}
        if actual[0] in (0x74, 0x78, 0x76, 0x72, 0xeb):
            target = addr + 2 + struct.unpack('<b', actual[1:2])[0]
            row['branch_target'] = target
            targets.append(target)
        rows.append(row)
        pos += len(expected)
    if pos != len(body) or any(t not in starts for t in targets):
        raise ValueError('instruction coverage or branch target mismatch')
    return rows


def frame(fde, cie):
    _exact_image_data(fde, "fde")
    _exact_image_data(cie, "cie")
    _exact_tables()
    if fde != FDE_BYTES or cie != CIE_BYTES:
        raise ValueError('FDE or CIE mismatch')
    length, delta, disp, extent = struct.unpack_from('<IIiI', fde)
    if length != 16 or FDE + 4 - delta != CIE or FDE + 8 + disp != START or extent != END - START:
        raise ValueError('FDE address or extent mismatch')
    return {'offset': FDE, 'cie_offset': CIE, 'fde_bytes': fde.hex(),
            'cie_bytes': cie.hex(), 'cie_augmentation': 'zR', 'lsda': None}


def direct_target(address, raw):
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_image_data(raw, "raw")
    _exact_tables()
    if len(raw) != 5 or raw[0] not in (0xe8, 0xe9):
        raise ValueError("not a direct rel32 transfer")
    return address + 5 + struct.unpack_from("<i", raw, 1)[0]


def require_target(address, raw):
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_image_data(raw, "raw")
    _exact_tables()
    if direct_target(address, raw) != START:
        raise ValueError("wrong rel32 target")


def call_sites(data):
    """Scan every byte in .text for E8/E9 rel32, including possible unaligned data."""
    _exact_image_data(data)
    _exact_tables()
    found = []
    end = TEXT_FILE + TEXT_END - TEXT_START
    for opcode in (0xe8, 0xe9):
        pos = TEXT_FILE
        while True:
            pos = data.find(bytes([opcode]), pos, end - 4)
            if pos < 0:
                break
            addr = TEXT_START + pos - TEXT_FILE
            if addr + 5 + struct.unpack_from('<i', data, pos + 1)[0] == START:
                raw = data[pos:pos + 5]
                require_target(addr, raw)
                found.append({'address': addr, 'opcode': 'call' if opcode == 0xe8 else 'jmp',
                              'bytes': raw.hex()})
            pos += 1
    found.sort(key=lambda x: x['address'])
    if tuple(row['address'] for row in found) != CALLERS or any(row['opcode'] != 'call' for row in found):
        raise ValueError('rel32 caller census mismatch')
    return found


def model(data, cursor, end):
    """Return (status, value-or-None, cursor). Only accessed bytes must exist."""
    _exact_image_data(data)
    _exact_int(cursor, "cursor", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    if cursor == end:
        return 0, None, cursor
    if cursor < 0 or cursor >= len(data):
        raise ValueError('first byte inaccessible')
    b = data[cursor]
    n = 1 if b < 0x80 else 2 if b <= 0xdf else 3 if b < 0xf0 else 4
    if cursor + n > len(data):
        raise ValueError('continuation byte inaccessible')
    if n == 1:
        value = b
    else:
        value = b & (7 if n == 4 else 31)
        for c in data[cursor + 1:cursor + n]:
            value = (value << 6) | (c & 63)
    return 1, value, cursor + n


def collect(data):
    _exact_image_data(data)
    _exact_tables()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('target size or SHA-256 mismatch')
    offset = TEXT_FILE + START - TEXT_START
    body = data[offset:offset + END - START]
    rows = decode(body)
    f = frame(data[FDE:FDE + len(FDE_BYTES)], data[CIE:CIE + len(CIE_BYTES)])
    padding = data[offset + len(body):offset + len(body) + 4]
    if padding != b'\xcc' * 4:
        raise ValueError('following padding mismatch')
    callers = call_sites(data)
    caller_fde = 0xcbe674
    length, delta, disp, extent = struct.unpack_from('<IIiI', data, caller_fde)
    if (length, caller_fde + 4 - delta, caller_fde + 8 + disp, extent) != (80, CIE, 0x1621f30, 0x11c4):
        raise ValueError('caller FDE mismatch')
    return {'target_sha256': SHA, 'target_size': SIZE, 'function': {
        'start': START, 'end': END, 'file_offset': offset, 'size': len(body),
        'body_sha256': hashlib.sha256(body).hexdigest(), 'frame': f,
        'padding_hex': padding.hex(), 'instructions': rows, 'callees': [],
        'rel32_caller_candidates': callers,
        'candidate_enclosing_fde': {'offset': caller_fde, 'cie_offset': CIE,
            'start': 0x1621f30, 'end': 0x16230f4,
            'bytes': data[caller_fde:caller_fde + length + 4].hex()},
        'caller_scan': {'start': TEXT_START, 'end': TEXT_END, 'opcodes': ['e8', 'e9'],
                        'method': 'all byte offsets, little-endian signed rel32'}}}


def render(records):
    _exact_dict(records, "records")
    _exact_value(records, "records")
    _exact_tables()
    return (json.dumps(records, indent=2) + '\n').encode()


def main():
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, default=TARGET)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    with args.binary.open('rb') as f:
        if f.seek(0, 2) != SIZE:
            raise ValueError('target size or SHA-256 mismatch')
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            records = collect(data)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_bytes(render(records))


if __name__ == '__main__':
    main()
