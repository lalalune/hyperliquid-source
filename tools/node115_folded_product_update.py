#!/usr/bin/env python3
"""Regenerate the node #115 folded-product update evidence without execution."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x1452020, 0x14520cb
BODY_SHA = '25284b67050c3005c1a8984afde7cc6e9a1b1b0779a6920db014d1ea9b830d60'
FDE = {'fde': 0xcaa498, 'cie': 0xca6ed8, 'start': START, 'end': END, 'lsda': None}
FDE_HEX = '18000000c4350000807b7a00ab00000000410e10830202a90e080000'
CIE_HEX = '1400000000000000017a5200017810011b0c070890010000'
# This finite decoder recognizes only the exact encodings in this function.
# Each entry is one entire x86 instruction; unknown encodings fail closed.
INSTRUCTIONS = [
    ('53', 'push   rbx'),
    ('0fb64e20', 'movzx  ecx,BYTE PTR [rsi+0x20]'),
    ('4c8b0e', 'mov    r9,QWORD PTR [rsi]'),
    ('488b4608', 'mov    rax,QWORD PTR [rsi+0x8]'),
    ('4c8b4610', 'mov    r8,QWORD PTR [rsi+0x10]'),
    ('488b5618', 'mov    rdx,QWORD PTR [rsi+0x18]'),
    ('4c8b17', 'mov    r10,QWORD PTR [rdi]'),
    ('80f941', 'cmp    cl,0x41'),
    ('721f', 'jb     145205b'),
    ('4c31ca', 'xor    rdx,r9'),
    ('4d8b00', 'mov    r8,QWORD PTR [r8]'),
    ('4c31c0', 'xor    rax,r8'),
    ('48f7e2', 'mul    rdx'),
    ('4831c2', 'xor    rdx,rax'),
    ('4c8b4f08', 'mov    r9,QWORD PTR [rdi+0x8]'),
    ('4883c710', 'add    rdi,0x10'),
    ('4531db', 'xor    r11d,r11d'),
    ('4889fb', 'mov    rbx,rdi'),
    ('eb48', 'jmp    14520a3'),
    ('4531db', 'xor    r11d,r11d'),
    ('4d0fa5d3', 'shld   r11,r10,cl'),
    ('49d3e2', 'shl    r10,cl'),
    ('31db', 'xor    ebx,ebx'),
    ('f6c140', 'test   cl,0x40'),
    ('4d0f45da', 'cmovne r11,r10'),
    ('4c0f45d3', 'cmovne r10,rbx'),
    ('4909c3', 'or     r11,rax'),
    ('4d09ca', 'or     r10,r9'),
    ('488d5f10', 'lea    rbx,[rdi+0x10]'),
    ('4c8b4f08', 'mov    r9,QWORD PTR [rdi+0x8]'),
    ('4d8b00', 'mov    r8,QWORD PTR [r8]'),
    ('84c9', 'test   cl,cl'),
    ('741c', 'je     14520a3'),
    ('4c31d2', 'xor    rdx,r10'),
    ('4d31d8', 'xor    r8,r11'),
    ('4c89c0', 'mov    rax,r8'),
    ('48f7e2', 'mul    rdx'),
    ('4831c2', 'xor    rdx,rax'),
    ('48895618', 'mov    QWORD PTR [rsi+0x18],rdx'),
    ('8b03', 'mov    eax,DWORD PTR [rbx]'),
    ('b260', 'mov    dl,0x60'),
    ('4c89c9', 'mov    rcx,r9'),
    ('eb1c', 'jmp    14520bf'),
    ('4c31d2', 'xor    rdx,r10'),
    ('4d09d9', 'or     r9,r11'),
    ('4d31c1', 'xor    r9,r8'),
    ('8b0b', 'mov    ecx,DWORD PTR [rbx]'),
    ('4c89c8', 'mov    rax,r9'),
    ('48f7e2', 'mul    rdx'),
    ('4831c2', 'xor    rdx,rax'),
    ('48895618', 'mov    QWORD PTR [rsi+0x18],rdx'),
    ('b220', 'mov    dl,0x20'),
    ('31c0', 'xor    eax,eax'),
    ('48890e', 'mov    QWORD PTR [rsi],rcx'),
    ('48894608', 'mov    QWORD PTR [rsi+0x8],rax'),
    ('885620', 'mov    BYTE PTR [rsi+0x20],dl'),
    ('5b', 'pop    rbx'),
    ('c3', 'ret'),
]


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
    _exact_str(BODY_SHA, "body sha")
    _exact_str(CIE_HEX, "cie hex")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_dict(FDE, "fde")
    _exact_pinned(FDE, "fde")
    _exact_str(FDE_HEX, "fde hex")
    _exact_list(INSTRUCTIONS, "instructions")
    _exact_pinned(INSTRUCTIONS, "instructions")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")

def decode(body, fde):
    _exact_image_data(body, "body")
    _exact_dict(fde, "fde")
    _exact_value(fde, "fde")
    _exact_tables()
    if fde != FDE:
        raise ValueError('FDE extent or identity changed')
    rows = []
    offset = 0
    for raw, meaning in INSTRUCTIONS:
        expected = bytes.fromhex(raw)
        if body[offset:offset + len(expected)] != expected:
            raise ValueError('unsupported or changed instruction')
        row = {'address': START + offset, 'bytes': raw, 'instruction': meaning}
        if expected[0] in (0x72, 0x74, 0xeb):
            target = START + offset + 2 + struct.unpack('b', expected[1:2])[0]
            row['branch_target'] = target
        rows.append(row)
        offset += len(expected)
    if offset != len(body) or hashlib.sha256(body).hexdigest() != BODY_SHA:
        raise ValueError('body extent or hash changed')
    starts = {row['address'] for row in rows}
    if any(row.get('branch_target', START) not in starts for row in rows):
        raise ValueError('branch does not target a decoded instruction')
    return rows


def fold(a, b):
    _exact_int(a, "a", 1 << 128, -(1 << 128))
    _exact_int(b, "b", 1 << 128, -(1 << 128))
    _exact_tables()
    p = a * b
    return (p & ((1 << 64) - 1)) ^ (p >> 64)


def model(words, key, count, block):
    """Model the observed update; words are state +0,+8,+24 and key is *+16."""
    _exact_tuple(words, "words", 3)
    for word in words:
        _exact_int(word, "word", 1 << 128, -(1 << 128))
    _exact_int(key, "key", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_bytes(block, "block")
    _exact_tables()
    mask = (1 << 64) - 1
    if len(words) != 3 or len(block) != 20:
        raise ValueError('invalid model input')
    if any(type(x) is not int for x in (*words, key, count)):
        raise ValueError('invalid model input')
    # State words and key are qword reads; count is the byte shift
    # count, so bits above the native width never participate.
    words = tuple(x & mask for x in words)
    key &= mask
    count &= 0xFF
    lo, hi, acc = words
    x = int.from_bytes(block[:8], 'little')
    y = int.from_bytes(block[8:16], 'little')
    z = int.from_bytes(block[16:20], 'little')
    if count > 64:
        acc = fold(acc ^ lo, hi ^ key)
        low, high = x, 0
    else:
        if count == 0:
            low, high = x, 0
        elif count == 64:
            low, high = 0, x
        else:
            low, high = (x << count) & mask, x >> (64 - count)
        low |= lo
        high |= hi
    if 0 < count <= 64:
        return (y, z, fold(acc ^ low, key ^ high), 96)
    return (z, 0, fold(acc ^ low, key ^ (y | high)), 32)


def inspect(data):
    _exact_image_data(data)
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 digest mismatch')
    secs = sections(data)
    text = [s for s in secs if s['name'] == '.text' and s['flags'] & 4]
    if len(text) != 1 or text[0]['address'] != 0x1419300 or text[0]['size'] != 0x63f0a00 - 0x1419300:
        raise ValueError('unexpected text mapping')
    s = text[0]
    body_off = s['offset'] + START - s['address']
    cies, fdes = eh_frame_records(data, secs)
    matches = [f for f in fdes if f['start'] == START]
    if matches != [FDE]:
        raise ValueError('unexpected FDE')
    frame = next(x for x in secs if x['name'] == '.eh_frame')
    def frame_bytes(va, n):
        off = frame['offset'] + va - frame['address']
        return data[off:off+n]
    if frame_bytes(FDE['fde'], len(bytes.fromhex(FDE_HEX))).hex() != FDE_HEX or frame_bytes(FDE['cie'], len(bytes.fromhex(CIE_HEX))).hex() != CIE_HEX:
        raise ValueError('frame bytes changed')
    rows = decode(data[body_off:body_off + END - START], matches[0])
    pad = data[body_off + END - START:body_off + END - START + 5]
    if pad != b'\xcc' * 5:
        raise ValueError('post-body padding changed')
    callers = []
    for opcode in (0xe8, 0xe9):
        pos = s['offset']
        limit = s['offset'] + s['size']
        while True:
            pos = data.find(bytes([opcode]), pos, limit - 4)
            if pos < 0:
                break
            va = s['address'] + pos - s['offset']
            if va + 5 + struct.unpack_from('<i', data, pos + 1)[0] == START:
                callers.append({'address': va, 'opcode': f'{opcode:02x}', 'bytes': data[pos:pos+5].hex()})
            pos += 1
    callers.sort(key=lambda x: x['address'])
    if [(x['address'], x['opcode']) for x in callers] != [(0x1451621, 'e8'), (0x1451ed5, 'e8')]:
        raise ValueError('rel32 census changed')
    return {'target_sha256': SHA, 'window': {'start': START, 'end': END, 'size': END-START,
            'file_offset': body_off, 'body_sha256': BODY_SHA, 'padding_hex': pad.hex()},
            'fde': FDE, 'fde_bytes': FDE_HEX, 'cie': cies[FDE['cie']], 'cie_bytes': CIE_HEX,
            'instructions': rows, 'callees': [], 'rel32_candidates': callers,
            'census': {'text_start': s['address'], 'text_end': s['address'] + s['size'],
                       'method': 'all byte offsets with e8/e9 and signed rel32', 'candidate_count': len(callers)},
            'counts': {'instructions': len(rows), 'callees': 0, 'rel32_candidates': len(callers)}}


def generate(target, out):
    _exact_path_or_text(target, "target")
    _exact_path(out, "out")
    _exact_tables()
    with open(target, 'rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        records = inspect(data)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'records.json').write_text(json.dumps(records, indent=2) + '\n', encoding='utf-8')
    return records


def main():
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target', type=Path, default=TARGET)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    generate(args.target, args.out)


if __name__ == '__main__':
    main()
