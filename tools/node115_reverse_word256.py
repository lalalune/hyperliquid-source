#!/usr/bin/env python3
"""Authenticate and bind a #115 32-byte reverse-and-append leaf; never execute it."""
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
PACKET = ROOT / 'research/work-items/RE-001-node115-reverse-word256'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x4332f70, 0x4332fd2
BODY_SHA = '2284a6038d49dc3add1dc92b244708a1728b9d88418338a7c63c4ea82f675045'
FDE, CIE = 0xe9cae4, 0xca6ed8
# This is a deliberately closed decoder for this window, including operands.
# A different instruction or operand fails rather than being guessed.
OPS = [
 ('488b4730', 'mov rax,[rdi+0x30]'),
 ('483dff030000', 'cmp rax,0x3ff'),
 ('7753', 'ja 0x4332fcf'),
 ('488b8f18010000', 'mov rcx,[rdi+0x118]'),
 ('488d5001', 'lea rdx,[rax+1]'),
 ('488b7728', 'mov rsi,[rdi+0x28]'),
 ('48c1e005', 'shl rax,5'),
 ('48895730', 'mov [rdi+0x30],rdx'),
 ('488b5118', 'mov rdx,[rcx+0x18]'),
 ('480fca', 'bswap rdx'),
 ('48891406', 'mov [rsi+rax],rdx'),
 ('488b5110', 'mov rdx,[rcx+0x10]'),
 ('480fca', 'bswap rdx'),
 ('4889540608', 'mov [rsi+rax+0x8],rdx'),
 ('488b5108', 'mov rdx,[rcx+0x8]'),
 ('480fca', 'bswap rdx'),
 ('4889540610', 'mov [rsi+rax+0x10],rdx'),
 ('488b11', 'mov rdx,[rcx]'),
 ('480fca', 'bswap rdx'),
 ('4889540618', 'mov [rsi+rax+0x18],rdx'),
 ('4883c120', 'add rcx,0x20'),
 ('48898f18010000', 'mov [rdi+0x118],rcx'),
 ('31c0', 'xor eax,eax'),
 ('c3', 'ret'),
 ('b02d', 'mov al,0x2d'),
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
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_list(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")

def digest(data):
    _exact_image_data(data)
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 digest mismatch')


def decode(body):
    _exact_bytes(body, "body")
    _exact_tables()
    rows, pos = [], 0
    for expected, meaning in OPS:
        code = bytes.fromhex(expected)
        if body[pos:pos + len(code)] != code:
            raise ValueError('instruction or operand mismatch at %#x' % (START + pos))
        if code[0] == 0x77:
            target = START + pos + 2 + struct.unpack('b', code[1:])[0]
            if target != 0x4332fcf:
                raise ValueError('branch target mismatch')
        rows.append({'va': START + pos, 'bytes': code.hex(), 'instruction': meaning})
        pos += len(code)
    if pos != len(body) or pos != END - START:
        raise ValueError('incomplete instruction coverage')
    return rows


def validate_fde(row):
    _exact_dict(row, "row")
    _exact_value(row, "row")
    _exact_tables()
    if row != {'fde': FDE, 'cie': CIE, 'start': START, 'end': END, 'lsda': None}:
        raise ValueError('FDE mismatch')


def direct_scan(data, text, target=START):
    """Complete bytewise E8/E9 rel32 scan; hits need instruction-boundary proof."""
    _exact_image_data(data)
    _exact_dict(text, "text")
    _exact_value(text, "text")
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    if target != START:
        raise ValueError('unexpected scan target')
    begin, end = text['offset'], text['offset'] + text['size']
    found = []
    for op in (0xe8, 0xe9):
        pos = begin
        while True:
            pos = data.find(bytes([op]), pos, end - 4)
            if pos < 0:
                break
            va = text['address'] + pos - begin
            if va + 5 + struct.unpack_from('<i', data, pos + 1)[0] == target:
                found.append({'va': va, 'opcode': '%02x' % op})
            pos += 1
    return sorted(found, key=lambda x: x['va'])


def relocations(data, secs):
    """Read ELF64 Rela records naming this entry as a relative addend."""
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_tables()
    rela = next(s for s in secs if s['name'] == '.rela.dyn')
    if rela['size'] % 24:
        raise ValueError('invalid Rela size')
    rows = []
    for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
        slot, info, addend = struct.unpack_from('<QQq', data, pos)
        if addend == START:
            if info != 8:
                raise ValueError('unexpected relocation type or symbol')
            rows.append({'file_offset': pos, 'slot_va': slot, 'type': 'R_X86_64_RELATIVE',
                         'addend': addend})
    if [r['slot_va'] for r in rows] != [0x64862f0, 0x6487058]:
        raise ValueError('relocation targets mismatch')
    ro = next(s for s in secs if s['name'] == '.data.rel.ro')
    if not all(ro['address'] <= r['slot_va'] and r['slot_va'] + 8 <= ro['address'] + ro['size'] for r in rows):
        raise ValueError('relocation slot outside data.rel.ro')
    return rows


def evidence(data):
    digest(data)
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    if (text['address'], text['size']) != (0x1419300, 0x63f0a00 - 0x1419300):
        raise ValueError('text extent mismatch')
    offset = text['offset'] + START - text['address']
    body = data[offset:offset + END - START]
    if hashlib.sha256(body).hexdigest() != BODY_SHA:
        raise ValueError('body hash mismatch')
    instructions = decode(body)
    cies, fdes = eh_frame_records(data, secs)
    matches = [row for row in fdes if row['start'] == START]
    if len(matches) != 1:
        raise ValueError('FDE is not unique')
    validate_fde(matches[0])
    cie = cies[CIE]
    if cie['augmentation'] != 'zR':
        raise ValueError('CIE mismatch')
    frame = next(s for s in secs if s['name'] == '.eh_frame')
    def raw_record(va):
        off = frame['offset'] + va - frame['address']
        length = struct.unpack_from('<I', data, off)[0] + 4
        return {'file_offset': off, 'bytes': data[off:off + length].hex()}
    before = data[offset - 15:offset]
    after = data[offset + len(body):offset + len(body) + 14]
    if before != b'\xcc' * 15 or after != b'\xcc' * 14:
        raise ValueError('padding mismatch')
    return {
        'target_sha256': SHA,
        'base_revision': '8fd8db680ec4bfef40996e5616bce3d5156d0b86',
        'window': {'start': START, 'end': END, 'size': len(body), 'file_offset': offset,
                   'body_sha256': BODY_SHA, 'fde': matches[0], 'fde_record': raw_record(FDE),
                   'cie_record': raw_record(CIE), 'cie': cie,
                   'padding_before': before.hex(), 'padding_after': after.hex()},
        'instructions': instructions,
        'callees': [],
        'relative_relocations': relocations(data, secs),
        'direct_rel32_candidates': direct_scan(data, text),
        'scan': {'start': text['address'], 'end': text['address'] + text['size'],
                 'opcodes': ['e8', 'e9'], 'instruction_boundaries_verified': False},
    }


def model(count, source):
    """Rule under valid, nonoverlapping memory and ordinary return assumptions."""
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_bytes(source, "source")
    _exact_tables()
    if type(count) is not int or len(source) != 32:
        raise ValueError('expected u64 count and 32 input bytes')
    count &= 2**64 - 1  # unsigned qword at state +0x30; high bits never participate
    if count > 1023:
        return {'count': count, 'cursor_delta': 0, 'slot': None,
                'rax': (count & ~255) | 45}
    return {'count': count + 1, 'cursor_delta': 32, 'slot': source[::-1], 'rax': 0}


def render(record):
    _exact_dict(record, "record")
    _exact_value(record, "record")
    _exact_tables()
    w = record['window']
    walk = '\n'.join('| `0x%x` | `%s` | `%s` |' % (r['va'], r['bytes'], r['instruction'])
                     for r in record['instructions'])
    return '''# RE-001: reverse a 32-byte input into a bounded slot

- Component: serialization / foundation lead; original ownership unknown.
- Target: Linux x86-64 node #115, SHA-256 `{sha}`.
- Base/reference revision: `{revision}`; no external source used.
- Bounded question: what does the complete leaf at `0x{start:x}` write and return, including its capacity boundary?
- Answer: Given valid, nonoverlapping state, source and destination memory, if the unsigned qword at state `+0x30` is at most 1023, the function writes the 32 bytes at the pointer in state `+0x118` in reverse order to the slot at the pointer in state `+0x28` plus 32 times that count, increments the count, advances the source pointer by 32 and returns RAX 0. If the count is greater than 1023, it writes nothing and sets AL to `0x2d`; the upper 56 RAX bits retain the count's upper bits. These are register and memory observations, not a recovered type or error name.

## Evidence and scope

All addresses are original ELF virtual addresses; byte offsets are file offsets. The complete unwind-described window is `0x{start:x}..0x{end:x}` ({size} bytes), file offset `0x{offset:x}`, body SHA-256 `{body}`. FDE VA `0x{fde:x}` at file offset `0x{fdeoff:x}` references CIE VA `0x{cie:x}` at file offset `0x{cieoff:x}`, with no LSDA. The raw records and parsed CIE are in records.json. The preceding {before} and following {after} bytes are all `cc` padding; this and the two returns support, but do not by themselves prove, a source-level function boundary. The disassembly below covers the entire FDE, including both branches; every opcode and operand is checked by the closed Python decoder.

| VA | Bytes | Decoded instruction |
| --- | --- | --- |
{walk}

The `ja` uses unsigned comparison. On the success path each little-endian qword load is byte-swapped before its little-endian store; the four chunks are read in order +24, +16, +8, +0 and written at +0, +8, +16, +24. Hence the destination is the full reversal of the 32 source bytes. The count store occurs before the first input load; the cursor store occurs after all destination writes. The stated simple rule assumes state, source and destination do not overlap, readable and writable ranges are valid, and pointer arithmetic does not wrap. The failure branch touches no pointer or destination beyond the initial count read. No external or indirect call or tail call occurs in the body: **{callees} callees**. The complete bytewise `.text` scan for E8/E9 rel32 to this entry found **{callers} direct-call/jump candidates**; the scan tests every byte, including non-instruction bytes. Thus it establishes no direct rel32 caller here, but cannot find indirect calls, alternate entrypoints or code outside `.text`. The `.rela.dyn` scan found **{relocs} relative relocations** whose addend is this entry: destination slots `0x64862f0` and `0x6487058` in `.data.rel.ro`. Their presence supplies a lead for indirect references; it does not establish that either slot is called or identify an owner.

## Novelty

Before selection, both commands below produced no matches; no callee behavior is bound by this packet:

```sh
rg -i '4332f70' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
rg -i '70463344' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
```

The search covers the available local research and PR-title lists at the base revision, not unlisted remote work.

## Reproduce and controls

From the repository root on Linux x86-64 with Python 3.10+ (local validation used 3.13.5), materialize the authenticated capture, then run. The producer uses the repository’s `elf_index` and `fde_extents` parsers, which use the Python standard library only:

```sh
python3 tools/node115_reverse_word256.py --out research/work-items/RE-001-node115-reverse-word256/
python3 -m unittest tests.test_node115_reverse_word256 -v
python3 research/work-items/RE-001-node115-reverse-word256/verify.py
```

The producer hashes the complete input before parsing, checks exact FDE, padding, all instruction operands and the full `.text` scan, then deterministically regenerates records, this README and the manifest. Tests cover boundary values, byte order, digest, mutated instructions, changed FDE, scan target and manifest corruption. No captured executable is run, and no network or side effects outside the selected output files occur.

## Limitations and next step

Before: no local packet bound this entry's rule. After: one complete {size}-byte FDE and {insns} decoded instructions are bound to the capture. There is no source build, Rust reconstruction, byte comparison or normalization mask. The original type, protocol role, input length validation, callers via function pointers, aliasing effects, invalid memory, exceptions and whole-node behavior remain unproved; no component gate or node equivalence is claimed. Next, identify the data relocation or function-pointer table that references this entry, then validate its dispatch and input bounds before attributing it to a codec.
'''.format(sha=record['target_sha256'], revision=record['base_revision'], start=w['start'],
           end=w['end'], size=w['size'], offset=w['file_offset'], body=w['body_sha256'],
           fde=w['fde']['fde'], fdeoff=w['fde_record']['file_offset'], cie=w['fde']['cie'],
           cieoff=w['cie_record']['file_offset'], before=len(bytes.fromhex(w['padding_before'])),
           after=len(bytes.fromhex(w['padding_after'])), walk=walk, callees=len(record['callees']),
           callers=len(record['direct_rel32_candidates']), relocs=len(record['relative_relocations']),
           insns=len(record['instructions']))


def generate(data, out):
    record = evidence(data)
    out = Path(out)
    if not (out / 'verify.py').is_file():
        raise ValueError('verify.py must already exist in output directory')
    files = {'records.json': json.dumps(record, indent=2) + '\n', 'README.md': render(record)}
    for name, content in files.items():
        (out / name).write_text(content, encoding='utf-8')
    names = ['README.md', 'records.json', 'verify.py']
    manifest = ''.join('%s  %s\n' % (hashlib.sha256((out / n).read_bytes()).hexdigest(), n) for n in names)
    (out / 'MANIFEST.sha256').write_text(manifest, encoding='ascii')
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    with TARGET.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = generate(data, args.out)
    print('Bound %#x: %d bytes, %d instructions, %d callees, %d direct rel32 candidates' %
          (START, record['window']['size'], len(record['instructions']), len(record['callees']),
           len(record['direct_rel32_candidates'])))


if __name__ == '__main__':
    main()
