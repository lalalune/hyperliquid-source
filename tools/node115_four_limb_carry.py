#!/usr/bin/env python3
"""Extract one authenticated node #115 arithmetic leaf, without target execution."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-node115-four-limb-carry'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, NEXT = 0x4fb12f0, 0x4fb1321, 0x4fb1330
FDE, CIE = 0xf3b5c0, 0xca6ed8
# A deliberately narrow instruction grammar. Exact ModRM/SIB/displacements are
# accepted only for this body; unsupported instructions fail rather than guess.
GRAMMAR = [
 ('488b02', 'mov rax, [rdx]'), ('480106', 'add [rsi], rax'),
 ('488b4208', 'mov rax, [rdx+8]'), ('48114608', 'adc [rsi+8], rax'),
 ('488b4210', 'mov rax, [rdx+16]'), ('48114610', 'adc [rsi+16], rax'),
 ('488b4218', 'mov rax, [rdx+24]'), ('48114618', 'adc [rsi+24], rax'),
 ('0f1006', 'movups xmm0, [rsi]'), ('0f1107', 'movups [rdi], xmm0'),
 ('0f104610', 'movups xmm0, [rsi+16]'), ('0f114710', 'movups [rdi+16], xmm0'),
 ('0f924720', 'setb byte [rdi+32]'), ('c3', 'ret')]
FILES = ('README.md', 'records.json', 'verify.py',
         '../../../tools/node115_four_limb_carry.py',
         '../../../tests/test_node115_four_limb_carry.py')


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
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_str(DIGEST, "digest")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_tuple(FILES, "files")
    _exact_pinned(FILES, "files")
    _exact_list(GRAMMAR, "grammar")
    _exact_pinned(GRAMMAR, "grammar")
    _exact_int(NEXT, "next", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")

def require(ok, message):
    _exact_condition(ok, message)
    if not ok:
        raise ValueError(message)


def sections(data):
    _exact_image_data(data)
    _exact_tables()
    require(data[:6] == b'\x7fELF\x02\x01', 'expected ELF64 little endian')
    off = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, names_index = struct.unpack_from('<HHH', data, 58)
    require(entsize == 64 and 0 < names_index < count, 'section table')
    require(off + entsize * count <= len(data), 'section table truncated')
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * 64) for i in range(count)]
    names = rows[names_index]
    require(names[4] + names[5] <= len(data), 'section names truncated')
    strings = data[names[4]:names[4] + names[5]]
    result = {}
    for row in rows:
        pos = row[0]
        require(pos < len(strings), 'bad section name')
        end = strings.find(b'\0', pos)
        require(end >= 0, 'bad section name terminator')
        name = strings[pos:end].decode('ascii')
        if name in ('.text', '.eh_frame'):
            require(name not in result and row[4] + row[5] <= len(data), 'bad selected section')
            result[name] = {'address': row[3], 'offset': row[4], 'size': row[5], 'flags': row[2]}
    require(set(result) == {'.text', '.eh_frame'}, 'missing section')
    require(result['.text'] == {'address': 0x1419300, 'offset': 0x1418300,
                              'size': 0x4fd7700, 'flags': 6}, 'text mapping')
    return result


def read_va(data, sec, address, size):
    _exact_image_data(data)
    _exact_tables()
    _exact_dict(sec, "section")
    _exact_value(sec, "section")
    for _k in ("address", "offset", "size"):
        _exact_int(sec.get(_k), "section " + _k, 1 << 128, -(1 << 128))
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    require(sec['address'] <= address and address + size <= sec['address'] + sec['size'], 'address outside section')
    p = sec['offset'] + address - sec['address']
    return bytes(data[p:p + size])


def decode_body(body):
    _exact_image_data(body, "body")
    _exact_tables()
    rows, p = [], 0
    for encoding, asm in GRAMMAR:
        raw = bytes.fromhex(encoding)
        require(body[p:p + len(raw)] == raw, 'unsupported or altered instruction at ' + hex(START + p))
        rows.append({'address': hex(START + p), 'bytes': raw.hex(), 'instruction': asm})
        p += len(raw)
    require(p == len(body) == END - START, 'instruction coverage')
    return rows


def decode_fde(data, frame):
    _exact_image_data(data)
    _exact_tables()
    _exact_dict(frame, "section")
    _exact_value(frame, "section")
    for _k in ("address", "offset", "size"):
        _exact_int(frame.get(_k), "section " + _k, 1 << 128, -(1 << 128))
    raw = read_va(data, frame, FDE, 20)
    length, delta, displacement, size = struct.unpack_from('<IIiI', raw)
    cie = FDE + 4 - delta
    start = FDE + 8 + displacement
    require(length == 16 and cie == CIE and start == START and size == END - START,
            'FDE identity or extent')
    require(raw[16:] == b'\0\0\0\0', 'FDE augmentation or instructions')
    cie_raw = read_va(data, frame, cie, 24)
    require(cie_raw == bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'), 'CIE encoding')
    next_fde = FDE + 20
    next_header = read_va(data, frame, next_fde, 16)
    next_length, next_delta, next_displacement, next_size = struct.unpack('<IIiI', next_header)
    require(next_length == 76 and next_fde + 4 - next_delta == CIE and
            next_fde + 8 + next_displacement == NEXT and next_size == 1052,
            'neighboring FDE')
    return {'fde_va': hex(FDE), 'fde_file_offset': hex(frame['offset'] + FDE - frame['address']),
            'fde_hex': raw.hex(), 'cie_va': hex(cie),
            'cie_file_offset': hex(frame['offset'] + cie - frame['address']), 'cie_hex': cie_raw.hex(),
            'start': hex(start), 'end': hex(start + size), 'lsda': None,
            'next_fde_va': hex(next_fde), 'next_fde_header_hex': next_header.hex(),
            'next_start': hex(NEXT), 'next_end': hex(NEXT + next_size)}


def decode_call(data, text, address):
    _exact_image_data(data)
    _exact_tables()
    _exact_dict(text, "section")
    _exact_value(text, "section")
    for _k in ("address", "offset", "size"):
        _exact_int(text.get(_k), "section " + _k, 1 << 128, -(1 << 128))
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    raw = read_va(data, text, address, 5)
    require(raw[0] == 0xe8, 'expected direct call')
    target = address + 5 + struct.unpack_from('<i', raw, 1)[0]
    require(target == START, 'wrong direct call target')
    # Anchors establish the adjacent call setup and carry-byte read on each hit.
    prefix = read_va(data, text, address - 20, 20)
    suffix = read_va(data, text, address + 5, 8)
    require(prefix == bytes.fromhex('480f45d0488dbc24b0000000488db42430010000') and
            suffix == bytes.fromhex('80bc24d000000000'), 'caller context changed')
    return {'address': hex(address), 'bytes': raw.hex(), 'target': hex(target),
            'context_before': [
                {'address': hex(address - 20), 'bytes': prefix[:4].hex(), 'instruction': 'cmovne rdx, rax'},
                {'address': hex(address - 16), 'bytes': prefix[4:12].hex(), 'instruction': 'lea rdi, [rsp+0xb0]'},
                {'address': hex(address - 8), 'bytes': prefix[12:].hex(), 'instruction': 'lea rsi, [rsp+0x130]'}],
            'context_after': {'address': hex(address + 5), 'bytes': suffix.hex(),
                              'instruction': 'cmp byte [rsp+0xd0], 0'}}


def scan_calls(data, text):
    _exact_image_data(data)
    _exact_tables()
    _exact_dict(text, "section")
    _exact_value(text, "section")
    for _k in ("address", "offset", "size"):
        _exact_int(text.get(_k), "section " + _k, 1 << 128, -(1 << 128))
    # Search every byte, including unaligned opcode-like bytes, for both encodings.
    start, end = text['offset'], text['offset'] + text['size']
    hits = []
    for op in (0xe8, 0xe9):
        p = start
        while True:
            p = data.find(bytes([op]), p, end - 4)
            if p < 0:
                break
            va = text['address'] + p - start
            if va + 5 + struct.unpack_from('<i', data, p + 1)[0] == START:
                hits.append((va, op))
            p += 1
    require(sorted(hits) == [(0x4fb85c7, 0xe8), (0x4fb93f7, 0xe8)], 'raw rel32 census changed')
    return [decode_call(data, text, va) for va, _ in sorted(hits)]


def extract(data, authenticate=True):
    _exact_image_data(data)
    _exact_tables()
    _exact_bool(authenticate, "authenticate")
    if authenticate:
        require(hashlib.sha256(data).hexdigest() == DIGEST, 'node #115 digest mismatch')
    sec = sections(data)
    fde = decode_fde(data, sec['.eh_frame'])
    body = read_va(data, sec['.text'], START, END - START)
    instructions = decode_body(body)
    padding = read_va(data, sec['.text'], END, NEXT - END)
    require(padding == b'\xcc' * 15, 'padding changed')
    callers = scan_calls(data, sec['.text'])
    return {'target_sha256': DIGEST, 'coordinate_system': 'ELF virtual address',
            'text': {'start': '0x1419300', 'end': '0x63f0a00'},
            'function': {'start': hex(START), 'end': hex(END), 'size': len(body),
                         'file_offset': hex(sec['.text']['offset'] + START - sec['.text']['address']),
                         'body_sha256': hashlib.sha256(body).hexdigest(),
                         'fde': fde, 'padding_end': hex(NEXT), 'padding_hex': padding.hex(),
                         'instructions': instructions, 'callees': []},
            'direct_rel32_hits': callers,
            'counts': {'body_bytes': len(body), 'instructions': len(instructions),
                       'padding_bytes': len(padding), 'callees': 0, 'direct_rel32_hits': len(callers)}}


def model(left, right):
    """Pure mathematical rule, for disjoint valid native memory operands."""
    _exact_int(left, "left", 1 << 512, -(1 << 512))
    _exact_int(right, "right", 1 << 512, -(1 << 512))
    _exact_tables()
    if any(type(v) is not int for v in (left, right)):
        raise ValueError('inputs must be 256-bit unsigned values')
    # Operands are four qword limbs: read at 256-bit width.
    left &= (1 << 256) - 1
    right &= (1 << 256) - 1
    total = left + right
    return total % (1 << 256), total >> 256


def manifest(out):
    _exact_path(out, "out")
    _exact_tables()
    lines = []
    for name in FILES:
        path = out / name if not name.startswith('../../../') else ROOT / name[9:]
        lines.append(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + name + '\n')
    return ''.join(lines)


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--binary', type=Path, default=TARGET)
    args = parser.parse_args()
    with args.binary.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        result = extract(data)
    args.out.mkdir(parents=True, exist_ok=True)
    # The prose and verifier are fixed packet inputs, not synthesized claims.
    if args.out.resolve() != PACKET.resolve():
        for name in ('README.md', 'verify.py'):
            (args.out / name).write_bytes((PACKET / name).read_bytes())
    (args.out / 'records.json').write_text(json.dumps(result, indent=2) + '\n')
    (args.out / 'MANIFEST.sha256').write_text(manifest(args.out))
    print('authenticated extraction: ' + hex(START))


if __name__ == '__main__':
    main()
