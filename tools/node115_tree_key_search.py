#!/usr/bin/env python3
"""Reproduce the #115 0x243ca40 static search certificate; never executes it."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x243ca40, 0x243cabb
TEXT_START, TEXT_END, TEXT_FILE = 0x1419300, 0x63f0a00, 0x1418300
FDE, CIE = 0xd0f804, 0xca6ed8
BODY_HASH = '46b83804c37ee1e4667c35161e74896eb3d3f11f3b46bed08b5ad3a21b6e3bc0'
# Each row is one complete instruction, with exact encoding and decoded effect.
# Branch displacements are also decoded and checked against instruction starts.
INSTRUCTIONS = [
 ('488b0f','mov rcx,[rdi]'), ('4885c9','test rcx,rcx'), ('7470','je 0x243cab8'),
 ('488b5708','mov rdx,[rdi+8]'), ('488b36','mov rsi,[rsi]'), ('31c0','xor eax,eax'),
 ('440fb74162','movzx r8d,word [rcx+0x62]'), ('4589c1','mov r9d,r8d'),
 ('41c1e103','shl r9d,3'), ('48c7c7ffffffff','mov rdi,-1'),
 ('6666662e0f1f840000000000','nop'), ('4d85c9','test r9,r9'),
 ('742b','je 0x243caa0'), ('483b74f910','cmp rsi,[rcx+rdi*8+0x10]'),
 ('410f97c2','seta r10b'), ('4180da00','sbb r10b,0'), ('48ffc7','inc rdi'),
 ('4983c1f8','add r9,-8'), ('4180fa01','cmp r10b,1'), ('74e1','je 0x243ca70'),
 ('450fb6c2','movzx r8d,r10b'), ('4585c0','test r8d,r8d'), ('7418','je 0x243cab0'),
 ('eb09','jmp 0x243caa3'), ('660f1f440000','nop'), ('4c89c7','mov rdi,r8'),
 ('4883ea01','sub rdx,1'), ('7211','jb 0x243caba'),
 ('488b4cf968','mov rcx,[rcx+rdi*8+0x68]'), ('eba1','jmp 0x243ca51'),
 ('4883c164','add rcx,0x64'), ('4889c8','mov rax,rcx'), ('c3','ret'),
 ('31c0','xor eax,eax'), ('c3','ret'),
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
    _exact_str(BODY_HASH, "body hash")
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_str(DIGEST, "digest")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_list(INSTRUCTIONS, "instructions")
    _exact_pinned(INSTRUCTIONS, "instructions")
    _exact_path(ROOT, "root")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_FILE, "text file", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

def decode(body):
    _exact_data_mutable(body)
    _exact_tables()
    if len(body) != END - START:
        raise ValueError('window extent')
    result, pos, branches = [], 0, []
    for code, effect in INSTRUCTIONS:
        raw = bytes.fromhex(code)
        if body[pos:pos + len(raw)] != raw:
            raise ValueError('instruction mismatch at ' + hex(START + pos))
        item = {'address': hex(START + pos), 'bytes': code, 'instruction': effect}
        if raw[0] in (0x74, 0x72, 0xeb):
            dest = START + pos + 2 + struct.unpack('b', raw[1:2])[0]
            if dest != int(effect.split()[-1], 16):
                raise ValueError('branch target mismatch')
            item['target'] = hex(dest)
            branches.append(dest)
        result.append(item)
        pos += len(raw)
    if pos != len(body) or any(hex(x) not in {i['address'] for i in result} for x in branches):
        raise ValueError('instruction coverage or branch boundary')
    if hashlib.sha256(body).hexdigest() != BODY_HASH:
        raise ValueError('body hash')
    return result


def check_frame(frame, cie):
    _exact_data_mutable(frame)
    _exact_data_mutable(cie)
    _exact_tables()
    # zR CIE, signed PC-relative 4-byte FDE start, unsigned 4-byte range, empty augmentation.
    if cie != bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'):
        raise ValueError('unexpected CIE')
    if len(frame) != 20:
        raise ValueError('unexpected FDE length')
    length, cie_delta, start_delta, size = struct.unpack_from('<IIiI', frame)
    if length != 16 or FDE + 4 - cie_delta != CIE or FDE + 8 + start_delta != START or size != END - START or frame[16:] != b'\0\0\0\0':
        raise ValueError('FDE binding mismatch')


def rel32_target(site, raw):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_data_mutable(raw)
    _exact_tables()
    if len(raw) != 5 or raw[0] not in (0xe8, 0xe9):
        raise ValueError('invalid rel32 instruction')
    return site + 5 + struct.unpack_from('<i', raw, 1)[0]


def direct_hits(data):
    _exact_image_data(data)
    _exact_tables()
    # Bytewise scan, including potentially unaligned opcode-looking bytes. It is
    # an over-approximation, not a whole-program instruction-boundary census.
    end = TEXT_FILE + TEXT_END - TEXT_START
    pos, hits = TEXT_FILE, []
    while pos < end - 4:
        call = data.find(b'\xe8', pos, end - 4)
        jump = data.find(b'\xe9', pos, end - 4)
        choices = [x for x in (call, jump) if x >= 0]
        if not choices:
            break
        off = min(choices)
        site = TEXT_START + off - TEXT_FILE
        if rel32_target(site, data[off:off + 5]) == START:
            hits.append({'site': hex(site), 'opcode': hex(data[off]), 'bytes': data[off:off + 5].hex()})
        pos = off + 1
    return hits


def check_callers(hits):
    _exact_list(hits, "hits")
    _exact_value(hits, "hits")
    _exact_tables()
    if hits != [
        {'site': '0x28d37b2', 'opcode': '0xe8', 'bytes': 'e88992b6ff'},
        {'site': '0x2c49c8d', 'opcode': '0xe8', 'bytes': 'e8ae2d7fff'},
    ]:
        raise ValueError('caller census changed')


def authenticate(data):
    _exact_image_data(data)
    _exact_tables()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError('target digest/size mismatch')


def build(data):
    _exact_image_data(data)
    _exact_tables()
    authenticate(data)
    body = data[START - 0x1000:END - 0x1000]
    walk = decode(body)
    check_frame(data[FDE:FDE + 20], data[CIE:CIE + 24])
    padding = data[END - 0x1000:0x243cac0 - 0x1000]
    if padding != b'\xcc' * 5:
        raise ValueError('unexpected padding')
    callers = direct_hits(data)
    check_callers(callers)
    caller_frames = []
    for off, start, size in ((0x11568b8, 0x28cd7a0, 45860), (0x118c3e4, 0x2c47660, 23689)):
        header = data[off:off + 16]
        length, cie_delta, delta, extent = struct.unpack('<IIiI', header)
        if length < 12 or off + 8 + delta != start or extent != size:
            raise ValueError('caller FDE mismatch')
        caller_frames.append({'fde_file_offset': hex(off), 'cie_file_offset': hex(off + 4 - cie_delta),
                              'start': hex(start), 'end': hex(start + extent), 'header_bytes': header.hex()})
    # Source-location association belongs to the caller FDE, not the leaf.
    lea = data[0x28ce692 - 0x1000:0x28ce692 - 0x1000 + 7]
    if lea[:3] != bytes.fromhex('488d35') or 0x28ce699 + struct.unpack_from('<i', lea, 3)[0] != 0x6432fa0:
        raise ValueError('source-location LEA mismatch')
    if data[0x53070:0x53088] != bytes.fromhex('a02f43060000000008000000000000004bdf430000000000'):
        raise ValueError('source-location relocation mismatch')
    if data[0x6430fa0:0x6430fb8] != bytes.fromhex('000000000000000017000000000000000600000001000000') or data[0x43df4b:0x43df4b+23] != b'l1/src/qtys/impl_ntl.rs':
        raise ValueError('source-location data mismatch')
    return {
        'caller_source_association': {'caller_fde_start': '0x28cd7a0', 'caller_fde_end': '0x28d8ac4', 'lea_site': '0x28ce692', 'lea_bytes': lea.hex(), 'location': '0x6432fa0', 'relocation_file_offset': '0x53070', 'relocation_bytes': data[0x53070:0x53088].hex(), 'path': 'l1/src/qtys/impl_ntl.rs', 'line': 6, 'column': 1},
        'target': {'release': 115, 'sha256': DIGEST, 'size': len(data)},
        'window': {'start': hex(START), 'end': hex(END), 'size': len(body),
                   'file_offset': hex(START - 0x1000), 'sha256': BODY_HASH,
                   'padding': {'start': hex(END), 'end': '0x243cac0', 'bytes': padding.hex()}},
        'unwind': {'fde_file_offset': hex(FDE), 'fde_bytes': data[FDE:FDE+20].hex(),
                   'cie_file_offset': hex(CIE), 'cie_bytes': data[CIE:CIE+24].hex(),
                   'cie_augmentation': 'zR', 'fde_encoding': 'pcrel sdata4', 'lsda': None},
        'instructions': walk,
        'callees': [],
        'direct_rel32_scan': {'text_start': hex(TEXT_START), 'text_end': hex(TEXT_END),
                              'method': 'all byte offsets, e8/e9 rel32; candidates, not guaranteed boundaries',
                              'hits': callers, 'caller_fdes': caller_frames},
    }


def search(root, depth, query, nodes):
    """Model valid memory: nodes map addresses to (keys, children). Returns value address or zero."""
    _exact_int(root, "root", 1 << 128, -(1 << 128))
    _exact_int(depth, "depth", 1 << 128, -(1 << 128))
    _exact_int(query, "query", 1 << 128, -(1 << 128))
    _exact_dict(nodes, "nodes")
    _exact_value(nodes, "nodes")
    _exact_tables()
    if root == 0:
        return 0
    while True:
        keys, children = nodes[root]
        index = 0
        while index < len(keys) and query > keys[index]:
            index += 1
        if index < len(keys) and query == keys[index]:
            return root + 0x64
        if depth == 0:
            return 0
        depth -= 1
        root = children[index]


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--binary', type=Path, default=TARGET)
    args = parser.parse_args()
    with args.binary.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = build(data)
    # README and verifier are independently reviewed, fixed packet inputs.
    for name in ('README.md', 'verify.py'):
        if not (args.out / name).is_file():
            raise ValueError('missing packet input ' + name)
    encoded = (json.dumps(record, indent=2) + '\n').encode()
    (args.out / 'records.json').write_bytes(encoded)
    names = ('README.md', 'records.json', 'verify.py')
    manifest = ''.join(hashlib.sha256((args.out / n).read_bytes()).hexdigest() + '  ' + n + '\n' for n in names)
    (args.out / 'MANIFEST.sha256').write_text(manifest, encoding='utf-8')

if __name__ == '__main__':
    main()
