#!/usr/bin/env python3
"""Produce an offline byte-bound certificate for the #115 20-byte record comparator."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5429440, 0x5429493
TEXT_START, TEXT_END = 0x1419300, 0x63f0a00
FDE, CIE = 0xf7d1a8, 0xca6ed8
CALLERS = (0x4e09521, 0x4e09549)

# Complete instruction grammar for this single window. Exact encodings are
# deliberately required; branches are additionally decoded and bounded below.
INSTRUCTIONS = [
 ('4885d2', 'test rdx,rdx'), ('744b', 'je empty'),
 ('48ffca', 'dec rdx'), ('0f1f840000000000', 'nop'),
 ('f30f6f07', 'movdqu xmm0,[rdi]'), ('f30f6f0e', 'movdqu xmm1,[rsi]'),
 ('660f74c8', 'pcmpeqb xmm1,xmm0'), ('660f6e4710', 'movd xmm0,[rdi+16]'),
 ('660f6e5610', 'movd xmm2,[rsi+16]'), ('660f74d0', 'pcmpeqb xmm2,xmm0'),
 ('660fdbd1', 'pand xmm2,xmm1'), ('660fd7c2', 'pmovmskb eax,xmm2'),
 ('4883c2ff', 'add rdx,-1'), ('0f92c1', 'setb cl'),
 ('3dffff0000', 'cmp eax,65535'), ('0f94c0', 'sete al'),
 ('750c', 'jne return'), ('4883c614', 'add rsi,20'),
 ('4883c714', 'add rdi,20'), ('84c9', 'test cl,cl'),
 ('75c1', 'jne loop'), ('c3', 'ret'), ('b001', 'mov al,1'), ('c3', 'ret')]
BRANCHES = {0x5429443: 0x5429490, 0x5429481: 0x542948f, 0x542948d: 0x5429450}

CALLER_INSTRUCTIONS = [
 ('488b5718', 'mov rdx,[rdi+24]'), ('483b5618', 'cmp rdx,[rsi+24]'),
 ('0f8519040000', 'jne mismatch'), ('4889f3', 'mov rbx,rsi'),
 ('488b7610', 'mov rsi,[rsi+16]'), ('4989fe', 'mov r14,rdi'),
 ('488b7f10', 'mov rdi,[rdi+16]'), ('e81aff6100', 'call comparator'),
 ('84c0', 'test al,al'), ('0f84fe030000', 'je mismatch'),
 ('498b5630', 'mov rdx,[r14+48]'), ('483b5330', 'cmp rdx,[rbx+48]'),
 ('0f85f0030000', 'jne mismatch'), ('488b7328', 'mov rsi,[rbx+40]'),
 ('498b7e28', 'mov rdi,[r14+40]'), ('5b', 'pop rbx'), ('415e', 'pop r14'),
 ('415f', 'pop r15'), ('e9f2fe6100', 'jmp comparator')]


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
    _exact_dict(BRANCHES, "branches")
    _exact_pinned(BRANCHES, "branches")
    _exact_tuple(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_list(CALLER_INSTRUCTIONS, "caller instructions")
    _exact_pinned(CALLER_INSTRUCTIONS, "caller instructions")
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_list(INSTRUCTIONS, "instructions")
    _exact_pinned(INSTRUCTIONS, "instructions")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

def decode_caller_context(data):
    _exact_image_data(data)
    rows, pos, start = [], 0, 0x4e09505
    for encoded, instruction in CALLER_INSTRUCTIONS:
        expected = bytes.fromhex(encoded)
        actual = bytes(data[pos:pos + len(expected)])
        demand(actual == expected, 'caller context instruction changed at %#x' % (start + pos))
        row = {'va': hex(start + pos), 'bytes': actual.hex(), 'instruction': instruction}
        if actual[0] in (0xe8, 0xe9):
            row['target'] = hex(start + pos + len(actual) + struct.unpack_from('<i', actual, 1)[0])
            demand(int(row['target'], 16) == START, 'caller target changed')
        elif actual[:2] in (b'\x0f\x84', b'\x0f\x85'):
            row['target'] = hex(start + pos + len(actual) + struct.unpack_from('<i', actual, 2)[0])
            demand(int(row['target'], 16) == 0x4e0992c, 'caller branch target changed')
        rows.append(row)
        pos += len(expected)
    demand(pos == len(data), 'caller context coverage changed')
    return rows


def demand(value, message):
    _exact_condition(value, message)
    if not value:
        raise ValueError(message)


def decode_body(body):
    _exact_image_data(body, "body")
    rows = []
    pos = 0
    for encoded, text in INSTRUCTIONS:
        expected = bytes.fromhex(encoded)
        actual = bytes(body[pos:pos + len(expected)])
        demand(actual == expected, 'instruction encoding changed at %#x' % (START + pos))
        va = START + pos
        row = {'va': hex(va), 'bytes': actual.hex(), 'instruction': text}
        if va in BRANCHES:
            displacement = struct.unpack('b', actual[1:2])[0]
            dest = va + len(actual) + displacement
            demand(dest == BRANCHES[va] and START <= dest < END, 'branch target changed')
            row['target'] = hex(dest)
        rows.append(row)
        pos += len(expected)
    demand(pos == END - START == len(body), 'instruction coverage changed')
    return rows


def caller_target(data, file_offset, va):
    _exact_image_data(data)
    _exact_int(file_offset, "file_offset", 1 << 128, -(1 << 128))
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    code = data[file_offset:file_offset + 5]
    demand(len(code) == 5 and code[0] in (0xe8, 0xe9), 'caller opcode changed')
    target = va + 5 + struct.unpack_from('<i', code, 1)[0]
    demand(target == START, 'caller target changed')
    return {'va': hex(va), 'opcode': 'call' if code[0] == 0xe8 else 'jmp',
            'bytes': bytes(code).hex(), 'target': hex(target)}


def extract(data, authenticate=True):
    _exact_image_data(data)
    _exact_bool(authenticate, "authenticate")
    _exact_tables()
    if authenticate:
        demand(hashlib.sha256(data).hexdigest() == SHA, 'node #115 digest mismatch')
    secs = sections(data)
    text = [s for s in secs if s['name'] == '.text']
    demand(len(text) == 1 and text[0]['address'] == TEXT_START and
           text[0]['size'] == TEXT_END - TEXT_START, '.text mapping changed')
    section = text[0]
    def off(va):
        return section['offset'] + va - TEXT_START
    cies, fdes = eh_frame_records(data, secs)
    matching = [f for f in fdes if f['start'] == START]
    demand(matching == [{'fde': FDE, 'cie': CIE, 'start': START, 'end': END, 'lsda': None}], 'FDE changed')
    caller_fdes = [f for f in fdes if f['start'] == 0x4e08ed0]
    demand(caller_fdes == [{'fde': 0xf25dac, 'cie': CIE, 'start': 0x4e08ed0,
                            'end': 0x4e09953, 'lsda': None}], 'caller FDE changed')
    frame = next(s for s in secs if s['name'] == '.eh_frame')
    demand(frame['address'] == frame['offset'], '.eh_frame mapping changed')
    cie = cies[CIE]
    demand(cie == {'va': CIE, 'augmentation': 'zR', 'code_align': 1, 'data_align': -8,
                   'fde_encoding': 0x1b, 'lsda_encoding': None, 'personality_slot': None}, 'CIE changed')
    body = bytes(data[off(START):off(END)])
    ins = decode_body(body)
    padding = bytes(data[off(END):off(0x54294a0)])
    demand(padding == b'\xcc' * 13, 'padding changed')
    # Raw byte-pattern census: may include candidates starting inside instructions.
    context = bytes(data[off(0x4e09505):off(0x4e0954e)])
    context_rows = decode_caller_context(context)
    calls = []
    for match in re.compile(b'[\xe8\xe9]').finditer(data, off(TEXT_START), off(TEXT_END)):
        pos = match.start()
        if pos + 5 > off(TEXT_END):
            continue
        va = TEXT_START + pos - section['offset']
        target = va + 5 + struct.unpack_from('<i', data, pos + 1)[0]
        if target == START:
            calls.append(caller_target(data, pos, va))
    demand(tuple(int(x['va'], 16) for x in calls) == CALLERS, 'caller census changed')
    return {
        'target_sha256': SHA, 'coordinate': 'ELF virtual address',
        'window': {'start': hex(START), 'end': hex(END), 'size': len(body),
                   'file_offset': hex(off(START)), 'sha256': hashlib.sha256(body).hexdigest(),
                   'fde': hex(FDE), 'fde_file_offset': hex(FDE), 'cie': hex(CIE),
                   'cie_file_offset': hex(CIE), 'cie_bytes': bytes(data[CIE:CIE + 20]).hex(),
                   'cie_augmentation': cie['augmentation'],
                   'fde_encoding': hex(cie['fde_encoding']), 'lsda': None,
                   'fde_bytes': bytes(data[FDE:FDE + 20]).hex(),
                   'padding_start': hex(END), 'padding_end': hex(0x54294a0),
                   'padding_bytes': padding.hex()},
        'instructions': ins, 'callees': [], 'direct_rel32_candidates': calls,
        'caller_context': {'start': '0x4e09505', 'end': '0x4e0954e', 'bytes': context.hex(),
                           'fde': '0xf25dac', 'fde_start': '0x4e08ed0', 'fde_end': '0x4e09953',
                           'instructions': context_rows},
        'census_scope': {'start': hex(TEXT_START), 'end': hex(TEXT_END),
                         'method': 'all byte offsets with e8/e9 followed by signed rel32'},
        'rule': 'AL is one iff both valid sequences of count 20-byte records are bytewise equal',
    }


def model(left, right, count):
    """The bounded value relation; no native pointer or ABI emulation."""
    _exact_image_data(left, "left")
    _exact_image_data(right, "right")
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    if count < 0 or len(left) < 20 * count or len(right) < 20 * count:
        raise ValueError('invalid record buffers')
    return all(left[20*i:20*i+20] == right[20*i:20*i+20] for i in range(count))


def readme(r):
    _exact_dict(r, "record")
    w = r['window']
    return f'''# RE-001: node #115 20-byte record equality

- Component: RE-001 function map; potential serialization/consensus use unproven.
- Target: node #115 SHA-256 `{SHA}`; base revision `8fd8db680ec4bfef40996e5616bce3d5156d0b86`. No external source is used.
- Bounded question: what predicate does the function at `{w['start']}` compute for its two input pointers and record count?
- Answer: given two readable, valid sequences of `count` consecutive 20-byte records, it returns AL=1 exactly when all corresponding bytes are equal, and AL=0 at the first unequal record. Count zero returns AL=1 without dereferencing either pointer. The function has no calls and writes no input memory. The original type and application meaning are unknown.

## Evidence and interpretation

ELF virtual-address window `{w['start']}..{w['end']}` is {w['size']} bytes at file offset `{w['file_offset']}`, body SHA-256 `{w['sha256']}`. Its actual FDE at `{w['fde']}` references CIE `{w['cie']}` (`zR`, PC-relative signed 4-byte encoding), with no LSDA. The {len(bytes.fromhex(w['padding_bytes']))} bytes from `{w['padding_start']}` to `{w['padding_end']}` are `cc` padding; they are outside the FDE. FDE and terminating control flow support this local extent; FDE alone does not prove a source-level boundary. The full {len(r['instructions'])}-instruction byte walk, branch destinations and original FDE bytes are in `records.json`.

RDI and RSI address the records; RDX is the count. The zero test branches to `mov al,1; ret`. For each nonempty record, two unaligned 16-byte loads and `pcmpeqb` compare offsets 0..15. The two `movd` instructions load offsets 16..19 and zero their upper 12 SIMD bytes; a second `pcmpeqb` therefore produces equal upper lanes and compares the final four in its low lanes. AND combines those lanes with the first comparison, and `pmovmskb` equals `0xffff` iff all 20 bytes match. The register decrement and carry track remaining records; a mismatch returns immediately, while matching records advance both pointers by 20. The final matched record returns one. This is a static all-input argument, not a captured execution or an assertion about the rest of RAX.

There are {len(r['callees'])} callees in the complete instruction walk. The full `.text` scan for `e8`/`e9` plus signed rel32 finds {len(r['direct_rel32_candidates'])} candidate sites: `0x4e09521` (call) and `0x4e09549` (tail jump). They are actual instruction starts in their enclosing FDE `0x4e08ed0..0x4e09953`; the nearby preceding comparisons check the two input lengths before each site. The raw scan checks every byte offset and can contain false positives; indirect references and code outside `.text` are excluded, so it is not a whole-program caller census. This observation does not identify the records' type or owner.

## Novelty and reproduction

The following commands returned no matches before selection (hex is case-insensitive):

```sh
rg -i '5429440|88249408' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
```

From the repository root, Python 3.10+ and standard library; no disassembler is used by these commands:

```sh
python3 tools/node115_record20_equality.py --out research/work-items/RE-001-node115-record20-equality/
python3 -m unittest tests.test_node115_record20_equality -v
python3 research/work-items/RE-001-node115-record20-equality/verify.py
make verify
make catalogue-check
```

Generation authenticates the full artifact and verifies the FDE, exact instruction encodings, branch targets, padding and all raw direct-relative candidates. The independent Python value model and tests cover zero, single/multiple records, every byte position and corruption below the identity gate. Discovery used GNU objdump 2.44, but retained generation and verification use strict Python decoding. No binary was executed, no native source was copied, and no source build, normalized comparison or implementation equivalence is claimed. Original compiler flags, relocations, indirect references, caller reachability, object layouts and fault behavior are unresolved. Valid readable buffers and non-wrapping pointer arithmetic are prerequisites; invalid pointers and concurrency are outside this claim. No full-scope progress gate is requested.

Next: identify the enclosing caller's record types and their provenance using independent data and caller evidence.
'''


def generate(out, target=TARGET):
    _exact_path_or_text(out, "out")
    _exact_path_or_text(target, "target")
    _exact_tables()
    with target.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        records = extract(data)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'records.json').write_text(json.dumps(records, indent=2) + '\n')
    (out / 'README.md').write_text(readme(records))
    return records


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    generate(args.out)
