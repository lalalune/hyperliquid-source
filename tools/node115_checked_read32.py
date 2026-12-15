#!/usr/bin/env python3
"""Recover a bounded #115 read-32 leaf using strict instruction encodings."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5821430, 0x58214a3
TEXT_START, TEXT_END = 0x1419300, 0x63f0a00
FDE, CIE = 0xf9c4a4, 0xca6ed8
EXPECTED_CALLERS = [0x4e04ea7, 0x4e182ed, 0x5434b3d, 0x5968dd8, 0x5ad0abc]
# Each item is the exact instruction encoding and its architectural operation.
# Conditional branch operands are decoded independently from their signed displacement.
OPS = [
 ('4889f8','mov rax,rdi'), ('833e01','cmp dword [rsi],1'), ('7524','jne 0x582145c'),
 ('488b4e20','mov rcx,[rsi+0x20]'), ('4883f9df','cmp rcx,-33 (unsigned)'),
 ('7711','ja 0x5821453'), ('488b5608','mov rdx,[rsi+8]'),
 ('4883c120','add rcx,32'), ('48894e20','mov [rsi+0x20],rcx'),
 ('4839d1','cmp rcx,rdx'), ('7609','jbe 0x582145c'),
 ('c6400802','mov byte [rax+8],2'), ('b101','mov cl,1'),
 ('8808','mov byte [rax],cl'), ('c3','ret'),
 ('488b4e18','mov rcx,[rsi+0x18]'), ('4883f91f','cmp rcx,31'),
 ('7715','ja 0x582147b'), ('ba20000000','mov edx,32'),
 ('4829ca','sub rdx,rcx'), ('c6400800','mov byte [rax+8],0'),
 ('48895010','mov [rax+0x10],rdx'), ('b101','mov cl,1'),
 ('8808','mov byte [rax],cl'), ('c3','ret'),
 ('488b5610','mov rdx,[rsi+0x10]'), ('488d7a20','lea rdi,[rdx+32]'),
 ('4883c1e0','add rcx,-32'), ('48897e10','mov [rsi+0x10],rdi'),
 ('48894e18','mov [rsi+0x18],rcx'), ('0f1002','movups xmm0,[rdx]'),
 ('0f104a10','movups xmm1,[rdx+0x10]'), ('0f114811','movups [rax+0x11],xmm1'),
 ('0f114001','movups [rax+1],xmm0'), ('31c9','xor ecx,ecx'),
 ('8808','mov byte [rax],cl'), ('c3','ret'),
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
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_list(EXPECTED_CALLERS, "expected callers")
    _exact_pinned(EXPECTED_CALLERS, "expected callers")
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_list(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))
    _exact_str(VERIFY, "verify")

def decode(body):
    """Reject any unrecognized byte, operand, immediate, branch or extent."""
    _exact_image_data(body, "body")
    _exact_tables()
    rows, pc = [], START
    for encoded, operation in OPS:
        expected = bytes.fromhex(encoded)
        offset = pc - START
        actual = body[offset:offset + len(expected)]
        if actual != expected:
            raise ValueError('Instruction or operand changed at %#x' % pc)
        row = {'address': pc, 'bytes': encoded, 'operation': operation}
        if expected[0] in (0x75, 0x77, 0x76):
            target = pc + 2 + struct.unpack('b', actual[1:2])[0]
            if operation.split()[-1] != hex(target):
                raise ValueError('Branch target changed')
            row['target'] = target
        rows.append(row)
        pc += len(expected)
    if pc != END or len(body) != END - START:
        raise ValueError('Instruction extent changed')
    boundaries = {r['address'] for r in rows}
    if any(r['target'] not in boundaries for r in rows if 'target' in r):
        raise ValueError('Branch to non-instruction boundary')
    return rows


def check_fde(fdes):
    _exact_list(fdes, "fdes")
    for row in fdes:
        _exact_fde(row)
    _exact_tables()
    matches = [f for f in fdes if f['start'] == START]
    expected = {'fde': FDE, 'cie': CIE, 'start': START, 'end': END, 'lsda': None}
    if matches != [expected]:
        raise ValueError('FDE identity or extent changed')
    if [f for f in fdes if f['start'] < END and f['end'] > START] != [expected]:
        raise ValueError('Overlapping FDE extent')
    ordered = sorted(fdes, key=lambda f: f['start'])
    i = next(i for i, f in enumerate(ordered) if f == expected)
    if ordered[i-1]['end'] != START - 11 or ordered[i+1]['start'] != END + 13:
        raise ValueError('Neighboring FDE bounds changed')
    return expected


def direct_target(site, encoding):
    _exact_int(site, "site")
    _exact_image_data(encoding, "encoding")
    _exact_tables()
    if len(encoding) != 5 or encoding[0] not in (0xe8, 0xe9):
        raise ValueError('Not a direct rel32 call or jump')
    return site + 5 + struct.unpack('<i', encoding[1:])[0]


def validate_caller(site, encoding):
    _exact_int(site, "site")
    _exact_image_data(encoding, "encoding")
    _exact_tables()
    if site not in EXPECTED_CALLERS or encoding[0] != 0xe8 or direct_target(site, encoding) != START:
        raise ValueError('Unexpected direct call target or site')


def scan_callers(data, text_offset):
    _exact_image_data(data)
    _exact_int(text_offset, "text offset")
    _exact_tables()
    out = []
    limit = text_offset + TEXT_END - TEXT_START
    for opcode in (b'\xe8', b'\xe9'):
        pos = text_offset
        while True:
            pos = data.find(opcode, pos, limit - 4)
            if pos < 0:
                break
            site = TEXT_START + pos - text_offset
            enc = data[pos:pos+5]
            if direct_target(site, enc) == START:
                out.append({'site': site, 'kind': 'call' if opcode == b'\xe8' else 'jump', 'bytes': enc.hex()})
            pos += 1
    out.sort(key=lambda x: x['site'])
    if [r['site'] for r in out] != EXPECTED_CALLERS or any(r['kind'] != 'call' for r in out):
        raise ValueError('Direct-branch census changed')
    for row in out:
        validate_caller(row['site'], bytes.fromhex(row['bytes']))
    return out


def model(mode, count, limit, remaining, payload):
    """Model observable writes, assuming nonoverlapping, valid native memory."""
    _exact_int(mode, "mode", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    if limit is not None:
        _exact_int(limit, "limit", 1 << 128, -(1 << 128))
    _exact_int(remaining, "remaining", 1 << 128, -(1 << 128))
    _exact_image_data(payload, "payload")
    _exact_tables()
    max64 = (1 << 64) - 1
    if any(isinstance(v, bool) or not isinstance(v, int)
           for v in (mode, count, remaining)):
        raise ValueError('integer input required')
    # mode is a dword; count/limit/remaining are qwords. Limit is
    # validated/masked only where the mode-1 arm reads it, after
    # the count-overflow early return.
    mode &= (1 << 32) - 1
    count &= max64
    remaining &= max64
    next_count = count
    if mode == 1:
        if count > max64 - 32:
            return {'tag': 1, 'error': 2, 'count': count, 'remaining': remaining}
        next_count = count + 32
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError('integer input required')
        if next_count > limit & max64:
            return {'tag': 1, 'error': 2, 'count': next_count, 'remaining': remaining}
    if remaining < 32:
        return {'tag': 1, 'error': 0, 'missing': 32 - remaining, 'count': next_count, 'remaining': remaining}
    if len(payload) < 32:
        raise ValueError('readable payload must contain 32 bytes')
    return {'tag': 0, 'value': payload[:32], 'count': next_count, 'remaining': remaining - 32, 'advance': 32}


def extract(data):
    _exact_image_data(data)
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Node #115 digest mismatch')
    secs = sections(data)
    text = [s for s in secs if s['name'] == '.text']
    if len(text) != 1 or text[0]['address'] != TEXT_START or text[0]['size'] != TEXT_END-TEXT_START or not text[0]['flags'] & 4:
        raise ValueError('Unexpected text section')
    off = text[0]['offset'] + START - TEXT_START
    body = data[off:off+END-START]
    insns = decode(body)
    cies, fdes = eh_frame_records(data, secs)
    fde = check_fde(fdes)
    if cies[CIE]['augmentation'] != 'zR' or cies[CIE]['fde_encoding'] != 0x1b:
        raise ValueError('Unexpected CIE')
    if data[off-11:off] != b'\xcc'*11 or data[off+len(body):off+len(body)+13] != b'\xcc'*13:
        raise ValueError('Padding changed')
    callers = scan_callers(data, text[0]['offset'])
    return {'target_sha256': SHA, 'target_size': len(data), 'coordinate': 'ELF virtual address',
            'window': {'start': START, 'end': END, 'size': len(body), 'file_offset': off,
                       'sha256': hashlib.sha256(body).hexdigest(), 'fde': fde,
                       'cie': cies[CIE], 'padding_before_int3': 11, 'padding_after_int3': 13},
            'instructions': insns, 'callees': [], 'raw_direct_branches_to_entry': callers,
            'text_scan': {'start': TEXT_START, 'end': TEXT_END, 'method': 'every byte e8/e9 with signed rel32'},
            'rule': {'read_bytes': 32, 'mode_test_bits': 32, 'limit_counter_bits': 64,
                     'success_tag': 0, 'error_tag': 1, 'limit_error': 2, 'short_error': 0}}


def render_readme(r):
    _exact_dict(r, "record")
    _exact_value(r, "record")
    _exact_tables()
    w = r['window']; n = len(r['instructions']); callers = r['raw_direct_branches_to_entry']
    walk = '\n'.join(f"- `0x{x['address']:x}` `{x['bytes']}`: `{x['operation']}`" for x in r['instructions'])
    sites = ', '.join('`0x%x`' % x['site'] for x in callers)
    return f'''# RE-001: node #115 checked 32-byte read

- Component: RE-001 function map; serialization is a possible use, not established ownership.
- Target: Linux x86-64 node #115, SHA-256 `{SHA}`; {r['target_size']} bytes.
- Source/base revision: `8fd8db680ec4bfef40996e5616bce3d5156d0b86`; no source implementation is claimed.
- Bounded question: what state and output does the function at `0x{START:x}` produce when asked to read its fixed-width value?
- Scope: valid, nonoverlapping state, output, and readable input memory; arithmetic and memory writes of this one leaf only.

The function reads 32 bytes or writes an error. If the low 32-bit mode is 1, it checks whether adding 32 to the u64 counter at state +0x20 would overflow; overflow returns tag 1/error 2 without updating the counter. Otherwise it stores the incremented counter and returns tag 1/error 2 if it exceeds the u64 limit at +8. Next, for any mode, fewer than 32 bytes at the u64 length at +0x18 returns tag 1/error 0 and the missing count at output +0x10. This short-input return retains any counter increment already made. With at least 32 bytes, it advances the pointer at state +0x10 by 32, reduces the length by 32, copies the original 32 bytes to output +1, and writes tag 0. The return register is the original output pointer. Output bytes not explicitly written are unspecified by this function.

## Evidence and instruction walk

All addresses are original ELF virtual addresses; `.text` file offset differs by 0x1000. The complete window is `0x{START:x}..0x{END:x}`, {w['size']} bytes, file offset `0x{w['file_offset']:x}`, SHA-256 `{w['sha256']}`. The FDE at `0x{FDE:x}` points to CIE `0x{CIE:x}` (zR, pcrel sdata4), has no LSDA, and covers exactly the window. The nearest FDEs end {w['padding_before_int3']} bytes before and begin {w['padding_after_int3']} bytes after; both intervening regions consist solely of INT3. Every path in the instruction walk below returns within the FDE. There are {len(r['callees'])} callees and no indirect transfers. The {n} instructions and all branch operands are decoded by exact encoding; the signed branch targets must land on listed instruction boundaries.

{walk}

The complete `.text` bytewise scan for E8/E9 signed rel32 encodings targeting the entry yields {len(callers)} matches: {sites}. All are E8 call encodings; focused disassembly shows these are call instructions in their surrounding functions. A bytewise scan can include false positives embedded in other instructions; it does not find indirect calls, other entry points, or prove a complete call graph. No external call or tail jump is in the bound body.

## Reproduction and novelty

Python 3.10+ standard library; ELF and unwind parsers in the repository; no captured executable is run. From repository root:

```sh
python3 tools/node115_checked_read32.py --out research/work-items/RE-001-node115-checked-read32/
python3 -m unittest tests.test_node115_checked_read32 -v
python3 research/work-items/RE-001-node115-checked-read32/verify.py
```

Before analysis, `rg -in '5821430|92410928' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt` returned no matches. There are no callee addresses requiring a separate novelty check. After adding this packet the same search naturally finds this work. No normalizations or byte masks are used.

## Limits and next step

This is an instruction-derived static theorem, not execution, a Rust reconstruction, an original source name, field identity, a protocol definition, or a full decoder. The proof assumes native pointers are valid and nonoverlapping; faults, wrapping pointer arithmetic, unwind behavior and aliasing are outside the model. The actual caller roles, initialization invariants, indirect references and whether this belongs to first-party code are unknown. No build, source comparison, whole-ELF equivalence, component gate, or progress change is claimed. Next, bind a caller's input construction and error handling to determine the format and provenance of the 32-byte field. New tool, model and prose are independently authored under the repository MIT license.
'''


VERIFY = '''#!/usr/bin/env python3
"""Check the packet whitelist, hashes, and freshly generated evidence."""
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[2]
allowed = {'README.md', 'records.json', 'verify.py'}
if {p.name for p in here.iterdir()} != allowed | {'MANIFEST.sha256'}:
    raise SystemExit('Unexpected packet files')
rows = (here / 'MANIFEST.sha256').read_text().splitlines()
expected = {}
for row in rows:
    digest, name = row.split('  ', 1)
    if name not in allowed or name in expected or len(digest) != 64:
        raise SystemExit('Invalid manifest whitelist')
    expected[name] = digest
if set(expected) != allowed:
    raise SystemExit('Incomplete manifest')
for name, digest in expected.items():
    if hashlib.sha256((here / name).read_bytes()).hexdigest() != digest:
        raise SystemExit('Manifest mismatch: ' + name)
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run([sys.executable, str(root / 'tools/node115_checked_read32.py'), '--out', tmp], check=True)
    for name in allowed | {'MANIFEST.sha256'}:
        if (here / name).read_bytes() != (Path(tmp) / name).read_bytes():
            raise SystemExit('Regenerated file differs: ' + name)
print('Packet whitelist, hashes and regeneration verified')
'''


def generate(out, data):
    _exact_path(out, "out")
    _exact_image_data(data)
    _exact_tables()
    r = extract(data)
    files = {'records.json': json.dumps(r, indent=2) + '\n', 'README.md': render_readme(r), 'verify.py': VERIFY}
    out.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (out / name).write_text(content, encoding='utf-8')
    (out / 'MANIFEST.sha256').write_text(''.join(hashlib.sha256(files[n].encode()).hexdigest() + '  ' + n + '\n' for n in sorted(files)), encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--binary', type=Path, default=TARGET)
    args = parser.parse_args()
    generate(args.out, args.binary.read_bytes())
