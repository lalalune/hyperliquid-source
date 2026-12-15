#!/usr/bin/env python3
"""Bind the node #115 twenty-byte sequence equality leaf; static, stdlib only.

The deliberately finite x86-64 decoder accepts only the encodings used in the
bound leaf and the selected caller slices. It is not a general disassembler.
New code is independently authored under the repository MIT license.
"""
import argparse
from bisect import bisect_right
import hashlib
import json
import mmap
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET_REL = 'research/work-items/RE-001-node115-slice20-equal'
PACKET = ROOT / PACKET_REL
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '8fd8db680ec4bfef40996e5616bce3d5156d0b86'
START, END = 0x5436860, 0x54368b6
BODY_SHA = 'a1578fc383b85292cf51fb5c366c98373cbe1a98b10b0c8bdfbd3fe8e19556e5'
TEXT_START, TEXT_END = 0x1419300, 0x63f0a00
CALLER_START, CALLER_END = 0x5378220, 0x537aa59
CALL_SITES = (0x53791b1, 0x53791d0)
SOURCE_SITE, LOCATION = 0x53788f2, 0x64a7f08
SOURCE_PATH = b'l1/src/raw_signature_tracker.rs'
U64 = (1 << 64) - 1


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
    _exact_str(BASE, "base")
    _exact_str(BODY_SHA, "body sha")
    _exact_int(CALLER_END, "caller end", 1 << 64, -(1 << 63))
    _exact_int(CALLER_START, "caller start", 1 << 64, -(1 << 63))
    _exact_tuple(CALL_SITES, "call sites")
    _exact_pinned(CALL_SITES, "call sites")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_list(FIXED, "fixed")
    _exact_int(LOCATION, "location", 1 << 64, -(1 << 63))
    _exact_tuple(MANIFEST_FILES, "manifest files")
    _exact_pinned(MANIFEST_FILES, "manifest files")
    _exact_path(PACKET, "packet")
    _exact_str(PACKET_REL, "packet rel")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_bytes(SOURCE_PATH, "source path")
    _exact_int(SOURCE_SITE, "source site", 1 << 64, -(1 << 63))
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))
    _exact_int(U64, "u64", 1 << 64, -(1 << 63))

def require(ok, message):
    if type(ok) not in (bool, int):
        raise ValueError("condition must be an exact bool or int")
    _exact_str(message, "message")
    if not ok:
        raise ValueError(message)


def encoded_json(record):
    _exact_dict(record, "record")
    _exact_result(record, "record")
    _exact_tables()
    return (json.dumps(record, indent=2, sort_keys=True) + '\n').encode('utf-8')


# Fixed register/ModRM forms: exact encodings, no ignored prefixes or operands.
FIXED = {
    '4839ce': ('cmp', ['rsi', 'rcx']),
    '4885f6': ('test', ['rsi', 'rsi']),
    '48ffce': ('dec', ['rsi']),
    '0f1f00': ('nop', ['dword [rax]']),
    '0f1f440000': ('nop', ['dword [rax+rax]']),
    'f30f6f07': ('movdqu', ['xmm0', 'xmmword [rdi]']),
    'f30f6f0a': ('movdqu', ['xmm1', 'xmmword [rdx]']),
    '660f74c8': ('pcmpeqb', ['xmm1', 'xmm0']),
    '660f74d0': ('pcmpeqb', ['xmm2', 'xmm0']),
    '660fdbd1': ('pand', ['xmm2', 'xmm1']),
    '660fd7c2': ('pmovmskb', ['eax', 'xmm2']),
    '0f92c1': ('setb', ['cl']),
    '0f94c0': ('sete', ['al']),
    '84c9': ('test', ['cl', 'cl']),
    '84c0': ('test', ['al', 'al']),
    '31c0': ('xor', ['eax', 'eax']),
    'c3': ('ret', []),
}
FIXED = [(bytes.fromhex(k), op, args) for k, (op, args) in FIXED.items()]


def decode(code, start):
    """Decode all bytes, rejecting unknown encodings and truncated operands."""
    _exact_bytes(code, "code")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_tables()
    rows, pos = [], 0
    while pos < len(code):
        at = pos

        def take(n):
            require(at + n <= len(code), 'truncated instruction')
            return code[at:at + n]

        row = {'address': start + at}
        if code[pos] in (0x74, 0x75):
            raw = take(2)
            row.update(mnemonic={0x74: 'je', 0x75: 'jne'}[raw[0]], operands=[],
                       target=start + at + 2 + struct.unpack('<b', raw[1:])[0])
        elif code[pos:pos + 2] in (b'\x0f\x84', b'\x0f\x85'):
            raw = take(6)
            row.update(mnemonic='je' if raw[1] == 0x84 else 'jne', operands=[],
                       target=start + at + 6 + struct.unpack('<i', raw[2:])[0])
        elif code[pos] in (0xe8, 0xe9):
            raw = take(5)
            row.update(mnemonic='call' if raw[0] == 0xe8 else 'jmp', operands=[],
                       target=start + at + 5 + struct.unpack('<i', raw[1:])[0])
        elif code[pos:pos + 3] == b'\x48\x8d\x35':
            raw = take(7)
            row.update(mnemonic='lea', operands=['rsi', 'rip-relative'],
                       target=start + at + 7 + struct.unpack('<i', raw[3:])[0])
        elif code[pos] == 0x3d:
            raw = take(5)
            row.update(mnemonic='cmp', operands=['eax'], immediate=struct.unpack('<I', raw[1:])[0])
        elif code[pos] == 0xb0:
            raw = take(2)
            row.update(mnemonic='mov', operands=['al'], immediate=raw[1])
        elif code[pos:pos + 3] in (b'\x48\x83\xc6', b'\x48\x83\xc2', b'\x48\x83\xc7'):
            raw = take(4)
            row.update(mnemonic='add', operands=[{0xc6: 'rsi', 0xc2: 'rdx', 0xc7: 'rdi'}[raw[2]]],
                       immediate=struct.unpack('<b', raw[3:])[0])
        elif code[pos:pos + 4] in (b'\x66\x0f\x6e\x47', b'\x66\x0f\x6e\x52'):
            raw = take(5)
            dst, base = ('xmm0', 'rdi') if raw[3] == 0x47 else ('xmm2', 'rdx')
            row.update(mnemonic='movd', operands=[dst, 'dword memory'], base=base,
                       displacement=struct.unpack('<b', raw[4:])[0])
        elif code[pos:pos + 3] in (b'\x49\x8b\x7d', b'\x49\x8b\x75'):
            raw = take(4)
            row.update(mnemonic='mov', operands=['rdi' if raw[2] == 0x7d else 'rsi', 'qword memory'],
                       base='r13', displacement=struct.unpack('<b', raw[3:])[0])
        elif code[pos:pos + 4] in (b'\x48\x8b\x54\x24', b'\x48\x8b\x4c\x24'):
            raw = take(5)
            row.update(mnemonic='mov', operands=['rdx' if raw[2] == 0x54 else 'rcx', 'qword memory'],
                       base='rsp', displacement=struct.unpack('<b', raw[4:])[0])
        else:
            match = next(((raw, op, args) for raw, op, args in FIXED if code.startswith(raw, pos)), None)
            require(match is not None, f'unsupported instruction at {start + at:#x}')
            raw, op, args = match
            row.update(mnemonic=op, operands=args)
        row.update(size=len(raw), bytes_hex=raw.hex())
        rows.append(row)
        pos += len(raw)
    return rows


def leaf(code):
    _exact_bytes(code, "code")
    _exact_tables()
    rows = decode(code, START)
    # Hash follows decoding, so lower-level controls exercise the strict grammar.
    require(len(code) == END - START and hashlib.sha256(code).hexdigest() == BODY_SHA,
            'leaf body changed')
    starts = {r['address'] for r in rows}
    require(all(r.get('target', START) in starts for r in rows), 'leaf branch leaves instruction boundaries')
    require(not any(r['mnemonic'] in ('call', 'jmp') for r in rows), 'unexpected leaf callee')
    p = {r['address']: r for r in rows}
    rule = {
        'left_pointer_register': 'rdi', 'left_count_register': 'rsi',
        'right_pointer_register': 'rdx', 'right_count_register': 'rcx',
        'return_register': 'al', 'count_bits': 64,
        'head_bytes': 16, 'tail_bytes': 4,
        'tail_offset': p[0x543687c]['displacement'],
        'left_stride': p[0x54368a7]['immediate'],
        'right_stride': p[0x54368a3]['immediate'],
        'mask': p[0x5436899]['immediate'],
        'counter_step': p[0x5436892]['immediate'],
        'true_byte': p[0x54368b3]['immediate'],
        'length_mismatch_target': p[0x5436863]['target'],
        'empty_target': p[0x5436868]['target'],
        'record_mismatch_target': p[0x54368a1]['target'],
        'loop_target': p[0x54368ad]['target'],
        'description': 'AL = 1 iff counts agree and every corresponding byte of every 20-byte record agrees; otherwise AL = 0.',
    }
    require(rule['left_stride'] == rule['right_stride'] == 20 and rule['tail_offset'] == 16
            and rule['mask'] == 0xffff and rule['counter_step'] == -1 and rule['true_byte'] == 1,
            'equality parameters changed')
    return rows, rule


def control_flow(rows):
    """Derive the complete leaf CFG from the decoded instruction boundaries."""
    _exact_list(rows, "rows")
    for _row in rows:
        _exact_dict(_row, "row")
        _exact_value(_row, "row")
    _exact_tables()
    edges = {}
    for row in rows:
        after = row['address'] + row['size']
        edges[row['address']] = ([] if row['mnemonic'] == 'ret' else
                                 [after, row['target']] if row['mnemonic'] in ('je', 'jne') else [after])
    require(all(target in edges for targets in edges.values() for target in targets),
            'control flow leaves the leaf')
    visited, pending = set(), [START]
    while pending:
        site = pending.pop()
        if site not in visited:
            visited.add(site)
            pending.extend(edges[site])
    require(visited == edges.keys(), 'unreachable decoded leaf instruction')
    return [{'address': site, 'successors': targets} for site, targets in edges.items()]


def sequence_equal(left, right):
    """Independent scalar specification; arguments are sequences of 20-byte rows."""
    for _side in (left, right):
        _exact_list(_side, "records")
        for _record in _side:
            _exact_bytes(_record, "record")
    _exact_tables()
    require(all(len(row) == 20 for row in (*left, *right)), 'expected 20-byte records')
    return int(len(left) == len(right) and all(a == b for a, b in zip(left, right)))


def lane_mask(left, right):
    """Algebraic SSE2 lane relation, not a target CPU/interpreter execution."""
    _exact_bytes(left, "left")
    _exact_bytes(right, "right")
    _exact_tables()
    require(len(left) == len(right) == 20, 'expected 20-byte records')
    # MOVD clears the upper 96 bits: the upper twelve tail-comparison lanes
    # therefore compare zero with zero and contribute all-one bytes.
    return sum((int(left[i] == right[i]) & (int(left[16+i] == right[16+i]) if i < 4 else 1)) << i
               for i in range(16))


def loop_carry(count_before_add):
    require(type(count_before_add) is int and 0 <= count_before_add <= U64, 'expected u64 count')
    return count_before_add != 0  # unsigned ADD by UINT64_MAX carries iff old value is nonzero


def instruction_relation(left, right):
    for _side in (left, right):
        _exact_list(_side, "records")
        for _record in _side:
            _exact_bytes(_record, "record")
    _exact_tables()
    require(all(len(row) == 20 for row in (*left, *right)), 'expected 20-byte records')
    if len(left) != len(right):
        return 0
    if not left:
        return 1
    remaining = len(left) - 1  # DEC before the first record
    for a, b in zip(left, right):
        mask = lane_mask(a, b)
        carry = loop_carry(remaining)
        remaining = (remaining - 1) & U64
        if mask != 0xffff:
            return 0
        if not carry:
            return 1
    raise AssertionError('loop exhausted without the final no-carry exit')


def vectors():
    rows = []

    def add(name, left, right, want):
        require(sequence_equal(left, right) == instruction_relation(left, right) == want,
                'instruction-derived vector disagrees with scalar specification')
        rows.append({'name': name, 'left': [b.hex() for b in left],
                     'right': [b.hex() for b in right], 'al': want})

    block = bytes(range(20))
    add('empty', [], [], 1)
    add('unequal-count-left-empty', [], [block], 0)
    add('unequal-count-right-empty', [block], [], 0)
    add('unequal-count-common-prefix', [block], [block, block], 0)
    for count in (1, 2, 3):
        add(f'equal-{count}-records', [block] * count, [block] * count, 1)
    add('all-zero', [bytes(20)], [bytes(20)], 1)
    add('all-one-bits', [b'\xff' * 20], [b'\xff' * 20], 1)
    for record in range(3):
        for offset in range(20):
            right = [block] * 3
            changed = bytearray(block)
            changed[offset] ^= 0x80
            right[record] = bytes(changed)
            add(f'mismatch-record-{record}-byte-{offset}', [block] * 3, right, 0)
    return rows


class Image:
    def __init__(self, data):
        self.data = data
        self.sections = sections(data)

    def read(self, address, size):
        ss = [s for s in self.sections if s['type'] != 8 and s['address'] <= address
              and address + size <= s['address'] + s['size']]
        require(len(ss) == 1 and size > 0, 'ambiguous or invalid VA mapping')
        s = ss[0]
        offset = s['offset'] + address - s['address']
        return offset, self.data[offset:offset + size]

    def region(self, start, end):
        offset, raw = self.read(start, end - start)
        return {'start': start, 'end': end, 'size': end - start, 'file_offset': offset,
                'sha256': hashlib.sha256(raw).hexdigest(), 'bytes_hex': raw.hex()}

    def frame(self, row):
        result = dict(row)
        for kind in ('fde', 'cie'):
            address = row[kind]
            _, size_bytes = self.read(address, 4)
            size = 4 + struct.unpack('<I', size_bytes)[0]
            result[kind + '_record'] = self.region(address, address + size)
        return result


def caller_census(image, frames):
    """Inspect every .text byte eligible to begin E8/E9 rel32, including unaligned bytes.

    This deliberately over-approximates direct callers; hits are independently
    bound to selected decoded caller slices by inspect(). Indirect calls and
    data references are not included in this denominator.
    """
    text = [s for s in image.sections if s['name'] == '.text']
    require(len(text) == 1, 'ambiguous .text')
    text = text[0]
    require(text['address'] == TEXT_START and text['address'] + text['size'] == TEXT_END
            and text['flags'] == 6 and text['type'] == 1, 'target .text geometry changed')
    ordered = sorted(frames, key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]
    hits, examined = [], {}
    begin, end = text['offset'], text['offset'] + text['size']
    for opcode in (0xe8, 0xe9):
        pos, count = begin, 0
        while True:
            pos = image.data.find(bytes([opcode]), pos, end - 4)
            if pos < 0:
                break
            count += 1
            site = text['address'] + pos - begin
            target = site + 5 + struct.unpack_from('<i', image.data, pos + 1)[0]
            if target == START:
                index = bisect_right(starts, site) - 1
                owner = ordered[index] if index >= 0 else None
                require(owner is not None and site + 5 <= owner['end'], 'caller hit has no FDE owner')
                hits.append({'site': site, 'target': target, 'opcode': hex(opcode),
                             'bytes_hex': image.data[pos:pos + 5].hex(),
                             'owner_start': owner['start'], 'owner_end': owner['end']})
            pos += 1
        examined[hex(opcode)] = count
    return {'text_start': TEXT_START, 'text_end': TEXT_END, 'text_size': text['size'],
            'scan': 'every byte position with five bytes remaining; signed rel32, E8 and E9',
            'examined_opcode_positions': examined, 'hits': sorted(hits, key=lambda h: h['site'])}


def inspect(data):
    """Lower-level static analysis for controls. Public collect() authenticates first."""
    image = Image(data)
    _, fs = eh_frame_records(data, image.sections)
    selected = [f for f in fs if f['start'] < END and START < f['end']]
    expected = {'start': START, 'end': END, 'fde': 0xf7e004, 'cie': 0xca6ed8, 'lsda': None}
    require(selected == [expected], 'exact leaf FDE changed')
    caller = [f for f in fs if f['start'] == CALLER_START]
    require(caller == [{'start': CALLER_START, 'end': CALLER_END, 'fde': 0x13479e4,
                        'cie': 0x103d604, 'lsda': 0x3a48c8}], 'caller FDE changed')
    require(min(f['start'] for f in fs if f['start'] > START) == 0x54368c0, 'next FDE start changed')
    body = image.region(START, END)
    walk, rule = leaf(bytes.fromhex(body['bytes_hex']))
    padding = image.region(END, 0x54368c0)
    require(bytes.fromhex(padding['bytes_hex']) == b'\xcc' * padding['size'], 'padding changed')
    function_frame = image.frame(selected[0])
    require(function_frame['fde_record']['bytes_hex'] == '1000000030712d0054884b045600000000000000'
            and function_frame['cie_record']['bytes_hex'] == '1400000000000000017a5200017810011b0c070890010000',
            'leaf unwind bytes changed')
    context = image.region(0x537919f, 0x53791da)
    context['instructions'] = decode(bytes.fromhex(context['bytes_hex']), context['start'])
    calls = [r for r in context['instructions'] if r['mnemonic'] == 'call']
    require([(r['address'], r['target']) for r in calls] == [(s, START) for s in CALL_SITES],
            'caller target changed')
    # Only these exact bounded slices support the caller argument/consumer claim.
    require(context['bytes_hex'] == '498b7d10498b7518488b542418488b4c2420e8aad60b0084c00f84a20b0000498b7d28498b7530488b542430488b4c2438e88bd60b00e9790b0000',
            'caller slice changed')
    consumer = image.region(0x5379d53, 0x5379d5b)
    consumer['instructions'] = decode(bytes.fromhex(consumer['bytes_hex']), consumer['start'])
    require(consumer['bytes_hex'] == '84c00f8565e9ffff', 'second consumer changed')
    census = caller_census(image, fs)
    require([(h['site'], h['opcode'], h['owner_start']) for h in census['hits']]
            == [(s, '0xe8', CALLER_START) for s in CALL_SITES], 'direct caller census changed')
    source_instruction = image.region(SOURCE_SITE, SOURCE_SITE + 7)
    source_instruction['instructions'] = decode(bytes.fromhex(source_instruction['bytes_hex']), SOURCE_SITE)
    require(source_instruction['instructions'][0]['target'] == LOCATION, 'source LEA changed')
    rela = [s for s in image.sections if s['name'] == '.rela.dyn']
    require(len(rela) == 1 and rela[0]['size'] % 24 == 0, 'invalid relocation section')
    relocations = []
    for off in range(rela[0]['offset'], rela[0]['offset'] + rela[0]['size'], 24):
        slot, info, addend = struct.unpack_from('<QQq', data, off)
        if slot == LOCATION:
            relocations.append({'file_offset': off, 'slot': slot, 'info': info, 'addend': addend,
                                'bytes_hex': data[off:off + 24].hex()})
    require(len(relocations) == 1 and relocations[0]['info'] == 8
            and relocations[0]['addend'] == 0x44e7fd, 'source relocation changed')
    loc = image.region(LOCATION, LOCATION + 24)
    require(bytes.fromhex(loc['bytes_hex']) == struct.pack('<QQII', 0, len(SOURCE_PATH), 231, 9),
            'source Location changed')
    source = image.region(0x44e7fd, 0x44e7fd + len(SOURCE_PATH))
    require(bytes.fromhex(source['bytes_hex']) == SOURCE_PATH, 'source path changed')
    cases = vectors()
    return {
        'task': 'RE-001', 'target_release': 115, 'target_sha256': SHA,
        'base_revision': BASE, 'coordinate_system': 'original ELF virtual addresses; half-open extents',
        'function': {**body, 'unwind': function_frame, 'instructions': walk, 'control_flow': control_flow(walk),
                     'padding_after': padding,
                     'callees': [], 'indirect_transfers': [], 'rule': rule},
        'caller_census': census,
        'caller_context': {'unwind': image.frame(caller[0]), 'argument_and_call_slice': context,
                           'second_consumer': consumer,
                           'scope': 'selected instructions only; not the full caller behavior or CFG'},
        'source_association': {'instruction': source_instruction, 'location': loc,
                               'relocation': relocations[0], 'path': source,
                               'path_text': SOURCE_PATH.decode(), 'line': 231, 'column': 9,
                               'scope': 'Location referenced in direct caller; not original leaf identity'},
        'vectors': cases,
        'counter_boundary_vectors': [{'before_add': n, 'after_add': (n - 1) & U64, 'carry': loop_carry(n)}
                                     for n in (0, 1, 2, (1 << 63) - 1, 1 << 63, U64)],
        'metrics': {'body_bytes': body['size'], 'instructions': len(walk),
                    'padding_bytes': padding['size'], 'callees': 0, 'indirect_transfers': 0,
                    'direct_call_sites': len(census['hits']),
                    'direct_caller_fdes': len({h['owner_start'] for h in census['hits']}),
                    'direct_tail_sites': sum(h['opcode'] == '0xe9' for h in census['hits']),
                    'semantic_vectors': len(cases)},
        'non_claims': ['original Rust function/type/crate identity', 'address or signer semantics of records',
                       'full caller semantics', 'indirect caller census', 'target execution',
                       'Rust reconstruction or compiled equivalence', 'whole-node equivalence or any acceptance gate'],
    }


def collect(binary=TARGET):
    # Hash the same read-only mapping that is parsed; no target execution or subprocess.
    with Path(binary).open('rb') as stream:
        require(stream.seek(0, 2) > 0, 'node #115 digest mismatch')
        stream.seek(0)
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            require(hashlib.sha256(data).hexdigest() == SHA, 'node #115 digest mismatch')
            return inspect(data)


def readme(r):
    f, m = r['function'], r['metrics']
    rule = f['rule']
    metric_rows = '\n'.join(f'| `{key}` | {value} |' for key, value in m.items())
    instructions = '\n'.join(
        f"| `0x{i['address']:x}` | `{i['bytes_hex']}` | {i['mnemonic']} "
        + ', '.join(i['operands'])
        + (f" {i['immediate']}" if 'immediate' in i else '')
        + (f" [{i['base']}+{i['displacement']}]" if 'displacement' in i else '')
        + (f" `0x{i['target']:x}`" if 'target' in i else '') + ' |'
        for i in f['instructions'])
    return f'''# RE-001: bind node #115 twenty-byte sequence equality

- Component: foundation / raw-signature-tracker caller association. Bounded function mapping only.
- Target: node #{r['target_release']}, SHA-256 `{r['target_sha256']}`.
- Source/reference base: `{r['base_revision']}`. New producer, model, tests and prose are independently authored under the root MIT license; no private source was copied.
- Bounded question: what does the entire function at `0x{f['start']:x}` return for the pointer/count pairs in RDI/RSI and RDX/RCX?

**Answer (observed instruction rule):** AL is {rule['true_byte']} exactly when the counts agree and all corresponding bytes in all {rule['left_stride']}-byte records agree; otherwise AL is zero. Unequal counts return without reading either sequence. Equal empty sequences return true without reading either sequence. For a nonempty equal-count pair, the function reads each record as an unaligned {rule['head_bytes']}-byte head and a {rule['tail_bytes']}-byte tail, stops at the first differing record, and returns true after the last matching record. It does not write input memory. Only AL is the result contract; the other bits of RAX and the modified argument registers are not a boolean return contract.

## Extent and instruction evidence

All addresses are original ELF virtual addresses, with half-open ranges. The body is `[0x{f['start']:x}, 0x{f['end']:x})`, file offset `0x{f['file_offset']:x}`, SHA-256 `{f['sha256']}`. Its actual FDE is at VA/file offset `0x{f['unwind']['fde']:x}`, referencing CIE `0x{f['unwind']['cie']:x}`; the augmentation has no LSDA. FDE/CIE bytes, all body bytes, instruction operands and caller slices are retained in `records.json`. The complete entry-to-return CFG agrees with this FDE, with no outgoing call or tail jump. The trailing INT3 bytes end at the next FDE start `0x{f['padding_after']['end']:x}`; they are outside the body. No input byte, address, displacement or operand is normalized.

Every metric below is computed from the JSON evidence; the targeted test checks this table and the complete generated README.

| JSON metric | Value |
| --- | ---: |
{metric_rows}

The finite Python decoder accepts exact opcode/ModRM forms, parses relative displacements and immediates, covers the complete body, and rejects unknown or truncated encodings. It also decodes every instruction used in the selected caller/source slices. These slices do not imply a complete caller CFG. The generator and verifier use no native disassembler.

| VA | Raw bytes | Decoded instruction |
| --- | --- | --- |
{instructions}

## Why the SIMD comparison covers every byte

MOVDQU loads the heads. PCMPEQB produces an all-one byte for each matching head lane. Each MOVD loads the tail into the low lanes and zeroes the upper lanes of its XMM destination. The tail PCMPEQB therefore yields tail equality in the low lanes and all-one bytes in the upper lanes. PAND combines the head and tail equalities: low lanes require both their head byte and corresponding tail byte to agree; other lanes require their head byte to agree. PMOVMSKB yields mask `0x{rule['mask']:x}` exactly when every head and tail byte agrees. This is conjunction, so no difference can cancel another difference. `lane_mask()` models this lane equation independently of the scalar `sequence_equal()` specification.

For equal positive counts n, DEC sets RSI to n-1 before the loop. In iteration j, RSI before ADD is n-1-j. Adding the sign-extended immediate {rule['counter_step']} raises unsigned carry exactly when that old value is nonzero. SETB saves carry into CL before the mask CMP overwrites flags. On a matching record, TEST CL / JNE loops iff another record remains; on the final record the old value is zero, the addition wraps to the maximum word, carry is clear and the function returns. This proves the loop bound for every representable valid slice length; large lengths are an algebraic claim under valid memory geometry, not huge allocated test fixtures. The instruction-derived vectors cover empty/unequal/equal lengths and a mismatch at every byte position of the first, middle and final record. Counter-boundary records separately cover unsigned extremes.

Preconditions: readable stable byte sequences for all reads actually reached, nonwrapping address geometry, a valid call/return stack, and the target ISA. Overlapping inputs are allowed because the body only reads them. A mismatching length or equal zero length does not require dereferenceable input pointers. Invalid pointers, data races and faults are outside the rule. The loop exits early; this is not a constant-time comparison claim.

## Caller census and first-party association

The producer scans every eligible byte position in the full `.text` range `[0x{r['caller_census']['text_start']:x}, 0x{r['caller_census']['text_end']:x})` for E8/E9 plus signed rel32. All hits are preserved, including their raw bytes and containing FDE. No E9 hit or unexplained opcode hit names this entry. E8 sites `0x{CALL_SITES[0]:x}` and `0x{CALL_SITES[1]:x}` belong to `[0x{CALLER_START:x}, 0x{CALLER_END:x})` and agree with the explicitly decoded argument/call slice.

The first call loads RDI/RSI from R13-relative pointer/count slots and RDX/RCX from stack slots. Its zero AL branches to `0x5379d60`; nonzero reaches the second call with the next pointer/count pairs. The second call jumps to `0x5379d53`, whose TEST AL / JNE sends nonzero to `0x53786c0` and zero falls through toward `0x5379d60`. These are local consumer observations, not a recovered surrounding type or protocol decision. Complete caller behavior, entry reachability of these slices and all its other callees remain outside scope. Byte scanning over-approximates instruction starts in general; bounded slice decoding supports these particular hits. Indirect/data references, alternate entry points and missing-FDE callers are not a whole-program census.

Within that same caller FDE, LEA at `0x{SOURCE_SITE:x}` addresses Location `0x{LOCATION:x}`. Its R_X86_64_RELATIVE relocation has addend `0x{r['source_association']['relocation']['addend']:x}`; the pointer-length bytes and line/column bind `{r['source_association']['path_text']}:{r['source_association']['line']}:{r['source_association']['column']}`. This is a first-party caller association. The leaf has no source string itself; a monomorphized dependency equality helper is possible. Original leaf ownership/name and whether the records represent addresses, signers or something else are unresolved.

## Novelty before selection

At the recorded base, before creating this packet, each command below produced empty stdout and exit status one:

```sh
rg -i '5436860' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
rg -i '88303712' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
```

The hexadecimal and decimal start were absent from every searched file. There are no callee behaviors to bind or additional callee starts to check. The new packet necessarily makes a later unfiltered search nonempty. PR lists are the supplied offline snapshots; newer upstream activity was not queried. The selected start is within the assigned band and outside the excluded sub-band and claimed-address list.

## Reproduce and verification scope

Run from the repository root with the authenticated artifact materialized. Python 3.10+ stdlib is sufficient; development used Python 3.13.5 on Linux x86-64. Existing `elf_index.py` and `fde_extents.py` supply ELF/unwind parsing and are manifest-bound. Native GNU objdump 2.44 was used only for exploratory inspection; no committed script or test invokes it. Neither captured executable was run. No network, installation, signing, chain state or live fixture was used.

```sh
python3 tools/node115_slice20_equal.py --out {PACKET_REL}/
python3 -m unittest tests.test_node115_slice20_equal -v
python3 {PACKET_REL}/verify.py
make verify
make catalogue-check
```

`--out` derives `records.json` and this README from the authenticated bytes, copies the packet verifier into a new output directory when needed, and writes the manifest. `verify.py` requires an exact manifest whitelist (including the producer, tests and parser dependencies), authenticates the target, and compares regenerated JSON and README bytes. Records contain semantic evidence, not local paths, native tool banners or run times. The wrong-digest and modified-input controls fail before output creation; lower-level controls also alter the actual body, FDE, relative call operand, source binding and padding. The manifest is an integrity check, not a signature or an independent proof.

Before this packet the selected address had no retained binding in the searched research or PR titles. After it, the complete leaf rule, loop bound, lane relation, extent, callee closure and direct-call sites are reproducible from the pinned target. This is static evidence and an independently authored Python model; no Rust implementation, Cargo graph, compiled-byte comparison, normalization mask or runtime differential result is claimed. Helper closure is empty for the leaf; caller/data/protocol closure and whole-ELF equivalence remain unmeasured. All component gates remain unchanged and false. Hosted CI and container execution are not claimed.

Next bounded question: identify the original types and construction of the caller's pointer/count pairs before assigning protocol meaning to the equal records.
'''.encode('utf-8')


MANIFEST_FILES = ('README.md', 'records.json', 'verify.py',
                  'tools/node115_slice20_equal.py', 'tests/test_node115_slice20_equal.py',
                  'tools/elf_index.py', 'tools/fde_extents.py')


def manifest(packet):
    rows = []
    for name in sorted(MANIFEST_FILES):
        path = ROOT / name if '/' in name else packet / name
        rows.append(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n')
    return ''.join(rows).encode('ascii')


def generate(binary, out):
    record = collect(binary)  # Authenticate/analyze before output creation or writes.
    out = Path(out)
    verifier = (PACKET / 'verify.py').read_bytes()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'records.json').write_bytes(encoded_json(record))
    (out / 'README.md').write_bytes(readme(record))
    (out / 'verify.py').write_bytes(verifier)
    (out / 'MANIFEST.sha256').write_bytes(manifest(out))
    return record['metrics']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.binary, args.out), sort_keys=True))


if __name__ == '__main__':
    main()
