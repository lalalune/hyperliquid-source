#!/usr/bin/env python3
"""Recover an FDE-backed two-span projection from authenticated node #115."""
import argparse
import hashlib
import json
import mmap
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x152e360, 0x152e3d2
FRAME, FDE = 0xca6ed8, 0xd470
TEXT_START, TEXT_END = 0x1419300, 0x63f0a00
# Exact opcode/operand forms, independently decoded for this FDE. Short-branch
# displacements are decoded separately, not included in these opcode forms.
OPS = [
('4889f8','mov rax,rdi'), ('4c8b4618','mov r8,[rsi+0x18]'),
('4d85c0','test r8,r8'), ('74','je'), ('488b16','mov rdx,[rsi]'),
('488b4e10','mov rcx,[rsi+0x10]'), ('31ff','xor edi,edi'),
('4839d1','cmp rcx,rdx'), ('480f43fa','cmovae rdi,rdx'),
('4829f9','sub rcx,rdi'), ('4989d1','mov r9,rdx'),
('4929c9','sub r9,rcx'), ('4c89c7','mov rdi,r8'),
('4c29cf','sub rdi,r9'), ('77','ja'), ('4901c8','add r8,rcx'),
('31ff','xor edi,edi'), ('4c89c2','mov rdx,r8'), ('eb','jmp'),
('31c9','xor ecx,ecx'), ('31d2','xor edx,edx'), ('31ff','xor edi,edi'),
('488b7608','mov rsi,[rsi+8]'), ('488d0c89','lea rcx,[rcx+rcx*4]'),
('48c1e104','shl rcx,4'), ('4801f1','add rcx,rsi'),
('488d1492','lea rdx,[rdx+rdx*4]'), ('48c1e204','shl rdx,4'),
('4801f2','add rdx,rsi'), ('488d3cbf','lea rdi,[rdi+rdi*4]'),
('48c1e704','shl rdi,4'), ('4801f7','add rdi,rsi'),
('488908','mov [rax],rcx'), ('48895008','mov [rax+8],rdx'),
('48897010','mov [rax+0x10],rsi'), ('48897818','mov [rax+0x18],rdi'),
('c3','ret')]
BRANCHES = {0x152e36a: 0x152e397, 0x152e38b: 0x152e39d, 0x152e395: 0x152e39d}
CIE = bytes.fromhex('1400000000000000017a5200017810011b0c070890010000')
EXPECTED_CALLS = [0x14f7fdc, 0x14fa686]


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
    _exact_dict(BRANCHES, "branches")
    _exact_pinned(BRANCHES, "branches")
    _exact_bytes(CIE, "cie")
    _exact_int(END, "end", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_CALLS, "expected calls")
    _exact_pinned(EXPECTED_CALLS, "expected calls")
    _exact_int(FDE, "fde", 1 << 512, -(1 << 512))
    _exact_int(FRAME, "frame", 1 << 512, -(1 << 512))
    _exact_list(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 512, -(1 << 512))
    _exact_int(TEXT_START, "text start", 1 << 512, -(1 << 512))
    _exact_str(VERIFY, "verify")

def decode(body):
    if type(body) not in (bytes, bytearray, memoryview):
        raise ValueError("body must be an exact bytes-like buffer")
    rows = []
    pos = 0
    for pattern, instruction in OPS:
        op = bytes.fromhex(pattern)
        if body[pos:pos + len(op)] != op:
            raise ValueError('Unexpected instruction at %#x' % (START + pos))
        length = len(op) + (instruction in ('je', 'ja', 'jmp'))
        raw = body[pos:pos + length]
        if len(raw) != length:
            raise ValueError('Truncated instruction')
        address = START + pos
        row = {'address': address, 'bytes': raw.hex(), 'instruction': instruction}
        if length > len(op):
            destination = address + length + struct.unpack('b', raw[-1:])[0]
            if BRANCHES.get(address) != destination:
                raise ValueError('Unexpected branch target')
            row['target'] = destination
        rows.append(row)
        pos += length
    if pos != len(body) or START + pos != END:
        raise ValueError('Unexpected extent')
    return rows


def frame_record(cie, fde):
    _exact_image_data(cie, "cie")
    _exact_image_data(fde, "fde")
    if cie != CIE or len(fde) != 20:
        raise ValueError('Unexpected CIE/FDE')
    length, cie_back, relative, size = struct.unpack_from('<IIiI', fde)
    initial = FRAME + FDE + 8 + relative
    cie_offset = FDE + 4 - cie_back
    if (length, cie_offset, initial, size, fde[16:]) != (16, 0, START, END - START, b'\0' * 4):
        raise ValueError('Shifted or malformed FDE')
    return {'section_offset': FDE, 'file_offset': FRAME + FDE,
            'cie_section_offset': cie_offset, 'cie_file_offset': FRAME,
            'fde_bytes': fde.hex(), 'cie_bytes': cie.hex(),
            'start': initial, 'end': initial + size}


def scan_calls(data):
    _exact_image_data(data, "data")
    # The .text section has a constant VA minus file offset of 0x1000.
    first, last = TEXT_START - 0x1000, TEXT_END - 0x1000
    hits = []
    for opcode in (0xe8, 0xe9):
        i = first
        while True:
            i = data.find(bytes([opcode]), i, last - 4)
            if i < 0:
                break
            target = i + 0x1000 + 5 + struct.unpack_from('<i', data, i + 1)[0]
            if target == START:
                hits.append({'site': i + 0x1000, 'opcode': '%02x' % opcode,
                             'bytes': data[i:i + 5].hex(), 'target': target})
            i += 1
    hits.sort(key=lambda x: x['site'])
    if [h['site'] for h in hits] != EXPECTED_CALLS or any(h['opcode'] != 'e8' for h in hits):
        raise ValueError('Direct rel32 census changed')
    return hits


def rule(capacity, base, start, count):
    """Raw unsigned-word result; memory validity and collection semantics unproved."""
    _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    _exact_tables()
    mask = (1 << 64) - 1
    capacity, base, start, count = (x & mask for x in (capacity, base, start, count))
    if count == 0:
        a = b = c = 0
    else:
        a = (start - (capacity if start >= capacity else 0)) & mask
        remaining = (capacity - a) & mask
        if count > remaining:
            b, c = capacity, (count - remaining) & mask
        else:
            b, c = (count + a) & mask, 0
    return tuple((base + 80 * x) & mask for x in (a, b, 0, c))


def check_sections(data):
    _exact_image_data(data, "data")
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError('Not a little-endian ELF64')
    section_offset = struct.unpack_from('<Q', data, 40)[0]
    entry_size, count, strings_index = struct.unpack_from('<HHH', data, 58)
    if entry_size != 64 or not 0 < strings_index < count:
        raise ValueError('Unexpected section table')
    def section(index):
        return struct.unpack_from('<IIQQQQIIQQ', data, section_offset + index * entry_size)
    strings = section(strings_index)
    names = data[strings[4]:strings[4] + strings[5]]
    found = {}
    for i in range(count):
        sh = section(i)
        end = names.find(b'\0', sh[0])
        if end < 0:
            raise ValueError('Malformed section name')
        name = names[sh[0]:end]
        if name in (b'.text', b'.eh_frame'):
            if name in found:
                raise ValueError('Duplicate section')
            found[name] = sh
    text = found.get(b'.text')
    frame = found.get(b'.eh_frame')
    if text is None or (text[2], text[3], text[4], text[5]) != (6, TEXT_START, TEXT_START - 0x1000, TEXT_END - TEXT_START):
        raise ValueError('Unexpected text mapping')
    if frame is None or (frame[3], frame[4]) != (FRAME, FRAME) or frame[5] < FDE + 20:
        raise ValueError('Unexpected frame mapping')


def collect(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Node #115 digest mismatch')
    check_sections(data)
    body = data[START - 0x1000:END - 0x1000]
    rows = decode(body)
    fde = frame_record(data[FRAME:FRAME + 24], data[FRAME + FDE:FRAME + FDE + 20])
    padding = data[END - 0x1000:END - 0x1000 + 14]
    if padding != b'\xcc' * 14:
        raise ValueError('Unexpected alignment bytes')
    return {'target_sha256': SHA, 'window': {'start': START, 'end': END,
            'size': len(body), 'file_offset': START - 0x1000,
            'sha256': hashlib.sha256(body).hexdigest(), 'padding_hex': padding.hex()},
            'fde': fde, 'instructions': rows, 'callees': [], 'direct_rel32_candidates': scan_calls(data)}


def readme(r):
    _exact_dict(r, "r")
    w = r['window']
    rows = '\n'.join(f"| `0x{x['address']:x}` | `{x['bytes']}` | `{x['instruction']}`" +
                     (f" → `0x{x['target']:x}`" if 'target' in x else '') + ' |' for x in r['instructions'])
    callers = ', '.join(f"`0x{x['site']:x}`" for x in r['direct_rel32_candidates'])
    return f'''# RE-001: two-span address projection at 0x152e360

- Component: unassigned collection/iteration helper; RE-001 function map. Target node #115, SHA-256 `{SHA}`. Base/source revision: `8fd8db680ec4bfef40996e5616bce3d5156d0b86`; no upstream source used.
- Question: what four words does this complete function produce from the four input words, and how does it handle a wrap across the capacity-like boundary?
- Answer: with unsigned 64-bit modular arithmetic, let C, B, H, N be the input words at offsets 0, 8, 16 and 24. If N is zero, the four outputs are all B. Otherwise set A = H-C if H >= C, else H; let R = C-A (modulo 2^64). If N > R unsigned, output `(B+80*A, B+80*C, B, B+80*(N-R))`; otherwise output `(B+80*A, B+80*(A+N), B, B)`. All output arithmetic is modulo 2^64. RAX returns the supplied output pointer. Under the usual ring preconditions C > 0, H < 2*C and N <= C, these are the endpoints of up to two contiguous 80-byte-stride spans; that interpretation and the word names are inferred, not original types.

## Evidence and procedure

The original ELF VA range is `0x{w['start']:x}..0x{w['end']:x}` ({w['size']} bytes), file offset `0x{w['file_offset']:x}`. Body SHA-256 is `{w['sha256']}`. The FDE is at `.eh_frame+0x{r['fde']['section_offset']:x}` (file `0x{r['fde']['file_offset']:x}`), CIE at `.eh_frame+0x{r['fde']['cie_section_offset']:x}`; raw records and decoded endpoints are in JSON. The FDE ends at RET; the next {len(bytes.fromhex(w['padding_hex']))} bytes are `cc` padding. This establishes this window, not a whole-function census. The output buffer must be writable for 32 bytes; the accessed input words must be readable and disjoint from output. Arbitrary pointers, object invariants, aliasing, concurrency and unwinding are outside the claim.

The complete byte walk has {len(r['instructions'])} instructions; branch destinations are computed from signed encoded displacements. The subtract at `0x152e388` sets flags for unsigned `ja`: equality belongs to the nonwrap arm. The single conditional subtraction at `0x152e378` does not perform a general modulo. The three LEA/shift sequences multiply by 80 modulo 2^64. The zero-count arm skips loading C and H. There are {len(r['callees'])} callees, including tail transfers, and no indirect dispatch in this body.

| ELF VA | Bytes | Decoded operation |
| --- | --- | --- |
{rows}

A full `.text` byte scan for `e8` and `e9` plus signed rel32 yields {len(r['direct_rel32_candidates'])} candidate sites: {callers}. Both are direct call opcodes, in FDEs `0x14f7200..0x14f8469` and `0x14f9dd0..0x14fabb0` respectively, with local disassembly confirming instruction starts. This byte scan includes possible embedded-data/overlapping false positives and excludes indirect calls and transfers into the body; it is not reachability or a complete call graph. Caller ownership is not identified. No callee behavior is bound.

## Reproduce and controls

Static only; Python 3.10+ stdlib, run from repository root. The producer authenticates the whole artifact before extraction and scans the specified complete `.text` byte interval, without executing it. GNU readelf/objdump 2.44 were used independently for focused FDE/caller inspection, not by the producer or tests. Analysis is complete only for this body and the specified byte scan; no normalization masks or binary comparisons were applied.

```sh
python3 tools/node115_two_span_projection.py --out research/work-items/RE-001-node115-two-span-projection/
python3 -m unittest tests.test_node115_two_span_projection -v
python3 research/work-items/RE-001-node115-two-span-projection/verify.py
make verify
make catalogue-check
```

Novelty before analysis: `rg -i '152e360|22209376' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt` returned no matches (exit 1). This includes both hex and decimal start; there are no callees to check. The catalogue seed record contains no inferred node #115 reference-address seeds. `make doctor` and `make verify` passed before selection.

The tests exercise instruction and FDE corruption, wrong full-file digest, a redirected direct call, the README counts against JSON, and boundary vectors based on the decoded operations. The independent model is a statement of the byte-level relation, not target execution or evidence of a recovered original API.

## Limits and next step

Original name, owner, collection type, allocation validity, callers' full behavior and first-party attribution remain unknown. No Rust implementation, source build, byte comparison, whole-node behavior or progress gate is claimed. Next, trace the two caller FDEs and their input construction to establish whether the four addresses actually delimit ring segments in a first-party path.
'''

VERIFY = '''#!/usr/bin/env python3
"""Verify the packet's exact file whitelist and SHA-256 manifest."""
import hashlib
from pathlib import Path

p = Path(__file__).resolve().parent
names = ("README.md", "records.json", "verify.py")
lines = (p / "MANIFEST.sha256").read_text().splitlines()
expected = [hashlib.sha256((p / n).read_bytes()).hexdigest() + "  " + n for n in names]
if lines != expected or {x.name for x in p.iterdir()} != set(names) | {"MANIFEST.sha256"}:
    raise SystemExit("Packet whitelist or manifest mismatch")
print("Packet whitelist and SHA-256 manifest OK")
'''


def produce(out, target=TARGET):
    _exact_path_or_text(out, "out")
    _exact_path_or_text(target, "target")
    with open(target, 'rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        r = collect(data)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    files = {'README.md': readme(r), 'records.json': json.dumps(r, indent=2) + '\n', 'verify.py': VERIFY}
    for name, content in files.items():
        (out / name).write_text(content, encoding='utf-8')
    manifest = ''.join(hashlib.sha256(files[n].encode()).hexdigest() + '  ' + n + '\n' for n in files)
    (out / 'MANIFEST.sha256').write_text(manifest, encoding='utf-8')
    return r


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    result = produce(args.out)
    print('Bound %#x: %d bytes, %d instructions, %d rel32 candidates' %
          (START, result['window']['size'], len(result['instructions']), len(result['direct_rel32_candidates'])))
