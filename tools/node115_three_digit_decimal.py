#!/usr/bin/env python3
"""Regenerate one #115 instruction-bound decimal parser packet, without execution."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-three-digit-decimal'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x179b360, 0x179b3b5
FDE, CIE = 0xcd0138, 0xca6ed8
CALLER, CALL = 0x17985c0, 0x17989a6
CALLER_FDE, CALLER_CIE = 0x108281c, 0x103d604

# Every entry is an entire instruction, in order. Matching these exact
# encodings is deliberate: no guessed lengths or unsupported opcode forms.
OPS = [
 ('4883fe03', 'cmp rsi, 3'), ('7530', 'jne 0x179b396'),
 ('0fb60f', 'movzx ecx, byte [rdi]'), ('0fb64701', 'movzx eax, byte [rdi+1]'),
 ('04d0', 'add al, 0xd0'), ('0fb65702', 'movzx edx, byte [rdi+2]'),
 ('80c2d0', 'add dl, 0xd0'), ('8d71c6', 'lea esi, [rcx-58]'),
 ('4080fef7', 'cmp sil, 247'), ('400f92c6', 'setb sil'),
 ('3c0a', 'cmp al, 10'), ('400f93c7', 'setae dil'),
 ('80fa0a', 'cmp dl, 10'), ('410f93c0', 'setae r8b'),
 ('4108f8', 'or r8b, dil'), ('4108f0', 'or r8b, sil'),
 ('7403', 'je 0x179b399'), ('31c0', 'xor eax, eax'), ('c3', 'ret'),
 ('0fb6d2', 'movzx edx, dl'), ('80c1d0', 'add cl, 0xd0'),
 ('0fb6c9', 'movzx ecx, cl'), ('6bc964', 'imul ecx, ecx, 100'),
 ('0fb6c0', 'movzx eax, al'), ('01c0', 'add eax, eax'),
 ('8d0480', 'lea eax, [rax+rax*4]'), ('0fb6c0', 'movzx eax, al'),
 ('01c8', 'add eax, ecx'), ('01d0', 'add eax, edx'), ('c3', 'ret'),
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
    _exact_int(CALL, "call", 1 << 512, -(1 << 512))
    _exact_int(CALLER, "caller", 1 << 512, -(1 << 512))
    _exact_int(CALLER_CIE, "caller cie", 1 << 512, -(1 << 512))
    _exact_int(CALLER_FDE, "caller fde", 1 << 512, -(1 << 512))
    _exact_int(CIE, "cie", 1 << 512, -(1 << 512))
    _exact_int(END, "end", 1 << 512, -(1 << 512))
    _exact_int(FDE, "fde", 1 << 512, -(1 << 512))
    _exact_list(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")

def decode(body):
    """Strictly decode exactly this x86-64 subset and validate both branch edges."""
    if type(body) not in (bytes, bytearray, memoryview):
        raise ValueError("body must be an exact bytes-like buffer")
    rows, pos = [], 0
    for expected, text in OPS:
        n = len(expected) // 2
        b = body[pos:pos+n]
        if b.hex() != expected:
            raise ValueError(f'instruction encoding mismatch at {START+pos:#x}')
        row = {'va': START + pos, 'bytes': b.hex(), 'instruction': text}
        if b[0] in (0x75, 0x74) and len(b) == 2:
            target = START + pos + 2 + struct.unpack('b', b[1:])[0]
            if target not in (0x179b396, 0x179b399):
                raise ValueError('unexpected branch destination')
            row['target'] = target
        rows.append(row)
        pos += n
    if pos != len(body) or pos != END-START:
        raise ValueError('body extent mismatch')
    return rows


def parse_sections(d):
    _exact_image_data(d, "d")
    if d[:16] != b'\x7fELF\x02\x01\x01' + b'\0'*9 or struct.unpack_from('<H', d, 18)[0] != 62:
        raise ValueError('not x86-64 ELF64 little-endian')
    shoff = struct.unpack_from('<Q', d, 40)[0]
    entsize, count, names_index = struct.unpack_from('<HHH', d, 58)
    if entsize != 64 or not 0 < names_index < count or shoff + entsize*count > len(d):
        raise ValueError('invalid section table')
    entries = [struct.unpack_from('<IIQQQQIIQQ', d, shoff+i*64) for i in range(count)]
    ns = entries[names_index]
    names = d[ns[4]:ns[4]+ns[5]]
    result = {}
    for e in entries:
        if e[0] >= len(names):
            raise ValueError('invalid section name')
        stop = names.find(b'\0', e[0])
        if stop < 0:
            raise ValueError('unterminated section name')
        name = names[e[0]:stop].decode('ascii')
        if name in ('.text', '.eh_frame'):
            if name in result or e[4]+e[5] > len(d):
                raise ValueError('duplicate or truncated section')
            result[name] = {'address': e[3], 'offset': e[4], 'size': e[5], 'flags': e[2]}
    if set(result) != {'.text', '.eh_frame'}:
        raise ValueError('missing sections')
    text = result['.text']
    if (text['address'], text['offset'], text['size'], text['flags']) != (0x1419300, 0x1418300, 0x4fd7700, 6):
        raise ValueError('unexpected text mapping')
    if result['.eh_frame']['address'] != result['.eh_frame']['offset']:
        raise ValueError('unexpected frame mapping')
    return result


def section_bytes(d, sec, va, size):
    _exact_image_data(d, "d")
    _exact_dict(sec, "sec")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    off = sec['offset'] + va - sec['address']
    if size < 0 or va < sec['address'] or off + size > sec['offset'] + sec['size']:
        raise ValueError('range outside section')
    return bytes(d[off:off+size])


def check_frame(raw, va, cie, start, end, lsda=None):
    _exact_image_data(raw, "raw")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(cie, "cie", 1 << 512, -(1 << 512))
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    if lsda is not None:
        _exact_int(lsda, "lsda", 1 << 512, -(1 << 512))
    if len(raw) < 17:
        raise ValueError('short FDE')
    length, delta, rel, extent = struct.unpack_from('<IIiI', raw)
    if len(raw) != length + 4 or va + 4 - delta != cie or va + 8 + rel != start or start + extent != end:
        raise ValueError('FDE identity or range changed')
    aug = raw[16]
    if lsda is None:
        if aug != 0:
            raise ValueError('unexpected FDE augmentation')
    elif aug != 4 or va + 17 + struct.unpack_from('<i', raw, 17)[0] != lsda:
        raise ValueError('FDE LSDA changed')
    return {'va': va, 'file_offset': va, 'cie_va': cie, 'start': start, 'end': end,
            'lsda': lsda, 'raw_hex': raw.hex()}


def check_call(b):
    _exact_image_data(b, "b")
    if len(b) != 23 or b[0] != 0xe8 or b[5:] != bytes.fromhex('6685c00f84e9fcffff6641890641c6464007'):
        raise ValueError('caller instruction sequence changed')
    target = CALL + 5 + struct.unpack_from('<i', b, 1)[0]
    branch = CALL + 14 + struct.unpack_from('<i', b, 10)[0]
    if target != START or branch != 0x179869d:
        raise ValueError('caller target changed')
    return {'site': CALL, 'opcode': 'e8', 'target': target, 'bytes': b.hex(),
            'instructions': [
                {'va': CALL, 'bytes': b[:5].hex(), 'instruction': 'call 0x179b360'},
                {'va': CALL+5, 'bytes': b[5:8].hex(), 'instruction': 'test ax, ax'},
                {'va': CALL+8, 'bytes': b[8:14].hex(), 'instruction': 'je 0x179869d'},
                {'va': CALL+14, 'bytes': b[14:18].hex(), 'instruction': 'mov word [r14], ax'},
                {'va': CALL+18, 'bytes': b[18:23].hex(), 'instruction': 'mov byte [r14+0x40], 7'},
            ], 'zero_branch_target': branch, 'enclosing_fde_start': CALLER}


def model(length, data):
    """Value rule for readable three-byte inputs; invalid length reads no data."""
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    if length == 3:
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be an exact bytes-like buffer")
    _exact_tables()
    if length != 3:
        return 0
    if len(data) < 3:
        raise ValueError('three readable bytes required')
    a, b, c = data[:3]
    if not (49 <= a <= 57 and 48 <= b <= 57 and 48 <= c <= 57):
        return 0
    return 100*(a-48) + 10*(b-48) + c-48


def analyze(d):
    _exact_image_data(d, "d")
    _exact_tables()
    sections = parse_sections(d)
    t, eh = sections['.text'], sections['.eh_frame']
    body = section_bytes(d, t, START, END-START)
    instructions = decode(body)
    cie_raw = section_bytes(d, eh, CIE, 24)
    if cie_raw.hex() != '1400000000000000017a5200017810011b0c070890010000':
        raise ValueError('CIE changed')
    frame = check_frame(section_bytes(d, eh, FDE, 20), FDE, CIE, START, END)
    caller_cie_raw = section_bytes(d, eh, CALLER_CIE, 32)
    if caller_cie_raw.hex() != '1c00000000000000017a504c5200017810079b11244b051b1b0c070890010000':
        raise ValueError('caller CIE changed')
    caller_frame = check_frame(section_bytes(d, eh, CALLER_FDE, 84), CALLER_FDE, CALLER_CIE, CALLER, 0x1798ad5, 0x19fe58)
    caller_frame['cie_raw_hex'] = caller_cie_raw.hex()
    caller = check_call(section_bytes(d, t, CALL, 23))
    padding = section_bytes(d, t, END, 11)
    if padding != b'\xcc'*11:
        raise ValueError('padding changed')
    # Scan every byte position, including unaligned false-positive candidates.
    # Search mmap directly to avoid a second 84 MB text copy.
    hits = []
    lo, hi = t['offset'], t['offset'] + t['size']
    for opcode in (0xe8, 0xe9):
        p = lo
        while True:
            p = d.find(bytes([opcode]), p, hi - 4)
            if p < 0:
                break
            va = t['address'] + p - lo
            if va + 5 + struct.unpack_from('<i', d, p+1)[0] == START:
                hits.append({'site': va, 'opcode': f'{opcode:02x}'})
            p += 1
    hits.sort(key=lambda x: x['site'])
    if hits != [{'site': CALL, 'opcode': 'e8'}]:
        raise ValueError('unexpected full-text rel32 candidate census')
    return {
        'target_sha256': SHA,
        'target_size': len(d),
        'coordinate_system': 'ELF virtual addresses; section-derived file offsets',
        'text': t,
        'function': {'start': START, 'end': END, 'file_offset': t['offset'] + START-t['address'],
                     'body_sha256': hashlib.sha256(body).hexdigest(), 'body_hex': body.hex(),
                     'fde': frame, 'cie_raw_hex': cie_raw.hex(), 'instructions': instructions,
                     'padding_hex': padding.hex()},
        'callees': [], 'rel32_candidates': hits, 'confirmed_caller': caller, 'caller_fde': caller_frame,
        'counts': {'function_bytes': len(body), 'instructions': len(instructions),
                   'return_count': sum(row['instruction'] == 'ret' for row in instructions),
                   'callee_count': sum(row['instruction'].startswith(('call ', 'jmp ')) for row in instructions),
                   'rel32_candidates': len(hits), 'confirmed_direct_callers': int(caller['target'] == START),
                   'padding_bytes': len(padding)},
    }


def manifest(record_bytes):
    _exact_image_data(record_bytes, "record_bytes")
    entries = [('README.md', (PACKET/'README.md').read_bytes()), ('records.json', record_bytes),
               ('verify.py', (PACKET/'verify.py').read_bytes()),
               ('../../../tools/node115_three_digit_decimal.py', Path(__file__).read_bytes()),
               ('../../../tests/test_node115_three_digit_decimal.py', (ROOT/'tests/test_node115_three_digit_decimal.py').read_bytes())]
    return ''.join(f'{hashlib.sha256(value).hexdigest()}  {name}\n' for name, value in entries)


def generate(target, out):
    _exact_path(target, "target")
    _exact_path(out, "out")
    _exact_tables()
    with open(target, 'rb') as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            if hashlib.sha256(data).hexdigest() != SHA:
                raise ValueError('node #115 digest mismatch')
            records = analyze(data)
    raw = (json.dumps(records, indent=2) + '\n').encode()
    out.mkdir(parents=True, exist_ok=True)
    (out/'records.json').write_bytes(raw)
    (out/'MANIFEST.sha256').write_text(manifest(raw))
    return records


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=TARGET)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    result = generate(args.target, args.out)
    print(json.dumps(result['counts'], sort_keys=True))


if __name__ == '__main__':
    main()
