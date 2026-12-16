#!/usr/bin/env python3
"""Bind a bounded chain walk from node #115 without executing it."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-node115-budgeted-chain'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x35bd510, 0x35bd563
FDE, CIE = 0xddd718, 0xca6ed8
TEXT_START, TEXT_END, TEXT_OFFSET = 0x1419300, 0x63f0a00, 0x1418300
# Every byte of the body is consumed as one strictly checked x86-64 instruction.
FORMS = [
 ('4889f8', 'mov rax,rdi'),
 ('6683beca02000000', 'cmp word [rsi+0x2ca],0'),
 ('751c', 'jne 0x35bd539'), ('0f1f00', 'nop [rax]'),
 ('4885d2', 'test rdx,rdx'), ('742a', 'je 0x35bd54f'),
 ('488bb6d0020000', 'mov rsi,[rsi+0x2d0]'), ('48ffca', 'dec rdx'),
 ('6683beca02000000', 'cmp word [rsi+0x2ca],0'),
 ('74e7', 'je 0x35bd520'), ('48897008', 'mov [rax+8],rsi'),
 ('48895010', 'mov [rax+0x10],rdx'),
 ('48c7401800000000', 'mov qword [rax+0x18],0'),
 ('31c9', 'xor ecx,ecx'), ('488908', 'mov [rax],rcx'), ('c3', 'ret'),
 ('48897008', 'mov [rax+8],rsi'), ('0f57c0', 'xorps xmm0,xmm0'),
 ('0f114010', 'movups [rax+0x10],xmm0'), ('b901000000', 'mov ecx,1'),
 ('488908', 'mov [rax],rcx'), ('c3', 'ret')]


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
    _exact_int(CIE, "cie", 1 << 512, -(1 << 512))
    _exact_int(END, "end", 1 << 512, -(1 << 512))
    _exact_int(FDE, "fde", 1 << 512, -(1 << 512))
    _exact_list(FORMS, "forms")
    _exact_pinned(FORMS, "forms")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 512, -(1 << 512))
    _exact_int(TEXT_OFFSET, "text offset", 1 << 512, -(1 << 512))
    _exact_int(TEXT_START, "text start", 1 << 512, -(1 << 512))

def decode(body):
    _exact_image_data(body, "body")
    pos, rows = 0, []
    branches = {2: 0x35bd539, 5: 0x35bd54f, 9: 0x35bd520}
    for i, (encoding, operation) in enumerate(FORMS):
        ins = bytes.fromhex(encoding)
        if body[pos:pos+len(ins)] != ins:
            raise ValueError('unexpected instruction at %#x' % (START + pos))
        if i in branches and START + pos + 2 + struct.unpack('b', ins[1:])[0] != branches[i]:
            raise ValueError('branch target mismatch')
        rows.append({'address': START + pos, 'bytes': ins.hex(), 'operation': operation})
        pos += len(ins)
    if pos != len(body):
        raise ValueError('instruction coverage mismatch')
    return rows


def frame(fde, cie):
    _exact_image_data(fde, "fde")
    _exact_image_data(cie, "cie")
    if cie != bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'):
        raise ValueError('unexpected CIE')
    if len(fde) != 20:
        raise ValueError('unexpected FDE length')
    length, delta, rel, size = struct.unpack_from('<IIiI', fde)
    if (length, FDE+4-delta, FDE+8+rel, size, fde[16:]) != (16, CIE, START, END-START, b'\0'*4):
        raise ValueError('unexpected FDE')
    return {'fde_va': FDE, 'fde_file_offset': FDE, 'fde_bytes': fde.hex(),
            'cie_va': CIE, 'cie_file_offset': CIE, 'cie_bytes': cie.hex(),
            'augmentation': 'zR', 'lsda': None}


def target(site, ins):
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_image_data(ins, "ins")
    if len(ins) != 5 or ins[0] not in (0xe8, 0xe9):
        raise ValueError('not rel32 call or jump')
    return site + 5 + struct.unpack_from('<i', ins, 1)[0]


def check_call(site, ins):
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_image_data(ins, "ins")
    if target(site, ins) != START:
        raise ValueError('wrong call target')


def scan(data):
    _exact_image_data(data, "data")
    result = []
    lo, hi = TEXT_OFFSET, TEXT_OFFSET + TEXT_END - TEXT_START
    for op in (b'\xe8', b'\xe9'):
        pos = lo
        while True:
            pos = data.find(op, pos, hi-4)
            if pos < 0:
                break
            va = TEXT_START + pos - lo
            ins = data[pos:pos+5]
            if target(va, ins) == START:
                result.append({'site': va, 'opcode': op.hex(), 'bytes': ins.hex(), 'target': START})
            pos += 1
    result.sort(key=lambda x: x['site'])
    if [(x['site'], x['opcode']) for x in result] != [(0x3d6ec82, 'e8')]:
        raise ValueError('unexpected direct reference census')
    return result


def decode_context(raw):
    _exact_image_data(raw, "raw")
    forms = [
        ('488b7508', 'mov rsi,[rbp+8]'), ('4885f6', 'test rsi,rsi'),
        ('0f849c000000', 'je 0x3d6ed12'), ('488b5510', 'mov rdx,[rbp+0x10]'),
        ('b901000000', 'mov ecx,1'), ('4c89ef', 'mov rdi,r13')]
    pos, rows = 0, []
    for encoding, operation in forms:
        ins = bytes.fromhex(encoding)
        if raw[pos:pos+len(ins)] != ins:
            raise ValueError('caller instruction mismatch')
        if ins[:2] == b'\x0f\x84' and 0x3d6ec69+pos+6+struct.unpack_from('<i', ins, 2)[0] != 0x3d6ed12:
            raise ValueError('caller branch target mismatch')
        rows.append({'address': 0x3d6ec69+pos, 'bytes': ins.hex(), 'operation': operation})
        pos += len(ins)
    if pos != len(raw):
        raise ValueError('caller instruction coverage mismatch')
    return rows


def sections(data):
    _exact_image_data(data, "data")
    if data[:16] != bytes.fromhex('7f454c46020101000000000000000000'):
        raise ValueError('unsupported ELF')
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    if size != 64 or names >= count or offset+size*count > len(data):
        raise ValueError('invalid section table')
    hdrs = [struct.unpack_from('<IIQQQQIIQQ', data, offset+i*size) for i in range(count)]
    table = hdrs[names]
    strings = data[table[4]:table[4]+table[5]]
    found = {}
    for h in hdrs:
        if h[0] >= len(strings):
            raise ValueError('bad section name')
        end = strings.find(b'\0', h[0])
        if end < 0:
            raise ValueError('unterminated section name')
        name = strings[h[0]:end]
        if name in (b'.text', b'.eh_frame'):
            if name in found:
                raise ValueError('duplicate section')
            found[name] = h
    if set(found) != {b'.text', b'.eh_frame'}:
        raise ValueError('missing section')
    if found[b'.text'][2:6] != (6, TEXT_START, TEXT_OFFSET, TEXT_END-TEXT_START):
        raise ValueError('unexpected text geometry')
    if found[b'.eh_frame'][3:6] != (CIE, CIE, 0x77137c):
        raise ValueError('unexpected frame geometry')


def inspect(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 size or digest mismatch')
    sections(data)
    body = data[START-0x1000:END-0x1000]
    walk = decode(body)
    unwind = frame(data[FDE:FDE+20], data[CIE:CIE+24])
    padding = data[END-0x1000:0x35bd570-0x1000]
    if padding != b'\xcc'*13:
        raise ValueError('padding mismatch')
    next_fde = data[FDE+20:FDE+20+76]
    length, delta, rel, extent = struct.unpack_from('<IIiI', next_fde)
    if (length, FDE+24-delta, FDE+28+rel, extent) != (72, CIE, 0x35bd570, 0xe3):
        raise ValueError('next FDE mismatch')
    refs = scan(data)
    context = bytes.fromhex('488b75084885f60f849c000000488b5510b9010000004c89ef')
    site = 0x3d6ec82
    context_walk = decode_context(data[site-0x1000-len(context):site-0x1000])
    check_call(site, data[site-0x1000:site-0x1000+5])
    caller_fde = 0x126017c
    caller_frame = data[caller_fde:caller_fde+84]
    length, delta, rel, extent = struct.unpack_from('<IIiI', caller_frame)
    if (length, caller_fde+4-delta, caller_fde+8+rel, extent) != (80, 0x103d604, 0x3d6e9d0, 0x3fd):
        raise ValueError('caller FDE mismatch')
    return {'target': {'sha256': SHA, 'size': len(data)},
            'window': {'start': START, 'end': END, 'file_offset': START-0x1000,
                       'size': len(body), 'body_sha256': hashlib.sha256(body).hexdigest(),
                       'body_hex': body.hex(), 'padding_hex': padding.hex(), 'next_fde_start': 0x35bd570,
                       'frame': unwind, 'next_fde_bytes': next_fde.hex()},
            'instructions': walk, 'callees': [],
            'direct_rel32_candidates': refs,
            'scan': {'start': TEXT_START, 'end': TEXT_END, 'method': 'every byte e8/e9 rel32'},
            'caller_context': {'start': 0x3d6ec69, 'bytes': context.hex(), 'instructions': context_walk,
                               'enclosing_fde_start': 0x3d6e9d0, 'enclosing_fde_end': 0x3d6edcd,
                               'fde_va': caller_fde, 'cie_va': 0x103d604, 'fde_bytes': caller_frame.hex()},
            'rule': {'flag_offset': 714, 'link_offset': 720, 'output_size': 32}}


def model(nodes, start, budget):
    """Model only valid, nonaliasing node/output memory; nodes map keys to (u16, next)."""
    _exact_dict(nodes, "nodes")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(budget, "budget", 1 << 512, -(1 << 512))
    _exact_tables()
    if type(budget) is not int:
        raise ValueError('budget is not a u64')
    # Budget arrives in rdx and is decremented as a qword
    # (dec rdx): read it at native qword width.
    budget &= (1 << 64) - 1
    current = start
    while True:
        flag, successor = nodes[current]
        if type(flag) is not int:
            raise ValueError('flag is not a u16')
        # cmp word [rsi+0x2ca],0 reads only the low word.
        flag &= 0xFFFF
        if flag:
            return (0, current, budget, 0)
        if budget == 0:
            return (1, current, 0, 0)
        current = successor
        budget -= 1


def generate(binary, out):
    _exact_path(binary, "binary")
    _exact_path(out, "out")
    _exact_tables()
    with binary.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = inspect(data)
    out.mkdir(parents=True, exist_ok=True)
    (out/'records.json').write_text(json.dumps(record, indent=2, sort_keys=True)+'\n', encoding='utf-8')
    for name in ('README.md', 'verify.py'):
        (out/name).write_bytes((PACKET/name).read_bytes())
    names = ('README.md', 'records.json', 'verify.py')
    (out/'MANIFEST.sha256').write_text(''.join(hashlib.sha256((out/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in names), encoding='ascii')


def main():
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, default=TARGET)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    generate(args.binary, args.out)


if __name__ == '__main__':
    main()
