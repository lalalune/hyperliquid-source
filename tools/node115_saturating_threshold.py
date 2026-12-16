#!/usr/bin/env python3
"""Regenerate one static, authenticated node #115 function-bind packet."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x55ff9e0, 0x55ffa44
TEXT_START, TEXT_END, TEXT_OFFSET = 0x1419300, 0x63f0a00, 0x1418300
FDE, CIE = 0xf86fb8, 0xca6ed8
BODY_SHA = 'c7eae84020e629ae599eb400ad0d31b78d3a037651d47d2cdc3ce4a83995acf0'
CALLERS = (0x517adc5, 0x517b61d, 0x57ca47b, 0x57ca990)
CALLER_CONTEXTS = (('488b7c2448', 'mov rdi, [rsp+0x48]', '440a7424160f94c13c02', 'or r14b, [rsp+0x16]; sete cl; cmp al, 2'),
                   ('4c89ef', 'mov rdi, r13', '400a6c240e0f94c13c02', 'or bpl, [rsp+0xe]; sete cl; cmp al, 2'),
                   ('488b7c2410', 'mov rdi, [rsp+0x10]', '3c02', 'cmp al, 2'),
                   ('4889df', 'mov rdi, rbx', '3c02', 'cmp al, 2'))
CALLER_FDES = ((0x132785c, 0x517a670, 0x517af4d), (0xf58b04, 0x517af50, 0x517b75d), (0x1376b58, 0x57c9f60, 0x57ca54e), (0xf92e30, 0x57ca550, 0x57caa3a))
# Exact supported encodings. Fixed memory offsets and register operands are part
# of the instruction decoder's contract; branches are decoded separately.
OPS = {
 '8b4760': 'mov eax, dword [rdi+0x60]',
 '488b4f28': 'mov rcx, qword [rdi+0x28]',
 '3b8794420000': 'cmp eax, dword [rdi+0x4294]',
 '0f9cc0': 'setl al (signed less)',
 '8b4764': 'mov eax, dword [rdi+0x64]',
 '3b8798420000': 'cmp eax, dword [rdi+0x4298]',
 '0f92c0': 'setb al (unsigned less)',
 '8b4768': 'mov eax, dword [rdi+0x68]',
 '3b879c420000': 'cmp eax, dword [rdi+0x429c]',
 '84c0': 'test al, al',
 'b002': 'mov al, 2',
 '483b8f28420000': 'cmp rcx, qword [rdi+0x4228]',
 '488b4710': 'mov rax, qword [rdi+0x10]',
 '4889c2': 'mov rdx, rax',
 '4881ea78ecffff': 'sub rdx, sign-extended -5000',
 '480588130000': 'add rax, 5000',
 '48c7c2ffffffff': 'mov rdx, -1',
 '480f43d0': 'cmovae rdx, rax',
 '4839d1': 'cmp rcx, rdx',
 '0f93c0': 'setae al (unsigned greater or equal)',
 'c3': 'ret',
}
BRANCH = {0x75:'jne', 0x73:'jae', 0x72:'jb', 0xeb:'jmp'}
# Strict instruction order also ensures this decoder cannot silently reinterpret
# padding or an unexpected but individually valid encoding as this function.
SEQUENCE = ['8b4760','488b4f28','3b8794420000','0f9cc0','75','8b4764',
 '3b8798420000','0f92c0','75','8b4768','3b879c420000','73','eb',
 '84c0','75','b002','483b8f28420000','73','488b4710','4889c2',
 '4881ea78ecffff','72','480588130000','48c7c2ffffffff','480f43d0',
 '4839d1','0f93c0','c3']
BRANCH_TARGETS = [0x55ffa0d,0x55ffa0d,0x55ffa11,0x55ffa1c,
                  0x55ffa1c,0x55ffa43,0x55ffa3d]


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
    _exact_str(BODY_SHA, "body sha")
    _exact_dict(BRANCH, "branch")
    _exact_pinned(BRANCH, "branch")
    _exact_list(BRANCH_TARGETS, "branch targets")
    _exact_pinned(BRANCH_TARGETS, "branch targets")
    _exact_tuple(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_tuple(CALLER_CONTEXTS, "caller contexts")
    _exact_pinned(CALLER_CONTEXTS, "caller contexts")
    _exact_tuple(CALLER_FDES, "caller fdes")
    _exact_pinned(CALLER_FDES, "caller fdes")
    _exact_int(CIE, "cie", 1 << 512, -(1 << 512))
    _exact_int(END, "end", 1 << 512, -(1 << 512))
    _exact_int(FDE, "fde", 1 << 512, -(1 << 512))
    _exact_dict(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_path(ROOT, "root")
    _exact_list(SEQUENCE, "sequence")
    _exact_pinned(SEQUENCE, "sequence")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 512, -(1 << 512))
    _exact_int(TEXT_OFFSET, "text offset", 1 << 512, -(1 << 512))
    _exact_int(TEXT_START, "text start", 1 << 512, -(1 << 512))
    _exact_str(VERIFY_SCRIPT, "verify script")

def decode(body):
    if type(body) not in (bytes, bytearray, memoryview):
        raise ValueError("body must be an exact bytes-like buffer")
    pos = 0
    rows, targets = [], []
    for spec in SEQUENCE:
        raw = bytes.fromhex(spec)
        va = START + pos
        if len(raw) == 1 and raw[0] in BRANCH:
            if len(body) < pos + 2 or body[pos] != raw[0]:
                raise ValueError('unsupported branch encoding')
            disp = struct.unpack_from('<b', body, pos + 1)[0]
            target = va + 2 + disp
            targets.append(target)
            inst = bytes(body[pos:pos+2])
            description = f'{BRANCH[raw[0]]} {target:#x}'
        else:
            if bytes(body[pos:pos+len(raw)]) != raw:
                raise ValueError('unsupported instruction encoding')
            inst, description = raw, OPS[spec]
        rows.append({'address':va, 'bytes':inst.hex(), 'instruction':description})
        pos += len(inst)
    if pos != len(body) or targets != BRANCH_TARGETS:
        raise ValueError('instruction extent or branch target changed')
    if any(t not in {r['address'] for r in rows} for t in targets):
        raise ValueError('branch into instruction')
    return rows


def frame(data):
    _exact_image_data(data, "data")
    # Exact CIE and FDE, including augmentation and unwind program. These
    # section virtual addresses equal file offsets in this particular ELF.
    if bytes(data[CIE:CIE+24]).hex() != '1400000000000000017a5200017810011b0c070890010000':
        raise ValueError('CIE changed')
    b = bytes(data[FDE:FDE+20])
    if len(b) != 20:
        raise ValueError('truncated FDE')
    length, delta, rel, size = struct.unpack_from('<IIiI', b)
    if (length, FDE+4-delta, FDE+8+rel, size, b[16:]) != (16,CIE,START,END-START,b'\0\0\0\0'):
        raise ValueError('FDE changed')
    return {'fde_address':FDE, 'fde_file_offset':FDE, 'cie_address':CIE,
            'cie_file_offset':CIE, 'cie_augmentation':'zR',
            'fde_bytes':b.hex(), 'cie_bytes':bytes(data[CIE:CIE+24]).hex(), 'lsda':None}


def check_call(site, raw):
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_image_data(raw, "raw")
    if len(raw) != 5 or raw[0] != 0xe8 or site + 5 + struct.unpack_from('<i',raw,1)[0] != START:
        raise ValueError('caller target changed')
    return {'site':site, 'bytes':bytes(raw).hex(), 'opcode':'call rel32', 'target':START}


def census(data):
    _exact_image_data(data, "data")
    found = []
    end = TEXT_OFFSET + TEXT_END - TEXT_START
    for opcode in (b'\xe8', b'\xe9'):
        pos = TEXT_OFFSET
        while True:
            pos = data.find(opcode, pos, end-4)
            if pos < 0:
                break
            site = TEXT_START + pos - TEXT_OFFSET
            if site + 5 + struct.unpack_from('<i',data,pos+1)[0] == START:
                found.append((site, bytes(data[pos:pos+5])))
            pos += 1
    found.sort()
    if tuple(site for site, _ in found) != CALLERS:
        raise ValueError('rel32 census changed')
    rows = []
    for (site, raw), (fde, start, end_va), (before_hex, before_desc, after_hex, after_desc) in zip(found, CALLER_FDES, CALLER_CONTEXTS):
        header = bytes(data[fde:fde+16])
        length, delta, rel, extent = struct.unpack('<IIiI', header)
        if fde+8+rel != start or start+extent != end_va or not start <= site < end_va:
            raise ValueError('caller FDE changed')
        before, after = bytes.fromhex(before_hex), bytes.fromhex(after_hex)
        offset = site-0x1000
        if bytes(data[offset-len(before):offset]) != before or bytes(data[offset+5:offset+5+len(after)]) != after:
            raise ValueError('caller context instruction changed')
        row = check_call(site, raw)
        row.update({'before_bytes':before_hex, 'before_instruction':before_desc,
                    'after_bytes':after_hex, 'after_instructions':after_desc})
        row.update({'caller_fde':fde, 'caller_cie':fde+4-delta,
                    'caller_start':start, 'caller_end':end_va, 'fde_header':header.hex()})
        rows.append(row)
    return rows


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 digest mismatch')
    off = TEXT_OFFSET + START-TEXT_START
    body = bytes(data[off:off+END-START])
    instructions = decode(body)
    if hashlib.sha256(body).hexdigest() != BODY_SHA:
        raise ValueError('body digest mismatch')
    pad = bytes(data[off+len(body):off+len(body)+12])
    if pad != b'\xcc'*12:
        raise ValueError('padding changed')
    loc_site, loc = 0x517ac9f, 0x64768a8
    lea = bytes(data[loc_site-0x1000:loc_site-0x1000+7])
    if lea[:3] != bytes.fromhex('488d3d') or loc_site+7+struct.unpack_from('<i',lea,3)[0] != loc:
        raise ValueError('caller Location reference changed')
    relocation = bytes(data[0xa29d8:0xa29d8+24])
    if struct.unpack('<QQq',relocation) != (loc,8,0x437df7):
        raise ValueError('Location relocation changed')
    location = bytes(data[loc-0x2000:loc-0x2000+24])
    if struct.unpack('<QQII',location) != (0,19,163,38) or bytes(data[0x437df7:0x437df7+19]) != b'l1/src/perp_meta.rs':
        raise ValueError('Location metadata changed')
    context = {'caller_fde_start':0x517a670, 'location_site':loc_site,
               'location_lea_bytes':lea.hex(), 'location_address':loc,
               'relocation_file_offset':0xa29d8, 'relocation_bytes':relocation.hex(),
               'path':'l1/src/perp_meta.rs', 'path_address':0x437df7,
               'location_file_offset':loc-0x2000, 'location_bytes':location.hex(),
               'line':163, 'column':38}
    return {'target_sha256':SHA, 'target_size':len(data), 'caller_context':context,
      'window':{'start':START,'end':END,'size':len(body),'file_offset':off,
                'sha256':BODY_SHA,'padding_hex':pad.hex()},
      'frame':frame(data), 'instructions':instructions, 'callees':[],
      'rel32_census':{'range_start':TEXT_START,'range_end':TEXT_END,
                     'method':'all byte offsets: e8/e9 followed by signed rel32',
                     'sites':census(data)}}


def model(first, second, tick, base, cutoff):
    """Machine-level normal-return relation; words are unsigned raw bit patterns."""
    if type(first) not in (list, tuple):
        raise ValueError("first must be an exact list or tuple")
    for _e in first:
        _exact_int(_e, "first entry", 1 << 512, -(1 << 512))
    if type(second) not in (list, tuple):
        raise ValueError("second must be an exact list or tuple")
    for _e in second:
        _exact_int(_e, "second entry", 1 << 512, -(1 << 512))
    _exact_int(tick, "tick", 1 << 512, -(1 << 512))
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(cutoff, "cutoff", 1 << 512, -(1 << 512))
    _exact_tables()
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (*first,*second,tick,base,cutoff)):
        raise ValueError('out of range')
    # Tuple fields are dwords (mov eax,dword [rdi+0x60] etc.) and
    # tick/base/cutoff are qwords (mov rcx,[rdi+0x28] / mov rax,[rdi+0x10]):
    # read each at its native width.
    first = tuple(x & 0xFFFFFFFF for x in first)
    second = tuple(x & 0xFFFFFFFF for x in second)
    tick, base, cutoff = tick & (2**64-1), base & (2**64-1), cutoff & (2**64-1)
    signed = lambda x: x if x < 2**31 else x-2**32
    left = (signed(first[0]), first[1], first[2])
    right = (signed(second[0]), second[1], second[2])
    if left >= right and tick >= cutoff:
        return 2
    return int(tick >= min(base+5000, 2**64-1))


def readme(r):
    _exact_dict(r, "r")
    w, f, rows, sites = r['window'], r['frame'], r['instructions'], r['rel32_census']['sites']
    walk = '\n'.join(f"| `0x{x['address']:x}` | `{x['bytes']}` | {x['instruction']} |" for x in rows)
    callers = ', '.join(f"`0x{x['site']:x}`" for x in sites)
    return f'''# RE-001: node #115 lexicographic and saturating threshold

- Component: RE-001 function map; candidate first-party context, not a subsystem claim.
- Target: node #115, SHA-256 `{SHA}`; source baseline `8fd8db680ec4bfef40996e5616bce3d5156d0b86`. No upstream source revision is asserted.
- Bounded question: what does the complete leaf at `0x{START:x}` return from its input fields?
- Scope: one function, no execution of the captured executable; observation and arithmetic inference only. No progress gate requested.

**Answer.** Read 32-bit fields A at offsets `+0x60,+0x64,+0x68` and B at `+0x4294,+0x4298,+0x429c`. Compare their triples lexicographically, treating the first field as signed and the other two as unsigned. Let T, X and C be unsigned 64-bit fields at `+0x28`, `+0x10` and `+0x4228`. If A is greater than or equal to B and T >= C, AL is 2. Otherwise AL is 1 if T >= min(X + 5000, 2^64 - 1), and 0 otherwise. This is conditional on valid readable input memory. Only AL is claimed; upper return-register bits are not uniformly defined.

## Evidence and interpretation

All addresses are original ELF virtual addresses, half-open. The window `0x{w['start']:x}..0x{w['end']:x}` is {w['size']} bytes, file offset `0x{w['file_offset']:x}`, SHA-256 `{w['sha256']}`. Its FDE at VA/file offset `0x{f['fde_address']:x}` references CIE `0x{f['cie_address']:x}` (`zR`, no LSDA). FDE and CIE bytes are in records.json. The following {len(bytes.fromhex(w['padding_hex']))} bytes are INT3 padding; this and the terminating return support the FDE extent, but unwind information alone is not a proof of universal function boundaries.

The {len(rows)} instructions below cover every body byte. SETL uses signed flags from the first comparison; SETB and JAE use unsigned flags for the remaining fields. The first two JNEs consume the flags of CMP because SETcc does not modify flags. For X below `2^64-5000`, subtracting sign-extended -5000 wraps to X+5000 and sets borrow; at or above that boundary, the ADD/CMOVAE pair selects the sum if no carry, otherwise `UINT64_MAX`. The final unsigned comparison includes equality. No call or indirect transfer occurs inside the body: callee count {len(r['callees'])}.

| VA | Bytes | Strict decoded instruction |
| --- | --- | --- |
{walk}

The complete `.text` byte-offset scan for `e8`/`e9` followed by signed rel32 finds {len(sites)} candidate sites: {callers}; all {len(sites)} have opcode `e8`. Strictly decoded adjacent instructions support instruction boundaries, but the scan can include incidental byte patterns and cannot find indirect calls, alternate encodings, or prove reachability. The site `0x517adc5` lies in the FDE beginning `0x517a670`, whose LEA at `0x517ac9f` references Location `0x64768a8`; its relative relocation points to `l1/src/perp_meta.rs`, line 163, column 38. The LEA, metadata and relocation bytes are validated and recorded in JSON. This caller association does not name this leaf or prove ownership. The remaining sites' context is not semantically closed. No call-target normalization was applied.

## Reproduce and controls

From the repository root, Python 3.10+ stdlib and the authenticated artifact are required. This run used Python 3.13.5 on Linux x86-64; GNU objdump 2.44 was used only for exploratory cross-checking. REA was unavailable because the pinned local package was absent; no installation was attempted. Generation is deterministic, static, and validates the full artifact digest before analysis or writing. `records.json` stores semantic instruction and caller records. `verify.py` checks an exact packet-file whitelist and SHA-256 manifest. The model is independently authored from this walk, not recovered source.

```sh
python3 tools/node115_saturating_threshold.py --out research/work-items/RE-001-node115-saturating-threshold/
python3 -m unittest tests.test_node115_saturating_threshold -v
python3 research/work-items/RE-001-node115-saturating-threshold/verify.py
make verify
make catalogue-check
```

Novelty check before development: the combined hexadecimal and decimal search returned no matches (ripgrep exit 1):

```sh
rg -i '55ff9e0|90175968' research/ ../open_prs.txt ../merged_prs.txt ../closed_unmerged_prs.txt
```

Negative controls reject a wrong digest, altered instruction, changed branch, shifted FDE and changed direct-call target. Boundary vectors check signed versus unsigned ordering, equality, and saturation. These tests establish the local rule against decoded bytes, not a native execution comparison.

## Limitations and next step

No original Rust type, field name, units, protocol meaning, caller argument provenance, full caller behavior, relocation/data closure, ABI beyond the observed input register and AL, native behavior under invalid pointers, compiler provenance, independently built Rust or whole-node equivalence is claimed. There is no before/after binary comparison or normalization mask. The first-party path is a caller-context lead only. Next, trace the four callers' input construction to establish field meaning and whether the return values have a common protocol interpretation.
'''


VERIFY_SCRIPT = '#!/usr/bin/env python3\n"""Fail closed on packet file additions or changed content."""\nimport hashlib\nfrom pathlib import Path\n\nfolder = Path(__file__).resolve().parent\nexpected = {\'README.md\', \'records.json\', \'verify.py\', \'MANIFEST.sha256\'}\nif {p.name for p in folder.iterdir()} != expected:\n    raise SystemExit(\'packet whitelist mismatch\')\nlines = (folder/\'MANIFEST.sha256\').read_text().splitlines()\nexpected_files = (\'README.md\', \'records.json\', \'verify.py\')\nif len(lines) != len(expected_files):\n    raise SystemExit(\'manifest length mismatch\')\nfor line, name in zip(lines, expected_files):\n    digest, separator, filename = line.partition(\'  \')\n    if separator != \'  \' or filename != name or digest != hashlib.sha256((folder/name).read_bytes()).hexdigest():\n        raise SystemExit(\'manifest mismatch\')\nprint(\'Packet whitelist and manifest verified\')\n'


def emit(out, record):
    _exact_path(out, "out")
    _exact_dict(record, "record")
    out.mkdir(parents=True, exist_ok=True)
    (out/'records.json').write_text(json.dumps(record,indent=2)+'\n')
    (out/'README.md').write_text(readme(record))
    (out/'verify.py').write_text(VERIFY_SCRIPT)
    names = ('README.md','records.json','verify.py')
    manifest = ''.join(f"{hashlib.sha256((out/n).read_bytes()).hexdigest()}  {n}\n" for n in names)
    (out/'MANIFEST.sha256').write_text(manifest)


def main():
    _exact_tables()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--target', type=Path, default=TARGET)
    args=p.parse_args()
    with args.target.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        record=analyze(data)
    emit(args.out,record)

if __name__ == '__main__':
    main()
