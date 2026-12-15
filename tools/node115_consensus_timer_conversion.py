#!/usr/bin/env python3
"""Replay a static node115 consensus timer f64-conversion evidence packet; never execute it."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-consensus-timer-conversion'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x4eca5d0, 0x4eca82c
CALLER_START, CALLER_END = 0x2e1b6b0, 0x2e1da0e
LOCATION = 0x649dcf8
CALLER_LOCATION_LEA = 0x2e1d1cf
SELF_SLOT = 0x64e87d8
NANOS_PER_SEC = 0x3b9aca00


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
    _exact_int(CALLER_END, "caller end", 1 << 64, -(1 << 63))
    _exact_int(CALLER_LOCATION_LEA, "caller location lea", 1 << 64, -(1 << 63))
    _exact_int(CALLER_START, "caller start", 1 << 64, -(1 << 63))
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 64, -(1 << 63))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 64, -(1 << 63))
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(LOCATION, "location", 1 << 64, -(1 << 63))
    _exact_int(NANOS_PER_SEC, "nanos per sec", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_int(SELF_SLOT, "self slot", 1 << 64, -(1 << 63))
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")

def check_body(body):
    """Check instruction-boundary facts used by the bounded conversion claim."""
    _exact_image_data(body, "body")
    _exact_tables()
    instructions = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, START))
    if sum(i.size for i in instructions) != END - START:
        raise ValueError('Incomplete native decode')
    decoded = {i.address: (i.mnemonic, i.op_str) for i in instructions}
    anchors = {
        0x4eca5dc: ('xor', 'r15d, r15d'),
        0x4eca5df: ('xorpd', 'xmm1, xmm1'),
        0x4eca5e3: ('ucomisd', 'xmm1, xmm0'),
        0x4eca5e7: ('ja', '0x4eca7dd'),
        0x4eca5ed: ('mov', 'rbx, rdi'),
        0x4eca5f8: ('shr', 'rcx, 0x34'),
        0x4eca5fc: ('and', 'ecx, 0x7ff'),
        0x4eca602: ('cmp', 'ecx, 0x3e0'),
        0x4eca608: ('jae', '0x4eca612'),
        0x4eca60a: ('xor', 'r14d, r14d'),
        0x4eca612: ('movabs', 'rdi, 0xfffffffffffff'),
        0x4eca622: ('lea', 'r14, [rdx + rdi]'),
        0x4eca626: ('inc', 'r14'),
        0x4eca62c: ('cmp', 'edx, 0x3ff'),
        0x4eca632: ('jae', '0x4eca6ad'),
        0x4eca64d: ('mov', 'ecx, 0x3b9aca00'),
        0x4eca655: ('mul', 'rcx'),
        0x4eca699: ('cmp', 'r15d, 0x3b9aca00'),
        0x4eca6a0: ('sete', 'r14b'),
        0x4eca6a4: ('cmove', 'r15d, esi'),
        0x4eca6ad: ('cmp', 'edx, 0x433'),
        0x4eca6b3: ('jae', '0x4eca731'),
        0x4eca6ce: ('mov', 'ecx, 0x3b9aca00'),
        0x4eca6d3: ('mul', 'rcx'),
        0x4eca71e: ('cmp', 'r15d, 0x3b9aca00'),
        0x4eca725: ('sete', 'al'),
        0x4eca728: ('cmove', 'r15d, ecx'),
        0x4eca72c: ('add', 'r14, rax'),
        0x4eca731: ('cmp', 'edx, 0x43f'),
        0x4eca737: ('jae', '0x4eca7da'),
        0x4eca740: ('shl', 'r14, cl'),
        0x4eca743: ('lea', 'rcx, [rip + 0x15d35ae]'),
        0x4eca74a: ('lea', 'rdi, [rsp + 0x10]'),
        0x4eca74f: ('mov', 'rsi, r14'),
        0x4eca752: ('mov', 'edx, r15d'),
        0x4eca755: ('call', 'qword ptr [rip + 0x1616c45]'),
        0x4eca75b: ('mov', 'edi, 0x70'),
        0x4eca760: ('call', 'qword ptr [rip + 0x1614d1a]'),
        0x4eca766: ('test', 'rax, rax'),
        0x4eca769: ('je', '0x4eca7c8'),
        0x4eca7a9: ('mov', 'qword ptr [rbx], r14'),
        0x4eca7ac: ('mov', 'dword ptr [rbx + 8], r15d'),
        0x4eca7b0: ('mov', 'qword ptr [rbx + 0x10], rax'),
        0x4eca7b4: ('mov', 'byte ptr [rbx + 0x18], 0'),
        0x4eca7da: ('mov', 'r15b, 1'),
        0x4eca7dd: ('mov', 'byte ptr [rsp + 0xf], r15b'),
    }
    for pc, expected in anchors.items():
        if decoded.get(pc) != expected:
            raise ValueError(f'Conversion instruction changed at {pc:#x}')
    return instructions


def check_caller(body, read):
    """Check the two call sites and their f64 inputs inside the caller FDE."""
    _exact_image_data(body, "body")
    _exact_callable(read, "reader")
    _exact_tables()
    instructions = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, CALLER_START))
    if sum(i.size for i in instructions) != CALLER_END - CALLER_START:
        raise ValueError('Incomplete caller decode')
    decoded = {i.address: (i.mnemonic, i.op_str) for i in instructions}
    anchors = {
        0x2e1c73c: ('lea', 'rdi, [rsp + 0x368]'),
        0x2e1c744: ('movsd', 'xmm0, qword ptr [rip - 0x29c2d2c]'),
        0x2e1c74c: ('call', 'qword ptr [rip + 0x36cc086]'),
        0x2e1c752: ('lea', 'rdi, [rsp + 0x388]'),
        0x2e1c75a: ('movsd', 'xmm0, qword ptr [rip - 0x29c3352]'),
        0x2e1c762: ('call', 'qword ptr [rip + 0x36cc070]'),
    }
    for pc, expected in anchors.items():
        if decoded.get(pc) != expected:
            raise ValueError(f'Caller instruction changed at {pc:#x}')
    by_addr = {i.address: i for i in instructions}
    constants = []
    for lea_pc, mov_pc, call_pc, out_disp in (
            (0x2e1c73c, 0x2e1c744, 0x2e1c74c, 0x368),
            (0x2e1c752, 0x2e1c75a, 0x2e1c762, 0x388)):
        mov = by_addr[mov_pc]
        disp = struct.unpack_from('<i', mov.bytes, len(mov.bytes) - 4)[0]
        va = mov_pc + mov.size + disp
        raw, offset = read(va, 8)
        bits = struct.unpack('<Q', raw)[0]
        slot_disp = struct.unpack_from('<i', by_addr[call_pc].bytes, 2)[0]
        slot = call_pc + by_addr[call_pc].size + slot_disp
        if slot != SELF_SLOT:
            raise ValueError('Caller does not reach the conversion through its recorded slot')
        constants.append(dict(lea_pc=lea_pc, output_offset=out_disp, movsd_pc=mov_pc,
                              constant_va=va, constant_offset=offset, bits=bits,
                              value=struct.unpack('<d', raw)[0], call_pc=call_pc,
                              call_slot=slot))
    return instructions, constants


def produce(data=None):
    if data is not None:
        _exact_image_data(data)
    _exact_tables()
    data = TARGET.read_bytes() if data is None else data
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Node115 digest mismatch')
    secs = sections(data)

    def read(va, count):
        mapping = [s for s in secs if s['type'] != 8 and s['address'] <= va
                   and va + count <= s['address'] + s['size']]
        if len(mapping) != 1:
            raise ValueError('Ambiguous or missing VA mapping')
        off = mapping[0]['offset'] + va - mapping[0]['address']
        return data[off:off + count], off

    _, fdes = eh_frame_records(data)
    fde = [f for f in fdes if f['start'] == START and f['end'] == END]
    if len(fde) != 1:
        raise ValueError('Exact FDE missing')
    caller_fde = [f for f in fdes if f['start'] == CALLER_START and f['end'] == CALLER_END]
    if len(caller_fde) != 1:
        raise ValueError('Exact caller FDE missing')
    body, offset = read(START, END - START)
    instructions = check_body(body)
    caller_body, caller_offset = read(CALLER_START, CALLER_END - CALLER_START)
    caller_instructions, constants = check_caller(caller_body, read)

    rela = next(s for s in secs if s['name'] == '.rela.dyn')
    relocs = list(struct.iter_unpack('<QQq', data[rela['offset']:rela['offset'] + rela['size']]))

    def relocation_at(va):
        found = [dict(offset=slot, info=info, addend=addend)
                 for slot, info, addend in relocs if slot == va]
        if len(found) != 1 or found[0]['info'] != 8:
            raise ValueError(f'Relocation changed at {va:#x}')
        return found[0]

    raw, location_offset = read(LOCATION, 24)
    raw_pointer, length, line, column = struct.unpack('<QQII', raw)
    relocation = relocation_at(LOCATION)
    pointer = relocation['addend']
    path, path_offset = read(pointer, length)
    if path != b'node/src/consensus/timer.rs' or line != 17 or column != 30:
        raise ValueError('Source Location changed')
    bindings = [dict(va=LOCATION, file_offset=location_offset, raw_hex=raw.hex(),
                     path=path.decode(), path_va=pointer, path_offset=path_offset,
                     raw_pointer=raw_pointer, length=length, line=line,
                     column=column, relocation=relocation)]

    by_addr = {i.address: i for i in caller_instructions}
    lea = by_addr[CALLER_LOCATION_LEA]
    if (lea.mnemonic, lea.op_str) != ('lea', 'r8, [rip + 0x36349ca]'):
        raise ValueError('Caller Location instruction changed')
    disp = struct.unpack_from('<i', lea.bytes, len(lea.bytes) - 4)[0]
    caller_loc_va = CALLER_LOCATION_LEA + lea.size + disp
    raw, cl_offset = read(caller_loc_va, 24)
    _, clength, cline, ccolumn = struct.unpack('<QQII', raw)
    crelocation = relocation_at(caller_loc_va)
    cpath, cpath_offset = read(crelocation['addend'], clength)
    if cpath != b'node/src/consensus/state.rs' or cline != 123 or ccolumn != 106:
        raise ValueError('Caller Source Location changed')
    caller_binding = dict(va=caller_loc_va, file_offset=cl_offset, raw_hex=raw.hex(),
                          path=cpath.decode(), path_va=crelocation['addend'],
                          path_offset=cpath_offset, length=clength, line=cline,
                          column=ccolumn, relocation=crelocation, lea_pc=CALLER_LOCATION_LEA)

    imports = []
    for slot in (0x64e13a0, 0x64df480, 0x64df6b8, 0x64df4c0, 0x64e13a8, SELF_SLOT):
        raw, slot_offset = read(slot, 8)
        imports.append(dict(slot=slot, file_offset=slot_offset, raw_hex=raw.hex(),
                            relocations=[relocation_at(slot)]))
    if relocation_at(SELF_SLOT)['addend'] != START:
        raise ValueError('Self slot does not resolve to the conversion FDE')

    edges = []
    for i in instructions:
        if i.mnemonic == 'call' or i.mnemonic.startswith('j'):
            edges.append(dict(pc=i.address, bytes=i.bytes.hex(), mnemonic=i.mnemonic, operand=i.op_str))
    direct_helpers = []
    for target in (0x5cf2150, 0x4e50c80):
        extents = [f for f in fdes if f['start'] == target]
        direct_helpers.append(dict(target=target, fdes=extents,
                                   semantic_status='unmeasured; no helper behavior adopted'))
    return dict(target_sha256=SHA, target_bytes=len(data), component='consensus',
                base_commit='05bc2de303c05525b71e7e257426e741bc66a390',
                start=START, end=END, file_offset=offset, fde=fde[0],
                body_sha256=hashlib.sha256(body).hexdigest(), body_hex=body.hex(),
                native_instructions=len(instructions), source_locations=bindings,
                call_and_branch_edges=edges, indirect_slots=imports,
                direct_helpers=direct_helpers,
                caller=dict(start=CALLER_START, end=CALLER_END, file_offset=caller_offset,
                            fde=caller_fde[0], body_sha256=hashlib.sha256(caller_body).hexdigest(),
                            native_instructions=len(caller_instructions),
                            source_location=caller_binding, constants=constants),
                raw_equal=None, normalized_only=None, unmatched=None,
                implementation='not implemented', gates_changed=False)


def canonical_export(raw):
    _exact_bytes(raw, "raw")
    _exact_tables()
    # Text-only trailing whitespace; original instruction bytes remain unchanged.
    return b'\n'.join(line.rstrip() for line in raw.splitlines()) + b'\n'


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = produce()
    expected = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.write:
        PACKET.mkdir(parents=True, exist_ok=True)
        (PACKET / 'records.json').write_text(expected)
        (PACKET / 'native.asm').write_bytes(canonical_export(subprocess.check_output([
            'objdump', '-d', '-M', 'intel', f'--start-address={START}',
            f'--stop-address={END}', str(TARGET.relative_to(ROOT))], cwd=ROOT)))
        (PACKET / 'caller_excerpt.asm').write_bytes(canonical_export(subprocess.check_output([
            'objdump', '-d', '-M', 'intel', f'--start-address=0x2e1c73c',
            '--stop-address=0x2e1c768', str(TARGET.relative_to(ROOT))], cwd=ROOT)))
    elif (PACKET / 'records.json').read_text() != expected:
        raise ValueError('Retained records differ from authenticated input')
    print(json.dumps({k: result[k] for k in ('start', 'end', 'native_instructions', 'body_sha256')}))


if __name__ == '__main__':
    main()
