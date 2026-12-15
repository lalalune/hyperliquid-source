#!/usr/bin/env python3
"""Digest-bound, static RE-001 subtraction certificate. Python 3.10+ / MIT.

The deliberately restricted x86 decoder supports only the observed leaf and
its caller, plus named semantic counterfacts. Unsupported encodings fail closed.
No captured instruction is executed. No native disassembler is required.
"""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-node115-sub256-inplace-borrow'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, NEXT = 0x43be060, 0x43be091, 0x43be0a0
OWNER, OWNER_END = 0x4353990, 0x4353ec4
BODY_SHA = 'ddc8e1d31bf3e406e23cd98cc4d8f38975b0d0d0a54b4db2dedbbe9dfa7fdb91'
SOURCE_BASE = '8fd8db680ec4bfef40996e5616bce3d5156d0b86'
U64, U256 = 1 << 64, 1 << 256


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
    _exact_str(BODY_SHA, "body sha")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(NEXT, "next", 1 << 64, -(1 << 63))
    _exact_int(OWNER, "owner", 1 << 64, -(1 << 63))
    _exact_int(OWNER_END, "owner end", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_str(SOURCE_BASE, "source base")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(U256, "u256", 1 << 256, -(1 << 256))
    _exact_int(U64, "u64", 1 << 64, -(1 << 63))

def demand(ok, message):
    if type(ok) not in (bool, int):
        raise ValueError("condition must be an exact bool or int")
    _exact_str(message, "message")
    if not ok:
        raise ValueError(message)


def digest(data):
    _exact_image_data(data)
    _exact_tables()
    return hashlib.sha256(data).hexdigest()


def authenticate(data):
    _exact_image_data(data)
    _exact_tables()
    demand(len(data) == 105896032 and digest(data) == SHA, 'node #115 digest mismatch')


def offset(secs, va, size=1):
    _exact_secs(secs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    _exact_tables()
    matches = [s for s in secs if s['type'] != 8 and s['address'] <= va
               and va + size <= s['address'] + s['size']]
    demand(len(matches) == 1, 'ambiguous or absent VA mapping')
    return matches[0]['offset'] + va - matches[0]['address']


def read_va(data, secs, va, size):
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    _exact_tables()
    p = offset(secs, va, size)
    return data[p:p + size]


def reg(index, width):
    _exact_int(index, "index", 1 << 128, -(1 << 128))
    _exact_int(width, "width", 1 << 128, -(1 << 128))
    _exact_tables()
    names = {
        64: ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'],
        32: ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi'],
        8: ['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil'],
    }
    if width == 128:
        return f'xmm{index}'
    if index < 8:
        return names[width][index]
    return f'r{index}' + {64: '', 32: 'd', 8: 'b'}[width]


def mem(base, displacement=0, width=64, index=None, scale=1):
    _exact_str(base, "base")
    _exact_int(displacement, "displacement", 1 << 128, -(1 << 128))
    _exact_int(width, "width", 1 << 128, -(1 << 128))
    if index is not None:
        _exact_str(index, "index")
    _exact_int(scale, "scale", 1 << 128, -(1 << 128))
    _exact_tables()
    return {'base': base, 'index': index, 'scale': scale,
            'displacement': displacement, 'width': width}


def decode(body, start):
    """Decode every byte, with checked lengths, prefixes, ModRM and SIB.

    No recovery/skipping, proximity symbols, guessed instruction lengths or
    objdump output are inputs. Relative targets use the decoded instruction end.
    This is intentionally not a general x86 disassembler.
    """
    _exact_data_mutable(body)
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_tables()
    p, rows = 0, []

    def integer(n, signed=False):
        nonlocal p
        demand(p + n <= len(body), 'truncated instruction')
        value = int.from_bytes(body[p:p + n], 'little', signed=signed)
        p += n
        return value

    def modrm(width, rex, reg_width=None):
        byte = integer(1)
        mod, group, rm = byte >> 6, (byte >> 3) & 7, byte & 7
        r = reg(group + (8 if rex & 4 else 0), reg_width or width)
        if mod == 3:
            # No legacy high-byte register encodings are used in this packet.
            demand(width != 8 or rex or rm < 4, 'unsupported high-byte register')
            operand = reg(rm + (8 if rex & 1 else 0), width)
        else:
            base, index, scale, disp = None, None, 1, 0
            if rm == 4:
                sib = integer(1)
                scale = 1 << (sib >> 6)
                idx, b = (sib >> 3) & 7, sib & 7
                if idx != 4 or rex & 2:
                    index = reg(idx + (8 if rex & 2 else 0), 64)
                demand(not (mod == 0 and b == 5), 'unsupported no-base SIB')
                base = reg(b + (8 if rex & 1 else 0), 64)
            elif mod == 0 and rm == 5:
                base, disp = 'rip', integer(4, True)
            else:
                base = reg(rm + (8 if rex & 1 else 0), 64)
            if mod == 1:
                disp = integer(1, True)
            elif mod == 2:
                disp = integer(4, True)
            operand = mem(base, disp, width, index, scale)
        return operand, r, group, mod

    while p < len(body):
        begin = p
        prefix, rex = None, 0
        if body[p] in (0x66, 0xf3):
            prefix = integer(1)
        if p < len(body) and 0x40 <= body[p] <= 0x4f:
            rex = integer(1)
        op = integer(1)
        width = 64 if rex & 8 else 32
        operands, target = [], None
        if op == 0x0f:
            sub = integer(1)
            vectors = {(None, 0x10): ('movups', False), (None, 0x11): ('movups', True),
                       (None, 0x28): ('movaps', False), (None, 0x29): ('movaps', True),
                       (0x66, 0x6f): ('movdqa', False), (0x66, 0x7f): ('movdqa', True),
                       (0xf3, 0x6f): ('movdqu', False), (0xf3, 0x7f): ('movdqu', True),
                       (0x66, 0xef): ('pxor', False), (0x66, 0x6c): ('punpcklqdq', False),
                       (0x66, 0xeb): ('por', False), (0x66, 0x76): ('pcmpeqd', False),
                       (None, 0x57): ('xorps', False)}
            if (prefix, sub) in vectors:
                demand(not rex & 8, 'unsupported vector REX.W')
                name, store = vectors[prefix, sub]
                rm, r, _, _ = modrm(128, rex)
                operands = [rm, r] if store else [r, rm]
            elif prefix == 0xf3 and sub == 0x7e:
                demand(not rex, 'unsupported movq prefix')
                rm, r, _, mod = modrm(128, rex)
                if isinstance(rm, dict):
                    rm['width'] = 64
                name, operands = 'movq', [r, rm]
            else:
                demand(prefix is None, 'unsupported opcode prefix')
                if sub in (0x82, 0x83, 0x84, 0x85):
                    demand(not rex, 'unsupported branch prefix')
                    name = {0x82: 'jb', 0x83: 'jae', 0x84: 'je', 0x85: 'jne'}[sub]
                    delta = integer(4, True)
                    target = start + p + delta
                    operands = [target]
                elif sub in (0x92, 0x93):
                    rm, _, group, _ = modrm(8, rex)
                    demand(group == 0 and not rex & 12, 'unsupported SETcc encoding')
                    name, operands = ('setb' if sub == 0x92 else 'setae'), [rm]
                elif sub == 0xb6:
                    rm, r, _, _ = modrm(8, rex, width)
                    name, operands = 'movzx', [r, rm]
                elif sub == 0x44:
                    rm, r, _, _ = modrm(width, rex)
                    name, operands = 'cmove', [r, rm]
                elif sub == 0x50:
                    rm, r, _, mod = modrm(128, rex, 32)
                    demand(mod == 3 and not rex & 8, 'unsupported movmskps')
                    name, operands = 'movmskps', [r, rm]
                else:
                    raise ValueError(f'unsupported 0f opcode {sub:02x}')
        else:
            demand(prefix is None, 'unsupported legacy prefix')
            if 0x50 <= op <= 0x5f:
                demand(not rex or rex == 0x41, 'unsupported stack prefix')
                name = 'push' if op < 0x58 else 'pop'
                operands = [reg((op & 7) + (8 if rex & 1 else 0), 64)]
            elif op in (0xe8, 0xe9, 0xeb, 0x75):
                demand(not rex, 'unsupported branch prefix')
                name = {0xe8: 'call', 0xe9: 'jmp', 0xeb: 'jmp', 0x75: 'jne'}[op]
                delta = integer(4 if op in (0xe8, 0xe9) else 1, True)
                target = start + p + delta
                operands = [target]
            elif op == 0xc3:
                demand(not rex, 'unsupported RET prefix')
                name = 'ret'
            elif 0xb8 <= op <= 0xbf:
                name = 'mov'
                operands = [reg((op & 7) + (8 if rex & 1 else 0), width),
                            integer(8 if width == 64 else 4)]
            elif op in (0x80, 0x81, 0x83, 0xc6, 0xc7):
                w = 8 if op in (0x80, 0xc6) else width
                rm, _, group, _ = modrm(w, rex)
                if op in (0xc6, 0xc7):
                    demand(group == 0 and not rex & 4, 'invalid MOV group')
                    name = 'mov'
                else:
                    demand(group in (0, 1, 2, 5, 6, 7), 'unsupported ALU group')
                    name = {0: 'add', 1: 'or', 2: 'adc', 5: 'sub', 6: 'xor', 7: 'cmp'}[group]
                n = 1 if op in (0x80, 0x83, 0xc6) else 4
                operands = [rm, integer(n, op == 0x83 or (width == 64 and n == 4))]
            elif op == 0x69:
                rm, r, _, _ = modrm(width, rex)
                name, operands = 'imul', [r, rm, integer(4, True)]
            elif op == 0xff:
                rm, _, group, _ = modrm(64, rex)
                demand(group == 2 and not rex, 'unsupported FF encoding')
                name, operands = 'call', [rm]
            else:
                pairs = {0x8b: ('mov', True), 0x89: ('mov', False), 0x8d: ('lea', True),
                         0x01: ('add', False), 0x09: ('or', False), 0x11: ('adc', False),
                         0x19: ('sbb', False), 0x1b: ('sbb', True), 0x29: ('sub', False),
                         0x31: ('xor', False), 0x3b: ('cmp', True), 0x84: ('test', False)}
                demand(op in pairs, f'unsupported opcode {op:02x} at {start + begin:#x}')
                name, reverse = pairs[op]
                rm, r, _, mod = modrm(8 if op == 0x84 else width, rex)
                demand(op != 0x8d or mod != 3, 'LEA requires memory operand')
                operands = [r, rm] if reverse else [rm, r]
        row = {'va': start + begin, 'size': p - begin, 'hex': body[begin:p].hex(),
               'op': name, 'operands': operands}
        demand(row['size'] <= 15, 'oversized instruction')
        if target is not None:
            row['target'] = target
        for operand in operands:
            if isinstance(operand, dict) and operand['base'] == 'rip':
                operand['target'] = start + p + operand['displacement']
        rows.append(row)
    return rows


def derive_rule(rows):
    """Read the carry-chain operations, offsets and final condition from the walk."""
    demand(len(rows) == 14, 'leaf instruction count')
    chain = []
    for i in range(4):
        load, arithmetic = rows[2 * i:2 * i + 2]
        demand(load['op'] == 'mov' and load['operands'][0] == 'rax'
               and isinstance(load['operands'][1], dict), 'limb load')
        demand(arithmetic['op'] in ('sub', 'sbb') and arithmetic['operands'][1] == 'rax'
               and isinstance(arithmetic['operands'][0], dict), 'limb subtraction')
        chain.append({'rhs': load['operands'][1], 'lhs': arithmetic['operands'][0],
                      'consume_borrow': arithmetic['op'] == 'sbb'})
    demand(rows[12]['op'] in ('setb', 'setae'), 'borrow condition')
    return {'chain': chain, 'condition': rows[12]['op'], 'flag_destination': rows[12]['operands'][0]}


def check_leaf(body):
    _exact_data_mutable(body)
    _exact_tables()
    rows = decode(body, START)
    rule = derive_rule(rows)
    expected = [('mov', ['rax', mem('rdx', i * 8)]) if k == 0 else
                ('sub' if i == 0 else 'sbb', [mem('rsi', i * 8), 'rax'])
                for i in range(4) for k in range(2)]
    expected += [('movups', ['xmm0', mem('rsi', 0, 128)]),
                 ('movups', [mem('rdi', 0, 128), 'xmm0']),
                 ('movups', ['xmm0', mem('rsi', 16, 128)]),
                 ('movups', [mem('rdi', 16, 128), 'xmm0']),
                 ('setb', [mem('rdi', 32, 8)]), ('ret', [])]
    demand([(r['op'], r['operands']) for r in rows] == expected, 'leaf semantic contract changed')
    demand(len(body) == END - START and digest(body) == BODY_SHA, 'leaf body bytes changed')
    return rows, rule


def model(left, right):
    """Independently authored integer rule, not captured-code execution."""
    _exact_int(left, "left", 1 << 256, -(1 << 256))
    _exact_int(right, "right", 1 << 256, -(1 << 256))
    _exact_tables()
    demand(type(left) is int and type(right) is int and 0 <= left < U256 and 0 <= right < U256,
           'unsigned 256-bit inputs required')
    return {'difference': (left - right) % U256, 'borrow': int(left < right),
            'rax': right >> 192}


def limb_relation(rule, left, right):
    """Algebraic recurrence extracted from the instructions; no PC/memory emulator."""
    result, borrow = 0, 0
    for term in rule['chain']:
        a = (left >> (8 * term['lhs']['displacement'])) % U64
        b = (right >> (8 * term['rhs']['displacement'])) % U64
        d = a - b - (borrow if term['consume_borrow'] else 0)
        borrow = int(d < 0)
        result |= (d % U64) << (8 * term['lhs']['displacement'])
    flag = borrow if rule['condition'] == 'setb' else 1 - borrow
    return {'difference': result, 'borrow': flag, 'rax': right >> 192}


def frame_record(data, secs, fdes, cies, start, end):
    matches = [f for f in fdes if f['start'] < end and start < f['end']]
    demand(len(matches) == 1 and matches[0]['start'] == start and matches[0]['end'] == end,
           'exact nonoverlapping FDE extent changed')
    f = matches[0]
    demand(f['lsda'] is None, 'unexpected LSDA')
    demand(f['fde'] == {START: 0xea5568, OWNER: 0xe9e4f8}[start]
           and f['cie'] == 0xca6ed8, 'FDE/CIE identity changed')
    record = dict(f)
    for name, va in [('fde', f['fde']), ('cie', f['cie'])]:
        p = offset(secs, va, 4)
        size = 4 + struct.unpack_from('<I', data, p)[0]
        record[name + '_file_offset'] = p
        record[name + '_hex'] = read_va(data, secs, va, size).hex()
    record['cie_fields'] = cies[f['cie']]
    demand(record['cie_hex'] == '1400000000000000017a5200017810011b0c070890010000',
           'CIE bytes changed')
    return record


def scan_rel32(data, text, target):
    """Every e8/e9 byte position in all .text, including instruction interiors."""
    hits = []
    limit = text['offset'] + text['size']
    for opcode in (0xe8, 0xe9):
        p = text['offset']
        while True:
            p = data.find(bytes([opcode]), p, limit - 4)
            if p < 0:
                break
            site = text['address'] + p - text['offset']
            if site + 5 + struct.unpack_from('<i', data, p + 1)[0] == target:
                hits.append({'site': site, 'opcode': opcode, 'hex': data[p:p + 5].hex(),
                             'target': target})
            p += 1
    return sorted(hits, key=lambda r: r['site'])


def source_location(data, secs, owner_rows):
    lea = next(r for r in owner_rows if r['va'] == 0x4353eb7)
    demand(lea['op'] == 'lea' and lea['operands'][0] == 'rdi'
           and lea['operands'][1].get('target') == 0x64768d8, 'source Location LEA changed')
    loc = lea['operands'][1]['target']
    p = offset(secs, loc, 24)
    pointer, length, line, column = struct.unpack_from('<QQII', data, p)
    demand((pointer, length, line, column) == (0, 19, 119, 33), 'source Location fields changed')
    rel = [s for s in secs if s['name'] == '.rela.dyn']
    demand(len(rel) == 1 and rel[0]['size'] % 24 == 0, 'relocation section')
    rel = rel[0]
    found = []
    for q in range(rel['offset'], rel['offset'] + rel['size'], 24):
        slot, info, addend = struct.unpack_from('<QQq', data, q)
        if slot == loc:
            found.append((q, info, addend))
    demand(len(found) == 1 and found[0][1:] == (8, 0x432b6f), 'Location relocation changed')
    q, info, path_va = found[0]
    path = read_va(data, secs, path_va, length)
    demand(path == b'l1/src/spot_meta.rs', 'source path changed')
    return {'lea': lea, 'location_va': loc, 'location_file_offset': p,
            'location_hex': data[p:p + 24].hex(), 'path_va': path_va,
            'path': path.decode('ascii'), 'line': line, 'column': column,
            'relocation_file_offset': q, 'relocation_hex': data[q:q + 24].hex(),
            'relocation_type': 'R_X86_64_RELATIVE',
            'association': 'caller references first-party Location; leaf authorship and original name unresolved'}


def vectors(rule):
    cases = [(0, 0), (0, 1), (1, 0), (1, 1), (U256 - 1, 0),
             (U256 - 1, U256 - 1), (0, U256 - 1), (U256 - 1, 1)]
    for bit in (64, 128, 192, 255):
        edge = 1 << bit
        cases += [(edge, 1), (edge - 1, edge), (edge, edge - 1),
                  (edge, edge), (edge, edge + 1), (0, edge), (edge, 0)]
    out = []
    for a, b in cases:
        expected = model(a, b)
        demand(limb_relation(rule, a, b) == expected, 'instruction-derived vector mismatch')
        out.append({'left': hex(a), 'right': hex(b),
                    'difference': hex(expected['difference']), 'borrow': expected['borrow'],
                    'rax': hex(expected['rax'])})
    return out


def collect_static(data):
    """Local obligations; intentionally below the digest gate for corruption tests.

    Public generation always authenticates first. This function is not a way to
    admit alternate targets and must not be used to make target identity claims.
    """
    secs = sections(data)
    texts = [s for s in secs if s['name'] == '.text']
    demand(len(texts) == 1, 'text section ambiguity')
    text = texts[0]
    demand(text == {'name': '.text', 'type': 1, 'flags': 6, 'address': 0x1419300,
                    'offset': 0x1418300, 'size': 0x4fd7700}, 'text geometry changed')
    body = read_va(data, secs, START, END - START)
    rows, rule = check_leaf(body)
    cies, fdes = eh_frame_records(data, secs)
    frame = frame_record(data, secs, fdes, cies, START, END)
    next_frames = [f for f in fdes if f['start'] >= END]
    demand(min(f['start'] for f in next_frames) == NEXT, 'next FDE start changed')
    padding = read_va(data, secs, END, NEXT - END)
    demand(padding == b'\xcc' * (NEXT - END), 'INT3 padding changed')
    owner_frame = frame_record(data, secs, fdes, cies, OWNER, OWNER_END)
    owner_body = read_va(data, secs, OWNER, OWNER_END - OWNER)
    owner_rows = decode(owner_body, OWNER)
    boundaries = {r['va']: r for r in owner_rows}
    for r in owner_rows:
        if r['op'] in ('je', 'jne', 'jb', 'jae', 'jmp'):
            demand(r['target'] in boundaries, 'caller branch does not target an instruction boundary')
    hits = scan_rel32(data, text, START)
    demand([r['site'] for r in hits] == [0x4353cf6, 0x4353db7], 'direct-caller census changed')
    for hit in hits:
        r = boundaries.get(hit['site'])
        demand(r is not None and r['op'] == 'call' and r.get('target') == START
               and r['hex'] == hit['hex'], 'caller is not a decoded CALL boundary')
        hit['owner_start'] = OWNER
        hit['boundary_validated'] = True
        hit['setup_and_borrow_check'] = [x for x in owner_rows
                                       if hit['site'] - 16 <= x['va'] <= hit['site'] + 10]
    decoded_calls = [r['va'] for r in owner_rows if r['op'] == 'call' and r.get('target') == START]
    demand(decoded_calls == [r['site'] for r in hits], 'decoded/census calls disagree')
    source = source_location(data, secs, owner_rows)
    # Local setup is evidence of disjoint stack buffers, not full caller semantics.
    setup = {0x4353cdb: ['rdi', mem('rsp', 0x30)],
             0x4353ce6: ['rsi', mem('rsp', 0xe0)], 0x4353cee: ['rdx', mem('rsp', 0xb0)],
             0x4353da7: ['rsi', mem('rsp', 0xb0)], 0x4353daf: ['rdx', mem('rsp', 0x160)]}
    for va, operands in setup.items():
        demand(boundaries[va]['op'] == 'lea' and boundaries[va]['operands'] == operands,
               'caller buffer setup changed')
    for cmp_va, branch_va in ((0x4353cfb, 0x4353d00), (0x4353dbc, 0x4353dc1)):
        demand(boundaries[cmp_va]['op'] == 'cmp'
               and boundaries[cmp_va]['operands'] == [mem('rsp', 0x50, 8), 0]
               and boundaries[branch_va]['op'] == 'jne'
               and boundaries[branch_va]['target'] == 0x4353d74, 'caller borrow check changed')
    demand(digest(owner_body) == '95bd0889bb9ee33ed281acee145a888e094de359fce5e5698b6ba607c51133b5',
           'caller context body changed')
    fixtures = vectors(rule)
    return {'schema_version': 1, 'task': 'RE-001', 'component': 'foundation',
            'target': {'release': 115, 'sha256': SHA, 'size': len(data)},
            'source_base': SOURCE_BASE,
            'function': {'start': START, 'end': END, 'size': len(body),
                         'file_offset': offset(secs, START), 'body_sha256': digest(body),
                         'body_hex': body.hex(), 'frame': frame, 'instructions': rows,
                         'callees': [], 'indirect_transfers': [],
                         'padding': {'start': END, 'end': NEXT, 'size': len(padding), 'hex': padding.hex()}},
            'rule': rule,
            'contract': {
                'preconditions': 'Readable right[0:32], readable/writable left[0:32], writable out[0:33]; disjoint ranges, valid return stack, no concurrent mutation.',
                'register_inputs': {'rdi': 'out', 'rsi': 'left', 'rdx': 'right'},
                'integer_representation': 'unsigned 256-bit, four little-endian 64-bit limbs',
                'left_after': '(left_before - right_before) mod 2^256, including underflow',
                'out_bytes_0_to_31': 'copy of left_after',
                'out_byte_32': '1 exactly when left_before < right_before; otherwise 0',
                'rax_after': 'right_before >> 192; incidental machine result, not a typed return claim',
                'xmm0_after': 'high 128 bits of difference',
                'flags': 'SETB and MOVUPS preserve the flags of the final SBB',
                'other_effects': 'No allocation, calls, global data references or local control-flow alternatives; RET consumes return address.',
                'aliasing_limit': 'Partial overlap and concurrent memory access are outside this integer contract; ordered instruction writes are retained.',
            },
            'caller_scan': {'text': text, 'method': 'all byte positions: e8/e9 signed rel32; full owner decode validates every hit',
                            'hits': hits, 'false_positive_hits': [],
                            'limitations': 'No indirect callers, pointers, non-.text entries or dynamic reachability census.'},
            'caller_context': {'start': OWNER, 'end': OWNER_END, 'size': len(owner_body),
                               'body_sha256': digest(owner_body), 'body_hex': owner_body.hex(),
                               'frame': owner_frame, 'decoded_instruction_count': len(owner_rows),
                               'argument_setup': [boundaries[va] for va in setup],
                               'source_location': source,
                               'scope': 'instruction boundaries, call sites, stack arguments and Location only; no caller behavior bind'},
            'vectors': fixtures,
            'counts': {'function_bytes': len(body), 'instructions': len(rows), 'callees': 0,
                       'indirect_transfers': 0, 'padding_bytes': len(padding),
                       'direct_call_sites': len(hits), 'direct_tail_sites': sum(h['opcode'] == 0xe9 for h in hits),
                       'caller_owners': len({h['owner_start'] for h in hits}),
                       'caller_context_bytes': len(owner_body), 'caller_context_instructions': len(owner_rows),
                       'scan_bytes': text['size'], 'vectors': len(fixtures)}}


def collect(data):
    authenticate(data)
    return collect_static(data)


def encoded(record):
    _exact_dict(record, "record")
    _exact_value(record, "record")
    _exact_tables()
    return (json.dumps(record, indent=2, sort_keys=True) + '\n').encode('utf-8')


def readme_counts(record):
    _exact_dict(record, "record")
    _exact_value(record, "record")
    _exact_tables()
    return '\n'.join(f'| {name} | {value} |' for name, value in sorted(record['counts'].items()))


def generate(binary, out):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(out, "out")
    _exact_tables()
    # Map one image rather than copying a 100 MB capture for each check.
    with Path(binary).open('rb') as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = collect(data)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'records.json').write_bytes(encoded(record))
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--out', type=Path, default=PACKET)
    args = parser.parse_args()
    record = generate(args.binary, args.out)
    print(json.dumps({'target_sha256': SHA, 'start': hex(START), 'counts': record['counts']}, sort_keys=True))


if __name__ == '__main__':
    main()
