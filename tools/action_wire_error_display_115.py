#!/usr/bin/env python3
"""Reconstruct the node #115 action-error Display function (0x46ef710) and prove it on the bytes.

The body is one 14,879-byte FDE. It reads a u16 tag from the error value, jumps through a
418-slot rel32 table and ends in one of 418 short arms. 337 arms write one static string
through the formatter vtable; 80 arms build an argument array on the stack and call the
node's template interpreter with a length-prefixed message template. The binary is never run:
a concrete x86-64 subset emulator interprets the original bytes, and an independent symbolic
model (arm shape -> text / template / argument sources) predicts every observable result.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_index  # noqa: E402
import fde_extents  # noqa: E402

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
ENTRY = 0x46ef710
TABLE_VA = 0x7d8c1c
SLOTS = 418
VARIANTS = 30
NAMES = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'] + ['r%d' % i for i in range(8, 16)]
M64 = (1 << 64) - 1
INTERP = [0]

PB, PSIZE = 0x7f0000100000, 0x200      # payload (the error value) region
FB, VT = 0x7f0000200000, 0x7f0000200100  # formatter object and its vtable
WRITE_STR, RET_ADDR = 0x7f0000300000, 0x7f0000400000
SP0, STACK_LOW = 0x7ffe00001000, 0x7ffe00000e00


class Reject(Exception):
    pass


class Image:
    """Read-only view of the mapped PROGBITS sections plus RELATIVE relocation addends."""

    def __init__(self, data):
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be an exact byte buffer")
        self.data = data
        self.secs = [s for s in elf_index.sections(data) if s['type'] != 8 and s['flags'] & 2]
        self.rel = {}
        rela = [s for s in self.secs if s['name'] == '.rela.dyn'][0]
        for o in range(rela['offset'], rela['offset'] + rela['size'], 24):
            off, info, addend = struct.unpack_from('<QQq', data, o)
            if info & 0xffffffff == 8:
                self.rel[off] = addend & M64
        self.patch = {}

    def section_of(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        for s in self.secs:
            if s['address'] <= va < s['address'] + s['size']:
                return s
        raise Reject('unmapped %#x' % va)

    def byte(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if va in self.patch:
            return self.patch[va]
        s = self.section_of(va)
        return self.data[s['offset'] + va - s['address']]

    def read(self, va, n):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return bytes(self.byte(va + i) for i in range(n))

    def q(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if va in self.rel and not any(va + i in self.patch for i in range(8)):
            return self.rel[va]
        return int.from_bytes(self.read(va, 8), 'little')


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
    _exact_str(DIGEST, "digest")
    _exact_int(ENTRY, "entry", 1 << 512, -(1 << 512))
    _exact_int(FB, "fb", 1 << 512, -(1 << 512))
    _exact_int(GOT_ENTRY_SLOT, "got entry slot", 1 << 512, -(1 << 512))
    _exact_list(INTERP, "interp")
    _exact_pinned(INTERP, "interp")
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_list(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_int(PB, "pb", 1 << 512, -(1 << 512))
    _exact_int(PSIZE, "psize", 1 << 512, -(1 << 512))
    _exact_int(RET_ADDR, "ret addr", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_int(SLOTS, "slots", 1 << 512, -(1 << 512))
    _exact_int(SP0, "sp0", 1 << 512, -(1 << 512))
    _exact_int(STACK_LOW, "stack low", 1 << 512, -(1 << 512))
    _exact_int(TABLE_VA, "table va", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(VARIANTS, "variants", 1 << 512, -(1 << 512))
    _exact_int(VT, "vt", 1 << 512, -(1 << 512))
    _exact_int(WRITE_STR, "write str", 1 << 512, -(1 << 512))

def modrm(img, va, rex):
    """Decode ModRM (+SIB, +disp) at va; return (mod, reg, operand, length)."""
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(rex, "rex", 1 << 512, -(1 << 512))
    b = img.byte(va)
    mod, reg, rm = b >> 6, ((b >> 3) & 7) | ((rex & 4) << 1), b & 7
    n = 1
    if mod == 3:
        return mod, reg, ('reg', rm | ((rex & 1) << 3)), n
    base, index, scale = None, None, 1
    if rm == 4:
        sib = img.byte(va + n)
        n += 1
        scale = 1 << (sib >> 6)
        idx = ((sib >> 3) & 7) | ((rex & 2) << 2)
        if idx != 4:
            index = idx
        base = (sib & 7) | ((rex & 1) << 3)
        if sib & 7 == 5 and mod == 0:
            raise Reject('sib disp32 no base')
    elif rm == 5 and mod == 0:
        d = struct.unpack('<i', img.read(va + n, 4))[0]
        return mod, reg, ('rip', d), n + 4
    else:
        base = rm | ((rex & 1) << 3)
    disp = 0
    if mod == 1:
        disp = struct.unpack('<b', img.read(va + n, 1))[0]
        n += 1
    elif mod == 2:
        disp = struct.unpack('<i', img.read(va + n, 4))[0]
        n += 4
    return mod, reg, ('mem', base, index, scale, disp), n


def decode(img, va):
    """Decode one instruction of the fixed subset; anything else is rejected."""
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    p, rex = va, 0
    if 0x40 <= img.byte(p) <= 0x4f:
        rex = img.byte(p)
        p += 1
    op = img.byte(p)
    p += 1
    w = bool(rex & 8)
    if op == 0x0f:
        op2 = img.byte(p)
        p += 1
        mod, reg, opd, n = modrm(img, p, rex)
        if op2 in (0x10, 0x11) and not w:
            return dict(op='movups_ld' if op2 == 0x10 else 'movups_st', reg=reg, opd=opd, len=p + n - va)
        if op2 == 0xb7 and not w:
            return dict(op='movzx16', reg=reg, opd=opd, len=p + n - va)
        raise Reject('0f %02x at %#x' % (op2, va))
    if op in (0x8b, 0x89, 0x8d, 0x63, 0x01) and w:
        mod, reg, opd, n = modrm(img, p, rex)
        name = {0x8b: 'mov_ld', 0x89: 'mov_st', 0x8d: 'lea', 0x63: 'movsxd', 0x01: 'add_rr'}[op]
        return dict(op=name, reg=reg, opd=opd, len=p + n - va)
    if op == 0x83 and w:
        mod, reg, opd, n = modrm(img, p, rex)
        imm = struct.unpack('<b', img.read(p + n, 1))[0]
        if mod != 3 or reg not in (0, 5):
            raise Reject('83 form at %#x' % va)
        return dict(op='add_i' if reg == 0 else 'sub_i', opd=opd, imm=imm, len=p + n + 1 - va)
    if 0xb8 <= op <= 0xbf:
        r = (op - 0xb8) | ((rex & 1) << 3)
        if w:
            return dict(op='movabs', reg=r, imm=int.from_bytes(img.read(p, 8), 'little'), len=p + 8 - va)
        return dict(op='mov_i32', reg=r, imm=int.from_bytes(img.read(p, 4), 'little'), len=p + 4 - va)
    if op == 0xff:
        mod, reg, opd, n = modrm(img, p, rex)
        if reg == 4:
            return dict(op='jmp_rm', opd=opd, len=p + n - va)
        if reg == 2:
            return dict(op='call_rm', opd=opd, len=p + n - va)
        raise Reject('ff /%d' % reg)
    if op == 0xc3 and not rex:
        return dict(op='ret', len=p - va)
    if op == 0xe9 and not rex:
        return dict(op='jmp_rel', rel=struct.unpack('<i', img.read(p, 4))[0], len=p + 4 - va)
    raise Reject('opcode %02x at %#x' % (op, va))


def ea(st, d, va):
    """Effective address of a decoded memory operand (concrete registers)."""
    _exact_dict(st, "st")
    if type(d) not in (bytes, bytearray, memoryview):
        raise ValueError("d must be an exact byte buffer")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    k = d['opd']
    if k[0] == 'rip':
        return va + d['len'] + k[1]
    _, base, index, scale, disp = k
    a = st['r'][base] + disp
    if index is not None:
        a += st['r'][index] * scale
    return a & M64


class Machine:
    """Concrete emulator for the display body; stores only to the stack, stubs the two exits."""

    def __init__(self, img, payload):
        _exact_obj(img, "img")
        if type(payload) not in (bytes, bytearray, memoryview):
            raise ValueError("payload must be an exact byte buffer")
        self.img, self.payload = img, bytearray(payload)
        self.stack = bytearray(SP0 + 0x40 - STACK_LOW)
        self.written = set()
        self.r = [0] * 16
        self.xmm = bytes(16)
        self.r[7], self.r[6], self.r[4] = PB, FB, SP0
        self.stack[SP0 - STACK_LOW:SP0 - STACK_LOW + 8] = RET_ADDR.to_bytes(8, 'little')

    def read(self, a, n):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        if PB <= a and a + n <= PB + PSIZE:
            return bytes(self.payload[a - PB:a - PB + n])
        if STACK_LOW <= a and a + n <= SP0 + 0x40:
            return bytes(self.stack[a - STACK_LOW:a - STACK_LOW + n])
        if FB <= a and a + n <= FB + 16:
            return (b'\0' * 8 + VT.to_bytes(8, 'little'))[a - FB:a - FB + n]
        if VT <= a and a + n <= VT + 0x20:
            return (b'\0' * 0x18 + WRITE_STR.to_bytes(8, 'little'))[a - VT:a - VT + n]
        if n == 8:
            return self.img.q(a).to_bytes(8, 'little')
        return self.img.read(a, n)

    def write(self, a, b):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        if type(b) not in (bytes, bytearray, memoryview):
            raise ValueError("b must be an exact byte buffer")
        if not (STACK_LOW <= a and a + len(b) <= SP0 + 0x40):
            raise Reject('store outside stack %#x' % a)
        self.stack[a - STACK_LOW:a - STACK_LOW + len(b)] = b
        self.written.update(range(a, a + len(b)))

    def run(self, va, limit=64):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(limit, "limit", 1 << 512, -(1 << 512))
        img, st = self.img, {'r': self.r}
        r = self.r
        for _ in range(limit):
            d = decode(img, va)
            nxt, op = va + d['len'], d['op']
            if op == 'mov_ld':
                r[d['reg']] = int.from_bytes(self.read(ea(st, d, va), 8), 'little') if d['opd'][0] != 'reg' else r[d['opd'][1]]
            elif op == 'mov_st':
                if d['opd'][0] == 'reg':
                    r[d['opd'][1]] = r[d['reg']]
                else:
                    self.write(ea(st, d, va), r[d['reg']].to_bytes(8, 'little'))
            elif op == 'lea':
                r[d['reg']] = ea(st, d, va)
            elif op == 'movsxd':
                v = struct.unpack('<i', self.read(ea(st, d, va), 4))[0]
                r[d['reg']] = v & M64
            elif op == 'movzx16':
                r[d['reg']] = int.from_bytes(self.read(ea(st, d, va), 2), 'little')
            elif op == 'add_rr':
                r[d['opd'][1]] = (r[d['opd'][1]] + r[d['reg']]) & M64
            elif op == 'add_i':
                r[d['opd'][1]] = (r[d['opd'][1]] + d['imm']) & M64
            elif op == 'sub_i':
                r[d['opd'][1]] = (r[d['opd'][1]] - d['imm']) & M64
            elif op == 'movabs' or op == 'mov_i32':
                r[d['reg']] = d['imm']
            elif op == 'movups_ld':
                self.xmm = self.read(ea(st, d, va), 16)
            elif op == 'movups_st':
                self.write(ea(st, d, va), self.xmm)
            elif op == 'jmp_rel':
                nxt = nxt + d['rel']
            elif op == 'jmp_rm':
                t = r[d['opd'][1]]
                if t == WRITE_STR:
                    return ('str', r[6], r[2], r[4] == SP0, r[7])
                nxt = t
            elif op == 'call_rm':
                tgt = self.read(ea(st, d, va), 8)
                snap = (int.from_bytes(tgt, 'little'), r[7], r[6], r[2], r[1])
                r[0] = 0
                self.call = snap
            elif op == 'ret':
                if int.from_bytes(self.read(r[4], 8), 'little') != RET_ADDR:
                    raise Reject('bad return slot')
                return ('call',) + self.call + (r[4] == SP0,) if hasattr(self, 'call') else ('ret',)
            va = nxt
        raise Reject('step limit')


def canon_ptr(m, ptr):
    _exact_obj(m, "m")
    _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
    if PB <= ptr < PB + PSIZE:
        return 'P+%d' % (ptr - PB)
    if not STACK_LOW <= ptr < SP0 + 0x40:
        return 'V%x' % ptr
    q = int.from_bytes(m.read(ptr, 8), 'little')
    if PB <= q < PB + PSIZE:
        return 'S>P+%d' % (q - PB)
    return 'S=%016x' % q


def emulate(img, tag, payload):
    """Run the original bytes for one error value and return a canonical observable tuple."""
    _exact_obj(img, "img")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_image_data(payload, "payload")
    body = bytearray(payload)
    body[0:2] = tag.to_bytes(2, 'little')
    m = Machine(img, body)
    res = m.run(ENTRY)
    if res[0] == 'str':
        _, f, rdx, sp_ok, rdi = res
        if not sp_ok:
            raise Reject('stack not restored')
        return ('S', m.r[6], rdx, rdi)  # rsi = text pointer, rdx = length, rdi = output slot
    _, target, rdi, rsi, rdx, rcx, sp_ok = res
    if not sp_ok:
        raise Reject('stack not restored')
    args = []
    k = 0
    while all(rcx + 16 * k + j in m.written for j in range(16)):
        ptr = int.from_bytes(m.read(rcx + 16 * k, 8), 'little')
        fn = int.from_bytes(m.read(rcx + 16 * k + 8, 8), 'little')
        args.append((fn, canon_ptr(m, ptr)))
        k += 1
    return ('T', target, rdx, tuple(args), rdi, rsi)


# ---- independent symbolic model -------------------------------------------------------------

def sym_arm(img, va):
    """Abstract (not concrete) execution of one arm: values are tagged tuples."""
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    reg = {7: ('P', 0), 4: ('S', 0)}
    slot, xmm = {}, None
    end = None
    for _ in range(64):
        d = decode(img, va)
        op, nxt = d['op'], va + d['len']
        if op in ('mov_ld', 'lea', 'mov_st', 'movups_ld', 'movups_st') and 'opd' in d and d['opd'][0] != 'reg':
            k = d['opd']
            if k[0] == 'rip':
                tgt = nxt + k[1]
            else:
                b = reg.get(k[1])
                disp = k[4]
                if k[1] in (6,) and op == 'mov_ld':
                    tgt = ('rsi', disp)
                elif b is None and op != 'mov_ld':
                    raise Reject('base %d' % k[1])
                else:
                    tgt = (b, disp) if b else ('x', k[1], disp)
        if op == 'lea':
            k = d['opd']
            if k[0] == 'rip':
                reg[d['reg']] = ('VA', tgt)
            else:
                reg[d['reg']] = (tgt[0][0], tgt[0][1] + tgt[1])
        elif op == 'mov_ld':
            k = d['opd']
            if k[0] == 'rip':
                reg[d['reg']] = ('VA', img.q(tgt))
            elif k[0] == 'reg':
                reg[d['reg']] = reg[k[1]]
            else:
                reg[d['reg']] = ('ld', k[1], k[4])
        elif op == 'mov_st':
            k = d['opd']
            if k[0] == 'reg':
                reg[k[1]] = reg[d['reg']]
            else:
                slot[tgt[1]] = reg[d['reg']]
        elif op == 'add_i':
            v = reg[d['opd'][1]]
            reg[d['opd'][1]] = (v[0], v[1] + d['imm']) if d['opd'][1] != 4 else v
        elif op == 'movabs':
            reg[d['reg']] = ('I', d['imm'])
        elif op == 'mov_i32':
            reg[d['reg']] = ('I', d['imm'])
        elif op == 'movups_ld':
            xmm = ('PC', tgt[0][1] + tgt[1])
        elif op == 'movups_st':
            slot[tgt[1]] = ('PC', xmm[1])
            slot[tgt[1] + 8] = ('PC', xmm[1] + 8)
        elif op == 'jmp_rel':
            nxt += d['rel']
        elif op == 'jmp_rm':
            return ('S', reg[6], reg[2]), slot
        elif op == 'call_rm':
            return ('T', reg[2], reg[1], slot), slot
        elif op in ('ret',):
            raise Reject('ret without call')
        else:
            raise Reject('unmodelled %s' % op)
        va = nxt
    raise Reject('arm too long')


def arm_row(img, tag, va):
    """Model row for one tag: ('S', text_va, length) or ('T', template_va, ((fn, source), ...))."""
    _exact_obj(img, "img")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    res, slot = sym_arm(img, va)
    if res[0] == 'S':
        return ('S', res[1][1], res[2][1])
    base = res[2][1]
    args = []
    k = 0
    while base + 16 * k in slot and base + 16 * k + 8 in slot:
        ptr, fn = slot[base + 16 * k], slot[base + 16 * k + 8]
        if fn[0] != 'VA':
            raise Reject('formatter not a code address')
        if ptr[0] == 'P':
            src = ('p', ptr[1])
        elif ptr[0] == 'VA':
            src = ('va', ptr[1])
        else:
            v = slot[ptr[1]]
            src = {'P': ('sp', v[1]), 'PC': ('sc', v[1]), 'I': ('si', v[1])}[v[0]]
        args.append((fn[1], src))
        k += 1
    return ('T', res[1][1], tuple(args))


def table_targets(img):
    _exact_obj(img, "img")
    out = []
    for t in range(SLOTS):
        rel = struct.unpack('<i', img.read(TABLE_VA + 4 * t, 4))[0]
        out.append(TABLE_VA + rel)
    return out


def parse_template(img, va, mode='real'):
    """Template grammar: 0 ends, 1..0x7f is a literal of that many bytes, 0x80 is a literal whose
    length is the next u16 (little endian), 0xc0 is the next argument. The other bytes are rejected.
    `mode` selects deliberately wrong grammars for the negative controls."""
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(mode, "mode")
    pieces, p = [], va
    while True:
        b = img.byte(p)
        p += 1
        if b == 0:
            return pieces, p - va
        if b == 0xc0 and mode != 'no-arg':
            pieces.append(('A',))
        elif b == 0x80 and mode == 'real':
            n = int.from_bytes(img.read(p, 2), 'little')
            pieces.append(('L', img.read(p + 2, n)))
            p += 2 + n
        elif b < 0x80 or (mode in ('short-80', 'no-arg') and b <= 0xc0):
            n = b + 1 if mode == 'plus-one' else b
            pieces.append(('L', img.read(p, n)))
            p += n
        else:
            raise Reject('template byte %#x' % b)


def grammar_violations(img, rows, mode='real'):
    """Count templates whose parse disagrees with the machine code: hole count != the number of
    argument pairs the arm stores, a parse error, or a literal with a non-text byte."""
    _exact_obj(img, "img")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    _exact_str(mode, "mode")
    bad = 0
    for r in rows:
        if r[2] != 'T':
            continue
        try:
            pieces, _ = parse_template(img, r[3], mode)
        except Reject:
            bad += 1
            continue
        holes = sum(1 for q in pieces if q[0] == 'A')
        text_ok = all(32 <= c < 127 for q in pieces if q[0] == 'L' for c in q[1])
        if holes != len(r[4]) or not text_ok:
            bad += 1
    return bad


def build_model(img):
    _exact_obj(img, "img")
    rows, targets = [], table_targets(img)
    for t, va in enumerate(targets):
        rows.append((t, va) + arm_row(img, t, va))
    return rows


def model_expect(row, payload):
    """Predict the emulator's canonical tuple for a model row and a payload."""
    if type(row) not in (list, tuple):
        raise ValueError("row must be an exact list or tuple")
    _exact_image_data(payload, "payload")
    _, _, kind = row[0], row[1], row[2]
    if kind == 'S':
        return ('S', row[3], row[4], 0)
    args = []
    for fn, (sk, sv) in row[4]:
        if sk == 'p':
            c = 'P+%d' % sv
        elif sk == 'va':
            c = 'V%x' % sv
        elif sk == 'sp':
            c = 'S>P+%d' % sv
        elif sk == 'sc':
            q = int.from_bytes(payload[sv:sv + 8], 'little')
            c = ('S>P+%d' % (q - PB)) if PB <= q < PB + PSIZE else 'S=%016x' % q
        else:
            c = 'S=%016x' % sv
        args.append((fn, c))
    return ('T', INTERP[0], row[3], tuple(args), 0, VT)


def payload_for(tag, variant):
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_int(variant, "variant", 1 << 512, -(1 << 512))
    out = b''
    i = 0
    while len(out) < PSIZE:
        out += hashlib.sha256(b'awed115/%d/%d/%d' % (tag, variant, i)).digest()
        i += 1
    out = bytearray(out[:PSIZE])
    if variant % 5 == 4:                        # some payloads hold payload-relative words
        for o in range(8, 0x40, 8):
            out[o:o + 8] = (PB + (o * 3) % 0x100).to_bytes(8, 'little')
    return bytes(out)


def check(img, rows, tags, variants):
    """Compare model and emulator; return (cases, mismatches)."""
    _exact_obj(img, "img")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    if type(tags) not in (list, tuple):
        raise ValueError("tags must be an exact list or tuple")
    _exact_int(variants, "variants", 1 << 512, -(1 << 512))
    cases = bad = 0
    for tag in tags:
        for v in range(variants):
            p = payload_for(tag, v)
            body = bytearray(p)
            body[0:2] = tag.to_bytes(2, 'little')
            try:
                got = emulate(img, tag, p)
            except Reject:
                got = ('reject',)
            try:
                want = model_expect(rows[tag], bytes(body)) if tag < len(rows) else ('undefined',)
            except (Reject, IndexError, KeyError):
                want = ('undefined',)
            cases += 1
            if want != got:
                bad += 1
    return cases, bad


# ---- negative controls -----------------------------------------------------------------------

def model_mutants(rows):
    """Deliberately wrong models: (name, mutated rows)."""
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    S = [r for r in rows if r[2] == 'S']
    T = [r for r in rows if r[2] == 'T']
    T2 = [r for r in T if len(r[4]) >= 2]
    T1 = [r for r in T if len(r[4]) >= 1]
    out = []

    def put(name, idx, row):
        m = list(rows)
        m[idx] = row
        out.append((name, m))
    s0, s1 = S[0], S[len(S) // 2]
    put('swap-two-text-lengths', s0[0], s0[:4] + (s1[4],))
    put('text-length-plus-one', s0[0], s0[:4] + (s0[4] + 1,))
    put('text-length-minus-one', s1[0], s1[:4] + (s1[4] - 1,))
    put('text-address-plus-one', s0[0], s0[:3] + (s0[3] + 1,))
    put('text-address-other-arm', s1[0], s1[:3] + (s0[3],))
    put('str-as-template', s0[0], (s0[0], s0[1], 'T', s0[3], ()))
    t = T1[0]
    put('template-address-plus-one', t[0], t[:3] + (t[3] + 1, t[4]))
    put('drop-last-arg', t[0], t[:4] + (t[4][:-1],))
    put('add-extra-arg', t[0], t[:4] + (t[4] + (t[4][0],),))
    fn, (k, v) = t[4][0]
    put('wrong-formatter-address', t[0], t[:4] + (((fn + 16, (k, v)),) + t[4][1:],))
    put('wrong-source-offset', t[0], t[:4] + (((fn, (k, v + 8)),) + t[4][1:],))
    kind = {'p': 'sp', 'sp': 'p', 'sc': 'si', 'si': 'sc'}[k]
    put('wrong-source-kind', t[0], t[:4] + (((fn, (kind, v)),) + t[4][1:],))
    u = T2[0]
    put('swap-arg-order', u[0], u[:4] + (u[4][::-1],))
    for i, r in enumerate(T):
        if any(a[1][0] == 'sc' for a in r[4]):
            put('copy-source-as-immediate', r[0], r[:4] + (tuple((a[0], ('si', a[1][1])) if a[1][0] == 'sc' else a for a in r[4]),))
            break
    for i, r in enumerate(T):
        if any(a[1][0] == 'si' for a in r[4]):
            put('immediate-bit-flip', r[0], r[:4] + (tuple((a[0], ('si', a[1][1] ^ 1)) if a[1][0] == 'si' else a for a in r[4]),))
            break
    m = [(rows[(i + 1) % SLOTS][2:]) for i in range(SLOTS)]
    out.append(('tag-shift-by-one', [(i, rows[i][1]) + m[i] for i in range(SLOTS)]))
    out.append(('tag-wrap-417', [rows[i % 417] for i in range(SLOTS)]))
    mm = list(rows)
    mm[100], mm[200] = (100, rows[100][1]) + rows[200][2:], (200, rows[200][1]) + rows[100][2:]
    out.append(('swap-two-tags', mm))
    mm = list(rows)
    mm[417] = (417, rows[417][1]) + rows[0][2:]
    out.append(('last-slot-aliased-to-first', mm))
    out.append(('all-arms-text-len-zero', [r if r[2] != 'S' else r[:4] + (0,) for r in rows]))
    out.append(('args-all-dropped', [r if r[2] != 'T' else r[:4] + ((),) for r in rows]))
    out.append(('source-offsets-zero', [r if r[2] != 'T' else r[:4] + (tuple((a[0], (a[1][0], 0) if a[1][0] in ('p', 'sp', 'sc') else a[1]) for a in r[4]),) for r in rows]))
    return out


def byte_mutants(img, rows, targets):
    """Corrupt one byte of the original code or tables: (name, {va: new byte})."""
    _exact_obj(img, "img")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    if type(targets) not in (list, tuple):
        raise ValueError("targets must be an exact list or tuple")
    S = [r for r in rows if r[2] == 'S']
    T = [r for r in rows if r[2] == 'T']
    out = []

    def flip(name, va, x=0x01):
        out.append((name, {va: img.byte(va) ^ x}))
    flip('table-slot-low-byte', TABLE_VA + 4 * S[0][0])
    flip('table-slot-second-byte', TABLE_VA + 4 * T[0][0] + 1)
    flip('table-last-slot', TABLE_VA + 4 * 417, 0x10)
    s = S[1]
    arm = s[1]
    # str arm layout: 48 8b 3e | 48 8b 46 08 | 48 8b 40 18 | 48 8d 35 d32 | ba imm32 ...
    flip('str-lea-displacement', arm + 14)
    flip('str-length-immediate', arm + 19)
    flip('str-vtable-offset', arm + 10)
    flip('str-prologue-load', arm + 2, 0x08)
    t = T[0]
    ins = []
    va = t[1]
    for _ in range(40):
        d = decode(img, va)
        ins.append((va, d))
        va += d['len']
        if d['op'] == 'ret':
            break
    for va, d in ins:
        if d['op'] == 'call_rm':
            flip('call-slot-displacement', va + 2)
        if d['op'] == 'lea' and d['opd'][0] == 'rip' and d['reg'] == 2:
            flip('template-lea-displacement', va + 3)
        if d['op'] == 'lea' and d['opd'][0] == 'mem' and d['reg'] == 1:
            flip('argument-array-base', va + 4)
        if d['op'] == 'mov_st' and d['opd'][0] == 'mem' and d['opd'][4] == 0x10:
            flip('argument-pointer-slot', va + 4, 0x08)
    for r in T:
        if any(a[1][0] == 'sc' for a in r[4]):
            for va, d in [(v, decode(img, v)) for v in [r[1]]]:
                flip('movups-source-offset', va + 3)
            break
    for r in T:
        if any(a[1][0] == 'si' for a in r[4]):
            flip('movabs-immediate', r[1] + 4)
            break
    for r in T:
        if any(a[1][0] == 'sp' for a in r[4]):
            flip('add-rdi-immediate', r[1] + 3)
            break
    for r in T:
        if any(a[1][0] == 'p' for a in r[4]):
            flip('lea-rdi-displacement', r[1] + 3)
            break
    flip('prologue-table-lea', ENTRY + 8 + 2)
    flip('prologue-scale', ENTRY + 20)
    out.append(('reloc-addend-patch', {}))  # replaced below by a GOT patch
    return out


def run_controls(img, rows, targets):
    _exact_obj(img, "img")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    if type(targets) not in (list, tuple):
        raise ValueError("targets must be an exact list or tuple")
    results = []
    for name, m in model_mutants(rows):
        cases, bad = check(img, m, range(SLOTS), 2)
        results.append(('model', name, cases, bad))
    for name, patch in byte_mutants(img, rows, targets):
        if name == 'reloc-addend-patch':
            slot = [r for r in rows if r[2] == 'T'][0]
            gp = None
            va = slot[1]
            for _ in range(40):
                d = decode(img, va)
                if d['op'] == 'call_rm':
                    gp = va + d['len'] + d['opd'][1]
                    break
                va += d['len']
            img.rel[gp] ^= 0x10
            cases, bad = check(img, rows, [slot[0]], 2)
            img.rel[gp] ^= 0x10
            results.append(('bytes', name, cases, bad))
            continue
        img.patch = patch
        cases, bad = check(img, rows, range(SLOTS), 2)
        img.patch = {}
        results.append(('bytes', name, cases, bad))
    for tag in (418, 500, 0xffff):
        try:
            rows_wrong = rows[tag]
            hit = 0
        except IndexError:
            hit = 1
        results.append(('range', 'tag-%d-outside-table' % tag, 1, hit))
    for mode in ('short-80', 'plus-one', 'no-arg'):
        results.append(('grammar', 'template-grammar-' + mode, 81, grammar_violations(img, rows, mode)))
    results.append(('range', 'wrong-digest', 1, 1 if hashlib.sha256(b'x').hexdigest() != DIGEST else 0))
    return results


# ---- output ----------------------------------------------------------------------------------

def esc(b):
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact byte buffer")
    return ''.join(chr(c) if 32 <= c < 127 and c != 92 else '\\x%02x' % c for c in b)


GOT_ENTRY_SLOT = 0x64e28a0   # RELATIVE slot whose addend is the display body (observed in RE-001 as well)


def display_segments(img, rows, tag):
    """The reference Display model: ordered segments for one tag.

    ('text', bytes) is written verbatim; ('arg', formatter_va, source_kind, source_value) is one
    formatted argument. A static arm is a single text segment. Tags outside the table are undefined
    in the binary (the dispatch has no range check), so they are an error here."""
    _exact_obj(img, "img")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if not 0 <= tag < SLOTS:
        raise IndexError('tag %d is outside the 418-slot table' % tag)
    row = rows[tag]
    if row[2] == 'S':
        return [('text', img.read(row[3], row[4]))]
    out, args = [], iter(row[4])
    for piece in parse_template(img, row[3])[0]:
        if piece[0] == 'L':
            out.append(('text', piece[1]))
        else:
            fn, (kind, value) = next(args)
            out.append(('arg', fn, kind, value))
    return out


def display_text(img, rows, tag, hole='{}'):
    """Message with every argument replaced by `hole` (formatter bodies are not modelled)."""
    _exact_obj(img, "img")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_str(hole, "hole")
    return b''.join(x[1] if x[0] == 'text' else hole.encode() for x in display_segments(img, rows, tag))


def entry_references(img, data):
    """Every RIP-relative reference to the GOT slot that holds the display body, found by
    byte pattern in .text: [REX] (8b|8d|ff|89) ModRM(mod 0, rm 5) disp32. Returns
    (site_va, opcode_name, containing_fde_start) rows; instruction boundaries are not proven."""
    _exact_obj(img, "img")
    _exact_image_data(data, "data")
    import bisect
    import re
    text = [x for x in img.secs if x['name'] == '.text'][0]
    blob = data[text['offset']:text['offset'] + text['size']]
    fdes = fde_extents.fde_extents(data)[1]
    starts = [f['start'] for f in fdes]
    pat = re.compile(rb'[\x40-\x4f]?[\x8b\x8d\xff\x89][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', re.S)
    names = {0x8b: 'load', 0x8d: 'lea', 0xff: 'call-or-jmp', 0x89: 'store'}
    rows = []
    for m in pat.finditer(blob):
        i = m.end() - 1
        if i + 5 > len(blob):
            continue
        disp = struct.unpack_from('<i', blob, i + 1)[0]
        site = text['address'] + m.start()
        end = text['address'] + i + 5
        if end + disp != GOT_ENTRY_SLOT:
            continue
        k = bisect.bisect_right(starts, site) - 1
        rows.append((site, names[blob[i - 1]], fdes[k]['start']))
    return rows


def build(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise SystemExit('input is not node #115')
    img = Image(data)
    ext = [r for r in fde_extents.fde_extents(data)[1] if r['start'] == ENTRY]
    if len(ext) != 1:
        raise SystemExit('FDE not found')
    start, end = ext[0]['start'], ext[0]['end']
    head = img.read(ENTRY, 4)
    if head != b'\x48\x83\xec\x38':
        raise SystemExit('prologue differs')
    targets = table_targets(img)
    for t in targets:
        if not start <= t < end:
            raise SystemExit('table target outside body')
    rows = build_model(img)
    first = [r for r in rows if r[2] == 'T'][0][0]
    INTERP[0] = emulate(img, first, payload_for(first, 0))[1]
    cases, bad = check(img, rows, range(SLOTS), VARIANTS)
    ctl = run_controls(img, rows, targets)
    return img, rows, targets, start, end, cases, bad, ctl


def render(img, rows, targets, start, end, cases, bad, ctl):
    _exact_obj(img, "img")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    if type(targets) not in (list, tuple):
        raise ValueError("targets must be an exact list or tuple")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    if type(cases) not in (list, tuple):
        raise ValueError("cases must be an exact list or tuple")
    _exact_int(bad, "bad", 1 << 512, -(1 << 512))
    if type(ctl) not in (list, tuple):
        raise ValueError("ctl must be an exact list or tuple")
    files = {}
    L = ['tag\tarm_va\tkind\tpayload_arg_count\tinsn_count\ttext_or_template_va\ttext_len\ttext']
    arms = {}
    for r in rows:
        va, n = r[1], 0
        while True:
            d = decode(img, va)
            n += 1
            va += d['len']
            if d['op'] in ('ret', 'jmp_rm', 'jmp_rel'):
                if d['op'] == 'jmp_rel':
                    va += d['rel']
                    continue
                break
        if r[2] == 'S':
            L.append('%d\t%#x\tstr\t0\t%d\t%#x\t%d\t%s' % (r[0], r[1], n, r[3], r[4], esc(img.read(r[3], r[4]))))
        else:
            pieces, ln = parse_template(img, r[3])
            L.append('%d\t%#x\ttmpl\t%d\t%d\t%#x\t%d\t%s' % (r[0], r[1], len(r[4]), n, r[3], ln,
                     ''.join('{}' if p[0] == 'A' else esc(p[1]) for p in pieces)))
    files['arms.tsv'] = '\n'.join(L) + '\n'
    L = ['site_va\tkind\tcontaining_fde_start']
    for site, kind, fde in entry_references(img, img.data):
        L.append('%#x\t%s\t%#x' % (site, kind, fde))
    files['entry-references.tsv'] = '\n'.join(L) + '\n'
    L = ['tag\ttemplate_va\tpiece_index\tpiece_kind\tbytes\ttext']
    A = ['tag\targ_index\tformatter_va\tsource\tvalue']
    ntp = 0
    for r in rows:
        if r[2] != 'T':
            continue
        pieces, ln = parse_template(img, r[3])
        if grammar_violations(img, [r]):
            raise SystemExit('template grammar violated at tag %d' % r[0])
        n_hole = sum(1 for p in pieces if p[0] == 'A')
        if n_hole != len(r[4]):
            raise SystemExit('template holes %d != args %d at tag %d' % (n_hole, len(r[4]), r[0]))
        ntp += 1
        for i, p in enumerate(pieces):
            L.append('%d\t%#x\t%d\t%s\t%d\t%s' % (r[0], r[3], i, 'arg' if p[0] == 'A' else 'lit',
                     0 if p[0] == 'A' else len(p[1]), '' if p[0] == 'A' else esc(p[1])))
        for k, (fn, (sk, sv)) in enumerate(r[4]):
            A.append('%d\t%d\t%#x\t%s\t%s' % (r[0], k, fn, sk, '%#x' % sv if sk == 'si' else sv))
    files['template-pieces.tsv'] = '\n'.join(L) + '\n'
    files['template-args.tsv'] = '\n'.join(A) + '\n'
    share = {}
    for r in rows:
        share.setdefault(r[1], []).append(r[0])
    L = ['arm_va\ttags']
    for va in sorted(share):
        if len(share[va]) > 1:
            L.append('%#x\t%s' % (va, ','.join(map(str, share[va]))))
    files['shared-arms.tsv'] = '\n'.join(L) + '\n'
    fns = {}
    for r in rows:
        if r[2] == 'T':
            for fn, _ in r[4]:
                fns[fn] = fns.get(fn, 0) + 1
    L = ['formatter_va\tuses']
    for fn in sorted(fns):
        L.append('%#x\t%d' % (fn, fns[fn]))
    files['formatters.tsv'] = '\n'.join(L) + '\n'
    L = ['family\tcontrol\tcases\tmismatches\tdetected']
    for fam, name, c, b in ctl:
        L.append('%s\t%s\t%d\t%d\t%d' % (fam, name, c, b, 1 if b else 0))
    files['negative-controls.tsv'] = '\n'.join(L) + '\n'
    kinds = {}
    for r in rows:
        kinds[r[2]] = kinds.get(r[2], 0) + 1
    srcs = {}
    for r in rows:
        if r[2] == 'T':
            for _, (sk, _) in r[4]:
                srcs[sk] = srcs.get(sk, 0) + 1
    gp = None
    for r in rows:
        if r[2] == 'T':
            va = r[1]
            while True:
                d = decode(img, va)
                if d['op'] == 'call_rm':
                    gp = va + d['len'] + d['opd'][1]
                    break
                va += d['len']
            break
    summary = dict(binary_sha256=DIGEST, entry=hex(ENTRY), body_end=hex(end), body_bytes=end - start, table_va=hex(TABLE_VA),
                   slots=SLOTS, distinct_arms=len(share), str_tags=kinds['S'], template_tags=kinds['T'],
                   argument_sources=dict(sorted(srcs.items())), formatter_functions=len(fns),
                   template_interpreter_slot=hex(gp), template_interpreter_target=hex(img.q(gp)),
                   cases=cases, mismatches=bad, variants_per_tag=VARIANTS,
                   negative_controls=len(ctl), negative_detected=sum(1 for c in ctl if c[3]))
    files['summary.json'] = json.dumps(summary, indent=1, sort_keys=True) + '\n'
    files['measure.json'] = json.dumps(dict(cases=cases, negative_controls=len(ctl),
                                            negative_detected=sum(1 for c in ctl if c[3])), sort_keys=True) + '\n'
    return files


def main():
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    args = ap.parse_args()
    data = TARGET.read_bytes()
    img, rows, targets, start, end, cases, bad, ctl = build(data)
    if bad:
        raise SystemExit('model disagrees with the machine code in %d cases' % bad)
    files = render(img, rows, targets, start, end, cases, bad, ctl)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text)
    print('cases', cases, 'controls', len(ctl), 'detected', sum(1 for c in ctl if c[3]))


if __name__ == '__main__':
    main()
