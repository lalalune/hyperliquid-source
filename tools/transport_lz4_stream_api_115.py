#!/usr/bin/env python3
"""Reconstruct the node #115 native LZ4 stream-management entry points.

Python 3 standard library plus the repository ELF section reader only.  The
tool reads the pinned node #115 bytes, decodes the selected function bodies with
a small fixed-pattern x86-64 decoder, evaluates them concretely over generated
inputs (the target is never executed), and compares every outcome with an
independent Python re-implementation.  Output files are deterministic.
"""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_index  # noqa: E402

NODE_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE_PATH = 'artifacts/node/115/hl-node'
M64 = (1 << 64) - 1
M32 = (1 << 32) - 1
STEP_LIMIT = [400000]

# name -> start VA of the function body in node #115 (FDE starts, checked below)
FUNCTIONS = {
    'LZ4_compressBound': 0x62e5bf0,
    'LZ4_initStream': 0x62e5c20,
    'LZ4_createStream': 0x62e5c60,
    'LZ4_resetStream': 0x62e5c90,
    'LZ4_freeStream': 0x62e5ca0,
    'LZ4_loadDict': 0x62e5cd0,
    'LZ4_createStreamDecode': 0x62ed7a0,
    'LZ4_freeStreamDecode': 0x62ed7c0,
    'LZ4_setStreamDecode': 0x62ed7f0,
    'LZ4_freeStreamHC': 0x6300640,
    'LZ4_setCompressionLevel': 0x6300670,
    'LZ4_createStreamHC': 0x6300690,
    'LZ4_initStreamHC': 0x63006c0,
    'LZ4_resetStreamHC': 0x6300710,
}
# labels follow the vendored lz4 1.10.0 naming recorded by the vendor census;
# the bytes, not the labels, are what this tool evaluates.

CTX_SIZE = 0x4020
HC_SIZE = 0x40038
DICT_MAX = 0x10000
HASH_MUL = 0xcf1bbcdcbb000000
FAULT = 'fault'


class ToolError(Exception):
    pass


class Fault(Exception):
    """Evaluation left the supported byte patterns or the selected extents."""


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
    _exact_list(ALU, "alu")
    _exact_pinned(ALU, "alu")
    _exact_list(BYTE_DAMAGE, "byte damage")
    _exact_pinned(BYTE_DAMAGE, "byte damage")
    _exact_list(CC, "cc")
    _exact_pinned(CC, "cc")
    _exact_int(CTX_SIZE, "ctx size", 1 << 512, -(1 << 512))
    _exact_int(DICT_MAX, "dict max", 1 << 512, -(1 << 512))
    _exact_str(FAULT, "fault")
    _exact_dict(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_int(HASH_MUL, "hash mul", 1 << 512, -(1 << 512))
    _exact_int(HC_SIZE, "hc size", 1 << 512, -(1 << 512))
    _exact_int(HEAP_BASE, "heap base", 1 << 512, -(1 << 512))
    _exact_int(M32, "m32", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_dict(NARROW_RETURN, "narrow return")
    _exact_pinned(NARROW_RETURN, "narrow return")
    _exact_str(NODE_PATH, "node path")
    _exact_str(NODE_SHA256, "node sha256")
    _exact_list(REGS, "regs")
    _exact_pinned(REGS, "regs")
    _exact_int(RETURN_MARK, "return mark", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_dict(SPEC, "spec")
    _exact_int(STACK_TOP, "stack top", 1 << 512, -(1 << 512))
    _exact_list(STEP_LIMIT, "step limit")
    _exact_pinned(STEP_LIMIT, "step limit")
    _exact_set(VOID_RETURN, "void return")
    _exact_pinned(VOID_RETURN, "void return")

def fail(message):
    _exact_str(message, "message")
    raise ToolError(message)


def s32(v):
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= M32
    return v - (1 << 32) if v >> 31 else v


def s64(v):
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= M64
    return v - (1 << 64) if v >> 63 else v


# --------------------------------------------------------------------------
# image access
# --------------------------------------------------------------------------

class Image:
    def __init__(self, data):
        _exact_image_data(data, "data")
        if hashlib.sha256(data).hexdigest() != NODE_SHA256:
            fail('input is not node #115 (SHA-256 mismatch)')
        self.data = data
        self.secs = [s for s in elf_index.sections(data) if s['type'] != 8]
        self.patches = {}
        self.cache = {}
        self.starts = self._fde_starts()
        self.plt = self._plt_names()

    def offset(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        for s in self.secs:
            if s['address'] and s['address'] <= va < s['address'] + s['size']:
                return va - s['address'] + s['offset']
        raise Fault(f'address {va:#x} outside every file-backed section')

    def byte(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        if va in self.patches:
            return self.patches[va]
        return self.data[self.offset(va)]

    def window(self, va, n=16):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return bytes(self.byte(va + i) for i in range(n))

    def _section(self, name):
        _exact_str(name, "name")
        for s in self.secs:
            if s['name'] == name:
                return s
        fail(f'missing section {name}')

    def _fde_starts(self):
        hdr = self._section('.eh_frame_hdr')
        off = hdr['offset']
        if self.data[off + 3] != 0x3b:
            fail('unexpected eh_frame_hdr table encoding')
        count = struct.unpack_from('<I', self.data, off + 8)[0]
        out = []
        for i in range(count):
            start = struct.unpack_from('<i', self.data, off + 12 + 8 * i)[0]
            out.append(start + hdr['address'])
        return sorted(set(out))

    def extent(self, start):
        _exact_int(start, "start", 1 << 512, -(1 << 512))
        i = bisect.bisect_left(self.starts, start)
        if i >= len(self.starts) - 1 or self.starts[i] != start:
            fail(f'{start:#x} is not an FDE start')
        return start, self.starts[i + 1]

    def _plt_names(self):
        rela = self._section('.rela.plt')
        symtab = self._section('.dynsym')
        strtab = self._section('.dynstr')
        slot_name = {}
        for i in range(rela['size'] // 24):
            slot, info, _ = struct.unpack_from('<QQq', self.data, rela['offset'] + 24 * i)
            if info & 0xffffffff != 7:
                continue
            sym = info >> 32
            name_off = struct.unpack_from('<I', self.data, symtab['offset'] + 24 * sym)[0]
            end = self.data.index(b'\0', strtab['offset'] + name_off)
            slot_name[slot] = self.data[strtab['offset'] + name_off:end].decode()
        plt = self._section('.plt')
        names = {}
        for va in range(plt['address'], plt['address'] + plt['size'], 16):
            o = va - plt['address'] + plt['offset']
            if self.data[o:o + 2] == b'\xff\x25':
                disp = struct.unpack_from('<i', self.data, o + 2)[0]
                slot = va + 6 + disp
                if slot in slot_name:
                    names[va] = slot_name[slot]
        return names


# --------------------------------------------------------------------------
# decoder: fixed byte patterns only
# --------------------------------------------------------------------------

REGS = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
CC = ['o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a', 's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g']
ALU = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp']


class Insn:
    __slots__ = ('va', 'size', 'op', 'bits', 'dst', 'src', 'imm', 'cc', 'raw')

    def __init__(self, va, size, op, bits=64, dst=None, src=None, imm=0, cc=None):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _exact_int(bits, "bits", 1 << 512, -(1 << 512))
        if type(dst) is bool or type(dst) is float or (isinstance(dst, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(dst) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("dst must be exact")
        if type(src) is bool or type(src) is float or (isinstance(src, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(src) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("src must be exact")
        if type(imm) is bool or type(imm) is float or (isinstance(imm, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(imm) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("imm must be exact")
        if type(cc) is bool or type(cc) is float or (isinstance(cc, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cc) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cc must be exact")
        self.va, self.size, self.op, self.bits = va, size, op, bits
        self.dst, self.src, self.imm, self.cc = dst, src, imm, cc
        self.raw = b''

    def text(self):
        parts = [self.op if self.cc is None else self.op + self.cc, str(self.bits)]
        for field in (self.dst, self.src):
            parts.append('-' if field is None else field_text(field))
        parts.append(hex(self.imm & M64))
        return ' '.join(parts)


def field_text(f):
    if type(f) not in (list, tuple):
        raise ValueError("f must be an exact list or tuple")
    if f[0] == 'r':
        return REGS[f[1]]
    if f[0] == 'm':
        _, base, index, scale, disp = f
        s = '[' + ('' if base is None else REGS[base])
        if index is not None:
            s += f'+{REGS[index]}*{scale}'
        return s + f'{disp:+#x}]'
    return str(f)


def modrm(img, p, rex):
    """Return (mod, reg, rm_operand, next_p)."""
    _exact_obj(img, "img")
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    _exact_int(rex, "rex", 1 << 512, -(1 << 512))
    b = img.byte(p)
    mod, reg, rm = b >> 6, ((b >> 3) & 7) | ((rex & 4) << 1), b & 7
    p += 1
    if mod == 3:
        return mod, reg, ('r', rm | ((rex & 1) << 3)), p
    base = index = None
    scale = 1
    if rm == 4:
        sib = img.byte(p)
        p += 1
        scale = 1 << (sib >> 6)
        idx = ((sib >> 3) & 7) | ((rex & 2) << 2)
        if idx != 4:
            index = idx
        base = (sib & 7) | ((rex & 1) << 3)
        if sib & 7 == 5 and mod == 0:
            raise Fault('absolute sib base unsupported')
    elif rm == 5 and mod == 0:
        raise Fault('rip-relative operand unsupported in selected bodies')
    else:
        base = rm | ((rex & 1) << 3)
    disp = 0
    if mod == 1:
        disp = struct.unpack('<b', bytes([img.byte(p)]))[0]
        p += 1
    elif mod == 2:
        disp = struct.unpack('<i', img.window(p, 4))[0]
        p += 4
    return mod, reg, ('m', base, index, scale, disp), p


def decode(img, va):
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    key = (va, tuple(sorted(img.patches.items())))
    hit = img.cache.get(key)
    if hit is None:
        hit = img.cache[key] = decode_uncached(img, va)
    return hit


def decode_uncached(img, va):
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    p = va
    opsize16 = False
    rex = 0
    while True:
        b = img.byte(p)
        if b == 0x66:
            opsize16 = True
            p += 1
        elif b == 0xf3:
            p += 1
        else:
            break
    b = img.byte(p)
    if 0x40 <= b <= 0x4f:
        rex = b
        p += 1
        b = img.byte(p)
    wide = 64 if rex & 8 else (16 if opsize16 else 32)
    p += 1

    def done(op, **kw):
        ins = Insn(va, p - va, op, **kw)
        ins.raw = img.window(va, ins.size)
        return ins

    if b == 0x0f:
        b2 = img.byte(p)
        p += 1
        if b2 == 0x1e:  # endbr64 (f3 0f 1e fa)
            if img.byte(p) != 0xfa:
                raise Fault('unsupported 0f 1e form')
            p += 1
            return done('nop')
        if b2 == 0x1f:
            _, _, rm, p = modrm(img, p, rex)
            return done('nop')
        if 0x80 <= b2 <= 0x8f:
            rel = struct.unpack('<i', img.window(p, 4))[0]
            p += 4
            return done('jcc', cc=CC[b2 - 0x80], imm=p + rel)
        if 0x40 <= b2 <= 0x4f:
            _, reg, rm, p = modrm(img, p, rex)
            return done('cmov', bits=wide, dst=('r', reg), src=rm, cc=CC[b2 - 0x40])
        if b2 == 0xaf:
            _, reg, rm, p = modrm(img, p, rex)
            return done('imul2', bits=wide, dst=('r', reg), src=rm)
        raise Fault(f'unsupported 0f {b2:02x} at {va:#x}')
    if b in (0x31, 0x01, 0x29, 0x39, 0x85, 0x89, 0x21, 0x09):
        _, reg, rm, p = modrm(img, p, rex)
        op = {0x31: 'xor', 0x01: 'add', 0x29: 'sub', 0x39: 'cmp', 0x85: 'test',
              0x89: 'mov', 0x21: 'and', 0x09: 'or'}[b]
        return done(op, bits=wide, dst=rm, src=('r', reg))
    if b in (0x33, 0x03, 0x2b, 0x3b, 0x8b):
        _, reg, rm, p = modrm(img, p, rex)
        op = {0x33: 'xor', 0x03: 'add', 0x2b: 'sub', 0x3b: 'cmp', 0x8b: 'mov'}[b]
        return done(op, bits=wide, dst=('r', reg), src=rm)
    if b == 0x63:
        _, reg, rm, p = modrm(img, p, rex)
        return done('movsxd', bits=64, dst=('r', reg), src=rm)
    if b == 0x8d:
        _, reg, rm, p = modrm(img, p, rex)
        return done('lea', bits=wide, dst=('r', reg), src=rm)
    if b == 0x69:
        _, reg, rm, p = modrm(img, p, rex)
        imm = struct.unpack('<i', img.window(p, 4))[0]
        p += 4
        return done('imul3', bits=wide, dst=('r', reg), src=rm, imm=imm)
    if b in (0x81, 0x83):
        _, sub, rm, p = modrm(img, p, rex)
        sub &= 7
        if b == 0x83:
            imm = struct.unpack('<b', bytes([img.byte(p)]))[0]
            p += 1
        else:
            imm = struct.unpack('<i', img.window(p, 4))[0]
            p += 4
        return done(ALU[sub], bits=wide, dst=rm, imm=imm)
    if b == 0xc1:
        _, sub, rm, p = modrm(img, p, rex)
        imm = img.byte(p)
        p += 1
        op = {4: 'shl', 5: 'shr', 7: 'sar'}.get(sub & 7)
        if op is None:
            raise Fault('unsupported shift form')
        return done(op, bits=wide, dst=rm, imm=imm)
    if b == 0xf6:
        _, sub, rm, p = modrm(img, p, rex)
        if sub & 7 != 0:
            raise Fault('unsupported f6 form')
        imm = img.byte(p)
        p += 1
        return done('test8', bits=8, dst=rm, imm=imm)
    if b == 0xc7:
        _, sub, rm, p = modrm(img, p, rex)
        if sub & 7 != 0:
            raise Fault('unsupported c7 form')
        imm = struct.unpack('<i', img.window(p, 4))[0]
        p += 4
        return done('mov', bits=wide, dst=rm, imm=imm, src=('i',))
    if 0xb8 <= b <= 0xbf:
        reg = (b - 0xb8) | ((rex & 1) << 3)
        if rex & 8:
            imm = struct.unpack('<Q', img.window(p, 8))[0]
            p += 8
        else:
            imm = struct.unpack('<I', img.window(p, 4))[0]
            p += 4
        return done('mov', bits=wide, dst=('r', reg), imm=imm, src=('i',))
    if 0x50 <= b <= 0x57:
        return done('push', dst=('r', (b - 0x50) | ((rex & 1) << 3)))
    if 0x58 <= b <= 0x5f:
        return done('pop', dst=('r', (b - 0x58) | ((rex & 1) << 3)))
    if 0x70 <= b <= 0x7f:
        rel = struct.unpack('<b', bytes([img.byte(p)]))[0]
        p += 1
        return done('jcc', cc=CC[b - 0x70], imm=p + rel)
    if b == 0xe8:
        rel = struct.unpack('<i', img.window(p, 4))[0]
        p += 4
        return done('call', imm=p + rel)
    if b == 0xe9:
        rel = struct.unpack('<i', img.window(p, 4))[0]
        p += 4
        return done('jmp', imm=p + rel)
    if b == 0xeb:
        rel = struct.unpack('<b', bytes([img.byte(p)]))[0]
        p += 1
        return done('jmp', imm=p + rel)
    if b == 0xc3:
        return done('ret')
    if b == 0x90:
        return done('nop')
    if b == 0xcc:
        return done('int3')
    raise Fault(f'unsupported opcode {b:02x} at {va:#x}')


# --------------------------------------------------------------------------
# concrete evaluator with recorded external calls
# --------------------------------------------------------------------------

STACK_TOP = 0x7ff000000000
RETURN_MARK = 0x5eed00000000
HEAP_BASE = 0x20000000000


def provider_byte(seed, addr):
    """Deterministic pseudo-random byte for every address not yet written."""
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    return ((addr * 0x9E3779B1 + seed * 0x85EBCA6B) >> 7) & 0xff


class Machine:
    def __init__(self, img, lo, hi, seed=1, malloc_fail=False):
        _exact_obj(img, "img")
        _exact_int(lo, "lo", 1 << 512, -(1 << 512))
        _exact_int(hi, "hi", 1 << 512, -(1 << 512))
        _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        _exact_bool(malloc_fail, "malloc_fail")
        self.img = img
        self.lo, self.hi = lo, hi
        self.regs = [0] * 16
        self.regs[4] = STACK_TOP
        self.flags = {'zf': 0, 'sf': 0, 'cf': 0, 'of': 0}
        self.writes = {}
        self.fills = []
        self.trace = []
        self.seed = seed
        self.malloc_fail = malloc_fail
        self.heap = HEAP_BASE
        self.steps = 0
        self.max_steps = STEP_LIMIT[0]

    # memory ----------------------------------------------------------
    def load_byte(self, a):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        if a in self.writes:
            return self.writes[a]
        for lo, hi, v in reversed(self.fills):
            if lo <= a < hi:
                return v
        return provider_byte(self.seed, a)

    def load(self, a, n):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        return int.from_bytes(bytes(self.load_byte((a + i) & M64) for i in range(n)), 'little')

    def store(self, a, n, v, record=True):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        _exact_int(v, "v", 1 << 512, -(1 << 512))
        _exact_bool(record, "record")
        for i in range(n):
            self.writes[(a + i) & M64] = (v >> (8 * i)) & 0xff
        if record:
            self.trace.append(('store', a, n, v & ((1 << (8 * n)) - 1)))

    # operands --------------------------------------------------------
    def addr(self, m):
        if type(m) is bool or type(m) is float or (isinstance(m, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(m) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("m must be exact")
        _, base, index, scale, disp = m
        a = disp
        if base is not None:
            a += self.regs[base]
        if index is not None:
            a += self.regs[index] * scale
        return a & M64

    def read(self, f, bits, imm=0):
        if type(f) is bool or type(f) is float or (isinstance(f, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(f) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("f must be exact")
        _exact_int(bits, "bits", 1 << 512, -(1 << 512))
        _exact_int(imm, "imm", 1 << 512, -(1 << 512))
        mask = (1 << bits) - 1
        if f[0] == 'r':
            return self.regs[f[1]] & mask
        if f[0] == 'm':
            return self.load(self.addr(f), bits // 8)
        if f[0] == 'i':
            return imm & mask
        raise Fault('bad operand')

    def write(self, f, bits, v):
        if type(f) is bool or type(f) is float or (isinstance(f, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(f) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("f must be exact")
        _exact_int(bits, "bits", 1 << 512, -(1 << 512))
        _exact_int(v, "v", 1 << 512, -(1 << 512))
        v &= (1 << bits) - 1
        if f[0] == 'r':
            if bits == 64:
                self.regs[f[1]] = v
            elif bits == 32:
                self.regs[f[1]] = v
            else:
                self.regs[f[1]] = (self.regs[f[1]] & ~0xffff & M64) | v
        elif f[0] == 'm':
            self.store(self.addr(f), bits // 8, v)
        else:
            raise Fault('bad destination')

    def push(self, v):
        _exact_int(v, "v", 1 << 512, -(1 << 512))
        self.regs[4] = (self.regs[4] - 8) & M64
        self.store(self.regs[4], 8, v, record=False)

    def pop(self):
        v = self.load(self.regs[4], 8)
        self.regs[4] = (self.regs[4] + 8) & M64
        return v

    # flags -----------------------------------------------------------
    def set_logic(self, r, bits):
        _exact_int(r, "r", 1 << 512, -(1 << 512))
        _exact_int(bits, "bits", 1 << 512, -(1 << 512))
        r &= (1 << bits) - 1
        self.flags.update(zf=int(r == 0), sf=r >> (bits - 1), cf=0, of=0)

    def set_add(self, a, b, bits, sub, carry_in=0):
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(b, "b", 1 << 512, -(1 << 512))
        _exact_int(bits, "bits", 1 << 512, -(1 << 512))
        if type(sub) is bool or type(sub) is float or (isinstance(sub, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(sub) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("sub must be exact")
        if type(carry_in) is bool or type(carry_in) is float or (isinstance(carry_in, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(carry_in) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("carry_in must be exact")
        m = (1 << bits) - 1
        if sub:
            r = (a - b) & m
            cf = int(a < b)
            of = int(((a ^ b) & (a ^ r)) >> (bits - 1) & 1)
        else:
            full = a + b
            r = full & m
            cf = int(full > m)
            of = int((~(a ^ b) & (a ^ r)) >> (bits - 1) & 1)
        self.flags.update(zf=int(r == 0), sf=r >> (bits - 1), cf=cf, of=of)
        return r

    def cond(self, cc):
        if type(cc) is bool or type(cc) is float or (isinstance(cc, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cc) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cc must be exact")
        f = self.flags
        table = {
            'o': f['of'], 'no': 1 - f['of'], 'b': f['cf'], 'ae': 1 - f['cf'],
            'e': f['zf'], 'ne': 1 - f['zf'], 'be': f['cf'] | f['zf'],
            'a': 1 - (f['cf'] | f['zf']), 's': f['sf'], 'ns': 1 - f['sf'],
            'l': int(f['sf'] != f['of']), 'ge': int(f['sf'] == f['of']),
            'le': f['zf'] | int(f['sf'] != f['of']),
            'g': 1 - (f['zf'] | int(f['sf'] != f['of'])),
        }
        if cc not in table:
            raise Fault('parity condition unsupported')
        return table[cc]

    # external calls ---------------------------------------------------
    def external(self, name):
        _exact_str(name, "name")
        r = self.regs
        if name == 'memset':
            p, v, n = r[7], r[6] & 0xff, r[2]
            self.trace.append(('memset', p, v, n))
            self.fills.append((p, p + n, v))
            r[0] = p
        elif name == 'malloc':
            self.trace.append(('malloc', r[7]))
            if self.malloc_fail:
                r[0] = 0
            else:
                r[0] = self.heap
                self.heap += (r[7] + 63) & ~63
        elif name == 'calloc':
            self.trace.append(('calloc', r[7], r[6]))
            if self.malloc_fail:
                r[0] = 0
            else:
                r[0] = self.heap
                n = r[7] * r[6]
                self.fills.append((self.heap, self.heap + n, 0))
                self.heap += (n + 63) & ~63
        elif name == 'free':
            self.trace.append(('free', r[7]))
            r[0] = 0
        else:
            raise Fault(f'unsupported import {name}')

    # execution -------------------------------------------------------
    def run(self, entry, args):
        _exact_int(entry, "entry", 1 << 512, -(1 << 512))
        if type(args) not in (list, tuple):
            raise ValueError("args must be an exact list or tuple")
        order = [7, 6, 2, 1, 8, 9]
        for reg, v in zip(order, args):
            self.regs[reg] = v & M64
        self.push(RETURN_MARK)
        pc = entry
        while True:
            if pc == RETURN_MARK:
                return self.regs[0], self.trace
            self.steps += 1
            if self.steps > self.max_steps:
                raise Fault('step limit')
            if pc in self.img.plt:
                self.external(self.img.plt[pc])
                pc = self.pop()
                continue
            if not self.lo <= pc < self.hi:
                raise Fault(f'control left the selected extents at {pc:#x}')
            ins = decode(self.img, pc)
            pc = self.step(ins)

    def step(self, ins):
        _exact_obj(ins, "ins")
        op, bits = ins.op, ins.bits
        nxt = ins.va + ins.size
        r = self.regs
        mask = (1 << bits) - 1 if bits else 0
        if op == 'nop':
            return nxt
        if op == 'int3':
            raise Fault('int3 reached')
        if op in ('mov', 'xor', 'add', 'sub', 'cmp', 'test', 'and', 'or'):
            if ins.src is not None and ins.src[0] == 'i':
                src = ins.imm & mask
            elif ins.src is not None:
                src = self.read(ins.src, bits)
            else:
                src = ins.imm & mask
            if op == 'mov':
                self.write(ins.dst, bits, src)
                return nxt
            dst = self.read(ins.dst, bits)
            if op == 'cmp':
                self.set_add(dst, src, bits, True)
            elif op == 'test':
                self.set_logic(dst & src, bits)
            elif op == 'sub':
                self.write(ins.dst, bits, self.set_add(dst, src, bits, True))
            elif op == 'add':
                self.write(ins.dst, bits, self.set_add(dst, src, bits, False))
            else:
                res = {'xor': dst ^ src, 'and': dst & src, 'or': dst | src}[op]
                self.set_logic(res, bits)
                self.write(ins.dst, bits, res)
            return nxt
        if op == 'test8':
            self.set_logic(self.read(ins.dst, 8) & ins.imm, 8)
            return nxt
        if op == 'movsxd':
            v = self.read(ins.src, 32)
            self.write(ins.dst, 64, s32(v))
            return nxt
        if op == 'lea':
            self.write(ins.dst, bits, self.addr(ins.src))
            return nxt
        if op in ('imul3', 'imul2'):
            a = self.read(ins.src, bits)
            b = ins.imm & mask if op == 'imul3' else self.read(ins.dst, bits)
            sa = a - (1 << bits) if a >> (bits - 1) else a
            sb = b - (1 << bits) if b >> (bits - 1) else b
            full = sa * sb
            res = full & mask
            sres = res - (1 << bits) if res >> (bits - 1) else res
            ovf = int(sres != full)
            self.flags.update(cf=ovf, of=ovf)
            self.write(ins.dst, bits, res)
            return nxt
        if op in ('shl', 'shr', 'sar'):
            v = self.read(ins.dst, bits)
            n = ins.imm & (0x3f if bits == 64 else 0x1f)
            if op == 'shl':
                res = (v << n) & mask
            elif op == 'shr':
                res = v >> n
            else:
                sv = v - (1 << bits) if v >> (bits - 1) else v
                res = (sv >> n) & mask
            if n:
                self.set_logic(res, bits)
            self.write(ins.dst, bits, res)
            return nxt
        if op == 'cmov':
            if self.cond(ins.cc):
                self.write(ins.dst, bits, self.read(ins.src, bits))
            elif bits == 32:
                r[ins.dst[1]] &= M32
            return nxt
        if op == 'jcc':
            return ins.imm if self.cond(ins.cc) else nxt
        if op == 'jmp':
            return ins.imm
        if op == 'call':
            self.push(nxt)
            return ins.imm
        if op == 'ret':
            return self.pop()
        if op == 'push':
            self.push(r[ins.dst[1]])
            return nxt
        if op == 'pop':
            r[ins.dst[1]] = self.pop()
            return nxt
        raise Fault(f'unimplemented operation {op}')


# --------------------------------------------------------------------------
# independent specification (no use of the byte evaluator)
# --------------------------------------------------------------------------

def spec_bound(n):
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    n &= M32
    if n > 0x7e000000:
        return 0, []
    return (n + n // 255 + 16) & M32, []


def spec_init(p, size):
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if size < CTX_SIZE or p == 0 or p & 7:
        return 0, []
    return p, [('memset', p, 0, CTX_SIZE)]


def spec_create(fail_alloc, heap=HEAP_BASE):
    _exact_bool(fail_alloc, "fail_alloc")
    _exact_int(heap, "heap", 1 << 512, -(1 << 512))
    t = [('malloc', CTX_SIZE)]
    if fail_alloc:
        return 0, t
    return heap, t + spec_init(heap, CTX_SIZE)[1]


def spec_reset(p):
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    return p, [('memset', p, 0, CTX_SIZE)]


def spec_free(p):
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    return 0, ([('free', p)] if p else [])


def spec_load_dict(ctx, dic, size, seed):
    if type(ctx) is bool or type(ctx) is float or (isinstance(ctx, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ctx) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ctx must be exact")
    if type(dic) is bool or type(dic) is float or (isinstance(dic, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(dic) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("dic must be exact")
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    size &= M32
    t = [('memset', ctx, 0, CTX_SIZE)]
    cur = 0x10000
    t.append(('store', ctx + 0x4010, 4, cur))
    ssize = s32(size)
    if ssize <= 7:
        return 0, t
    end = (dic + ssize) & M64
    p = dic
    n = ssize
    if ssize > DICT_MAX:
        p = (end - DICT_MAX) & M64
        n = DICT_MAX
    base = (end - cur) & M64
    t.append(('store', ctx + 0x4000, 8, p))
    t.append(('store', ctx + 0x4018, 4, n))
    t.append(('store', ctx + 0x4014, 4, 2))
    limit = (end - 8) & M64
    while p <= limit:
        word = sum(provider_byte(seed, p + i) << (8 * i) for i in range(8))
        h = ((word * HASH_MUL) & M64) >> 52
        t.append(('store', ctx + 4 * h, 4, (p - base) & M32))
        p = (p + 3) & M64
    return n, t


def spec_create_decode(fail_alloc):
    _exact_bool(fail_alloc, "fail_alloc")
    t = [('calloc', 1, 0x20)]
    return (0 if fail_alloc else HEAP_BASE), t


def spec_set_decode(p, dic, size):
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    if type(dic) is bool or type(dic) is float or (isinstance(dic, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(dic) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("dic must be exact")
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    size &= M32
    ssize = s32(size)
    end = (dic + ssize) & M64 if ssize else dic
    t = [('store', p, 8, 0), ('store', p + 0x18, 8, ssize & M64),
         ('store', p + 0x10, 8, 0), ('store', p + 8, 8, end)]
    return 1, t


def spec_level(p, lvl):
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    _exact_int(lvl, "lvl", 1 << 512, -(1 << 512))
    lvl = s32(lvl)
    v = 9 if lvl <= 0 else min(lvl, 12)
    return None, [('store', (p + 0x40024) & M64, 2, v)]


def spec_create_hc(fail_alloc):
    _exact_bool(fail_alloc, "fail_alloc")
    t = [('calloc', 1, HC_SIZE)]
    if fail_alloc:
        return 0, t
    return HEAP_BASE, t + spec_level(HEAP_BASE, 9)[1]


def spec_init_hc(p, size):
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if size < HC_SIZE:
        return 0, []
    if p == 0 or p & 7:
        return 0, []
    return p, [('memset', p, 0, 0x40030)] + spec_level(p, 9)[1]


def spec_reset_hc(p, lvl):
    _exact_int(p, "p", 1 << 512, -(1 << 512))
    _exact_int(lvl, "lvl", 1 << 512, -(1 << 512))
    # clears through the init body with the full size, then applies the level
    t = spec_init_hc(p, HC_SIZE)
    if t[0] == 0:
        return None, t[1] + spec_level(p, lvl)[1]
    return None, t[1][:1] + spec_level(p, 9)[1] + spec_level(p, lvl)[1]


# --------------------------------------------------------------------------
# case generation (deterministic)
# --------------------------------------------------------------------------

def signed_edges():
    base = [0, 1, 2, 7, 8, 9, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0x10001,
            0x7e000000, 0x7e000001, 0x7fffffff, 0x80000000, 0xffffffff, 0xfffffff8]
    return base


class Case:
    __slots__ = ('func', 'args', 'seed', 'fail', 'expect', 'tag')

    def __init__(self, func, args, seed=1, fail=False, tag=''):
        _exact_str(func, "func")
        if type(args) not in (list, tuple):
            raise ValueError("args must be an exact list or tuple")
        _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        _exact_bool(fail, "fail")
        _exact_str(tag, "tag")
        self.func, self.args, self.seed, self.fail, self.tag = func, args, seed, fail, tag


def gen_cases(rng):
    _exact_obj(rng, "rng")
    cases = []
    add = cases.append
    # LZ4_compressBound: edges, divisor boundaries, random 32-bit
    for v in signed_edges():
        add(Case('LZ4_compressBound', (v,), tag='edge'))
    for k in range(0, 3000):
        add(Case('LZ4_compressBound', (255 * k + rng.choice((-1, 0, 1)) & M32,), tag='mul255'))
    for _ in range(2500):
        add(Case('LZ4_compressBound', (rng.getrandbits(32),), tag='rand32'))
    for _ in range(1500):
        add(Case('LZ4_compressBound', (0x7e000000 + rng.randint(-300, 300) & M32,), tag='cap'))
    # initStream / initStreamHC
    sizes = [0, 1, 0x401f, 0x4020, 0x4021, CTX_SIZE * 2, 1 << 40, M64]
    hc_sizes = [0, 0x40036, 0x40037, 0x40038, 0x40039, 1 << 40]
    ptrs = [0, 8, 0x1000, 0x1001, 0x1002, 0x1004, 0x1007, 0x1008, 0x7ff0, M64 & ~7]
    for p in ptrs:
        for s in sizes:
            add(Case('LZ4_initStream', (p, s), tag='grid'))
        for s in hc_sizes:
            add(Case('LZ4_initStreamHC', (p, s), tag='grid'))
    for _ in range(600):
        add(Case('LZ4_initStream', (rng.getrandbits(48) & ~rng.choice((0, 1, 2, 4, 7)),
                                    rng.choice(sizes) + rng.randint(-2, 2) & M64), tag='rand'))
        add(Case('LZ4_initStreamHC', (rng.getrandbits(48) & ~rng.choice((0, 1, 2, 4, 7)),
                                      rng.choice(hc_sizes) + rng.randint(-2, 2) & M64), tag='rand'))
    # create / free / reset
    for fail_alloc in (False, True):
        for name in ('LZ4_createStream', 'LZ4_createStreamDecode', 'LZ4_createStreamHC'):
            add(Case(name, (), fail=fail_alloc, tag='alloc'))
    for p in ptrs + [rng.getrandbits(47) for _ in range(300)]:
        for name in ('LZ4_freeStream', 'LZ4_freeStreamDecode', 'LZ4_freeStreamHC', 'LZ4_resetStream'):
            add(Case(name, (p,), tag='ptr'))
    # setCompressionLevel / resetStreamHC level clamp
    levels = list(range(-3, 20)) + [0x7fffffff, 0x80000000, 0xffffffff, 0x10000, 0xfffffff4, 0x8000000c]
    for lv in levels:
        add(Case('LZ4_setCompressionLevel', (0x4000, lv & M32), tag='level'))
    for _ in range(1500):
        add(Case('LZ4_setCompressionLevel', (rng.getrandbits(40) << 3, rng.getrandbits(32)), tag='level'))
    for p in (0x1000, 0x2008, 0x7ff8):
        for lv in levels:
            add(Case('LZ4_resetStreamHC', (p, lv & M32), tag='level'))
    for _ in range(800):
        add(Case('LZ4_resetStreamHC', (rng.getrandbits(40) << 3, rng.getrandbits(32)), tag='level'))
    # setStreamDecode
    for _ in range(2500):
        size = rng.choice((0, 1, 5, 0x7fffffff, 0x80000000, 0xffffffff, rng.getrandbits(32), rng.randint(0, 99999)))
        add(Case('LZ4_setStreamDecode', (rng.getrandbits(47) & ~7, rng.getrandbits(47), size), tag='decode'))
    # loadDict: small sizes dominate, a few at and beyond the 64 KiB window
    for size in list(range(0, 40)) + [0x10001, 0x80000000, 0xfffffffe]:
        for seed in ((1, 2) if size < 64 else (1,)):
            if size in (0x80000000, 0xfffffffe):
                add(Case('LZ4_loadDict', (0x5000, 0x100000, size), seed=seed, tag='dict'))
            elif size <= 0x10001:
                add(Case('LZ4_loadDict', (0x5000, 0x100000, size), seed=seed, tag='dict'))
    for _ in range(1500):
        size = rng.choice((rng.randint(0, 24), rng.randint(0, 300), rng.randint(0, 600)))
        add(Case('LZ4_loadDict', (rng.getrandbits(36) << 3, rng.getrandbits(44), size),
                 seed=rng.randint(1, 9), tag='dict'))
    for size in (0x10002, 0x20000):
        add(Case('LZ4_loadDict', (0x5000, 0x100000, size), seed=3, tag='bigdict'))
    return cases


SPEC = {
    'LZ4_compressBound': lambda c: spec_bound(c.args[0]),
    'LZ4_initStream': lambda c: spec_init(*c.args),
    'LZ4_createStream': lambda c: spec_create(c.fail),
    'LZ4_resetStream': lambda c: spec_reset(c.args[0]),
    'LZ4_freeStream': lambda c: spec_free(c.args[0]),
    'LZ4_loadDict': lambda c: spec_load_dict(c.args[0], c.args[1], c.args[2], c.seed),
    'LZ4_createStreamDecode': lambda c: spec_create_decode(c.fail),
    'LZ4_freeStreamDecode': lambda c: spec_free(c.args[0]),
    'LZ4_setStreamDecode': lambda c: spec_set_decode(*c.args),
    'LZ4_freeStreamHC': lambda c: spec_free(c.args[0]),
    'LZ4_setCompressionLevel': lambda c: spec_level(*c.args),
    'LZ4_createStreamHC': lambda c: spec_create_hc(c.fail),
    'LZ4_initStreamHC': lambda c: spec_init_hc(*c.args),
    'LZ4_resetStreamHC': lambda c: spec_reset_hc(*c.args),
}
# return values that the C prototype leaves unspecified (void functions)
VOID_RETURN = {'LZ4_setCompressionLevel', 'LZ4_resetStreamHC'}
# compressBound returns int; initStream results are pointers; the rest as noted
NARROW_RETURN = {'LZ4_compressBound': M32, 'LZ4_loadDict': M32, 'LZ4_setStreamDecode': M32}


def normalise(func, ret, trace):
    _exact_str(func, "func")
    if type(ret) is bool or type(ret) is float or (isinstance(ret, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ret) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ret must be exact")
    if type(trace) not in (list, tuple):
        raise ValueError("trace must be an exact list or tuple")
    if func in VOID_RETURN:
        ret = None
    elif func in NARROW_RETURN:
        ret &= NARROW_RETURN[func]
    return ret, [tuple(t) for t in trace]


def run_target(img, case, spec=None):
    _exact_obj(img, "img")
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if spec is not None:
        if type(spec) is bool or type(spec) is float or (isinstance(spec, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(spec) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("spec must be exact")
    start, end = img.extent(FUNCTIONS[case.func])
    m = Machine(img, start, end + 0, seed=case.seed, malloc_fail=case.fail)
    # selected extents of internally called members are allowed through hi bound
    m.lo, m.hi = min(FUNCTIONS.values()) - 0x10, max(FUNCTIONS.values()) + 0x100
    ret, trace = m.run(start, case.args)
    return normalise(case.func, ret, trace)


def run_spec(case, spec):
    if type(case) is bool or type(case) is float or (isinstance(case, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(case) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("case must be exact")
    if type(spec) is bool or type(spec) is float or (isinstance(spec, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(spec) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("spec must be exact")
    ret, trace = spec(case)
    return normalise(case.func, ret, trace)


def check_all(img, cases, spec_table):
    """Return (agreeing, total, first_mismatch, steps)."""
    _exact_obj(img, "img")
    if type(cases) not in (list, tuple):
        raise ValueError("cases must be an exact list or tuple")
    if type(spec_table) is bool or type(spec_table) is float or (isinstance(spec_table, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(spec_table) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("spec_table must be exact")
    ok = 0
    first = None
    for case in cases:
        try:
            got = run_target(img, case)
        except Fault as exc:
            got = (FAULT, str(exc))
        want = run_spec(case, spec_table[case.func])
        if got == want:
            ok += 1
        elif first is None:
            first = (case.func, case.args, case.seed)
    return ok, len(cases), first


# --------------------------------------------------------------------------
# negative controls
# --------------------------------------------------------------------------

def mutated_specs():
    """Deliberately wrong re-implementations, each paired with its function."""
    out = []

    def variant(label, func, fn):
        table = dict(SPEC)
        table[func] = fn
        out.append((label, func, table))

    variant('bound-divisor-256', 'LZ4_compressBound',
            lambda c: ((c.args[0] + c.args[0] // 256 + 16) & M32, []) if c.args[0] <= 0x7e000000 else (0, []))
    variant('bound-limit-inclusive', 'LZ4_compressBound',
            lambda c: ((c.args[0] + c.args[0] // 255 + 16) & M32, []) if c.args[0] < 0x7e000000 else (0, []))
    variant('bound-plus-17', 'LZ4_compressBound',
            lambda c: ((c.args[0] + c.args[0] // 255 + 17) & M32, []) if c.args[0] <= 0x7e000000 else (0, []))
    variant('init-size-gate-off-by-one', 'LZ4_initStream',
            lambda c: spec_init(c.args[0], c.args[1] + 1))
    variant('init-ignore-alignment', 'LZ4_initStream',
            lambda c: (c.args[0], [('memset', c.args[0], 0, CTX_SIZE)]) if c.args[1] >= CTX_SIZE and c.args[0] else (0, []))
    variant('init-short-clear', 'LZ4_initStream',
            lambda c: (lambda r: (r[0], [('memset', c.args[0], 0, CTX_SIZE - 8)] if r[1] else []))(spec_init(*c.args)))
    variant('create-no-init', 'LZ4_createStream',
            lambda c: (0, [('malloc', CTX_SIZE)]) if c.fail else (HEAP_BASE, [('malloc', CTX_SIZE)]))
    variant('free-null-calls-free', 'LZ4_freeStream', lambda c: (0, [('free', c.args[0])]))
    variant('level-cap-11', 'LZ4_setCompressionLevel',
            lambda c: (None, [('store', c.args[0] + 0x40024, 2, 9 if s32(c.args[1]) <= 0 else min(s32(c.args[1]), 11))]))
    variant('level-zero-keeps-zero', 'LZ4_setCompressionLevel',
            lambda c: (None, [('store', c.args[0] + 0x40024, 2, max(s32(c.args[1]), 0) if s32(c.args[1]) <= 12 else 12)]))
    variant('level-unsigned', 'LZ4_setCompressionLevel',
            lambda c: (None, [('store', c.args[0] + 0x40024, 2, 12 if c.args[1] > 12 else (9 if c.args[1] == 0 else c.args[1]))]))
    variant('dict-hash-shift-51', 'LZ4_loadDict', lambda c: spec_load_dict_shift(c, 51))
    variant('dict-step-two', 'LZ4_loadDict', lambda c: spec_load_dict_step(c, 2))
    variant('dict-window-256', 'LZ4_loadDict', lambda c: spec_load_dict_window(c, 256))
    variant('decode-unsigned-size', 'LZ4_setStreamDecode',
            lambda c: (1, [('store', c.args[0], 8, 0), ('store', c.args[0] + 0x18, 8, c.args[2] & M32),
                           ('store', c.args[0] + 0x10, 8, 0),
                           ('store', c.args[0] + 8, 8, (c.args[1] + (c.args[2] & M32)) & M64)]))
    variant('hc-init-wrong-limit', 'LZ4_initStreamHC', lambda c: spec_init_hc(c.args[0], c.args[1] + 8))
    variant('hc-create-level-10', 'LZ4_createStreamHC',
            lambda c: (lambda r: (r[0], r[1][:1] if not r[0] else r[1][:1] + [('store', r[0] + 0x40024, 2, 10)]))(spec_create_hc(c.fail)))
    return out


def _load_variant(c, shift=52, step=3, window=DICT_MAX):
    if type(c) is bool or type(c) is float or (isinstance(c, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(c) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("c must be exact")
    _exact_int(shift, "shift", 1 << 512, -(1 << 512))
    _exact_int(step, "step", 1 << 512, -(1 << 512))
    _exact_int(window, "window", 1 << 512, -(1 << 512))
    ctx, dic, size, seed = c.args[0], c.args[1], c.args[2], c.seed
    t = [('memset', ctx, 0, CTX_SIZE), ('store', ctx + 0x4010, 4, 0x10000)]
    ssize = s32(size)
    if ssize <= 7:
        return 0, t
    end = (dic + ssize) & M64
    p, n = dic, ssize
    if ssize > window:
        p, n = (end - window) & M64, window
    base = (end - 0x10000) & M64
    t += [('store', ctx + 0x4000, 8, p), ('store', ctx + 0x4018, 4, n), ('store', ctx + 0x4014, 4, 2)]
    while p <= (end - 8) & M64:
        word = sum(provider_byte(seed, p + i) << (8 * i) for i in range(8))
        h = ((word * HASH_MUL) & M64) >> shift
        t.append(('store', ctx + 4 * h, 4, (p - base) & M32))
        p = (p + step) & M64
    return n, t


def spec_load_dict_shift(c, shift):
    if type(c) is bool or type(c) is float or (isinstance(c, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(c) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("c must be exact")
    _exact_int(shift, "shift", 1 << 512, -(1 << 512))
    return _load_variant(c, shift=shift)


def spec_load_dict_step(c, step):
    if type(c) is bool or type(c) is float or (isinstance(c, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(c) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("c must be exact")
    _exact_int(step, "step", 1 << 512, -(1 << 512))
    return _load_variant(c, step=step)


def spec_load_dict_window(c, window):
    if type(c) is bool or type(c) is float or (isinstance(c, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(c) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("c must be exact")
    _exact_int(window, "window", 1 << 512, -(1 << 512))
    return _load_variant(c, window=window)


# byte damage: (label, function, va, xor mask) -- one byte of one instruction
BYTE_DAMAGE = [
    ('bound-cmp-immediate', 'LZ4_compressBound', 0x62e5bfb, 0x01),
    ('bound-branch-condition', 'LZ4_compressBound', 0x62e5bfc, 0x01),
    ('bound-add-constant', 'LZ4_compressBound', 0x62e5c1b, 0x01),
    ('bound-shift-count', 'LZ4_compressBound', 0x62e5c15, 0x01),
    ('init-size-gate', 'LZ4_initStream', 0x62e5c28, 0x01),
    ('init-null-test', 'LZ4_initStream', 0x62e5c30, 0x01),
    ('init-align-mask', 'LZ4_initStream', 0x62e5c37, 0x02),
    ('init-memset-length', 'LZ4_initStream', 0x62e5c3f, 0x01),
    ('create-malloc-size', 'LZ4_createStream', 0x62e5c66, 0x01),
    ('free-null-branch', 'LZ4_freeStream', 0x62e5ca7, 0x01),
    ('level-default', 'LZ4_setCompressionLevel', 0x630067a, 0x01),
    ('level-cap', 'LZ4_setCompressionLevel', 0x6300675, 0x01),
    ('level-store-offset', 'LZ4_setCompressionLevel', 0x630068b, 0x01),
    ('hc-calloc-size', 'LZ4_createStreamHC', 0x6300696, 0x01),
    ('hc-init-limit', 'LZ4_initStreamHC', 0x63006c7, 0x01),
    ('hc-memset-length', 'LZ4_initStreamHC', 0x63006df, 0x01),
    ('decode-store-offset', 'LZ4_setStreamDecode', 0x62ed800, 0x08),
    ('decode-cmov', 'LZ4_setStreamDecode', 0x62ed808, 0x01),
    ('dict-min-size', 'LZ4_loadDict', 0x62e5cfc, 0x01),
    ('dict-window', 'LZ4_loadDict', 0x62e5d0e, 0x01),
    ('dict-step', 'LZ4_loadDict', 0x62e5d50, 0x01),
    ('dict-multiplier', 'LZ4_loadDict', 0x62e5d3d, 0x01),
    ('dict-shift', 'LZ4_loadDict', 0x62e5d5b, 0x01),
    ('dict-table-scale', 'LZ4_loadDict', 0x62e5d5f, 0x01),
]


def run_controls(img, cases):
    _exact_obj(img, "img")
    if type(cases) not in (list, tuple):
        raise ValueError("cases must be an exact list or tuple")
    rows = []
    by_func = {}
    for case in cases:
        by_func.setdefault(case.func, []).append(case)
    STEP_LIMIT[0] = 20000
    by_func['LZ4_loadDict'] = [c for c in by_func['LZ4_loadDict']
                               if c.args[2] <= 600 or c.args[2] >= 0x7ffffff0]
    for func in by_func:
        rest = by_func[func][60:]
        by_func[func] = by_func[func][:60] + rest[::max(1, len(rest) // 300)]
    for label, func, table in mutated_specs():
        ok, total, first = check_all(img, by_func[func], table)
        rows.append(('mutant-spec', label, func, int(ok != total), '' if first is None else repr(first)))
    for label, func, va, mask in BYTE_DAMAGE:
        original = img.byte(va)
        img.patches[va] = original ^ mask
        try:
            ok, total, first = check_all(img, by_func[func], SPEC)
        finally:
            del img.patches[va]
        rows.append(('byte-damage', label, func, int(ok != total), '' if first is None else repr(first)))
    # corrupted-input and out-of-range controls
    bad = bytearray(img.data[:4096])
    try:
        Image(bytes(bad))
        rows.append(('input', 'short-image-hash', '-', 0, ''))
    except ToolError:
        rows.append(('input', 'short-image-hash', '-', 1, 'rejected'))
    flipped = bytearray(img.data)
    flipped[len(flipped) // 2] ^= 1
    try:
        Image(bytes(flipped))
        rows.append(('input', 'flipped-byte-hash', '-', 0, ''))
    except ToolError:
        rows.append(('input', 'flipped-byte-hash', '-', 1, 'rejected'))
    try:
        img.extent(FUNCTIONS['LZ4_compressBound'] + 4)
        rows.append(('range', 'non-fde-start', '-', 0, ''))
    except ToolError:
        rows.append(('range', 'non-fde-start', '-', 1, 'rejected'))
    try:
        img.offset(0x7000000000)
        rows.append(('range', 'unmapped-va', '-', 0, ''))
    except Fault:
        rows.append(('range', 'unmapped-va', '-', 1, 'rejected'))
    m = Machine(img, 0x62e5bf0, 0x62e5c20)
    try:
        m.run(0x62e5c60, (0,))
        rows.append(('range', 'entry-outside-extents', '-', 0, ''))
    except Fault:
        rows.append(('range', 'entry-outside-extents', '-', 1, 'rejected'))
    return rows


# --------------------------------------------------------------------------
# evidence
# --------------------------------------------------------------------------

def listing(img):
    """Linear sweep of every selected extent; int3 padding is skipped."""
    _exact_obj(img, "img")
    rows = []
    for name, start in FUNCTIONS.items():
        lo, hi = img.extent(start)
        va = lo
        while va < hi:
            if img.byte(va) == 0xcc:
                va += 1
                continue
            ins = decode(img, va)
            rows.append((name, hex(va), ins.raw.hex(), ins.text()))
            va += ins.size
    return rows


def write_lines(path, header, rows):
    _exact_path_or_text(path, "path")
    if type(header) not in (list, tuple):
        raise ValueError("header must be an exact list or tuple")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    with path.open('w', newline='') as f:
        f.write('\t'.join(header) + '\n')
        for row in rows:
            f.write('\t'.join(str(x) for x in row) + '\n')


def generate(out):
    _exact_path_or_text(out, "out")
    _exact_tables()
    binary = ROOT / NODE_PATH
    img = Image(binary.read_bytes())
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(115115)
    cases = gen_cases(rng)

    functions = []
    for name, start in FUNCTIONS.items():
        lo, hi = img.extent(start)
        body = bytes(img.byte(v) for v in range(lo, hi))
        functions.append({'name': name, 'start': hex(lo), 'end': hex(hi), 'bytes': hi - lo,
                          'sha256': hashlib.sha256(body).hexdigest()})
    plt = {hex(k): v for k, v in sorted(img.plt.items()) if v in ('memset', 'malloc', 'calloc', 'free')}

    sample_rows = []
    per_func = {}
    agree = 0
    for case in cases:
        try:
            got = run_target(img, case)
        except Fault as exc:
            got = (FAULT, str(exc))
        want = run_spec(case, SPEC[case.func])
        stats = per_func.setdefault(case.func, [0, 0])
        stats[1] += 1
        if got == want:
            agree += 1
            stats[0] += 1
        n = len(sample_rows)
        if stats[1] <= 12 or (stats[1] % 97 == 0 and n < 900):
            ret, trace = want
            digest = hashlib.sha256(repr((ret, trace)).encode()).hexdigest()[:16]
            sample_rows.append((case.func, ','.join(hex(a) for a in case.args), case.seed,
                                int(case.fail), case.tag, 'agree' if got == want else 'DIFF',
                                'none' if ret is None else hex(ret), len(trace), digest))
    controls = run_controls(img, cases)
    detected = sum(r[3] for r in controls)

    write_lines(out / 'instructions.tsv', ['function', 'va', 'bytes', 'decoded'], listing(img))
    write_lines(out / 'cases.tsv', ['function', 'args', 'seed', 'alloc_fails', 'class', 'verdict',
                                    'return', 'effects', 'effect_digest'], sample_rows)
    write_lines(out / 'controls.tsv', ['kind', 'label', 'function', 'detected', 'first_divergence'], controls)
    summary = {
        'target_sha256': NODE_SHA256,
        'functions': functions,
        'import_stubs': plt,
        'cases_total': len(cases),
        'cases_agree': agree,
        'per_function': {k: {'agree': v[0], 'total': v[1]} for k, v in sorted(per_func.items())},
        'sample_rows': len(sample_rows),
        'constants': {'stream_size': CTX_SIZE, 'hc_size': HC_SIZE, 'dict_window': DICT_MAX,
                      'hash_multiplier': hex(HASH_MUL), 'hash_shift': 52, 'bound_cap': hex(0x7e000000)},
    }
    (out / 'summary.json').write_bytes((json.dumps(summary, indent=2, sort_keys=True) + '\n').encode())
    measure = {'cases': len(cases), 'negative_controls': len(controls), 'negative_detected': detected,
               'cases_agree': agree}
    (out / 'measure.json').write_bytes((json.dumps(measure, indent=2, sort_keys=True) + '\n').encode())
    return summary, measure


def main():
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', required=True, type=Path)
    args = ap.parse_args()
    summary, measure = generate(args.out)
    print(json.dumps(measure, sort_keys=True))
    if measure['cases_agree'] != measure['cases'] or measure['negative_detected'] != measure['negative_controls']:
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
