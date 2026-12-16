"""Shared ELF/instruction helpers retained for the node #115 validators.

Extracted from the historical research module; no retired-target entry point.
"""
import argparse


import bisect


import hashlib


import json


import re


import struct


import subprocess


import sys


from functools import partial


from pathlib import Path


from gnu_binutils import gnu_objdump  # noqa: E402


MASK = (1 << 64) - 1


RET_MAGIC = 0x7fff0000


MEMSET_STUB, MEMCPY_STUB = 0x7fff0010, 0x7fff0020


RAM_BASE, RAM_SIZE = 0x7000000, 0x10000


STACK_TOP = RAM_BASE + 0xf000 - 8    # entry rsp + 8 is 16-aligned, as the ABI requires


BUFFER = RAM_BASE + 0x100


REG64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
         'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']


RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)


R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)


REGS = {name: (i, 8) for i, name in enumerate(REG64)}


for i, name in enumerate(['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
                          'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d']):
    REGS[name] = (i, 4)


for i, name in enumerate(['ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di',
                          'r8w', 'r9w', 'r10w', 'r11w', 'r12w', 'r13w', 'r14w', 'r15w']):
    REGS[name] = (i, 2)


for i, name in enumerate(['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil',
                          'r8b', 'r9b', 'r10b', 'r11b', 'r12b', 'r13b', 'r14b', 'r15b']):
    REGS[name] = (i, 1)


class EvidenceError(Exception):
    pass


class Unmodelled(Exception):
    pass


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
    _exact_int(BUFFER, "buffer", 1 << 512, -(1 << 512))
    _exact_int(MASK, "mask", 1 << 512, -(1 << 512))
    _exact_int(MEMCPY_STUB, "memcpy stub", 1 << 512, -(1 << 512))
    _exact_int(MEMSET_STUB, "memset stub", 1 << 512, -(1 << 512))
    _exact_int(R10, "r10", 1 << 512, -(1 << 512))
    _exact_int(R11, "r11", 1 << 512, -(1 << 512))
    _exact_int(R12, "r12", 1 << 512, -(1 << 512))
    _exact_int(R13, "r13", 1 << 512, -(1 << 512))
    _exact_int(R14, "r14", 1 << 512, -(1 << 512))
    _exact_int(R15, "r15", 1 << 512, -(1 << 512))
    _exact_int(R8, "r8", 1 << 512, -(1 << 512))
    _exact_int(R9, "r9", 1 << 512, -(1 << 512))
    _exact_int(RAM_BASE, "ram base", 1 << 512, -(1 << 512))
    _exact_int(RAM_SIZE, "ram size", 1 << 512, -(1 << 512))
    _exact_int(RAX, "rax", 1 << 512, -(1 << 512))
    _exact_int(RBP, "rbp", 1 << 512, -(1 << 512))
    _exact_int(RBX, "rbx", 1 << 512, -(1 << 512))
    _exact_int(RCX, "rcx", 1 << 512, -(1 << 512))
    _exact_int(RDI, "rdi", 1 << 512, -(1 << 512))
    _exact_int(RDX, "rdx", 1 << 512, -(1 << 512))
    _exact_list(REG64, "reg64")
    _exact_pinned(REG64, "reg64")
    _exact_dict(REGS, "regs")
    _exact_pinned(REGS, "regs")
    _exact_int(RET_MAGIC, "ret magic", 1 << 512, -(1 << 512))
    _exact_int(RSI, "rsi", 1 << 512, -(1 << 512))
    _exact_int(RSP, "rsp", 1 << 512, -(1 << 512))
    _exact_int(STACK_TOP, "stack top", 1 << 512, -(1 << 512))

def sections(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if data[:6] != b'\x7fELF\x02\x01' or len(data) < 64:
        raise EvidenceError('not an ELF64 little-endian file')
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    if shentsize < 64 or shstrndx >= shnum or shoff + shentsize * shnum > len(data):
        raise EvidenceError('Invalid or unsupported ELF section table')
    raw = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    stroff, strsize = raw[shstrndx][4], raw[shstrndx][5]
    if stroff > len(data) or strsize > len(data) - stroff:
        raise EvidenceError('section name table extends past end of file')
    table = data[stroff:stroff + strsize]
    out = {}
    for name, typ, _flags, addr, off, size, *_ in raw:
        if typ == 8:  # SHT_NOBITS has no file bytes.
            continue
        if name >= len(table):
            raise EvidenceError('section name offset outside .shstrtab')
        end = table.find(b'\0', name)
        if end < 0:
            raise EvidenceError('unterminated section name')
        try:
            decoded = table[name:end].decode()
        except UnicodeDecodeError:
            raise EvidenceError('Non-UTF8 section name') from None
        out[decoded] = (addr, off, size)
    return out


class Image:
    def __init__(self, data):
        _exact_image_data(data, "data")
        self.data = data
        self.sec = sections(data)

    def off(self, va, size=1):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        for addr, off, sz in self.sec.values():
            if addr and addr <= va and va + size <= addr + sz:
                return off + va - addr
        raise EvidenceError(f'VA {va:#x} is outside every allocated section')

    def read(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        o = self.off(va, size)
        return self.data[o:o + size]

    def section(self, name):
        _exact_str(name, "name")
        try:
            return self.sec[name]
        except KeyError:
            raise EvidenceError(f'missing required section {name}') from None

    def text(self):
        addr, off, size = self.section('.text')
        return addr, self.data[off:off + size]

    def in_rodata(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        addr, _, sz = self.section('.rodata')
        return addr <= va and va + size <= addr + sz

    def slots(self):
        """GOT contents after load: RELATIVE addends, plus the two libc symbols the helpers use."""
        _, off, size = self.section('.rela.dyn')
        if off + size > len(self.data) or size % 24:
            raise EvidenceError('.rela.dyn truncated')
        _, sym_off, sym_size = self.section('.dynsym')
        _, str_off, str_size = self.section('.dynstr')
        if sym_off + sym_size > len(self.data) or str_off + str_size > len(self.data):
            raise EvidenceError('dynamic symbol table extends past end of file')
        got = self.section('.got')
        stubs = {b'memset': MEMSET_STUB, b'memcpy': MEMCPY_STUB}
        out = {}
        for where, info, addend in struct.iter_unpack('<QQq', self.data[off:off + size]):
            typ, sym = info & 0xffffffff, info >> 32
            if not got[0] <= where < got[0] + got[2]:
                continue
            if typ == 8:
                out[where] = addend & MASK
            elif typ == 6:
                if sym * 24 + 24 > sym_size:
                    raise EvidenceError('dynamic symbol index outside .dynsym')
                n = struct.unpack_from('<I', self.data, sym_off + sym * 24)[0]
                # The symbol name has to end inside .dynstr. A NUL in the next
                # section is not this symbol's terminator.
                if n >= str_size:
                    raise EvidenceError('dynamic symbol name outside .dynstr')
                end = self.data.find(b'\0', str_off + n, str_off + str_size)
                if end < 0:
                    raise EvidenceError('unterminated dynamic symbol name')
                name = self.data[str_off + n:end]
                if name in stubs:
                    out[where] = stubs[name]
        return out

    def relative_relocs(self):
        _, off, size = self.section('.rela.dyn')
        if off + size > len(self.data) or size % 24:
            raise EvidenceError('.rela.dyn truncated')
        out = {}
        for where, info, addend in struct.iter_unpack('<QQq', self.data[off:off + size]):
            if info & 0xffffffff == 8:
                if where in out:
                    raise EvidenceError(f'duplicate RELATIVE relocation slot {where:#x}')
                out[where] = addend
        return out


def signed(val, bits):
    _exact_int(val, "val", 1 << 512, -(1 << 512))
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    _exact_tables()
    return val - (1 << bits) if val >> (bits - 1) else val


class Machine:
    """Byte-accurate integer and SSE-move subset.  Unset state is tracked and never guessed."""

    CC = {'e': lambda s: s.flag('zf'), 'ne': lambda s: not s.flag('zf'),
          'b': lambda s: s.flag('cf'), 'ae': lambda s: not s.flag('cf'),
          'a': lambda s: not (s.flag('cf') or s.flag('zf')), 'be': lambda s: s.flag('cf') or s.flag('zf'),
          's': lambda s: s.flag('sf'), 'ns': lambda s: not s.flag('sf'),
          'o': lambda s: s.flag('of'), 'no': lambda s: not s.flag('of')}

    def __init__(self, insns, img, slots):
        if type(insns) not in (list, tuple):
            raise ValueError("insns must be an exact list or tuple")
        _exact_obj(img, "img")
        _exact_dict(slots, "slots")
        self.img = img
        self.slots = slots
        table = {name[2:]: getattr(self, name) for name in dir(self) if name.startswith('i_')}
        for cc in self.CC:
            table['j' + cc] = partial(self.jcc, cc)
            table['cmov' + cc] = partial(self.cmov, cc)
            table['set' + cc] = partial(self.setcc, cc)
        self.code = {}
        for va, mn, ops, nxt in insns:
            handler = table.get(mn) or partial(self.unknown, mn, va)
            self.code[va] = (handler, ops, nxt)
        self.seen = set()
        self.reset()

    def reset(self):
        self.regs = [0] * 16
        self.known = [0] * 16
        self.xmm = [None] * 16
        self.ram = bytearray(RAM_SIZE)
        self.valid = bytearray(RAM_SIZE)
        self.cf = self.zf = self.sf = self.of = None
        self.steps = 0
        self.pc = None

    # state access

    def setreg(self, idx, val):
        if type(idx) is bool or type(idx) is float or (isinstance(idx, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(idx) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("idx must be exact")
        if type(val) is bool or type(val) is float or (isinstance(val, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(val) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("val must be exact")
        self.regs[idx] = val & MASK
        self.known[idx] = MASK

    def poison(self, *idxs):
        for idx in idxs:
            self.known[idx] = 0

    def flag(self, name):
        if type(name) is bool or type(name) is float or (isinstance(name, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(name) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("name must be exact")
        val = getattr(self, name)
        if val is None:
            raise Unmodelled(f'read of unset {name} at {self.pc:#x}')
        return val

    def ea(self, op):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _, _, base, index, scale, disp = op
        val = disp
        if base is not None:
            if self.known[base] != MASK:
                raise Unmodelled(f'unset base at {self.pc:#x}')
            val += self.regs[base]
        if index is not None:
            if self.known[index] != MASK:
                raise Unmodelled(f'unset index at {self.pc:#x}')
            val += self.regs[index] * scale
        return val & MASK

    def load(self, ea, size):
        if type(ea) is bool or type(ea) is float or (isinstance(ea, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ea) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ea must be exact")
        if type(size) is bool or type(size) is float or (isinstance(size, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(size) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("size must be exact")
        lo = ea - RAM_BASE
        if 0 <= lo and lo + size <= RAM_SIZE:
            if 0 in self.valid[lo:lo + size]:
                raise Unmodelled(f'read of unset memory {ea:#x}/{size} at {self.pc:#x}')
            return int.from_bytes(self.ram[lo:lo + size], 'little')
        if size == 8 and ea in self.slots:
            return self.slots[ea]
        if self.img.in_rodata(ea, size):
            return int.from_bytes(self.img.read(ea, size), 'little')
        raise Unmodelled(f'read outside the model {ea:#x}/{size} at {self.pc:#x}')

    def store(self, ea, size, val):
        if type(ea) is bool or type(ea) is float or (isinstance(ea, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ea) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ea must be exact")
        if type(size) is bool or type(size) is float or (isinstance(size, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(size) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("size must be exact")
        if type(val) is bool or type(val) is float or (isinstance(val, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(val) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("val must be exact")
        lo = ea - RAM_BASE
        if not (0 <= lo and lo + size <= RAM_SIZE):
            raise Unmodelled(f'write outside RAM {ea:#x} at {self.pc:#x}')
        self.ram[lo:lo + size] = (val & ((1 << (size * 8)) - 1)).to_bytes(size, 'little')
        self.valid[lo:lo + size] = b'\x01' * size

    def rd(self, op):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        kind = op[0]
        if kind == 'r':
            idx, size = op[1], op[2]
            mask = (1 << (size * 8)) - 1
            if self.known[idx] & mask != mask:
                raise Unmodelled(f'read of unset {REG64[idx]} at {self.pc:#x}')
            return self.regs[idx] & mask
        if kind == 'i':
            return op[1]
        if kind == 'm':
            return self.load(self.ea(op), op[1])
        if kind == 'a':
            return self.load(op[2], op[1])
        raise Unmodelled(f'operand {op} at {self.pc:#x}')

    def wr(self, op, val):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        if type(val) is bool or type(val) is float or (isinstance(val, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(val) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("val must be exact")
        kind = op[0]
        if kind == 'r':
            idx, size = op[1], op[2]
            if size >= 4:
                self.regs[idx] = val & (MASK if size == 8 else 0xffffffff)
                self.known[idx] = MASK
            else:
                mask = (1 << (size * 8)) - 1
                self.regs[idx] = (self.regs[idx] & ~mask) | (val & mask)
                self.known[idx] |= mask
        elif kind == 'm':
            self.store(self.ea(op), op[1], val)
        elif kind == 'a':
            raise Unmodelled(f'write to a static address at {self.pc:#x}')
        else:
            raise Unmodelled(f'write to {op} at {self.pc:#x}')

    def size(self, op):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        return op[2] if op[0] == 'r' else op[1]

    def nz(self, res, bits):
        if type(res) is bool or type(res) is float or (isinstance(res, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(res) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("res must be exact")
        if type(bits) is bool or type(bits) is float or (isinstance(bits, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(bits) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("bits must be exact")
        self.zf = res == 0
        self.sf = bool(res >> (bits - 1))

    # moves

    def i_nop(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        pass

    def i_mov(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        dst, src = ops
        if dst[0] == 'r' and src[0] == 'r' and dst[2] >= 4:
            self.regs[dst[1]] = self.regs[src[1]] & (MASK if dst[2] == 8 else 0xffffffff)
            self.known[dst[1]] = self.known[src[1]] if dst[2] == 8 else (self.known[src[1]] & 0xffffffff) | ~0xffffffff & MASK
            return
        self.wr(dst, self.rd(src))

    i_movabs = i_mov

    def i_movzx(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.wr(ops[0], self.rd(ops[1]))

    def i_lea(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        dst, src = ops
        self.wr(dst, src[2] if src[0] == 'a' else self.ea(src))

    def i_push(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        idx = ops[0][1]
        rsp = self.regs[RSP] - 8
        self.regs[RSP] = rsp
        lo = rsp - RAM_BASE
        self.ram[lo:lo + 8] = self.regs[idx].to_bytes(8, 'little')
        self.valid[lo:lo + 8] = bytes((self.known[idx] >> (8 * i)) & 1 for i in range(8))

    def i_pop(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        idx = ops[0][1]
        rsp = self.regs[RSP]
        lo = rsp - RAM_BASE
        self.regs[idx] = int.from_bytes(self.ram[lo:lo + 8], 'little')
        self.known[idx] = sum(0xff << (8 * i) for i in range(8) if self.valid[lo + i])
        self.regs[RSP] = rsp + 8

    # integer arithmetic

    def arith(self, ops, carry_in, subtract, store=True):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        if type(carry_in) is bool or type(carry_in) is float or (isinstance(carry_in, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(carry_in) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("carry_in must be exact")
        if type(subtract) is bool or type(subtract) is float or (isinstance(subtract, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(subtract) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("subtract must be exact")
        _exact_bool(store, "store")
        bits = self.size(ops[0]) * 8
        mask = (1 << bits) - 1
        a, b = self.rd(ops[0]), self.rd(ops[1]) & mask
        c = int(self.flag('cf')) if carry_in else 0
        if subtract:
            raw = a - b - c
            res = raw & mask
            self.cf = raw < 0
            self.of = bool((((a ^ b) & (a ^ res)) >> (bits - 1)) & 1)
        else:
            raw = a + b + c
            res = raw & mask
            self.cf = raw > mask
            self.of = bool((((a ^ res) & (b ^ res)) >> (bits - 1)) & 1)
        self.nz(res, bits)
        if store:
            self.wr(ops[0], res)

    def i_add(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.arith(ops, False, False)

    def i_adc(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.arith(ops, True, False)

    def i_sub(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.arith(ops, False, True)

    def i_sbb(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.arith(ops, True, True)

    def i_cmp(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.arith(ops, False, True, store=False)

    def logic(self, ops, fn, store=True):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        if type(fn) is bool or type(fn) is float or (isinstance(fn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("fn must be exact")
        _exact_bool(store, "store")
        bits = self.size(ops[0]) * 8
        res = fn(self.rd(ops[0]), self.rd(ops[1]) & ((1 << bits) - 1))
        self.cf = self.of = False
        self.nz(res, bits)
        if store:
            self.wr(ops[0], res)

    def i_and(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.logic(ops, lambda a, b: a & b)

    def i_or(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.logic(ops, lambda a, b: a | b)

    def i_xor(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        if ops[0] == ops[1] and ops[0][0] == 'r':
            self.wr(ops[0], 0)
            self.cf = self.of = self.sf = False
            self.zf = True
            return
        self.logic(ops, lambda a, b: a ^ b)

    def i_test(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.logic(ops, lambda a, b: a & b, store=False)

    def i_inc(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        bits = self.size(ops[0]) * 8
        res = (self.rd(ops[0]) + 1) & ((1 << bits) - 1)
        self.of = res == 1 << (bits - 1)
        self.nz(res, bits)
        self.wr(ops[0], res)

    def i_dec(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        bits = self.size(ops[0]) * 8
        a = self.rd(ops[0])
        res = (a - 1) & ((1 << bits) - 1)
        self.of = a == 1 << (bits - 1)
        self.nz(res, bits)
        self.wr(ops[0], res)

    def i_neg(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        bits = self.size(ops[0]) * 8
        a = self.rd(ops[0])
        res = -a & ((1 << bits) - 1)
        self.cf = a != 0
        self.of = a == 1 << (bits - 1)
        self.nz(res, bits)
        self.wr(ops[0], res)

    def i_not(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        bits = self.size(ops[0]) * 8
        self.wr(ops[0], ~self.rd(ops[0]) & ((1 << bits) - 1))

    def shift(self, ops, kind):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        if type(kind) is bool or type(kind) is float or (isinstance(kind, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(kind) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("kind must be exact")
        bits = self.size(ops[0]) * 8
        mask = (1 << bits) - 1
        count = self.rd(ops[1]) & (63 if bits == 64 else 31)
        if count == 0:
            return
        a = self.rd(ops[0])
        if kind == 'shl':
            raw = a << count
            self.cf = bool((raw >> bits) & 1)
        elif kind == 'shr':
            raw = a >> count
            self.cf = bool((a >> (count - 1)) & 1)
        else:
            sa = signed(a, bits)
            raw = sa >> count
            self.cf = bool((sa >> (count - 1)) & 1)
        res = raw & mask
        self.of = None
        self.nz(res, bits)
        self.wr(ops[0], res)

    def i_shl(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.shift(ops, 'shl')

    def i_shr(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.shift(ops, 'shr')

    def i_sar(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.shift(ops, 'sar')

    def i_shld(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        bits = self.size(ops[0]) * 8
        mask = (1 << bits) - 1
        count = self.rd(ops[2]) & (63 if bits == 64 else 31)
        if count == 0:
            return
        a, b = self.rd(ops[0]), self.rd(ops[1])
        wide = (a << bits | b) << count
        self.cf = bool((wide >> (2 * bits)) & 1)
        res = (wide >> bits) & mask
        self.of = None
        self.nz(res, bits)
        self.wr(ops[0], res)

    def i_shrd(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        bits = self.size(ops[0]) * 8
        mask = (1 << bits) - 1
        count = self.rd(ops[2]) & (63 if bits == 64 else 31)
        if count == 0:
            return
        a, b = self.rd(ops[0]), self.rd(ops[1])
        wide = b << bits | a
        self.cf = bool((a >> (count - 1)) & 1)
        res = (wide >> count) & mask
        self.of = None
        self.nz(res, bits)
        self.wr(ops[0], res)

    def i_bsr(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        src = self.rd(ops[1])
        if src == 0:
            raise Unmodelled(f'bsr of zero at {self.pc:#x}')
        self.zf = False
        self.cf = self.of = self.sf = None
        self.wr(ops[0], src.bit_length() - 1)

    def i_mul(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        size = self.size(ops[0])
        bits = size * 8
        lo_op, hi_op = ('r', RAX, size), ('r', RDX, size)
        raw = self.rd(lo_op) * self.rd(ops[0])
        self.wr(lo_op, raw)
        self.wr(hi_op, raw >> bits)
        self.cf = self.of = raw >> bits != 0
        self.zf = self.sf = None

    def i_imul(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        bits = self.size(ops[0]) * 8
        if len(ops) == 2:
            a, b = self.rd(ops[0]), self.rd(ops[1])
        elif len(ops) == 3:
            a, b = self.rd(ops[1]), self.rd(ops[2])
        else:
            raise Unmodelled(f'one-operand imul at {self.pc:#x}')
        b &= (1 << bits) - 1
        raw = signed(a, bits) * signed(b, bits)
        res = raw & ((1 << bits) - 1)
        self.cf = self.of = signed(res, bits) != raw
        self.zf = self.sf = None
        self.wr(ops[0], res)

    def i_div(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        size = self.size(ops[0])
        bits = size * 8
        lo_op, hi_op = ('r', RAX, size), ('r', RDX, size)
        num = (self.rd(hi_op) << bits) | self.rd(lo_op)
        den = self.rd(ops[0])
        if den == 0 or num // den >> bits:
            raise Unmodelled(f'divide fault at {self.pc:#x}')
        self.wr(lo_op, num // den)
        self.wr(hi_op, num % den)
        self.cf = self.of = self.zf = self.sf = None

    # control flow

    def jcc(self, cc, ops):
        if type(cc) is bool or type(cc) is float or (isinstance(cc, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cc) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cc must be exact")
        if type(ops) is bool or type(ops) is float or (isinstance(ops, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ops) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ops must be exact")
        if self.CC[cc](self):
            self.pc = ops[0][1]

    def cmov(self, cc, ops):
        if type(cc) is bool or type(cc) is float or (isinstance(cc, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cc) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cc must be exact")
        if type(ops) is bool or type(ops) is float or (isinstance(ops, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ops) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ops must be exact")
        # Intel SDM CMOVcc: temp := SRC; DEST := temp only if the condition
        # holds; otherwise a 32-bit operand in 64-bit mode still clears
        # DEST[63:32]. A memory source is loaded (and may fault) either way;
        # a register source's value is unused when the condition is false.
        dst, src = ops
        val = self.rd(src) if src[0] in ('m', 'a') else None
        if self.CC[cc](self):
            self.wr(dst, self.rd(src) if val is None else val)
        elif dst[2] == 4:
            idx = dst[1]
            self.regs[idx] &= 0xffffffff
            self.known[idx] |= MASK & ~0xffffffff

    def setcc(self, cc, ops):
        if type(cc) is bool or type(cc) is float or (isinstance(cc, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cc) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cc must be exact")
        if type(ops) is bool or type(ops) is float or (isinstance(ops, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ops) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ops must be exact")
        self.wr(ops[0], int(bool(self.CC[cc](self))))

    def target(self, op):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        return op[1] if op[0] == 't' else self.rd(op)

    def i_jmp(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.pc = self.target(ops[0])

    def i_call(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        dest = self.target(ops[0])
        self.regs[RSP] -= 8
        self.store(self.regs[RSP], 8, self.pc)
        self.pc = dest

    def i_ret(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.pc = self.load(self.regs[RSP], 8)
        self.regs[RSP] += 8

    # SSE moves

    def xrd(self, op):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        if op[0] == 'x':
            if self.xmm[op[1]] is None:
                raise Unmodelled(f'read of unset xmm at {self.pc:#x}')
            return self.xmm[op[1]]
        return self.rd(op)

    def xwr(self, op, val):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        if type(val) is bool or type(val) is float or (isinstance(val, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(val) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("val must be exact")
        if op[0] == 'x':
            self.xmm[op[1]] = val
        else:
            self.wr(op, val)

    def i_movups(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        self.xwr(ops[0], self.xrd(ops[1]))

    def i_movaps(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        for op in ops:
            if op[0] == 'm' and self.ea(op) % 16:
                raise Unmodelled(f'misaligned movaps at {self.pc:#x}')
        self.xwr(ops[0], self.xrd(ops[1]))

    def i_xorps(self, ops):
        if type(ops) not in (list, tuple):
            raise ValueError("ops must be an exact list or tuple")
        if ops[0] != ops[1]:
            raise Unmodelled(f'xorps of distinct operands at {self.pc:#x}')
        self.xmm[ops[0][1]] = 0

    def unknown(self, mn, va, ops):
        if type(mn) is bool or type(mn) is float or (isinstance(mn, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mn) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("mn must be exact")
        if type(va) is bool or type(va) is float or (isinstance(va, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(va) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("va must be exact")
        if type(ops) is bool or type(ops) is float or (isinstance(ops, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ops) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ops must be exact")
        raise Unmodelled(f'mnemonic {mn} at {va:#x}')

    # libc stubs

    def after_stub(self, result):
        if type(result) is bool or type(result) is float or (isinstance(result, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(result) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("result must be exact")
        self.setreg(RAX, result)
        self.poison(RCX, RDX, RSI, RDI, R8, R9, R10, R11)
        self.cf = self.zf = self.sf = self.of = None
        self.i_ret(())

    def memset(self):
        dst, val, n = self.regs[RDI], self.regs[RSI] & 0xff, self.regs[RDX]
        for i in range(n):
            self.store(dst + i, 1, val)
        self.after_stub(dst)

    def memcpy(self):
        dst, src, n = self.regs[RDI], self.regs[RSI], self.regs[RDX]
        for i in range(n):
            self.store(dst + i, 1, self.load(src + i, 1))
        self.after_stub(dst)

    def run(self, entry, stop=(), limit=20000):
        if type(entry) is bool or type(entry) is float or (isinstance(entry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(entry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("entry must be exact")
        if type(stop) is bool or type(stop) is float or (isinstance(stop, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(stop) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("stop must be exact")
        if type(limit) is bool or type(limit) is float or (isinstance(limit, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(limit) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("limit must be exact")
        self.pc = entry
        code = self.code
        seen = self.seen
        while True:
            pc = self.pc
            if pc == RET_MAGIC or pc in stop:
                return pc
            if pc == MEMSET_STUB:
                self.memset()
                continue
            if pc == MEMCPY_STUB:
                self.memcpy()
                continue
            ins = code.get(pc)
            if ins is None:
                raise Unmodelled(f'no instruction at {pc:#x}')
            self.steps += 1
            if self.steps > limit:
                raise Unmodelled('step limit')
            seen.add(pc)
            self.pc = ins[2]
            ins[0](ins[1])


