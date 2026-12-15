#!/usr/bin/env python3
"""Static node115 proposer bindings. This module never executes captured code."""
import argparse
import bisect
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-proposer-selection-115'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MAIN = 0x595cb30
# Complete FDEs, not arbitrary instruction snippets. Larger generic implementations
# are recorded as boundaries, not assigned an unproved semantic identity.
STARTS = (
    MAIN, 0x595c3a0, 0x595e5c0,
    0x4dce7b0, 0x4dce480, 0x57f2b50, 0x57f35c0,
    0x4d38fd0, 0x4d391b0, 0x51f5470, 0x51f5620,
    0x5b7fca0, 0x543ec80, 0x5133940, 0x4dc0200, 0x57f54e0,
    0x5acae30, 0x5acbdf0, 0x53eaec0, 0x53ddc30,
    0x53e5db0, 0x4f3d890, 0x4f415f0, 0x4f411b0,
    0x63f0210, 0x63f0680, 0x63f0690, 0x63f06a0,
)
DATA_SPANS = ((0x9383de, 17), (0x9383ef, 6), (0x430c2a, 73),
              (0x43d23c, 47), (0x451210, 16), (0x450170, 16), (0x4592b0, 8))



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
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 64, -(1 << 63))
    _exact_int(CS_GRP_CALL, "cs grp call", 1 << 64, -(1 << 63))
    _exact_int(CS_GRP_JUMP, "cs grp jump", 1 << 64, -(1 << 63))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 64, -(1 << 63))
    _exact_tuple(DATA_SPANS, "data spans")
    _exact_pinned(DATA_SPANS, "data spans")
    _exact_int(MAIN, "main", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_tuple(STARTS, "starts")
    _exact_pinned(STARTS, "starts")
    _exact_path(TARGET, "target")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 64, -(1 << 63))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 64, -(1 << 63))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 64, -(1 << 63))

def digest(data):
    _exact_bytes(data, "data")
    return hashlib.sha256(data).hexdigest()


class Elf:
    def __init__(self, data):
        _exact_data(data)
        _exact_tables()
        self.data = data
        self.sections = sections(data)
        self.cies, self.fdes = eh_frame_records(data, self.sections)
        self.relas = []
        self.symbols = {}
        shoff = struct.unpack_from('<Q', data, 40)[0]
        stride, count = struct.unpack_from('<HH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * stride)
                   for i in range(count)]
        for sec in self.sections:
            if sec['type'] != 4:
                continue
            h = headers[self.sections.index(sec)]
            symbols = headers[h[6]]
            names = headers[symbols[6]]
            for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
                address, info, addend = struct.unpack_from('<QQq', data, off)
                symbol = info >> 32
                name = None
                if symbol:
                    symoff = symbols[4] + symbol * symbols[9]
                    noff = struct.unpack_from('<I', data, symoff)[0]
                    begin = names[4] + noff
                    name = data[begin:data.index(b'\0', begin)].decode('ascii')
                self.relas.append(dict(address=address, kind=info & 0xffffffff,
                                       addend=addend, symbol=name, file_offset=off))

    def section(self, va, size=1):
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        _exact_int(size, "size", 1 << 128, -(1 << 128))
        found = [s for s in self.sections
                 if s['address'] <= va and va + size <= s['address'] + s['size']]
        if len(found) != 1:
            raise ValueError(f'ambiguous/unmapped span {va:#x}+{size}')
        return found[0]

    def read(self, va, size):
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        _exact_int(size, "size", 1 << 128, -(1 << 128))
        sec = self.section(va, size)
        if sec['type'] == 8:
            return bytes(size)
        off = sec['offset'] + va - sec['address']
        return self.data[off:off + size]

    def fde(self, va):
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        found = [f for f in self.fdes if f['start'] == va]
        if len(found) != 1:
            raise ValueError(f'nonunique FDE start {va:#x}')
        return found[0]

    def record(self, va):
        _exact_int(va, "va", 1 << 128, -(1 << 128))
        length = struct.unpack('<I', self.read(va, 4))[0]
        return self.read(va, length + 4).hex()

    def relas_at(self, start, size):
        _exact_int(start, "start", 1 << 128, -(1 << 128))
        _exact_int(size, "size", 1 << 128, -(1 << 128))
        return [r for r in self.relas if r['address'] < start + size
                and start < r['address'] + 8]


def decoder():
    _exact_tables()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md


def body(elf, fde):
    _exact_obj(elf, "elf")
    _exact_dict(fde, "fde")
    _exact_int(fde.get("start"), "fde start", 1 << 128, -(1 << 128))
    _exact_int(fde.get("end"), "fde end", 1 << 128, -(1 << 128))
    raw = elf.read(fde['start'], fde['end'] - fde['start'])
    insns = list(decoder().disasm(raw, fde['start']))
    if sum(i.size for i in insns) != len(raw):
        raise ValueError('incomplete decoding')
    starts = {i.address for i in insns}
    rows, edges, reads = [], [], {}
    for i in insns:
        rows.append([i.address, i.bytes.hex(), i.mnemonic, i.op_str])
        if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
            item = dict(site=i.address, kind=i.mnemonic, operand=i.op_str)
            if i.operands[0].type == X86_OP_IMM:
                dest = i.operands[0].imm
                item['target'] = dest
                if fde['start'] <= dest < fde['end'] and dest not in starts:
                    raise ValueError('branch enters instruction interior')
            edges.append(item)
        for op in i.operands:
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_RIP:
                continue
            address = i.address + i.size + op.mem.disp
            size = op.size if i.mnemonic != 'lea' else 1
            sec = elf.section(address, size)
            row = dict(address=address, size=size, section=sec['name'],
                       hex=elf.read(address, size).hex(),
                       relocations=elf.relas_at(address, size))
            reads[(address, size)] = row
            if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
                edges[-1]['slot'] = address
                edges[-1]['slot_word'] = int.from_bytes(elf.read(address, 8), 'little')
                edges[-1]['relocations'] = elf.relas_at(address, 8)
                relative = [r for r in edges[-1]['relocations'] if r['address'] == address and r['kind'] == 8]
                if len(relative) == 1:
                    # The file's zero-filled GOT word is not the relocated value.
                    # This is a linked VA addend, not an observed runtime pointer.
                    edges[-1]['linked_target'] = relative[0]['addend']
    return dict(**fde, length=len(raw), sha256=digest(raw), hex=raw.hex(),
                fde_hex=elf.record(fde['fde']), cie_hex=elf.record(fde['cie']),
                instructions=rows, edges=edges, rip_operands=list(reads.values()))


def incoming(elf):
    """Enumerate E8/E9 and FF15/FF25 slot candidates, then decode boundaries."""
    _exact_obj(elf, "elf")
    candidates = set()
    slots = {r['address'] for r in elf.relas if r['kind'] == 8 and r['addend'] == MAIN}
    for sec in elf.sections:
        if not sec['flags'] & 4 or sec['type'] == 8:
            continue
        data = elf.read(sec['address'], sec['size'])
        for opcode in (b'\xe8', b'\xe9'):
            pos = data.find(opcode)
            while pos >= 0:
                if pos + 5 <= len(data):
                    target = sec['address'] + pos + 5 + struct.unpack_from('<i', data, pos + 1)[0]
                    if target == MAIN:
                        candidates.add(sec['address'] + pos)
                pos = data.find(opcode, pos + 1)
        for opcode in (b'\xff\x15', b'\xff\x25'):
            pos = data.find(opcode)
            while pos >= 0:
                if pos + 6 <= len(data):
                    slot = sec['address'] + pos + 6 + struct.unpack_from('<i', data, pos + 2)[0]
                    if slot in slots:
                        candidates.add(sec['address'] + pos)
                pos = data.find(opcode, pos + 1)
    fdes = [f for f in elf.fdes if any(f['start'] <= a < f['end'] for a in candidates)]
    rows = []
    for f in fdes:
        b = body(elf, f)
        sites = [e for e in b['edges'] if e.get('target') == MAIN or e.get('slot') in slots]
        if sites:
            rows.append(dict(sites=sites, body=b))
    return rows


def capture(data):
    _exact_data(data)
    _exact_tables()
    elf = Elf(data)
    bodies = [body(elf, elf.fde(a)) for a in STARTS]
    tables = []
    for start in (0x4d38fd0, 0x4d391b0):
        target_body = next(b for b in bodies if b['start'] == start)
        row = next(r for r in target_body['rip_operands'] if r['section'] == '.rodata')
        address = row['address']
        raw = elf.read(address, 16)
        targets = [address + x for x in struct.unpack('<4i', raw)]
        boundaries = {i[0] for i in target_body['instructions']}
        if not all(t in boundaries for t in targets):
            raise ValueError('history jump table target outside instruction boundaries')
        tables.append(dict(address=address, hex=raw.hex(), targets=targets))
    return dict(schema=1, target_sha256=digest(data), target_size=len(data),
                fde_count=len(elf.fdes), cie_count=len(elf.cies), bodies=bodies,
                incoming=incoming(elf),
                naming_relocations=[r for r in elf.relas if r['kind'] == 8 and r['addend'] in STARTS],
                history_jump_tables=tables,
                data_spans=[dict(address=a, length=n, hex=elf.read(a,n).hex(),
                                 relocations=elf.relas_at(a,n)) for a,n in DATA_SPANS])


def verify(data, expected):
    _exact_data(data)
    _exact_dict(expected, "expected")
    _exact_value(expected, "expected")
    _exact_tables()
    if digest(data) != SHA256:
        raise ValueError('wrong complete target digest')
    actual = capture(data)
    if actual != expected:
        raise ValueError('static bindings differ: bytes/FDE/CFG/data/callers/relocations')
    return dict(target_sha256=SHA256, body_count=len(actual['bodies']),
                bytes=sum(b['length'] for b in actual['bodies']),
                main_bytes=actual['bodies'][0]['length'],
                main_calls=sum(e['kind'] == 'call' for e in actual['bodies'][0]['edges']),
                bound_incoming_sites=sum(len(c['sites']) for c in actual['incoming']),
                caller_fdes=len(actual['incoming']),
                caveat='Static closure, not captured execution or indirect reachability proof')


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=TARGET)
    args = parser.parse_args()
    with gzip.open(PACKET / 'bindings.json.gz', 'rt') as f:
        expected = json.load(f)
    print(json.dumps(verify(args.target.read_bytes(), expected), indent=2))


if __name__ == '__main__':
    main()
