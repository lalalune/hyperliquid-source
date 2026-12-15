#!/usr/bin/env python3
"""Node115 permanent-worker completion and notification: static evidence only."""
import argparse
import bisect
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from elf_index import sections
from fde_extents import eh_frame_records, uleb

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-012-worker-completion-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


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
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 64, -(1 << 63))
    _exact_int(CS_GRP_JUMP, "cs grp jump", 1 << 64, -(1 << 63))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 64, -(1 << 63))
    _exact_dict(LLVM_LOCK_JOINS, "llvm lock joins")
    _exact_pinned(LLVM_LOCK_JOINS, "llvm lock joins")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 64, -(1 << 63))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 64, -(1 << 63))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 64, -(1 << 63))

def require(condition, message):
    if type(condition) not in (bool, int, bytes, bytearray, list, tuple, dict, set, type(None)):
        raise ValueError("condition must be an exact bool or int")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def digest(data):
    _exact_image_data(data)
    _exact_tables()
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    _exact_list(pairs, "pairs")
    for _pair in pairs:
        if type(_pair) not in (list, tuple) or len(_pair) != 2:
            raise ValueError("pairs must be exact key/value pairs")
        _exact_str(_pair[0], "pair key")
    _exact_tables()
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


class Image:
    def __init__(self, data):
        self.data = bytes(data)
        self.sections = sections(self.data)
        self.by_name = {s['name']: s for s in self.sections}
        require(len(self.by_name) == len(self.sections), 'duplicate section name')
        require(struct.unpack_from('<H', self.data, 18)[0] == 62, 'not x86-64')
        self.cies, self.fdes = eh_frame_records(self.data, self.sections)
        self.fdes.sort(key=lambda f: f['start'])
        self.starts = [f['start'] for f in self.fdes]
        require(len(set(self.starts)) == len(self.starts), 'duplicate FDE start')
        self.relocations = {}
        for sec in self.sections:
            if sec['type'] != 4:
                continue
            require(sec['size'] % 24 == 0, 'partial RELA')
            for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
                dst, info, addend = struct.unpack_from('<QQq', self.data, off)
                require(dst not in self.relocations, 'duplicate relocation destination')
                self.relocations[dst] = dict(slot=hex(dst), kind=info & 0xffffffff,
                    symbol_index=info >> 32, addend=addend, file_offset=hex(off),
                    record_hex=self.data[off:off + 24].hex())
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

    def offset(self, va, length):
        require(type(length) is int and length > 0, 'nonpositive read')
        hits = [s['offset'] + va - s['address'] for s in self.sections
                if s['type'] != 8 and s['address'] <= va and va + length <= s['address'] + s['size']]
        require(len(hits) == 1, f'unmapped/ambiguous read {va:#x}+{length}')
        return hits[0]

    def read(self, va, length):
        off = self.offset(va, length)
        return self.data[off:off + length]

    def owner(self, va):
        index = bisect.bisect_right(self.starts, va) - 1
        if index >= 0 and va < self.fdes[index]['end']:
            return self.fdes[index]
        return None

    def decode(self, start, end):
        raw = self.read(start, end - start)
        decoded = list(self.md.disasm(raw, start))
        require(decoded and sum(i.size for i in decoded) == len(raw), 'incomplete decode')
        starts = {i.address for i in decoded}
        for ins in decoded:
            if ins.group(CS_GRP_JUMP) and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm
                require(not start <= target < end or target in starts, 'branch inside instruction')
        return decoded

    def binding(self, slot):
        row = self.relocations.get(slot)
        if row is None:
            return None
        row = dict(row)
        if row['symbol_index']:
            sym = self.by_name['.dynsym']
            index = row['symbol_index']
            require(index * 24 + 24 <= sym['size'], 'dynsym out of bounds')
            name = struct.unpack_from('<I', self.data, sym['offset'] + index * 24)[0]
            strings = self.by_name['.dynstr']
            require(name < strings['size'], 'dynstr out of bounds')
            off = strings['offset'] + name
            end = self.data.find(b'\0', off, strings['offset'] + strings['size'])
            require(end >= 0, 'unterminated dynsym name')
            row['symbol'] = self.data[off:end].decode('ascii')
        elif row['kind'] == 8:
            row['target'] = hex(row['addend'])
            owner = self.owner(row['addend'])
            if owner:
                row['target_fde'] = [hex(owner['start']), hex(owner['end'])]
        return row


def instruction(ins):
    for _attr in ("address", "bytes", "mnemonic", "op_str"):
        if not hasattr(ins, _attr):
            raise ValueError("instruction must be an exact instruction object")
    _exact_tables()
    return {'va': hex(ins.address), 'bytes': bytes(ins.bytes).hex(),
            'mnemonic': ins.mnemonic, 'operands': ins.op_str}


def exception_sites(image, frame, starts):
    """Read the bounded LSDA header/call-site table; action semantics stay open."""
    va = frame['lsda']
    if va is None:
        return None
    sec = image.by_name['.gcc_except_table']
    require(sec['address'] <= va < sec['address'] + sec['size'], 'LSDA outside section')
    begin = image.offset(va, 1)
    pos, limit, data = begin, sec['offset'] + sec['size'], image.data
    require(data[pos] == 0xff, 'unsupported LPStart encoding')
    typ = data[pos + 1]
    pos += 2
    type_base = None
    if typ == 0x9b:
        delta, pos = uleb(data, pos, limit)
        type_base = pos + delta
        require(type_base <= limit, 'LSDA type table outside section')
    else:
        require(typ == 0xff, 'unsupported type encoding')
    require(data[pos] == 1, 'unsupported call-site encoding')
    size, pos = uleb(data, pos + 1, limit)
    end = pos + size
    require(end <= limit, 'truncated call-site table')
    rows, previous = [], frame['start']
    while pos < end:
        first, values = pos, []
        for _ in range(4):
            value, pos = uleb(data, pos, end)
            values.append(value)
        offset, length, landing, action = values
        start = frame['start'] + offset
        pad = frame['start'] + landing if landing else None
        require(previous <= start <= start + length <= frame['end'], 'LSDA interval invalid')
        require(pad is None or pad in starts, 'landing pad not an instruction')
        previous = start + length
        rows.append({'start': hex(start), 'end_exclusive': hex(start + length),
                     'landing_pad': hex(pad) if pad else None, 'action_index': action,
                     'hex': data[first:pos].hex()})
    require(pos == end, 'LSDA table overrun')
    return {'va': hex(va), 'header_and_call_sites_hex': data[begin:end].hex(),
            'type_encoding': typ, 'type_table_file_offset': hex(type_base) if type_base else None,
            'action_records_decoded': False, 'rows': rows}


def spec():
    value = json.loads((PACKET / 'spec.json').read_text(), object_pairs_hook=unique)
    require(value['schema'] == 1 and value['target_sha256'] == SHA256
            and value['target_bytes'] == 105896032, 'spec identity changed')
    return value


def unique_writer(image, slot):
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    _exact_tables()
    writers = [r for dst, r in image.relocations.items() if dst < slot + 8 and slot < dst + 8]
    require(len(writers) == 1 and int(writers[0]['slot'], 16) == slot, 'ambiguous or missing slot writer')
    return image.binding(slot)


def zero_fill(image, va, length):
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    _exact_tables()
    data = image.data
    off = struct.unpack_from('<Q', data, 32)[0]
    stride, count = struct.unpack_from('<HH', data, 54)
    require(stride >= 56 and off + stride * count <= len(data), 'invalid program headers')
    hits = []
    for i in range(count):
        kind, flags, _, base, _, filesz, memsz, _ = struct.unpack_from('<IIQQQQQQ', data, off + i * stride)
        if kind == 1 and flags & 2 and base + filesz <= va and va + length <= base + memsz:
            hits.append({'zero_start': hex(base + filesz), 'zero_end': hex(base + memsz)})
    require(len(hits) == 1, 'global not uniquely writable zero-fill')
    require(not any(dst < va + length and va < dst + 8 for dst in image.relocations), 'global relocated')
    return {'va': hex(va), 'length': length, 'initial_zero_only': True, **hits[0]}


def extract(image, expected=None):
    """Static observation under identity admission; controls also exercise this layer."""
    if expected is not None:
        _exact_dict(expected, "expected")
        _exact_value(expected, "expected")
    _exact_tables()
    expected = expected or spec()
    decoded, bodies, lsdas = {}, [], {}
    for name, pair in expected['ranges'].items():
        start, end = (int(a, 16) for a in pair)
        frame = image.owner(start)
        require(frame and (frame['start'], frame['end']) == (start, end), 'FDE extent changed: ' + name)
        require(not any(slot < end and start < slot + 8 for slot in image.relocations), 'relocation writer overlaps body')
        insns = image.decode(start, end)
        decoded[name] = insns
        row = {'name': name, 'role': 'primary' if name in expected['primary'] else 'context only',
               'start': hex(start), 'end_exclusive': hex(end), 'bytes': end - start,
               'sha256': digest(image.read(start, end - start)), 'instructions': len(insns)}
        for key in ('fde', 'cie'):
            va = frame[key]
            length = struct.unpack('<I', image.read(va, 4))[0] + 4
            row[key + '_va'] = hex(va)
            row[key + '_hex'] = image.read(va, length).hex()
        bodies.append(row)
        lsdas[name] = exception_sites(image, frame, {i.address for i in insns})
    sites = {i.address: i for insns in decoded.values() for i in insns}
    anchors = []
    for name, row in expected['anchors'].items():
        va, raw = int(row['va'], 16), bytes.fromhex(row['hex'])
        require(va in sites and bytes(sites[va].bytes) == raw, 'semantic instruction changed: ' + name)
        anchors.append({'name': name, **row})
    for row in bodies:
        require(row['sha256'] == expected['body_sha256'][row['name']], 'complete-body hash changed: ' + row['name'])
    constants = []
    for va, raw in expected['constants'].items():
        base, size = int(va, 16), len(bytes.fromhex(raw))
        require(image.read(base, size).hex() == raw, 'constant changed')
        require(not any(slot < base + size and base < slot + 8 for slot in image.relocations), 'constant relocation changed')
        constants.append({'va': va, 'hex': raw})
    bindings = []
    for va, exp in expected['bindings'].items():
        row = unique_writer(image, int(va, 16))
        require(all(row[k] == v for k, v in exp.items()), 'binding changed: ' + va)
        bindings.append(row)
    locations = []
    for name, row in expected['source_locations'].items():
        va = int(row['va'], 16)
        require(image.read(va, 24).hex() == row['raw_hex'], 'source location layout changed')
        require(not any(va + 8 <= slot < va + 24 for slot in image.relocations), 'source location scalar relocation')
        binding = unique_writer(image, va)
        require(binding['kind'] == 8 and binding['symbol_index'] == 0
                and binding['addend'] == int(row['text_va'], 16), 'source location pointer changed')
        raw = image.read(binding['addend'], row['length'])
        require(raw.decode() == row['text'], 'source path changed')
        locations.append({'name': name, **row, 'binding': binding})
    literals = []
    for name, row in expected['literals'].items():
        require(image.read(int(row['va'], 16), len(row['text'])).decode() == row['text'], 'literal changed')
        literals.append({'name': name, **row})
    tables = []
    for label, row in expected['jump_tables'].items():
        base = int(row['va'], 16)
        raw = image.read(base, 4 * len(row['targets']))
        require(raw.hex() == row['hex'], 'jump table bytes changed')
        targets = [base + d for d in struct.unpack('<' + 'i' * len(row['targets']), raw)]
        require([hex(t) for t in targets] == row['targets'], 'jump table target changed')
        require(all(t in sites for t in targets), 'jump table destination not decoded start')
        require(not any(slot < base + len(raw) and base < slot + 8 for slot in image.relocations),
                'jump table relocation changed')
        tables.append({'name': label, **row})
    calls, rip = [], []
    for name, insns in decoded.items():
        for ins in insns:
            if ins.mnemonic in ('call', 'jmp'):
                row = {'owner': name, **instruction(ins)}
                operand = ins.operands[0]
                if operand.type == X86_OP_IMM:
                    row['target'] = hex(operand.imm)
                elif operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                    slot = ins.address + ins.size + operand.mem.disp
                    row['slot'] = hex(slot)
                    row['binding'] = image.binding(slot)
                    if row['binding'] and row['binding']['kind'] == 8:
                        row['target'] = hex(row['binding']['addend'])
                else:
                    row['unresolved_register_or_memory_edge'] = True
                calls.append(row)
            for operand in ins.operands:
                if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                    va = ins.address + ins.size + operand.mem.disp
                    row = {'owner': name, **instruction(ins), 'referenced_va': hex(va), 'width': operand.size,
                           'binding': image.binding(va)}
                    rip.append(row)
    for va, target in expected['calls_expected'].items():
        matches = [r for r in calls if r['va'] == va and r['mnemonic'] == 'call']
        require(len(matches) == 1 and matches[0].get('target') == target, 'call boundary changed: ' + va)
    entries = {int(expected['ranges'][n][0], 16) for n in expected['primary']}
    naming = [unique_writer(image, slot) for slot, row in image.relocations.items()
              if row['kind'] == 8 and row['addend'] in entries]
    return {'target_sha256': SHA256, 'coordinate_system': 'linked ELF virtual addresses',
            'captured_binary_executed': False, 'emulator_used': False, 'source_build_compared': False,
            'primary_bytes': sum(r['bytes'] for r in bodies if r['role'] == 'primary'),
            'bodies': bodies, 'anchors': anchors, 'constants': constants, 'bindings': bindings,
            'source_locations': locations, 'literals': literals,
            'zero_fill': [zero_fill(image, int(r['va'], 16), r['length']) for r in expected.get('zero_fill', [])],
            'jump_tables': tables,
            'calls_and_jumps': calls, 'rip_references': rip, 'exception_tables': lsdas,
            'primary_naming_relocations': naming, 'relocations_scanned': len(image.relocations),
            'instructions': {n: [instruction(i) for i in v] for n, v in decoded.items()}}


def analyze(data):
    _exact_image_data(data)
    _exact_tables()
    require(len(data) == 105896032 and digest(data) == SHA256, 'node115 identity mismatch')
    return extract(Image(data))


LLVM_LOCK_JOINS = {
    0x15d619a: bytes.fromhex('f0480fb10f'),
    0x15d63fc: bytes.fromhex('f049ff45f0'),
    0x15d6469: bytes.fromhex('f049ff4d00'),
    0x15d6546: bytes.fromhex('f048ff00'),
    0x15d6599: bytes.fromhex('f0480fb10f'),
    0x15d665f: bytes.fromhex('f049ff4d00'),
    0x15d6700: bytes.fromhex('f049ff4d00'),
    0x15d67d7: bytes.fromhex('f048ff00'),
    0x15d6a46: bytes.fromhex('f0480fb10f'),
    0x15d6be7: bytes.fromhex('f0480fb10f'),
    0x15ec40c: bytes.fromhex('f048ff08'),
    0x15ec41d: bytes.fromhex('f048ff08'),
    0x15ec7e0: bytes.fromhex('f049ff0424'),
    0x15ec866: bytes.fromhex('f0480fb10f'),
    0x15ec8f8: bytes.fromhex('f0480fb10f'),
    0x15ec9ba: bytes.fromhex('f048ff08'),
    0x15eca0d: bytes.fromhex('f048ff08'),
    0x15ecbce: bytes.fromhex('f049ff0c24'),
    0x15ecc3b: bytes.fromhex('f0480fb10f'),
    0x15ecc4d: bytes.fromhex('f048ff08'),
    0x15ecdaf: bytes.fromhex('f049ff0424'),
    0x15ece32: bytes.fromhex('f0480fb10f'),
    0x15ecee1: bytes.fromhex('f0480fb10f'),
    0x15ecfa0: bytes.fromhex('f048ff08'),
    0x15ecff3: bytes.fromhex('f048ff08'),
    0x15ed1b2: bytes.fromhex('f049ff0c24'),
    0x15ed21e: bytes.fromhex('f0480fb10f'),
    0x15ed230: bytes.fromhex('f048ff08'),
    0x15fbea3: bytes.fromhex('f0480fb14e30'),
    0x15fbecf: bytes.fromhex('f048ff08'),
    0x15fbf12: bytes.fromhex('f0490fb15630'),
    0x15fbf50: bytes.fromhex('f048ff08'),
    0x15fbf82: bytes.fromhex('f0490fb15630'),
    0x15fbf9d: bytes.fromhex('f049ff0e'),
    0x15fbfde: bytes.fromhex('f049ff0e'),
    0x15fbffa: bytes.fromhex('f049ff0e'),
    0x15fc020: bytes.fromhex('f048ff08'),
    0x15ec037: bytes.fromhex('f0490fb14d30'),
    0x15ec064: bytes.fromhex('f049836530fe'),
    0x15ec0a4: bytes.fromhex('f048ff08'),
    0x15ec2bd: bytes.fromhex('f048ff08'),
    0x15ca595: bytes.fromhex('f0480fc108'),
    0x15c98e5: bytes.fromhex('f0480fc108'),
    0x15c94c5: bytes.fromhex('f0480fc108'),
    0x15ca2f5: bytes.fromhex('f0480fc108'),
    0x15e6390: bytes.fromhex('f049ff0424'),
    0x15e6452: bytes.fromhex('f0480fb10b'),
    0x15e6478: bytes.fromhex('f0480fb10b'),
    0x1603359: bytes.fromhex('f049ff0424'),
    0x1603377: bytes.fromhex('f048ff00'),
    0x1603541: bytes.fromhex('f0480fb10b'),
    0x1603567: bytes.fromhex('f0480fb10b'),
    0x15fc371: bytes.fromhex('f048ff00'),
    0x147efa2: bytes.fromhex('f0480fb10b'),
    0x147efcd: bytes.fromhex('f0480fb10b'),
    0x147f0c1: bytes.fromhex('f0480fb113'),
    0x147f0f9: bytes.fromhex('f0480fc103'),
    0x147f221: bytes.fromhex('f048ff09'),
    0x147f26a: bytes.fromhex('f049ff0f'),
    0x147f2d2: bytes.fromhex('f049ff0f'),
    0x15ebe8d: bytes.fromhex('f048ff08'),
    0x15ebea0: bytes.fromhex('f048ff08'),
    0x1607367: bytes.fromhex('f0490fb14d30'),
    0x16073b7: bytes.fromhex('f0490fb14d30'),
    0x1607418: bytes.fromhex('f049834d3001'),
    0x1607465: bytes.fromhex('f048ff08'),
    0x4ec7661: bytes.fromhex('f049ff06'),
    0x4ec799b: bytes.fromhex('f049ff0e'),
    0x4ec79b7: bytes.fromhex('f048ff08'),
}

def native_bytes(text, start, end, llvm=False):
    """Only collect actual disassembler instruction byte columns; no text emulation."""
    _exact_str(text, "text")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_bool(llvm, "llvm")
    _exact_tables()
    rows = []
    for line in text.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}(?:\s+|$))+)', line)
        if m and start <= int(m[1], 16) < end:
            raw = bytes.fromhex(m[2])
            rows.append((int(m[1], 16), raw))
    cursor = start
    for va, raw in rows:
        require(va == cursor and raw, 'native disassembly gap/overlap')
        cursor += len(raw)
    require(cursor == end, 'native disassembly incomplete')
    if llvm:
        joined, index = [], 0
        while index < len(rows):
            va, raw = rows[index]
            if va in LLVM_LOCK_JOINS and raw == b'\xf0':
                require(index + 1 < len(rows) and rows[index + 1][0] == va + 1
                        and raw + rows[index + 1][1] == LLVM_LOCK_JOINS[va],
                        'unexpected LLVM LOCK display split')
                joined.append((va, LLVM_LOCK_JOINS[va]))
                index += 2
            else:
                joined.append((va, raw))
                index += 1
        rows = joined
    return rows


def export(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = Path(binary).read_bytes()
    report = analyze(data)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    gnu = os.environ.get('GNU_OBJDUMP', 'objdump')
    llvm = os.environ.get('LLVM_OBJDUMP', 'llvm-objdump')
    exports, commands = {}, []
    # Both providers consume exactly the already authenticated byte snapshot.
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory) / 'node115'
        snapshot.write_bytes(data)
        for label, exe in [('gnu', gnu), ('llvm', llvm)]:
            for name, (start, end) in {n: tuple(int(v, 16) for v in r) for n, r in spec()['ranges'].items()}.items():
                args = [exe, '-d', '--start-address=' + hex(start), '--stop-address=' + hex(end)]
                args += ['-M', 'intel', '--insn-width=16'] if label == 'gnu' else ['--x86-asm-syntax=intel']
                args.append(str(snapshot))
                process = subprocess.run(args, capture_output=True)
                stdout = process.stdout.replace(str(snapshot).encode(), b'<authenticated-node115>')
                stderr = process.stderr.replace(str(snapshot).encode(), b'<authenticated-node115>')
                require(process.returncode == 0, f'{label} export failed: {stderr.decode(errors="replace")}')
                (output / f'{name}.{label}.txt').write_bytes(stdout)
                if stderr:
                    (output / f'{name}.{label}.stderr').write_bytes(stderr)
                rows = native_bytes(stdout.decode(), start, end, llvm=(label == 'llvm'))
                expected = [(int(i['va'], 16), bytes.fromhex(i['bytes'])) for i in report['instructions'][name]]
                require(rows == expected, f'{label} {name} instruction boundaries/bytes disagree')
                exports[f'{name}.{label}.txt'] = stdout
                commands.append({'provider': label, 'name': name,
                    'argv': [str(x).replace(str(snapshot), '<authenticated-node115>') for x in args],
                    'exit_code': process.returncode, 'stdout_sha256': digest(stdout),
                    'stderr_hex': stderr.hex(), 'instruction_rows': len(rows),
                    'display_joins': [hex(a) for a in LLVM_LOCK_JOINS if start <= a < end] if label == 'llvm' else []})
    for name, value in exports.items():
        (output / name).write_bytes(value)
    (output / 'records.json').write_text(json.dumps(report, indent=2) + '\n')
    (output / 'native-commands.json').write_text(json.dumps(commands, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    report = export(args.binary, args.output) if args.output else analyze(args.binary.read_bytes())
    if args.check:
        expected = json.loads((PACKET / 'static/records.json').read_text(), object_pairs_hook=unique)
        require(report == expected, 'committed static evidence differs')
    print(json.dumps({'primary_bytes': report['primary_bytes'], 'bodies': len(report['bodies']),
        'total_bytes': sum(r['bytes'] for r in report['bodies']),
        'instructions': sum(r['instructions'] for r in report['bodies']),
        'captured_binary_executed': False}, sort_keys=True))


if __name__ == '__main__':
    main()
