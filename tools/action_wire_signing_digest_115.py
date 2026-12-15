#!/usr/bin/env python3
"""Reconstruct the node #115 user-signed action EIP-712 digest wrappers by running their bytes.

For every user-signed action whose wrapper, message-hash function and type builder form a slot pair in the relocated
signing table, the tool finds the layout of the action record (which record bytes feed each signed field and the
domain chain id), runs the original wrapper on fuzzed records inside an offline x86-64 interpreter (the binary is
never executed) and compares the 32-byte result with an independent Python EIP-712 digest. The interpreter part is
the shared offline x86-64 core copied below; the second part (after the marker) is specific to this packet.

    python3 tools/action_wire_signing_digest_115.py --out research/work-items/action-wire-signing-digest-115
"""

import bisect
import hashlib
import math
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)
VOLATILE = (RCX, RSI, RDI, R8, R9, R10, R11)
CALLEE_SAVED = (RBX, RBP, R12, R13, R14, R15)
MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}
SIGN = {1: 0x80, 2: 0x8000, 4: 0x80000000, 8: 0x8000000000000000}
STACK_MARK = 0xA5
STACK_TOP = 0x7FF000000
STACK_SIZE = 0x10000
HEAP_BASE = 0x600000000
HEAP_SIZE = 0x400000
RETURN_SENTINEL = 0xDEAD0000
POISON = 0xA5A5A5A5A5A5A5A5
STEP_LIMIT = 200000
MUTANT_STEP_LIMIT = 120000


class EvidenceError(Exception):
    pass


class Halt(Exception):
    pass


class Panicked(Exception):
    pass



# ----------------------------------------------------------------------------- exact records

_MASK64 = (1 << 64) - 1


def _exact_int(value, lo, hi, what):
    if type(value) is not int or not lo <= value <= hi:
        raise EvidenceError('%s is not an exact integer record' % what)
    return value


def _exact_bool(value, what):
    if type(value) is not bool:
        raise EvidenceError('%s is not an exact boolean record' % what)
    return value


def _exact_bytes(value, what):
    if type(value) is not bytes:
        raise EvidenceError('%s is not an exact bytes record' % what)
    return value


def _exact_blob(value, what='capture data'):
    if type(value) not in (bytes, bytearray):
        raise EvidenceError('%s is not an exact bytes record' % what)
    return value


def _exact_str(value, what):
    if type(value) is not str:
        raise EvidenceError('%s is not an exact string record' % what)
    return value


def _width(value, what='width', allowed=(1, 2, 4, 8)):
    if type(value) is not int or value not in allowed:
        raise EvidenceError('%s is not an exact machine width' % what)
    return value


def _callable(value, what):
    if not callable(value):
        raise EvidenceError('%s is not an exact callable record' % what)
    return value


def _operand_snapshot(operand):
    if type(operand) is not tuple or not operand:
        raise EvidenceError('operand is not an exact record')
    kind = operand[0]
    if kind in ('r', 'x'):
        if len(operand) != 2:
            raise EvidenceError('operand is not an exact record')
        _exact_int(operand[1], 0, 15, 'register operand')
        return operand
    if kind == 'h':
        if len(operand) != 2:
            raise EvidenceError('operand is not an exact record')
        _exact_int(operand[1], 0, 3, 'high byte register operand')
        return operand
    if kind == 'i':
        if len(operand) != 2 or type(operand[1]) is not int:
            raise EvidenceError('operand is not an exact record')
        return operand
    if kind != 'm' or len(operand) != 6:
        raise EvidenceError('operand is not an exact record')
    _, base, index, scale, disp, rip = operand
    if base is not None:
        _exact_int(base, 0, 15, 'base register operand')
    if index is not None:
        _exact_int(index, 0, 15, 'index register operand')
    if type(scale) is not int or scale not in (1, 2, 4, 8):
        raise EvidenceError('operand scale is not an exact record')
    _exact_bool(rip, 'rip-relative operand')
    if rip:
        if base is not None or index is not None or scale != 1:
            raise EvidenceError('operand is not an exact record')
        _exact_int(disp, 0, _MASK64, 'rip-relative operand')
    else:
        _exact_int(disp, -(1 << 31), _MASK64, 'operand displacement')
    return operand


def _mem_operand(operand):
    _operand_snapshot(operand)
    if operand[0] != 'm':
        raise EvidenceError('operand is not an exact memory record')
    return operand


def _xreg(operand):
    _operand_snapshot(operand)
    if operand[0] != 'x':
        raise EvidenceError('operand is not an exact vector register record')
    return operand[1]


def _rreg(operand):
    _operand_snapshot(operand)
    if operand[0] != 'r':
        raise EvidenceError('operand is not an exact register record')
    return operand[1]


def _iimm(operand):
    _operand_snapshot(operand)
    if operand[0] != 'i':
        raise EvidenceError('operand is not an exact immediate record')
    return _exact_int(operand[1], 0, 255, 'immediate operand')


def _imm_operand(operand):
    _operand_snapshot(operand)
    if operand[0] != 'i':
        raise EvidenceError('operand is not an exact immediate record')
    return operand[1]


def _insn_snapshot(ins):
    if not isinstance(ins, Insn):
        raise EvidenceError('instruction is not an exact record')
    _exact_int(ins.va, 0, _MASK64, 'instruction address')
    _exact_int(ins.size, 1, 16, 'instruction size')
    _exact_str(ins.op, 'instruction operation')
    if ins.a is not None:
        _operand_snapshot(ins.a)
    if ins.b is not None:
        _operand_snapshot(ins.b)
    _width(ins.width, 'instruction width', (1, 2, 4, 8, 16))
    if ins.cc is not None:
        _exact_int(ins.cc, 0, 15, 'instruction condition')
    if ins.target is not None and type(ins.target) is not int:
        raise EvidenceError('instruction target is not an exact record')
    if (ins.imm_at is None) != (ins.imm_size is None):
        raise EvidenceError('instruction immediate is not an exact record')
    if ins.imm_at is not None:
        _exact_int(ins.imm_at, 0, 16, 'instruction immediate offset')
        _width(ins.imm_size, 'instruction immediate size', (1, 2, 4, 8))
    if ins.rip_at is not None:
        _exact_int(ins.rip_at, 0, 16, 'instruction rip offset')
    if ins.next != ins.va + ins.size:
        raise EvidenceError('instruction extent is not an exact record')
    return ins


def _section_snapshot(s):
    if type(s) is not dict:
        raise EvidenceError('section is not an exact record')
    for key in ('type', 'name', 'address', 'size', 'offset'):
        if key not in s:
            raise EvidenceError('section record misses %s' % key)
    _exact_int(s['type'], 0, (1 << 32) - 1, 'section type')
    _exact_str(s['name'], 'section name')
    _exact_int(s['address'], 0, _MASK64, 'section address')
    _exact_int(s['size'], 0, _MASK64, 'section size')
    _exact_int(s['offset'], 0, _MASK64, 'section offset')
    return s


def _image_snapshot(image):
    if not isinstance(image, Image):
        raise EvidenceError('image is not an exact record')
    _exact_blob(image.blob)
    if type(image.sections) is not list:
        raise EvidenceError('section table is not an exact record')
    for s in image.sections:
        _section_snapshot(s)
    names = [s['name'] for s in image.sections]
    if len(set(names)) != len(names):
        raise EvidenceError('section names are not an exact record')
    for s in image.sections:
        # SHT_NOBITS (type 8) occupies no file bytes; every other section's
        # extent must lie inside the blob it is read from.
        if s['type'] != 8 and s['offset'] + s['size'] > len(image.blob):
            raise EvidenceError('section extent is not an exact record')
    expected = sorted((s for s in image.sections if s['type'] != 8 and s['address'] and s['size']),
                      key=lambda s: s['address'])
    if image.mapped != expected:
        raise EvidenceError('mapped sections are not an exact record')
    if image.named != {s['name']: s for s in image.sections}:
        raise EvidenceError('named sections are not an exact record')
    if type(image.fde_ends) is not dict:
        raise EvidenceError('function extents are not an exact record')
    for start, end in image.fde_ends.items():
        _exact_int(start, 0, _MASK64, 'function start')
        _exact_int(end, 0, _MASK64, 'function end')
        if end < start:
            raise EvidenceError('function extent is not an exact record')
    if image.starts != sorted(image.fde_ends):
        raise EvidenceError('function starts are not an exact record')
    if image.relative_map is not None:
        if type(image.relative_map) is not dict:
            raise EvidenceError('relocation map is not an exact record')
        for slot, add in image.relative_map.items():
            _exact_int(slot, 0, _MASK64, 'relocation slot')
            _exact_int(add, -(1 << 63), (1 << 63) - 1, 'relocation addend')
    return image


def _memory_snapshot(mem):
    if not isinstance(mem, Memory):
        raise EvidenceError('memory is not an exact record')
    _image_snapshot(mem.image)
    if type(mem.stack) is not bytearray or len(mem.stack) != STACK_SIZE:
        raise EvidenceError('stack is not an exact record')
    if type(mem.heap) is not bytearray or len(mem.heap) != HEAP_SIZE:
        raise EvidenceError('heap is not an exact record')
    if mem.stack_base != STACK_TOP - STACK_SIZE:
        raise EvidenceError('stack base is not an exact record')
    if type(mem.fresh) is not tuple or len(mem.fresh) != 2:
        raise EvidenceError('fresh memory is not an exact record')
    if type(mem.fresh[0]) is not bytes or len(mem.fresh[0]) != STACK_SIZE:
        raise EvidenceError('fresh stack is not an exact record')
    if type(mem.fresh[1]) is not bytes or len(mem.fresh[1]) != HEAP_SIZE:
        raise EvidenceError('fresh heap is not an exact record')
    if type(mem.statics) is not dict:
        raise EvidenceError('statics are not an exact record')
    for addr, value in mem.statics.items():
        _exact_int(addr, 0, _MASK64, 'static address')
        _exact_int(value, -(1 << 63), _MASK64, 'static word')
    if mem.overlay is not None and (type(mem.overlay) is not bytearray or len(mem.overlay) < 0x60):
        raise EvidenceError('overlay is not an exact record')
    if hasattr(mem, 'log') and mem.log is not None and type(mem.log) is not list:
        raise EvidenceError('read log is not an exact record')
    return mem


def _machine_snapshot(m):
    if not isinstance(m, Machine):
        raise EvidenceError('machine is not an exact record')
    _image_snapshot(m.image)
    if type(m.patches) is not dict:
        raise EvidenceError('code patches are not an exact record')
    for addr, byte in m.patches.items():
        _exact_int(addr, 0, _MASK64, 'patch address')
        _exact_int(byte, 0, 255, 'patch byte')
    _memory_snapshot(m.memory)
    if type(m.cache) is not dict or type(m.calls) is not dict or type(m.slots) is not dict:
        raise EvidenceError('machine tables are not an exact record')
    for table in (m.calls, m.slots):
        for target, hook in table.items():
            _exact_int(target, 0, _MASK64, 'hook target')
            _callable(hook, 'hook')
    if type(m.real) not in (set, frozenset):
        raise EvidenceError('real bodies are not an exact record')
    for target in m.real:
        _exact_int(target, 0, _MASK64, 'real body')
    if type(m.regs) is not list or len(m.regs) != 16:
        raise EvidenceError('register file is not an exact record')
    for value in m.regs:
        _exact_int(value, 0, _MASK64, 'register word')
    if type(m.xmm) is not list or len(m.xmm) != 16:
        raise EvidenceError('vector register file is not an exact record')
    for value in m.xmm:
        _exact_int(value, 0, (1 << 128) - 1, 'vector register word')
    for flag in (m.cf, m.zf, m.sf, m.of, m.pf):
        _exact_bool(flag, 'machine flag')
    if type(m.seen) is not set:
        raise EvidenceError('seen set is not an exact record')
    for pc in m.seen:
        _exact_int(pc, 0, _MASK64, 'seen address')
    _exact_int(m.steps, 0, _MASK64, 'step count')
    _exact_bool(m.keep_rdx, 'keep-rdx flag')
    _exact_int(m.step_limit, 1, _MASK64, 'step limit')
    if m.xmm_result is not None:
        _exact_int(m.xmm_result, 0, (1 << 128) - 1, 'vector result')
    if hasattr(m, 'marks'):
        if type(m.marks) is not dict:
            raise EvidenceError('marks are not an exact record')
        for va, mark in m.marks.items():
            _exact_int(va, 0, _MASK64, 'mark address')
            _exact_str(mark, 'mark')
    return m


def _reg_value(m, reg):
    _exact_int(reg, 0, 15, 'register')
    if type(m.regs) is not list or len(m.regs) != 16:
        raise EvidenceError('register file is not an exact record')
    return _exact_int(m.regs[reg], 0, _MASK64, 'register word')


def _xmm_value(m, reg):
    _exact_int(reg, 0, 15, 'vector register')
    if type(m.xmm) is not list or len(m.xmm) != 16:
        raise EvidenceError('vector register file is not an exact record')
    return _exact_int(m.xmm[reg], 0, (1 << 128) - 1, 'vector register word')


def _rig_snapshot(rig):
    if not isinstance(rig, Rig):
        raise EvidenceError('rig is not an exact record')
    _image_snapshot(rig.image)
    if type(rig.rel) is not dict:
        raise EvidenceError('relocation map is not an exact record')
    for slot, add in rig.rel.items():
        _exact_int(slot, 0, _MASK64, 'relocation slot')
        _exact_int(add, -(1 << 63), (1 << 63) - 1, 'relocation addend')
    if type(rig.slot_hooks) is not dict:
        raise EvidenceError('slot hooks are not an exact record')
    for target, hook in rig.slot_hooks.items():
        _exact_int(target, 0, _MASK64, 'hook target')
        _callable(hook, 'hook')
    _exact_int(rig.update, 0, _MASK64, 'update body')
    _exact_int(rig.final, 0, _MASK64, 'final body')
    if type(rig.real_extra) not in (set, frozenset):
        raise EvidenceError('real bodies are not an exact record')
    for target in rig.real_extra:
        _exact_int(target, 0, _MASK64, 'real body')
    _exact_int(rig.heap, 0, _MASK64, 'heap pointer')
    if type(rig.sizes) is not dict:
        raise EvidenceError('allocation sizes are not an exact record')
    for ptr, size in rig.sizes.items():
        _exact_int(ptr, 0, _MASK64, 'allocation pointer')
        _exact_int(size, 0, _MASK64, 'allocation size')
    if type(rig.bufs) is not dict:
        raise EvidenceError('sponge buffers are not an exact record')
    for handle, buf in rig.bufs.items():
        _exact_int(handle, 0, _MASK64, 'sponge handle')
        if type(buf) is not bytearray:
            raise EvidenceError('sponge buffer is not an exact record')
    _exact_int(rig.nh, 0, _MASK64, 'sponge handle count')
    if type(rig.updates) is not list:
        raise EvidenceError('sponge updates are not an exact record')
    for update in rig.updates:
        _exact_bytes(update, 'sponge update')
    _exact_bool(rig.fast, 'fast mode flag')
    _machine_snapshot(rig.m)
    return rig


def _fields_snapshot(fields):
    if type(fields) not in (list, tuple):
        raise EvidenceError('fields are not an exact record')
    for field in fields:
        if type(field) is not tuple or len(field) != 2:
            raise EvidenceError('field is not an exact record')
        _exact_str(field[0], 'field name')
        _exact_str(field[1], 'field type')
    return fields


def _reads_snapshot(reads):
    if type(reads) not in (list, tuple):
        raise EvidenceError('reads are not an exact record')
    for read in reads:
        if type(read) is not tuple or len(read) != 2:
            raise EvidenceError('read is not an exact record')
        _exact_int(read[0], 0, _MASK64, 'read offset')
        _exact_int(read[1], 0, _MASK64, 'read width')
    return reads


def _layout_snapshot(layout):
    if type(layout) not in (list, tuple):
        raise EvidenceError('layout is not an exact record')
    for entry in layout:
        if type(entry) is not tuple or len(entry) != 5:
            raise EvidenceError('layout entry is not an exact record')
        fname, ftype, offset, reads, kind = entry
        _exact_str(fname, 'field name')
        _exact_str(ftype, 'field type')
        _exact_int(offset, 0, 0x200, 'layout offset')
        _reads_snapshot(reads)
        if kind not in ('chain', 'enum', 'string', 'plain'):
            raise EvidenceError('layout kind is not an exact record')
        width = 1 if kind in ('chain', 'enum') else 24 if kind == 'string' else WIDTH.get(ftype)
        if width is not None and offset + width > 0x200:
            raise EvidenceError('layout offset is not an exact record')
    return layout


def _enums_snapshot(enums):
    if type(enums) is not dict:
        raise EvidenceError('selector labels are not an exact record')
    for fname, labels in enums.items():
        _exact_str(fname, 'field name')
        if type(labels) not in (list, tuple) or not labels:
            raise EvidenceError('selector labels are not an exact record')
        for label in labels:
            _exact_bytes(label, 'selector label')
    return enums


def _spec_snapshot(spec, required=()):
    if type(spec) is not dict:
        raise EvidenceError('action spec is not an exact record')
    for key in required:
        if key not in spec:
            raise EvidenceError('action spec misses %s' % key)
    if 'name' in spec:
        _exact_str(spec['name'], 'action name')
    if 'status' in spec:
        _exact_str(spec['status'], 'action status')
    if 'encode' in spec:
        _exact_bytes(spec['encode'], 'encode type')
    if 'fields' in spec:
        _fields_snapshot(spec['fields'])
    if 'layout' in spec:
        _layout_snapshot(spec['layout'])
    if 'cid_off' in spec:
        _exact_int(spec['cid_off'], 0, 0x200 - 32, 'chain id offset')
    if 'enums' in spec:
        _enums_snapshot(spec['enums'])
    for key in ('wrapper', 'hash', 'builder', 'slot', 'builder_slot'):
        if key in spec:
            _exact_int(spec[key], 0, _MASK64, 'action address')
    if 'steps' in spec:
        _exact_int(spec['steps'], 0, _MASK64, 'step count')
    if 'sample_updates' in spec:
        if type(spec['sample_updates']) not in (list, tuple):
            raise EvidenceError('sample updates are not an exact record')
        for update in spec['sample_updates']:
            _exact_bytes(update, 'sample update')
    return spec


def _strings_snapshot(strings):
    if type(strings) not in (list, tuple):
        raise EvidenceError('strings are not an exact record')
    for entry in strings:
        if type(entry) is not tuple or len(entry) != 2:
            raise EvidenceError('string placement is not an exact record')
        _exact_int(entry[0], 0, _MASK64, 'string address')
        _exact_bytes(entry[1], 'string bytes')
    return strings


def _labels_snapshot(labels):
    if type(labels) not in (list, tuple):
        raise EvidenceError('labels are not an exact record')
    for label in labels:
        _exact_bytes(label, 'label')
    return labels


def _case_snapshot(case):
    if type(case) is not tuple or len(case) != 5:
        raise EvidenceError('case is not an exact record')
    record, strings, values, chain_id, chain_idx = case
    _exact_bytes(record, 'action record')
    if len(record) > 0x200:
        raise EvidenceError('action record is not an exact record')
    _strings_snapshot(strings)
    if type(values) not in (list, tuple):
        raise EvidenceError('case values are not an exact record')
    _exact_int(chain_id, 0, (1 << 256) - 1, 'chain id')
    _exact_int(chain_idx, 0, _MASK64, 'chain selector')
    return case


_MUTANT_NAMES = frozenset(('domain-name', 'domain-version', 'chain-id-plus-one', 'domain-type', 'prefix-0x1900',
                           'prefix-swapped', 'drop-last-field', 'swap-first-two', 'string-not-hashed',
                           'uint-little-endian', 'type-string-no-prefix', 'struct-hash-only',
                           'domain-first-struct-twice'))


def _mutant_snapshot(mutant):
    if mutant is not None and mutant not in _MUTANT_NAMES:
        raise EvidenceError('mutant is not an exact record')
    return mutant


def _row_snapshot(row):
    if type(row) is not dict:
        raise EvidenceError('action row is not an exact record')
    for key in ('wrapper', 'hash', 'builder', 'slot'):
        if key not in row:
            raise EvidenceError('action row misses %s' % key)
        _exact_int(row[key], 0, _MASK64, 'action address')
    if 'builder_slot' in row:
        _exact_int(row['builder_slot'], 0, _MASK64, 'action address')
    return row


def _stats_snapshot(stats):
    if type(stats) is not dict:
        raise EvidenceError('statistics are not an exact record')
    for key in ('cases', 'matched', 'real_sponge', 'real_sponge_ok'):
        if key not in stats:
            raise EvidenceError('statistics miss %s' % key)
        _exact_int(stats[key], 0, _MASK64, 'statistic count')
    return stats


class Image:
    """Section, relocation and FDE views of one ELF byte string, through the shared parsers."""

    def __init__(self, blob):
        _exact_blob(blob)
        self.blob = blob
        self.relative_map = None
        parsed = sections(blob)
        if type(parsed) is not list:
            raise EvidenceError('section table is not an exact record')
        for s in parsed:
            _section_snapshot(s)
        self.sections = parsed
        # SHT_NOBITS sections have no file bytes, so they never resolve an address.
        self.mapped = sorted((s for s in self.sections if s["type"] != 8 and s["address"] and s["size"]),
                             key=lambda s: s["address"])
        self.named = {s["name"]: s for s in self.sections}
        _, fdes = eh_frame_records(blob, self.sections)
        if type(fdes) not in (list, tuple):
            raise EvidenceError('function records are not an exact record')
        for row in fdes:
            if type(row) is not dict or 'start' not in row or 'end' not in row:
                raise EvidenceError('function record is not an exact record')
            _exact_int(row['start'], 0, _MASK64, 'function start')
            _exact_int(row['end'], 0, _MASK64, 'function end')
            if row['end'] < row['start']:
                raise EvidenceError('function extent is not an exact record')
        ends = {}
        for row in fdes:
            ends[row["start"]] = max(ends.get(row["start"], 0), row["end"])
        self.fde_ends = ends
        self.starts = sorted(ends)

    def offset(self, va):
        _exact_int(va, 0, _MASK64, 'address')
        if type(self.mapped) is not list:
            raise EvidenceError('mapped sections are not an exact record')
        for section in self.mapped:
            _section_snapshot(section)
            if section["address"] <= va < section["address"] + section["size"]:
                return va - section["address"] + section["offset"]
        raise EvidenceError("address outside file-backed sections: %#x" % va)

    def fde(self, va):
        _exact_int(va, 0, _MASK64, 'address')
        if type(self.fde_ends) is not dict or self.starts != sorted(self.fde_ends):
            raise EvidenceError('function extents are not an exact record')
        index = bisect.bisect_right(self.starts, va) - 1
        if index < 0 or va >= self.fde_ends[self.starts[index]]:
            raise EvidenceError("address outside every FDE: %#x" % va)
        return self.starts[index], self.fde_ends[self.starts[index]]

    def exact_fde(self, va):
        start, end = self.fde(va)
        if start != va:
            raise EvidenceError("not an FDE start: %#x" % va)
        return start, end

    def text_bytes(self):
        _image_snapshot(self)
        if ".text" not in self.named:
            raise EvidenceError('text section is not an exact record')
        text = self.named[".text"]
        if text["offset"] + text["size"] > len(self.blob):
            raise EvidenceError('text section is not an exact record')
        return text["address"], bytes(self.blob[text["offset"]:text["offset"] + text["size"]])

    def relocations(self):
        """Yield (slot, type, addend, symbol index) for .rela.dyn."""
        _image_snapshot(self)
        if ".rela.dyn" not in self.named:
            raise EvidenceError('relocation section is not an exact record')
        rela = self.named[".rela.dyn"]
        if rela["offset"] + rela["size"] > len(self.blob) or rela["size"] % 24:
            raise EvidenceError('relocation section is not an exact record')
        for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.blob, at)
            yield slot, info & 0xFFFFFFFF, addend, info >> 32

    def relative(self):
        if self.relative_map is None:
            self.relative_map = {slot: addend for slot, kind, addend, _ in self.relocations() if kind == 8}
        if type(self.relative_map) is not dict:
            raise EvidenceError('relocation map is not an exact record')
        for slot, add in self.relative_map.items():
            _exact_int(slot, 0, _MASK64, 'relocation slot')
            _exact_int(add, -(1 << 63), (1 << 63) - 1, 'relocation addend')
        return self.relative_map

    def location(self, slot, relative):
        """Decode one Location record; the path is kept only below the crate or std root."""
        _exact_int(slot, 0, _MASK64, 'location slot')
        if type(relative) is not dict:
            raise EvidenceError('relocation map is not an exact record')
        for key, add in relative.items():
            _exact_int(key, 0, _MASK64, 'relocation slot')
            _exact_int(add, -(1 << 63), (1 << 63) - 1, 'relocation addend')
        if slot not in relative:
            raise EvidenceError('location slot is not an exact record')
        at = self.offset(slot) + 8
        if at + 16 > len(self.blob):
            raise EvidenceError('location record is not an exact record')
        size, line, column = struct.unpack_from("<QII", self.blob, at)
        start = self.offset(relative[slot])
        if start + size > len(self.blob):
            raise EvidenceError('location path is not an exact record')
        try:
            path = bytes(self.blob[start:start + size]).decode()
        except UnicodeDecodeError:
            raise EvidenceError('location path is not an exact record')
        for marker in ("/l1/", "/library/"):
            if marker in path:
                path = path[path.rindex(marker) + 1:]
                break
        return path, line, column


OVERLAY_LOW = 0x64EFC80
MARK_BASE = 0x7700000000


def load_image(path=BINARY, expected=SHA256):
    if type(path) is not str and not isinstance(path, pathlib.PurePath):
        raise EvidenceError('binary path is not an exact record')
    _exact_str(expected, 'binary digest')
    blob = pathlib.Path(path).read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != expected:
        raise EvidenceError("binary SHA-256 mismatch: %s" % digest)
    return Image(blob)


QUIET_BIT = 1 << 51
INDEFINITE = 0xFFF8000000000000


def fdiv(left, right):
    """Double division with the IEEE rules x86 follows: a zero divisor gives a signed infinity or NaN, never an exception."""
    if type(left) is not float or type(right) is not float:
        raise EvidenceError('double operands are not exact records')
    if right == 0:
        if left == 0 or left != left:
            return math.nan
        return math.copysign(math.inf, math.copysign(1.0, left) * math.copysign(1.0, right))
    return left / right


def sse_arith(op, left_bits, right_bits):
    """Scalar double add/sub/mul/div on raw bits: the first NaN operand wins and is quieted, a fresh NaN is the indefinite value."""
    if op not in ('add', 'sub', 'mul', 'div'):
        raise EvidenceError('double operation is not an exact record')
    for bits in (left_bits, right_bits):
        if type(bits) is not int:
            raise EvidenceError('double bits are not an exact record')
        if (bits >> 52) & 0x7FF == 0x7FF and bits & ((1 << 52) - 1):
            return bits | QUIET_BIT
    left, right = to_float(left_bits), to_float(right_bits)
    if op == "add":
        result = left + right
    elif op == "sub":
        result = left - right
    elif op == "mul":
        result = left * right
    else:
        result = fdiv(left, right)
    return INDEFINITE if result != result else to_bits(result)


def to_float(bits):
    if type(bits) is not int:
        raise EvidenceError('double bits are not an exact record')
    return struct.unpack("<d", struct.pack("<Q", bits & MASK[8]))[0]


def to_bits(value):
    if type(value) is not float:
        raise EvidenceError('double value is not an exact record')
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Insn:
    __slots__ = ("va", "size", "op", "a", "b", "width", "cc", "target", "next", "imm_at", "imm_size", "rip_at", "data")

    def __init__(self, va, size, op, a=None, b=None, width=8, cc=None, target=None, imm=None, rip_at=None):
        if imm is not None and (type(imm) is not tuple or len(imm) != 2):
            raise EvidenceError('instruction immediate is not an exact record')
        self.va, self.size, self.op, self.a, self.b = va, size, op, a, b
        self.width, self.cc, self.target = width, cc, target
        self.next = va + size if type(va) is int and type(size) is int else None
        self.imm_at, self.imm_size = imm if imm else (None, None)
        self.rip_at = rip_at
        _insn_snapshot(self)


GROUP1 = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")
SHIFTS = {0: "rol", 1: "ror", 4: "shl", 5: "shr", 7: "sar"}


def decode(read, va):
    """Decode one instruction at va; read(va, n) returns n code bytes."""
    _callable(read, 'code reader')
    _exact_int(va, 0, _MASK64, 'instruction address')
    window = read(va, 16)
    if type(window) not in (bytes, bytearray) or not window:
        raise EvidenceError('instruction window is not an exact record')
    _avail = len(window)
    window = bytes(window) + bytes(max(0, 16 - _avail))
    pos, rex, opsize, rep, repne = 0, 0, False, False, False
    while True:
        byte = window[pos]
        if byte == 0x66:
            opsize = True
        elif byte == 0xF3:
            rep = True
        elif byte == 0xF2:
            repne = True
        elif byte == 0xF0:
            pass
        elif byte != 0x2E:
            break
        pos += 1
    if 0x40 <= window[pos] <= 0x4F:
        rex = window[pos]
        pos += 1
    wide = bool(rex & 8)
    width = 8 if wide else (2 if opsize else 4)
    byte = window[pos]
    pos += 1
    imm = None
    rip_at = None

    def modrm(vector=False):
        nonlocal pos, rip_at
        mod_rm = window[pos]
        pos += 1
        mod, reg, rm = mod_rm >> 6, ((mod_rm >> 3) & 7) | ((rex & 4) << 1), mod_rm & 7
        if mod == 3:
            return reg, ("x" if vector else "r", rm | ((rex & 1) << 3))
        base, index, scale, rip = None, None, 1, False
        if rm == 4:
            sib = window[pos]
            pos += 1
            scale = 1 << (sib >> 6)
            index = ((sib >> 3) & 7) | ((rex & 2) << 2)
            if index == 4:
                index = None
            base = (sib & 7) | ((rex & 1) << 3)
            if sib & 7 == 5 and mod == 0:
                base = None
                disp = struct.unpack_from("<i", window, pos)[0]
                pos += 4
                return reg, ("m", base, index, scale, disp, False)
        elif rm == 5 and mod == 0:
            rip = True
        else:
            base = rm | ((rex & 1) << 3)
        disp = 0
        if mod == 1:
            disp = struct.unpack_from("<b", window, pos)[0]
            pos += 1
        elif mod == 2 or rip:
            if rip:
                rip_at = pos
            disp = struct.unpack_from("<i", window, pos)[0]
            pos += 4
        return reg, ("m", base, index, scale, disp, rip)

    def immediate(size):
        nonlocal pos, imm
        value = struct.unpack_from({1: "<b", 2: "<h", 4: "<i", 8: "<q"}[size], window, pos)[0]
        imm = (pos, size)
        pos += size
        return value

    def finish(op, a=None, b=None, w=None, cc=None, target=None):
        size = pos
        if size > _avail:
            raise EvidenceError('instruction window is short at %#x' % va)
        if (width if w is None else w) == 1 and not rex:
            if op != "mov" and any(operand and operand[0] == "r" and 4 <= operand[1] <= 7 for operand in (a, b)):
                raise EvidenceError("high byte register at %#x" % va)
            if a and a[0] == "r" and 4 <= a[1] <= 7:
                a = ("h", a[1] - 4)
            if b and b[0] == "r" and 4 <= b[1] <= 7:
                b = ("h", b[1] - 4)

        def fix(operand):
            if operand and operand[0] == "m" and operand[5]:
                return ("m", None, None, 1, va + size + operand[4], False)
            return operand
        return Insn(va, size, op, fix(a), fix(b), width if w is None else w, cc, target, imm, rip_at)

    if 0x50 <= byte <= 0x57:
        return finish("push", ("r", (byte & 7) | ((rex & 1) << 3)), w=8)
    if 0x58 <= byte <= 0x5F:
        return finish("pop", ("r", (byte & 7) | ((rex & 1) << 3)), w=8)
    if byte < 0x40 and byte & 7 < 4:
        name = GROUP1[byte >> 3]
        w = 1 if not byte & 1 else width
        reg, rm = modrm()
        if byte & 2:
            return finish(name, ("r", reg), rm, w)
        return finish(name, rm, ("r", reg), w)
    if byte < 0x40 and byte & 7 in (4, 5):
        w = 1 if byte & 7 == 4 else width
        value = immediate(1 if w == 1 else 2 if w == 2 else 4)
        return finish(GROUP1[byte >> 3], ("r", RAX), ("i", value), w)
    if byte == 0x63 and wide:
        reg, rm = modrm()
        return finish("movsxd", ("r", reg), rm, 8)
    if 0x70 <= byte <= 0x7F:
        rel = immediate(1)
        return finish("jcc", cc=byte & 15, target=va + pos + rel)
    if byte in (0x80, 0x81, 0x83):
        reg, rm = modrm()
        w = 1 if byte == 0x80 else width
        value = immediate(4 if byte == 0x81 and w != 2 else 2 if byte == 0x81 else 1)
        return finish(GROUP1[reg & 7], rm, ("i", value), w)
    if byte in (0x84, 0x85):
        reg, rm = modrm()
        return finish("test", rm, ("r", reg), 1 if byte == 0x84 else width)
    if byte in (0x88, 0x89, 0x8A, 0x8B):
        reg, rm = modrm()
        w = 1 if not byte & 1 else width
        if byte & 2:
            return finish("mov", ("r", reg), rm, w)
        return finish("mov", rm, ("r", reg), w)
    if byte == 0x8D:
        reg, rm = modrm()
        return finish("lea", ("r", reg), rm, width)
    if byte == 0x90:
        return finish("nop")
    if byte == 0x6A:
        value = immediate(1)
        return finish("pushi", ("i", value), w=8)
    if byte == 0x98:
        return finish("cdqe" if wide else "cwde")
    if byte == 0xA9:
        value = immediate(4)
        return finish("test", ("r", RAX), ("i", value), width)
    if byte == 0xA8:
        value = immediate(1)
        return finish("test", ("r", RAX), ("i", value), 1)
    if 0xB0 <= byte <= 0xB7:
        reg = (byte & 7) | ((rex & 1) << 3)
        value = immediate(1)
        return finish("mov", ("r", reg), ("i", value & 0xFF), 1)
    if 0xB8 <= byte <= 0xBF:
        reg = (byte & 7) | ((rex & 1) << 3)
        value = immediate(8 if wide else 2 if opsize else 4)
        return finish("mov", ("r", reg), ("i", value & MASK[width]), width)
    if byte == 0x69:
        reg, rm = modrm()
        value = immediate(4)
        return finish("imul3", ("r", reg), rm, width, target=value)
    if byte == 0x6B:
        reg, rm = modrm()
        value = immediate(1)
        return finish("imul3", ("r", reg), rm, width, target=value)
    if byte == 0xD3:
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        return finish(SHIFTS[reg & 7], rm, ("r", RCX), width)
    if byte in (0xD1, 0xD0):
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        return finish(SHIFTS[reg & 7], rm, ("i", 1), 1 if byte == 0xD0 else width)
    if byte in (0xC1, 0xC0):
        reg, rm = modrm()
        if reg & 7 not in SHIFTS:
            raise EvidenceError("unsupported shift at %#x" % va)
        value = immediate(1) & 0xFF
        return finish(SHIFTS[reg & 7], rm, ("i", value), 1 if byte == 0xC0 else width)
    if byte == 0xC3:
        return finish("ret")
    if byte == 0xCC:
        return finish("int3")
    if byte in (0xC6, 0xC7):
        reg, rm = modrm()
        w = 1 if byte == 0xC6 else width
        value = immediate(1 if w == 1 else 2 if w == 2 else 4)
        return finish("mov", rm, ("i", value & MASK[w]), w)
    if byte == 0xE8:
        rel = immediate(4)
        return finish("call", target=va + pos + rel)
    if byte == 0xE9:
        rel = immediate(4)
        return finish("jmp", target=va + pos + rel)
    if byte == 0xEB:
        rel = immediate(1)
        return finish("jmp", target=va + pos + rel)
    if byte in (0xF6, 0xF7):
        reg, rm = modrm()
        w = 1 if byte == 0xF6 else width
        kind = reg & 7
        if kind == 0:
            value = immediate(1 if w == 1 else 4)
            return finish("test", rm, ("i", value), w)
        if kind in (2, 3, 4, 5, 6):
            return finish({2: "not", 3: "neg", 4: "mul", 5: "imul1", 6: "div"}[kind], rm, w=w)
        raise EvidenceError("unsupported group 3 opcode at %#x" % va)
    if byte in (0xFE, 0xFF):
        reg, rm = modrm()
        kind = reg & 7
        w = 1 if byte == 0xFE else width
        if kind in (0, 1):
            return finish("inc" if kind == 0 else "dec", rm, w=w)
        if byte == 0xFF and kind == 2:
            return finish("calli", rm, w=8)
        if byte == 0xFF and kind == 4:
            return finish("jmpi", rm, w=8)
        if byte == 0xFF and kind == 6:
            return finish("pushm", rm, w=8)
        raise EvidenceError("unsupported group 5 opcode at %#x" % va)
    if byte == 0x87:
        reg, rm = modrm()
        return finish("xchg", rm, ("r", reg), width)
    if byte == 0x0F:
        two = window[pos]
        pos += 1
        if two == 0x0B:
            return finish("ud2")
        if 0xC8 <= two <= 0xCF:
            return finish("bswap", ("r", (two & 7) | ((rex & 1) << 3)), w=width)
        if two == 0xC6 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("shufpd", ("x", reg), rm, 16, target=value)
        if two == 0xC2 and opsize:
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("cmppd", ("x", reg), rm, 16, target=value)
        if two == 0x50 and opsize:
            reg, rm = modrm(True)
            return finish("movmskpd", ("r", reg), rm, 4)
        if two == 0x72 and opsize:
            reg, rm = modrm(True)
            if reg & 7 not in (4, 6):
                raise EvidenceError("unsupported vector shift at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrad" if reg & 7 == 4 else "pslld", rm, ("i", value), 16)
        if two == 0x73 and opsize:
            reg, rm = modrm(True)
            if reg & 7 != 2:
                raise EvidenceError("unsupported vector shift at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("psrlq", rm, ("i", value), 16)
        if two == 0xAB:
            reg, rm = modrm()
            return finish("btsr", rm, ("r", reg), width)
        if two == 0xA3:
            reg, rm = modrm()
            return finish("btr", rm, ("r", reg), width)
        if two in (0xBE, 0xBF):
            reg, rm = modrm()
            return finish("movsx", ("r", reg), rm, width, cc=1 if two == 0xBE else 2)
        if two == 0xBA:
            reg, rm = modrm()
            if reg & 7 != 4:
                raise EvidenceError("unsupported bit test at %#x" % va)
            value = immediate(1) & 0xFF
            return finish("bt", rm, ("i", value), width)
        if two == 0x1F:
            modrm()
            return finish("nop")
        if two == 0x1E and rep and window[pos] == 0xFA:
            pos += 1
            return finish("nop")                                      # endbr64
        if two == 0x13:
            reg, rm = modrm(True)
            return finish("movq", rm, ("x", reg), 8)
        if two in (0x10, 0x11) and repne:
            reg, rm = modrm(True)
            if two == 0x10:
                return finish("movsd", ("x", reg), rm, 8)
            return finish("movsd", rm, ("x", reg), 8)
        if two in (0x10, 0x11) and rep:
            reg, rm = modrm(True)
            if rm[0] == "x":
                raise EvidenceError("movss between registers at %#x" % va)
            if two == 0x10:
                return finish("movss", ("x", reg), rm, 4)
            return finish("movss", rm, ("x", reg), 4)
        if two in (0x10, 0x11, 0x28, 0x29, 0x6F, 0x7F):
            reg, rm = modrm(True)
            if two in (0x10, 0x28, 0x6F):
                return finish("movx", ("x", reg), rm, 16)
            return finish("movx", rm, ("x", reg), 16)
        vector = {(0x57, False): "xorps", (0x57, True): "xorps", (0xEF, True): "xorps", (0x15, True): "unpckhpd", (0x5C, True): "subpd",
                  (0x54, True): "andpd", (0xDF, True): "pandn", (0x56, True): "orpd", (0x62, True): "punpckldq", (0x60, True): "punpcklbw",
                  (0x74, True): "pcmpeqb", (0x76, True): "pcmpeqd", (0x14, False): "punpckldq", (0x6C, True): "punpcklqdq",
                  (0xDB, True): "andpd", (0xEB, True): "orpd", (0x58, True): "addpd", (0x5E, True): "divpd",
                  (0x14, True): "punpcklqdq", (0x59, True): "mulpd", (0x5F, True): "maxpd", (0x55, True): "andnpd"}
        if (two, opsize) in vector:
            reg, rm = modrm(True)
            return finish(vector[(two, opsize)], ("x", reg), rm, 16)
        if two in (0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F) and repne:
            reg, rm = modrm(True)
            return finish({0x58: "addsd", 0x59: "mulsd", 0x5C: "subsd", 0x5D: "minsd", 0x5E: "divsd", 0x5F: "maxsd"}[two], ("x", reg), rm, 8)
        if two == 0xC2 and repne:
            reg, rm = modrm(True)
            if immediate(1) != 0:
                raise EvidenceError("unsupported compare predicate at %#x" % va)
            return finish("cmpeqsd", ("x", reg), rm, 8)
        if two == 0x2C and repne:
            reg, rm = modrm(True)
            return finish("cvttsd2si", ("r", reg), rm, 8)
        if two == 0x2A and repne:
            reg, rm = modrm()
            return finish("cvtsi2sd", ("x", reg), rm, 8)
        if two == 0x2E and opsize:
            reg, rm = modrm(True)
            return finish("ucomisd", ("x", reg), rm, 8)
        if two == 0x6E and opsize and not wide:
            reg, rm = modrm()
            return finish("movd", ("x", reg), rm, 4)
        if two == 0x70 and (opsize or repne):
            reg, rm = modrm(True)
            value = immediate(1) & 0xFF
            return finish("pshufd" if opsize else "pshuflw", ("x", reg), rm, 16, target=value)
        if two == 0xD7 and opsize:
            reg, rm = modrm(True)
            return finish("pmovmskb", ("r", reg), rm, 4)
        if two == 0xBC and rep:
            reg, rm = modrm()
            return finish("tzcnt", ("r", reg), rm, width)
        if two == 0xD6 and opsize:
            reg, rm = modrm(True)
            return finish("movq", rm, ("x", reg), 8)
        if two == 0x16 and not opsize:
            reg, rm = modrm(True)
            return finish("movhps", ("x", reg), rm, 8)
        if two == 0x12 and not opsize and not rep and not repne:
            reg, rm = modrm(True)
            return finish("movlps", ("x", reg), rm, 8)
        if two == 0x7E and opsize and not wide:
            reg, rm = modrm()
            return finish("movdout", rm, ("x", reg), 4)
        if two == 0x7E and rep:
            reg, rm = modrm(True)
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x6E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", ("x", reg), rm, 8)
        if two == 0x7E and opsize and wide:
            reg, rm = modrm()
            return finish("movq", rm, ("x", reg), 8)
        if 0x40 <= two <= 0x4F:
            reg, rm = modrm()
            return finish("cmov", ("r", reg), rm, width, cc=two & 15)
        if 0x80 <= two <= 0x8F:
            rel = immediate(4)
            return finish("jcc", cc=two & 15, target=va + pos + rel)
        if 0x90 <= two <= 0x9F:
            _, rm = modrm()
            return finish("set", rm, w=1, cc=two & 15)
        if two == 0xAF:
            reg, rm = modrm()
            return finish("imul2", ("r", reg), rm, width)
        if two == 0xBD:
            reg, rm = modrm()
            return finish("bsr", ("r", reg), rm, width)
        if two == 0xA4:
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shld", rm, ("r", reg), width, target=value)
        if two == 0xAC:
            reg, rm = modrm()
            value = immediate(1) & 0xFF
            return finish("shrd", rm, ("r", reg), width, target=value)
        if two == 0xB1:
            reg, rm = modrm()
            return finish("cmpxchg", rm, ("r", reg), width)
        if two == 0xAD:
            reg, rm = modrm()
            return finish("shrd", rm, ("r", reg), width)
        if two in (0xB6, 0xB7):
            reg, rm = modrm()
            return finish("movzx", ("r", reg), rm, width, cc=1 if two == 0xB6 else 2)
    raise EvidenceError("undecodable opcode %#x at %#x" % (byte, va))


def decode_range(image, start, end):
    """Decode [start, end) linearly; the last instruction must end exactly at end."""
    _image_snapshot(image)
    _exact_int(start, 0, _MASK64, 'decode start')
    _exact_int(end, 0, _MASK64, 'decode end')
    if end < start:
        raise EvidenceError('decode extent is not an exact record')
    base = image.offset(start)
    code = image.blob[base:base + (end - start) + 16]

    def read(va, count):
        return code[va - start:va - start + count]

    rows = []
    va = start
    while va < end:
        row = decode(read, va)
        row.data = bytes(read(va, row.size))
        rows.append(row)
        va = row.next
    if va != end:
        raise EvidenceError("decoder overran FDE end at %#x" % end)
    return rows


class Memory:
    def __init__(self, image):
        _image_snapshot(image)
        self.image = image
        self.stack = bytearray(STACK_SIZE)
        self.heap = bytearray(HEAP_SIZE)
        self.stack_base = STACK_TOP - STACK_SIZE
        self.fresh = (bytes([STACK_MARK]) * STACK_SIZE, bytes([STACK_MARK]) * HEAP_SIZE)
        self.statics = {}
        self.overlay = None

    def reset(self, used=HEAP_SIZE):
        """Refill the stack and the first `used` heap bytes; the rest must still be untouched."""
        _exact_int(used, 0, HEAP_SIZE, 'heap reset length')
        _memory_snapshot(self)
        self.stack[:] = self.fresh[0]
        self.heap[:used] = memoryview(self.fresh[1])[:used]

    def locate(self, addr, count):
        _exact_int(addr, 0, _MASK64, 'memory address')
        _exact_int(count, 0, _MASK64, 'memory length')
        if type(self.stack) is not bytearray or len(self.stack) != STACK_SIZE:
            raise EvidenceError('stack is not an exact record')
        if type(self.heap) is not bytearray or len(self.heap) != HEAP_SIZE:
            raise EvidenceError('heap is not an exact record')
        if self.overlay is not None and (type(self.overlay) is not bytearray or len(self.overlay) < 0x60):
            raise EvidenceError('overlay is not an exact record')
        if self.stack_base <= addr and addr + count <= STACK_TOP:
            return self.stack, addr - self.stack_base
        if HEAP_BASE <= addr and addr + count <= HEAP_BASE + HEAP_SIZE:
            return self.heap, addr - HEAP_BASE
        if self.overlay is not None and OVERLAY_LOW <= addr and addr + count <= OVERLAY_LOW + 0x60:
            return self.overlay, addr - OVERLAY_LOW
        return None, 0

    def read(self, addr, count):
        _width(count, 'read width', (1, 2, 4, 8, 16))
        return int.from_bytes(self.bytes_at(addr, count), "little")

    def write(self, addr, count, value):
        _width(count, 'write width', (1, 2, 4, 8, 16))
        _exact_int(value, 0, (1 << (8 * count)) - 1, 'stored word')
        buffer, at = self.locate(addr, count)
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + count] = value.to_bytes(count, "little")

    def put_bytes(self, addr, data):
        _exact_bytes(data, 'stored bytes')
        buffer, at = self.locate(addr, len(data))
        if buffer is None:
            raise Halt("write outside stack and heap: %#x" % addr)
        buffer[at:at + len(data)] = data

    def bytes_at(self, addr, count):
        buffer, at = self.locate(addr, count)
        if buffer is not None:
            return bytes(buffer[at:at + count])
        if type(self.statics) is not dict:
            raise EvidenceError('statics are not an exact record')
        if addr in self.statics:
            value = _exact_int(self.statics[addr], -(1 << 63), _MASK64, 'static word')
            return (value & ((1 << (8 * count)) - 1)).to_bytes(count, "little") if count else b""
        try:
            offset = self.image.offset(addr)
        except EvidenceError:
            raise Halt("read outside every mapping: %#x" % addr)
        if offset + count > len(self.image.blob):
            raise Halt("read outside every mapping: %#x" % addr)
        return bytes(self.image.blob[offset:offset + count])

    def copy(self, dst, src, count):
        _exact_int(dst, 0, _MASK64, 'copy destination')
        _exact_int(src, 0, _MASK64, 'copy source')
        _exact_int(count, 0, _MASK64, 'copy length')
        self.put_bytes(dst, self.bytes_at(src, count))

class Machine:
    def __init__(self, image, patches=None):
        _image_snapshot(image)
        if patches is not None:
            if type(patches) is not dict:
                raise EvidenceError('code patches are not an exact record')
            for addr, byte in patches.items():
                _exact_int(addr, 0, _MASK64, 'patch address')
                _exact_int(byte, 0, 255, 'patch byte')
        self.image = image
        self.patches = patches or {}
        self.memory = Memory(image)
        self.cache = {}
        self.calls = {}
        self.real = frozenset()
        self.slots = {}
        self.regs = [0] * 16
        self.xmm = [POISON | POISON << 64] * 16
        self.cf = self.zf = self.sf = self.of = self.pf = False
        self.seen = set()
        self.steps = 0
        self.keep_rdx = False
        self.step_limit = STEP_LIMIT
        self.xmm_result = None

    def read_code(self, va, count):
        _exact_int(va, 0, _MASK64, 'code address')
        _exact_int(count, 0, _MASK64, 'code length')
        if type(self.patches) is not dict:
            raise EvidenceError('code patches are not an exact record')
        offset = self.image.offset(va)
        data = bytearray(self.image.blob[offset:offset + count])
        for index in range(count):
            if va + index in self.patches:
                data[index] = _exact_int(self.patches[va + index], 0, 255, 'patch byte')
        return data

    def address(self, operand):
        _mem_operand(operand)
        _, base, index, scale, disp, _ = operand
        value = disp
        if base is not None:
            value += _reg_value(self, base)
        if index is not None:
            value += _reg_value(self, index) * scale
        return value & MASK[8]

    def get(self, operand, width):
        _width(width, 'operand width')
        _operand_snapshot(operand)
        kind = operand[0]
        if kind == "r":
            return _reg_value(self, operand[1]) & MASK[width]
        if kind == "h":
            return _reg_value(self, operand[1]) >> 8 & 0xFF
        if kind == "i":
            return operand[1] & MASK[width]
        if kind != "m":
            raise EvidenceError('operand is not an exact record')
        return self.memory.read(self.address(operand), width)

    def put(self, operand, width, value):
        _width(width, 'operand width')
        _operand_snapshot(operand)
        if operand[0] not in ("r", "h", "m"):
            raise EvidenceError('operand is not an exact record')
        if type(value) is not int:
            raise EvidenceError('stored word is not an exact record')
        value &= MASK[width]
        if operand[0] == "h":
            self.regs[operand[1]] = (_reg_value(self, operand[1]) & ~0xFF00) | value << 8
            return
        if operand[0] == "r":
            reg = operand[1]
            _reg_value(self, reg)
            if width >= 4:
                self.regs[reg] = value
            else:
                self.regs[reg] = (self.regs[reg] & ~MASK[width]) | value
        else:
            self.memory.write(self.address(operand), width, value)

    def condition(self, code):
        _exact_int(code, 0, 15, 'condition code')
        for flag in (self.of, self.cf, self.zf, self.sf, self.pf):
            _exact_bool(flag, 'machine flag')
        result = {
            0: self.of, 1: self.cf, 2: self.zf, 3: self.cf or self.zf, 4: self.sf,
            5: self.pf, 6: self.sf != self.of, 7: self.zf or self.sf != self.of,
        }[code >> 1]
        return bool(result) != bool(code & 1)

    def set_logic(self, result, width):
        _width(width, 'flag width')
        _exact_int(result, -(1 << 64), 1 << 128, 'flag result')
        self.cf = self.of = False
        self.zf = result & MASK[width] == 0
        self.sf = bool(result & SIGN[width])

    def add_sub(self, left, right, carry, width, subtract):
        _width(width, 'flag width')
        _exact_int(left, 0, MASK[width], 'arithmetic operand')
        _exact_int(right, 0, MASK[width], 'arithmetic operand')
        _exact_int(carry, 0, 1, 'arithmetic carry')
        _exact_bool(subtract, 'arithmetic direction')
        mask = MASK[width]
        if subtract:
            result = (left - right - carry) & mask
            self.cf = left < right + carry
            self.of = bool((left ^ right) & (left ^ result) & SIGN[width])
        else:
            total = left + right + carry
            result = total & mask
            self.cf = total > mask
            self.of = bool(~(left ^ right) & (left ^ result) & SIGN[width])
        self.zf = result == 0
        self.sf = bool(result & SIGN[width])
        return result

    def push(self, value):
        _exact_int(value, 0, MASK[8], 'pushed word')
        _reg_value(self, RSP)
        self.regs[RSP] -= 8
        self.memory.write(self.regs[RSP], 8, value)

    def pop(self):
        _reg_value(self, RSP)
        value = self.memory.read(self.regs[RSP], 8)
        self.regs[RSP] += 8
        return value

    def stub(self, hook):
        _callable(hook, 'hook')
        self.keep_rdx = False
        hook(self)
        _exact_bool(self.keep_rdx, 'keep-rdx flag')
        _reg_value(self, RAX)
        for reg in VOLATILE:
            self.regs[reg] = POISON
        if not self.keep_rdx:
            self.regs[RDX] = POISON
        self.xmm = [POISON | POISON << 64] * 16

    def run(self, entry, args, stack=()):
        _exact_int(entry, 0, _MASK64, 'run entry')
        if type(args) is not dict:
            raise EvidenceError('run arguments are not an exact record')
        for reg, value in args.items():
            _exact_int(reg, 0, 15, 'run argument register')
            _exact_int(value, 0, _MASK64, 'run argument')
        if type(stack) is not tuple:
            raise EvidenceError('run stack is not an exact record')
        for value in stack:
            _exact_int(value, 0, _MASK64, 'run stack word')
        _machine_snapshot(self)
        self.regs = [POISON] * 16
        for reg in CALLEE_SAVED:
            self.regs[reg] = 0x1111111111111100 + reg
        for reg, value in args.items():
            self.regs[reg] = value
        self.regs[RSP] = STACK_TOP - 0x100
        for value in reversed(stack):
            self.push(value)
        self.push(RETURN_SENTINEL)
        saved = {reg: self.regs[reg] for reg in CALLEE_SAVED}
        top = self.regs[RSP]
        pc = entry
        limit = self.step_limit
        cache = self.cache
        while pc != RETURN_SENTINEL:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            row = cache.get(pc)
            if row is None:
                row = decode(self.read_code, pc)
                cache[pc] = row
            else:
                _insn_snapshot(row)
                if row.va != pc:
                    raise EvidenceError('decode cache entry is not an exact record')
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(row)
            if type(pc) is not int:
                raise EvidenceError('program counter is not an exact record')
        if self.regs[RSP] != top + 8:
            raise Halt("unbalanced stack")
        for reg, value in saved.items():
            if self.regs[reg] != value:
                raise Halt("callee-saved register changed")
        return self.regs[RAX]

    def step(self, row):
        _insn_snapshot(row)
        _exact_int(self.steps, 0, _MASK64, 'step count')
        if type(self.seen) is not set:
            raise EvidenceError('seen set is not an exact record')
        op = row.op
        width = row.width
        if width == 16 and op not in ('movx', 'xorps', 'shufpd', 'cmppd', 'psrad', 'pslld', 'psrlq', 'unpckhpd',
                                       'subpd', 'andpd', 'pandn', 'orpd', 'punpckldq', 'punpcklbw', 'pcmpeqb',
                                       'pcmpeqd', 'punpcklqdq', 'addpd', 'divpd', 'mulpd', 'maxpd', 'andnpd',
                                       'pshufd', 'pshuflw'):
            raise EvidenceError('instruction width is not an exact record')
        if op == "mov":
            self.put(row.a, width, self.get(row.b, width))
        elif op == "jcc":
            if type(row.target) is not int:
                raise EvidenceError('instruction target is not an exact record')
            return row.target if self.condition(row.cc) else row.next
        elif op == "lea":
            self.put(row.a, width, self.address(row.b))
        elif op == "push":
            self.push(_reg_value(self, _rreg(row.a)))
        elif op == "pop":
            self.regs[_rreg(row.a)] = self.pop()
        elif op in ("add", "adc", "sub", "sbb", "cmp"):
            if op in ("adc", "sbb"):
                _exact_bool(self.cf, 'machine flag')
            carry = int(self.cf) if op in ("adc", "sbb") else 0
            result = self.add_sub(self.get(row.a, width), self.get(row.b, width), carry, width, op not in ("add", "adc"))
            if op != "cmp":
                self.put(row.a, width, result)
        elif op in ("and", "or", "xor", "test"):
            left, right = self.get(row.a, width), self.get(row.b, width)
            result = left & right if op in ("and", "test") else left | right if op == "or" else left ^ right
            self.set_logic(result, width)
            if op != "test":
                self.put(row.a, width, result)
        elif op == "cmpxchg":
            current = self.get(row.a, width)
            wanted = _reg_value(self, RAX) & MASK[width]
            self.add_sub(wanted, current, 0, width, True)
            if wanted == current:
                self.put(row.a, width, self.get(row.b, width))
            else:
                self.put(("r", RAX), width, current)
        elif op == "xchg":
            first, second = self.get(row.a, width), self.get(row.b, width)
            self.put(row.a, width, second)
            self.put(row.b, width, first)
        elif op == "call":
            if type(row.target) is not int:
                raise EvidenceError('instruction target is not an exact record')
            if type(self.real) not in (set, frozenset) or type(self.calls) is not dict:
                raise EvidenceError('machine tables are not an exact record')
            self.push(row.next)
            if row.target in self.real:
                return row.target
            hook = self.calls.get(row.target)
            if hook is not None:
                _callable(hook, 'hook')
            if not hook:
                raise Halt("unmodelled call to %#x at %#x" % (row.target, row.va))
            self.stub(hook)
            return self.pop()
        elif op == "jmp":
            if type(row.target) is not int:
                raise EvidenceError('instruction target is not an exact record')
            return row.target
        elif op == "jmpi":
            target = self.get(row.a, 8)
            if type(self.slots) is not dict:
                raise EvidenceError('machine tables are not an exact record')
            hook = self.slots.get(target)
            if hook is not None:
                _callable(hook, 'hook')
            if hook:
                self.stub(hook)
                return self.pop()
            return target
        elif op == "pushm":
            self.push(self.get(row.a, 8))
        elif op == "pushi":
            self.push(_imm_operand(row.a) & MASK[8])
        elif op == "btsr":
            bit = self.get(row.b, width) & (8 * width - 1)
            value = self.get(row.a, width)
            self.cf = bool(value >> bit & 1)
            self.put(row.a, width, value | 1 << bit)
        elif op == "btr":
            self.cf = bool(self.get(row.a, width) >> (self.get(row.b, width) & (8 * width - 1)) & 1)
        elif op == "movsx":
            _width(row.cc, 'sign-extension width', (1, 2))
            value = self.get(row.b, row.cc)
            self.put(row.a, width, value - (1 << (8 * row.cc)) if value & SIGN[row.cc] else value)
        elif op == "ror":
            bits = 8 * width
            count = self.get(row.b, 1) & (bits - 1)
            value = self.get(row.a, width)
            self.put(row.a, width, (value >> count | value << (bits - count)) & MASK[width])
        elif op == "rol":
            bits = 8 * width
            count = self.get(row.b, 1) & (bits - 1)
            value = self.get(row.a, width)
            self.put(row.a, width, (value << count | value >> (bits - count)) & MASK[width])
        elif op == "bt":
            self.cf = bool(self.get(row.a, width) >> (_iimm(row.b) & (8 * width - 1)) & 1)
        elif op == "calli":
            target = self.get(row.a, 8)
            if type(self.real) not in (set, frozenset) or type(self.slots) is not dict:
                raise EvidenceError('machine tables are not an exact record')
            if target in self.real:
                self.push(row.next)
                return target
            hook = self.slots.get(target)
            if hook is not None:
                _callable(hook, 'hook')
            if not hook:
                raise Halt("unmodelled indirect call at %#x target %#x" % (row.va, target))
            self.xmm_result = None
            self.stub(hook)
            if self.xmm_result is not None:
                self.xmm[0] = _exact_int(self.xmm_result, 0, (1 << 128) - 1, 'vector result')
        elif op == "ret":
            return self.pop()
        elif op == "movzx":
            _width(row.cc, 'zero-extension width', (1, 2))
            self.put(row.a, width, self.get(row.b, row.cc))
        elif op == "set":
            self.put(row.a, 1, int(self.condition(row.cc)))
        elif op == "cmov":
            value = self.get(row.b, width)
            self.put(row.a, width, value if self.condition(row.cc) else self.get(row.a, width))
        elif op in ("inc", "dec"):
            carry = _exact_bool(self.cf, 'machine flag')
            value = self.add_sub(self.get(row.a, width), 1, 0, width, op == "dec")
            self.cf = carry
            self.put(row.a, width, value)
        elif op == "neg":
            value = self.add_sub(0, self.get(row.a, width), 0, width, True)
            self.put(row.a, width, value)
        elif op == "not":
            self.put(row.a, width, ~self.get(row.a, width))
        elif op == "imul1":
            left, right = _reg_value(self, RAX), self.get(row.a, 8)
            left -= (left >> 63) << 64
            right -= (right >> 63) << 64
            product = left * right
            self.regs[RAX] = product & MASK[8]
            self.regs[RDX] = (product >> 64) & MASK[8]
            self.cf = self.of = not -(1 << 63) <= product < 1 << 63
        elif op == "mul":
            product = _reg_value(self, RAX) * self.get(row.a, 8)
            self.regs[RAX] = product & MASK[8]
            self.regs[RDX] = product >> 64
            self.cf = self.of = self.regs[RDX] != 0
        elif op == "imul3":
            bits = 8 * width
            left, right = self.get(row.b, width), _exact_int(row.target, -(1 << 31), (1 << 31) - 1, 'immediate operand') & MASK[width]
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
        elif op in ("shl", "shr", "sar"):
            if row.b[0] == "r":
                count = _reg_value(self, RCX)
            elif row.b[0] == "i":
                count = _iimm(row.b)
            else:
                raise EvidenceError('operand is not an exact record')
            count &= (63 if width == 8 else 31)
            value = self.get(row.a, width)
            if op == "shl":
                result = value << count
            elif op == "shr":
                result = value >> count
            else:
                result = (value - (1 << (8 * width)) if value & SIGN[width] else value) >> count
            if count:
                self.set_logic(result, width)
            self.put(row.a, width, result)
        elif op == "movx":
            if row.a[0] == "x":
                self.xmm[_xreg(row.a)] = self.vector(row.b)
            elif row.b[0] == "x":
                self.memory.write(self.address(row.a), 16, _xmm_value(self, _xreg(row.b)))
            else:
                raise Halt("unmodelled vector move")
        elif op == "xorps":
            reg = _xreg(row.a)
            self.xmm[reg] = _xmm_value(self, reg) ^ self.vector(row.b)
        elif op == "int3":
            raise Halt("int3 at %#x" % row.va)
        elif op == "cwde":
            self.regs[RAX] = ((_reg_value(self, RAX) & 0xFFFF) ^ 0x8000) - 0x8000 & MASK[4]
        elif op == "cdqe":
            self.regs[RAX] = (_reg_value(self, RAX) & MASK[4]) | (MASK[8] ^ MASK[4] if _reg_value(self, RAX) & SIGN[4] else 0)
        elif op == "imul2":
            bits = 8 * width
            left, right = self.get(row.a, width), self.get(row.b, width)
            left -= (left >> (bits - 1)) << bits
            right -= (right >> (bits - 1)) << bits
            product = left * right
            self.cf = self.of = not -SIGN[width] <= product < SIGN[width]
            self.put(row.a, width, product)
        elif op == "nop":
            pass
        elif op == "bswap":
            self.put(row.a, width, int.from_bytes(self.get(row.a, width).to_bytes(width, "little"), "big"))
        elif op == "bsr":
            source = self.get(row.b, width)
            if source == 0:
                raise Halt("bsr of zero at %#x" % row.va)
            self.put(row.a, width, source.bit_length() - 1)
        elif op in ("shld", "shrd"):
            bits = 8 * width
            count = (_exact_int(row.target, 0, 255, 'shift operand') if row.target is not None else _reg_value(self, RCX)) & (bits - 1)
            high, low = self.get(row.a, width), self.get(row.b, width)
            if op == "shld":
                value = (high << count | low >> (bits - count)) if count else high
            else:
                value = (high >> count | low << (bits - count)) if count else high
            self.put(row.a, width, value)
        elif op == "div":
            divisor = self.get(row.a, width)
            if divisor == 0:
                raise Halt("division by zero at %#x" % row.va)
            dividend = (_reg_value(self, RDX) & MASK[width]) << (8 * width) | (_reg_value(self, RAX) & MASK[width])
            quotient, remainder = divmod(dividend, divisor)
            if quotient > MASK[width]:
                raise Halt("division overflow at %#x" % row.va)
            self.regs[RAX], self.regs[RDX] = quotient, remainder
        elif op == "movsxd":
            value = self.get(row.b, 4)
            self.put(row.a, 8, value - (1 << 32) if value & SIGN[4] else value)
        else:
            self.step_vector(row, op)
        return row.next

    def low(self, operand):
        _operand_snapshot(operand)
        if operand[0] == "x":
            return _xmm_value(self, operand[1]) & MASK[8]
        if operand[0] != "m":
            raise EvidenceError('operand is not an exact record')
        return self.memory.read(self.address(operand), 8)

    def set_low(self, register, bits):
        _exact_int(bits, 0, MASK[8], 'vector word')
        self.xmm[register] = (_xmm_value(self, register) & ~MASK[8]) | bits

    def step_vector(self, row, op):
        if op == "movss":
            if row.a[0] == "x":
                self.xmm[_xreg(row.a)] = self.memory.read(self.address(row.b), 4)
            else:
                self.memory.write(self.address(row.a), 4, _xmm_value(self, _xreg(row.b)) & MASK[4])
            return
        if op == "movsd":
            if row.a[0] == "x":
                if row.b[0] == "x":
                    self.set_low(_xreg(row.a), self.low(row.b))
                else:
                    self.xmm[_xreg(row.a)] = self.low(row.b)
            else:
                self.memory.write(self.address(row.a), 8, _xmm_value(self, _xreg(row.b)) & MASK[8])
        elif op == "movq":
            if row.a[0] == "x":
                self.xmm[_xreg(row.a)] = self.get(row.b, 8)
            else:
                self.put(row.a, 8, _xmm_value(self, _xreg(row.b)) & MASK[8])
        elif op in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd"):
            if op in ("addsd", "divsd", "subsd", "mulsd"):
                self.set_low(_xreg(row.a), sse_arith(op[:3], self.low(row.a), self.low(row.b)))
                return
            _xreg(row.a)
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            if op == "minsd":
                result = left if left < right else right
            else:
                result = left if left > right else right
            self.set_low(_xreg(row.a), to_bits(result))
        elif op == "ucomisd":
            _xreg(row.a)
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            unordered = left != left or right != right
            self.of = self.sf = False
            self.pf = unordered
            self.zf = unordered or left == right
            self.cf = unordered or left < right
        elif op == "cvttsd2si":
            value = to_float(self.low(row.b))
            if value != value or not -9223372036854775808.0 <= value < 9223372036854775808.0:
                self.put(row.a, 8, 1 << 63)
            else:
                self.put(row.a, 8, int(value))
        elif op == "cvtsi2sd":
            value = self.get(row.b, 8)
            self.set_low(_xreg(row.a), to_bits(float(value - (1 << 64) if value & SIGN[8] else value)))
        elif op == "andpd":
            reg = _xreg(row.a)
            self.xmm[reg] = _xmm_value(self, reg) & self.vector(row.b)
        elif op == "orpd":
            reg = _xreg(row.a)
            self.xmm[reg] = _xmm_value(self, reg) | self.vector(row.b)
        elif op == "subpd":
            right = self.vector(row.b)
            left = _xmm_value(self, _xreg(row.a))
            low = to_float(left & MASK[8]) - to_float(right & MASK[8])
            high = to_float(left >> 64) - to_float(right >> 64)
            self.xmm[row.a[1]] = to_bits(low) | to_bits(high) << 64
        elif op == "unpckhpd":
            reg = _xreg(row.a)
            self.xmm[reg] = _xmm_value(self, reg) >> 64 | (self.vector(row.b) >> 64) << 64
        elif op == "punpckldq":
            left, right = _xmm_value(self, _xreg(row.a)), self.vector(row.b)
            self.xmm[row.a[1]] = (left & MASK[4]) | (right & MASK[4]) << 32 | ((left >> 32) & MASK[4]) << 64 | ((right >> 32) & MASK[4]) << 96
        elif op == "movd":
            self.xmm[_xreg(row.a)] = self.get(row.b, 4)
        elif op == "punpcklbw":
            left, right = _xmm_value(self, _xreg(row.a)).to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            self.xmm[row.a[1]] = int.from_bytes(bytes(byte for pair in zip(left[:8], right[:8]) for byte in pair), "little")
        elif op == "pshuflw":
            _exact_int(row.target, 0, 255, 'shuffle operand')
            source = self.vector(row.b)
            words = [(source >> (16 * index)) & 0xFFFF for index in range(4)]
            low = sum(words[(row.target >> (2 * index)) & 3] << (16 * index) for index in range(4))
            self.xmm[_xreg(row.a)] = source >> 64 << 64 | low
        elif op == "pshufd":
            _exact_int(row.target, 0, 255, 'shuffle operand')
            source = self.vector(row.b)
            words = [(source >> (32 * index)) & MASK[4] for index in range(4)]
            self.xmm[_xreg(row.a)] = sum(words[(row.target >> (2 * index)) & 3] << (32 * index) for index in range(4))
        elif op in ("pcmpeqb", "pcmpeqd"):
            size = 1 if op == "pcmpeqb" else 4
            left, right = _xmm_value(self, _xreg(row.a)).to_bytes(16, "little"), self.vector(row.b).to_bytes(16, "little")
            lanes = (b"\xff" * size if left[at:at + size] == right[at:at + size] else bytes(size) for at in range(0, 16, size))
            self.xmm[row.a[1]] = int.from_bytes(b"".join(lanes), "little")
        elif op == "pmovmskb":
            data = _xmm_value(self, _xreg(row.b)).to_bytes(16, "little")
            self.put(row.a, 4, sum((byte >> 7) << index for index, byte in enumerate(data)))
        elif op == "tzcnt":
            source = self.get(row.b, row.width)
            count = (source & -source).bit_length() - 1 if source else row.width * 8
            self.cf = source == 0
            self.zf = count == 0
            self.put(row.a, row.width, count)
        elif op == "movhps":
            reg = _xreg(row.a)
            self.xmm[reg] = (_xmm_value(self, reg) & MASK[8]) | self.get(row.b, 8) << 64
        elif op == "movlps":
            reg = _xreg(row.a)
            self.xmm[reg] = _xmm_value(self, reg) >> 64 << 64 | self.get(row.b, 8)
        elif op == "movdout":
            self.put(row.a, 4, _xmm_value(self, _xreg(row.b)) & MASK[4])
        elif op == "punpcklqdq":
            reg = _xreg(row.a)
            self.xmm[reg] = (_xmm_value(self, reg) & MASK[8]) | (self.vector(row.b) & MASK[8]) << 64
        elif op in ("pslld", "psrad"):
            value, lanes = _xmm_value(self, _xreg(row.a)), 0
            count = _iimm(row.b)
            for shift in (0, 32, 64, 96):
                lane = (value >> shift) & MASK[4]
                if op == "pslld":
                    lane = (lane << count) & MASK[4]
                else:
                    lane = ((lane - (1 << 32) if lane & SIGN[4] else lane) >> count) & MASK[4]
                lanes |= lane << shift
            self.xmm[_xreg(row.a)] = lanes
        elif op == "pandn":
            reg = _xreg(row.a)
            self.xmm[reg] = (_xmm_value(self, reg) ^ ((1 << 128) - 1)) & self.vector(row.b)
        elif op == "psrlq":
            value = _xmm_value(self, _xreg(row.a))
            count = _iimm(row.b)
            self.xmm[_xreg(row.a)] = ((value & MASK[8]) >> count) | (((value >> 64) >> count) << 64)
        elif op in ("addpd", "divpd", "mulpd", "maxpd"):
            left, right = _xmm_value(self, _xreg(row.a)), self.vector(row.b)
            lanes = []
            for shift in (0, 64):
                one, two = to_float((left >> shift) & MASK[8]), to_float((right >> shift) & MASK[8])
                if op == "maxpd":
                    lanes.append(to_bits(one if one > two else two))
                else:
                    lanes.append(sse_arith({"addpd": "add", "divpd": "div", "mulpd": "mul"}[op], to_bits(one), to_bits(two)))
            self.xmm[row.a[1]] = lanes[0] | lanes[1] << 64
        elif op == "shufpd":
            left, right = _xmm_value(self, _xreg(row.a)), self.vector(row.b)
            _exact_int(row.target, 0, 255, 'shuffle operand')
            first = (left >> (64 * (row.target & 1))) & MASK[8]
            second = (right >> (64 * ((row.target >> 1) & 1))) & MASK[8]
            self.xmm[row.a[1]] = first | second << 64
        elif op == "cmppd":
            _exact_int(row.target, 0, 255, 'compare operand')
            if row.target not in (2, 5):
                raise Halt("unmodelled compare predicate at %#x" % row.va)
            left, right = _xmm_value(self, _xreg(row.a)), self.vector(row.b)
            value = 0
            for shift in (0, 64):
                one, two = to_float((left >> shift) & MASK[8]), to_float((right >> shift) & MASK[8])
                if (one <= two) if row.target == 2 else not one < two:
                    value |= MASK[8] << shift
            self.xmm[row.a[1]] = value
        elif op == "cmpeqsd":
            _xreg(row.a)
            left, right = to_float(self.low(row.a)), to_float(self.low(row.b))
            self.set_low(_xreg(row.a), MASK[8] if left == right else 0)
        elif op == "andnpd":
            reg = _xreg(row.a)
            self.xmm[reg] = (~_xmm_value(self, reg) & ((1 << 128) - 1)) & self.vector(row.b)
        elif op == "movmskpd":
            value = _xmm_value(self, _xreg(row.b))
            self.put(row.a, 4, int(bool(value >> 63 & 1)) | int(bool(value >> 127 & 1)) << 1)
        else:
            raise Halt("unmodelled operation %s at %#x" % (op, row.va))

    def vector(self, operand):
        _operand_snapshot(operand)
        if operand[0] == "x":
            return _xmm_value(self, operand[1])
        if operand[0] != "m":
            raise EvidenceError('operand is not an exact record')
        return int.from_bytes(self.memory.bytes_at(self.address(operand), 16), "little")


# =====================================================================================
# Part 2: node #115 user-signed action digest reconstruction
# =====================================================================================

import argparse  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

TABLE_LO, TABLE_HI = 0x64EA840, 0x64EAB28   # relocated slot table: [message-hash fn, type builder] pairs
SLOT_VALUE, SLOT_STRUCT, SLOT_UPDATE, SLOT_FINAL = 0x64E0138, 0x64E0140, 0x64E0148, 0x64E0150
SLOT_DOMAIN = 0x64E2178
SLOT_ALLOC, SLOT_FREE, SLOT_REALLOC, SLOT_REALLOC_AL, SLOT_ALLOC_AL = 0x64DF480, 0x64DF4A0, 0x64DF588, 0x64DF580, 0x64DF590
ACT = STACK_TOP - 0x4000
OUT = ACT + 0x400
STR_AREA = HEAP_BASE + 0x100
HEAP_START = HEAP_BASE + 0x1000
LABEL_PTRS, LABEL_LENS = 0x648E198, 0x458700
PREFIX = b"HyperliquidTransaction:"
DOMAIN_TYPE = b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
DOMAIN_NAME, DOMAIN_VERSION = b"HyperliquidSignTransaction", b"1"

_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
       0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
       0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M64 = (1 << 64) - 1


def keccak256(data):
    """Original-padding Keccak-256, the reference the wrapper's sponge is compared with."""
    _exact_bytes(data, 'hash input')
    a = [[0] * 5 for _ in range(5)]
    msg = bytearray(data)
    msg.append(1)
    while len(msg) % 136:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i:off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & M64) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    a[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    r = _ROT[x][y]
                    v = a[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & M64 if r else v
            for x in range(5):
                for y in range(5):
                    a[x][y] = b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) & M64
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def glob_dat_names(image):
    """GLOB_DAT slot -> imported symbol name, read from .dynsym / .dynstr."""
    _image_snapshot(image)
    if ".dynsym" not in image.named or ".dynstr" not in image.named:
        raise EvidenceError('symbol sections are not exact records')
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    blob = image.blob
    out = {}
    for slot, kind, _, sym in image.relocations():
        _exact_int(slot, 0, _MASK64, 'relocation slot')
        _exact_int(kind, 0, (1 << 32) - 1, 'relocation type')
        _exact_int(sym, 0, (1 << 32) - 1, 'relocation symbol')
        if kind == 6 and sym:
            if sym * 24 + 24 > dynsym["size"]:
                raise EvidenceError('symbol record is not an exact record')
            name_off = struct.unpack_from("<I", blob, dynsym["offset"] + sym * 24)[0]
            start = dynstr["offset"] + name_off
            dynstr_end = dynstr["offset"] + dynstr["size"]
            if start >= dynstr_end:
                raise EvidenceError('symbol name is not an exact record')
            try:
                end = blob.index(b"\0", start, dynstr_end)
                out[slot] = bytes(blob[start:end]).decode().split("@")[0]
            except (ValueError, UnicodeDecodeError):
                raise EvidenceError('symbol name is not an exact record')
    return out


class LogMemory(Memory):
    """Memory that can log reads of the action record (offset, width) for layout probing."""

    def __init__(self, image):
        super().__init__(image)
        self.log = None

    def bytes_at(self, addr, count):
        if self.log is not None and type(self.log) is not list:
            raise EvidenceError('read log is not an exact record')
        _exact_int(addr, 0, _MASK64, 'memory address')
        _exact_int(count, 0, _MASK64, 'memory length')
        if self.log is not None and ACT <= addr < ACT + 0x200:
            self.log.append(("r", addr - ACT, count))
        return super().bytes_at(addr, count)


class TraceMachine(Machine):
    def __init__(self, image):
        super().__init__(image)
        self.memory = LogMemory(image)
        self.marks = {}

    def step(self, row):
        _insn_snapshot(row)
        if type(self.marks) is not dict:
            raise EvidenceError('marks are not an exact record')
        if self.memory.log is not None and row.va in self.marks:
            self.memory.log.append(("m", _exact_str(self.marks[row.va], 'mark'), 0))
        return super().step(row)


class Rig:
    """One interpreter with the allocator, libc copies and (optionally) the sponge modelled."""

    def __init__(self, image):
        _image_snapshot(image)
        self.image = image
        self.rel = image.relative()
        for slot in (SLOT_ALLOC, SLOT_FREE, SLOT_REALLOC, SLOT_REALLOC_AL, SLOT_ALLOC_AL, SLOT_UPDATE, SLOT_FINAL,
                     SLOT_VALUE, SLOT_DOMAIN):
            if slot not in self.rel:
                raise EvidenceError('signing slot is not an exact record')
        m = self.m = TraceMachine(image)
        for slot, add in self.rel.items():
            m.memory.statics[slot] = add
        names = glob_dat_names(image)
        hooks = {"memcpy": self.h_copy, "memmove": self.h_copy, "memset": self.h_set}
        self.slot_hooks = {}
        for slot, name in names.items():
            fake = 0xC0DE0000 + (slot & 0xFFFF)
            m.memory.statics[slot] = fake
            if name in hooks:
                self.slot_hooks[fake] = hooks[name]
        rel = self.rel
        self.slot_hooks[rel[SLOT_ALLOC]] = self.h_alloc
        self.slot_hooks[rel[SLOT_FREE]] = self.h_free
        self.slot_hooks[rel[SLOT_REALLOC]] = self.h_realloc
        self.slot_hooks[rel[SLOT_REALLOC_AL]] = self.h_realloc
        self.slot_hooks[rel[SLOT_ALLOC_AL]] = self.h_alloc
        self.update, self.final = rel[SLOT_UPDATE], rel[SLOT_FINAL]
        self.real_extra = set()
        self.heap = HEAP_START
        self.sizes = {}
        self.bufs = {}
        self.nh = 0
        self.updates = []
        m.marks = {rel[SLOT_VALUE]: "v", rel[SLOT_DOMAIN]: "d"}
        self.set_mode(True)

    # -- modes -------------------------------------------------------------------
    def set_mode(self, fast):
        """fast: the Keccak update/finalize slots are served by a Python sponge; else the real bodies run."""
        _exact_bool(fast, 'fast mode flag')
        if type(self.real_extra) not in (set, frozenset):
            raise EvidenceError('real bodies are not an exact record')
        for target in self.real_extra:
            _exact_int(target, 0, _MASK64, 'real body')
        for slot in (SLOT_VALUE, SLOT_STRUCT, SLOT_DOMAIN, 0x64E0158, 0x64ECB70):
            if slot not in self.rel:
                raise EvidenceError('signing slot is not an exact record')
        self.fast = fast
        m = self.m
        m.slots = dict(self.slot_hooks)
        real = set(self.real_extra)
        for slot in (SLOT_VALUE, SLOT_STRUCT, SLOT_DOMAIN, 0x64E0158, 0x64ECB70):
            real.add(self.rel[slot])
        if fast:
            m.slots[self.update] = self.h_update
            m.slots[self.final] = self.h_final
        else:
            real.add(self.update)
            real.add(self.final)
        m.real = frozenset(real)

    # -- hooks -------------------------------------------------------------------
    def take(self, size, align):
        _exact_int(size, 0, _MASK64, 'allocation size')
        if type(align) is not int or align < 1 or align > (1 << 63) or align & (align - 1):
            raise EvidenceError('allocation alignment is not an exact record')
        _exact_int(self.heap, 0, _MASK64, 'heap pointer')
        if type(self.sizes) is not dict:
            raise EvidenceError('allocation sizes are not an exact record')
        p = (self.heap + align - 1) & ~(align - 1)
        self.heap = p + max(size, 1)
        self.sizes[p] = size
        return p

    def h_alloc(self, m):
        if not isinstance(m, Machine):
            raise EvidenceError('machine is not an exact record')
        m.regs[RAX] = self.take(_reg_value(m, RDI), 16)

    def h_free(self, m):
        pass

    def h_realloc(self, m):
        if not isinstance(m, Machine):
            raise EvidenceError('machine is not an exact record')
        old, size = _reg_value(m, RDI), _reg_value(m, RSI)
        p = self.take(size, 16)
        keep = min(_exact_int(self.sizes.get(old, 0), 0, _MASK64, 'allocation size'), size)
        if keep:
            m.memory.copy(p, old, keep)
        m.regs[RAX] = p

    def h_copy(self, m):
        if not isinstance(m, Machine):
            raise EvidenceError('machine is not an exact record')
        if _reg_value(m, RDX):
            m.memory.copy(_reg_value(m, RDI), _reg_value(m, RSI), _reg_value(m, RDX))
        m.regs[RAX] = _reg_value(m, RDI)

    def h_set(self, m):
        if not isinstance(m, Machine):
            raise EvidenceError('machine is not an exact record')
        if _reg_value(m, RDX):
            m.memory.put_bytes(_reg_value(m, RDI), bytes([_reg_value(m, RSI) & 0xFF]) * _reg_value(m, RDX))
        m.regs[RAX] = _reg_value(m, RDI)

    def h_update(self, m):
        if not isinstance(m, Machine):
            raise EvidenceError('machine is not an exact record')
        if type(self.bufs) is not dict or type(self.updates) is not list:
            raise EvidenceError('sponge state is not an exact record')
        _exact_int(self.nh, 0, _MASK64, 'sponge handle count')
        state = _reg_value(m, RDI)
        data = m.memory.bytes_at(_reg_value(m, RSI), _reg_value(m, RDX)) if _reg_value(m, RDX) else b""
        handle = m.memory.read(state, 8)
        if handle == 0:
            self.nh += 1
            handle = self.nh
            m.memory.write(state, 8, handle)
            self.bufs[handle] = bytearray()
        if type(self.bufs.get(handle)) is not bytearray:
            raise EvidenceError('sponge buffer is not an exact record')
        self.bufs[handle] += data
        self.updates.append(bytes(data))

    def h_final(self, m):
        if not isinstance(m, Machine):
            raise EvidenceError('machine is not an exact record')
        if type(self.bufs) is not dict:
            raise EvidenceError('sponge state is not an exact record')
        handle = m.memory.read(_reg_value(m, RDI), 8)
        buf = self.bufs.get(handle, b"")
        if type(buf) not in (bytes, bytearray):
            raise EvidenceError('sponge buffer is not an exact record')
        m.memory.put_bytes(_reg_value(m, RSI), keccak256(bytes(buf))[:_reg_value(m, RDX)])

    # -- running -----------------------------------------------------------------
    def reset(self):
        _rig_snapshot(self)
        self.m.memory.reset()
        self.heap = HEAP_START
        self.sizes.clear()
        self.bufs.clear()
        self.nh = 0
        self.updates = []

    def call(self, entry, record, strings=(), log=False):
        """Run `entry(out, record)`; `record` is the action bytes, `strings` are (address, bytes) to place."""
        _exact_int(entry, 0, _MASK64, 'run entry')
        _exact_bytes(record, 'action record')
        if len(record) > 0x200:
            raise EvidenceError('action record is not an exact record')
        _strings_snapshot(strings)
        _exact_bool(log, 'log flag')
        _rig_snapshot(self)
        self.reset()
        mem = self.m.memory
        mem.put_bytes(ACT, bytes(0x200))
        mem.put_bytes(ACT, record)
        for addr, data in strings:
            mem.put_bytes(addr, data)
        mem.put_bytes(OUT, bytes(0x40))
        self.m.steps = 0
        mem.log = [] if log else None
        try:
            self.m.run(entry, {RDI: OUT, RSI: ACT})
        finally:
            events, mem.log = mem.log, None
        return mem.bytes_at(OUT, 33), events, self.m.steps

    def learn(self, entry, record=bytes(0x200), limit=60):
        """Run once on a zero record; every unmodelled callee that the byte path reaches is promoted to a real body."""
        _exact_int(limit, 0, _MASK64, 'learning limit')
        for _ in range(limit):
            try:
                return self.call(entry, record)
            except Halt as err:
                found = re.search(r"unmodelled call to (0x[0-9a-f]+)", str(err)) or \
                    re.search(r"unmodelled indirect call at 0x[0-9a-f]+ target (0x[0-9a-f]+)", str(err))
                if not found or int(found.group(1), 16) == 0:
                    raise
                self.real_extra.add(int(found.group(1), 16))
                self.set_mode(self.fast)
        raise EvidenceError("callee learning did not converge")


# -------------------------------------------------------------------- discovery

def table_calls(image):
    _image_snapshot(image)
    base, text = image.text_bytes()
    callers = {}
    at = 0
    while True:
        at = text.find(b"\xff\x15", at)
        if at < 0 or at + 6 > len(text):
            break
        slot = base + at + 6 + struct.unpack_from("<i", text, at + 2)[0]
        if TABLE_LO <= slot < TABLE_HI:
            callers.setdefault(slot, []).append(base + at)
        at += 1
    return callers


def find_triples(image):
    """(wrapper, message-hash function, type builder, hash slot): the hash function is the caller of the builder's slot,
    and the wrapper is the single caller of the table slot that holds that hash function."""
    _image_snapshot(image)
    rel, callers = image.relative(), table_calls(image)
    if type(callers) is not dict:
        raise EvidenceError('table callers are not an exact record')
    for slot, users in callers.items():
        _exact_int(slot, 0, _MASK64, 'table slot')
        if type(users) is not list:
            raise EvidenceError('table callers are not an exact record')
        for user in users:
            _exact_int(user, 0, _MASK64, 'table caller')
    slot_of = {}
    for slot in range(TABLE_LO, TABLE_HI, 8):
        if slot in rel:
            slot_of.setdefault(rel[slot], []).append(slot)
    rows = []
    for slot in range(TABLE_LO, TABLE_HI, 8):
        users = callers.get(slot, [])
        if len(users) != 1 or slot not in rel:
            continue
        hash_fn = image.fde(users[0])[0]
        hslots = slot_of.get(hash_fn, [])
        if len(hslots) != 1 or hslots[0] == slot:
            continue
        wrappers = sorted({image.fde(va)[0] for va in callers.get(hslots[0], [])})
        if len(wrappers) == 1:
            rows.append(dict(wrapper=wrappers[0], hash=hash_fn, builder=rel[slot], slot=hslots[0], builder_slot=slot))
    return sorted(rows, key=lambda r: r["slot"])


def parse_encode_type(text):
    _exact_bytes(text, 'encode type')
    match = re.fullmatch(rb"HyperliquidTransaction:(\w+)\(([^)]*)\)", text)
    if not match:
        return None
    fields = []
    for item in match.group(2).split(b","):
        parts = item.split(b" ")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return None
        try:
            fields.append((parts[1].decode(), parts[0].decode()))
        except UnicodeDecodeError:
            return None
    try:
        return match.group(1).decode(), fields
    except UnicodeDecodeError:
        return None


def label_table(image, count=4):
    _image_snapshot(image)
    _exact_int(count, 0, _MASK64, 'label count')
    rel = image.relative()
    out = []
    for i in range(count):
        ptr = rel.get(LABEL_PTRS + 8 * i)
        if ptr is None:
            break
        _exact_int(ptr, 0, _MASK64, 'label pointer')
        at = image.offset(LABEL_LENS + 8 * i)
        if at + 8 > len(image.blob):
            raise EvidenceError('label length is not an exact record')
        length = struct.unpack_from("<Q", image.blob, at)[0]
        start = image.offset(ptr)
        if start + length > len(image.blob):
            raise EvidenceError('label is not an exact record')
        out.append(bytes(image.blob[start:start + length]))
    return out


# -------------------------------------------------------------------- layout probing

def split_events(events):
    """Reads of the action record before the domain call, and per value-constructor group after it."""
    if type(events) not in (list, tuple):
        raise EvidenceError('events are not an exact record')
    for event in events:
        if type(event) is not tuple or len(event) != 3:
            raise EvidenceError('event is not an exact record')
        if event[0] == "r":
            _exact_int(event[1], 0, _MASK64, 'event offset')
            _exact_int(event[2], 0, _MASK64, 'event width')
        elif event[0] == "m":
            _exact_str(event[1], 'event mark')
            _exact_int(event[2], 0, _MASK64, 'event width')
        else:
            raise EvidenceError('event is not an exact record')
    pre, groups, cur, state = [], [], [], 0
    for kind, a, b in events:
        if kind == "m" and a == "d":
            state = 1
            continue
        if state == 0:
            if kind == "r":
                pre.append((a, b))
            continue
        if kind == "m" and a == "v":
            groups.append(cur)
            cur = []
        elif kind == "r":
            cur.append((a, b))
    return pre, groups


def cover(reads):
    """Distinct (offset, width) reads in first-seen order, and the lowest offset they touch."""
    _reads_snapshot(reads)
    seen = []
    for item in reads:
        if item not in seen:
            seen.append(item)
    return seen, (min(o for o, _ in seen) if seen else None)


WIDTH = {"string": 24, "bytes": 24, "address": 20, "uint64": 8, "uint32": 4, "bool": 1, "bytes32": 32}


def probe(rig, row):
    """Learn the layout of one action by logging which record bytes each signed field reads."""
    _rig_snapshot(rig)
    _row_snapshot(row)
    rig.set_mode(True)
    rig.learn(row["wrapper"])
    result, events, steps = rig.call(row["wrapper"], bytes(0x200), log=True)
    encode = next((u for u in rig.updates if u.startswith(PREFIX)), None)
    parsed = parse_encode_type(encode) if encode else None
    if parsed is None:
        return None
    name, fields = parsed
    pre, groups = split_events(events)
    reads_after = groups
    # the domain record is read before the domain call as one 32-byte little-endian block
    pre_set, cid_off = cover(pre)
    if cid_off is None or sum(w for _, w in pre_set) != 32:
        return dict(name=name, encode=encode, fields=fields, status="domain-record-unresolved", steps=steps)
    # groups[0] holds the reads before the first value constructor after the domain call; the hash function's
    # own constructor calls follow, one per field
    value_groups = [g for g in reads_after]
    start = len(value_groups) - len(fields)
    if start < 0:
        return dict(name=name, encode=encode, fields=fields, status="too-few-values", steps=steps)
    value_groups = value_groups[start:]
    layout = []
    for (fname, ftype), reads in zip(fields, value_groups):
        seen, low = cover(reads)
        if not seen:
            return dict(name=name, encode=encode, fields=fields, status="field-without-reads:" + fname, steps=steps)
        if ftype in ("string", "bytes"):
            widths = [(o, w) for o, w in seen if w == 8]
            ones = [o for o, w in seen if w == 1]
            if widths:
                layout.append((fname, ftype, max(o for o, _ in widths) - 16, tuple(seen), "string"))
            elif len(ones) == 1 and len(seen) == 1:
                layout.append((fname, ftype, ones[0], tuple(seen), "chain" if fname == "hyperliquidChain" else "enum"))
            else:
                return dict(name=name, encode=encode, fields=fields, status="layout-unresolved:" + fname, steps=steps)
        else:
            layout.append((fname, ftype, low, tuple(seen), "plain"))
    spec = dict(name=name, encode=encode, fields=fields, layout=layout, cid_off=cid_off, status="ok", steps=steps,
                wrapper=row["wrapper"], hash=row["hash"], builder=row["builder"], slot=row["slot"])
    spec["enums"] = {}
    for fname, ftype, offset, _, kind in layout:
        if kind in ("enum", "chain"):
            spec["enums"][fname] = enum_labels(rig, row["wrapper"], offset)
            if not spec["enums"][fname]:
                spec["status"] = "enum-unresolved:" + fname
    return spec


def enum_labels(rig, wrapper, offset):
    """Labels a one-byte selector can take: run with selector 0, 1, 2.. and read the hashed string that changes."""
    _rig_snapshot(rig)
    _exact_int(wrapper, 0, _MASK64, 'wrapper address')
    _exact_int(offset, 0, 0x1FF, 'selector offset')
    labels, previous = [], None
    for value in range(12):
        record = bytearray(0x200)
        record[offset] = value
        try:
            out, _, _ = rig.call(wrapper, bytes(record))
        except (Halt, EvidenceError, IndexError, struct.error):
            break
        if out[0] != 0:
            break
        updates = list(rig.updates)
        if previous is not None:
            if len(updates) != len(previous):
                break
            changed = [k for k in range(len(updates)) if updates[k] != previous[k]]
            if not changed:
                break
            if not labels:
                labels.append(previous[changed[0]])
            labels.append(updates[changed[0]])
        previous = updates
    return labels


# -------------------------------------------------------------------- reference model

def be32(value):
    return _exact_int(value, 0, (1 << 256) - 1, 'word').to_bytes(32, "big")


def struct_hash(encode, words):
    if type(words) not in (list, tuple):
        raise EvidenceError('struct words are not an exact record')
    for word in words:
        _exact_bytes(word, 'struct word')
        if len(word) != 32:
            raise EvidenceError('struct word is not an exact record')
    return keccak256(keccak256(encode) + b"".join(words))


def domain_separator(chain_id, name=DOMAIN_NAME, version=DOMAIN_VERSION, prefix_type=DOMAIN_TYPE):
    _exact_int(chain_id, 0, (1 << 256) - 1, 'chain id')
    _exact_bytes(name, 'domain name')
    _exact_bytes(version, 'domain version')
    _exact_bytes(prefix_type, 'domain type')
    return keccak256(keccak256(prefix_type) + keccak256(name) + keccak256(version) + be32(chain_id) + bytes(32))


def field_word(ftype, value):
    _exact_str(ftype, 'field type')
    if ftype in ("string", "bytes"):
        return keccak256(_exact_bytes(value, 'field value'))
    if ftype == "address":
        _exact_bytes(value, 'field value')
        if len(value) != 20:
            raise EvidenceError('field value is not an exact record')
        return bytes(12) + value
    if ftype in ("uint64", "uint32"):
        return be32(_exact_int(value, 0, (1 << (64 if ftype == "uint64" else 32)) - 1, 'field value'))
    if ftype == "bool":
        return be32(_exact_int(value, 0, 1, 'field value'))
    if ftype == "bytes32":
        _exact_bytes(value, 'field value')
        if len(value) != 32:
            raise EvidenceError('field value is not an exact record')
        return value
    raise ValueError(ftype)


MUTANTS = {}


def reference_digest(encode, fields, values, chain_id, mutant=None):
    """EIP-712 digest: keccak(0x1901 | domainSeparator | hashStruct) with the wrapper's fixed domain."""
    _exact_bytes(encode, 'encode type')
    _fields_snapshot(fields)
    if type(values) not in (list, tuple) or len(values) != len(fields):
        raise EvidenceError('field values are not an exact record')
    _exact_int(chain_id, 0, (1 << 256) - 1, 'chain id')
    _mutant_snapshot(mutant)
    ftypes = [t for _, t in fields]
    words = [field_word(t, v) for t, v in zip(ftypes, values)]
    domain, prefix, enc = domain_separator(chain_id), b"\x19\x01", encode
    if mutant == "domain-name":
        domain = domain_separator(chain_id, name=DOMAIN_NAME[:-1])
    elif mutant == "domain-version":
        domain = domain_separator(chain_id, version=b"2")
    elif mutant == "chain-id-plus-one":
        domain = domain_separator(chain_id + 1)
    elif mutant == "domain-type":
        domain = domain_separator(chain_id, prefix_type=DOMAIN_TYPE.replace(b"uint256", b"uint64"))
    elif mutant == "prefix-0x1900":
        prefix = b"\x19\x00"
    elif mutant == "prefix-swapped":
        prefix = b"\x01\x19"
    elif mutant == "drop-last-field" and words:
        words = words[:-1]
    elif mutant == "swap-first-two" and len(words) > 1:
        words[0], words[1] = words[1], words[0]
    elif mutant == "string-not-hashed" and values and isinstance(values[0], bytes):
        words[0] = values[0].ljust(32, b"\0")[:32]
    elif mutant == "uint-little-endian":
        words = [w[::-1] if t in ("uint64", "uint32") else w for w, t in zip(words, ftypes)]
    elif mutant == "type-string-no-prefix":
        enc = encode[len(PREFIX):]
    elif mutant == "struct-hash-only":
        prefix, domain = b"", b""
    elif mutant == "domain-first-struct-twice":
        domain = struct_hash(enc, words)
    return keccak256(prefix + domain + struct_hash(enc, words))


# -------------------------------------------------------------------- inputs

class Lcg:
    def __init__(self, seed):
        _exact_int(seed, 0, M64, 'case seed')
        self.s = (seed * 6364136223846793005 + 1442695040888963407) & M64

    def next(self):
        _exact_int(self.s, 0, M64, 'case seed')
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) & M64
        return self.s >> 11

    def below(self, n):
        _exact_int(n, 1, _MASK64, 'case bound')
        return self.next() % n

    def bytes(self, n):
        _exact_int(n, 0, _MASK64, 'case length')
        return bytes(self.below(256) for _ in range(n))

    def text(self, n):
        _exact_int(n, 0, _MASK64, 'case length')
        return bytes(32 + self.below(95) for _ in range(n))


def make_case(spec, rng, labels, index):
    """Random action values -> (record bytes, strings to place, python values, chain id, chain selector)."""
    _spec_snapshot(spec, ('cid_off', 'layout', 'enums'))
    if not isinstance(rng, Lcg):
        raise EvidenceError('case generator is not an exact record')
    _labels_snapshot(labels)
    _exact_int(index, 0, _MASK64, 'case index')
    for fname, ftype, offset, _, kind in spec["layout"]:
        if kind in ("chain", "enum") and fname not in spec["enums"]:
            raise EvidenceError('selector labels are not an exact record')
    record = bytearray(0x200)
    strings, values = [], []
    area = STR_AREA
    chain_id = (1 + rng.below(1 << 40)) if index % 7 else rng.below(1 << 16)
    record[spec["cid_off"]:spec["cid_off"] + 32] = chain_id.to_bytes(32, "little")
    chain_idx = 0
    for fname, ftype, offset, _, kind in spec["layout"]:
        if kind in ("chain", "enum"):
            choices = spec["enums"][fname]
            pick = rng.below(len(choices))
            record[offset] = pick
            values.append(choices[pick])
            if kind == "chain":
                chain_idx = pick
        elif kind == "string":
            n = (0, 1, 2, 19, 20, 42, 43, 64)[rng.below(8)] if index % 3 == 0 else rng.below(90)
            text = rng.text(n)
            strings.append((area, text))
            record[offset:offset + 24] = struct.pack("<QQQ", n, area if n else 1, n)
            area += ((n + 15) & ~15) or 16
            values.append(text)
        elif ftype == "address":
            raw = rng.bytes(20)
            record[offset:offset + 20] = raw
            values.append(raw)
        elif ftype == "uint64":
            v = (rng.next() << rng.below(20)) & M64
            record[offset:offset + 8] = v.to_bytes(8, "little")
            values.append(v)
        elif ftype == "uint32":
            v = rng.next() & 0xFFFFFFFF
            record[offset:offset + 4] = v.to_bytes(4, "little")
            values.append(v)
        elif ftype == "bool":
            v = rng.below(2)
            record[offset] = v
            values.append(v)
        elif ftype == "bytes32":
            raw = rng.bytes(32)
            record[offset:offset + 32] = raw
            values.append(raw)
        else:
            raise ValueError(ftype)
    return bytes(record), strings, values, chain_id, chain_idx


def case_matches(rig, spec, labels, case, mutant=None, entry=None):
    _rig_snapshot(rig)
    _spec_snapshot(spec, ('wrapper', 'encode', 'fields'))
    _labels_snapshot(labels)
    _case_snapshot(case)
    _mutant_snapshot(mutant)
    if entry is not None:
        _exact_int(entry, 0, _MASK64, 'run entry')
    if len(case[2]) != len(spec['fields']):
        raise EvidenceError('case values are not an exact record')
    record, strings, values, chain_id, _ = case
    out, _, steps = rig.call(entry or spec["wrapper"], record, strings)
    expect = reference_digest(spec["encode"], spec["fields"], values, chain_id, mutant)
    return out[0] == 0 and out[1:33] == expect, out, steps


# -------------------------------------------------------------------- driver

CASES_PER_ACTION = 70
REAL_SPONGE_EVERY = 3   # the real Keccak bodies run for every third resolved action (about 2.6 s each)


def build(image):
    _image_snapshot(image)
    rig = Rig(image)
    labels = label_table(image)
    triples = find_triples(image)
    specs, rows = [], []
    for row in triples:
        try:
            spec = probe(rig, row)
        except (Halt, EvidenceError, Panicked, struct.error, ValueError, IndexError) as err:
            spec = dict(status="probe-failed:" + type(err).__name__, name="", encode=b"", fields=[])
        if spec is None:
            spec = dict(status="encode-unresolved", name="", encode=b"", fields=[])
        spec.update(row)
        specs.append(spec)
    return rig, labels, specs


def run_cases(rig, labels, specs, writer, stats):
    """Run every resolved action: fast-sponge fuzz cases, then real-sponge cases, compare with the reference."""
    _rig_snapshot(rig)
    _labels_snapshot(labels)
    _callable(writer, 'case writer')
    _stats_snapshot(stats)
    if type(specs) not in (list, tuple):
        raise EvidenceError('action specs are not an exact record')
    for spec in specs:
        _spec_snapshot(spec, ('status',))
        if spec["status"] == "ok":
            _spec_snapshot(spec, ('wrapper', 'encode', 'fields', 'layout', 'cid_off', 'enums'))
    resolved_index = -1
    for spec in specs:
        if spec["status"] != "ok":
            continue
        resolved_index += 1
        rng = Lcg(spec["wrapper"])
        spec["matched"] = spec["total"] = 0
        rig.set_mode(True)
        for index in range(CASES_PER_ACTION):
            case = make_case(spec, rng, labels, index)
            ok, out, steps = case_matches(rig, spec, labels, case)
            spec["total"] += 1
            spec["matched"] += ok
            stats["cases"] += 1
            stats["matched"] += ok
            writer(spec, "fast", index, case, out, ok)
            if index == 0:
                spec["sample_updates"] = list(rig.updates)
        if resolved_index % REAL_SPONGE_EVERY == 0:
            rig.set_mode(False)
            case = make_case(spec, Lcg(spec["wrapper"] ^ 0x5EED), labels, 0)
            ok, out, steps = case_matches(rig, spec, labels, case)
            spec["total"] += 1
            spec["matched"] += ok
            stats["cases"] += 1
            stats["matched"] += ok
            stats["real_sponge"] += 1
            stats["real_sponge_ok"] += ok
            writer(spec, "real", 0, case, out, ok)
            rig.set_mode(True)


def detect_mutants(rig, labels, specs, image):
    """Negative controls: wrong references, corrupted bytes, wrong entry points. Returns rows (name, detail, detected)."""
    _rig_snapshot(rig)
    _labels_snapshot(labels)
    _image_snapshot(image)
    if type(specs) not in (list, tuple):
        raise EvidenceError('action specs are not an exact record')
    for spec in specs:
        _spec_snapshot(spec, ('status',))
        if spec["status"] == "ok":
            _spec_snapshot(spec, ('wrapper', 'encode', 'fields', 'layout', 'cid_off', 'enums'))
    good = [s for s in specs if s["status"] == "ok"]
    if not good:
        raise EvidenceError('resolved actions are not an exact record')
    rows = []
    probe_specs = good[:: max(1, len(good) // 3)][:3]

    def cases_for(spec, n=3):
        rng = Lcg(spec["wrapper"] ^ 0xBAD)
        return [make_case(spec, rng, labels, i) for i in range(n)]

    for mutant in ("domain-name", "domain-version", "chain-id-plus-one", "domain-type", "prefix-0x1900", "prefix-swapped",
                   "drop-last-field", "swap-first-two", "string-not-hashed", "uint-little-endian", "type-string-no-prefix",
                   "struct-hash-only", "domain-first-struct-twice"):
        detected, equivalent = False, False
        for spec in probe_specs:
            if mutant == "string-not-hashed" and spec["fields"] and spec["fields"][0][1] not in ("string", "bytes"):
                continue
            for case in cases_for(spec):
                ok, _, _ = case_matches(rig, spec, labels, case, mutant)
                detected |= not ok
        rows.append((mutant, "reference", detected))
    # wrong field mapping: first field type read as another type
    spec = probe_specs[0]
    bad = dict(spec, fields=[(spec["fields"][0][0], "uint64")] + spec["fields"][1:])
    detected = False
    for case in cases_for(spec):
        try:
            ok, _, _ = case_matches(rig, bad, labels, case)
        except (ValueError, TypeError, AttributeError, EvidenceError):
            ok = False
        detected |= not ok
    rows.append(("first-field-retyped", "reference", detected))
    # wrong label table
    swapped = list(reversed(labels))
    detected = False
    for case in cases_for(spec):
        record, strings, values, chain_id, chain_idx = case
        values = [swapped[chain_idx]] + values[1:]
        ok, _, _ = case_matches(rig, spec, labels, (record, strings, values, chain_id, chain_idx))
        detected |= not ok
    rows.append(("label-order-reversed", "reference", detected))
    # layout mutants: a record built with a wrong offset must not reproduce the wrapper's digest
    usd = next((s for s in good if s["name"] == "UsdSend"), good[0])
    addr = next((s for s in good if any(f[1] == "address" for f in s["layout"])), good[0])
    flag = next((s for s in good if any(f[1] == "bool" for f in s["layout"])), good[0])
    enum = next((s for s in good if any(f[4] == "enum" for f in s["layout"])), good[0])
    shifted = dict(usd, layout=[(f, t, o + (8 if f == "destination" else 0), r, k) for f, t, o, r, k in usd["layout"]])
    rows.append(("layout-string-offset-shifted", "UsdSend destination +8", wrong_spec_found(rig, shifted, usd, labels)))
    rows.append(("layout-chain-id-offset-shifted", "UsdSend chain id +8", wrong_spec_found(rig, dict(usd, cid_off=usd["cid_off"] + 8), usd, labels)))
    chain_shift = dict(usd, layout=[(f, t, o + (1 if k == "chain" else 0), r, k) for f, t, o, r, k in usd["layout"]])
    rows.append(("layout-selector-offset-shifted", "UsdSend selector +1", wrong_spec_found(rig, chain_shift, usd, labels)))
    time_shift = dict(usd, layout=[(f, t, o + (8 if f == "time" else 0), r, k) for f, t, o, r, k in usd["layout"]])
    rows.append(("layout-uint64-offset-shifted", "UsdSend time +8", wrong_spec_found(rig, time_shift, usd, labels)))
    flipped = []
    for case in cases_for(addr, 4):
        record, strings, values, chain_id, chain_idx = case
        flipped.append((record, strings, [v[::-1] if isinstance(v, bytes) and len(v) == 20 else v for v in values], chain_id, chain_idx))
    rows.append(("address-bytes-reversed", addr["name"], any(not case_matches(rig, addr, labels, c)[0] for c in flipped)))
    inverted = []
    for case in cases_for(flag, 4):
        record, strings, values, chain_id, chain_idx = case
        inverted.append((record, strings, [(1 - v) if isinstance(v, int) and v in (0, 1) else v for v in values], chain_id, chain_idx))
    rows.append(("bool-inverted", flag["name"], any(not case_matches(rig, flag, labels, c)[0] for c in inverted)))
    rotated = dict(enum, enums=dict((k, v[1:] + v[:1]) for k, v in enum["enums"].items()))
    rows.append(("selector-labels-rotated", enum["name"], wrong_spec_found(rig, rotated, enum, labels)))
    # byte corruption of the original image (code and data) in a private copy
    mut_image = copy_image(image)
    base = bytearray(mut_image.blob)
    mut_image.blob = base
    mrig = Rig(mut_image)
    mrig.real_extra = set(rig.real_extra)
    equivalent = []
    for label, va, delta, mode in byte_edits(image, usd):
        at = image.offset(va)
        saved = base[at]
        base[at] = (saved + delta) & 0xFF
        mrig.m.cache.clear()
        mrig.set_mode(mode == "fast")
        detected = False
        for case in cases_for(usd, 2):
            try:
                ok, _, _ = case_matches(mrig, usd, labels, case)
                detected |= not ok
            except (Halt, EvidenceError, Panicked, IndexError, struct.error):
                detected = True
        base[at] = saved
        mrig.m.cache.clear()
        if not detected and label in EQUIVALENT_EDITS:
            equivalent.append((label, "byte %#x +%d" % (va, delta), EQUIVALENT_EDITS[label]))
            rows.append((label, "byte %#x +%d" % (va, delta), "equivalent"))
        else:
            rows.append((label, "byte %#x +%d" % (va, delta), detected))
    # out-of-range entries
    for label, entry in (("entry-mid-function", usd["wrapper"] + 0x10), ("entry-hash-function-only", usd["hash"]),
                         ("entry-unmapped", 0x10), ("entry-past-image", len(image.blob) + 0x1000)):
        detected = False
        try:
            ok, _, _ = case_matches(rig, usd, labels, cases_for(usd, 1)[0], entry=entry)
            detected = not ok
        except (Halt, EvidenceError, Panicked, IndexError, struct.error):
            detected = True
        rows.append((label, "entry %#x" % entry, detected))
    rows.append(("wrong-binary-digest", "digest", digest_check_detects()))
    return rows, equivalent


EQUIVALENT_EDITS = {
    "final-length-immediate": "the real sponge was run and the 32-byte result and the tag are unchanged; the one extra squeezed byte "
                              "lands in stack padding after the result and is never read (observed, not proven for every path)",
    "state-copy-size": "the real sponge was run and the result is unchanged; the one extra copied byte is overwritten or "
                       "ignored before the state is used (observed, not proven for every path)",
    "domain-name-alloc-size": "the buffer is allocated for 26 bytes and written with exactly 26; the spare byte is never read, hashed "
                              "or compared, and the buffer is freed with the same size argument",
}


def wrong_spec_found(rig, wrong, right, labels):
    """True when records built from a wrong layout do not reproduce the digest the right layout predicts."""
    _rig_snapshot(rig)
    _spec_snapshot(wrong, ('cid_off', 'layout', 'enums'))
    _spec_snapshot(right, ('wrapper', 'encode', 'fields'))
    _labels_snapshot(labels)
    found = False
    for index in range(3):
        record, strings, values, chain_id, _ = make_case(wrong, Lcg(right["wrapper"] + index), labels, index)
        try:
            out, _, _ = rig.call(right["wrapper"], record, strings)
        except (Halt, EvidenceError, Panicked, IndexError, struct.error):
            found = True
            continue
        expect = reference_digest(right["encode"], right["fields"], values, chain_id)
        found |= not (out[0] == 0 and out[1:33] == expect)
    return found


def copy_image(image):
    import copy
    _image_snapshot(image)
    return copy.copy(image)


def byte_edits(image, spec):
    """Single-byte corruptions of the UsdSend wrapper and hash function: (label, address, delta, mode).

    mode `real` runs the real Keccak bodies, because the edited byte is only observable there."""
    _image_snapshot(image)
    _spec_snapshot(spec, ('wrapper', 'hash'))
    base, text = image.text_bytes()

    def body(entry):
        start = entry - base
        return text[start:image.fde(entry)[1] - base]

    wrapper, hash_fn = body(spec["wrapper"]), body(spec["hash"])
    edits = []
    table = (
        (wrapper, spec["wrapper"], b"\xbf\x1a\x00\x00\x00", 1, "domain-name-alloc-size", "fast"),
        (wrapper, spec["wrapper"], b"\x41\xc6\x04\x24\x31", 4, "domain-version-byte", "fast"),
        (wrapper, spec["wrapper"], b"\xba\x03\x00\x00\x00", 1, "join-record-count", "fast"),
        (wrapper, spec["wrapper"], b"\x49\x8d\x46\x30", 3, "domain-record-offset", "fast"),
        (wrapper, spec["wrapper"], b"\xba\x20\x00\x00\x00", 1, "final-length-immediate", "real"),
        (wrapper, spec["wrapper"], b"\xba\xe0\x00\x00\x00", 1, "state-copy-size", "real"),
        (wrapper, spec["wrapper"], b"\x48\xc7\x84\x24\xf0\x01\x00\x00\x88\x00\x00\x00", 8, "sponge-rate-immediate", "real"),
        (hash_fn, spec["hash"], b"\x41\x0f\xb6\x47\x58", 4, "selector-read-offset", "fast"),
        (hash_fn, spec["hash"], b"\x49\x8b\x47\x50", 3, "time-read-offset", "fast"),
    )
    for data, entry, pattern, delta_at, label, mode in table:
        at = data.find(pattern)
        if at >= 0:
            edits.append((label, entry + at + delta_at, 1, mode))
    for at in range(len(wrapper) - 7):
        if wrapper[at:at + 3] == b"\x48\x8d\x05":
            target = spec["wrapper"] + at + 7 + struct.unpack_from("<i", wrapper, at + 3)[0]
            try:
                data = image.blob[image.offset(target):image.offset(target) + 2]
            except EvidenceError:
                continue
            if data == b"\x19\x01":
                edits.append(("prefix-literal-byte0", target, 1, "fast"))
                edits.append(("prefix-literal-byte1", target + 1, 1, "fast"))
    for at in range(len(wrapper) - 8):
        if wrapper[at:at + 3] == b"\x0f\x10\x05":
            edits.append(("domain-name-literal-byte", spec["wrapper"] + at + 8 + struct.unpack_from("<i", wrapper, at + 3)[0], 1, "fast"))
            break
    return edits


def digest_check_detects():
    try:
        load_image(BINARY, "0" * 64)
    except EvidenceError:
        return True
    return False


def generate(out):
    if not isinstance(out, pathlib.Path):
        raise EvidenceError('output path is not an exact record')
    image = load_image()
    rig, labels, specs = build(image)
    lines = {"layouts.tsv": [], "cases.tsv": []}
    stats = dict(cases=0, matched=0, real_sponge=0, real_sponge_ok=0)

    def writer(spec, mode, index, case, out_bytes, ok):
        record, strings, values, chain_id, chain_idx = case
        lines["cases.tsv"].append("\t".join(map(str, (spec["name"], mode, index, chain_idx, chain_id,
                                                          out_bytes[1:33].hex(), "match" if ok else "MISMATCH"))))

    run_cases(rig, labels, specs, writer, stats)
    negatives, equivalent = detect_mutants(rig, labels, specs, image)
    return image, labels, specs, stats, negatives, equivalent, lines, rig


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    image, labels, specs, stats, negatives, equivalent, lines, rig = generate(out)
    emit(out, image, labels, specs, stats, negatives, equivalent, lines, rig)


def emit(out, image, labels, specs, stats, negatives, equivalent, lines, rig):
    if not isinstance(out, pathlib.Path):
        raise EvidenceError('output path is not an exact record')
    _image_snapshot(image)
    _labels_snapshot(labels)
    for label in labels:
        try:
            label.decode()
        except UnicodeDecodeError:
            raise EvidenceError('label is not an exact record')
    _stats_snapshot(stats)
    _rig_snapshot(rig)
    if type(specs) not in (list, tuple):
        raise EvidenceError('action specs are not an exact record')
    for s in specs:
        _spec_snapshot(s, ('status', 'wrapper', 'hash', 'builder', 'slot'))
        if s["status"] == "ok":
            _spec_snapshot(s, ('name', 'encode', 'fields', 'layout', 'cid_off', 'enums', 'steps', 'sample_updates'))
            try:
                s["encode"].decode()
                for labs in s["enums"].values():
                    for lab in labs:
                        lab.decode()
            except UnicodeDecodeError:
                raise EvidenceError('action text is not an exact record')
    if type(negatives) not in (list, tuple):
        raise EvidenceError('negative controls are not an exact record')
    for row in negatives:
        if type(row) is not tuple or len(row) != 3:
            raise EvidenceError('negative control is not an exact record')
        _exact_str(row[0], 'negative control')
        _exact_str(row[1], 'negative control')
        if row[2] != "equivalent":
            _exact_bool(row[2], 'negative result')
    if type(equivalent) not in (list, tuple):
        raise EvidenceError('equivalent mutants are not an exact record')
    for row in equivalent:
        if type(row) is not tuple or len(row) != 3:
            raise EvidenceError('equivalent mutant is not an exact record')
        for cell in row:
            _exact_str(cell, 'equivalent mutant')
    if type(lines) is not dict:
        raise EvidenceError('output lines are not an exact record')
    for key in ('layouts.tsv', 'cases.tsv'):
        if key not in lines or type(lines[key]) is not list:
            raise EvidenceError('output lines are not an exact record')
        for line in lines[key]:
            _exact_str(line, 'output line')
    (out / "labels.tsv").write_text("index\tlabel\n" + "".join("%d\t%s\n" % (i, v.decode()) for i, v in enumerate(labels)))
    rows = ["action\twrapper\thash_fn\tbuilder\tslot\tstatus\tfield_index\tfield\ttype_kind\trecord_offset\treads"]
    for s in specs:
        if s["status"] != "ok":
            rows.append("\t".join(map(str, (s.get("name", ""), "%#x" % s["wrapper"], "%#x" % s["hash"], "%#x" % s["builder"],
                                            "%#x" % s["slot"], s["status"], "", "", "", "", ""))))
            continue
        for i, (fname, ftype, offset, reads, kind) in enumerate(s["layout"]):
            rows.append("\t".join(map(str, (s["name"], "%#x" % s["wrapper"], "%#x" % s["hash"], "%#x" % s["builder"],
                                            "%#x" % s["slot"], s["status"], i, fname, ftype + "/" + kind, "%#x" % offset,
                                            " ".join("%#x/%d" % r for r in reads)))))
    (out / "layouts.tsv").write_text("\n".join(rows) + "\n")
    (out / "cases.tsv").write_text("action\tmode\tindex\tchain_index\tchain_id\tdigest\tresult\n" +
                                   "\n".join(lines["cases.tsv"]) + "\n")
    enc = ["action\twrapper\tcid_offset\tselector_labels\tsteps_zero_record\tencode_type"]
    for s in specs:
        if s["status"] == "ok":
            sel = ";".join("%s=%s" % (k, "|".join(v.decode() for v in vs)) for k, vs in sorted(s["enums"].items()))
            enc.append("\t".join(map(str, (s["name"], "%#x" % s["wrapper"], "%#x" % s["cid_off"], sel, s["steps"], s["encode"].decode()))))
    (out / "actions.tsv").write_text("\n".join(enc) + "\n")
    callees = ["target\tbytes"]
    for t in sorted(rig.real_extra):
        a, b = image.fde(t)
        callees.append("%#x\t%d" % (t, b - a))
    (out / "callees.tsv").write_text("\n".join(callees) + "\n")
    ups = ["action\twrapper\tseq\tbytes\tabsorbed_prefix_hex\tkind"]
    sels = ["action\twrapper\tfield\tvalue\tlabel"]
    for s in specs:
        if s["status"] != "ok":
            continue
        for seq, data in enumerate(s["sample_updates"]):
            if data.startswith(PREFIX):
                kind = "encodeType"
            elif data.startswith(b"EIP712Domain("):
                kind = "domain-type"
            elif data == DOMAIN_NAME:
                kind = "domain-name"
            elif data == DOMAIN_VERSION:
                kind = "domain-version"
            elif data[:2] == b"\x19\x01":
                kind = "final-preimage"
            elif len(data) == 32 * (len(s["fields"]) + 1) or len(data) == 160:
                kind = "struct-words"
            else:
                kind = "field-or-domain-word"
            ups.append("\t".join(map(str, (s["name"], "%#x" % s["wrapper"], seq, len(data), data[:48].hex(), kind))))
        for fname, labs in sorted(s["enums"].items()):
            for value, lab in enumerate(labs):
                sels.append("\t".join(map(str, (s["name"], "%#x" % s["wrapper"], fname, value, lab.decode()))))
    (out / "updates.tsv").write_text("\n".join(ups) + "\n")
    (out / "selectors.tsv").write_text("\n".join(sels) + "\n")
    neg = ["control\tdetail\tresult"]
    for n, d, x in negatives:
        neg.append("%s\t%s\t%s" % (n, d, "equivalent" if x == "equivalent" else ("detected" if x else "MISSED")))
    (out / "negatives.tsv").write_text("\n".join(neg) + "\n")
    (out / "equivalent-mutants.tsv").write_text("mutant\taddress\treason\n" + "".join("%s\t%s\t%s\n" % row for row in equivalent))
    detected = sum(1 for _, _, x in negatives if x is True)
    summary = dict(actions_found=len(specs), actions_resolved=sum(1 for s in specs if s["status"] == "ok"),
                   unresolved=sorted((s.get("name") or "%#x" % s["wrapper"]) + ":" + s["status"] for s in specs if s["status"] != "ok"),
                   labels=[v.decode() for v in labels], **stats)
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    (out / "measure.json").write_text(json.dumps(dict(cases=stats["cases"], negative_controls=len(negatives),
                                                      negative_detected=detected, equivalent=len(equivalent)), indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, sort_keys=True)[:600])
    print("negatives", detected, "+", len(equivalent), "equivalent /", len(negatives))


if __name__ == "__main__":
    main()
