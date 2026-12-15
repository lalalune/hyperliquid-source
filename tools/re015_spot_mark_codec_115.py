#!/usr/bin/env python3
"""Reconstruct the node #115 three-name Spot/Mark/ExternalPerp codec and prove it.

The producer authenticates the #115 capture, locates six selected bodies by
their unwind (FDE) extents, and runs each body's original machine code in a
small interpreter for the fixed x86-64 instruction subset those bodies use.
Every interpreted result is compared with an independent pure-Python
reconstruction: a msgpack fixstr writer (three serializer copies, including
the two capacity-reserve branches of each arm and the out-of-range tag
fall-through) and an exact-name classifier (three visitor copies).  The
variant-name pool each visitor passes to its unknown-variant callee is decoded
from RELATIVE relocations.  Deliberately wrong reconstructions are run
through the same comparison and must be caught.

Only the standard library and the repository's shared ELF/unwind parsers are
used.  The capture is never executed; no external program is invoked.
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

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA115 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MASK = (1 << 64) - 1

NAMES = (b'Spot', b'Mark', b'ExternalPerp')
# &[&str; 3] entries passed to the unknown-variant callee (one per copy family)
VARIANT_POOLS = (0x642d150, 0x6479be0, 0x64a7c68)

# Selected bodies: (role, entry VA).  Entries are FDE starts; the producer
# rejects the input if any entry is not an exact FDE start.
SERIALIZERS = (0x22e3810, 0x3d4d420, 0x5361090)
VISITORS_TAGGED = (0x22e20d0, 0x3d47cb0, 0x535bee0)   # writes word 0x09 | tag << 8
FUNCTIONS = ([('serializer', va) for va in SERIALIZERS]
             + [('visitor_tagged', va) for va in VISITORS_TAGGED])

# Interpreter memory regions (outside every mapped section of the capture).
IN_BASE = 0x1000_0000
OUT_BASE = 0x2000_0000
VEC_BASE = 0x3000_0000
DATA_BASE = 0x4000_0000
STACK_TOP = 0x7f00_0000
RETURN_SENTINEL = 0xdead_0000
ERR_SENTINEL = 0xe770_0000_0000_0001
OK_WORD = 0x8000000000000004


class Reject(Exception):
    pass


def _exact_int(value, lo, hi, what):
    if type(value) is not int or not lo <= value <= hi:
        raise Reject('%s is not an exact integer in range' % what)
    return value


def _exact_bool(value, what):
    if type(value) is not bool:
        raise Reject('%s is not an exact boolean' % what)
    return value


def _exact_bytes(value, what):
    if type(value) is not bytes:
        raise Reject('%s is not exact bytes' % what)
    return value


def _exact_str(value, what):
    if type(value) is not str:
        raise Reject('%s is not an exact string' % what)
    return value


def _same(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, tuple):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    return a == b


def _names_snapshot():
    if type(NAMES) is not tuple or not NAMES:
        raise Reject('name table is not an exact tuple')
    for n in NAMES:
        _exact_bytes(n, 'name')
        if not n:
            raise Reject('name table holds an empty name')
    if len(set(NAMES)) != len(NAMES):
        raise Reject('name table holds duplicate names')
    return NAMES


_OPS = frozenset(('add', 'or', 'sub', 'xor', 'and', 'cmp', 'test', 'mov', 'lea', 'movsxd', 'movzx8',
                  'je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jmp', 'jmpind', 'call', 'inc', 'push',
                  'pop', 'ret', 'movimm'))
_BRANCH_OPS = frozenset(('je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jmp', 'call'))
_KINDS = frozenset(('visitor_tagged', 'visitor_result'))


def _rm_snapshot(rm):
    if type(rm) is not tuple or not rm:
        raise Reject('operand record is not an exact tuple')
    if rm[0] == 'reg':
        if len(rm) != 2:
            raise Reject('register operand record has the wrong shape')
        _exact_int(rm[1], 0, 15, 'register index')
        return rm
    if rm[0] == 'mem':
        if len(rm) != 6:
            raise Reject('memory operand record has the wrong shape')
        _, base, index, scale, disp, riprel = rm
        if base is not None:
            _exact_int(base, 0, 15, 'base register')
        if index is not None:
            _exact_int(index, 0, 15, 'index register')
        if type(scale) is not int or scale not in (1, 2, 4, 8):
            raise Reject('operand scale is not an exact scale')
        _exact_int(disp, -(1 << 63), MASK, 'operand displacement')
        _exact_bool(riprel, 'rip-relative flag')
        return rm
    raise Reject('operand record has an unknown kind')


def _insn_snapshot(ins):
    if type(ins) is not Insn:
        raise Reject('instruction record is not an Insn')
    _exact_int(ins.va, 0, MASK, 'instruction address')
    _exact_int(ins.length, 1, 16, 'instruction length')
    _exact_bytes(ins.raw, 'instruction bytes')
    if len(ins.raw) != ins.length:
        raise Reject('instruction bytes do not match the instruction length')
    if type(ins.op) is not str or ins.op not in _OPS:
        raise Reject('instruction operation is not a known operation')
    _exact_bool(ins.w, 'instruction width flag')
    if type(ins.size) is not int or ins.size not in (1, 2, 4, 8):
        raise Reject('instruction size is not an exact width')
    if ins.mem is not None:
        raise Reject('instruction record holds a memory field')
    if ins.reg is not None:
        _exact_int(ins.reg, 0, 15, 'instruction register')
    if ins.rm is not None:
        _rm_snapshot(ins.rm)
    if ins.imm is not None:
        _exact_int(ins.imm, -(1 << 63), MASK, 'instruction immediate')
    if ins.target is not None:
        _exact_int(ins.target, 0, MASK, 'instruction target')
    if ins.ext is not None and ins.ext not in ('imm', 'to_reg', 'to_rm'):
        raise Reject('instruction extension is not a known form')
    if ins.op in _BRANCH_OPS and ins.target is None:
        raise Reject('branch instruction has no target')
    if ins.op in ('push', 'pop', 'movimm') and ins.reg is None:
        raise Reject('instruction has no register')
    if ins.op == 'movimm' and ins.imm is None:
        raise Reject('immediate instruction has no immediate')
    if ins.op in ('add', 'or', 'sub', 'xor', 'and', 'cmp', 'test', 'mov'):
        if ins.ext is None or ins.rm is None:
            raise Reject('arithmetic instruction has no operand form')
        if ins.ext == 'imm' and ins.imm is None:
            raise Reject('immediate instruction has no immediate')
        if ins.ext in ('to_reg', 'to_rm') and ins.reg is None:
            raise Reject('arithmetic instruction has no register')
    if ins.op == 'lea' and (ins.reg is None or ins.rm is None or ins.rm[0] != 'mem'):
        raise Reject('lea instruction has no memory operand')
    if ins.op in ('movsxd', 'movzx8') and (ins.reg is None or ins.rm is None):
        raise Reject('extension instruction has no operand')
    if ins.op in ('inc', 'jmpind') and ins.rm is None:
        raise Reject('instruction has no operand')
    return ins


def _section_snapshot(sec, data_len):
    if type(sec) is not dict or set(sec) != {'name', 'type', 'flags', 'address', 'offset', 'size'}:
        raise Reject('section record has the wrong shape')
    _exact_str(sec['name'], 'section name')
    _exact_int(sec['type'], 0, (1 << 32) - 1, 'section type')
    _exact_int(sec['flags'], 0, MASK, 'section flags')
    _exact_int(sec['address'], 0, MASK, 'section address')
    _exact_int(sec['offset'], 0, MASK, 'section offset')
    _exact_int(sec['size'], 0, MASK, 'section size')
    if sec['address'] + sec['size'] > (1 << 64):
        raise Reject('section range overflows')
    if sec['type'] != 8 and sec['offset'] + sec['size'] > data_len:
        raise Reject('section range leaves the capture')
    return sec


def _image_snapshot(image):
    for attr in ('data', 'secs', 'rela'):
        if not hasattr(image, attr):
            raise Reject('image record is missing %s' % attr)
    _exact_bytes(image.data, 'image data')
    if type(image.secs) is not list:
        raise Reject('image sections are not an exact list')
    for sec in image.secs:
        _section_snapshot(sec, len(image.data))
    _section_snapshot(image.rela, len(image.data))
    if image.rela['type'] != 4 or image.rela['name'] != '.rela.dyn':
        raise Reject('image relocation section is not .rela.dyn')
    return image


def _stub_key_snapshot(key):
    if type(key) is int:
        return _exact_int(key, 0, MASK, 'stub target')
    if type(key) is tuple and len(key) == 2 and key[0] == 'slot':
        _exact_int(key[1], 0, MASK, 'stub slot')
        return key
    raise Reject('stub key has the wrong shape')


def _stubs_snapshot(stubs):
    if type(stubs) is not dict:
        raise Reject('stub table is not an exact dict')
    for key, fn in stubs.items():
        _stub_key_snapshot(key)
        if not callable(fn):
            raise Reject('stub entry is not callable')
    return stubs


def _args_snapshot(args):
    if type(args) is not tuple or len(args) != 5:
        raise Reject('call arguments are not an exact 5-tuple')
    for a in args:
        _exact_int(a, 0, MASK, 'call argument')
    return args


def _machine_snapshot(machine):
    for attr in ('image', 'stubs', 'regs', 'mem', 'zf', 'cf', 'calls', 'trace'):
        if not hasattr(machine, attr):
            raise Reject('machine record is missing %s' % attr)
    _image_snapshot(machine.image)
    _stubs_snapshot(machine.stubs)
    if type(machine.regs) is not dict or set(machine.regs) != set(range(16)):
        raise Reject('register record has the wrong shape')
    for v in machine.regs.values():
        _exact_int(v, 0, MASK, 'register word')
    if type(machine.mem) is not dict:
        raise Reject('scratch memory record has the wrong shape')
    for a, v in machine.mem.items():
        _exact_int(a, 0x1000_0000, 0x7fff_ffff, 'scratch address')
        _exact_int(v, 0, 0xff, 'scratch byte')
    _exact_bool(machine.zf, 'zero flag')
    _exact_bool(machine.cf, 'carry flag')
    if type(machine.calls) is not list:
        raise Reject('call record has the wrong shape')
    for call in machine.calls:
        if type(call) is not tuple or len(call) != 3:
            raise Reject('call record has the wrong shape')
        _exact_int(call[0], 0, MASK, 'call site')
        _stub_key_snapshot(call[1])
        _args_snapshot(call[2])
    if type(machine.trace) is not list:
        raise Reject('trace record has the wrong shape')
    for pc in machine.trace:
        _exact_int(pc, 0, MASK, 'trace address')
    return machine


def _machine_state(machine):
    return (dict(machine.regs), dict(machine.mem), (machine.zf, machine.cf),
            list(machine.calls), list(machine.trace))


def _machine_restore(machine, state):
    machine.regs, machine.mem = dict(state[0]), dict(state[1])
    machine.zf, machine.cf = state[2]
    machine.calls, machine.trace = list(state[3]), list(state[4])


def _ser_args(tag, cap, length):
    _exact_int(tag, 0, 0xff, 'serializer tag')
    _exact_int(cap, 0, MASK, 'vector capacity')
    _exact_int(length, 0, cap, 'vector length')
    return tag, cap, length


def _visitor_args(text, pool):
    _exact_bytes(text, 'visitor input')
    if len(text) > 32:
        raise Reject('visitor input exceeds the padded input window')
    _exact_int(pool, 0, MASK, 'variant pool')
    return text, pool


def _outcome2_snapshot(outcome, kind):
    if type(kind) is not str or kind not in _KINDS:
        raise Reject('visitor kind is not a known kind')
    if type(outcome) is not tuple or len(outcome) != 2:
        raise Reject('visitor outcome has the wrong shape')
    status, value = outcome
    if status == 'ok':
        if kind == 'visitor_tagged':
            if type(value) is not int or value not in tuple(0x09 | (t << 8) for t in range(len(_names_snapshot()))):
                raise Reject('tagged visitor outcome is not a variant word')
        else:
            _exact_int(value, 0, len(_names_snapshot()) - 1, 'result visitor tag')
    elif status == 'err':
        if value is not None:
            raise Reject('error visitor outcome carries a value')
    else:
        raise Reject('visitor outcome status is not known')
    return outcome


def _rows_snapshot(header, rows):
    if type(header) not in (tuple, list) or not header:
        raise Reject('table header has the wrong shape')
    for h in header:
        _exact_str(h, 'table header cell')
    if type(rows) is not list:
        raise Reject('table rows are not an exact list')
    for row in rows:
        if type(row) not in (tuple, list) or len(row) != len(header):
            raise Reject('table row has the wrong shape')
        for cell in row:
            if type(cell) is int:
                _exact_int(cell, -(1 << 63), MASK, 'table cell')
            else:
                _exact_str(cell, 'table cell')
    return rows


def _json_snapshot(value):
    if value is None or type(value) is bool or type(value) is str:
        return value
    if type(value) is int:
        return _exact_int(value, -(1 << 63), MASK, 'summary integer')
    if type(value) is list:
        for item in value:
            _json_snapshot(item)
        return value
    if type(value) is dict:
        for k, v in value.items():
            _exact_str(k, 'summary key')
            _json_snapshot(v)
        return value
    raise Reject('summary value is not an exact JSON value')


def u64(x):
    _exact_int(x, -(1 << 63), (1 << 65) - 1, 'machine word')
    return x & MASK


def sx(value, bits):
    _exact_int(value, -(1 << 63), (1 << 65) - 1, 'sign-extended value')
    if type(bits) is not int or bits not in (8, 16, 32, 64):
        raise Reject('sign-extension width is not an exact width')
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class Image:
    def __init__(self, data):
        _exact_bytes(data, 'image data')
        self.data = data
        try:
            sections = elf_index.sections(data)
        except (ValueError, struct.error) as exc:
            raise Reject('capture sections do not parse: %s' % exc)
        if type(sections) is not list:
            raise Reject('section table is not an exact list')
        for s in sections:
            _section_snapshot(s, len(data))
        self.secs = [s for s in sections if s['type'] != 8 and s['address']]
        rela = [s for s in sections if s['type'] == 4 and s['name'] == '.rela.dyn']
        if len(rela) != 1:
            raise Reject('expected one .rela.dyn')
        self.rela = rela[0]
        _image_snapshot(self)

    def section_of(self, va):
        _exact_int(va, 0, MASK, 'section address')
        _image_snapshot(self)
        hits = [s for s in self.secs if s['address'] <= va < s['address'] + s['size']]
        if len(hits) != 1:
            raise Reject('VA 0x%x is not in exactly one file-backed section' % va)
        return hits[0]

    def read(self, va, n):
        _exact_int(va, 0, MASK, 'read address')
        _exact_int(n, 1, MASK, 'read length')
        if va + n > (1 << 64):
            raise Reject('read range overflows at 0x%x' % va)
        s = self.section_of(va)
        if va + n > s['address'] + s['size']:
            raise Reject('read crosses section end at 0x%x' % va)
        off = s['offset'] + va - s['address']
        out = self.data[off:off + n]
        if type(out) is not bytes or len(out) != n:
            raise Reject('read at 0x%x is truncated' % va)
        return out

    def relative_addends(self, wanted):
        _image_snapshot(self)
        if type(wanted) not in (set, frozenset):
            raise Reject('wanted relocations are not an exact set')
        wanted = frozenset(_exact_int(w, 0, MASK, 'wanted relocation') for w in wanted)
        out = {}
        base, size = self.rela['offset'], self.rela['size']
        if size % 24:
            raise Reject('relocation section holds a truncated record')
        for pos in range(base, base + size, 24):
            r_off, r_info, r_add = struct.unpack_from('<QQq', self.data, pos)
            if r_off in wanted and (r_info & 0xffffffff) == 8:
                if r_off in out:
                    raise Reject('duplicate relocation at 0x%x' % r_off)
                out[r_off] = (pos, r_add)
        return out


REG64 = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
         'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')


class Insn:
    __slots__ = ('va', 'length', 'raw', 'op', 'w', 'size', 'reg', 'rm', 'mem', 'imm', 'target', 'ext')

    def __init__(self, **kw):
        if set(kw) - set(self.__slots__):
            raise Reject('instruction record holds an unknown field')
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
        _insn_snapshot(self)


def decode(image, va):
    """Decode one instruction of the supported subset; raise Reject otherwise."""
    _exact_int(va, 0, MASK, 'decode address')
    _image_snapshot(image)
    try:
        ins = _decode_fresh(image, va)
    except (IndexError, struct.error, ValueError, TypeError, AttributeError, KeyError) as exc:
        raise Reject('truncated instruction at 0x%x: %s' % (va, exc))
    _insn_snapshot(ins)
    if ins.va != va or image.read(va, ins.length) != ins.raw:
        raise Reject('decoded instruction at 0x%x is corrupt' % va)
    return ins


def _decode_fresh(image, va):
    raw = image.read(va, 16)
    i = 0
    opsize16 = False
    if raw[i] == 0x66:
        opsize16 = True
        i += 1
    rex = 0
    if 0x40 <= raw[i] <= 0x4f:
        rex = raw[i]
        i += 1
    w = bool(rex & 8)
    rex_r, rex_x, rex_b = (rex >> 2) & 1, (rex >> 1) & 1, rex & 1
    op = raw[i]
    i += 1
    two = False
    if op == 0x0f:
        op = 0x0f00 | raw[i]
        i += 1
        two = True
    size = 8 if w else (2 if opsize16 else 4)

    def modrm():
        nonlocal i
        m = raw[i]
        i += 1
        mod, reg, rm = m >> 6, ((m >> 3) & 7) | (rex_r << 3), m & 7
        if mod == 3:
            return reg, ('reg', rm | (rex_b << 3)), (m >> 3) & 7
        base = index = None
        scale = 1
        disp = 0
        riprel = False
        if rm == 4:
            sib = raw[i]
            i += 1
            scale = 1 << (sib >> 6)
            idx = ((sib >> 3) & 7) | (rex_x << 3)
            index = None if idx == 4 else idx
            b = sib & 7
            if b == 5 and mod == 0:
                disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
                i += 4
            else:
                base = b | (rex_b << 3)
        elif rm == 5 and mod == 0:
            riprel = True
            disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
            i += 4
        else:
            base = rm | (rex_b << 3)
        if mod == 1:
            disp = sx(raw[i], 8)
            i += 1
        elif mod == 2:
            disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
            i += 4
        return reg, ('mem', base, index, scale, disp, riprel), (m >> 3) & 7

    def imm(n):
        nonlocal i
        v = int.from_bytes(raw[i:i + n], 'little')
        i += n
        return v

    kw = dict(va=va, w=w, size=size)
    if not two and op in (0x01, 0x03, 0x09, 0x0b, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x85, 0x89, 0x8b, 0x88, 0x8d, 0x63):
        reg, rm, _ = modrm()
        names = {0x01: 'add', 0x03: 'add', 0x09: 'or', 0x0b: 'or', 0x29: 'sub', 0x2b: 'sub', 0x31: 'xor', 0x33: 'xor',
                 0x39: 'cmp', 0x3b: 'cmp', 0x85: 'test', 0x89: 'mov', 0x8b: 'mov', 0x88: 'mov', 0x8d: 'lea', 0x63: 'movsxd'}
        to_reg = op in (0x03, 0x0b, 0x2b, 0x33, 0x3b, 0x8b, 0x8d, 0x63)
        if op == 0x88:
            kw['size'] = 1
        if op == 0x63:
            if not w:
                raise Reject('movsxd without REX.W at 0x%x' % va)
        kw.update(op=names[op], reg=reg, rm=rm, ext='to_reg' if to_reg else 'to_rm')
    elif not two and op in (0x83, 0x81):
        reg, rm, sub = modrm()
        names = {0: 'add', 1: 'or', 4: 'and', 5: 'sub', 6: 'xor', 7: 'cmp'}
        if sub not in names:
            raise Reject('unsupported group-1 form at 0x%x' % va)
        v = sx(imm(1), 8) if op == 0x83 else sx(imm(4), 32)
        kw.update(op=names[sub], rm=rm, imm=v, ext='imm')
    elif not two and 0xb8 <= op <= 0xbf:
        r = (op - 0xb8) | (rex_b << 3)
        v = imm(8) if w else imm(4)
        kw.update(op='movimm', reg=r, imm=v, size=8 if w else 4)
    elif not two and 0xb0 <= op <= 0xb7:
        if not rex and op >= 0xb4:
            raise Reject('legacy high-byte register at 0x%x' % va)
        kw.update(op='movimm', reg=(op - 0xb0) | (rex_b << 3), imm=imm(1), size=1)
    elif not two and op in (0xc6, 0xc7):
        reg, rm, sub = modrm()
        if sub != 0:
            raise Reject('unsupported c6/c7 form at 0x%x' % va)
        if op == 0xc6:
            kw.update(op='mov', rm=rm, imm=imm(1), size=1, ext='imm')
        else:
            n = 2 if opsize16 else 4
            v = imm(n)
            if w:
                v = u64(sx(v, 32))
            kw.update(op='mov', rm=rm, imm=v, ext='imm')
    elif two and op == 0x0fb6:
        reg, rm, _ = modrm()
        kw.update(op='movzx8', reg=reg, rm=rm)
    elif not two and op in (0x74, 0x75, 0x72, 0x73, 0x76, 0x77, 0xeb):
        rel = sx(imm(1), 8)
        kw.update(op={0x74: 'je', 0x75: 'jne', 0x72: 'jb', 0x73: 'jae', 0x76: 'jbe', 0x77: 'ja', 0xeb: 'jmp'}[op])
        kw['target'] = va + i + rel
    elif two and op in (0x0f84, 0x0f85, 0x0f82, 0x0f83, 0x0f86, 0x0f87):
        rel = sx(imm(4), 32)
        kw.update(op={0x0f84: 'je', 0x0f85: 'jne', 0x0f82: 'jb', 0x0f83: 'jae', 0x0f86: 'jbe', 0x0f87: 'ja'}[op])
        kw['target'] = va + i + rel
    elif not two and op in (0xe8, 0xe9):
        rel = sx(imm(4), 32)
        kw.update(op='call' if op == 0xe8 else 'jmp')
        kw['target'] = va + i + rel
    elif not two and op == 0xff:
        reg, rm, sub = modrm()
        if sub == 4:
            kw.update(op='jmpind', rm=rm, size=8)
        elif sub == 0:
            kw.update(op='inc', rm=rm)
        else:
            raise Reject('unsupported ff form at 0x%x' % va)
    elif not two and 0x50 <= op <= 0x57:
        kw.update(op='push', reg=(op - 0x50) | (rex_b << 3))
    elif not two and 0x58 <= op <= 0x5f:
        kw.update(op='pop', reg=(op - 0x58) | (rex_b << 3))
    elif not two and op == 0xc3:
        kw.update(op='ret')
    else:
        raise Reject('unsupported opcode 0x%x at 0x%x' % (op, va))
    kw['length'] = i
    kw['raw'] = bytes(raw[:i])
    if kw.get('rm') and kw['rm'][0] == 'mem' and kw['rm'][5]:
        kw['rm'] = ('mem', None, None, 1, va + i + kw['rm'][4], True)
    return Insn(**kw)


class Machine:
    """Interpreter for the decoded subset.  Flags kept: ZF and CF."""

    def __init__(self, image, stubs):
        _image_snapshot(image)
        _stubs_snapshot(stubs)
        self.image = image
        self.stubs = stubs
        self.regs = {n: 0 for n in range(16)}
        self.mem = {}
        self.zf = self.cf = False
        self.calls = []
        self.trace = []
        _machine_snapshot(self)

    def load(self, addr, n):
        _exact_int(addr, 0, MASK, 'load address')
        if type(n) is not int or n not in (1, 2, 4, 8):
            raise Reject('load width is not an exact width')
        if addr + n > (1 << 64):
            raise Reject('load range overflows at 0x%x' % addr)
        out = bytearray()
        for k in range(n):
            a = addr + k
            if a in self.mem:
                out.append(_exact_int(self.mem[a], 0, 0xff, 'scratch byte'))
            elif a < 0x1000_0000 or a >= 0x8000_0000:
                out += self.image.read(a, 1)
            else:
                raise Reject('read of unset scratch byte 0x%x' % a)
        return int.from_bytes(out, 'little')

    def store(self, addr, value, n):
        _exact_int(addr, 0, MASK, 'store address')
        if type(n) is not int or n not in (1, 2, 4, 8):
            raise Reject('store width is not an exact width')
        _exact_int(value, 0, (1 << (8 * n)) - 1, 'stored word')
        if not (0x1000_0000 <= addr and addr + n <= 0x8000_0000):
            raise Reject('store outside scratch memory at 0x%x' % addr)
        for k, b in enumerate(value.to_bytes(n, 'little')):
            self.mem[addr + k] = b

    def ea(self, rm):
        _rm_snapshot(rm)
        if rm[0] != 'mem':
            raise Reject('effective address operand is not a memory operand')
        _, base, index, scale, disp, riprel = rm
        if riprel:
            return disp
        a = disp
        if base is not None:
            a += _exact_int(self.regs[base], 0, MASK, 'register word')
        if index is not None:
            a += _exact_int(self.regs[index], 0, MASK, 'register word') * scale
        return u64(a)

    def get(self, rm, size):
        _rm_snapshot(rm)
        if type(size) is not int or size not in (1, 2, 4, 8):
            raise Reject('operand width is not an exact width')
        if rm[0] == 'reg':
            return _exact_int(self.regs[rm[1]], 0, MASK, 'register word') & ((1 << (8 * size)) - 1)
        return self.load(self.ea(rm), size)

    def put(self, rm, value, size):
        _rm_snapshot(rm)
        if type(size) is not int or size not in (1, 2, 4, 8):
            raise Reject('operand width is not an exact width')
        _exact_int(value, 0, (1 << 65) - 1, 'operand word')
        value &= (1 << (8 * size)) - 1
        if rm[0] == 'reg':
            r = rm[1]
            _exact_int(self.regs[r], 0, MASK, 'register word')
            if size >= 4:
                self.regs[r] = value  # 32-bit writes zero-extend
            else:
                keep = MASK ^ ((1 << (8 * size)) - 1)
                self.regs[r] = (self.regs[r] & keep) | value
        else:
            self.store(self.ea(rm), value, size)

    def setflags(self, result, size, cf=False):
        if type(size) is not int or size not in (1, 2, 4, 8):
            raise Reject('flag width is not an exact width')
        _exact_int(result, 0, (1 << 65) - 1, 'flag result')
        _exact_bool(cf, 'carry flag')
        m = (1 << (8 * size)) - 1
        self.zf = (result & m) == 0
        self.cf = cf

    def run(self, entry, limit=400):
        _exact_int(entry, 0, MASK, 'entry address')
        _exact_int(limit, 0, MASK, 'step limit')
        _machine_snapshot(self)
        self.regs[4] = STACK_TOP
        self.regs[4] -= 8
        self.store(self.regs[4], RETURN_SENTINEL, 8)
        pc = entry
        for _ in range(limit):
            ins = decode(self.image, pc)
            self.trace.append(pc)
            nxt = pc + ins.length
            op, size = ins.op, ins.size
            m = (1 << (8 * size)) - 1
            if op in ('add', 'sub', 'cmp', 'xor', 'or', 'and', 'test'):
                if ins.ext == 'imm':
                    a, b, dst = self.get(ins.rm, size), ins.imm & m, ins.rm
                elif ins.ext == 'to_reg':
                    a, b, dst = self.regs[ins.reg] & m, self.get(ins.rm, size), ('reg', ins.reg)
                else:
                    a, b, dst = self.get(ins.rm, size), self.regs[ins.reg] & m, ins.rm
                if op == 'add':
                    r = a + b
                    self.setflags(r, size, r > m)
                    self.put(dst, r, size)
                elif op in ('sub', 'cmp'):
                    r = (a - b) & m
                    self.setflags(r, size, a < b)
                    if op == 'sub':
                        self.put(dst, r, size)
                elif op == 'test':
                    self.setflags(a & b, size)
                else:
                    r = {'xor': a ^ b, 'or': a | b, 'and': a & b}[op]
                    self.setflags(r, size)
                    self.put(dst, r, size)
            elif op == 'mov':
                if ins.ext == 'imm':
                    self.put(ins.rm, ins.imm, size)
                elif ins.ext == 'to_reg':
                    self.put(('reg', ins.reg), self.get(ins.rm, size), size)
                else:
                    self.put(ins.rm, self.regs[ins.reg], size)
            elif op == 'movimm':
                self.put(('reg', ins.reg), ins.imm, max(size, 4) if size != 1 else 1)
            elif op == 'lea':
                self.put(('reg', ins.reg), self.ea(ins.rm), size)
            elif op == 'movsxd':
                self.regs[ins.reg] = u64(sx(self.get(ins.rm, 4), 32))
            elif op == 'movzx8':
                self.put(('reg', ins.reg), self.get(ins.rm, 1), size)
            elif op == 'inc':
                r = (self.get(ins.rm, size) + 1) & m
                self.zf = r == 0
                self.put(ins.rm, r, size)
            elif op in ('je', 'jne', 'jb', 'jae', 'jbe', 'ja'):
                take = {'je': self.zf, 'jne': not self.zf, 'jb': self.cf, 'jae': not self.cf,
                        'jbe': self.cf or self.zf, 'ja': not (self.cf or self.zf)}[op]
                if take:
                    nxt = ins.target
            elif op == 'jmp':
                nxt = ins.target
            elif op == 'jmpind':
                nxt = self.get(ins.rm, 8)
            elif op == 'push':
                _exact_int(self.regs[4], 0, MASK, 'stack pointer')
                _exact_int(self.regs[ins.reg], 0, MASK, 'register word')
                new_rsp = self.regs[4] - 8
                if not (0x1000_0000 <= new_rsp and new_rsp + 8 <= 0x8000_0000):
                    raise Reject('push outside scratch memory at 0x%x' % new_rsp)
                self.regs[4] = new_rsp
                self.store(self.regs[4], self.regs[ins.reg], 8)
            elif op == 'pop':
                _exact_int(self.regs[4], 0, MASK, 'stack pointer')
                loaded = self.load(self.regs[4], 8)
                self.regs[ins.reg] = loaded
                self.regs[4] = _exact_int(self.regs[4] + 8, 0, MASK, 'stack pointer')
            elif op == 'call':
                _stub_key_snapshot(ins.target)
                if ins.target not in self.stubs:
                    raise Reject('call to unmodelled target 0x%x at 0x%x' % (ins.target, pc))
                args = _args_snapshot(tuple(self.regs[r] for r in (7, 6, 2, 1, 8)))
                state = _machine_state(self)
                self.calls.append((pc, ins.target, args))
                try:
                    returned = self.stubs[ins.target](self, args)
                    _exact_int(returned, 0, MASK, 'stub return word')
                    self.regs[0] = returned
                    for r in (1, 2, 6, 7, 8, 9, 10, 11):
                        self.regs[r] = 0x5c5c_5c5c_5c5c_5c5c  # caller-saved clobber
                    _machine_snapshot(self)
                except Reject:
                    _machine_restore(self, state)
                    raise
            elif op == 'ret':
                target = self.load(self.regs[4], 8)
                self.regs[4] += 8
                if target == RETURN_SENTINEL:
                    if self.regs[4] != STACK_TOP:
                        raise Reject('unbalanced stack at return 0x%x' % pc)
                    return
                raise Reject('return to unexpected address at 0x%x' % pc)
            else:
                raise Reject('no semantics for %s' % op)
            pc = nxt
        raise Reject('step limit reached')


def grow_stub(machine, args):
    _machine_snapshot(machine)
    vec, length, additional, align, elem = _args_snapshot(args)
    if (align, elem) != (1, 1):
        raise Reject('unexpected element layout in grow call')
    cap = machine.load(vec, 8)
    new_cap = max(cap * 2, length + additional, 8)
    _exact_int(new_cap, 0, MASK, 'grown capacity')
    machine.store(vec, new_cap, 8)
    return 0


def error_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args)
    return ERR_SENTINEL


def callee_of(image, entry, end):
    """Every direct call target inside [entry, end) by linear decode."""
    _exact_int(entry, 0, MASK, 'body entry')
    _exact_int(end, 0, MASK, 'body end')
    if end < entry:
        raise Reject('body end precedes its entry')
    _image_snapshot(image)
    out = []
    pc = entry
    while pc < end:
        if image.read(pc, 1) == b'\xcc':
            break
        ins = decode(image, pc)
        if ins.op == 'call':
            out.append((pc, ins.target))
        pc += ins.length
    return out


def linear(image, entry, end):
    _exact_int(entry, 0, MASK, 'body entry')
    _exact_int(end, 0, MASK, 'body end')
    if end < entry:
        raise Reject('body end precedes its entry')
    _image_snapshot(image)
    rows = []
    pc = entry
    while pc < end:
        if image.read(pc, 1) == b'\xcc':
            if any(b != 0xcc for b in image.read(pc, end - pc)):
                raise Reject('non-int3 bytes after the body of 0x%x' % entry)
            break
        ins = decode(image, pc)
        rows.append(ins)
        pc += ins.length
    if pc > end:
        raise Reject('decode overran the FDE of 0x%x' % entry)
    return rows


# ---------------------------------------------------------------- reconstruction

def recon_tag_name(tag):
    """Arm selection of the serializers: 0 -> Spot, 1 -> Mark, any other byte -> ExternalPerp."""
    _exact_int(tag, 0, 0xff, 'serializer tag')
    names = _names_snapshot()
    return names[tag] if tag < 2 else names[2]


def recon_serialize(tag, cap, length):
    """Reconstruction of the serializer: msgpack fixstr of the arm's name appended to a Vec<u8>.

    Returns (appended bytes, grow calls as (length, additional), final length, result word).
    """
    _ser_args(tag, cap, length)
    name = recon_tag_name(tag)
    grows = []
    if cap == length:
        grows.append((length, 1))
        cap = max(cap * 2, length + 1, 8)
    length += 1
    if cap - length < len(name):
        grows.append((length, len(name)))
        cap = max(cap * 2, length + len(name), 8)
    length += len(name)
    _exact_int(cap, 0, MASK, 'grown capacity')
    _exact_int(length, 0, MASK, 'final length')
    return bytes([0xa0 | len(name)]) + name, grows, length, OK_WORD


def recon_classify(text):
    """Exact byte-for-byte match against the three names; declaration order is the tag."""
    _exact_bytes(text, 'classified text')
    names = _names_snapshot()
    return names.index(text) if text in names else None


def recon_visitor_tagged(text):
    tag = recon_classify(text)
    if tag is None:
        return _outcome2_snapshot(('err', None), 'visitor_tagged')
    return _outcome2_snapshot(('ok', 0x09 | (tag << 8)), 'visitor_tagged')


# Deliberately wrong reconstructions (negative controls).
def wrong_prefix(text):
    _exact_bytes(text, 'classified text')
    for k, n in enumerate(_names_snapshot()):
        if text[:len(n)] == n:
            return k
    return None


def wrong_casefold(text):
    _exact_bytes(text, 'classified text')
    low = [n.lower() for n in _names_snapshot()]
    return low.index(text.lower()) if text.lower() in low else None


def wrong_swap(text):
    _exact_bytes(text, 'classified text')
    t = recon_classify(text)
    return {0: 1, 1: 0}.get(t, t)


def wrong_first8(text):
    """Compares only the first qword of ExternalPerp (drops the dword at +8)."""
    _exact_bytes(text, 'classified text')
    for k, n in enumerate(_names_snapshot()):
        if len(text) == len(n) and text[:8] == n[:8]:
            return k
    return None


def wrong_length_free(text):
    """Accepts a four-byte name prefix of any length >= 4 (drops the length gate)."""
    _exact_bytes(text, 'classified text')
    if len(text) >= 4 and text[:4] in _names_snapshot()[:2]:
        return _names_snapshot().index(text[:4])
    return recon_classify(text)


def wrong_serialize_no_reserve(tag, cap, length):
    data, grows, end, word = recon_serialize(tag, cap, length)
    return data, [g for g in grows if g[1] == 1], end, word


def wrong_serialize_marker(tag, cap, length):
    data, grows, end, word = recon_serialize(tag, cap, length)
    name = recon_tag_name(tag)
    return bytes([0xd9, len(name)]) + name, grows, end + 1, word


def wrong_serialize_strict(tag, cap, length):
    _ser_args(tag, cap, length)
    name = recon_tag_name(tag)
    grows = []
    if cap == length:
        grows.append((length, 1))
        cap = max(cap * 2, length + 1, 8)
    length += 1
    if cap - length <= len(name):
        grows.append((length, len(name)))
    return bytes([0xa0 | len(name)]) + name, grows, length + len(name), OK_WORD


def wrong_serialize_range(tag, cap, length):
    """Treats tags above 2 as Spot (a range-checked jump table) instead of the ExternalPerp fall-through."""
    _ser_args(tag, cap, length)
    return recon_serialize(tag if tag < 3 else 0, cap, length)


# ---------------------------------------------------------------- interpretation drivers

def run_serializer(image, entry, stubs, tag, cap, length):
    _image_snapshot(image)
    _exact_int(entry, 0, MASK, 'serializer entry')
    _stubs_snapshot(stubs)
    _ser_args(tag, cap, length)
    m = Machine(image, stubs)
    m.store(OUT_BASE, 0x1111_1111_1111_1111, 8)
    m.store(IN_BASE, tag, 1)
    m.store(VEC_BASE, cap, 8)
    m.store(VEC_BASE + 8, DATA_BASE, 8)
    m.store(VEC_BASE + 16, length, 8)
    m.regs[7], m.regs[6], m.regs[2] = OUT_BASE, IN_BASE, VEC_BASE
    m.run(entry)
    _machine_snapshot(m)
    end = m.load(VEC_BASE + 16, 8)
    _exact_int(end, length, length + 1 + max(len(n) for n in _names_snapshot()), 'serializer final length')
    data = bytes(m.load(DATA_BASE + k, 1) for k in range(length, end))
    grows = []
    for site, target, args in m.calls:
        _args_snapshot(args)
        if args[0] != VEC_BASE:
            raise Reject('grow call vector argument differs at 0x%x' % site)
        grows.append((args[1], args[2]))
    return data, grows, end, m.load(OUT_BASE, 8), m


def run_visitor(image, entry, stubs, text, pool):
    _image_snapshot(image)
    _exact_int(entry, 0, MASK, 'visitor entry')
    _stubs_snapshot(stubs)
    _visitor_args(text, pool)
    m = Machine(image, stubs)
    m.store(OUT_BASE, 0xa5a5_a5a5_a5a5_a5a5, 8)
    m.store(OUT_BASE + 8, 0xa5a5_a5a5_a5a5_a5a5, 8)
    # Pad past the input so that any whole-word read is defined.  Zero is not
    # a byte of any name.
    for k in range(32):
        m.store(IN_BASE + k, 0x00, 1)
    for k, b in enumerate(text):
        m.store(IN_BASE + k, b, 1)
    m.regs[7], m.regs[6], m.regs[2] = OUT_BASE, IN_BASE, len(text)
    m.run(entry)
    _machine_snapshot(m)
    if m.regs[0] != OUT_BASE:
        raise Reject('visitor 0x%x does not return its output pointer' % entry)
    if m.calls:
        if len(m.calls) != 1:
            raise Reject('visitor 0x%x made %d error calls' % (entry, len(m.calls)))
        (site, target, args), = m.calls
        _args_snapshot(args)
        if not _same(args, (OUT_BASE, IN_BASE, len(text), pool, len(_names_snapshot()))):
            raise Reject('error call arguments differ at 0x%x' % site)
        return _outcome2_snapshot(('err', None), 'visitor_tagged'), m
    return _outcome2_snapshot(('ok', m.load(OUT_BASE, 2)), 'visitor_tagged'), m


# Replacement bytes for the single-position mutations: every byte value.
MUTATION_BYTES = tuple(range(256))


def visitor_inputs():
    seen = []
    have = set()

    def add(t):
        _exact_bytes(t, 'visitor input')
        if t not in have:
            have.add(t)
            seen.append(t)
    add(b'')
    for n in NAMES:
        add(n)
        for k in range(len(n) + 1):
            add(n[:k])
        add(n + b'x')
        add(n + n[-1:])
        add(n + b'\0')
        add(n.lower())
        add(n.upper())
        for pos in range(len(n)):
            for v in MUTATION_BYTES:
                add(n[:pos] + bytes([v]) + n[pos + 1:])
    for a in NAMES:
        for b in NAMES:
            if a != b:
                add(a[:len(a) // 2] + b[len(b) // 2:])
                add(a + b)
    for ln in range(0, 17):
        add(b'A' * ln)
    return seen


def serializer_inputs():
    """(tag, capacity, length): valid tags across every reserve edge, then every other tag byte."""
    rows = []
    for tag in range(3):
        for length in (0, 1, 7, 64):
            for spare in range(0, 16):
                rows.append((tag, length + spare, length))
    for tag in range(3, 256):
        rows.append((tag, 64, 0))
    return rows


def esc(b):
    _exact_bytes(b, 'escaped bytes')
    return b.hex()


def build(data):
    _exact_bytes(data, 'capture data')
    if hashlib.sha256(data).hexdigest() != SHA115:
        raise Reject('input is not node #115')
    image = Image(data)
    _image_snapshot(image)
    try:
        _, recs, _ = fde_extents.fde_extents(data)
    except (ValueError, struct.error) as exc:
        raise Reject('unwind extents do not parse: %s' % exc)
    if type(recs) is not list:
        raise Reject('unwind extents are not an exact list')
    by_start = {}
    for r in recs:
        if type(r) is not dict:
            raise Reject('unwind extent record has the wrong shape')
        for field in ('start', 'end', 'lsda'):
            if field not in r:
                raise Reject('unwind extent record is missing %s' % field)
        _exact_int(r['start'], 0, MASK, 'extent start')
        _exact_int(r['end'], r['start'], MASK, 'extent end')
        if r['lsda'] is not None:
            _exact_int(r['lsda'], 0, MASK, 'extent lsda')
        for field, value in r.items():
            if field in ('fde', 'cie', 'index', 'next_index_upper_bound'):
                _exact_int(value, 0, MASK, 'extent %s' % field)
            elif field == 'section':
                _exact_str(value, 'extent section')
            elif field not in ('start', 'end', 'lsda'):
                raise Reject('unwind extent record holds an unknown field')
        if r['start'] in by_start:
            raise Reject('duplicate unwind extent start 0x%x' % r['start'])
        by_start[r['start']] = r
    functions, insn_rows = [], []
    bodies = {}
    for role, va in FUNCTIONS:
        if va not in by_start:
            raise Reject('0x%x is not an FDE start' % va)
        rec = by_start[va]
        rows = linear(image, va, rec['end'])
        for r in rows:
            _insn_snapshot(r)
        bodies[va] = (role, rec, rows)
        body = image.read(va, rec['end'] - va)
        calls = [(r.va, r.target) for r in rows if r.op == 'call']
        functions.append(dict(role=role, entry='0x%x' % va, fde_end='0x%x' % rec['end'], fde_bytes=rec['end'] - va,
                              decoded_instructions=len(rows), decoded_bytes=sum(r.length for r in rows),
                              lsda='none' if rec['lsda'] is None else '0x%x' % rec['lsda'],
                              sha256=hashlib.sha256(body).hexdigest(),
                              callees=','.join('0x%x' % t for t in sorted(set(t for _, t in calls)))))
        for r in rows:
            insn_rows.append((role, '0x%x' % va, '0x%x' % r.va, r.length, r.raw.hex(), r.op,
                              '' if r.target is None else '0x%x' % r.target))

    grow_targets = sorted(set(t for va in SERIALIZERS for _, t in callee_of(image, va, by_start[va]['end'])))
    err_targets = sorted(set(t for va in VISITORS_TAGGED for _, t in callee_of(image, va, by_start[va]['end'])))
    if set(grow_targets) & set(err_targets):
        raise Reject('serializer and visitor callees overlap')
    stubs = {t: grow_stub for t in grow_targets}
    stubs.update({t: error_stub for t in err_targets})

    # Serializer arms: every immediate store into the vector (marker byte and
    # name words) and every reserve bound, in body order.
    arm_rows = []
    for va in SERIALIZERS:
        for r in bodies[va][2]:
            if r.op == 'mov' and r.ext == 'imm' and r.rm[0] == 'mem':
                raw = (r.imm & ((1 << (8 * r.size)) - 1)).to_bytes(r.size, 'little')
                kind = 'marker' if r.size == 1 else ('result_word' if r.size == 8 else 'name_bytes')
                if kind == 'name_bytes':
                    try:
                        shown = raw.decode('ascii')
                    except UnicodeDecodeError:
                        raise Reject('serializer name bytes at 0x%x are not ascii' % r.va)
                else:
                    shown = '-'
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'store%d' % (8 * r.size), kind, raw.hex(), shown))
            elif r.op == 'movimm' and r.size == 8:
                _exact_int(r.imm, 0, MASK, 'serializer immediate')
                raw = r.imm.to_bytes(8, 'little')
                text = raw.decode('ascii') if all(0x20 <= c < 0x7f for c in raw) else '-'
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'movabs', 'name_bytes' if text != '-' else 'result_word',
                                 raw.hex(), text))
            elif r.op == 'cmp' and r.ext == 'imm':
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'cmp_imm', 'tag' if r.rm[0] == 'reg' and r.rm[1] == 1 and r.imm < 2 else 'reserve_bound',
                                 '%d' % r.imm, '-'))

    # Visitor length gates, name literals and variant-pool references.
    lit_rows, var_rows, pools = [], [], {}
    for va in VISITORS_TAGGED:
        rows = bodies[va][2]
        leas = [r for r in rows if r.op == 'lea' and r.rm is not None and r.rm[0] == 'mem' and r.rm[5]]
        if len(leas) != 1:
            raise Reject('visitor 0x%x does not reference exactly one pool' % va)
        pools[va] = _exact_int(leas[0].rm[4], 0, MASK, 'variant pool')
        count = [r for r in rows if r.op == 'movimm' and r.reg == 8]
        if len(count) != 1:
            raise Reject('visitor 0x%x does not set exactly one variant count' % va)
        _exact_int(count[0].imm, 0, MASK, 'variant count')
        var_rows.append(('0x%x' % va, '0x%x' % leas[0].va, '0x%x' % leas[0].rm[4], '0x%x' % count[0].va, count[0].imm))
        for r in rows:
            if r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'reg':
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'length_gate', '%d' % r.imm))
            elif r.op in ('cmp', 'xor') and r.ext == 'imm':
                try:
                    text = (r.imm & 0xffffffff).to_bytes(4, 'little').decode('ascii')
                except UnicodeDecodeError:
                    raise Reject('visitor literal at 0x%x is not ascii' % r.va)
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, '%s_imm32' % r.op, text))
            elif r.op == 'movimm' and r.size == 8:
                _exact_int(r.imm, 0, MASK, 'visitor literal')
                try:
                    text = r.imm.to_bytes(8, 'little').decode('ascii')
                except UnicodeDecodeError:
                    raise Reject('visitor literal at 0x%x is not ascii' % r.va)
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'movabs_imm64', text))
            elif r.op == 'mov' and r.ext == 'imm' and r.rm[0] == 'mem':
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'result_store%d' % (8 * r.size), '0x%x' % r.imm))
    if tuple(sorted(set(pools.values()))) != VARIANT_POOLS:
        raise Reject('variant pool references differ: %s' % sorted('0x%x' % p for p in set(pools.values())))

    # Variant-name pool entries: (ptr, len) slots, ptr by R_X86_64_RELATIVE.
    table_rows = []
    for pool in VARIANT_POOLS:
        relocs = image.relative_addends({pool + 16 * k for k in range(len(NAMES))})
        texts = []
        for k in range(len(NAMES)):
            slot = pool + 16 * k
            if slot not in relocs:
                raise Reject('no RELATIVE relocation for variant slot 0x%x' % slot)
            pos, add = relocs[slot]
            ln = struct.unpack('<Q', image.read(slot + 8, 8))[0]
            text = image.read(add, ln)
            texts.append(text)
            try:
                shown = text.decode('ascii')
            except UnicodeDecodeError:
                raise Reject('variant name at 0x%x is not ascii' % add)
            table_rows.append(('0x%x' % pool, k, '0x%x' % slot, '0x%x' % pos, '0x%x' % add, ln, shown))
        if tuple(texts) != NAMES:
            raise Reject('variant name pool 0x%x differs from reconstruction order' % pool)

    # Serializer comparison.
    ser_rows, ser_ok, ser_total = [], 0, 0
    neg_ser = {'no_reserve': [wrong_serialize_no_reserve, 0], 'str8_marker': [wrong_serialize_marker, 0],
               'reserve_on_equal': [wrong_serialize_strict, 0], 'range_checked_tag': [wrong_serialize_range, 0]}
    path_counts = {}
    for va in SERIALIZERS:
        for tag, cap, length in serializer_inputs():
            got, grows, end, word, m = run_serializer(image, va, stubs, tag, cap, length)
            want = recon_serialize(tag, cap, length)
            same = _same((got, grows, end, word), want)
            ser_total += 1
            ser_ok += same
            key = (va, len(m.trace), 'grow%d' % len(grows))
            path_counts[key] = path_counts.get(key, 0) + 1
            for item in neg_ser.values():
                item[1] += not _same((got, grows, end, word), item[0](tag, cap, length))
            ser_rows.append(('0x%x' % va, tag, cap, length, esc(got),
                             ';'.join('%d+%d' % g for g in grows) or '-', end, '0x%016x' % word,
                             recon_tag_name(tag).decode(), 'match' if same else 'MISMATCH'))

    # Visitor comparison.
    inputs = visitor_inputs()
    vis_rows, vis_ok, vis_total = [], 0, 0
    neg_vis = {'prefix_match': [wrong_prefix, 0], 'case_fold': [wrong_casefold, 0],
               'swap_spot_mark': [wrong_swap, 0], 'first_qword_only': [wrong_first8, 0],
               'no_length_gate': [wrong_length_free, 0]}
    for text in inputs:
        row = [esc(text) if text else '-', len(text)]
        want_tag = recon_classify(text)
        outcomes = []
        for va in VISITORS_TAGGED:
            (status, value), m = run_visitor(image, va, stubs, text, pools[va])
            want = recon_visitor_tagged(text)
            same = _same((status, value), want)
            vis_total += 1
            vis_ok += same
            key = (va, len(m.trace), status)
            path_counts[key] = path_counts.get(key, 0) + 1
            outcomes.append('%s:%s' % (status, '-' if value is None else '0x%x' % value))
            got_tag = None if status == 'err' else value >> 8
            if status == 'ok' and value & 0xff != 0x09:
                raise Reject('visitor 0x%x wrote an unexpected low byte' % va)
            for item in neg_vis.values():
                if not _same(item[0](text), got_tag):
                    item[1] += 1
            if not same:
                outcomes[-1] += '!'
        row += outcomes
        row.append('-' if want_tag is None else NAMES[want_tag].decode())
        row.append('match' if all(not o.endswith('!') for o in outcomes) else 'MISMATCH')
        vis_rows.append(tuple(row))

    paths = [('0x%x' % va, steps, status, n) for (va, steps, status), n in sorted(path_counts.items())]
    negatives = ([('serializer', k, v[1], ser_total) for k, v in sorted(neg_ser.items())]
                 + [('visitor', k, v[1], vis_total) for k, v in sorted(neg_vis.items())])
    accepted = sum(1 for r in vis_rows if r[-2] != '-')
    summary = dict(
        target='node115', sha256=SHA115, component='constants', task='RE-015',
        functions=len(FUNCTIONS), decoded_instructions=len(insn_rows),
        names=[n.decode() for n in NAMES], variant_pools=['0x%x' % p for p in VARIANT_POOLS],
        serializer_cases=ser_total, serializer_matches=ser_ok,
        visitor_inputs=len(inputs), accepted_inputs=accepted, visitor_cases=vis_total, visitor_matches=vis_ok,
        grow_callees=['0x%x' % t for t in grow_targets], error_callees=['0x%x' % t for t in err_targets],
        distinct_paths=len(paths),
        negative_controls={'%s/%s' % (a, b): n for a, b, n, _ in negatives},
        all_negative_controls_caught=all(n > 0 for _, _, n, _ in negatives),
        reconstruction_matches_all=(ser_ok == ser_total and vis_ok == vis_total),
    )
    return dict(functions=functions, instructions=insn_rows, arms=arm_rows, literals=lit_rows, variant_refs=var_rows,
                variant_tables=table_rows, serializer=ser_rows, visitor=vis_rows, paths=paths,
                negatives=negatives, summary=summary)


def tsv(header, rows):
    _rows_snapshot(header, rows)
    return '\t'.join(header) + '\n' + ''.join('\t'.join(str(c) for c in r) + '\n' for r in rows)


def render(result):
    if type(result) is not dict or set(result) != {'functions', 'instructions', 'arms', 'literals',
            'variant_refs', 'variant_tables', 'serializer', 'visitor', 'paths', 'negatives', 'summary'}:
        raise Reject('result record has the wrong shape')
    _json_snapshot(result['summary'])
    if type(result['summary']) is not dict:
        raise Reject('result summary has the wrong shape')
    f = result['functions']
    if type(f) is not list or not f:
        raise Reject('result functions have the wrong shape')
    for row in f:
        if type(row) is not dict:
            raise Reject('function record has the wrong shape')
        for k, v in row.items():
            _exact_str(k, 'function field')
            if type(v) is int:
                _exact_int(v, -(1 << 63), MASK, 'function field value')
            else:
                _exact_str(v, 'function field value')
    keys = list(f[0].keys())
    for row in f:
        if list(row.keys()) != keys:
            raise Reject('function records do not share one shape')
    return {
        'functions.tsv': tsv(keys, [[row[k] for k in keys] for row in f]),
        'instructions.tsv': tsv(('role', 'function', 'va', 'length', 'bytes', 'op', 'target'), result['instructions']),
        'serializer-arms.tsv': tsv(('serializer', 'va', 'form', 'kind', 'value_hex', 'text'), result['arms']),
        'visitor-literals.tsv': tsv(('visitor', 'va', 'form', 'value'), result['literals']),
        'variant-refs.tsv': tsv(('visitor', 'lea_va', 'pool', 'count_va', 'count'), result['variant_refs']),
        'variant-pool.tsv': tsv(('pool', 'index', 'slot', 'rela_file_offset', 'text_va', 'length', 'text'), result['variant_tables']),
        'serializer-cases.tsv': tsv(('serializer', 'tag', 'capacity', 'length', 'appended_hex', 'grow_calls', 'final_length', 'result_word', 'arm', 'verdict'), result['serializer']),
        'visitor-cases.tsv': tsv(('input_hex', 'length') + tuple('0x%x' % v for v in VISITORS_TAGGED) + ('reconstruction', 'verdict'), result['visitor']),
        'paths.tsv': tsv(('function', 'steps', 'outcome', 'inputs'), result['paths']),
        'negative-controls.tsv': tsv(('family', 'wrong_reconstruction', 'mismatching_cases', 'cases'), result['negatives']),
        'summary.json': json.dumps(result['summary'], indent=2, sort_keys=True) + '\n',
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', required=True)
    ap.add_argument('--binary', default=str(TARGET))
    args = ap.parse_args(argv)
    data = Path(args.binary).read_bytes()
    try:
        result = build(data)
    except Reject as exc:
        print('rejected: %s' % exc, file=sys.stderr)
        return 1
    if not result['summary']['reconstruction_matches_all'] or not result['summary']['all_negative_controls_caught']:
        print('reconstruction or negative controls failed', file=sys.stderr)
        return 1
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    out.mkdir(parents=True, exist_ok=True)
    for name, text in render(result).items():
        (out / name).write_text(text, encoding='ascii', newline='\n')
    s = result['summary']
    print('serializer %d/%d, visitor %d/%d, negatives caught: %s' % (
        s['serializer_matches'], s['serializer_cases'], s['visitor_matches'], s['visitor_cases'],
        s['all_negative_controls_caught']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
