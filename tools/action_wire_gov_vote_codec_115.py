#!/usr/bin/env python3
"""Reconstruct the node #115 governance vote and proposal-category name codecs and prove it.

Two unit enums of the governance actions: the vote choice with the wire names
yes, no and abstain, and the proposal category with the wire names
accelerated, constitutional, ecosystem and electoral.  The producer
authenticates the #115 capture, locates twenty-two selected bodies by their
unwind (FDE) extents and runs each body's original machine code in a small
interpreter for the fixed x86-64 instruction subset those bodies use:

* two msgpack vote serializers (test/cmp chain on the tag byte, so every tag
  above 1 takes the abstain arm) and two msgpack category serializers
  (unchecked jump table on the tag byte); both write a fixstr marker with two
  capacity-reserve branches per arm and return the `Ok` result word;
* eight vote-name and ten category-name visitors in three copy families:
  `&str` visitors that return a one-byte Result (tag in byte 1, error pointer
  at +8) or write a tagged word `0x09 | tag << 8`, and the matching `&[u8]`
  visitors that convert unknown input with a lossy UTF-8 conversion before
  reporting it as an unknown variant and free the converted copy when owned.

Every interpreted result is compared with an independent pure-Python
reconstruction.  Tag-dispatch rows, visitor literals and the two name pools
(RELATIVE relocations) are decoded from the file bytes.  Deliberately wrong
reconstructions run through the same comparison and must be caught.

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

NAMES = (b'yes', b'no', b'abstain')
# &[&str; 3] pools passed to the unknown-variant callees, one per copy family
VARIANT_POOLS = (0x642f0c0, 0x6475fe0, 0x649c1b8)
# The proposal-category enum and its &[&str; 4] pools.
FIELD_NAMES = (b'accelerated', b'constitutional', b'ecosystem', b'electoral')
FIELD_POOLS = (0x642f1a0, 0x6476010, 0x649c1e8)
CODEC_NAMES = {'vote': NAMES, 'category': FIELD_NAMES}
CODEC_POOLS = {'vote': VARIANT_POOLS, 'category': FIELD_POOLS}

# (entry, codec, tag dispatch)
SERIALIZERS = (
    (0x3c32d70, 'vote', 'chain'),
    (0x4d98860, 'vote', 'chain'),
    (0x3c31230, 'category', 'table'),
    (0x4d96fd0, 'category', 'table'),
)
# (entry, family, input kind, output form, codec)
VISITORS = (
    (0x23c1690, 1, 'bytes', 'result', 'vote'),
    (0x23c17a0, 1, 'bytes', 'tagged', 'vote'),
    (0x23c18b0, 1, 'str', 'tagged', 'vote'),
    (0x3bd6ce0, 2, 'bytes', 'result', 'vote'),
    (0x3bd6df0, 2, 'bytes', 'tagged', 'vote'),
    (0x3bd6f00, 2, 'str', 'tagged', 'vote'),
    (0x4d69ac0, 3, 'bytes', 'tagged', 'vote'),
    (0x4d69bd0, 3, 'str', 'tagged', 'vote'),
    (0x23c2a40, 1, 'bytes', 'tagged', 'category'),
    (0x23c2c90, 1, 'bytes', 'result', 'category'),
    (0x23c2ed0, 1, 'str', 'result', 'category'),
    (0x23c2fb0, 1, 'str', 'tagged', 'category'),
    (0x3bd7710, 2, 'bytes', 'tagged', 'category'),
    (0x3bd7960, 2, 'bytes', 'result', 'category'),
    (0x3bd7ba0, 2, 'str', 'result', 'category'),
    (0x3bd7c80, 2, 'str', 'tagged', 'category'),
    (0x4d6a120, 3, 'bytes', 'tagged', 'category'),
    (0x4d6a370, 3, 'str', 'tagged', 'category'),
)
FUNCTIONS = ([('%s_serializer_%s' % (codec, how), va) for va, codec, how in SERIALIZERS]
             + [('%s_visitor_%s_%s' % (codec, kind, form), va) for va, _, kind, form, codec in VISITORS])

IN_BASE = 0x1000_0000
OUT_BASE = 0x2000_0000
VEC_BASE = 0x3000_0000
DATA_BASE = 0x4000_0000
OWNED_BASE = 0x5000_0000
STACK_TOP = 0x7f00_0000
RETURN_SENTINEL = 0xdead_0000
ERR_SENTINEL = 0xe770_0000_0000_0001
ERR_FILL = bytes(range(0xc0, 0xe0))
OK_WORD = 0x8000000000000004
BORROWED = 0x8000000000000000
CLOBBER = 0x5c5c_5c5c_5c5c_5c5c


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


def _names_snapshot(names, what='name table'):
    if type(names) is not tuple or not names:
        raise Reject('%s is not an exact tuple' % what)
    for n in names:
        _exact_bytes(n, 'name')
        if not n:
            raise Reject('%s holds an empty name' % what)
    if len(set(names)) != len(names):
        raise Reject('%s holds duplicate names' % what)
    return names


def _tag_snapshot(tag, names, what='tag'):
    if tag is None:
        return None
    return _exact_int(tag, 0, len(names) - 1, what)


def _codec_snapshot(codec):
    if type(codec) is not str or codec not in CODEC_NAMES:
        raise Reject('codec is not a known codec')
    return codec


def _ser_tag_snapshot(codec, tag):
    _codec_snapshot(codec)
    if codec == 'vote':
        return _exact_int(tag, 0, 255, 'vote tag byte')
    if type(tag) is not int:
        raise Reject('category tag is not an exact integer in range')
    if not 0 <= tag < len(FIELD_NAMES):
        raise ValueError('category tag %d is outside the jump table' % tag)
    return tag


def _cap_len_snapshot(cap, length):
    _exact_int(cap, 0, MASK, 'capacity')
    _exact_int(length, 0, MASK, 'length')
    if length > cap:
        raise Reject('length exceeds capacity')
    return cap, length


_OPS = frozenset(('add', 'sub', 'cmp', 'xor', 'or', 'and', 'test', 'mov', 'movimm', 'lea',
                  'movsxd', 'movzx8', 'movzx16', 'movups_load', 'movups_store', 'movd',
                  'pcmpeqb', 'pand', 'pmovmskb', 'inc', 'dec', 'je', 'jne', 'jb', 'jae', 'jbe',
                  'ja', 'jle', 'jg', 'jmp', 'jmpind', 'push', 'pop', 'call', 'callslot', 'ret'))
_BRANCH_OPS = frozenset(('je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jle', 'jg', 'jmp', 'call'))
_KINDS = frozenset(('str', 'bytes'))
_FORMS = frozenset(('tagged', 'result'))
_VISITOR_ROWS = {va: (fam, kind, form, codec) for va, fam, kind, form, codec in VISITORS}
_SERIALIZER_ROWS = {va: (codec, how) for va, codec, how in SERIALIZERS}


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
        _exact_bool(riprel, 'rip-relative flag')
        if riprel:
            _exact_int(disp, 0, MASK, 'operand displacement')
        else:
            _exact_int(disp, -(1 << 63), MASK, 'operand displacement')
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
    if type(ins.size) is not int or ins.size not in (1, 2, 4, 8, 16):
        raise Reject('instruction size is not an exact width')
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
    if ins.op in ('add', 'sub', 'cmp', 'xor', 'or', 'and', 'test', 'mov', 'inc', 'dec'):
        if ins.rm is None:
            raise Reject('arithmetic instruction has no operand')
        if ins.op in ('add', 'sub', 'cmp', 'xor', 'or', 'and', 'test', 'mov'):
            if ins.ext is None:
                raise Reject('arithmetic instruction has no operand form')
            if ins.ext == 'imm' and ins.imm is None:
                raise Reject('immediate instruction has no immediate')
            if ins.ext in ('to_reg', 'to_rm') and ins.reg is None:
                raise Reject('arithmetic instruction has no register')
    if ins.op == 'lea' and (ins.reg is None or ins.rm is None or ins.rm[0] != 'mem'):
        raise Reject('lea instruction has no memory operand')
    if ins.op in ('movsxd', 'movzx8', 'movzx16', 'movd', 'pmovmskb') and (ins.reg is None or ins.rm is None):
        raise Reject('extension instruction has no operand')
    if ins.op in ('movups_load', 'movups_store', 'pcmpeqb', 'pand') and ins.rm is None:
        raise Reject('vector instruction has no operand')
    if ins.op == 'callslot' and (ins.rm is None or ins.rm[0] != 'mem'):
        raise Reject('slot call has no memory operand')
    return ins


def _machine_snapshot(machine):
    if type(machine) is not Machine:
        raise Reject('machine record is not a Machine')
    if type(machine.regs) is not dict or set(machine.regs) != set(range(16)):
        raise Reject('register table has the wrong shape')
    for v in machine.regs.values():
        _exact_int(v, 0, MASK, 'register')
    if type(machine.xmm) is not dict or set(machine.xmm) != set(range(16)):
        raise Reject('vector register table has the wrong shape')
    for v in machine.xmm.values():
        _exact_int(v, 0, (1 << 128) - 1, 'vector register')
    if type(machine.mem) is not dict:
        raise Reject('machine memory is not an exact dict')
    for a, b in machine.mem.items():
        _exact_int(a, 0, MASK, 'memory address')
        _exact_int(b, 0, 255, 'memory byte')
    for f in ('zf', 'cf', 'sf', 'of'):
        _exact_bool(getattr(machine, f), 'machine flag')
    return machine


def _args_snapshot(args, what='stub arguments'):
    if type(args) is not tuple or len(args) != 5:
        raise Reject('%s have the wrong shape' % what)
    for a in args:
        _exact_int(a, 0, MASK, what)
    return args


def _stubs_snapshot(stubs):
    if type(stubs) is not dict:
        raise Reject('stub table is not an exact dict')
    for k, v in stubs.items():
        if type(k) is tuple:
            if len(k) != 2 or k[0] != 'slot':
                raise Reject('stub key has the wrong shape')
            _exact_int(k[1], 0, MASK, 'stub slot')
        else:
            _exact_int(k, 0, MASK, 'stub target')
        if not callable(v):
            raise Reject('stub is not callable')
    return stubs


def u64(x):
    _exact_int(x, -(1 << 63), MASK, 'word')
    return x & MASK


def sx(value, bits):
    _exact_int(value, -(1 << 63), MASK, 'word')
    if type(bits) is not int or bits not in (8, 16, 32, 64):
        raise Reject('sign-extension width is not an exact width')
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class Image:
    def __init__(self, data):
        _exact_bytes(data, 'image data')
        self.data = data
        self.secs = [s for s in elf_index.sections(data) if s['type'] != 8 and s['address']]
        rela = [s for s in elf_index.sections(data) if s['type'] == 4 and s['name'] == '.rela.dyn']
        if len(rela) != 1:
            raise Reject('expected one .rela.dyn')
        self.rela = rela[0]
        self.cache = {}

    def section_of(self, va):
        _exact_int(va, 0, MASK, 'section address')
        hits = [s for s in self.secs if s['address'] <= va < s['address'] + s['size']]
        if len(hits) != 1:
            raise Reject('VA 0x%x is not in exactly one file-backed section' % va)
        return hits[0]

    def read(self, va, n):
        _exact_int(va, 0, MASK, 'read address')
        _exact_int(n, 1, 1 << 24, 'read length')
        s = self.section_of(va)
        if va + n > s['address'] + s['size']:
            raise Reject('read crosses section end at 0x%x' % va)
        off = s['offset'] + va - s['address']
        return self.data[off:off + n]

    def relative_addends(self, wanted):
        if type(wanted) is not set or not wanted:
            raise Reject('relocation request is not an exact set')
        for w in wanted:
            _exact_int(w, 0, MASK, 'relocation address')
        out = {}
        base, size = self.rela['offset'], self.rela['size']
        for pos in range(base, base + size - size % 24, 24):
            r_off, r_info, r_add = struct.unpack_from('<QQq', self.data, pos)
            if r_off in wanted and (r_info & 0xffffffff) == 8:
                if r_off in out:
                    raise Reject('duplicate relocation at 0x%x' % r_off)
                out[r_off] = (pos, r_add)
        return out


class Insn:
    __slots__ = ('va', 'length', 'raw', 'op', 'w', 'size', 'reg', 'rm', 'imm', 'target', 'ext')

    def __init__(self, **kw):
        if set(kw) - set(self.__slots__):
            raise Reject('instruction record holds an unknown field')
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
        if kw:
            _insn_snapshot(self)


JCC8 = {0x74: 'je', 0x75: 'jne', 0x72: 'jb', 0x73: 'jae', 0x76: 'jbe', 0x77: 'ja', 0x7e: 'jle', 0x7f: 'jg',
        0xeb: 'jmp'}
JCC32 = {0x0f84: 'je', 0x0f85: 'jne', 0x0f82: 'jb', 0x0f83: 'jae', 0x0f86: 'jbe', 0x0f87: 'ja', 0x0f8e: 'jle',
         0x0f8f: 'jg'}


def decode(image, va):
    """Decode one instruction of the supported subset; raise Reject otherwise."""
    _exact_int(va, 0, MASK, 'decode address')
    if type(image) is not Image:
        raise Reject('decode image is not an Image')
    if va in image.cache:
        return _insn_snapshot(image.cache[va])
    raw = image.read(va, 16)
    i = 0
    opsize16 = rep = False
    while raw[i] in (0x66, 0xf3):
        if raw[i] == 0x66:
            opsize16 = True
        else:
            rep = True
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
    if rep and not (two and op == 0x0f6f):
        raise Reject('unsupported f3 form at 0x%x' % va)
    if not two and op in (0x01, 0x03, 0x09, 0x0b, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x85, 0x89, 0x8b, 0x88, 0x8d, 0x63):
        reg, rm, _ = modrm()
        names = {0x01: 'add', 0x03: 'add', 0x09: 'or', 0x0b: 'or', 0x29: 'sub', 0x2b: 'sub', 0x31: 'xor', 0x33: 'xor',
                 0x39: 'cmp', 0x3b: 'cmp', 0x85: 'test', 0x89: 'mov', 0x8b: 'mov', 0x88: 'mov', 0x8d: 'lea', 0x63: 'movsxd'}
        to_reg = op in (0x03, 0x0b, 0x2b, 0x33, 0x3b, 0x8b, 0x8d, 0x63)
        if op == 0x88:
            kw['size'] = 1
            if not rex and (reg & 7) >= 4:
                raise Reject('legacy high-byte register at 0x%x' % va)
        if op == 0x63 and not w:
            raise Reject('movsxd without REX.W at 0x%x' % va)
        kw.update(op=names[op], reg=reg, rm=rm, ext='to_reg' if to_reg else 'to_rm')
    elif not two and op in (0x83, 0x81, 0x80):
        reg, rm, sub = modrm()
        names = {0: 'add', 1: 'or', 4: 'and', 5: 'sub', 6: 'xor', 7: 'cmp'}
        if sub not in names:
            raise Reject('unsupported group-1 form at 0x%x' % va)
        if op == 0x80:
            kw['size'] = 1
            v = imm(1)
        elif op == 0x83:
            v = sx(imm(1), 8)
        else:
            v = sx(imm(2), 16) if opsize16 else sx(imm(4), 32)
        kw.update(op=names[sub], rm=rm, imm=v, ext='imm')
    elif not two and op in (0x05, 0x0d, 0x25, 0x2d, 0x35, 0x3d):
        v = sx(imm(2), 16) if opsize16 else sx(imm(4), 32)
        names = {0x05: 'add', 0x0d: 'or', 0x25: 'and', 0x2d: 'sub', 0x35: 'xor', 0x3d: 'cmp'}
        kw.update(op=names[op], rm=('reg', 0), imm=v, ext='imm')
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
    elif two and op in (0x0fb6, 0x0fb7):
        reg, rm, _ = modrm()
        kw.update(op='movzx8' if op == 0x0fb6 else 'movzx16', reg=reg, rm=rm)
    elif two and op in (0x0f10, 0x0f11) and not opsize16:
        reg, rm, _ = modrm()
        kw.update(op='movups_load' if op == 0x0f10 else 'movups_store', reg=reg, rm=rm, size=16)
    elif two and op == 0x0f6f and rep:
        reg, rm, _ = modrm()
        kw.update(op='movups_load', reg=reg, rm=rm, size=16)
    elif two and op == 0x0f6e and opsize16:
        reg, rm, _ = modrm()
        kw.update(op='movd', reg=reg, rm=rm, size=4)
    elif two and op in (0x0f74, 0x0fdb) and opsize16:
        reg, rm, _ = modrm()
        kw.update(op='pcmpeqb' if op == 0x0f74 else 'pand', reg=reg, rm=rm, size=16)
    elif two and op == 0x0fd7 and opsize16:
        reg, rm, _ = modrm()
        if rm[0] != 'reg':
            raise Reject('pmovmskb from memory at 0x%x' % va)
        kw.update(op='pmovmskb', reg=reg, rm=rm, size=4)
    elif not two and op in JCC8:
        rel = sx(imm(1), 8)
        kw.update(op=JCC8[op])
        kw['target'] = va + i + rel
    elif two and op in JCC32:
        rel = sx(imm(4), 32)
        kw.update(op=JCC32[op])
        kw['target'] = va + i + rel
    elif not two and op in (0xe8, 0xe9):
        rel = sx(imm(4), 32)
        kw.update(op='call' if op == 0xe8 else 'jmp')
        kw['target'] = va + i + rel
    elif not two and op == 0xff:
        reg, rm, sub = modrm()
        if sub == 4:
            kw.update(op='jmpind', rm=rm, size=8)
        elif sub == 2:
            if rm[0] != 'mem' or not rm[5]:
                raise Reject('indirect call not through a rip slot at 0x%x' % va)
            kw.update(op='callslot', rm=rm, size=8)
        elif sub == 0:
            kw.update(op='inc', rm=rm)
        elif sub == 1:
            kw.update(op='dec', rm=rm)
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
    ins = Insn(**kw)
    image.cache[va] = ins
    return ins


class Machine:
    """Interpreter for the decoded subset.  Flags kept: ZF, CF, SF and OF."""

    def __init__(self, image, stubs):
        if type(image) is not Image:
            raise Reject('machine image is not an Image')
        _stubs_snapshot(stubs)
        self.image = image
        self.stubs = stubs
        self.regs = {n: 0 for n in range(16)}
        self.xmm = {n: 0 for n in range(16)}
        self.mem = {}
        self.zf = self.cf = self.sf = self.of = False
        self.calls = []
        self.trace = []

    def load(self, addr, n):
        _exact_int(addr, 0, MASK, 'load address')
        if type(n) is not int or n not in (1, 2, 4, 8, 16):
            raise Reject('load width is not an exact width')
        out = bytearray()
        for k in range(n):
            a = addr + k
            if a in self.mem:
                out.append(self.mem[a])
            elif a < 0x1000_0000 or a >= 0x8000_0000:
                out += self.image.read(a, 1)
            else:
                raise Reject('read of unset scratch byte 0x%x' % a)
        return int.from_bytes(out, 'little')

    def store(self, addr, value, n):
        _exact_int(addr, 0, MASK, 'store address')
        if type(n) is not int or n not in (1, 2, 4, 8, 16):
            raise Reject('store width is not an exact width')
        _exact_int(value, 0, (1 << (8 * n)) - 1, 'stored word')
        if not (0x1000_0000 <= addr and addr + n <= 0x8000_0000):
            raise Reject('store outside scratch memory at 0x%x' % addr)
        for k, b in enumerate(int(value & ((1 << (8 * n)) - 1)).to_bytes(n, 'little')):
            self.mem[addr + k] = b

    def ea(self, rm):
        _rm_snapshot(rm)
        if rm[0] != 'mem':
            raise Reject('effective address needs a memory operand')
        _, base, index, scale, disp, riprel = rm
        if riprel:
            return disp
        a = disp
        if base is not None:
            a += self.regs[base]
        if index is not None:
            a += self.regs[index] * scale
        return a & MASK

    def get(self, rm, size):
        _rm_snapshot(rm)
        if type(size) is not int or size not in (1, 2, 4, 8, 16):
            raise Reject('operand width is not an exact width')
        if rm[0] == 'reg':
            return self.regs[rm[1]] & ((1 << (8 * size)) - 1)
        return self.load(self.ea(rm), size)

    def put(self, rm, value, size):
        _rm_snapshot(rm)
        if type(size) is not int or size not in (1, 2, 4, 8, 16):
            raise Reject('operand width is not an exact width')
        _exact_int(value, 0, (1 << 128) - 1, 'stored word')
        value &= (1 << (8 * size)) - 1
        if rm[0] == 'reg':
            r = rm[1]
            if size >= 4:
                self.regs[r] = value  # 32-bit writes zero-extend
            else:
                keep = MASK ^ ((1 << (8 * size)) - 1)
                self.regs[r] = (self.regs[r] & keep) | value
        else:
            self.store(self.ea(rm), value, size)

    def xget(self, rm):
        _rm_snapshot(rm)
        if rm[0] == 'reg':
            return self.xmm[rm[1]]
        return self.load(self.ea(rm), 16)

    def setflags(self, result, size, cf=False, of=False):
        _exact_int(result, -(1 << 128), (1 << 128) - 1, 'flag result')
        if type(size) is not int or size not in (1, 2, 4, 8, 16):
            raise Reject('flag width is not an exact width')
        _exact_bool(cf, 'carry flag')
        _exact_bool(of, 'overflow flag')
        m = (1 << (8 * size)) - 1
        self.zf = (result & m) == 0
        self.sf = bool((result >> (8 * size - 1)) & 1)
        self.cf = cf
        self.of = of

    def run(self, entry, limit=600):
        _exact_int(entry, 0, MASK, 'run entry')
        _exact_int(limit, 1, 100000, 'run limit')
        _machine_snapshot(self)
        self.regs[4] = STACK_TOP - 8
        self.store(self.regs[4], RETURN_SENTINEL, 8)
        pc = entry
        for _ in range(limit):
            ins = _insn_snapshot(decode(self.image, pc))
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
                top = 1 << (8 * size - 1)
                if op == 'add':
                    r = a + b
                    self.setflags(r, size, r > m, bool(~(a ^ b) & (a ^ r) & top))
                    self.put(dst, r, size)
                elif op in ('sub', 'cmp'):
                    r = (a - b) & m
                    self.setflags(r, size, a < b, bool((a ^ b) & (a ^ r) & top))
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
                self.put(('reg', ins.reg), ins.imm, size)
            elif op == 'lea':
                self.put(('reg', ins.reg), self.ea(ins.rm), size)
            elif op == 'movsxd':
                self.regs[ins.reg] = u64(sx(self.get(ins.rm, 4), 32))
            elif op == 'movzx8':
                self.put(('reg', ins.reg), self.get(ins.rm, 1), max(size, 4))
            elif op == 'movzx16':
                self.put(('reg', ins.reg), self.get(ins.rm, 2), max(size, 4))
            elif op == 'movups_load':
                self.xmm[ins.reg] = self.xget(ins.rm)
            elif op == 'movups_store':
                if ins.rm[0] == 'reg':
                    self.xmm[ins.rm[1]] = self.xmm[ins.reg]
                else:
                    self.store(self.ea(ins.rm), self.xmm[ins.reg], 16)
            elif op == 'movd':
                self.xmm[ins.reg] = self.get(ins.rm, 4)
            elif op == 'pcmpeqb':
                a, b = self.xmm[ins.reg], self.xget(ins.rm)
                r = 0
                for k in range(16):
                    if (a >> (8 * k)) & 0xff == (b >> (8 * k)) & 0xff:
                        r |= 0xff << (8 * k)
                self.xmm[ins.reg] = r
            elif op == 'pand':
                self.xmm[ins.reg] &= self.xget(ins.rm)
            elif op == 'pmovmskb':
                v = self.xmm[ins.rm[1]]
                self.regs[ins.reg] = sum(((v >> (8 * k + 7)) & 1) << k for k in range(16))
            elif op in ('inc', 'dec'):
                r = (self.get(ins.rm, size) + (1 if op == 'inc' else -1)) & m
                self.zf = r == 0
                self.sf = bool(r >> (8 * size - 1))
                self.put(ins.rm, r, size)
            elif op in ('je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jle', 'jg'):
                le = self.zf or (self.sf != self.of)
                take = {'je': self.zf, 'jne': not self.zf, 'jb': self.cf, 'jae': not self.cf,
                        'jbe': self.cf or self.zf, 'ja': not (self.cf or self.zf),
                        'jle': le, 'jg': not le}[op]
                if take:
                    nxt = ins.target
            elif op == 'jmp':
                nxt = ins.target
            elif op == 'jmpind':
                nxt = self.get(ins.rm, 8)
            elif op == 'push':
                self.regs[4] -= 8
                self.store(self.regs[4], self.regs[ins.reg], 8)
            elif op == 'pop':
                self.regs[ins.reg] = self.load(self.regs[4], 8)
                self.regs[4] += 8
            elif op in ('call', 'callslot'):
                key = ins.target if op == 'call' else ('slot', ins.rm[4])
                if key not in self.stubs:
                    raise Reject('call to unmodelled target %s at 0x%x' % (key, pc))
                args = tuple(self.regs[r] for r in (7, 6, 2, 1, 8))
                self.calls.append((pc, key, args))
                ret = self.stubs[key](self, args)
                _exact_int(ret, 0, MASK, 'stub return word')
                self.regs[0] = ret
                for r in (1, 2, 6, 7, 8, 9, 10, 11):
                    self.regs[r] = CLOBBER  # caller-saved clobber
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


def linear(image, entry, end):
    if type(image) is not Image:
        raise Reject('linear image is not an Image')
    _exact_int(entry, 0, MASK, 'linear entry')
    _exact_int(end, 0, MASK, 'linear end')
    if end < entry:
        raise Reject('decode overran the FDE of 0x%x' % entry)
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


# ---------------------------------------------------------------- stubs

def grow_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args, 'grow arguments')
    vec, length, additional, align, elem = args
    if (align, elem) != (1, 1):
        raise Reject('unexpected element layout in grow call')
    cap = machine.load(vec, 8)
    if length > cap:
        raise Reject('length exceeds capacity')
    machine.store(vec, max(cap * 2, length + additional, 8), 8)
    return 0


def lossy_stub(machine, args):
    """from_utf8_lossy-shaped callee: writes Cow<str> (cap or borrowed niche, ptr, len) at rdi."""
    _machine_snapshot(machine)
    _args_snapshot(args, 'lossy arguments')
    out, ptr, length = args[0], args[1], args[2]
    raw = bytes(machine.load(ptr + k, 1) for k in range(length))
    try:
        raw.decode('utf-8')
        cow = (BORROWED, ptr, length)
    except UnicodeDecodeError:
        text = raw.decode('utf-8', 'replace').encode('utf-8')
        for k, b in enumerate(text):
            machine.store(OWNED_BASE + k, b, 1)
        cow = (len(text), OWNED_BASE, len(text))
    for k, v in enumerate(cow):
        machine.store(out + 8 * k, v, 8)
    return out


def free_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args, 'free arguments')
    return 0


def unknown_ptr_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args, 'unknown-variant arguments')
    return ERR_SENTINEL


def unknown_fill_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args, 'unknown-variant arguments')
    for k, b in enumerate(ERR_FILL):
        machine.store(args[0] + k, b, 1)
    return args[0]


# ---------------------------------------------------------------- reconstruction

def arm(codec, tag):
    """Tag dispatch.  vote: a test/cmp chain, 0 -> yes, 1 -> no, every other
    byte -> abstain.  category: an unchecked jump table, only 0..3 defined."""
    _ser_tag_snapshot(codec, tag)
    if codec == 'vote':
        return tag if tag < 2 else 2
    return tag


def recon_serialize(codec, tag, cap, length):
    """msgpack fixstr of the tag's name appended to a Vec<u8>; returns
    (appended bytes, grow calls as (length, additional), final length, result word)."""
    _codec_snapshot(codec)
    _cap_len_snapshot(cap, length)
    name = CODEC_NAMES[codec][arm(codec, tag)]
    grows = []
    if cap == length:
        grows.append((length, 1))
        cap = max(cap * 2, length + 1, 8)
    length += 1
    if cap - length < len(name):
        grows.append((length, len(name)))
        cap = max(cap * 2, length + len(name), 8)
    length += len(name)
    return bytes([0xa0 | len(name)]) + name, grows, length, OK_WORD


def recon_classify(text, names=NAMES):
    """Exact byte-for-byte match against the name set; declaration order is the tag."""
    _exact_bytes(text, 'classified text')
    names = _names_snapshot(names)
    return names.index(text) if text in names else None


def lossy(text):
    _exact_bytes(text, 'lossy text')
    try:
        text.decode('utf-8')
        return text, False
    except UnicodeDecodeError:
        return text.decode('utf-8', 'replace').encode('utf-8'), True


def recon_visitor(kind, form, text, classify=recon_classify, names=NAMES):
    """Observable outcome of one visitor: (status, value, error text, freed owned copy)."""
    if type(kind) is not str or kind not in _KINDS:
        raise Reject('visitor kind is not a known kind')
    if type(form) is not str or form not in _FORMS:
        raise Reject('visitor form is not a known form')
    _exact_bytes(text, 'visitor text')
    names = _names_snapshot(names)
    if not callable(classify):
        raise Reject('visitor classifier is not callable')
    tag = _tag_snapshot(classify(text, names), names, 'classifier tag')
    if tag is not None:
        return ('ok', tag if form == 'result' else 0x09 | (tag << 8), None, False)
    if kind == 'str':
        return ('err', None, text, False)
    shown, owned = lossy(text)
    return ('err', None, shown, owned)


# Deliberately wrong reconstructions (negative controls).
def wrong_prefix(text, names):
    _exact_bytes(text, 'classified text')
    names = _names_snapshot(names)
    for k, n in enumerate(names):
        if text[:len(n)] == n:
            return k
    return None


def wrong_casefold(text, names):
    _exact_bytes(text, 'classified text')
    names = _names_snapshot(names)
    low = [n.lower() for n in names]
    return low.index(text.lower()) if text.lower() in low else None


def wrong_swap(text, names):
    _exact_bytes(text, 'classified text')
    names = _names_snapshot(names)
    t = recon_classify(text, names)
    return {0: 1, 1: 0}.get(t, t)


def wrong_first4(text, names):
    """Compares only the first dword of each name (drops the trailing word/byte compares)."""
    _exact_bytes(text, 'classified text')
    names = _names_snapshot(names)
    for k, n in enumerate(names):
        if len(text) == len(n) and text[:4] == n[:4]:
            return k
    return None


def wrong_length_only(text, names):
    """Selects a name by the length gate alone; borrow and supply share length 6."""
    _exact_bytes(text, 'classified text')
    names = _names_snapshot(names)
    for k, n in enumerate(names):
        if len(text) == len(n):
            return k
    return None


def wrong_first_byte(text, names):
    """Selects a name by its length and first byte alone (drops the remaining compares)."""
    _exact_bytes(text, 'classified text')
    names = _names_snapshot(names)
    for k, n in enumerate(names):
        if len(text) == len(n) and text[:1] == n[:1]:
            return k
    return None


def wrong_raw_error(kind, form, text, names):
    if type(kind) is not str or kind not in _KINDS:
        raise Reject('visitor kind is not a known kind')
    if type(form) is not str or form not in _FORMS:
        raise Reject('visitor form is not a known form')
    _exact_bytes(text, 'visitor text')
    names = _names_snapshot(names)
    tag = recon_classify(text, names)
    if tag is not None:
        return recon_visitor(kind, form, text, names=names)
    return ('err', None, text, False)


def wrong_serialize_marker(codec, tag, cap, length):
    data, grows, end, word = recon_serialize(codec, tag, cap, length)
    name = CODEC_NAMES[codec][arm(codec, tag)]
    return bytes([0xd9, len(name)]) + name, grows, end + 1, word


def wrong_serialize_strict(codec, tag, cap, length):
    _codec_snapshot(codec)
    _cap_len_snapshot(cap, length)
    name = CODEC_NAMES[codec][arm(codec, tag)]
    grows = []
    if cap == length:
        grows.append((length, 1))
        cap = max(cap * 2, length + 1, 8)
    length += 1
    if cap - length <= len(name):
        grows.append((length, len(name)))
    return bytes([0xa0 | len(name)]) + name, grows, length + len(name), OK_WORD


def wrong_serialize_no_reserve(codec, tag, cap, length):
    data, grows, end, word = recon_serialize(codec, tag, cap, length)
    return data, [g for g in grows if g[1] == 1], end, word


def wrong_serialize_order(codec, tag, cap, length):
    """Alphabetical tag order (abstain, no, yes); the category names are
    already alphabetical, so this control is caught by the vote copies only."""
    _codec_snapshot(codec)
    names = CODEC_NAMES[codec]
    alpha = sorted(range(len(names)), key=lambda k: names[k])
    return recon_serialize(codec, alpha[arm(codec, tag)], cap, length)


def wrong_serialize_mod3(codec, tag, cap, length):
    """Reduces an out-of-range vote tag modulo 3 instead of falling through to abstain."""
    _ser_tag_snapshot(codec, tag)
    if codec == 'vote':
        tag %= 3
    return recon_serialize(codec, tag, cap, length)


def wrong_serialize_checked_table(codec, tag, cap, length):
    """Treats the vote dispatch as a table checked against 0..2 (abstain only
    for tag 2, the empty marker for every other byte)."""
    _ser_tag_snapshot(codec, tag)
    _cap_len_snapshot(cap, length)
    if codec == 'vote' and tag > 2:
        return b'', [], length, OK_WORD
    return recon_serialize(codec, tag, cap, length)


# ---------------------------------------------------------------- interpretation drivers

def run_serializer(image, entry, stubs, tag, cap, length):
    _exact_int(entry, 0, MASK, 'serializer entry')
    if entry not in _SERIALIZER_ROWS:
        raise Reject('serializer entry is not a declared serializer')
    if _SERIALIZER_ROWS[entry][0] == 'vote':
        _exact_int(tag, 0, 255, 'vote tag byte')
    else:
        _exact_int(tag, 0, len(FIELD_NAMES) - 1, 'category tag')
    _cap_len_snapshot(cap, length)
    _stubs_snapshot(stubs)
    m = Machine(image, stubs)
    m.store(OUT_BASE, 0x1111_1111_1111_1111, 8)
    m.store(IN_BASE, tag, 1)
    m.store(VEC_BASE, cap, 8)
    m.store(VEC_BASE + 8, DATA_BASE, 8)
    m.store(VEC_BASE + 16, length, 8)
    m.regs[7], m.regs[6], m.regs[2] = OUT_BASE, IN_BASE, VEC_BASE
    m.run(entry)
    end = m.load(VEC_BASE + 16, 8)
    if m.load(VEC_BASE + 8, 8) != DATA_BASE:
        raise Reject('serializer 0x%x moved the data pointer' % entry)
    data = bytes(m.load(DATA_BASE + k, 1) for k in range(length, end))
    grows = []
    for site, target, args in m.calls:
        if args[0] != VEC_BASE:
            raise Reject('grow call vector argument differs at 0x%x' % site)
        grows.append((args[1], args[2]))
    if m.regs[0] != OUT_BASE:
        raise Reject('serializer 0x%x does not return its output pointer' % entry)
    return data, grows, end, m.load(OUT_BASE, 8), m


def run_visitor(image, entry, kind, form, codec, stubs, roles, text, pool):
    _exact_int(entry, 0, MASK, 'visitor entry')
    if entry not in _VISITOR_ROWS:
        raise Reject('visitor entry is not a declared visitor')
    fam, want_kind, want_form, want_codec = _VISITOR_ROWS[entry]
    if type(kind) is not str or kind not in _KINDS:
        raise Reject('visitor kind is not a known kind')
    if type(form) is not str or form not in _FORMS:
        raise Reject('visitor form is not a known form')
    if (kind, form, codec) != (want_kind, want_form, want_codec):
        raise Reject('visitor record does not match the declared visitor')
    _exact_bytes(text, 'visitor text')
    _exact_int(pool, 0, MASK, 'variant pool')
    if pool != CODEC_POOLS[codec][fam - 1]:
        raise Reject('variant pool is not the declared family pool')
    _stubs_snapshot(stubs)
    if type(roles) is not dict:
        raise Reject('visitor roles are not an exact dict')
    m = Machine(image, stubs)
    for k in range(32):
        m.store(OUT_BASE + k, 0xa5, 1)
    # Pad past the input so that any whole-word read is defined.  Zero is not
    # a byte of any name.
    for k in range(48):
        m.store(IN_BASE + k, 0x00, 1)
    for k, b in enumerate(text):
        m.store(IN_BASE + k, b, 1)
    m.regs[7], m.regs[6], m.regs[2] = OUT_BASE, IN_BASE, len(text)
    m.run(entry)
    if m.regs[0] != OUT_BASE:
        raise Reject('visitor 0x%x does not return its output pointer' % entry)
    seq = [roles[key] for _, key, _ in m.calls]
    if not m.calls:
        if form == 'result':
            if m.load(OUT_BASE, 1) != 0:
                raise Reject('result visitor 0x%x wrote a non-Ok byte without an error call' % entry)
            return ('ok', m.load(OUT_BASE + 1, 1), None, False), m
        return ('ok', m.load(OUT_BASE, 2), None, False), m
    want_seq = (['lossy'] if kind == 'bytes' else []) + ['unknown_variant_' + form]
    if seq[:len(want_seq)] != want_seq or seq[len(want_seq):] not in ([], ['free']):
        raise Reject('visitor 0x%x call sequence %s' % (entry, seq))
    freed = seq[-1] == 'free'
    idx = len(want_seq) - 1
    site, key, args = m.calls[idx]
    if form == 'result':
        ptr, ln, got_pool, count = args[0], args[1], args[2], args[3]
    else:
        ptr, ln, got_pool, count = args[1], args[2], args[3], args[4]
    if (got_pool, count) != (pool, len(CODEC_NAMES[codec])):
        raise Reject('unknown-%s call arguments differ at 0x%x' % (codec, site))
    shown = bytes(m.load(ptr + k, 1) for k in range(ln))
    if kind == 'bytes':
        cow = m.calls[0][2][0]
        if ptr != m.load(cow + 8, 8) or ln != m.load(cow + 16, 8):
            raise Reject('visitor 0x%x does not report the converted text' % entry)
        if freed:
            fa = m.calls[-1][2]
            if (fa[0], fa[1], fa[2]) != (OWNED_BASE, m.load(cow, 8), 0):
                raise Reject('visitor 0x%x frees the wrong buffer' % entry)
    if form == 'result':
        if m.load(OUT_BASE, 1) != 1 or m.load(OUT_BASE + 8, 8) != ERR_SENTINEL:
            raise Reject('result visitor 0x%x does not store Err(error)' % entry)
    else:
        if bytes(m.load(OUT_BASE + k, 1) for k in range(32)) != ERR_FILL:
            raise Reject('tagged visitor 0x%x does not carry the 32-byte error' % entry)
    return ('err', None, shown, freed), m


MUTATION_BYTES = (0x00, 0x09, 0x0a, 0x80, 0xc3, 0xe2, 0xff) + tuple(range(0x20, 0x7f, 2))


def visitor_inputs():
    seen = []
    have = set()

    def add(t):
        if t not in have:
            have.add(t)
            seen.append(t)
    add(b'')
    every = NAMES + FIELD_NAMES
    for n in every:
        add(n)
        for k in range(len(n) + 1):
            add(n[:k])
        add(n + b'x')
        add(n + n[-1:])
        add(n + b'\0')
        add(n.lower())
        add(n.upper())
        add(n[:-1] + b'\xff')
        add(n[:1] + b'\xc3\xa9' + n[3:])
        for pos in range(len(n)):
            for v in MUTATION_BYTES:
                add(n[:pos] + bytes([v]) + n[pos + 1:])
            add(n[:pos] + bytes([n[pos] ^ 0x20]) + n[pos + 1:])
    for a in every:
        for b in every:
            if a != b:
                add(a[:len(a) // 2] + b[len(b) // 2:])
                add(a + b)
    for ln in range(0, 20):
        add(b'A' * ln)
        add(b'\x80' * ln)
    return seen


def serializer_inputs(codec):
    """(tag, capacity, length): every declared tag across both reserve edges;
    for the vote chain also every other tag byte with no spare room and with
    ample room (the category table is unchecked, so other bytes are undefined)."""
    _codec_snapshot(codec)
    rows = []
    for tag in range(len(CODEC_NAMES[codec])):
        for length in (0, 1, 7, 64):
            for spare in range(0, 21):
                rows.append((tag, length + spare, length))
    if codec == 'vote':
        for tag in range(len(NAMES), 256):
            rows.append((tag, 7, 7))
            rows.append((tag, 64, 0))
    return rows


def chain_head(rows, va):
    """The vote serializer's dispatch: the instructions before the first arm's
    vector load, which must be exactly one test and one compare, each with one
    conditional branch."""
    _exact_int(va, 0, MASK, 'dispatch address')
    if type(rows) is not list or not rows:
        raise Reject('dispatch rows are not an exact list')
    for r in rows:
        _insn_snapshot(r)
    head = []
    for r in rows:
        if r.op == 'mov' and r.rm[0] == 'mem' and r.rm[1] == 2:
            break
        head.append(r)
    tests = [r for r in head if r.op in ('test', 'cmp')]
    jumps = [r for r in head if r.target is not None]
    if len(tests) != 2 or len(jumps) != 2:
        raise Reject('serializer 0x%x tag dispatch is not a two-compare chain' % va)
    return head


def dispatch_head(rows, va):
    """The instructions up to the serializer's indirect jump.  They carry no
    compare or conditional branch: the tag byte indexes the table unchecked,
    so only tags 0..3 are defined inputs (the enum's validity invariant)."""
    _exact_int(va, 0, MASK, 'dispatch address')
    if type(rows) is not list or not rows:
        raise Reject('dispatch rows are not an exact list')
    for r in rows:
        _insn_snapshot(r)
    head = []
    for r in rows:
        head.append(r)
        if r.op == 'jmpind':
            break
    if not head or head[-1].op != 'jmpind' or any(r.op in ('cmp', 'test') or r.target is not None for r in head):
        raise Reject('serializer 0x%x dispatch head is not an unchecked table jump' % va)
    return head


def esc(b):
    _exact_bytes(b, 'escaped bytes')
    return b.hex() if b else '-'


def build(data):
    _exact_bytes(data, 'capture data')
    _names_snapshot(NAMES)
    _names_snapshot(FIELD_NAMES, 'category name table')
    for p in VARIANT_POOLS + FIELD_POOLS:
        _exact_int(p, 0, MASK, 'variant pool')
    if hashlib.sha256(data).hexdigest() != SHA115:
        raise Reject('input is not node #115')
    image = Image(data)
    _, recs, _ = fde_extents.fde_extents(data)
    by_start = {r['start']: r for r in recs}
    functions, insn_rows = [], []
    bodies = {}
    for role, va in FUNCTIONS:
        if va not in by_start:
            raise Reject('0x%x is not an FDE start' % va)
        rec = by_start[va]
        rows = linear(image, va, rec['end'])
        bodies[va] = rows
        body = image.read(va, rec['end'] - va)
        calls = sorted(set('0x%x' % r.target for r in rows if r.op == 'call')
                       | set('slot:0x%x' % r.rm[4] for r in rows if r.op == 'callslot'))
        functions.append(dict(role=role, entry='0x%x' % va, fde_end='0x%x' % rec['end'], fde_bytes=rec['end'] - va,
                              decoded_instructions=len(rows), decoded_bytes=sum(r.length for r in rows),
                              lsda='none' if rec['lsda'] is None else '0x%x' % rec['lsda'],
                              sha256=hashlib.sha256(body).hexdigest(), callees=','.join(calls)))
        for r in rows:
            insn_rows.append((role, '0x%x' % va, '0x%x' % r.va, r.length, r.raw.hex(), r.op,
                              '' if r.target is None else '0x%x' % r.target))

    # Callee roles from the body shapes: the serializers' direct calls are the
    # grow helper; a bytes visitor's first slot call is the lossy conversion and
    # its second the free; a visitor's direct call is the unknown-variant
    # callee of its output form.  _Unwind_Resume sits on landing pads only.
    stubs, roles = {}, {}

    def bind(key, role, fn):
        if roles.get(key, role) != role:
            raise Reject('callee %s has two roles' % (key,))
        roles[key] = role
        stubs[key] = fn
    unwind = set()
    for va, _, _ in SERIALIZERS:
        for r in bodies[va]:
            if r.op == 'call':
                bind(r.target, 'grow', grow_stub)
    for va, fam, kind, form, codec in VISITORS:
        rows = bodies[va]
        slots = []
        for r in rows:
            if r.op == 'callslot' and r.rm[4] not in slots:
                slots.append(r.rm[4])
        if kind == 'bytes':
            if len(slots) != 2:
                raise Reject('bytes visitor 0x%x does not use two slots' % va)
            bind(('slot', slots[0]), 'lossy', lossy_stub)
            bind(('slot', slots[1]), 'free', free_stub)
        elif slots:
            raise Reject('str visitor 0x%x calls through a slot' % va)
        direct = sorted(set(r.target for r in rows if r.op == 'call'))
        last = [r for r in rows if r.op == 'call'][-1].target if kind == 'bytes' else None
        for t in direct:
            if t == last:
                unwind.add(t)
                continue
            bind(t, 'unknown_variant_' + form, unknown_ptr_stub if form == 'result' else unknown_fill_stub)
    if len(unwind) != 1:
        raise Reject('landing-pad resume target is not unique')
    callee_rows = sorted(('slot:0x%x' % k[1] if isinstance(k, tuple) else '0x%x' % k, v) for k, v in roles.items())
    callee_rows.append(('0x%x' % unwind.pop(), 'unwind_resume (landing pads only)'))

    # Serializer tag dispatch (vote: test/cmp chain; category: unchecked
    # jump table) and arms.
    jt_rows, arm_rows, unchecked_heads = [], [], []
    for va, codec, how in SERIALIZERS:
        rows = bodies[va]
        names = CODEC_NAMES[codec]
        head_vas = set()
        if how == 'chain':
            head = chain_head(rows, va)
            head_vas = {r.va for r in head}
            for r in head:
                if r.op in ('test', 'cmp', 'movzx8') or r.target is not None:
                    jt_rows.append(('0x%x' % va, codec, 'chain', '0x%x' % r.va, r.op,
                                    '-' if r.imm is None else '%d' % r.imm,
                                    '-' if r.target is None else '0x%x' % r.target, r.raw.hex()))
        else:
            leas = [r for r in rows[:8] if r.op == 'lea' and r.rm[5]]
            if len(leas) != 1:
                raise Reject('serializer 0x%x has no single jump-table base' % va)
            base = leas[0].rm[4]
            head = dispatch_head(rows, va)
            unchecked_heads.append(('0x%x' % va, len(head), ' '.join(r.op for r in head)))
            starts = {r.va for r in rows}
            for tag in range(len(names)):
                rel = sx(struct.unpack('<I', image.read(base + 4 * tag, 4))[0], 32)
                tgt = base + rel
                if tgt not in starts:
                    raise Reject('jump-table row %d of 0x%x is not an instruction start' % (tag, va))
                jt_rows.append(('0x%x' % va, codec, 'table_row_%d' % tag, '0x%x' % (base + 4 * tag), 'rel32',
                                '%d' % rel, '0x%x' % tgt, names[tag].decode()))
        for r in rows:
            if r.va in head_vas:
                continue
            if r.op == 'mov' and r.ext == 'imm' and r.rm[0] == 'mem':
                raw = (r.imm & ((1 << (8 * r.size)) - 1)).to_bytes(r.size, 'little')
                kind = 'marker' if r.size == 1 and raw[0] >= 0xa0 else 'name_bytes'
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'store%d' % (8 * r.size), kind, raw.hex(),
                                 raw.decode('latin-1') if kind == 'name_bytes' else '-'))
            elif r.op == 'movimm' and r.size == 8:
                raw = r.imm.to_bytes(8, 'little')
                text = raw.decode('ascii') if all(0x20 <= c < 0x7f for c in raw) else '-'
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'movabs', 'name_bytes' if text != '-' else 'result_word',
                                 raw.hex(), text))
            elif r.op == 'movups_load' and r.rm[0] == 'mem' and r.rm[5]:
                raw = image.read(r.rm[4], 16)
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'movups_rip', 'name_bytes', raw.hex(), raw.decode('ascii')))
            elif r.op == 'cmp' and r.ext == 'imm':
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'cmp_imm', 'reserve_bound', '%d' % r.imm, '-'))
            elif r.op == 'movimm' and r.reg == 2:
                arm_rows.append(('0x%x' % va, '0x%x' % r.va, 'movimm_rdx', 'grow_additional', '%d' % r.imm, '-'))

    # Visitor literals and variant-pool references.
    lit_rows, var_rows, pools = [], [], {}
    for va, fam, kind, form, codec in VISITORS:
        rows = bodies[va]
        leas = [r for r in rows if r.op == 'lea' and r.rm[5]]
        if len(leas) != 1:
            raise Reject('visitor 0x%x does not reference exactly one pool' % va)
        pools[va] = leas[0].rm[4]
        var_rows.append(('0x%x' % va, codec, fam, kind, form, '0x%x' % leas[0].va, '0x%x' % pools[va]))
        for r in rows:
            if r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'reg' and r.rm[1] == 2:
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'length_gate', '%d' % r.imm))
            elif r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'mem' and r.size == 1:
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'byte+%d' % r.rm[4], chr(r.imm)))
            elif r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'reg' and r.imm < 0x80:
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'first_byte', chr(r.imm)))
            elif r.op == 'xor' and r.ext == 'imm' and r.rm[0] == 'reg':
                n = 2 if r.imm > 0xff else 1
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'xor_imm%d' % (8 * n),
                                 (r.imm & ((1 << (8 * n)) - 1)).to_bytes(n, 'little').decode('ascii')))
            elif r.op == 'movimm' and r.size == 8:
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'movabs_imm64', r.imm.to_bytes(8, 'little').decode('ascii')))
            elif r.op == 'pcmpeqb' and r.rm[0] == 'mem':
                raw = image.read(r.rm[4], 16)
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'pcmpeqb_rip_0x%x' % r.rm[4], raw.hex()))
            elif r.op == 'mov' and r.ext == 'imm' and r.rm[0] == 'mem' and r.rm[1] in (0, 7):
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'result_store%d+%d' % (8 * r.size, r.rm[4]), '0x%x' % r.imm))
    for codec, want_pools in sorted(CODEC_POOLS.items()):
        got = tuple(sorted(set(pools[v[0]] for v in VISITORS if v[4] == codec)))
        if got != want_pools:
            raise Reject('%s pool references differ: %s' % (codec, ['0x%x' % p for p in got]))

    table_rows = []
    for codec in ('vote', 'category'):
        names = CODEC_NAMES[codec]
        for pool in CODEC_POOLS[codec]:
            relocs = image.relative_addends({pool + 16 * k for k in range(len(names))})
            texts = []
            for k in range(len(names)):
                slot = pool + 16 * k
                if slot not in relocs:
                    raise Reject('no RELATIVE relocation for %s slot 0x%x' % (codec, slot))
                pos, add = relocs[slot]
                ln = struct.unpack('<Q', image.read(slot + 8, 8))[0]
                text = image.read(add, ln)
                texts.append(text)
                table_rows.append((codec, '0x%x' % pool, k, '0x%x' % slot, '0x%x' % pos, '0x%x' % add, ln,
                                   text.decode('ascii')))
            if tuple(texts) != names:
                raise Reject('%s name pool 0x%x differs from reconstruction order' % (codec, pool))

    # Serializer comparison.
    ser_rows, ser_ok, ser_total = [], 0, 0
    neg_ser = {'str8_marker': [wrong_serialize_marker, 0], 'reserve_on_equal': [wrong_serialize_strict, 0],
               'no_name_reserve': [wrong_serialize_no_reserve, 0], 'alphabetical_tags': [wrong_serialize_order, 0],
               'tag_mod_3': [wrong_serialize_mod3, 0], 'checked_vote_table': [wrong_serialize_checked_table, 0]}
    path_counts = {}
    for va, codec, how in SERIALIZERS:
        for tag, cap, length in serializer_inputs(codec):
            got, grows, end, word, m = run_serializer(image, va, stubs, tag, cap, length)
            want = recon_serialize(codec, tag, cap, length)
            same = (got, grows, end, word) == want
            ser_total += 1
            ser_ok += same
            key = (va, len(m.trace), 'grow%d' % len(grows))
            path_counts[key] = path_counts.get(key, 0) + 1
            for item in neg_ser.values():
                item[1] += (got, grows, end, word) != item[0](codec, tag, cap, length)
            ser_rows.append(('0x%x' % va, codec, tag, cap, length, esc(got),
                             ';'.join('%d+%d' % g for g in grows) or '-', end, '0x%016x' % word,
                             CODEC_NAMES[codec][arm(codec, tag)].decode(), 'match' if same else 'MISMATCH'))

    # Visitor comparison.
    inputs = visitor_inputs()
    vis_rows, vis_ok, vis_total = [], 0, 0
    neg_vis = {'prefix_match': wrong_prefix, 'case_fold': wrong_casefold, 'swap_first_two': wrong_swap,
               'first4_only': wrong_first4, 'length_only': wrong_length_only,
               'first_byte_only': wrong_first_byte}
    neg_counts = {k: 0 for k in neg_vis}
    neg_counts['raw_error_text'] = 0
    lossy_inputs = owned_frees = 0
    for text in inputs:
        row = [esc(text), len(text)]
        outcomes = []
        for va, fam, kind, form, codec in VISITORS:
            names = CODEC_NAMES[codec]
            got, m = run_visitor(image, va, kind, form, codec, stubs, roles, text, pools[va])
            want = recon_visitor(kind, form, text, names=names)
            same = got == want
            vis_total += 1
            vis_ok += same
            key = (va, len(m.trace), got[0] + ('+free' if got[3] else ''))
            path_counts[key] = path_counts.get(key, 0) + 1
            owned_frees += got[3]
            for name, fn in neg_vis.items():
                neg_counts[name] += got != recon_visitor(kind, form, text, fn, names)
            neg_counts['raw_error_text'] += got != wrong_raw_error(kind, form, text, names)
            if got[0] == 'ok':
                cell = 'ok:0x%x' % got[1]
            else:
                cell = 'err' + (':lossy' if got[2] != text else '') + (':free' if got[3] else '')
            outcomes.append(cell + ('' if same else '!'))
        lossy_inputs += lossy(text)[1]
        row += outcomes
        for names in (NAMES, FIELD_NAMES):
            tag = recon_classify(text, names)
            row.append('-' if tag is None else names[tag].decode())
        row.append('match' if all(not o.endswith('!') for o in outcomes) else 'MISMATCH')
        vis_rows.append(tuple(row))

    paths = [('0x%x' % va, steps, status, n) for (va, steps, status), n in sorted(path_counts.items())]
    negatives = ([('serializer', k, v[1], ser_total) for k, v in sorted(neg_ser.items())]
                 + [('visitor', k, v, vis_total) for k, v in sorted(neg_counts.items())])
    accepted = sum(1 for r in vis_rows if r[-2] != '-' or r[-3] != '-')
    summary = dict(
        target='node115', sha256=SHA115, component='action-wire', task='none',
        functions=len(FUNCTIONS), decoded_instructions=len(insn_rows),
        vote_names=[n.decode() for n in NAMES], vote_pools=['0x%x' % p for p in VARIANT_POOLS],
        category_names=[n.decode() for n in FIELD_NAMES], category_pools=['0x%x' % p for p in FIELD_POOLS],
        serializer_cases=ser_total, serializer_matches=ser_ok,
        visitor_inputs=len(inputs), accepted_inputs=accepted, invalid_utf8_inputs=lossy_inputs,
        visitor_cases=vis_total, visitor_matches=vis_ok, owned_copy_frees=owned_frees,
        callees={a: b for a, b in callee_rows},
        distinct_paths=len(paths),
        unchecked_dispatch_heads={a: '%d: %s' % (n, ops) for a, n, ops in unchecked_heads},
        negative_controls={'%s/%s' % (a, b): n for a, b, n, _ in negatives},
        all_negative_controls_caught=all(n > 0 for _, _, n, _ in negatives),
        reconstruction_matches_all=(ser_ok == ser_total and vis_ok == vis_total),
    )
    return dict(functions=functions, instructions=insn_rows, jump_tables=jt_rows, arms=arm_rows, literals=lit_rows,
                variant_refs=var_rows, variant_tables=table_rows, callees=callee_rows, serializer=ser_rows,
                visitor=vis_rows, paths=paths, negatives=negatives, summary=summary)


def tsv(header, rows):
    if type(header) is not tuple or not header or any(type(h) is not str or not h for h in header):
        raise Reject('tsv header is not an exact tuple')
    if type(rows) is not list:
        raise Reject('tsv rows are not an exact list')
    for r in rows:
        if type(r) not in (tuple, list) or len(r) != len(header):
            raise Reject('tsv row has the wrong shape')
        for c in r:
            if type(c) is bool or type(c) not in (str, int):
                raise Reject('tsv cell is not an exact cell')
    return '\t'.join(header) + '\n' + ''.join('\t'.join(str(c) for c in r) + '\n' for r in rows)


def render(result):
    if type(result) is not dict:
        raise Reject('render input is not an exact dict')
    for k in ('functions', 'instructions', 'jump_tables', 'arms', 'literals', 'variant_refs',
              'variant_tables', 'callees', 'serializer', 'visitor', 'paths', 'negatives', 'summary'):
        if k not in result:
            raise Reject('render input is missing %s' % k)
    f = result['functions']
    if type(f) is not list or not f or any(type(r) is not dict for r in f):
        raise Reject('render functions are not exact records')
    keys = list(f[0].keys())
    return {
        'functions.tsv': tsv(keys, [[row[k] for k in keys] for row in f]),
        'instructions.tsv': tsv(('role', 'function', 'va', 'length', 'bytes', 'op', 'target'), result['instructions']),
        'callees.tsv': tsv(('callee', 'role'), result['callees']),
        'serializer-dispatch.tsv': tsv(('serializer', 'codec', 'step', 'va', 'op', 'imm_or_rel32', 'target', 'bytes_or_arm'), result['jump_tables']),
        'serializer-arms.tsv': tsv(('serializer', 'va', 'form', 'kind', 'value_hex', 'text'), result['arms']),
        'visitor-literals.tsv': tsv(('visitor', 'va', 'form', 'value'), result['literals']),
        'name-pool-refs.tsv': tsv(('visitor', 'codec', 'family', 'input', 'output', 'lea_va', 'pool'), result['variant_refs']),
        'name-pools.tsv': tsv(('codec', 'pool', 'index', 'slot', 'rela_file_offset', 'text_va', 'length', 'text'), result['variant_tables']),
        'serializer-cases.tsv': tsv(('serializer', 'codec', 'tag', 'capacity', 'length', 'appended_hex', 'grow_calls', 'final_length', 'result_word', 'arm', 'verdict'), result['serializer']),
        'visitor-cases.tsv': tsv(('input_hex', 'length') + tuple('0x%x' % v[0] for v in VISITORS) + ('vote', 'category', 'verdict'), result['visitor']),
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
        print(json.dumps(result['summary'], indent=1, sort_keys=True), file=sys.stderr)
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
