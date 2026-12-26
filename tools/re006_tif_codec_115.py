#!/usr/bin/env python3
"""Reconstruct the node #115 five-name order time-in-force (Tif) codec and prove it.

The Tif enum has the wire names Alo, Ioc, Gtc, FrontendMarket and
LiquidationMarket.  The producer authenticates the #115 capture, locates
thirteen selected bodies by their unwind (FDE) extents and runs each body's
original machine code in a small interpreter for the fixed x86-64 instruction
subset those bodies use:

* three msgpack serializers (jump table on the tag byte, fixstr marker,
  two capacity-reserve branches per arm, `Ok` result word);
* ten name visitors in three copy families: `&str` visitors that return a
  one-byte Result (tag in byte 1, error pointer at +8), `&str` visitors that
  write a tagged word `0x09 | tag << 8`, and the matching `&[u8]` visitors that
  convert unknown input with a lossy UTF-8 conversion before reporting it and
  free the converted copy when it is owned.

Every interpreted result is compared with an independent pure-Python
reconstruction.  Jump-table rows, visitor literals and the variant-name pools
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

NAMES = (b'Alo', b'Ioc', b'Gtc', b'FrontendMarket', b'LiquidationMarket')
# &[&str; 5] pools passed to the unknown-variant callees, one per copy family
VARIANT_POOLS = (0x6432898, 0x648a608, 0x64a2b28)

SERIALIZERS = (0x25da5c0, 0x4497590, 0x5192420)
# (entry, family, input kind, output form)
VISITORS = (
    (0x25ce8d0, 1, 'bytes', 'result'),
    (0x25ceb10, 1, 'bytes', 'tagged'),
    (0x25ced60, 1, 'str', 'result'),
    (0x25cee60, 1, 'str', 'tagged'),
    (0x4446ea0, 2, 'bytes', 'tagged'),
    (0x44470f0, 2, 'bytes', 'result'),
    (0x4447330, 2, 'str', 'result'),
    (0x4447430, 2, 'str', 'tagged'),
    (0x5171010, 3, 'bytes', 'tagged'),
    (0x5171260, 3, 'str', 'tagged'),
)
FUNCTIONS = ([('serializer', va) for va in SERIALIZERS]
             + [('visitor_%s_%s' % (kind, form), va) for va, _, kind, form in VISITORS])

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


def _exact_emit_text(value):
    if type(value) is not str or any(
            ch in value for ch in '\t\n\r\x00'):
        raise ValueError('emit requires plain exact text cells')
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('emit requires UTF-8 text cells') from None
    return value


def _exact_emit_cell(cell):
    if type(cell) is int:
        return cell
    return _exact_emit_text(cell)


def _exact_emit_header(header):
    if type(header) not in (list, tuple) or not header:
        raise ValueError('emit requires a non-empty exact header')
    for cell in header:
        _exact_emit_text(cell)
        if not cell:
            raise ValueError('emit requires named header cells')
    if len(set(header)) != len(header):
        raise ValueError('emit requires unique header cells')
    return header


def _exact_emit_materialise(rows):
    if type(rows) in (str, bytes, dict):
        raise ValueError('emit requires exact rows')
    try:
        return list(rows)
    except TypeError:
        raise ValueError('emit requires exact rows') from None


def _exact_emit_rows(header, rows):
    _exact_emit_header(header)
    rows = _exact_emit_materialise(rows)
    for row in rows:
        if type(row) not in (list, tuple) or len(row) != len(header):
            raise ValueError('emit row does not match its header')
        for cell in row:
            _exact_emit_cell(cell)
    return rows


def _exact_emit_dict_rows(columns, rows, allow_none=False, skip=()):
    _exact_emit_header(columns)
    skip = set(skip) if type(skip) in (list, tuple) else set()
    rows = _exact_emit_materialise(rows)
    for row in rows:
        if type(row) is not dict:
            raise ValueError('emit requires exact dict rows')
        for key in columns:
            if key in skip or key not in row:
                continue
            cell = row[key]
            if cell is None and allow_none:
                continue
            _exact_emit_cell(cell)
    return rows


def _exact_emit_dict_table(rows):
    rows = _exact_emit_materialise(rows)
    if not rows or type(rows[0]) is not dict:
        raise ValueError('emit requires a non-empty exact dict table')
    columns = list(rows[0])
    _exact_emit_header(columns)
    for row in rows:
        if type(row) is not dict or set(row) != set(columns):
            raise ValueError('emit dict row does not match its header')
        for cell in row.values():
            _exact_emit_cell(cell)
    return rows


def _exact_emit_table(rows, header_first=True):
    rows = _exact_emit_materialise(rows)
    if not rows:
        if header_first:
            raise ValueError('emit requires a non-empty exact table')
        return rows
    if header_first:
        _exact_emit_header(rows[0])
    width = len(rows[0]) if type(rows[0]) in (list, tuple) else -1
    for row in rows:
        if type(row) not in (list, tuple) or len(row) != width:
            raise ValueError('emit row does not match its header')
        for cell in row:
            _exact_emit_cell(cell)
    return rows


def _exact_emit_prerendered(header, rows):
    _exact_emit_header(header)
    rows = _exact_emit_materialise(rows)
    for row in rows:
        if type(row) is not str or any(
                ch in row for ch in '\n\r\x00') \
                or row.count('\t') != len(header) - 1:
            raise ValueError(
                'emit requires exact pre-rendered rows matching '
                'the header')
        try:
            row.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('emit requires UTF-8 rows') from None
    return rows


def _exact_emit_cells(cells):
    for cell in cells:
        _exact_emit_cell(cell)
    return cells


def _exact_emit_name(name):
    _exact_emit_text(name)
    if not name or '/' in name or '\\' in name or name in ('.', '..'):
        raise ValueError('emit requires a plain packet file name')
    return name


def _exact_emit_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_emit_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_emit_json_value(
                item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact "
        "JSON form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_emit_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced."""
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_emit_json_value(value), **kwargs)

class Reject(Exception):
    pass


def u64(x):
    if type(x) is not int:
        raise ValueError('u64 requires exact int x')
    return x & MASK


def sx(value, bits):
    if type(value) is not int or type(bits) is not int:
        raise ValueError('sx requires exact int value/bits')
    if bits not in (8, 16, 32, 64) or not 0 <= value < (1 << bits):
        raise ValueError('sx value/bits outside the modelled widths')
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


_MISSING = object()


def _require_fields(obj, *names):
    # A field deleted after construction used to crash the read
    # path with a raw AttributeError instead of a clean refusal.
    # Preflight before reading.
    for name in names:
        if getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


class Image:
    def __init__(self, data):
        if type(data) is not bytes:
            raise Reject('image data must be exact bytes')
        self.data = data
        self.secs = [s for s in elf_index.sections(data) if s['type'] != 8 and s['address']]
        rela = [s for s in elf_index.sections(data) if s['type'] == 4 and s['name'] == '.rela.dyn']
        if len(rela) != 1:
            raise Reject('expected one .rela.dyn')
        self.rela = rela[0]
        self.cache = {}

    def section_of(self, va):
        _require_fields(self, "secs")
        if type(va) is not int or not 0 <= va <= MASK:
            raise Reject('VA outside the modelled address space')
        hits = [s for s in self.secs if s['address'] <= va < s['address'] + s['size']]
        if len(hits) != 1:
            raise Reject('VA 0x%x is not in exactly one file-backed section' % va)
        return hits[0]

    def read(self, va, n):
        _require_fields(self, "data", "secs")
        if type(n) is not int or n < 0:
            raise Reject('read length outside the modelled domain')
        s = self.section_of(va)
        if va + n > s['address'] + s['size']:
            raise Reject('read crosses section end at 0x%x' % va)
        off = s['offset'] + va - s['address']
        if off < 0 or off + n > len(self.data):
            raise Reject('read crosses file end at 0x%x' % va)
        return self.data[off:off + n]

    def relative_addends(self, wanted):
        _require_fields(self, "rela", "data")
        if type(wanted) not in (set, frozenset) or any(type(w) is not int or not 0 <= w <= MASK for w in wanted):
            raise Reject('wanted relocations outside the modelled domain')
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
        for k in self.__slots__:
            setattr(self, k, kw.get(k))


JCC8 = {0x74: 'je', 0x75: 'jne', 0x72: 'jb', 0x73: 'jae', 0x76: 'jbe', 0x77: 'ja', 0x7e: 'jle', 0x7f: 'jg',
        0xeb: 'jmp'}
JCC32 = {0x0f84: 'je', 0x0f85: 'jne', 0x0f82: 'jb', 0x0f83: 'jae', 0x0f86: 'jbe', 0x0f87: 'ja', 0x0f8e: 'jle',
         0x0f8f: 'jg'}


def decode(image, va):
    """Decode one instruction of the supported subset; raise Reject otherwise."""
    if type(va) is not int or not 0 <= va <= MASK:
        raise Reject('decode VA outside the modelled address space')
    if va in image.cache:
        return image.cache[va]
    raw = image.read(va, 16)
    if len(raw) < 16:
        raise Reject('truncated instruction at 0x%x' % va)
    i = 0
    opsize16 = rep = False
    def need(k):
        if i + k > len(raw):
            raise Reject('truncated instruction at 0x%x' % va)
    while i < len(raw) and raw[i] in (0x66, 0xf3):
        if raw[i] == 0x66:
            opsize16 = True
        else:
            rep = True
        i += 1
    need(1)
    rex = 0
    if 0x40 <= raw[i] <= 0x4f:
        rex = raw[i]
        i += 1
    w = bool(rex & 8)
    rex_r, rex_x, rex_b = (rex >> 2) & 1, (rex >> 1) & 1, rex & 1
    need(1)
    op = raw[i]
    i += 1
    two = False
    if op == 0x0f:
        need(1)
        op = 0x0f00 | raw[i]
        i += 1
        two = True
    size = 8 if w else (2 if opsize16 else 4)

    def modrm():
        nonlocal i
        need(1)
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
            need(1)
            sib = raw[i]
            i += 1
            scale = 1 << (sib >> 6)
            idx = ((sib >> 3) & 7) | (rex_x << 3)
            index = None if idx == 4 else idx
            b = sib & 7
            if b == 5 and mod == 0:
                need(4)
                disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
                i += 4
            else:
                base = b | (rex_b << 3)
        elif rm == 5 and mod == 0:
            riprel = True
            need(4)
            disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
            i += 4
        else:
            base = rm | (rex_b << 3)
        if mod == 1:
            need(1)
            disp = sx(raw[i], 8)
            i += 1
        elif mod == 2:
            need(4)
            disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
            i += 4
        return reg, ('mem', base, index, scale, disp, riprel), (m >> 3) & 7

    def imm(n):
        nonlocal i
        need(n)
        v = int.from_bytes(raw[i:i + n], 'little')
        i += n
        return v

    kw = dict(va=va, w=w, size=size)
    if rep and not (two and op == 0x0f6f):
        raise Reject('unsupported f3 form at 0x%x' % va)
    if not two and op in (0x01, 0x03, 0x09, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1a, 0x1b, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x85, 0x89, 0x8b, 0x88, 0x8d, 0x63):
        reg, rm, _ = modrm()
        names = {0x01: 'add', 0x03: 'add', 0x09: 'or', 0x0b: 'or', 0x10: 'adc', 0x11: 'adc', 0x12: 'adc',
                 0x13: 'adc', 0x18: 'sbb', 0x19: 'sbb', 0x1a: 'sbb', 0x1b: 'sbb', 0x29: 'sub', 0x2b: 'sub',
                 0x31: 'xor', 0x33: 'xor', 0x39: 'cmp', 0x3b: 'cmp', 0x85: 'test', 0x89: 'mov', 0x8b: 'mov',
                 0x88: 'mov', 0x8d: 'lea', 0x63: 'movsxd'}
        to_reg = op in (0x03, 0x0b, 0x12, 0x13, 0x1a, 0x1b, 0x2b, 0x33, 0x3b, 0x8b, 0x8d, 0x63)
        if op in (0x10, 0x12, 0x18, 0x1a):
            # Byte ADC/SBB whatever REX.W says; without any REX, registers
            # 4-7 would be ah/ch/dh/bh, which this subset refuses.
            if not rex and ((reg & 7) >= 4 or (rm[0] == 'reg' and 4 <= rm[1] <= 7)):
                raise Reject('legacy high-byte register at 0x%x' % va)
            kw['size'] = 1
        if op == 0x88:
            kw['size'] = 1
            if not rex and (reg & 7) >= 4:
                raise Reject('legacy high-byte register at 0x%x' % va)
        kw.update(op=names[op], reg=reg, rm=rm, ext='to_reg' if to_reg else 'to_rm')
    elif not two and op in (0x83, 0x81, 0x80):
        reg, rm, sub = modrm()
        names = {0: 'add', 1: 'or', 2: 'adc', 3: 'sbb', 4: 'and', 5: 'sub', 6: 'xor', 7: 'cmp'}
        if sub not in names:
            raise Reject('unsupported group-1 form at 0x%x' % va)
        if op == 0x80:
            if sub in (2, 3) and not rex and rm[0] == 'reg' and 4 <= rm[1] <= 7:
                raise Reject('legacy high-byte register at 0x%x' % va)
            kw['size'] = 1
            v = imm(1)
        elif op == 0x83:
            v = sx(imm(1), 8)
        else:
            v = sx(imm(2), 16) if opsize16 else sx(imm(4), 32)
        kw.update(op=names[sub], rm=rm, imm=v, ext='imm')
    elif not two and op in (0x05, 0x0d, 0x14, 0x15, 0x1c, 0x1d, 0x25, 0x2d, 0x35, 0x3d):
        if op in (0x14, 0x1c):
            kw['size'] = 1
            v = imm(1)
        else:
            v = sx(imm(2), 16) if opsize16 else sx(imm(4), 32)
        names = {0x05: 'add', 0x0d: 'or', 0x14: 'adc', 0x15: 'adc', 0x1c: 'sbb', 0x1d: 'sbb',
                 0x25: 'and', 0x2d: 'sub', 0x35: 'xor', 0x3d: 'cmp'}
        kw.update(op=names[op], rm=('reg', 0), imm=v, ext='imm')
    elif not two and 0xb8 <= op <= 0xbf:
        r = (op - 0xb8) | (rex_b << 3)
        # 66 b8+rw is mov r16, imm16: the operand-size prefix shrinks the
        # immediate to 2 bytes (REX.W still takes imm64); reading imm32
        # consumed the next instruction and zero-extended over the high bits.
        v = imm(8) if w else imm(2) if opsize16 else imm(4)
        kw.update(op='movimm', reg=r, imm=v, size=8 if w else 2 if opsize16 else 4)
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
        kw.update(op='movd', reg=reg, rm=rm, size=8 if w else 4)
    elif two and op in (0x0f74, 0x0fdb) and opsize16:
        reg, rm, _ = modrm()
        kw.update(op='pcmpeqb' if op == 0x0f74 else 'pand', reg=reg, rm=rm, size=16)
    elif two and op == 0x0fd7 and opsize16:
        reg, rm, _ = modrm()
        if rm[0] != 'reg':
            raise Reject('pmovmskb from memory at 0x%x' % va)
        kw.update(op='pmovmskb', reg=reg, rm=rm, size=4)
    elif two and op in (0x0fc0, 0x0fc1):
        reg, rm, _ = modrm()
        if op == 0x0fc0:
            # Byte form whatever REX.W says; without any REX, registers
            # 4-7 would be ah/ch/dh/bh, which this subset refuses.
            if not rex and ((reg & 7) >= 4 or (rm[0] == 'reg' and 4 <= rm[1] <= 7)):
                raise Reject('legacy high-byte register at 0x%x' % va)
            kw['size'] = 1
        kw.update(op='xadd', reg=reg, rm=rm)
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
        if sub in (2, 4) and opsize16 and not w:
            # 66h FF /2 and /4 are CALL/JMP r/m16: the target is the
            # zero-extended word operand (and CALL pushes a 2-byte
            # return address), not the r/m64 form modelled here.
            raise Reject('66h indirect call/jmp form not modelled at 0x%x' % va)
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
        kw.update(op='push', size=2 if (opsize16 and not w) else 8, reg=(op - 0x50) | (rex_b << 3))
    elif not two and 0x58 <= op <= 0x5f:
        kw.update(op='pop', size=2 if (opsize16 and not w) else 8, reg=(op - 0x58) | (rex_b << 3))
    elif not two and op == 0xc3:
        if opsize16 and not w:
            # 66h C3 is RETW: it pops a 2-byte return address, not
            # the 8-byte slot the ret semantics below consume.
            raise Reject('66h ret form not modelled at 0x%x' % va)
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
        if type(stubs) is not dict or not hasattr(image, 'read'):
            raise Reject('machine requires an image and a stub table')
        self.image = image
        self.stubs = stubs
        self.regs = {n: 0 for n in range(16)}
        self.xmm = {n: 0 for n in range(16)}
        self.mem = {}
        self.zf = self.cf = self.sf = self.of = False
        self.calls = []
        self.trace = []

    def load(self, addr, n):
        if type(addr) is not int or type(n) is not int or n not in (1, 2, 4, 8, 16) or not 0 <= addr <= MASK:
            raise Reject('load outside the modelled domain')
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
        if type(addr) is not int or type(value) is not int or type(n) is not int or n not in (1, 2, 4, 8, 16) or not 0 <= value < (1 << (8 * n)):
            raise Reject('store outside the modelled domain')
        if not (0x1000_0000 <= addr and addr + n <= 0x8000_0000):
            raise Reject('store outside scratch memory at 0x%x' % addr)
        for k, b in enumerate(int(value & ((1 << (8 * n)) - 1)).to_bytes(n, 'little')):
            self.mem[addr + k] = b

    def ea(self, rm):
        if type(rm) is not tuple or len(rm) != 6 or rm[0] != 'mem' or rm[3] not in (1, 2, 4, 8) or type(rm[4]) is not int or type(rm[5]) is not bool or (rm[1] is not None and (type(rm[1]) is not int or not 0 <= rm[1] < 16)) or (rm[2] is not None and (type(rm[2]) is not int or not 0 <= rm[2] < 16)):
            raise Reject('effective address outside the modelled domain')
        _, base, index, scale, disp, riprel = rm
        if riprel:
            return disp
        a = disp
        if base is not None:
            a += self.regs[base]
        if index is not None:
            a += self.regs[index] * scale
        return u64(a)

    def get(self, rm, size):
        if size not in (1, 2, 4, 8) or type(rm) is not tuple or not rm or rm[0] not in ('reg', 'mem') or (rm[0] == 'reg' and (len(rm) != 2 or type(rm[1]) is not int or not 0 <= rm[1] < 16)):
            raise Reject('operand read outside the modelled domain')
        if rm[0] == 'reg':
            return self.regs[rm[1]] & ((1 << (8 * size)) - 1)
        return self.load(self.ea(rm), size)

    def put(self, rm, value, size):
        if size not in (1, 2, 4, 8) or type(value) is not int or type(rm) is not tuple or not rm or rm[0] not in ('reg', 'mem') or (rm[0] == 'reg' and (len(rm) != 2 or type(rm[1]) is not int or not 0 <= rm[1] < 16)):
            raise Reject('operand write outside the modelled domain')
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
        if type(rm) is not tuple or not rm or rm[0] not in ('reg', 'mem') or (rm[0] == 'reg' and (len(rm) != 2 or type(rm[1]) is not int or not 0 <= rm[1] < 16)):
            raise Reject('vector operand outside the modelled domain')
        if rm[0] == 'reg':
            return self.xmm[rm[1]]
        return self.load(self.ea(rm), 16)

    def setflags(self, result, size, cf=False, of=False):
        if size not in (1, 2, 4, 8) or type(result) is not int or type(cf) is not bool or type(of) is not bool:
            raise Reject('flag update outside the modelled domain')
        m = (1 << (8 * size)) - 1
        self.zf = (result & m) == 0
        self.sf = bool((result >> (8 * size - 1)) & 1)
        self.cf = cf
        self.of = of

    def run(self, entry, limit=600):
        if type(entry) is not int or not 0 <= entry <= MASK or type(limit) is not int or limit <= 0:
            raise Reject('run outside the modelled domain')
        self.regs[4] = STACK_TOP - 8
        self.store(self.regs[4], RETURN_SENTINEL, 8)
        pc = entry
        for _ in range(limit):
            ins = decode(self.image, pc)
            self.trace.append(pc)
            nxt = pc + ins.length
            op, size = ins.op, ins.size
            m = (1 << (8 * size)) - 1
            if op in ('add', 'adc', 'sbb', 'sub', 'cmp', 'xor', 'or', 'and', 'test'):
                if ins.ext == 'imm':
                    a, b, dst = self.get(ins.rm, size), ins.imm & m, ins.rm
                elif ins.ext == 'to_reg':
                    a, b, dst = self.regs[ins.reg] & m, self.get(ins.rm, size), ('reg', ins.reg)
                else:
                    a, b, dst = self.get(ins.rm, size), self.regs[ins.reg] & m, ins.rm
                top = 1 << (8 * size - 1)
                if op in ('add', 'adc'):
                    r = a + b + (1 if op == 'adc' and self.cf else 0)
                    self.setflags(r, size, r > m, bool(~(a ^ b) & (a ^ r) & top))
                    self.put(dst, r, size)
                elif op == 'sbb':
                    carry = 1 if self.cf else 0
                    r = (a - b - carry) & m
                    self.setflags(r, size, a < b + carry, bool((a ^ b) & (a ^ r) & top))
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
                if size == 8:
                    self.regs[ins.reg] = u64(sx(self.get(ins.rm, 4), 32))
                else:
                    self.put(('reg', ins.reg), self.get(ins.rm, size), size)
            elif op == 'movzx8':
                self.put(('reg', ins.reg), self.get(ins.rm, 1), size)
            elif op == 'movzx16':
                self.put(('reg', ins.reg), self.get(ins.rm, 2), size)
            elif op == 'movups_load':
                self.xmm[ins.reg] = self.xget(ins.rm)
            elif op == 'movups_store':
                if ins.rm[0] == 'reg':
                    self.xmm[ins.rm[1]] = self.xmm[ins.reg]
                else:
                    self.store(self.ea(ins.rm), self.xmm[ins.reg], 16)
            elif op == 'movd':
                self.xmm[ins.reg] = self.get(ins.rm, ins.size)
            elif op == 'pcmpeqb':
                # Legacy SSE m128 source must be 16-byte aligned (#GP).
                if ins.rm[0] == 'mem' and self.ea(ins.rm) % 16:
                    raise Reject('unaligned pcmpeqb m128 at 0x%x' % pc)
                a, b = self.xmm[ins.reg], self.xget(ins.rm)
                r = 0
                for k in range(16):
                    if (a >> (8 * k)) & 0xff == (b >> (8 * k)) & 0xff:
                        r |= 0xff << (8 * k)
                self.xmm[ins.reg] = r
            elif op == 'pand':
                if ins.rm[0] == 'mem' and self.ea(ins.rm) % 16:
                    raise Reject('unaligned pand m128 at 0x%x' % pc)
                self.xmm[ins.reg] &= self.xget(ins.rm)
            elif op == 'pmovmskb':
                v = self.xmm[ins.rm[1]]
                self.regs[ins.reg] = sum(((v >> (8 * k + 7)) & 1) << k for k in range(16))
            elif op in ('inc', 'dec'):
                a = self.get(ins.rm, size)
                r = (a + (1 if op == 'inc' else -1)) & m
                self.zf = r == 0
                self.sf = bool(r >> (8 * size - 1))
                # inc/dec set OF on signed overflow (INT_MAX+1 / INT_MIN-1)
                # and leave CF unchanged.
                self.of = a == ((1 << (8 * size - 1)) - 1 if op == 'inc'
                                else 1 << (8 * size - 1))
                self.put(ins.rm, r, size)
            elif op == 'xadd':
                # temp = dest + src, reg = old dest, dest = temp; flags
                # are those of the addition.
                a = self.get(ins.rm, size)
                b = self.regs[ins.reg] & m
                r = a + b
                top = 1 << (8 * size - 1)
                self.setflags(r, size, r > m, bool(~(a ^ b) & (a ^ r) & top))
                # Resolve a memory destination before reg is overwritten
                # (its base/index may be reg); writing dest last also
                # gives xadd r, r the doubled value.
                address = self.ea(ins.rm) if ins.rm[0] == 'mem' else None
                self.put(('reg', ins.reg), a, size)
                if ins.rm[0] == 'mem':
                    self.store(address, r & m, size)
                else:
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
                value = self.regs[ins.reg] & ((1 << (8 * size)) - 1)
                self.regs[4] -= size
                self.store(self.regs[4], value, size)
            elif op == 'pop':
                value = self.load(self.regs[4], size)
                self.regs[4] = u64(self.regs[4] + size)
                self.put(('reg', ins.reg), value, size)
            elif op in ('call', 'callslot'):
                key = ins.target if op == 'call' else ('slot', ins.rm[4])
                if key not in self.stubs:
                    raise Reject('call to unmodelled target %s at 0x%x' % (key, pc))
                args = tuple(self.regs[r] for r in (7, 6, 2, 1, 8))
                self.calls.append((pc, key, args))
                self.regs[0] = self.stubs[key](self, args)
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
    if type(entry) is not int or type(end) is not int or not 0 <= entry < end <= MASK + 1:
        raise Reject('linear range outside the modelled domain')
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
    vec, length, additional, align, elem = args
    if (align, elem) != (1, 1):
        raise Reject('unexpected element layout in grow call')
    cap = machine.load(vec, 8)
    machine.store(vec, max(cap * 2, length + additional, 8), 8)
    return 0


def lossy_stub(machine, args):
    """from_utf8_lossy-shaped callee: writes Cow<str> (cap or borrowed niche, ptr, len) at rdi."""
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
    return 0


def unknown_ptr_stub(machine, args):
    return ERR_SENTINEL


def unknown_fill_stub(machine, args):
    for k, b in enumerate(ERR_FILL):
        machine.store(args[0] + k, b, 1)
    return args[0]


# ---------------------------------------------------------------- reconstruction

def recon_serialize(tag, cap, length):
    if type(tag) is not int or type(cap) is not int or type(length) is not int:
        raise ValueError('recon_serialize requires exact int tag/cap/length')
    if not 0 <= tag < len(NAMES) or not 0 <= length <= cap <= MASK or length + 1 + len(NAMES[tag]) > MASK:
        raise ValueError('recon_serialize tag/cap/length outside the modelled domain')
    """msgpack fixstr of the tag's name appended to a Vec<u8>; returns
    (appended bytes, grow calls as (length, additional), final length, result word)."""
    name = NAMES[tag]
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


def recon_classify(text):
    if type(text) is not bytes:
        raise ValueError('recon_classify requires exact bytes text')
    """Exact byte-for-byte match against the five names; declaration order is the tag."""
    return NAMES.index(text) if text in NAMES else None


def lossy(text):
    if type(text) is not bytes:
        raise ValueError('lossy requires exact bytes text')
    try:
        text.decode('utf-8')
        return text, False
    except UnicodeDecodeError:
        return text.decode('utf-8', 'replace').encode('utf-8'), True


def recon_visitor(kind, form, text, classify=recon_classify):
    if type(kind) is not str or type(form) is not str or type(text) is not bytes:
        raise ValueError('recon_visitor requires exact str kind/form and bytes text')
    """Observable outcome of one visitor: (status, value, error text, freed owned copy)."""
    if kind not in ('str', 'bytes') or form not in ('result', 'tagged') or not callable(classify):
        raise ValueError('recon_visitor kind/form/classify outside the modelled domain')
    tag = classify(text)
    if tag is not None and (type(tag) is not int or not 0 <= tag < len(NAMES)):
        raise ValueError('classifier result outside the modelled domain')
    if tag is not None:
        return ('ok', tag if form == 'result' else 0x09 | (tag << 8), None, False)
    if kind == 'str':
        return ('err', None, text, False)
    shown, owned = lossy(text)
    return ('err', None, shown, owned)


# Deliberately wrong reconstructions (negative controls).
def wrong_prefix(text):
    for k, n in enumerate(NAMES):
        if text[:len(n)] == n:
            return k
    return None


def wrong_casefold(text):
    low = [n.lower() for n in NAMES]
    return low.index(text.lower()) if text.lower() in low else None


def wrong_swap(text):
    t = recon_classify(text)
    return {0: 1, 1: 0}.get(t, t)


def wrong_first16(text):
    """Compares only the first 16 bytes of LiquidationMarket (drops the movd byte)."""
    for k, n in enumerate(NAMES):
        if len(text) == len(n) and text[:16] == n[:16]:
            return k
    return None


def wrong_first_byte(text):
    """Selects a three-byte name by its first byte alone (drops the trailing compares)."""
    if len(text) == 3:
        for k in range(3):
            if text[:1] == NAMES[k][:1]:
                return k
    return recon_classify(text)


def wrong_raw_error(kind, form, text):
    tag = recon_classify(text)
    if tag is not None:
        return recon_visitor(kind, form, text)
    return ('err', None, text, False)


def wrong_serialize_marker(tag, cap, length):
    data, grows, end, word = recon_serialize(tag, cap, length)
    name = NAMES[tag]
    return bytes([0xd9, len(name)]) + name, grows, end + 1, word


def wrong_serialize_strict(tag, cap, length):
    recon_serialize(tag, cap, length)
    name = NAMES[tag]
    grows = []
    if cap == length:
        grows.append((length, 1))
        cap = max(cap * 2, length + 1, 8)
    length += 1
    if cap - length <= len(name):
        grows.append((length, len(name)))
    return bytes([0xa0 | len(name)]) + name, grows, length + len(name), OK_WORD


def wrong_serialize_no_reserve(tag, cap, length):
    data, grows, end, word = recon_serialize(tag, cap, length)
    return data, [g for g in grows if g[1] == 1], end, word


def wrong_serialize_order(tag, cap, length):
    """Alphabetical tag order (Alo, FrontendMarket, Gtc, Ioc, LiquidationMarket)."""
    alpha = sorted(range(5), key=lambda k: NAMES[k])
    if type(tag) is not int or not 0 <= tag < len(NAMES):
        raise ValueError('tag outside the modelled domain')
    return recon_serialize(alpha[tag], cap, length)


# ---------------------------------------------------------------- interpretation drivers

def run_serializer(image, entry, stubs, tag, cap, length):
    recon_serialize(tag, cap, length)
    if type(entry) is not int or not 0 <= entry <= MASK:
        raise Reject('serializer entry outside the modelled domain')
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


def run_visitor(image, entry, kind, form, stubs, roles, text, pool):
    if kind not in ('str', 'bytes') or form not in ('result', 'tagged') or type(text) is not bytes or type(pool) is not int or not 0 <= pool <= MASK or type(entry) is not int or not 0 <= entry <= MASK or type(roles) is not dict:
        raise Reject('visitor run outside the modelled domain')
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
    want_seq = (['lossy'] if kind == 'bytes' else []) + ['unknown_' + form]
    if seq[:len(want_seq)] != want_seq or seq[len(want_seq):] not in ([], ['free']):
        raise Reject('visitor 0x%x call sequence %s' % (entry, seq))
    freed = seq[-1] == 'free'
    idx = len(want_seq) - 1
    site, key, args = m.calls[idx]
    if form == 'result':
        ptr, ln, got_pool, count = args[0], args[1], args[2], args[3]
    else:
        ptr, ln, got_pool, count = args[1], args[2], args[3], args[4]
    if (got_pool, count) != (pool, len(NAMES)):
        raise Reject('unknown-variant call arguments differ at 0x%x' % site)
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
    for n in NAMES:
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
    for a in NAMES:
        for b in NAMES:
            if a != b:
                add(a[:len(a) // 2] + b[len(b) // 2:])
                add(a + b)
    for ln in range(0, 20):
        add(b'A' * ln)
        add(b'\x80' * ln)
    return seen


def serializer_inputs():
    """(tag, capacity, length): every tag across both reserve edges."""
    rows = []
    for tag in range(len(NAMES)):
        for length in (0, 1, 7, 64):
            for spare in range(0, 21):
                rows.append((tag, length + spare, length))
    return rows


def esc(b):
    if type(b) is not bytes:
        raise ValueError('esc requires exact bytes b')
    return b.hex() if b else '-'


def build(data):
    if type(data) is not bytes:
        raise Reject('input must be exact bytes')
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
    for va in SERIALIZERS:
        for r in bodies[va]:
            if r.op == 'call':
                bind(r.target, 'grow', grow_stub)
    for va, fam, kind, form in VISITORS:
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
            bind(t, 'unknown_' + form, unknown_ptr_stub if form == 'result' else unknown_fill_stub)
    if len(unwind) != 1:
        raise Reject('landing-pad resume target is not unique')
    callee_rows = sorted(('slot:0x%x' % k[1] if isinstance(k, tuple) else '0x%x' % k, v) for k, v in roles.items())
    callee_rows.append(('0x%x' % unwind.pop(), 'unwind_resume (landing pads only)'))

    # Serializer jump tables and arms.
    jt_rows, arm_rows = [], []
    for va in SERIALIZERS:
        rows = bodies[va]
        leas = [r for r in rows[:8] if r.op == 'lea' and r.rm[5]]
        if len(leas) != 1:
            raise Reject('serializer 0x%x has no single jump-table base' % va)
        base = leas[0].rm[4]
        starts = {r.va for r in rows}
        for tag in range(len(NAMES)):
            rel = sx(struct.unpack('<I', image.read(base + 4 * tag, 4))[0], 32)
            tgt = base + rel
            if tgt not in starts:
                raise Reject('jump-table row %d of 0x%x is not an instruction start' % (tag, va))
            jt_rows.append(('0x%x' % va, '0x%x' % base, tag, '0x%x' % (base + 4 * tag), rel, '0x%x' % tgt,
                            NAMES[tag].decode()))
        for r in rows:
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
    for va, fam, kind, form in VISITORS:
        rows = bodies[va]
        leas = [r for r in rows if r.op == 'lea' and r.rm[5]]
        if len(leas) != 1:
            raise Reject('visitor 0x%x does not reference exactly one pool' % va)
        pools[va] = leas[0].rm[4]
        var_rows.append(('0x%x' % va, fam, kind, form, '0x%x' % leas[0].va, '0x%x' % pools[va]))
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
    if tuple(sorted(set(pools.values()))) != VARIANT_POOLS:
        raise Reject('variant pool references differ: %s' % sorted('0x%x' % p for p in set(pools.values())))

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
            table_rows.append(('0x%x' % pool, k, '0x%x' % slot, '0x%x' % pos, '0x%x' % add, ln, text.decode('ascii')))
        if tuple(texts) != NAMES:
            raise Reject('variant name pool 0x%x differs from reconstruction order' % pool)

    # Serializer comparison.
    ser_rows, ser_ok, ser_total = [], 0, 0
    neg_ser = {'str8_marker': [wrong_serialize_marker, 0], 'reserve_on_equal': [wrong_serialize_strict, 0],
               'no_name_reserve': [wrong_serialize_no_reserve, 0], 'alphabetical_tags': [wrong_serialize_order, 0]}
    path_counts = {}
    for va in SERIALIZERS:
        for tag, cap, length in serializer_inputs():
            got, grows, end, word, m = run_serializer(image, va, stubs, tag, cap, length)
            want = recon_serialize(tag, cap, length)
            same = (got, grows, end, word) == want
            ser_total += 1
            ser_ok += same
            key = (va, len(m.trace), 'grow%d' % len(grows))
            path_counts[key] = path_counts.get(key, 0) + 1
            for item in neg_ser.values():
                item[1] += (got, grows, end, word) != item[0](tag, cap, length)
            ser_rows.append(('0x%x' % va, tag, cap, length, esc(got),
                             ';'.join('%d+%d' % g for g in grows) or '-', end, '0x%016x' % word,
                             NAMES[tag].decode(), 'match' if same else 'MISMATCH'))

    # Visitor comparison.
    inputs = visitor_inputs()
    vis_rows, vis_ok, vis_total = [], 0, 0
    neg_vis = {'prefix_match': wrong_prefix, 'case_fold': wrong_casefold, 'swap_alo_ioc': wrong_swap,
               'first16_only': wrong_first16, 'first_byte_only': wrong_first_byte}
    neg_counts = {k: 0 for k in neg_vis}
    neg_counts['raw_error_text'] = 0
    lossy_inputs = owned_frees = 0
    for text in inputs:
        row = [esc(text), len(text)]
        outcomes = []
        for va, fam, kind, form in VISITORS:
            got, m = run_visitor(image, va, kind, form, stubs, roles, text, pools[va])
            want = recon_visitor(kind, form, text)
            same = got == want
            vis_total += 1
            vis_ok += same
            key = (va, len(m.trace), got[0] + ('+free' if got[3] else ''))
            path_counts[key] = path_counts.get(key, 0) + 1
            owned_frees += got[3]
            for name, fn in neg_vis.items():
                neg_counts[name] += got != recon_visitor(kind, form, text, fn)
            neg_counts['raw_error_text'] += got != wrong_raw_error(kind, form, text)
            if got[0] == 'ok':
                cell = 'ok:0x%x' % got[1]
            else:
                cell = 'err' + (':lossy' if got[2] != text else '') + (':free' if got[3] else '')
            outcomes.append(cell + ('' if same else '!'))
        lossy_inputs += lossy(text)[1]
        tag = recon_classify(text)
        row += outcomes
        row.append('-' if tag is None else NAMES[tag].decode())
        row.append('match' if all(not o.endswith('!') for o in outcomes) else 'MISMATCH')
        vis_rows.append(tuple(row))

    paths = [('0x%x' % va, steps, status, n) for (va, steps, status), n in sorted(path_counts.items())]
    negatives = ([('serializer', k, v[1], ser_total) for k, v in sorted(neg_ser.items())]
                 + [('visitor', k, v, vis_total) for k, v in sorted(neg_counts.items())])
    accepted = sum(1 for r in vis_rows if r[-2] != '-')
    summary = dict(
        target='node115', sha256=SHA115, component='orderbook', task='RE-006',
        functions=len(FUNCTIONS), decoded_instructions=len(insn_rows),
        names=[n.decode() for n in NAMES], variant_pools=['0x%x' % p for p in VARIANT_POOLS],
        serializer_cases=ser_total, serializer_matches=ser_ok,
        visitor_inputs=len(inputs), accepted_inputs=accepted, invalid_utf8_inputs=lossy_inputs,
        visitor_cases=vis_total, visitor_matches=vis_ok, owned_copy_frees=owned_frees,
        callees={a: b for a, b in callee_rows},
        distinct_paths=len(paths),
        negative_controls={'%s/%s' % (a, b): n for a, b, n, _ in negatives},
        all_negative_controls_caught=all(n > 0 for _, _, n, _ in negatives),
        reconstruction_matches_all=(ser_ok == ser_total and vis_ok == vis_total),
    )
    return dict(functions=functions, instructions=insn_rows, jump_tables=jt_rows, arms=arm_rows, literals=lit_rows,
                variant_refs=var_rows, variant_tables=table_rows, callees=callee_rows, serializer=ser_rows,
                visitor=vis_rows, paths=paths, negatives=negatives, summary=summary)


def tsv(header, rows):
    rows = _exact_emit_rows(header, rows)
    if type(header) not in (tuple, list) or type(rows) is not list:
        raise ValueError('tsv requires exact tuple/list header and list rows')
    if not header or any(type(h) is not str for h in header) or any(type(r) not in (tuple, list) or len(r) != len(header) or any(type(c) not in (str, int) or type(c) is bool for c in r) for r in rows):
        raise ValueError('tsv header/rows outside the modelled shape')
    return '\t'.join(header) + '\n' + ''.join('\t'.join(str(c) for c in r) + '\n' for r in rows)


def _refuse_surrogate_text(value, active=()):
    # A lone surrogate is an exact str but not UTF-8 text:
    # json.dumps would emit it as an invalid JSON escape
    # and TSV cells could not be written as UTF-8.
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('render requires UTF-8 text') from None
    elif type(value) in (dict, list, tuple):
        if id(value) in active:
            raise ValueError('render requires acyclic values')
        active = active + (id(value),)
        items = value.items() if type(value) is dict else enumerate(value)
        for key, item in items:
            if type(value) is dict:
                _refuse_surrogate_text(key, active)
            _refuse_surrogate_text(item, active)


def render(result):
    _refuse_surrogate_text(result)
    f = result['functions']
    keys = list(f[0].keys())
    return {
        'functions.tsv': tsv(keys, [[row[k] for k in keys] for row in f]),
        'instructions.tsv': tsv(('role', 'function', 'va', 'length', 'bytes', 'op', 'target'), result['instructions']),
        'callees.tsv': tsv(('callee', 'role'), result['callees']),
        'serializer-jump-tables.tsv': tsv(('serializer', 'table', 'tag', 'row_va', 'rel32', 'arm_va', 'name'), result['jump_tables']),
        'serializer-arms.tsv': tsv(('serializer', 'va', 'form', 'kind', 'value_hex', 'text'), result['arms']),
        'visitor-literals.tsv': tsv(('visitor', 'va', 'form', 'value'), result['literals']),
        'variant-refs.tsv': tsv(('visitor', 'family', 'input', 'output', 'lea_va', 'pool'), result['variant_refs']),
        'variant-pool.tsv': tsv(('pool', 'index', 'slot', 'rela_file_offset', 'text_va', 'length', 'text'), result['variant_tables']),
        'serializer-cases.tsv': tsv(('serializer', 'tag', 'capacity', 'length', 'appended_hex', 'grow_calls', 'final_length', 'result_word', 'arm', 'verdict'), result['serializer']),
        'visitor-cases.tsv': tsv(('input_hex', 'length') + tuple('0x%x' % v[0] for v in VISITORS) + ('reconstruction', 'verdict'), result['visitor']),
        'paths.tsv': tsv(('function', 'steps', 'outcome', 'inputs'), result['paths']),
        'negative-controls.tsv': tsv(('family', 'wrong_reconstruction', 'mismatching_cases', 'cases'), result['negatives']),
        'summary.json': _exact_emit_json_text(result['summary'], indent=2, sort_keys=True) + '\n',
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
