#!/usr/bin/env python3
"""Reconstruct the node #115 IndexedArtifactContentSerde deserialize path and prove it.

The storage enum `IndexedArtifactContentSerde` (type-name literal passed to the
serde_json map-enum path; variant pool next to `db/src/owned_db_home.rs`) has
the wire names NodeMetadata, VisorMetadata, HotfixMetadata, NodeArtifact and
PublisherBinaryMetadata (variant indexes 0..4).  The producer authenticates the
#115 capture, locates eight bodies in two copy families by their unwind (FDE)
extents and runs each body's original machine code in a small interpreter for
the fixed x86-64 instruction subset they use.  Calls between the eight bodies
are executed for real (nested), so the whole chain runs on original bytes:

* `deserialize_enum` entry on a serde_json `Value` (word-0 niche dispatch:
  String -> unit-variant access, Object -> map enum access, other ->
  invalid_type error and the value is dropped);
* `visit_enum`: variant seed, a 5-entry jump table on the variant index, the
  unit-variant rejection, one struct-variant callee per arm and the result
  layout of every arm (output tags 2, 3, 5, 6, a 0xb0-byte move for the
  niche-carrying HotfixMetadata arm, 7 = error);
* the variant seed (string visitor, owned-buffer free, value drop on error);
* the exact-name `&str` visitor (length jump table 12..23, qword/dword and
  SSE2 compares, unknown_variant with the 5-name pool).

Every interpreted result is compared with an independent pure-Python
reconstruction.  Name literals, the variant pools, the per-arm field-name
pools and the jump tables are decoded from the file bytes.  Deliberately
wrong reconstructions run through the same comparison and must be caught.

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

NAMES = (b'NodeMetadata', b'VisorMetadata', b'HotfixMetadata', b'NodeArtifact', b'PublisherBinaryMetadata')
TYPE_NAME = b'IndexedArtifactContentSerde'
IN_BASE = 0x1000_0000
OUT_BASE = 0x2000_0000
VALUE_BASE = 0x3000_0000
STACK_TOP = 0x7f00_0000
RETURN_SENTINEL = 0xdead_0000
CLOBBER = 0x5c5c_5c5c_5c5c_5c5c
OUT_FILL = 0x5a
OUT_SIZE = 0xb8
NONE_VALUE = 0x8000000000000005  # Option<Value>::None niche in the access
SEED_ERR = 0x8000000000000006    # Err niche of the seed result
ERR_UNKNOWN = 0xe770_0000_0000_0001
ERR_INVALID = 0xe770_0000_0000_0002
ERR_STRUCT = 0xe770_0000_0000_0003
ERR_MAP = 0xe770_0000_0000_0004
UNEXPECTED_FILL = 0x71


class Reject(Exception):
    pass

# ---------------------------------------------------------------- identity reader
# One validated identity reader fronts every entry point below.  Exact
# types only: bool is not an int, a float/str spelling of a word is not the
# word, a name is bytes, a family is 1 or 2, an arm outcome is one of the
# three recorded spellings, and tables/rows/cases carry exactly the fields
# their shape claims.  Preserved spellings: bytearray text (read as bytes),
# list-or-tuple rows/entries/shapes, set-or-frozenset relocation wants,
# masking in u64/sx/put (the semantics those helpers exist for), and
# stub-less Machine construction (stubs installed before run).

_OPS = frozenset(('add', 'sub', 'cmp', 'xor', 'or', 'and', 'test', 'shl', 'mov', 'movimm',
                  'lea', 'setb', 'imul', 'cmovs', 'movsxd', 'movzx8', 'movzx16',
                  'movups_load', 'movups_store', 'movaps_load', 'movaps_store', 'movd', 'pcmpeqb', 'pand', 'pmovmskb',
                  'neg', 'bt', 'inc', 'dec', 'je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jle',
                  'jg', 'jmp', 'jmpind', 'push', 'pop', 'call', 'callslot', 'ret'))
_SIZES = (1, 2, 4, 8, 16)
_OUTCOMES = ('ok0', 'ok1', 'err')


def _int(value, what, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise Reject('%s is not an exact int in [%d, %d]: %r' % (what, lo, hi, value))
    return value


def _u64(value, what='word'):
    return _int(value, what, 0, MASK)


def _exact_int(value, what):
    if type(value) is not int:
        raise Reject('%s is not an exact int: %r' % (what, value))
    return value


def _bytes(value, what='text'):
    if type(value) is bytes:
        return value
    if type(value) is bytearray:
        return bytes(value)
    raise Reject('%s is not exact bytes: %r' % (what, value))


def _data(value):
    if type(value) is not bytes:
        raise Reject('image data is not exact bytes: %r' % (value,))
    return value


def _fam(value):
    if type(value) is not int or value not in (1, 2):
        raise Reject('family is not exactly 1 or 2: %r' % (value,))
    return value


def _outcome(value):
    if value not in _OUTCOMES:
        raise Reject('arm outcome is not ok0/ok1/err: %r' % (value,))
    return value


def _seq(value, what):
    if type(value) not in (list, tuple):
        raise Reject('%s is not a list/tuple: %r' % (what, value))
    return value


def _callable(value, what):
    if not callable(value):
        raise Reject('%s is not callable: %r' % (what, value))
    return value


def _image(value):
    if not isinstance(value, Image):
        raise Reject('image is not an Image: %r' % (value,))
    return value


def _machine(value):
    if not isinstance(value, Machine):
        raise Reject('machine is not a Machine: %r' % (value,))
    return value


def _rm(value):
    if type(value) not in (list, tuple) or not value:
        raise Reject('operand is not a reg/mem tuple: %r' % (value,))
    if value[0] == 'reg':
        if len(value) != 2:
            raise Reject('reg operand is not a pair: %r' % (value,))
        return ('reg', _int(value[1], 'register', 0, 15))
    if value[0] == 'mem':
        if len(value) != 6:
            raise Reject('mem operand is not a 6-tuple: %r' % (value,))
        _, base, index, scale, disp, riprel = value
        for reg in (base, index):
            if reg is not None:
                _int(reg, 'register', 0, 15)
        if scale not in (1, 2, 4, 8) or type(scale) is not int:
            raise Reject('mem scale is not 1/2/4/8: %r' % (scale,))
        if type(riprel) is not bool:
            raise Reject('mem riprel is not an exact bool: %r' % (riprel,))
        if riprel:
            if base is not None or index is not None or scale != 1:
                raise Reject('rip-relative operand carries base/index/scale: %r' % (value,))
            _u64(disp, 'rip-relative target')
        else:
            _int(disp, 'displacement', -(1 << 31), (1 << 31) - 1)
        return ('mem', base, index, scale, disp, riprel)
    raise Reject('operand kind is not reg/mem: %r' % (value,))


def _check_insn(ins, va=None):
    if not isinstance(ins, Insn):
        raise Reject('cached instruction is not an Insn: %r' % (ins,))
    _u64(ins.va, 'instruction va')
    if va is not None and ins.va != va:
        raise Reject('cached instruction va 0x%x does not name 0x%x' % (ins.va, va))
    _int(ins.length, 'instruction length', 1, 15)
    if type(ins.raw) is not bytes or len(ins.raw) != ins.length:
        raise Reject('instruction raw bytes do not match its length: %r' % (ins.raw,))
    if ins.op not in _OPS:
        raise Reject('instruction op is not in the decoded subset: %r' % (ins.op,))
    if type(ins.w) is not bool:
        raise Reject('instruction w is not an exact bool: %r' % (ins.w,))
    if ins.size not in _SIZES or type(ins.size) is not int:
        raise Reject('instruction size is not 1/2/4/8/16: %r' % (ins.size,))
    if ins.reg is not None:
        _int(ins.reg, 'register', 0, 15)
    if ins.rm is not None:
        _rm(ins.rm)
    if ins.imm is not None:
        _int(ins.imm, 'immediate', -(1 << 63), MASK)
    if ins.target is not None:
        _u64(ins.target, 'instruction target')
    if ins.ext not in (None, 'imm', 'to_reg', 'to_rm'):
        raise Reject('instruction ext is not imm/to_reg/to_rm: %r' % (ins.ext,))
    return ins


def _calls(value):
    _seq(value, 'calls')
    for row in value:
        _seq(row, 'call row')
        if not row or type(row[0]) is not str:
            raise Reject('call row does not start with a name: %r' % (row,))
        for cell in row[1:]:
            if type(cell) not in (str, int):
                raise Reject('call cell is not exact str/int: %r' % (cell,))
    return [tuple(row) for row in value]


def _hexword(value, what):
    if type(value) is not str or not value.startswith('0x') or len(value) < 3:
        raise Reject('%s is not a 0x word: %r' % (what, value))
    try:
        n = int(value[2:], 16)
    except ValueError:
        raise Reject('%s is not a 0x word: %r' % (what, value))
    if value != '0x%x' % n or n > MASK:
        raise Reject('%s is not a canonical u64 word: %r' % (what, value))
    return value


def _ident_result(pair):
    _seq(pair, 'ident result')
    if len(pair) != 2:
        raise Reject('ident result is not a pair: %r' % (pair,))
    res, calls = pair
    _seq(res, 'ident verdict')
    if len(res) != 2 or res[0] not in ('ok', 'err'):
        raise Reject('ident verdict is not ok/err: %r' % (res,))
    if res[0] == 'ok':
        _int(res[1], 'variant index', 0, 4)
    else:
        _hexword(res[1], 'ident error')
    return tuple(res), _calls(calls)


def _seed_result(pair):
    _seq(pair, 'seed result')
    if len(pair) != 2:
        raise Reject('seed result is not a pair: %r' % (pair,))
    res, calls = pair
    _seq(res, 'seed verdict')
    if len(res) != 3 or res[0] not in ('ok', 'err'):
        raise Reject('seed verdict is not ok/err: %r' % (res,))
    if res[0] == 'ok':
        _int(res[1], 'variant index', 0, 4)
        if res[2] != 'value':
            raise Reject('seed ok verdict does not carry the value: %r' % (res,))
    else:
        _hexword(res[1], 'seed error')
        _hexword(res[2], 'seed error niche')
    return tuple(res), _calls(calls)


def _out_result(pair):
    _seq(pair, 'enum result')
    if len(pair) != 2:
        raise Reject('enum result is not a pair: %r' % (pair,))
    out, calls = pair
    if type(out) is not bytes or len(out) != OUT_SIZE:
        raise Reject('enum output is not exactly %d bytes: %r' % (OUT_SIZE, out))
    return out, _calls(calls)


def _names(value):
    _seq(value, 'variant names')
    names = tuple(_bytes(n, 'variant name') for n in value)
    if not names or len(set(names)) != len(names) or any(not n for n in names):
        raise Reject('variant names are empty or duplicated: %r' % (value,))
    return names


def _shapes(value):
    _seq(value, 'arm shapes')
    if len(value) != 5:
        raise Reject('arm shapes do not name five arms: %r' % (value,))
    out = []
    for row in value:
        _seq(row, 'arm shape')
        if len(row) != 5:
            raise Reject('arm shape is not a 5-tuple: %r' % (row,))
        shape, tag, dst, src, n = row
        if shape not in ('flag', 'word'):
            raise Reject('arm shape kind is not flag/word: %r' % (shape,))
        if tag is not None:
            _u64(tag, 'arm tag')
        _int(dst, 'arm dst', 0, OUT_SIZE)
        _int(src, 'arm src', 0, 0xb0)
        _int(n, 'arm length', 0, OUT_SIZE)
        if dst + n > OUT_SIZE or src + n > 0xb0:
            raise Reject('arm move leaves its buffers: %r' % (row,))
        out.append((shape, tag, dst, src, n))
    return tuple(out)


def _entries(value):
    _seq(value, 'map entries')
    out = []
    for row in value:
        _seq(row, 'map entry')
        if len(row) != 3:
            raise Reject('map entry is not (text, cap, value): %r' % (row,))
        out.append((_bytes(row[0], 'entry key'), _u64(row[1], 'entry cap'),
                    _u64(row[2], 'entry value')))
    return tuple(out)


def _object_case(value):
    _seq(value, 'object case')
    if len(value) != 3:
        raise Reject('object case is not (entries, mask, outcome): %r' % (value,))
    return _entries(value[0]), _u64(value[1], 'bucket mask'), _outcome(value[2])


def _entry_case(word, text):
    """Validate an entry input against its Value kind; return (kind, payload)."""
    kind = value_kind(_u64(word, 'value word'))
    if kind == 5:
        return kind, _object_case(text)
    return kind, _bytes(text, 'entry text')


def _validate_tables(families=None, shapes=None):
    if families is None:
        families = FAMILIES
    if shapes is None:
        shapes = ARM_SHAPE
    _shapes(shapes)
    if type(families) is not dict or set(families) != {1, 2}:
        raise Reject('families do not name exactly families 1 and 2')
    keys = {'entry', 'enum', 'seed', 'ident', 'map', 'entry_drop', 'seed_drop', 'unknown',
            'arms', 'iter_drop', 'panic_locs', 'pool', 'type_name', 'field_pools'}
    for fam, f in families.items():
        _fam(fam)
        if type(f) is not dict or set(f) != keys:
            raise Reject('family %r does not carry exactly its recorded fields' % (fam,))
        vas = []
        for role in ('entry', 'enum', 'seed', 'ident', 'map', 'entry_drop', 'seed_drop',
                     'unknown', 'iter_drop', 'pool', 'type_name'):
            vas.append(_u64(f[role], 'family %s' % role))
        _seq(f['arms'], 'family arms')
        if len(f['arms']) != 5:
            raise Reject('family arms do not name five arms')
        vas += [_u64(va, 'arm va') for va in f['arms']]
        _seq(f['panic_locs'], 'panic locations')
        if len(f['panic_locs']) != 2:
            raise Reject('panic locations do not name two sites')
        vas += [_u64(va, 'panic location') for va in f['panic_locs']]
        if len(set(vas)) != len(vas):
            raise Reject('family %r reuses a recorded address' % (fam,))
        pools = f['field_pools']
        if pools is not None:
            _seq(pools, 'field pools')
            if len(pools) != 5:
                raise Reject('field pools do not name five arms')
            for row in pools:
                _seq(row, 'field pool')
                if len(row) != 2:
                    raise Reject('field pool is not (va, count): %r' % (row,))
                _u64(row[0], 'field pool va')
                _int(row[1], 'field pool count', 1, 1024)
    return True


def _stubs(value):
    if value is None:
        return None
    if type(value) is not dict:
        raise Reject('stubs are not a dict: %r' % (value,))
    for key, fn in value.items():
        if type(key) is tuple:
            if len(key) != 2 or key[0] != 'slot':
                raise Reject('stub key is not a va or slot: %r' % (key,))
            _u64(key[1], 'stub slot')
        else:
            _u64(key, 'stub va')
        _callable(fn, 'stub')
    return value


def u64(x):
    return _exact_int(x, 'u64 input') & MASK


def sx(value, bits):
    if bits not in (8, 16, 32, 64) or type(bits) is not int:
        raise Reject('sign-extension width is not 8/16/32/64: %r' % (bits,))
    value = _exact_int(value, 'sign-extension input') & ((1 << bits) - 1)
    return value - (1 << bits) if value >> (bits - 1) else value


_MISSING = object()


def _require_fields(obj, *names):
    for name in names:
        if getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


class Image:
    def __init__(self, data):
        self.data = _data(data)
        try:
            sections = elf_index.sections(data)
        except ValueError as e:
            raise Reject(str(e))
        self.secs = [s for s in sections if s['type'] != 8 and s['address']]
        rela = [s for s in sections if s['type'] == 4 and s['name'] == '.rela.dyn']
        if len(rela) != 1:
            raise Reject('expected one .rela.dyn')
        self.rela = rela[0]
        if self.rela['size'] % 24 or self.rela['offset'] + self.rela['size'] > len(data):
            raise Reject('.rela.dyn is not a whole number of 24-byte entries in the file')
        self.cache = {}

    def section_of(self, va):
        _require_fields(self, 'secs')
        va = _u64(va, 'va')
        hits = [s for s in self.secs if s['address'] <= va < s['address'] + s['size']]
        if len(hits) != 1:
            raise Reject('VA 0x%x is not in exactly one file-backed section' % va)
        return hits[0]

    def read(self, va, n):
        _require_fields(self, 'secs', 'data')
        va = _u64(va, 'va')
        n = _int(n, 'read length', 1, len(self.data))
        s = self.section_of(va)
        if va + n > s['address'] + s['size']:
            raise Reject('read crosses section end at 0x%x' % va)
        off = s['offset'] + va - s['address']
        return self.data[off:off + n]

    def relative_addends(self, wanted):
        _require_fields(self, 'rela', 'data')
        if type(wanted) not in (set, frozenset):
            raise Reject('wanted relocations are not a set: %r' % (wanted,))
        wanted = frozenset(_u64(va, 'relocation slot') for va in wanted)
        out = {}
        base, size = self.rela['offset'], self.rela['size']
        for pos in range(base, base + size - size % 24, 24):
            r_off, r_info, r_add = struct.unpack_from('<QQq', self.data, pos)
            if r_off in wanted and (r_info & 0xffffffff) == 8:
                if r_off in out:
                    raise Reject('duplicate relocation at 0x%x' % r_off)
                out[r_off] = (pos, _u64(r_add, 'relocation addend'))
        return out


class Insn:
    __slots__ = ('va', 'length', 'raw', 'op', 'w', 'size', 'reg', 'rm', 'imm', 'target', 'ext')

    def __init__(self, **kw):
        unknown = set(kw) - set(self.__slots__)
        if unknown:
            raise Reject('instruction carries unknown fields: %r' % (sorted(unknown),))
        missing = [k for k in ('va', 'length', 'raw', 'op', 'w', 'size') if k not in kw]
        if missing:
            raise Reject('instruction is missing fields: %r' % (missing,))
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
        if self.rm is not None:
            self.rm = _rm(self.rm)
        _check_insn(self)


JCC8 = {0x74: 'je', 0x75: 'jne', 0x72: 'jb', 0x73: 'jae', 0x76: 'jbe', 0x77: 'ja', 0x7e: 'jle', 0x7f: 'jg',
        0xeb: 'jmp'}
JCC32 = {0x0f84: 'je', 0x0f85: 'jne', 0x0f82: 'jb', 0x0f83: 'jae', 0x0f86: 'jbe', 0x0f87: 'ja', 0x0f8e: 'jle',
         0x0f8f: 'jg'}


def decode(image, va):
    """Decode one instruction of the supported subset; raise Reject otherwise."""
    image = _image(image)
    va = _u64(va, 'va')
    if type(image.cache) is not dict:
        raise Reject('instruction cache is not a dict: %r' % (image.cache,))
    if va in image.cache:
        return _check_insn(image.cache[va], va)
    raw = image.read(va, 16)
    i = 0
    opsize16 = rep = False
    while i < len(raw) and raw[i] in (0x66, 0xf3):
        if raw[i] == 0x66:
            if opsize16 or rep:
                raise Reject('duplicate/mixed prefix at 0x%x' % va)
            opsize16 = True
        else:
            if rep or opsize16:
                raise Reject('duplicate/mixed prefix at 0x%x' % va)
            rep = True
        i += 1
    if i >= len(raw):
        raise Reject('prefix-only instruction at 0x%x' % va)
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
        if i >= len(raw):
            raise Reject('truncated ModRM at 0x%x' % va)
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
            if i >= len(raw):
                raise Reject('truncated SIB at 0x%x' % va)
            sib = raw[i]
            i += 1
            scale = 1 << (sib >> 6)
            idx = ((sib >> 3) & 7) | (rex_x << 3)
            index = None if idx == 4 else idx
            b = sib & 7
            if b == 5 and mod == 0:
                if i + 4 > len(raw):
                    raise Reject('truncated displacement at 0x%x' % va)
                disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
                i += 4
            else:
                base = b | (rex_b << 3)
        elif rm == 5 and mod == 0:
            riprel = True
            if i + 4 > len(raw):
                raise Reject('truncated displacement at 0x%x' % va)
            disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
            i += 4
        else:
            base = rm | (rex_b << 3)
        if mod == 1:
            if i >= len(raw):
                raise Reject('truncated displacement at 0x%x' % va)
            disp = sx(raw[i], 8)
            i += 1
        elif mod == 2:
            if i + 4 > len(raw):
                raise Reject('truncated displacement at 0x%x' % va)
            disp = sx(struct.unpack_from('<I', raw, i)[0], 32)
            i += 4
        return reg, ('mem', base, index, scale, disp, riprel), (m >> 3) & 7

    def imm(n):
        nonlocal i
        if i + n > len(raw):
            raise Reject('truncated immediate at 0x%x' % va)
        v = int.from_bytes(raw[i:i + n], 'little')
        i += n
        return v

    kw = dict(va=va, w=w, size=size)
    if rep and not (two and op == 0x0f6f):
        raise Reject('unsupported f3 form at 0x%x' % va)
    if not two and op in (0x01, 0x03, 0x09, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1a, 0x1b, 0x29, 0x2b, 0x31, 0x33, 0x39, 0x3b, 0x85, 0x89, 0x8b, 0x88, 0x8d, 0x63):
        reg, rm, _ = modrm()
        names = {0x01: 'add', 0x03: 'add', 0x09: 'or', 0x0b: 'or', 0x10: 'adc', 0x11: 'adc', 0x12: 'adc',
                 0x13: 'adc', 0x18: 'sbb', 0x19: 'sbb', 0x1a: 'sbb', 0x1b: 'sbb', 0x29: 'sub', 0x2b: 'sub', 0x31: 'xor', 0x33: 'xor',
                 0x39: 'cmp', 0x3b: 'cmp', 0x85: 'test', 0x89: 'mov', 0x8b: 'mov', 0x88: 'mov', 0x8d: 'lea', 0x63: 'movsxd'}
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
            kw['size'] = 1
            v = imm(1)
        elif op == 0x83:
            v = sx(imm(1), 8)
        else:
            v = sx(imm(2), 16) if size == 2 else sx(imm(4), 32)  # REX.W overrides 66
        kw.update(op=names[sub], rm=rm, imm=v, ext='imm')
    elif not two and op in (0x05, 0x0d, 0x14, 0x15, 0x1c, 0x1d, 0x25, 0x2d, 0x35, 0x3d):
        if op in (0x14, 0x1c):
            kw['size'] = 1
            v = imm(1)
        else:
            v = sx(imm(2), 16) if size == 2 else sx(imm(4), 32)
        names = {0x05: 'add', 0x0d: 'or', 0x14: 'adc', 0x15: 'adc', 0x1c: 'sbb', 0x1d: 'sbb',
                 0x25: 'and', 0x2d: 'sub', 0x35: 'xor', 0x3d: 'cmp'}
        kw.update(op=names[op], rm=('reg', 0), imm=v, ext='imm')
    elif not two and op == 0xf7:
        reg, rm, sub = modrm()
        if sub != 3:
            raise Reject('unsupported f7 form at 0x%x' % va)
        kw.update(op='neg', rm=rm)
    elif two and op == 0x0fa3:
        reg, rm, _ = modrm()
        if rm[0] != 'reg':
            raise Reject('bt on memory at 0x%x' % va)
        kw.update(op='bt', reg=reg, rm=rm)
    elif not two and op in (0xc0, 0xc1):
        reg, rm, sub = modrm()
        if sub != 4:
            raise Reject('unsupported c0/c1 form at 0x%x' % va)
        kw.update(op='shl', rm=rm, imm=imm(1), ext='imm')
        if op == 0xc0:
            kw['size'] = 1
    elif two and op == 0x0f92:
        reg, rm, _ = modrm()
        kw.update(op='setb', rm=rm, size=1)
    elif not two and op == 0x6b:
        reg, rm, _ = modrm()
        kw.update(op='imul', reg=reg, rm=rm, imm=sx(imm(1), 8))
    elif not two and 0xb8 <= op <= 0xbf:
        r = (op - 0xb8) | (rex_b << 3)
        v = imm(size)
        kw.update(op='movimm', reg=r, imm=v, size=size)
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
            n = 2 if size == 2 else 4
            v = imm(n)
            if w:
                v = u64(sx(v, 32))
            kw.update(op='mov', rm=rm, imm=v, ext='imm')
    elif two and op in (0x0fb6, 0x0fb7):
        reg, rm, _ = modrm()
        kw.update(op='movzx8' if op == 0x0fb6 else 'movzx16', reg=reg, rm=rm)
    elif two and op in (0x0f10, 0x0f11, 0x0f28, 0x0f29) and not opsize16:
        # movups / movaps: movaps (0f 28/29) faults on unaligned m128, movups does not
        reg, rm, _ = modrm()
        kw.update(op={0x0f10: 'movups_load', 0x0f28: 'movaps_load', 0x0f11: 'movups_store', 0x0f29: 'movaps_store'}[op], reg=reg, rm=rm, size=16)
    elif two and op == 0x0f48:
        reg, rm, _ = modrm()
        kw.update(op='cmovs', reg=reg, rm=rm)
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
    if i > 15:
        raise Reject('instruction longer than 15 bytes at 0x%x' % va)
    kw['length'] = i
    kw['raw'] = bytes(raw[:i])
    if kw.get('rm') and kw['rm'][0] == 'mem' and kw['rm'][5]:
        kw['rm'] = ('mem', None, None, 1, va + i + kw['rm'][4], True)
    ins = Insn(**kw)
    image.cache[va] = ins
    return ins


class Machine:
    """Interpreter for the decoded subset.  Flags kept: ZF, CF, SF and OF."""

    def __init__(self, image, stubs, inline=()):
        self.image = _image(image)
        self.stubs = _stubs(stubs)
        _seq(inline, 'inline targets') if type(inline) not in (set, frozenset) else None
        self.inline = frozenset(_u64(va, 'inline target') for va in inline)
        self.entered = []
        self.regs = {n: 0 for n in range(16)}
        self.xmm = {n: 0 for n in range(16)}
        self.mem = {}
        self.zf = self.cf = self.sf = self.of = False
        self.calls = []
        self.trace = []

    def load(self, addr, n):
        addr = _u64(addr, 'load address')
        if n not in _SIZES or type(n) is not int or addr + n > (1 << 64):
            raise Reject('load width is not 1/2/4/8/16 in range: %r' % (n,))
        out = bytearray()
        for k in range(n):
            a = addr + k
            if a in self.mem:
                out.append(self.mem[a])
            elif a < 0x1000_0000 or a >= 0x8000_0000:
                out += self.image.read(a, 1)
            elif STACK_TOP - 0x4000 <= a < STACK_TOP:
                out.append(STACK_FILL)  # uninitialised stack padding is copied, never interpreted
            else:
                raise Reject('read of unset scratch byte 0x%x' % a)
        return int.from_bytes(out, 'little')

    def store(self, addr, value, n):
        addr = _u64(addr, 'store address')
        if n not in _SIZES or type(n) is not int:
            raise Reject('store width is not 1/2/4/8/16: %r' % (n,))
        _int(value, 'store value', 0, (1 << (8 * n)) - 1)
        if not (0x1000_0000 <= addr and addr + n <= 0x8000_0000):
            raise Reject('store outside scratch memory at 0x%x' % addr)
        for k, b in enumerate(int(value & ((1 << (8 * n)) - 1)).to_bytes(n, 'little')):
            self.mem[addr + k] = b

    def ea(self, rm):
        rm = _rm(rm)
        if rm[0] != 'mem':
            raise Reject('effective address of a register operand: %r' % (rm,))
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
        rm = _rm(rm)
        if size not in (1, 2, 4, 8) or type(size) is not int:
            raise Reject('operand size is not 1/2/4/8: %r' % (size,))
        if rm[0] == 'reg':
            return self.regs[rm[1]] & ((1 << (8 * size)) - 1)
        return self.load(self.ea(rm), size)

    def put(self, rm, value, size):
        rm = _rm(rm)
        if size not in (1, 2, 4, 8) or type(size) is not int:
            raise Reject('operand size is not 1/2/4/8: %r' % (size,))
        value = _exact_int(value, 'operand value')
        if value < 0:
            raise Reject('operand value is negative: %r' % (value,))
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
        rm = _rm(rm)
        if rm[0] == 'reg':
            return self.xmm[rm[1]]
        return self.load(self.ea(rm), 16)

    def setflags(self, result, size, cf=False, of=False):
        result = _exact_int(result, 'flag result')
        if result < 0 or size not in (1, 2, 4, 8) or type(size) is not int:
            raise Reject('flag result/size is not exact: %r/%r' % (result, size))
        if type(cf) is not bool or type(of) is not bool:
            raise Reject('flags are not exact bools: %r/%r' % (cf, of))
        m = (1 << (8 * size)) - 1
        self.zf = (result & m) == 0
        self.sf = bool((result >> (8 * size - 1)) & 1)
        self.cf = cf
        self.of = of

    def _state(self):
        _image(self.image)
        if _stubs(self.stubs) is None:
            raise Reject('machine has no stubs installed')
        if type(self.inline) not in (set, frozenset):
            raise Reject('inline targets are not a set: %r' % (self.inline,))
        for va in self.inline:
            _u64(va, 'inline target')
        if type(self.regs) is not dict or set(self.regs) != set(range(16)):
            raise Reject('registers do not name exactly r0..r15')
        for v in self.regs.values():
            _u64(v, 'register value')
        if type(self.xmm) is not dict or set(self.xmm) != set(range(16)):
            raise Reject('xmm registers do not name exactly xmm0..xmm15')
        for v in self.xmm.values():
            _int(v, 'xmm value', 0, (1 << 128) - 1)
        if type(self.mem) is not dict:
            raise Reject('scratch memory is not a dict')
        for a, b in self.mem.items():
            _u64(a, 'scratch address')
            _int(b, 'scratch byte', 0, 255)
        for flag in (self.zf, self.cf, self.sf, self.of):
            if type(flag) is not bool:
                raise Reject('machine flag is not an exact bool: %r' % (flag,))
        for rows in (self.calls, self.trace, self.entered):
            if type(rows) is not list:
                raise Reject('machine log is not a list: %r' % (rows,))

    def run(self, entry, limit=600):
        entry = _u64(entry, 'entry va')
        limit = _int(limit, 'step limit', 1, 1 << 31)
        self._state()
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
            elif op == 'shl':
                a = self.get(ins.rm, size)
                n = ins.imm & (0x3f if size == 8 else 0x1f)
                r = (a << n) & m
                if n:
                    cf = bool((a >> (8 * size - n)) & 1) if n <= 8 * size else False
                    of = bool((r >> (8 * size - 1)) & 1) != cf if n == 1 else False
                    self.setflags(r, size, cf, of)
                self.put(ins.rm, r, size)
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
            elif op == 'setb':
                self.put(ins.rm, 1 if self.cf else 0, 1)
            elif op == 'imul':
                full = sx(self.get(ins.rm, size), 8 * size) * ins.imm
                r = full & m
                ovf = full != sx(r, 8 * size)
                self.setflags(r, size, ovf, ovf)
                self.put(('reg', ins.reg), r, size)
            elif op == 'cmovs':
                if self.sf:
                    self.put(('reg', ins.reg), self.get(ins.rm, size), size)
                elif size == 4:
                    self.regs[ins.reg] &= 0xffffffff
            elif op == 'movsxd':
                if size == 8:
                    self.regs[ins.reg] = u64(sx(self.get(ins.rm, 4), 32))
                else:
                    self.put(('reg', ins.reg), self.get(ins.rm, size), size)
            elif op == 'movzx8':
                self.put(('reg', ins.reg), self.get(ins.rm, 1), size)
            elif op == 'movzx16':
                self.put(('reg', ins.reg), self.get(ins.rm, 2), size)
            elif op in ('movups_load', 'movaps_load'):
                if op == 'movaps_load' and ins.rm[0] != 'reg' and self.ea(ins.rm) % 16:
                    raise Reject('misaligned movaps load at 0x%x' % self.ea(ins.rm))
                self.xmm[ins.reg] = self.xget(ins.rm)
            elif op in ('movups_store', 'movaps_store'):
                if op == 'movaps_store' and ins.rm[0] != 'reg' and self.ea(ins.rm) % 16:
                    raise Reject('misaligned movaps store at 0x%x' % self.ea(ins.rm))
                if ins.rm[0] == 'reg':
                    self.xmm[ins.rm[1]] = self.xmm[ins.reg]
                else:
                    self.store(self.ea(ins.rm), self.xmm[ins.reg], 16)
            elif op == 'movd':
                self.xmm[ins.reg] = self.get(ins.rm, ins.size)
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
            elif op == 'neg':
                a = self.get(ins.rm, size)
                r = (-a) & m
                self.setflags(r, size, a != 0, a == (1 << (8 * size - 1)))
                self.put(ins.rm, r, size)
            elif op == 'bt':
                bit = self.regs[ins.reg] & (8 * size - 1)
                self.cf = bool((self.get(ins.rm, size) >> bit) & 1)
            elif op in ('inc', 'dec'):
                a = self.get(ins.rm, size)
                r = (a + (1 if op == 'inc' else -1)) & m
                self.zf = r == 0
                self.sf = bool(r >> (8 * size - 1))
                top = 1 << (8 * size - 1)
                self.of = a == (top - 1 if op == 'inc' else top)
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
            elif op == 'call' and ins.target in self.inline:
                self.entered.append(ins.target)
                self.regs[4] -= 8
                self.store(self.regs[4], nxt, 8)
                nxt = ins.target
            elif op in ('call', 'callslot'):
                key = ins.target if op == 'call' else ('slot', ins.rm[4])
                if key not in self.stubs:
                    raise Reject('call to unmodelled target %s at 0x%x' % (key, pc))
                args = tuple(self.regs[r] for r in (7, 6, 2, 1, 8, 9))
                self.calls.append((pc, key, args))
                self.regs[0] = _u64(self.stubs[key](self, args), 'stub return')
                self._state()
                for r in (1, 2, 6, 7, 8, 9, 10, 11):
                    self.regs[r] = CLOBBER  # caller-saved clobber
            elif op == 'ret':
                target = self.load(self.regs[4], 8)
                self.regs[4] += 8
                if target == RETURN_SENTINEL:
                    if self.regs[4] != STACK_TOP:
                        raise Reject('unbalanced stack at return 0x%x' % pc)
                    return
                nxt = target
            else:
                raise Reject('no semantics for %s' % op)
            pc = nxt
        raise Reject('step limit reached')


def linear(image, entry, end):
    image = _image(image)
    entry = _u64(entry, 'entry va')
    end = _u64(end, 'end va')
    if entry >= end:
        raise Reject('linear range is empty or reversed: 0x%x..0x%x' % (entry, end))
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


# ---------------------------------------------------------------- layout
STACK_FILL = 0xa5

# Two copy families.  Arms are listed in variant-index order (NodeMetadata,
# VisorMetadata, HotfixMetadata, NodeArtifact, PublisherBinaryMetadata).
FAMILIES = {
    1: dict(entry=0x1506410, enum=0x15001f0, seed=0x1590700, ident=0x1500470,
            map=0x157ce90, entry_drop=0x150c770, seed_drop=0x158ab60, unknown=0x159abc0,
            arms=(0x14ff780, 0x14ff380, 0x14ff480, 0x14ff580, 0x14ff680),
            iter_drop=0x153e480, panic_locs=(0x63fe008, 0x63fe0b0),
            pool=0x63fbf90, type_name=0x465a39, field_pools=None),
    2: dict(entry=0x57d3a40, enum=0x57c3d80, seed=0x4ee4e90, ident=0x57c41a0,
            map=0x4e2a0f0, entry_drop=0x57e1bb0, seed_drop=0x4e50b60, unknown=0x4effa40,
            arms=(0x4d51ac0, 0x4d51cc0, 0x4d519c0, 0x4d518c0, 0x4d51bc0),
            iter_drop=0x59d3d30, panic_locs=(0x649e8b8, 0x649ea60),
            pool=0x64b0a28, type_name=0x93628c,
            field_pools=((0x64b8278, 2), (0x64b8298, 1), (0x64b82a8, 3), (0x64aa878, 3), (0x64b82d8, 2))),
}
ROLES = ('entry', 'map', 'enum', 'seed', 'ident')
SLOT_INVALID_VALUE = ('slot', 0x64e0910)
SLOT_PANIC = ('slot', 0x64df520)
UNEXPECTED_MAP = 0x0b  # serde::de::Unexpected::Map discriminant byte
BUCKET = 0x68          # IndexMap bucket: key String, Value (0x48), hash
BUCKETS_BASE = 0x3800_0000
CTRL_BASE = 0x3f00_0000
KEY_STRIDE = 0x1000
ERR_INVALID_VALUE = 0xe770_0000_0000_0005


class Panic(Exception):
    pass
SLOT_DEALLOC = ('slot', 0x64df4a0)
SLOT_MEMCPY = ('slot', 0x64df508)
SLOT_INVALID = ('slot', 0x64e0900)
SLOT_UNEXPECTED = ('slot', 0x64e0908)
UNIT_VARIANT = 0x0d  # serde::de::Unexpected::UnitVariant discriminant byte
# Arm result shapes: 'flag' callees return a bool error byte at +0, 'word'
# callees return a word where 2 is the error niche.  (shape, output tag or
# None for the full 0xb0-byte move, destination offset, source offset, length)
ARM_SHAPE = (
    ('flag', 2, 8, 8, 0x28),     # NodeMetadata
    ('flag', 3, 8, 1, 0x20),     # VisorMetadata
    ('word', None, 0, 0, 0xb0),  # HotfixMetadata (niche-carrying payload)
    ('word', 5, 8, 0, 0x38),     # NodeArtifact
    ('flag', 6, 8, 1, 0x21),     # PublisherBinaryMetadata
)
ERR_TAG = 7
_validate_tables()


def pattern(seed, n):
    seed = _int(seed, 'pattern seed', 0, 255)
    n = _int(n, 'pattern length', 0, 1 << 24)
    return bytes(((seed * 37 + k * 11 + 3) & 0xff) for k in range(n))


def arm_result(idx, outcome):
    """Bytes a stubbed struct-variant callee writes for one outcome."""
    idx = _int(idx, 'arm index', 0, 4)
    outcome = _outcome(outcome)
    shape = ARM_SHAPE[idx][0]
    body = bytearray(pattern(idx + 1, 0xb0))
    if shape == 'flag':
        body[0] = 1 if outcome == 'err' else 0
    else:
        body[0:8] = struct.pack('<Q', 2 if outcome == 'err' else int(outcome[-1]))
    if outcome == 'err':
        body[8:16] = struct.pack('<Q', ERR_STRUCT)
    return bytes(body)


BORROWED_NONE = 1 << 63  # Option<(String, Value)>::None niche in the key capacity


# ---------------------------------------------------------------- stubs

class Log:
    def __init__(self, machine):
        self.m = _machine(machine)
        self.rows = []

    def text(self, ptr, n):
        ptr = _u64(ptr, 'text pointer')
        n = _int(n, 'text length', 0, 1 << 31)
        return bytes(self.m.load(ptr + k, 1) for k in range(n))


def make_stubs(fam, log, case):
    fam = _fam(fam)
    if not isinstance(log, Log):
        raise Reject('log is not a Log: %r' % (log,))
    if type(case) is not dict or set(case) - {'outcome'}:
        raise Reject('stub case carries unknown fields: %r' % (case,))
    if 'outcome' in case:
        _outcome(case['outcome'])
    f = FAMILIES[fam]

    def unknown(m, a):
        log.rows.append(('unknown_variant', log.text(a[0], a[1]).hex(), '0x%x' % a[2], a[3]))
        return ERR_UNKNOWN

    def dealloc(m, a):
        log.rows.append(('dealloc', '0x%x' % a[0], a[1], a[2]))
        return 0

    def seed_drop(m, a):
        log.rows.append(('drop_value', '0x%x' % m.load(a[0], 8)))
        return 0

    def entry_drop(m, a):
        log.rows.append(('drop_input', '0x%x' % m.load(a[0], 8)))
        return 0

    def unexpected(m, a):
        log.rows.append(('unexpected', '0x%x' % m.load(a[1], 8)))
        for k in range(24):
            m.store(a[0] + k, UNEXPECTED_FILL, 1)
        return a[0]

    def invalid(m, a):
        log.rows.append(('invalid_type', '0x%02x' % m.load(a[0], 1)))
        return ERR_INVALID

    def memcpy(m, a):
        for k in range(a[2]):
            m.store(a[0] + k, m.load(a[1] + k, 1), 1)
        log.rows.append(('memcpy', a[2]))
        return a[0]

    def invalid_value(m, a):
        log.rows.append(('invalid_value', '0x%02x' % m.load(a[0], 1)))
        return ERR_INVALID_VALUE

    def iter_drop(m, a):
        cur, end = m.load(a[0] + 8, 8), m.load(a[0] + 24, 8)
        log.rows.append(('drop_iter', (end - cur) // BUCKET))
        return 0

    def panic(m, a):
        log.rows.append(('panic', 'mask_all_ones' if a[0] == f['panic_locs'][0] else
                         'mask_too_large' if a[0] == f['panic_locs'][1] else '0x%x' % a[0]))
        raise Panic()

    def arm(idx):
        def stub(m, a):
            row = ['arm', idx, '0x%x' % m.load(a[1], 8)]
            if f['field_pools'] is not None:
                row += [log.text(a[2], a[3]).decode(), '0x%x' % a[4], a[5]]
            log.rows.append(tuple(row))
            for k, b in enumerate(arm_result(idx, case.get('outcome', 'ok0'))):
                m.store(a[0] + k, b, 1)
            return a[0]
        return stub

    stubs = {f['unknown']: unknown, SLOT_DEALLOC: dealloc, f['seed_drop']: seed_drop,
             f['entry_drop']: entry_drop, SLOT_UNEXPECTED: unexpected, SLOT_INVALID: invalid,
             SLOT_MEMCPY: memcpy, SLOT_INVALID_VALUE: invalid_value, f['iter_drop']: iter_drop,
             SLOT_PANIC: panic}
    for idx, va in enumerate(f['arms']):
        stubs[va] = arm(idx)
    return stubs


# ---------------------------------------------------------------- reconstruction

def r_ident(text, fam, names=NAMES):
    """visit_str: exact byte match; Ok(index) or Err(unknown_variant(text, pool, 5))."""
    text = _bytes(text)
    fam = _fam(fam)
    names = _names(names)
    if text in names:
        return ('ok', names.index(text)), []
    return ('err', '0x%x' % ERR_UNKNOWN), [('unknown_variant', text.hex(), '0x%x' % FAMILIES[fam]['pool'], 5)]


def r_seed(text, cap, value_word, fam, ident=r_ident):
    """variant_seed: identify, free an owned name buffer, drop the value on error."""
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value_word = _u64(value_word, 'value word')
    fam = _fam(fam)
    res, calls = _ident_result(_callable(ident, 'ident model')(text, fam))
    if cap:
        calls = calls + [('dealloc', '0x%x' % IN_BASE, cap, 0)]
    if res[0] == 'err':
        if value_word != NONE_VALUE:
            calls = calls + [('drop_value', '0x%x' % value_word)]
        return ('err', res[1], '0x%x' % SEED_ERR), calls
    return ('ok', res[1], 'value'), calls


def r_enum(text, cap, value_word, outcome, fam, seed=r_seed, shapes=ARM_SHAPE):
    """visit_enum: seed, unit-variant rejection, struct arm, arm result layout."""
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value_word = _u64(value_word, 'value word')
    outcome = _outcome(outcome)
    fam = _fam(fam)
    shapes = _shapes(shapes)
    res, calls = _seed_result(_callable(seed, 'seed model')(text, cap, value_word, fam))
    out = bytearray([OUT_FILL]) * OUT_SIZE
    if res[0] == 'err':
        out[0:16] = struct.pack('<QQ', ERR_TAG, ERR_UNKNOWN)
        return bytes(out), calls
    idx = res[1]
    if value_word == NONE_VALUE:
        out[0:16] = struct.pack('<QQ', ERR_TAG, ERR_INVALID)
        return bytes(out), calls + [('invalid_type', '0x%02x' % UNIT_VARIANT)]
    row = ['arm', idx, '0x%x' % value_word]
    pools = FAMILIES[fam]['field_pools']
    if pools is not None:
        row += [NAMES[idx].decode(), '0x%x' % pools[idx][0], pools[idx][1]]
    calls = calls + [tuple(row)]
    body = arm_result(idx, outcome)
    shape, tag, dst, src, n = shapes[idx]
    if outcome == 'err':
        out[0:16] = struct.pack('<QQ', ERR_TAG, ERR_STRUCT)
    elif tag is None:
        out[0:n] = body[src:src + n]
        calls = calls + [('memcpy', n)]
    else:
        out[0:8] = struct.pack('<Q', tag)
        out[dst:dst + n] = body[src:src + n]
    return bytes(out), calls


def value_kind(word):
    """serde_json Value discriminant from word 0 (Object is the dataful niche)."""
    word = _u64(word, 'value word')
    return word ^ (1 << 63) if word >> 63 else 5


def r_table_free(mask):
    """IndexMap index table (hashbrown RawTable<usize>) release before iteration."""
    mask = _u64(mask, 'bucket mask')
    if mask == 0:
        return []
    if mask == MASK:
        return [('panic', 'mask_all_ones')]
    if mask > 0xffffffffffffffee:
        return [('panic', 'mask_too_large')]
    ctrl_offset = u64(mask * 8 + 0x17) & ~0xf & MASK
    total = u64(mask + ctrl_offset + 0x11)
    if total == 0:
        return []
    return [('dealloc', '0x%x' % u64(CTRL_BASE - ctrl_offset), total, 4 if total < 0x10 else 0)]


def r_object(entries, mask, outcome, fam, enum=r_enum):
    """Value::Object: exactly one (key, value) entry selects the variant, else invalid_value(Map)."""
    entries = _entries(entries)
    mask = _u64(mask, 'bucket mask')
    outcome = _outcome(outcome)
    fam = _fam(fam)
    _callable(enum, 'enum model')
    out = bytearray([OUT_FILL]) * OUT_SIZE
    calls = r_table_free(mask)
    if calls and calls[-1][0] == 'panic':
        return bytes(out), calls
    live = [e for e in entries]
    if not live or live[0][1] == BORROWED_NONE:
        out[0:16] = struct.pack('<QQ', ERR_TAG, ERR_INVALID_VALUE)
        return bytes(out), calls + [('invalid_value', '0x%02x' % UNEXPECTED_MAP), ('drop_iter', max(len(live) - 1, 0))]
    text, cap, value = live[0]
    if len(live) == 1 or live[1][1] == BORROWED_NONE:
        got, inner = _out_result(enum(text, cap, value, outcome, fam))
        return got, calls + inner + [('drop_iter', max(len(live) - 2, 0) if len(live) > 1 else 0)]
    text2, cap2, value2 = live[1]
    if cap2:
        calls = calls + [('dealloc', '0x%x' % (IN_BASE + KEY_STRIDE), cap2, 0)]
    calls = calls + [('drop_value', '0x%x' % value2), ('invalid_value', '0x%02x' % UNEXPECTED_MAP),
                     ('drop_value', '0x%x' % value)]
    if cap:
        calls = calls + [('dealloc', '0x%x' % IN_BASE, cap, 0)]
    out[0:16] = struct.pack('<QQ', ERR_TAG, ERR_INVALID_VALUE)
    return bytes(out), calls + [('drop_iter', len(live) - 2)]


def r_entry(word, text, fam, enum=r_enum):
    """deserialize_enum on a Value: String -> unit access, Object -> map access."""
    word = _u64(word, 'value word')
    fam = _fam(fam)
    _callable(enum, 'enum model')
    kind, text = _entry_case(word, text)
    if kind == 3:
        return _out_result(enum(text, len(text) + 5, NONE_VALUE, 'ok0', fam))
    if kind == 5:
        entries, mask, outcome = text
        return r_object(entries, mask, outcome, fam, enum=enum)
    out = bytearray([OUT_FILL]) * OUT_SIZE
    out[0:16] = struct.pack('<QQ', ERR_TAG, ERR_INVALID)
    return bytes(out), [('unexpected', '0x%x' % word), ('invalid_type', '0x%02x' % UNEXPECTED_FILL),
                        ('drop_input', '0x%x' % word)]


# ---------------------------------------------------------------- interpretation

def new_machine(image, fam, case, inline):
    image = _image(image)
    fam = _fam(fam)
    m = Machine(image, None, inline)
    log = Log(m)
    m.stubs = make_stubs(fam, log, case)
    for k in range(OUT_SIZE):
        m.store(OUT_BASE + k, OUT_FILL, 1)
    return m, log


def put_text(m, text):
    m = _machine(m)
    text = _bytes(text)
    if len(text) >= KEY_STRIDE:
        raise Reject('text leaves its key stride: %d bytes' % len(text))
    for k, b in enumerate(text):
        m.store(IN_BASE + k, b, 1)


def put_access(m, base, text, cap, value_word):
    m = _machine(m)
    base = _u64(base, 'access base')
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value_word = _u64(value_word, 'value word')
    if not (0x1000_0000 <= base and base + 0x60 <= 0x8000_0000):
        raise Reject('access record leaves scratch memory at 0x%x' % base)
    put_text(m, text)
    m.store(base, cap, 8)
    m.store(base + 8, IN_BASE, 8)
    m.store(base + 16, len(text), 8)
    m.store(base + 0x18, value_word, 8)
    for k, b in enumerate(pattern(7, 0x40)):
        m.store(base + 0x20 + k, b, 1)


def run_ident(image, fam, text):
    image = _image(image)
    fam = _fam(fam)
    text = _bytes(text)
    f = FAMILIES[fam]
    m, log = new_machine(image, fam, {}, ())
    put_text(m, text)
    m.regs[7], m.regs[6], m.regs[2] = OUT_BASE, IN_BASE, len(text)
    m.run(f['ident'])
    tag = m.load(OUT_BASE, 1)
    if tag == 0:
        res = ('ok', m.load(OUT_BASE + 1, 1))
    elif tag == 1:
        res = ('err', '0x%x' % m.load(OUT_BASE + 8, 8))
    else:
        raise Reject('visit_str wrote result byte %d' % tag)
    return res, log.rows, m


def run_seed(image, fam, text, cap, value_word):
    image = _image(image)
    fam = _fam(fam)
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value_word = _u64(value_word, 'value word')
    f = FAMILIES[fam]
    m, log = new_machine(image, fam, {}, (f['ident'],))
    put_access(m, VALUE_BASE, text, cap, value_word)
    m.regs[7], m.regs[6] = OUT_BASE, VALUE_BASE
    m.run(f['seed'])
    if m.load(OUT_BASE + 8, 8) == SEED_ERR:
        res = ('err', '0x%x' % m.load(OUT_BASE, 8), '0x%x' % SEED_ERR)
    else:
        moved = bytes(m.load(OUT_BASE + 8 + k, 1) for k in range(0x48))
        want = bytes(m.load(VALUE_BASE + 0x18 + k, 1) for k in range(0x48))
        res = ('ok', m.load(OUT_BASE, 1), 'value' if moved == want else 'value-mismatch')
    return res, log.rows, m


def run_enum(image, fam, text, cap, value_word, outcome):
    image = _image(image)
    fam = _fam(fam)
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value_word = _u64(value_word, 'value word')
    outcome = _outcome(outcome)
    f = FAMILIES[fam]
    m, log = new_machine(image, fam, {'outcome': outcome}, (f['seed'], f['ident']))
    put_access(m, VALUE_BASE, text, cap, value_word)
    m.regs[7], m.regs[6] = OUT_BASE, VALUE_BASE
    m.run(f['enum'])
    return bytes(m.load(OUT_BASE + k, 1) for k in range(OUT_SIZE)), log.rows, m


def run_entry(image, fam, word, text):
    image = _image(image)
    fam = _fam(fam)
    word = _u64(word, 'value word')
    kind, text = _entry_case(word, text)
    if kind == 5:
        entries = text[0]
        if len(entries) >= 0x1000 or any(len(key) >= KEY_STRIDE for key, _, _ in entries):
            raise Reject('map entries leave their key/bucket layout')
    f = FAMILIES[fam]
    outcome = text[2] if kind == 5 else 'ok0'
    m, log = new_machine(image, fam, {'outcome': outcome}, (f['map'], f['enum'], f['seed'], f['ident']))
    m.store(VALUE_BASE, word, 8)
    if kind == 5:
        entries, mask, _ = text
        m.store(VALUE_BASE + 8, BUCKETS_BASE, 8)
        m.store(VALUE_BASE + 16, len(entries), 8)
        m.store(VALUE_BASE + 24, CTRL_BASE, 8)
        m.store(VALUE_BASE + 32, mask, 8)
        for k, (key, cap, value) in enumerate(entries):
            b = BUCKETS_BASE + k * BUCKET
            for j, ch in enumerate(key):
                m.store(IN_BASE + k * KEY_STRIDE + j, ch, 1)
            m.store(b, cap, 8)
            m.store(b + 8, IN_BASE + k * KEY_STRIDE, 8)
            m.store(b + 16, len(key), 8)
            m.store(b + 24, value, 8)
            for j, ch in enumerate(pattern(k + 11, 0x48)):
                m.store(b + 32 + j, ch, 1)
    else:
        put_text(m, text)
        m.store(VALUE_BASE + 8, len(text) + 5, 8)
        m.store(VALUE_BASE + 16, IN_BASE, 8)
        m.store(VALUE_BASE + 24, len(text), 8)
    m.regs[7], m.regs[6] = OUT_BASE, VALUE_BASE
    try:
        m.run(f['entry'], limit=1600)
    except Panic:
        pass
    return bytes(m.load(OUT_BASE + k, 1) for k in range(OUT_SIZE)), log.rows, m


def norm(rows):
    return _calls(rows)


# ---------------------------------------------------------------- inputs

MUTATIONS = (0x00, 0x20, 0x41, 0x61, 0x7a, 0x80, 0xff)


def name_inputs():
    seen, out = set(), []

    def add(t):
        if t not in seen:
            seen.add(t)
            out.append(t)
    for n in NAMES:
        add(n)
    for n in NAMES:
        add(n[:-1])
        add(n + b'x')
        add(n + b'\x00')
        add(n.lower())
        add(n.upper())
        add(n[1:])
        for k in range(len(n)):
            for b in (n[k] ^ 0x20, n[k] ^ 0x01, 0x00):
                t = bytearray(n)
                t[k] = b
                add(bytes(t))
    for length in range(0, 31):
        add(b'A' * length)
        add(bytes(MUTATIONS[length % len(MUTATIONS)] for _ in range(length)))
        for n in NAMES:
            add((n * 2)[:length])
    return out


def enum_inputs():
    texts = list(NAMES) + [b'', b'Node', b'NodeMetadatA', b'visorMetadata', b'PublisherBinaryMetadat']
    out = []
    for text in texts:
        for cap in (0, 64):
            for value in (NONE_VALUE, 0x8000000000000001, 0x8000000000000003, 0x10):
                for outcome in ('ok0', 'ok1', 'err'):
                    out.append((text, cap, value, outcome))
    return out


VALUE_WORDS = (1 << 63, (1 << 63) | 1, 0x10)  # Null, Bool, Object(cap 0x10)
MASKS = (0, 1, 3, 7, 0xff, 0x0fffffffffffffff, 0x1ffffffffffffffd, 0x1ffffffffffffffe,
         0xffffffffffffffed, 0xffffffffffffffee, 0xffffffffffffffef, MASK)


def object_inputs():
    out = []
    one = ((NAMES[0], 0, VALUE_WORDS[2]),)
    for mask in MASKS:
        out.append(((), mask, 'ok0'))
        out.append((one, mask, 'ok0'))
    for name in NAMES:
        for cap in (0, len(name) + 3):
            for value in VALUE_WORDS:
                for outcome in ('ok0', 'ok1', 'err'):
                    out.append((((name, cap, value),), 0, outcome))
    for bad in (b'', b'nodeMetadata', b'NodeArtifact\x00'):
        out.append((((bad, 4, VALUE_WORDS[0]),), 1, 'ok0'))
    for k, name in enumerate(NAMES):
        other = NAMES[(k + 1) % len(NAMES)]
        for cap2 in (0, 9):
            out.append((((name, 0, VALUE_WORDS[1]), (other, cap2, VALUE_WORDS[2])), 3, 'ok0'))
            out.append((((name, 7, VALUE_WORDS[1]), (other, cap2, VALUE_WORDS[0]), (name, 0, VALUE_WORDS[0])), 7, 'ok0'))
        out.append((((name, 0, VALUE_WORDS[2]), (other, BORROWED_NONE, VALUE_WORDS[0])), 0, 'ok0'))
        out.append((((name, 0, VALUE_WORDS[2]), (other, BORROWED_NONE, VALUE_WORDS[0]), (name, 0, 0)), 0, 'ok0'))
        out.append((((name, BORROWED_NONE, VALUE_WORDS[2]),), 0, 'ok0'))
        out.append((((name, BORROWED_NONE, VALUE_WORDS[2]), (other, 0, 0)), 0, 'ok0'))
    return out


def entry_inputs():
    words = [(1 << 63) | k for k in range(8)] + [0, 1, 0x40, (1 << 63) - 1]
    texts = list(NAMES) + [b'', b'Nodemetadata', b'NodeArtifacts']
    out = []
    for w in words:
        if value_kind(w) == 3:
            out += [(w, t) for t in texts]
        elif value_kind(w) == 5:
            out += [(w, o) for o in object_inputs()]
        else:
            out.append((w, b''))
    return out


def describe(case):
    if type(case) in (bytes, bytearray):
        return esc(case)
    entries, mask, outcome = _object_case(case)
    keys = ','.join('%s:%s:%s' % (esc(t), 'none' if c == BORROWED_NONE else c, '0x%x' % v) for t, c, v in entries)
    return 'map[%s] mask=0x%x arm=%s' % (keys or '-', mask, outcome)


# ---------------------------------------------------------------- evidence

def esc(b):
    b = _bytes(b, 'escaped bytes')
    return b.hex() if b else '-'


def _exact_field(record, name):
    # A modelled field must be stored under its exact name: a
    # str-subclass key hash-equal to the field name in the fde
    # record was read through dict lookup as if it were the
    # documented field. Read the exact stored key at the same
    # arm that reads the field, so fields an arm never reaches
    # stay unread; exact records behave the same.
    for key in record:
        if type(key) is str and key == name:
            return record[key]
    raise Reject('FDE extent does not carry start/end: %r' % (record,))


def fde_map(data):
    data = _data(data)
    try:
        _, fdes, _ = fde_extents.fde_extents(data)
    except ValueError as e:
        raise Reject(str(e))
    if type(fdes) is not list:
        raise Reject('FDE extents are not a list: %r' % (fdes,))
    out = {}
    for f in fdes:
        if type(f) is not dict:
            raise Reject('FDE extent does not carry start/end: %r' % (f,))
        start = _u64(_exact_field(f, 'start'), 'FDE start')
        end = _u64(_exact_field(f, 'end'), 'FDE end')
        if start >= end:
            raise Reject('FDE extent is empty or reversed: 0x%x..0x%x' % (start, end))
        if start in out:
            raise Reject('duplicate FDE start 0x%x' % start)
        out[start] = end
    return out


def decode_pool(image, pool, count):
    image = _image(image)
    pool = _u64(pool, 'pool va')
    count = _int(count, 'pool count', 1, 1024)
    if pool + 16 * count > MASK:
        raise Reject('pool leaves the address space')
    va = list(range(pool, pool + 16 * count, 16))
    rel = image.relative_addends(set(va))
    out = []
    for a in va:
        if a not in rel:
            raise Reject('pool slot 0x%x has no RELATIVE relocation' % a)
        n = struct.unpack('<Q', image.read(a + 8, 8))[0]
        if n < 1 or n > len(image.data):
            raise Reject('pool literal length is not in the image: %d' % n)
        out.append((a, rel[a][1], image.read(rel[a][1], n)))
    return out


def jump_table(image, rows):
    """(table va, entries) from the `lea; movsxd [t+i*4]; add; jmp` shape."""
    image = _image(image)
    _seq(rows, 'instruction rows')
    rows = [_check_insn(r) for r in rows]
    for prev, cur in zip(rows, rows[1:]):
        if prev.va + prev.length != cur.va:
            raise Reject('instruction rows are not consecutive at 0x%x' % cur.va)
    for k in range(len(rows) - 3):
        a, b, c, d = rows[k:k + 4]
        if (a.op == 'lea' and a.rm is not None and a.rm[0] == 'mem' and a.rm[5]
                and b.op == 'movsxd' and c.op == 'add' and d.op == 'jmpind'):
            return a.rm[4]
    raise Reject('no jump table shape')


def build(data):
    data = _data(data)
    if hashlib.sha256(data).hexdigest() != SHA115:
        raise Reject('input is not the node #115 capture')
    image = Image(data)
    ends = fde_map(data)
    summary = {'target_sha256': SHA115, 'names': [n.decode() for n in NAMES], 'type_name': TYPE_NAME.decode()}
    functions, instructions, pools, tables, callees = [], [], [], [], []
    for fam, f in sorted(FAMILIES.items()):
        for role in ROLES:
            va = f[role]
            if va not in ends:
                raise Reject('0x%x is not an FDE start' % va)
            functions.append((fam, role, '0x%x' % va, ends[va] - va))
        for role in ROLES:
            va = f[role]
            rows = linear(image, va, ends[va])
            for ins in rows:
                instructions.append((fam, role, '0x%x' % ins.va, ins.raw.hex(), ins.op,
                                     '0x%x' % ins.target if ins.target is not None else '-'))
            for ins in rows:
                if ins.op in ('call', 'callslot'):
                    key = ins.target if ins.op == 'call' else ins.rm[4]
                    callees.append((fam, role, '0x%x' % ins.va, ins.op, '0x%x' % key))
            if role in ('enum', 'ident'):
                t = jump_table(image, rows)
                n = 5 if role == 'enum' else 12
                for k in range(n):
                    rel = struct.unpack('<i', image.read(t + 4 * k, 4))[0]
                    tables.append((fam, role, '0x%x' % t, k, '0x%x' % (t + rel)))
        for k, (slot, target, text) in enumerate(decode_pool(image, f['pool'], 5)):
            if text != NAMES[k]:
                raise Reject('pool 0x%x slot %d is %r' % (f['pool'], k, text))
            pools.append((fam, 'variants', '0x%x' % f['pool'], k, '0x%x' % target, text.decode()))
        if image.read(f['type_name'], len(TYPE_NAME)) != TYPE_NAME:
            raise Reject('type name literal moved')
        for idx, pf in enumerate(f['field_pools'] or ()):
            for k, (slot, target, text) in enumerate(decode_pool(image, pf[0], pf[1])):
                pools.append((fam, 'fields:%s' % NAMES[idx].decode(), '0x%x' % pf[0], k, '0x%x' % target, text.decode()))
    texts = name_inputs()
    ident_rows, seed_rows, enum_rows, entry_rows = [], [], [], []
    mismatches = []
    for fam in sorted(FAMILIES):
        for text in texts:
            got, calls, _ = run_ident(image, fam, text)
            want, wcalls = r_ident(text, fam)
            ok = (got, norm(calls)) == (want, wcalls)
            ident_rows.append((fam, esc(text), len(text), got[0], got[1], 'match' if ok else 'MISMATCH'))
            if not ok:
                mismatches.append(('ident', fam, esc(text)))
        for text in texts:
            for cap in (0, len(text) + 8):
                for value in (NONE_VALUE, 0x8000000000000002):
                    got, calls, _ = run_seed(image, fam, text, cap, value)
                    want, wcalls = r_seed(text, cap, value, fam)
                    ok = (got, norm(calls)) == (want, wcalls)
                    seed_rows.append((fam, esc(text), cap, '0x%x' % value, got[0], got[1],
                                      ';'.join(r[0] for r in calls) or '-', 'match' if ok else 'MISMATCH'))
                    if not ok:
                        mismatches.append(('seed', fam, esc(text), cap, value))
        for text, cap, value, outcome in enum_inputs():
            got, calls, _ = run_enum(image, fam, text, cap, value, outcome)
            want, wcalls = r_enum(text, cap, value, outcome, fam)
            ok = (got, norm(calls)) == (want, wcalls)
            enum_rows.append((fam, esc(text), cap, '0x%x' % value, outcome, '0x%x' % struct.unpack_from('<Q', got)[0],
                              hashlib.sha256(got).hexdigest()[:16],
                              ';'.join(str(c) for r in calls for c in r[:2]) or '-', 'match' if ok else 'MISMATCH'))
            if not ok:
                mismatches.append(('enum', fam, esc(text), cap, value, outcome))
        for word, text in entry_inputs():
            got, calls, _ = run_entry(image, fam, word, text)
            want, wcalls = r_entry(word, text, fam)
            ok = (got, norm(calls)) == (want, wcalls)
            entry_rows.append((fam, '0x%x' % word, value_kind(word), describe(text),
                               '0x%x' % struct.unpack_from('<Q', got)[0], hashlib.sha256(got).hexdigest()[:16],
                               ';'.join(r[0] for r in calls) or '-', 'match' if ok else 'MISMATCH'))
            if not ok:
                mismatches.append(('entry', fam, '0x%x' % word, describe(text), norm(calls), wcalls))
    negatives = run_negatives(image)
    summary.update({
        'functions': len(functions), 'instructions': len(instructions),
        'ident_cases': len(ident_rows), 'seed_cases': len(seed_rows),
        'enum_cases': len(enum_rows), 'entry_cases': len(entry_rows),
        'mismatches': len(mismatches),
        'negative_controls': len(negatives), 'negatives_caught': sum(1 for r in negatives if r[-1] == 'caught'),
        'arm_shapes': [dict(zip(('variant', 'shape', 'tag', 'dst', 'src', 'len'), (NAMES[k].decode(),) + s))
                       for k, s in enumerate(ARM_SHAPE)],
    })
    return dict(summary=summary, functions=functions, instructions=instructions, pools=pools, tables=tables,
                callees=callees, ident=ident_rows, seed=seed_rows, enum=enum_rows, entry=entry_rows,
                negatives=negatives, mismatches=mismatches)


# ---------------------------------------------------------------- negative controls

def wrong_ident_casefold(text, fam):
    text = _bytes(text)
    fam = _fam(fam)
    for k, n in enumerate(NAMES):
        if text.lower() == n.lower():
            return ('ok', k), []
    return r_ident(text, fam)


def wrong_ident_prefix(text, fam):
    text = _bytes(text)
    fam = _fam(fam)
    for k, n in enumerate(NAMES):
        if len(text) >= 4 and n.startswith(text):
            return ('ok', k), []
    return r_ident(text, fam)


def wrong_ident_order(text, fam):
    return r_ident(_bytes(text), _fam(fam), names=tuple(sorted(NAMES)))


def wrong_seed_no_free(text, cap, value, fam):
    res, calls = r_seed(_bytes(text), _u64(cap, 'name cap'), _u64(value, 'value word'), _fam(fam))
    return res, [c for c in calls if c[0] != 'dealloc']


def wrong_seed_no_drop(text, cap, value, fam):
    res, calls = r_seed(_bytes(text), _u64(cap, 'name cap'), _u64(value, 'value word'), _fam(fam))
    return res, [c for c in calls if c[0] != 'drop_value']


def wrong_enum_unit_ok(text, cap, value, outcome, fam):
    value = _u64(value, 'value word')
    return r_enum(_bytes(text), _u64(cap, 'name cap'),
                  0x8000000000000001 if value == NONE_VALUE else value, _outcome(outcome), _fam(fam))


def wrong_enum_visor_tag(text, cap, value, outcome, fam):
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value = _u64(value, 'value word')
    outcome = _outcome(outcome)
    fam = _fam(fam)
    shapes = list(ARM_SHAPE)
    shapes[1] = ('flag', 4, 8, 1, 0x20)
    return r_enum(text, cap, value, outcome, fam, shapes=tuple(shapes))


def wrong_enum_publisher_len(text, cap, value, outcome, fam):
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value = _u64(value, 'value word')
    outcome = _outcome(outcome)
    fam = _fam(fam)
    shapes = list(ARM_SHAPE)
    shapes[4] = ('flag', 6, 8, 1, 0x20)
    return r_enum(text, cap, value, outcome, fam, shapes=tuple(shapes))


def wrong_enum_hotfix_tagged(text, cap, value, outcome, fam):
    text = _bytes(text)
    cap = _u64(cap, 'name cap')
    value = _u64(value, 'value word')
    outcome = _outcome(outcome)
    fam = _fam(fam)
    shapes = list(ARM_SHAPE)
    shapes[2] = ('word', 4, 8, 0, 0xa8)
    return r_enum(text, cap, value, outcome, fam, shapes=tuple(shapes))


def wrong_entry_array(word, text, fam):
    word = _u64(word, 'value word')
    fam = _fam(fam)
    _entry_case(word, text)
    if value_kind(word) == 4:
        return r_entry((1 << 63) | 3, text, fam)
    return r_entry(word, text, fam)


def wrong_entry_no_drop(word, text, fam):
    out, calls = r_entry(_u64(word, 'value word'), text, _fam(fam))
    return out, [c for c in calls if c[0] != 'drop_input']


def wrong_map_first_key_wins(word, text, fam):
    word = _u64(word, 'value word')
    fam = _fam(fam)
    kind, text = _entry_case(word, text)
    if kind == 5 and len(text[0]) > 1 and text[0][1][1] != BORROWED_NONE:
        return r_entry(word, (text[0][:1], text[1], text[2]), fam)
    return r_entry(word, text, fam)


def wrong_map_unrounded_table(word, text, fam):
    word = _u64(word, 'value word')
    fam = _fam(fam)
    kind, text = _entry_case(word, text)
    if kind == 5:
        out, calls = r_entry(word, text, fam)
        mask = text[1]
        if mask and mask < 0xffffffffffffffef and calls and calls[0][0] == 'dealloc':
            total = u64(mask * 9 + 0x11)
            calls = [('dealloc', '0x%x' % u64(CTRL_BASE - (mask * 8 + 8)), total, 4 if total < 0x10 else 0)] + calls[1:]
        return out, calls
    return r_entry(word, text, fam)


def wrong_map_no_overflow_panic(word, text, fam):
    word = _u64(word, 'value word')
    fam = _fam(fam)
    kind, text = _entry_case(word, text)
    if kind == 5 and text[1] == 0xffffffffffffffef:
        return r_entry(word, (text[0], 0xffffffffffffffee, text[2]), fam)
    return r_entry(word, text, fam)


NEGATIVES = (
    ('ident', 'case-insensitive name match', wrong_ident_casefold),
    ('ident', 'prefix name match', wrong_ident_prefix),
    ('ident', 'sorted variant order', wrong_ident_order),
    ('seed', 'owned name buffer not freed', wrong_seed_no_free),
    ('seed', 'value kept on unknown variant', wrong_seed_no_drop),
    ('enum', 'unit variant accepted', wrong_enum_unit_ok),
    ('enum', 'VisorMetadata output tag 4', wrong_enum_visor_tag),
    ('enum', 'PublisherBinaryMetadata payload 0x20 bytes', wrong_enum_publisher_len),
    ('enum', 'HotfixMetadata given its own tag', wrong_enum_hotfix_tagged),
    ('entry', 'Array accepted as a variant name', wrong_entry_array),
    ('entry', 'rejected input not dropped', wrong_entry_no_drop),
    ('entry', 'multi-key map decoded from its first key', wrong_map_first_key_wins),
    ('entry', 'index table size without 16-byte rounding', wrong_map_unrounded_table),
    ('entry', 'bucket mask 0x...ef freed instead of panicking', wrong_map_no_overflow_panic),
)


def run_negatives(image):
    image = _image(image)
    texts = name_inputs()
    out = []
    for level, label, fn in NEGATIVES:
        caught = 0
        for fam in sorted(FAMILIES):
            if level == 'ident':
                for t in texts:
                    got, calls, _ = run_ident(image, fam, t)
                    caught += (got, norm(calls)) != fn(t, fam)
            elif level == 'seed':
                for t in texts[:40]:
                    for cap in (0, len(t) + 8):
                        for value in (NONE_VALUE, 0x8000000000000002):
                            got, calls, _ = run_seed(image, fam, t, cap, value)
                            caught += (got, norm(calls)) != fn(t, cap, value, fam)
            elif level == 'enum':
                for t, cap, value, outcome in enum_inputs():
                    got, calls, _ = run_enum(image, fam, t, cap, value, outcome)
                    caught += (got, norm(calls)) != fn(t, cap, value, outcome, fam)
            else:
                for word, t in entry_inputs():
                    got, calls, _ = run_entry(image, fam, word, t)
                    caught += (got, norm(calls)) != fn(word, t, fam)
        out.append((level, label, caught, 'caught' if caught else 'MISSED'))
    return out


# ---------------------------------------------------------------- output


def _exact_packet_text(value):
    if type(value) is not str or any(
            ch in value for ch in '\t\n\r\x00'):
        raise ValueError('packet requires plain exact text cells')
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('packet requires UTF-8 text cells') from None
    return value


def _exact_packet_header(header):
    if type(header) not in (list, tuple) or not header:
        raise ValueError('packet requires a non-empty exact header')
    for cell in header:
        _exact_packet_text(cell)
        if not cell:
            raise ValueError('packet requires named header cells')
    if len(set(header)) != len(header):
        raise ValueError('packet requires unique header cells')
    return header


def _exact_packet_cell(cell):
    if type(cell) is int:
        return cell
    return _exact_packet_text(cell)


def _exact_packet_rows(header, rows):
    _exact_packet_header(header)
    if type(rows) in (str, bytes, dict):
        raise ValueError('packet requires exact rows')
    try:
        rows = list(rows)
    except TypeError:
        raise ValueError('packet requires exact rows') from None
    for row in rows:
        if type(row) not in (list, tuple) or len(row) != len(header):
            raise ValueError('packet row does not match its header')
        for cell in row:
            _exact_packet_cell(cell)
    return rows


def _exact_packet_table(rows):
    if type(rows) in (str, bytes, dict):
        raise ValueError('packet requires exact rows')
    try:
        rows = list(rows)
    except TypeError:
        raise ValueError('packet requires exact rows') from None
    width = None
    for row in rows:
        if type(row) not in (list, tuple) or not row:
            raise ValueError('packet requires exact non-empty rows')
        if width is None:
            width = len(row)
        elif len(row) != width:
            raise ValueError('packet rows are ragged')
        for cell in row:
            _exact_packet_cell(cell)
    return rows


def _exact_packet_dict_rows(columns, rows):
    _exact_packet_header(columns)
    if type(rows) in (str, bytes, dict):
        raise ValueError('packet requires exact rows')
    try:
        rows = list(rows)
    except TypeError:
        raise ValueError('packet requires exact rows') from None
    for row in rows:
        if type(row) is not dict or set(row) != set(columns):
            raise ValueError('packet row does not name every column')
        for cell in row.values():
            _exact_packet_cell(cell)
    return rows


def _exact_packet_dict_table(rows):
    if type(rows) in (str, bytes, dict):
        raise ValueError('packet requires exact rows')
    try:
        rows = list(rows)
    except TypeError:
        raise ValueError('packet requires exact rows') from None
    if not rows or type(rows[0]) is not dict:
        raise ValueError('packet requires exact dict rows')
    return _exact_packet_dict_rows(list(rows[0]), rows)


def _exact_packet_lines(header, rows):
    _exact_packet_header(header)
    if type(rows) is not list:
        raise ValueError('packet requires exact row lines')
    for row in rows:
        if type(row) is not str or any(
                ch in row for ch in '\n\r\x00'):
            raise ValueError('packet requires plain exact row lines')
        try:
            row.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError(
                'packet requires UTF-8 row lines') from None
        if row.count('\t') != len(header) - 1:
            raise ValueError('packet row line does not match header')
    return rows


def _exact_packet_cells(cells):
    if not cells:
        raise ValueError('packet requires exact cells')
    for cell in cells:
        _exact_packet_cell(cell)
    return cells


def _exact_packet_json(value, _active=()):
    # Exact JSON evidence only: dicts with UTF-8 text keys, lists,
    # and str/int/bool/None/finite-float leaves. Tuples, int keys,
    # NaN/Infinity, bytes, subclasses and lone-surrogate text would
    # be silently rewritten by json.dumps or emitted as invalid
    # JSON. Shared acyclic sub-records remain allowed.
    if type(value) is dict:
        if id(value) in _active:
            raise ValueError('packet requires acyclic JSON values')
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError('packet requires exact JSON text keys')
            try:
                key.encode('utf-8')
            except UnicodeEncodeError:
                raise ValueError(
                    'packet requires UTF-8 JSON text keys') from None
            _exact_packet_json(item, _active + (id(value),))
    elif type(value) is list:
        if id(value) in _active:
            raise ValueError('packet requires acyclic JSON values')
        for item in value:
            _exact_packet_json(item, _active + (id(value),))
    elif type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('packet requires UTF-8 JSON text') from None
    elif type(value) is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError('packet requires finite JSON numbers')
    elif type(value) is not int and type(value) is not bool \
            and value is not None:
        raise ValueError('packet requires exact JSON values')

def tsv(header, rows):
    rows = _exact_packet_rows(header, rows)
    _seq(header, 'tsv header')
    if not header or len(set(header)) != len(header):
        raise Reject('tsv header is empty or duplicated: %r' % (header,))
    for cell in header:
        if type(cell) is not str or not cell or '\t' in cell or '\n' in cell or '\r' in cell:
            raise Reject('tsv header cell is not a clean name: %r' % (cell,))
    _seq(rows, 'tsv rows')
    lines = ['\t'.join(header)]
    for row in rows:
        _seq(row, 'tsv row')
        if len(row) != len(header):
            raise Reject('tsv row does not match its header: %r' % (row,))
        cells = []
        for cell in row:
            if type(cell) is int:
                cells.append(str(cell))
            elif type(cell) is str and '\t' not in cell and '\n' not in cell and '\r' not in cell:
                cells.append(cell)
            else:
                raise Reject('tsv cell is not exact str/int: %r' % (cell,))
        lines.append('\t'.join(cells))
    return '\n'.join(lines) + '\n'


_RENDER_ROWS = {
    'functions': ('family', 'role', 'entry', 'fde_bytes'),
    'instructions': ('family', 'role', 'va', 'bytes', 'op', 'target'),
    'pools': ('family', 'pool_kind', 'pool', 'index', 'literal', 'text'),
    'tables': ('family', 'role', 'table', 'index', 'target'),
    'callees': ('family', 'role', 'site', 'kind', 'target'),
    'ident': ('family', 'text_hex', 'len', 'status', 'value', 'verdict'),
    'seed': ('family', 'text_hex', 'cap', 'value_word', 'status', 'value', 'calls', 'verdict'),
    'enum': ('family', 'text_hex', 'cap', 'value_word', 'arm_outcome', 'out_tag', 'out_sha256_16',
             'calls', 'verdict'),
    'entry': ('family', 'value_word', 'value_kind', 'input', 'out_tag', 'out_sha256_16', 'calls',
              'verdict'),
    'negatives': ('level', 'wrong_reconstruction', 'cases_caught', 'verdict'),
}


def _summary(value):
    if type(value) is not dict:
        raise Reject('summary is not a dict: %r' % (value,))
    keys = {'target_sha256', 'names', 'type_name', 'functions', 'instructions', 'ident_cases',
            'seed_cases', 'enum_cases', 'entry_cases', 'mismatches', 'negative_controls',
            'negatives_caught', 'arm_shapes'}
    if set(value) != keys:
        raise Reject('summary does not carry exactly its recorded fields')
    if value['target_sha256'] != SHA115 or value['names'] != [n.decode() for n in NAMES] \
            or value['type_name'] != TYPE_NAME.decode():
        raise Reject('summary does not name the recorded capture/variants')
    for key in keys - {'target_sha256', 'names', 'type_name', 'arm_shapes'}:
        _int(value[key], 'summary ' + key, 0, 1 << 31)
    shapes = value['arm_shapes']
    if type(shapes) is not list or len(shapes) != 5:
        raise Reject('summary arm shapes do not name five arms')
    for k, row in enumerate(shapes):
        want = dict(zip(('variant', 'shape', 'tag', 'dst', 'src', 'len'),
                        (NAMES[k].decode(),) + ARM_SHAPE[k]))
        if row != want:
            raise Reject('summary arm shape %d differs from the table' % k)
    return value


def render(result):
    if type(result) is not dict or set(result) != set(_RENDER_ROWS) | {'summary', 'mismatches'}:
        raise Reject('result does not carry exactly its recorded sections')
    _summary(result['summary'])
    _seq(result['mismatches'], 'mismatches')
    summary = result['summary']
    counts = {'functions': summary['functions'], 'instructions': summary['instructions'],
              'ident': summary['ident_cases'], 'seed': summary['seed_cases'],
              'enum': summary['enum_cases'], 'entry': summary['entry_cases'],
              'negatives': summary['negative_controls']}
    for key, count in counts.items():
        _seq(result[key], key + ' rows')
        if len(result[key]) != count:
            raise Reject('summary %s count does not match its rows' % key)
    if summary['mismatches'] != len(result['mismatches']):
        raise Reject('summary mismatch count does not match its rows')
    caught = sum(1 for row in result['negatives']
                 if type(row) in (list, tuple) and len(row) == 4 and row[-1] == 'caught')
    if summary['negatives_caught'] != caught:
        raise Reject('summary negatives_caught does not match its rows')
    return {
        'summary.json': json.dumps(result['summary'], indent=2, sort_keys=True) + '\n',
        'functions.tsv': tsv(('family', 'role', 'entry', 'fde_bytes'), result['functions']),
        'instructions.tsv': tsv(('family', 'role', 'va', 'bytes', 'op', 'target'), result['instructions']),
        'name-pools.tsv': tsv(('family', 'pool_kind', 'pool', 'index', 'literal', 'text'), result['pools']),
        'jump-tables.tsv': tsv(('family', 'role', 'table', 'index', 'target'), result['tables']),
        'callees.tsv': tsv(('family', 'role', 'site', 'kind', 'target'), result['callees']),
        'ident-cases.tsv': tsv(('family', 'text_hex', 'len', 'status', 'value', 'verdict'), result['ident']),
        'seed-cases.tsv': tsv(('family', 'text_hex', 'cap', 'value_word', 'status', 'value', 'calls', 'verdict'),
                              result['seed']),
        'enum-cases.tsv': tsv(('family', 'text_hex', 'cap', 'value_word', 'arm_outcome', 'out_tag', 'out_sha256_16',
                               'calls', 'verdict'), result['enum']),
        'entry-cases.tsv': tsv(('family', 'value_word', 'value_kind', 'input', 'out_tag', 'out_sha256_16', 'calls',
                                'verdict'), result['entry']),
        'negative-controls.tsv': tsv(('level', 'wrong_reconstruction', 'cases_caught', 'verdict'), result['negatives']),
    }


def main(argv=None):
    if argv is not None:
        _seq(argv, 'argv')
        for arg in argv:
            if type(arg) is not str:
                raise Reject('argv entry is not an exact str: %r' % (arg,))
        argv = list(argv)
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--out', required=True)
    ap.add_argument('--binary', default=str(TARGET))
    args = ap.parse_args(argv)
    if not args.out or not args.binary:
        raise Reject('--out/--binary must not be empty')
    binary = Path(args.binary)
    if not binary.is_file():
        raise Reject('binary is not an exact regular file: %s' % args.binary)
    if Path(args.out).exists() and not Path(args.out).is_dir():
        raise Reject('--out exists and is not a directory: %s' % args.out)
    data = binary.read_bytes()
    result = build(data)
    if result['mismatches']:
        for m in result['mismatches'][:20]:
            print('MISMATCH', m, file=sys.stderr)
        return 1
    if any(r[-1] != 'caught' for r in result['negatives']):
        print('negative control missed', file=sys.stderr)
        return 1
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in sorted(render(result).items()):
        (out / name).write_text(text, encoding='utf-8', newline='\n')
    print(json.dumps(result['summary'], sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
