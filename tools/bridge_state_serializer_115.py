#!/usr/bin/env python3
"""Reconstruct the node #115 Bridge2 state serializer (msgpack struct) and prove it.

The Bridge2 state struct of the bridge component is written through a serde
struct serializer whose three monomorphised copies sit at 0x291e600, 0x44d2370
and 0x5afb950 of node #115.  Each copy has one shape: a header call chosen by
the serializer's flag byte at +0xb (0: array header, else map header, fifteen
members), five literal member names written only when that flag is exactly 1,
an optional ring section (a `VecDeque`-like record at state +0x160..+0x178
turned into a nine word slice descriptor, element size 0x68), fifteen member
writers in a fixed order, a double read from +0x1c0, a u64 at +0x1c8, a u64 at
+0x1d0 and a u32 at +0x1e4, and one error exit family that either wraps the
write error (`0x8000000000000000`, rax, rdx) or copies the callee's three word
result unchanged.  Success stores the marker `0x8000000000000004` in word 0.

This tool authenticates the #115 capture, locates the three bodies by their
unwind (FDE) extents, decodes them with the fixed instruction subset of the
merged bridge event codec interpreter plus imul, cmovae, setne, movsd, test
imm8 and aligned moves, and runs the original machine code with recording
stubs for every callee.  Failures are injected at every call position with
several result shapes.  Each run is compared with an independent pure-Python
reconstruction (`model_run`); deliberately wrong reconstructions, corrupted
bytes and out-of-range inputs must all be caught.

Only the standard library and the repository's shared ELF/unwind parsers and
interpreter are used.  The capture is never executed; no external program runs.
"""
import argparse
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bridge_event_name_codec_115 as B  # noqa: E402
import fde_extents  # noqa: E402

TARGET = B.TARGET
SHA115 = B.SHA115
Reject, Insn, u64, sx, MASK = B.Reject, B.Insn, B.u64, B.sx, B.MASK

COPIES = (0x291e600, 0x44d2370, 0x5afb950)
OK_MARK = 0x8000000000000004
ERR_NICHE = 0x8000000000000000
BEGIN_OK_TAG = 2
KEY_OK = 2
ELEM = 0x68
FRAME = B.STACK_TOP - 0x90
OUT_ADDR = 0x2000_0000
STATE_ADDR = 0x3000_0000
STATE_SIZE = 0x200
SER_ADDR = 0x3100_0000
SER_SIZE = 0x40
CANARY = (0xa1a1a1a1a1a1a1a1, 0xb2b2b2b2b2b2b2b2, 0xc3c3c3c3c3c3c3c3)
KEYS = (b'eth_id_to_deposit_votes', b'finished_deposits_data', b'dvp', b'dvpd', b'dvs')
NAMED_TAIL = (b'bal', b'last_pruned_deposit_block_number', b'oaw')
# member writers in call order: (role, state displacement or None)
FIELD_ORDER = (('eth', 0x18), ('ring', None), ('f60', 0x60), ('f64', None), ('f180', 0x180), ('f1d8', 0x1d8),
               ('f80', 0x80), ('fb8', 0xb8), ('f1a0', 0x1a0), ('ff0', 0xf0), ('f128', 0x128),
               ('bal', 0x1c8), ('pruned', 0x1d0), ('oaw', 0x1e4), ('tail', None))

# ----------------------------------------------------------------------------- exact records

_OPS = frozenset(('add', 'sub', 'cmp', 'xor', 'or', 'and', 'test', 'mov', 'movimm', 'lea', 'movsxd',
                  'movzx8', 'movzx16', 'movups_load', 'movups_store', 'movd', 'pcmpeqb', 'pand', 'pmovmskb',
                  'inc', 'dec', 'je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jle', 'jg', 'jmp', 'jmpind', 'call',
                  'callslot', 'push', 'pop', 'ret', 'imul3', 'cmovae', 'cmovb', 'setne', 'setb', 'setbe',
                  'seta', 'movsd_load', 'movsd_store'))
_ROLES = frozenset(('begin0', 'begin1', 'key', 'eth', 'ring', 'f60', 'f64', 'f180', 'f1d8', 'f80', 'fb8',
                    'f1a0', 'ff0', 'f128', 'bal', 'pruned', 'oaw', 'tail'))
_KINDS = frozenset(('begin', 'key', 'f64', 'f64buf', 'ring', 'named', 'valued', 'plain'))
_ROLE_KINDS = {'begin0': ('begin',), 'begin1': ('begin',), 'key': ('key',), 'f64': ('f64', 'f64buf'),
               'ring': ('ring',), 'pruned': ('named', 'valued'), 'bal': ('named',), 'oaw': ('named',)}
_DISP_STR = {'eth': 's+0x18', 'f60': 's+0x60', 'f180': 's+0x180', 'f1d8': 's+0x1d8', 'f80': 's+0x80',
             'fb8': 's+0xb8', 'f1a0': 's+0x1a0', 'ff0': 's+0xf0', 'f128': 's+0x128', 'tail': 's+0x0'}
_ST_DISPS = (0x160, 0x168, 0x170, 0x178, 0x1c0, 0x1c8, 0x1d0, 0x1e4)


def _exact_int(value, lo, hi, what):
    if type(value) is not int or not lo <= value <= hi:
        raise Reject('%s is not an exact integer record' % what)
    return value


def _exact_bytes(value, what):
    if type(value) is not bytes:
        raise Reject('%s is not an exact bytes record' % what)
    return value


def _exact_bool(value, what):
    if type(value) is not bool:
        raise Reject('%s is not an exact boolean record' % what)
    return value


def _width(value, what='width'):
    if type(value) is not int or value not in (1, 2, 4, 8, 16):
        raise Reject('%s is not an exact machine width' % what)
    return value


def _sx(value, bits, what):
    if type(bits) is not int or bits not in (8, 16, 32, 64):
        raise Reject('%s width is not an exact record' % what)
    return sx(_exact_int(value, 0, (1 << bits) - 1, what), bits)


def _section_snapshot(section):
    if type(section) is not dict:
        raise Reject('image section is not an exact record')
    for key in ('type', 'name', 'address', 'size', 'offset'):
        if key not in section:
            raise Reject('image section record misses %s' % key)
    _exact_int(section['type'], 0, MASK, 'section type')
    if type(section['name']) is not str:
        raise Reject('section name is not an exact record')
    _exact_int(section['address'], 0, MASK, 'section address')
    _exact_int(section['size'], 0, MASK, 'section size')
    _exact_int(section['offset'], 0, MASK, 'section offset')
    return section


def _image_snapshot(image):
    if not isinstance(image, B.Image):
        raise Reject('image is not an exact record')
    _exact_bytes(image.data, 'capture data')
    if type(image.secs) is not list or not image.secs:
        raise Reject('image sections are not an exact record')
    for section in image.secs:
        _section_snapshot(section)
    _section_snapshot(image.rela)
    if type(image.cache) is not dict:
        raise Reject('image decode cache is not an exact record')
    return image


def _rm_snapshot(rm, what='operand'):
    if type(rm) is not tuple or not rm:
        raise Reject('%s is not an exact record' % what)
    if rm[0] == 'reg':
        if len(rm) != 2:
            raise Reject('%s is not an exact record' % what)
        _exact_int(rm[1], 0, 15, 'register operand')
    elif rm[0] == 'mem':
        if len(rm) != 6:
            raise Reject('%s is not an exact record' % what)
        for reg in (rm[1], rm[2]):
            if reg is not None:
                _exact_int(reg, 0, 15, 'address register operand')
        if type(rm[3]) is not int or rm[3] not in (1, 2, 4, 8):
            raise Reject('operand scale is not an exact record')
        _exact_int(rm[4], -(1 << 64), 1 << 64, 'operand displacement')
        _exact_bool(rm[5], 'rip-relative operand flag')
    else:
        raise Reject('%s is not an exact record' % what)
    return rm


def _ins_snapshot(ins):
    if type(ins) is not Insn:
        raise Reject('instruction is not an exact record')
    _exact_int(ins.va, 0, MASK, 'instruction address')
    _exact_int(ins.length, 1, 16, 'instruction length')
    _exact_bytes(ins.raw, 'instruction bytes')
    if len(ins.raw) != ins.length:
        raise Reject('instruction bytes are not an exact record')
    if type(ins.op) is not str or ins.op not in _OPS:
        raise Reject('instruction op is not an exact record')
    _exact_bool(ins.w, 'instruction rex flag')
    _width(ins.size, 'instruction width')
    if ins.reg is not None:
        _exact_int(ins.reg, 0, 15, 'instruction register')
    if ins.rm is not None:
        _rm_snapshot(ins.rm, 'instruction operand')
    if ins.imm is not None:
        _exact_int(ins.imm, -(1 << 63), MASK, 'instruction immediate')
    if ins.target is not None:
        _exact_int(ins.target, 0, MASK, 'instruction target')
    if ins.ext is not None and ins.ext not in ('imm', 'to_reg', 'to_rm'):
        raise Reject('instruction form is not an exact record')
    return ins


def _var_snapshot(var, what='copy variant'):
    if type(var) is not tuple or len(var) != 2:
        raise Reject('%s is not an exact record' % what)
    _exact_bool(var[0], what)
    _exact_bool(var[1], what)
    return var


def _shape_snapshot(shape, what='failure shape'):
    if type(shape) is not tuple or len(shape) != 3:
        raise Reject('%s is not an exact record' % what)
    for word in shape:
        _exact_int(word, 0, MASK, what)
    return shape


def _flag_snapshot(flag):
    return _exact_int(flag, 0, 255, 'serializer flag byte')


def _st_snapshot(st, need_raw=False):
    if type(st) is not dict:
        raise Reject('state is not an exact record')
    for key in st:
        if key != 'raw' and type(key) is not int:
            raise Reject('state record keys are not exact')
    keys = set(st)
    if keys != set(_ST_DISPS) and keys != set(_ST_DISPS) | {'raw'}:
        raise Reject('state record keys are not exact')
    for disp in _ST_DISPS:
        _exact_int(st[disp], 0, MASK, 'state word')
    _exact_int(st[0x1e4], 0, 0xffffffff, 'state u32 word')
    if need_raw and 'raw' not in st:
        raise Reject('state record misses its raw words')
    if 'raw' in st:
        raw = st['raw']
        if type(raw) is not list or len(raw) != STATE_SIZE // 8:
            raise Reject('state raw words are not an exact record')
        for word in raw:
            _exact_int(word, 0, MASK, 'state raw word')
        for disp in _ST_DISPS:
            want = (raw[0x1e0 // 8] >> 32) & 0xffffffff if disp == 0x1e4 else raw[disp // 8]
            if st[disp] != want:
                raise Reject('state word disagrees with its raw record')
    return st


def _knobs_snapshot(knobs=None):
    k = KNOBS if knobs is None else knobs
    if type(k) is not dict or set(k) != set(DEFAULT_KNOBS):
        raise Reject('reconstruction knobs are not an exact record')
    if not callable(k['named']) or not callable(k['arm']):
        raise Reject('reconstruction arm is not an exact record')
    _exact_int(k['elem'], 1, MASK, 'ring element size')
    _exact_int(k['niche'], 0, MASK, 'ring niche word')
    for name in ('cap_ge', 'some_nonzero', 'last_len', 'success_clear', 'begin_identity', 'no_cmp',
                 'tail_swap', 'key_swap', 'wrap_first'):
        _exact_bool(k[name], 'reconstruction knob')
    _exact_int(k['swap_at'], -1, len(FIELD_ORDER) - 2, 'field swap position')
    _exact_int(k['bal_src'], 0, MASK, 'balance source')
    _exact_int(k['f64_src'], 0, MASK, 'double source')
    if k['bal_src'] not in _ST_DISPS or k['f64_src'] not in _ST_DISPS:
        raise Reject('member source is not an exact state word')
    _exact_int(k['oaw_mask'], 0, 0xffffffff, 'u32 member mask')
    if type(k['wrap']) is not tuple or len(k['wrap']) > 2 or any(w not in ('key', 'f64') for w in k['wrap']):
        raise Reject('wrapped error roles are not an exact record')
    _exact_int(k['ok'], 0, MASK, 'success marker')
    _exact_int(k['count'], 0, MASK, 'member count')
    _exact_int(k['ring_out'], 0, MASK, 'ring output slot')
    _exact_int(k['bal_len'], 0, MASK, 'balance name length')
    _exact_int(k['pruned_len'], 0, MASK, 'pruned name length')
    _exact_int(k['third_delta'], -(1 << 64), 1 << 64, 'third slice adjustment')
    return k


def _role_snapshot(role):
    if type(role) is not str or role not in _ROLES:
        raise Reject('call role is not an exact record')
    return role


def _roles_snapshot(roles):
    if type(roles) is not dict or not roles:
        raise Reject('callee roles are not an exact record')
    for target, pair in roles.items():
        _exact_int(target, 0, MASK, 'callee target')
        if type(pair) is not tuple or len(pair) != 2:
            raise Reject('callee role is not an exact record')
        role, kind = pair
        _role_snapshot(role)
        if type(kind) is not str or kind not in _KINDS:
            raise Reject('callee kind is not an exact record')
        if kind not in _ROLE_KINDS.get(role, ('plain',)):
            raise Reject('callee role and kind disagree')
    return roles


def _event_snapshot(event):
    if type(event) is not tuple or not event:
        raise Reject('event is not an exact record')
    role = _role_snapshot(event[0])
    if role in ('begin0', 'begin1'):
        if len(event) != 4 or event[2] != 'ser':
            raise Reject('header event is not an exact record')
        _exact_int(event[1], 0, MASK, 'header frame')
        _exact_int(event[3], 0, MASK, 'header member count')
    elif role == 'key':
        if len(event) != 3 or event[1] != 'ser':
            raise Reject('key event is not an exact record')
        _exact_bytes(event[2], 'key name')
    elif role == 'ring':
        if len(event) != 4 or event[2] != 'ser' or type(event[3]) is not tuple or len(event[3]) != 9:
            raise Reject('ring event is not an exact record')
        _exact_int(event[1], 0, MASK, 'ring frame')
        for word in event[3]:
            _exact_int(word, 0, MASK, 'ring descriptor word')
    elif role == 'f64':
        if len(event) == 3 and event[1] == 'ser':
            _exact_int(event[2], 0, MASK, 'double word')
        elif len(event) == 4 and event[2] == 'ser':
            _exact_int(event[1], 0, MASK, 'double frame')
            _exact_int(event[3], 0, MASK, 'double word')
        else:
            raise Reject('double event is not an exact record')
    elif role in ('bal', 'oaw'):
        if len(event) != 6 or event[2] != 'ser':
            raise Reject('named member event is not an exact record')
        _exact_int(event[1], 0, MASK, 'member frame')
        _exact_bytes(event[3], 'member name')
        _exact_int(event[4], 0, MASK, 'member name length')
        _exact_int(event[5], 0, MASK, 'member word')
    elif role == 'pruned':
        if len(event) == 6 and event[2] == 'ser':
            _exact_int(event[1], 0, MASK, 'member frame')
            _exact_bytes(event[3], 'member name')
            _exact_int(event[4], 0, MASK, 'member name length')
            _exact_int(event[5], 0, MASK, 'member word')
        elif len(event) == 4 and event[2] == 'ser':
            _exact_int(event[1], 0, MASK, 'member frame')
            _exact_int(event[3], 0, MASK, 'member word')
        else:
            raise Reject('pruned event is not an exact record')
    elif role in ('eth', 'f180'):
        if len(event) != 4 or event[2] != _DISP_STR[role] or event[3] != 'ser':
            raise Reject('member event is not an exact record')
        _exact_int(event[1], 0, MASK, 'member frame')
    elif role == 'tail':
        if len(event) != 4 or type(event[2]) is not str or type(event[3]) is not str or sorted((event[2], event[3])) != sorted(('ser', _DISP_STR[role])):
            raise Reject('tail event is not an exact record')
        _exact_int(event[1], 0, MASK, 'member frame')
    else:
        if len(event) != 4 or event[2] != 'ser' or event[3] != _DISP_STR[role]:
            raise Reject('member event is not an exact record')
        _exact_int(event[1], 0, MASK, 'member frame')
    return event


def _events_snapshot(events):
    if type(events) is not list:
        raise Reject('event record is not an exact record')
    for event in events:
        _event_snapshot(event)
    return events


def _run_snapshot(run):
    if type(run) is not Run:
        raise Reject('run record is not an exact record')
    _exact_int(run.n, 0, MASK, 'run call count')
    _exact_int(run.fail_k, -1, 20, 'run fail position')
    _shape_snapshot(run.shape)
    _events_snapshot(run.events)
    return run


def _rec_snapshot(rec, key=None):
    if type(rec) is not dict:
        raise Reject('function record is not an exact record')
    for name in ('start', 'end'):
        if name not in rec:
            raise Reject('function record misses %s' % name)
    _exact_int(rec['start'], 0, MASK, 'function start')
    _exact_int(rec['end'], 0, MASK, 'function end')
    if rec['end'] <= rec['start']:
        raise Reject('function record end is not exact')
    if key is not None and rec['start'] != key:
        raise Reject('function record start disagrees with its key')
    if 'lsda' in rec and rec['lsda'] is not None:
        _exact_int(rec['lsda'], 0, MASK, 'function lsda')
    return rec


def _recs_snapshot(recs):
    if type(recs) is not dict:
        raise Reject('function records are not an exact record')
    for key, rec in recs.items():
        _exact_int(key, 0, MASK, 'function start key')
        _rec_snapshot(rec, key)
    return recs


def _rows_snapshot(rows):
    if type(rows) is not list:
        raise Reject('instruction rows are not an exact record')
    for row in rows:
        _ins_snapshot(row)
    return rows


def _bodies_snapshot(bodies):
    if type(bodies) is not dict or not bodies:
        raise Reject('serializer bodies are not an exact record')
    for va, body in bodies.items():
        if type(va) is not int or va not in COPIES:
            raise Reject('serializer copy is not an exact record')
        if type(body) is not tuple or len(body) != 4:
            raise Reject('serializer body is not an exact record')
        _rec_snapshot(body[0], va)
        _rows_snapshot(body[1])
        _roles_snapshot(body[2])
        _var_snapshot(body[3])
    return bodies


def _rng_snapshot(rng):
    if not callable(getattr(rng, 'getrandbits', None)) or not callable(getattr(rng, 'choice', None)):
        raise Reject('random source is not an exact record')
    return rng


def _rng_bits(rng, bits):
    return _exact_int(rng.getrandbits(bits), 0, (1 << bits) - 1, 'random word')


def _args_snapshot(args):
    if type(args) is not tuple or len(args) != 5:
        raise Reject('call arguments are not an exact record')
    for arg in args:
        _exact_int(arg, 0, MASK, 'call argument')
    return args


def _stub_result_snapshot(result):
    if type(result) is int:
        return _exact_int(result, 0, MASK, 'callee result'), None
    if type(result) is tuple and len(result) == 2:
        return (_exact_int(result[0], 0, MASK, 'callee result'),
                _exact_int(result[1], 0, MASK, 'callee result'))
    raise Reject('callee result is not an exact record')


def _json_snapshot(value):
    if type(value) is str or type(value) is bool:
        return value
    if type(value) is int:
        return _exact_int(value, -(1 << 64), 1 << 64, 'summary word')
    if type(value) is list:
        for item in value:
            _json_snapshot(item)
        return value
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise Reject('summary key is not an exact record')
            _json_snapshot(item)
        return value
    raise Reject('summary value is not an exact record')


def _row_snapshot(row, spec, what):
    if type(row) is not tuple or len(row) != len(spec):
        raise Reject('%s row is not an exact record' % what)
    for cell, kind in zip(row, spec):
        if kind == 's':
            if type(cell) is not str:
                raise Reject('%s cell is not an exact record' % what)
            try:
                cell.encode('ascii')
            except UnicodeEncodeError:
                raise Reject('%s cell is not an exact record' % what)
        elif kind == 'x':
            if cell != '-':
                _exact_int(cell, -(1 << 64), 1 << 64, '%s cell' % what)
        else:
            _exact_int(cell, -(1 << 64), 1 << 64, '%s cell' % what)
    return row


def _result_snapshot(result):
    if type(result) is not dict:
        raise Reject('result is not an exact record')
    want = {'functions', 'instructions', 'roles', 'state', 'literals', 'ring', 'sampled', 'controls',
            'paths', 'ring_classes', 'summary', 'measure'}
    if set(result) != want:
        raise Reject('result record keys are not exact')
    specs = {'functions': 'ssiisi', 'instructions': 'ssisss', 'roles': 'ssss', 'state': 'sssssi',
             'literals': 'sisi ss'.replace(' ', ''), 'ring': 'sss', 'sampled': 'isisix iisss'.replace(' ', ''),
             'controls': 'ssii', 'paths': 'sissi', 'ring_classes': 'si'}
    for name, spec in specs.items():
        rows = result[name]
        if type(rows) is not list:
            raise Reject('result %s rows are not an exact record' % name)
        for row in rows:
            _row_snapshot(row, spec, name)
    if type(result['summary']) is not dict or type(result['measure']) is not dict:
        raise Reject('result summary is not an exact record')
    _json_snapshot(result['summary'])
    _json_snapshot(result['measure'])
    return result



# ---------------------------------------------------------------- interpreter extension

def extra_decode(image, va):
    _image_snapshot(image)
    _exact_int(va, 0, MASK, 'instruction address')
    raw = _exact_bytes(image.read(va, 16), 'instruction bytes')
    if len(raw) != 16:
        raise Reject('instruction bytes are not an exact record')
    i = 0
    pre = 0
    if raw[i] in (0xf2, 0x66):
        pre = raw[i]
        i += 1
    rex = 0
    if 0x40 <= raw[i] <= 0x4f:
        rex = raw[i]
        i += 1
    w = bool(rex & 8)
    op = raw[i]
    i += 1
    if op == 0x0f:
        op = 0x0f00 | raw[i]
        i += 1
    if op not in (0x6b, 0x69, 0x0f43, 0x0f95, 0x0f10, 0x0f11, 0x0f42, 0x0f92, 0x0f96, 0x0f97, 0x0f29, 0x0f28, 0xf6):
        return None
    if op in (0x0f10, 0x0f11) and pre != 0xf2:
        return None
    m = raw[i]
    i += 1
    mod, reg, rm = m >> 6, ((m >> 3) & 7) | (((rex >> 2) & 1) << 3), m & 7
    if mod == 3:
        rmo = ('reg', rm | ((rex & 1) << 3))
    else:
        if rm == 5 and mod == 0:
            raise Reject('unsupported addressing in extra form at 0x%x' % va)
        if rm == 4:
            sib = raw[i]
            i += 1
            if (sib >> 3) & 7 != 4 or (sib & 7) == 5:
                raise Reject('unsupported sib in extra form at 0x%x' % va)
            base = (sib & 7) | ((rex & 1) << 3)
        else:
            base = rm | ((rex & 1) << 3)
        disp = 0
        if mod == 1:
            disp = _sx(raw[i], 8, 'instruction displacement')
            i += 1
        elif mod == 2:
            disp = _sx(struct.unpack_from('<I', raw, i)[0], 32, 'instruction displacement')
            i += 4
        rmo = ('mem', base, None, 1, disp, False)
    kw = dict(va=va, w=w, size=8 if w else 4, reg=reg, rm=rmo)
    if op == 0xf6:
        if reg & 7 != 0:
            raise Reject('unsupported f6 form at 0x%x' % va)
        kw.update(op='test', size=1, imm=raw[i], ext='imm')
        i += 1
        kw['length'] = i
        kw['raw'] = bytes(raw[:i])
        return _ins_snapshot(Insn(**kw))
    if op in (0x0f29, 0x0f28):
        kw.update(op='movups_store' if op == 0x0f29 else 'movups_load', size=16)
        kw['length'] = i
        kw['raw'] = bytes(raw[:i])
        return _ins_snapshot(Insn(**kw))
    if op in (0x6b, 0x69):
        if op == 0x6b:
            v = _sx(raw[i], 8, 'instruction immediate')
            i += 1
        else:
            v = _sx(struct.unpack_from('<I', raw, i)[0], 32, 'instruction immediate')
            i += 4
        kw.update(op='imul3', imm=v)
    elif op == 0x0f43:
        kw.update(op='cmovae')
    elif op == 0x0f42:
        kw.update(op='cmovb')
    elif op in (0x0f95, 0x0f92, 0x0f96, 0x0f97):
        kw.update(op={0x0f95: 'setne', 0x0f92: 'setb', 0x0f96: 'setbe', 0x0f97: 'seta'}[op], size=1)
    elif op == 0x0f10:
        kw.update(op='movsd_load', size=8)
    else:
        kw.update(op='movsd_store', size=8)
    kw['length'] = i
    kw['raw'] = bytes(raw[:i])
    return _ins_snapshot(Insn(**kw))


_orig_decode = B.decode  # the merged interpreter decoder


def decode(image, va):
    _image_snapshot(image)
    _exact_int(va, 0, MASK, 'instruction address')
    if va in image.cache:
        return _ins_snapshot(image.cache[va])
    ins = extra_decode(image, va)
    if ins is None:
        ins = _ins_snapshot(_orig_decode(image, va))
    else:
        image.cache[va] = ins
    return ins


class Machine(B.Machine):
    """Same interpreter; run() adds imul, cmovae/b, setcc and movsd."""

    def __init__(self, image, stubs):
        _image_snapshot(image)
        if type(stubs) is not dict:
            raise Reject('callee stubs are not an exact record')
        for key, stub in stubs.items():
            if type(key) is tuple:
                if len(key) != 2 or key[0] != 'slot':
                    raise Reject('callee stub key is not an exact record')
                _exact_int(key[1], 0, MASK, 'callee slot')
            else:
                _exact_int(key, 0, MASK, 'callee target')
            if not callable(stub):
                raise Reject('callee stub is not an exact record')
        super().__init__(image, stubs)

    def _regv(self, reg):
        _exact_int(reg, 0, 15, 'register')
        if type(self.regs) is not dict or reg not in self.regs:
            raise Reject('register file is not an exact record')
        return _exact_int(self.regs[reg], 0, MASK, 'register word')

    def _setreg(self, reg, value):
        _exact_int(reg, 0, 15, 'register')
        _exact_int(value, 0, MASK, 'register word')
        if type(self.regs) is not dict:
            raise Reject('register file is not an exact record')
        self.regs[reg] = value

    def _xmmv(self, reg):
        _exact_int(reg, 0, 15, 'vector register')
        if type(self.xmm) is not dict or reg not in self.xmm:
            raise Reject('vector register file is not an exact record')
        return _exact_int(self.xmm[reg], 0, (1 << 128) - 1, 'vector word')

    def _setxmm(self, reg, value):
        _exact_int(reg, 0, 15, 'vector register')
        _exact_int(value, 0, (1 << 128) - 1, 'vector word')
        if type(self.xmm) is not dict:
            raise Reject('vector register file is not an exact record')
        self.xmm[reg] = value

    def _flags_gate(self):
        for name in ('zf', 'cf', 'sf', 'of'):
            _exact_bool(getattr(self, name, None), 'machine flag')

    def load(self, addr, n):
        _exact_int(addr, 0, MASK, 'load address')
        _width(n, 'load width')
        if type(self.mem) is not dict:
            raise Reject('scratch memory is not an exact record')
        _image_snapshot(self.image)
        out = bytearray()
        for k in range(n):
            a = addr + k
            if a in self.mem:
                out.append(_exact_int(self.mem[a], 0, 255, 'scratch byte'))
            elif a < 0x1000_0000 or a >= 0x8000_0000:
                raw = _exact_bytes(self.image.read(a, 1), 'capture byte')
                if len(raw) != 1:
                    raise Reject('capture byte is not an exact record')
                out.append(raw[0])
            else:
                raise Reject('read of unset scratch byte 0x%x' % a)
        return int.from_bytes(out, 'little')

    def store(self, addr, value, n):
        _exact_int(addr, 0, MASK, 'store address')
        _width(n, 'store width')
        _exact_int(value, 0, (1 << (8 * n)) - 1, 'stored word')
        if not (0x1000_0000 <= addr and addr + n <= 0x8000_0000):
            raise Reject('store outside scratch memory at 0x%x' % addr)
        if type(self.mem) is not dict:
            raise Reject('scratch memory is not an exact record')
        for k, b in enumerate(value.to_bytes(n, 'little')):
            self.mem[addr + k] = b

    def ea(self, rm):
        _rm_snapshot(rm)
        if rm[0] != 'mem':
            raise Reject('operand is not a memory record')
        _, base, index, scale, disp, riprel = rm
        if riprel:
            return _exact_int(disp, 0, MASK, 'rip-relative address')
        a = disp
        if base is not None:
            a += self._regv(base)
        if index is not None:
            a += self._regv(index) * scale
        return u64(a)

    def get(self, rm, size):
        _width(size, 'operand width')
        _rm_snapshot(rm)
        if rm[0] == 'reg':
            return self._regv(rm[1]) & ((1 << (8 * size)) - 1)
        return self.load(self.ea(rm), size)

    def put(self, rm, value, size):
        _width(size, 'operand width')
        _rm_snapshot(rm)
        _exact_int(value, 0, (1 << (8 * size)) - 1, 'stored word')
        if rm[0] == 'reg':
            if size >= 4:
                self._setreg(rm[1], value)
            else:
                keep = MASK ^ ((1 << (8 * size)) - 1)
                self._setreg(rm[1], (self._regv(rm[1]) & keep) | value)
        else:
            self.store(self.ea(rm), value, size)

    def xget(self, rm):
        _rm_snapshot(rm)
        if rm[0] == 'reg':
            return self._xmmv(rm[1])
        return self.load(self.ea(rm), 16)

    def setflags(self, result, size, cf=False, of=False):
        _width(size, 'flag width')
        _exact_int(result, -(1 << 65), 1 << 65, 'flag result')
        _exact_bool(cf, 'carry flag')
        _exact_bool(of, 'overflow flag')
        m = (1 << (8 * size)) - 1
        self.zf = (result & m) == 0
        self.sf = bool((result >> (8 * size - 1)) & 1)
        self.cf = cf
        self.of = of

    def run(self, entry, limit=2000):
        _exact_int(entry, 0, MASK, 'run entry')
        _exact_int(limit, 1, MASK, 'run limit')
        _image_snapshot(self.image)
        if type(self.stubs) is not dict or type(self.trace) is not list or type(self.calls) is not list:
            raise Reject('machine record is not an exact record')
        for key, stub in self.stubs.items():
            if type(key) is tuple:
                if len(key) != 2 or key[0] != 'slot':
                    raise Reject('callee stub key is not an exact record')
                _exact_int(key[1], 0, MASK, 'callee slot')
            else:
                _exact_int(key, 0, MASK, 'callee target')
            if not callable(stub):
                raise Reject('callee stub is not an exact record')
        self._setreg(4, B.STACK_TOP - 8)
        self.store(self._regv(4), B.RETURN_SENTINEL, 8)
        pc = entry
        for _ in range(limit):
            _exact_int(pc, 0, MASK, 'program counter')
            self._flags_gate()
            ins = _ins_snapshot(decode(self.image, pc))
            self.trace.append(pc)
            nxt = pc + ins.length
            op, size = ins.op, ins.size
            m = (1 << (8 * size)) - 1
            if op in ('add', 'sub', 'cmp', 'xor', 'or', 'and', 'test'):
                if ins.ext == 'imm':
                    imm = _exact_int(ins.imm, -(1 << 63), MASK, 'instruction immediate')
                    _rm_snapshot(ins.rm, 'instruction operand')
                    a, b, dst = self.get(ins.rm, size), imm & m, ins.rm
                elif ins.ext == 'to_reg':
                    reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                    a, b, dst = self._regv(reg) & m, self.get(ins.rm, size), ('reg', reg)
                elif ins.ext == 'to_rm':
                    reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                    _rm_snapshot(ins.rm, 'instruction operand')
                    a, b, dst = self.get(ins.rm, size), self._regv(reg) & m, ins.rm
                else:
                    raise Reject('instruction form is not an exact record')
                top = 1 << (8 * size - 1)
                if op == 'add':
                    r = a + b
                    self.setflags(r, size, r > m, bool(~(a ^ b) & (a ^ r) & top))
                    self.put(dst, r & m, size)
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
            elif op == 'imul3':
                imm = _exact_int(ins.imm, -(1 << 63), MASK, 'instruction immediate')
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                r = (_sx(self.get(ins.rm, size), 8 * size, 'imul operand') * imm) & m
                self.put(('reg', reg), r, size)
            elif op in ('cmovae', 'cmovb'):
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                take = (not self.cf) if op == 'cmovae' else self.cf
                if take:
                    self.put(('reg', reg), self.get(ins.rm, size), size)
                elif size == 4:
                    self.put(('reg', reg), self._regv(reg) & m, 4)
            elif op in ('setne', 'setb', 'setbe', 'seta'):
                v = {'setne': not self.zf, 'setb': self.cf, 'setbe': self.cf or self.zf,
                     'seta': not (self.cf or self.zf)}[op]
                self.put(ins.rm, 1 if v else 0, 1)
            elif op == 'movsd_load':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self._setxmm(reg, self.get(ins.rm, 8))
            elif op == 'movsd_store':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self.put(ins.rm, self._xmmv(reg) & MASK, 8)
            elif op == 'mov':
                if ins.ext == 'imm':
                    imm = _exact_int(ins.imm, -(1 << 63), MASK, 'instruction immediate')
                    self.put(ins.rm, imm & m, size)
                elif ins.ext == 'to_reg':
                    reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                    self.put(('reg', reg), self.get(ins.rm, size), size)
                elif ins.ext == 'to_rm':
                    reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                    self.put(ins.rm, self._regv(reg) & m, size)
                else:
                    raise Reject('instruction form is not an exact record')
            elif op == 'movimm':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                imm = _exact_int(ins.imm, 0, MASK, 'instruction immediate')
                self.put(('reg', reg), imm & m, size)
            elif op == 'lea':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self.put(('reg', reg), self.ea(ins.rm) & m, size)
            elif op == 'movsxd':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self._setreg(reg, u64(_sx(self.get(ins.rm, 4), 32, 'movsxd operand')))
            elif op == 'movzx8':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self.put(('reg', reg), self.get(ins.rm, 1), max(size, 4))
            elif op == 'movzx16':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self.put(('reg', reg), self.get(ins.rm, 2), max(size, 4))
            elif op == 'movups_load':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self._setxmm(reg, self.xget(ins.rm))
            elif op == 'movups_store':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                _rm_snapshot(ins.rm, 'instruction operand')
                if ins.rm[0] == 'reg':
                    self._setxmm(ins.rm[1], self._xmmv(reg))
                else:
                    self.store(self.ea(ins.rm), self._xmmv(reg), 16)
            elif op in ('inc', 'dec'):
                r = (self.get(ins.rm, size) + (1 if op == 'inc' else -1)) & m
                self.zf = r == 0
                self.sf = bool(r >> (8 * size - 1))
                self.put(ins.rm, r, size)
            elif op in ('je', 'jne', 'jb', 'jae', 'jbe', 'ja', 'jle', 'jg'):
                target = _exact_int(ins.target, 0, MASK, 'instruction target')
                le = self.zf or (self.sf != self.of)
                take = {'je': self.zf, 'jne': not self.zf, 'jb': self.cf, 'jae': not self.cf,
                        'jbe': self.cf or self.zf, 'ja': not (self.cf or self.zf),
                        'jle': le, 'jg': not le}[op]
                if take:
                    nxt = target
            elif op == 'jmp':
                nxt = _exact_int(ins.target, 0, MASK, 'instruction target')
            elif op == 'push':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                self._setreg(4, u64(self._regv(4) - 8))
                self.store(self._regv(4), self._regv(reg), 8)
            elif op == 'pop':
                reg = _exact_int(ins.reg, 0, 15, 'instruction register')
                value = self.load(self._regv(4), 8)
                self._setreg(reg, value)
                self._setreg(4, u64(self._regv(4) + 8))
            elif op in ('call', 'callslot'):
                if op == 'call':
                    key = _exact_int(ins.target, 0, MASK, 'call target')
                else:
                    _rm_snapshot(ins.rm, 'instruction operand')
                    if ins.rm[0] != 'mem' or ins.rm[5] is not True:
                        raise Reject('call slot is not an exact record')
                    key = ('slot', _exact_int(ins.rm[4], 0, MASK, 'call slot'))
                if key not in self.stubs:
                    raise Reject('call to unmodelled target %s at 0x%x' % (key, pc))
                stub = self.stubs[key]
                if not callable(stub):
                    raise Reject('callee stub is not an exact record')
                args = tuple(self._regv(r) for r in (7, 6, 2, 1, 8))
                self.calls.append((pc, key, args))
                rax, rdx = _stub_result_snapshot(stub(self, args))
                self._setreg(0, rax)
                for r in (1, 2, 6, 7, 8, 9, 10, 11):
                    self._setreg(r, B.CLOBBER)
                if rdx is not None:
                    self._setreg(2, rdx)
            elif op == 'ret':
                target = self.load(self._regv(4), 8)
                self._setreg(4, u64(self._regv(4) + 8))
                if target == B.RETURN_SENTINEL:
                    if self._regv(4) != B.STACK_TOP:
                        raise Reject('unbalanced stack at return 0x%x' % pc)
                    return
                raise Reject('return to unexpected address at 0x%x' % pc)
            else:
                raise Reject('no semantics for %s' % op)
            pc = nxt
        raise Reject('step limit reached')


B.decode = decode


# ---------------------------------------------------------------- reconstruction

DEFAULT_KNOBS = dict(
    named=lambda flag: flag == 1, arm=lambda flag: flag != 0, elem=ELEM, niche=ERR_NICHE, cap_ge=True,
    swap_at=-1, bal_src=0x1c8, oaw_mask=0xffffffff, wrap=('key', 'f64'), ok=OK_MARK,
    f64_src=0x1c0, key_swap=False, count=0xf, some_nonzero=True, last_len=False, ring_out=0x48,
    success_clear=False, begin_identity=False, no_cmp=False, tail_swap=False, bal_len=3, pruned_len=0x20,
    wrap_first=False, third_delta=0)
KNOBS = dict(DEFAULT_KNOBS)


def ring_words(w160, w168, w170, w178):
    """The nine word slice descriptor the body builds at rsp for the ring member."""
    k = _knobs_snapshot()
    _exact_int(w160, 0, MASK, 'ring head word')
    _exact_int(w168, 0, MASK, 'ring pointer word')
    _exact_int(w170, 0, MASK, 'ring capacity word')
    _exact_int(w178, 0, MASK, 'ring length word')
    if w160 == k['niche']:
        some = 1 if (w168 != 0 if k['some_nonzero'] else w168 > 1) else 0
        last = w178 if (w168 != 0 or k['last_len']) else w168
        return [some, 0, w168, w170, some, 0, w168, w170, last]
    if w178 == 0:
        first = second = third = 0
    else:
        cap, head = w170, w160
        ge = cap >= head if k['cap_ge'] else cap > head
        base = head if ge else 0
        if k['no_cmp']:
            base = head
        first = u64(cap - base)
        gap = u64(head - first)
        if w178 > gap:
            second, third = head, u64(w178 - gap + k['third_delta'])
        else:
            second, third = u64(w178 + first), 0
    p, e = w168, k['elem']
    return [2, u64(first * e + p), u64(second * e + p), p, u64(third * e + p), 0,
            u64(second * e + p), p, third]


def model_events(flag, st, var=(False, False)):
    """Ordered (role, arguments) a clean run issues; `st` holds the state words used."""
    k = _knobs_snapshot()
    _flag_snapshot(flag)
    _st_snapshot(st)
    _var_snapshot(var)
    ev = []
    cnt = k['count']
    ev.append(('begin1' if _exact_bool(k['arm'](flag), 'header arm') else 'begin0', FRAME, 'ser', cnt))
    named = _exact_bool(k['named'](flag), 'named arm')
    keys = list(KEYS)
    if k['key_swap']:
        keys[2], keys[3] = keys[3], keys[2]

    def key(i):
        if named:
            ev.append(('key', 'ser', keys[i]))

    fields = list(FIELD_ORDER)
    if k['swap_at'] >= 0:
        i = k['swap_at']
        fields[i], fields[i + 1] = fields[i + 1], fields[i]
    key(0)
    for role, disp in fields[:1]:
        ev.append((role, FRAME, 's+0x%x' % disp, 'ser'))
    key(1)
    ev.append(('ring', FRAME + k['ring_out'], 'ser', tuple(ring_words(st[0x160], st[0x168], st[0x170], st[0x178]))))
    key(2)
    ev.append(('f60', FRAME, 'ser', 's+0x60'))
    key(3)
    if var[1]:
        ev.append(('f64', FRAME, 'ser', st[k['f64_src']]))
    else:
        ev.append(('f64', 'ser', st[k['f64_src']]))
    key(4)
    ev.append(('f180', FRAME, 's+0x180', 'ser'))
    for role, disp in fields[5:11]:
        ev.append((role, FRAME, 'ser', 's+0x%x' % disp))
    ev.append(('bal', FRAME, 'ser', NAMED_TAIL[0], k['bal_len'], st[k['bal_src']]))
    if var[0]:
        ev.append(('pruned', FRAME, 'ser', st[0x1d0]))
    else:
        ev.append(('pruned', FRAME, 'ser', NAMED_TAIL[1], k['pruned_len'], st[0x1d0]))
    ev.append(('oaw', FRAME, 'ser', NAMED_TAIL[2], 3, st[0x1e4] & k['oaw_mask']))
    ev.append(('tail', FRAME, 'ser', 's+0x0') if not k['tail_swap'] else ('tail', FRAME, 's+0x0', 'ser'))
    return _events_snapshot(ev)


def model_run(flag, st, fail_k, shape, var=(False, False)):
    """Return (events, out words) for a run whose call number `fail_k` (or none) fails with `shape`."""
    k = _knobs_snapshot()
    _shape_snapshot(shape)
    _exact_int(fail_k, -1, MASK, 'fail position')
    full = model_events(flag, st, var)
    if fail_k >= len(full):
        raise Reject('fail position is not an exact record')
    if fail_k < 0:
        if k['success_clear']:
            return full, _shape_snapshot((k['ok'], 0, 0), 'out words')
        return full, _shape_snapshot((k['ok'], CANARY[1], CANARY[2]), 'out words')
    ev = full[:fail_k + 1]
    role = ev[-1][0]
    if role in ('begin0', 'begin1'):
        tag, a, _ = shape
        if k['begin_identity']:
            return _events_snapshot(ev), _shape_snapshot(tuple(shape), 'out words')
        return _events_snapshot(ev), _shape_snapshot((ERR_NICHE, tag, a), 'out words')
    if (role in k['wrap'] and not (role == 'f64' and var[1])) or (k['wrap_first'] and role == 'eth'):
        return _events_snapshot(ev), _shape_snapshot((ERR_NICHE, shape[0], shape[1]), 'out words')
    return _events_snapshot(ev), _shape_snapshot(tuple(shape), 'out words')


def fail_possible(role, shape, var=(False, False)):
    """A callee result counts as a failure unless it equals the success marker of that role."""
    _role_snapshot(role)
    _shape_snapshot(shape)
    _var_snapshot(var)
    if role in ('begin0', 'begin1'):
        return shape[0] != BEGIN_OK_TAG
    if role == 'key' or (role == 'f64' and not var[1]):
        return shape[0] != KEY_OK
    return shape[0] != OK_MARK


# ---------------------------------------------------------------- harness

class Run:
    __slots__ = ('n', 'fail_k', 'shape', 'events')

    def __init__(self, fail_k, shape):
        _exact_int(fail_k, -1, 20, 'run fail position')
        _shape_snapshot(shape)
        self.n = 0
        self.fail_k = fail_k
        self.shape = shape
        self.events = []


def norm(v):
    _exact_int(v, 0, MASK, 'address word')
    if v == SER_ADDR:
        return 'ser'
    if STATE_ADDR <= v < STATE_ADDR + STATE_SIZE:
        return 's+0x%x' % (v - STATE_ADDR)
    return v


def text_at(m, ptr, n):
    if not isinstance(m, Machine):
        raise Reject('machine is not an exact record')
    _exact_int(ptr, 0, MASK, 'text pointer')
    _exact_int(n, 0, MASK, 'text length')
    return bytes(m.load(ptr + k, 1) for k in range(n))


def make_stubs(roles_by_target, run):
    _roles_snapshot(roles_by_target)
    _run_snapshot(run)

    def _stub_gate(m, args):
        if not isinstance(m, Machine):
            raise Reject('machine is not an exact record')
        _args_snapshot(args)
        _run_snapshot(run)

    def begin(role):
        def stub(m, args):
            _stub_gate(m, args)
            run.n += 1
            k = run.n - 1
            run.events.append((role, args[0], norm(args[1]), args[2]))
            if k == run.fail_k:
                for i, v in enumerate(run.shape):
                    m.store(args[0] + 8 * i, v, 8)
            else:
                m.store(args[0], BEGIN_OK_TAG, 8)
            return args[0]
        return stub

    def key(m, args):
        _stub_gate(m, args)
        run.n += 1
        k = run.n - 1
        run.events.append(('key', norm(args[0]), text_at(m, args[1], args[2])))
        if k == run.fail_k:
            return (run.shape[0], run.shape[1])
        return (KEY_OK, B.CLOBBER)

    def f64(m, args):
        _stub_gate(m, args)
        run.n += 1
        k = run.n - 1
        run.events.append(('f64', norm(args[0]), m._xmmv(0) & MASK))
        if k == run.fail_k:
            return (run.shape[0], run.shape[1])
        return (KEY_OK, B.CLOBBER)

    def f64buf(role):
        def stub(m, args):
            _stub_gate(m, args)
            run.n += 1
            k = run.n - 1
            run.events.append((role, args[0], norm(args[1]), m._xmmv(0) & MASK))
            if k == run.fail_k:
                for i, v in enumerate(run.shape):
                    m.store(args[0] + 8 * i, v, 8)
            else:
                m.store(args[0], OK_MARK, 8)
            return args[0]
        return stub

    def field(role, kind):
        def stub(m, args):
            _stub_gate(m, args)
            run.n += 1
            k = run.n - 1
            if kind == 'ring':
                words = tuple(m.load(args[2] + 8 * i, 8) for i in range(9))
                ev = (role, args[0], norm(args[1]), words)
            elif kind == 'valued':
                ev = (role, args[0], norm(args[1]), args[2])
            elif kind == 'named':
                ev = (role, args[0], norm(args[1]), text_at(m, args[2], args[3]), args[3], args[4])
            else:
                ev = (role, args[0], norm(args[1]), norm(args[2]))
            run.events.append(ev)
            if k == run.fail_k:
                for i, v in enumerate(run.shape):
                    m.store(args[0] + 8 * i, v, 8)
            else:
                m.store(args[0], OK_MARK, 8)
            return args[0]
        return stub

    stubs = {}
    for target, (role, kind) in roles_by_target.items():
        if kind == 'begin':
            stubs[target] = begin(role)
        elif kind == 'key':
            stubs[target] = key
        elif kind == 'f64':
            stubs[target] = f64
        elif kind == 'f64buf':
            stubs[target] = f64buf(role)
        else:
            stubs[target] = field(role, kind)
    return stubs


def sequence_of(image, rows):
    """Call targets of the linear decode in text order."""
    _image_snapshot(image)
    _rows_snapshot(rows)
    out = []
    for r in rows:
        if r.op == 'call':
            out.append(_exact_int(r.target, 0, MASK, 'call target'))
    return out


def assign_roles(seq, var=(False, False)):
    """Roles by text position of the 22 direct calls (two header arms, five key writes, f64, 15 members)."""
    _var_snapshot(var)
    if type(seq) is not list:
        raise Reject('call sequence is not an exact record')
    for target in seq:
        _exact_int(target, 0, MASK, 'call target')
    if len(seq) != 22:
        raise Reject('expected 22 direct calls, found %d' % len(seq))
    names = ['begin1', 'begin0', 'key', 'eth', 'key', 'ring', 'key', 'f60', 'key', 'f64', 'key', 'f180',
             'f1d8', 'f80', 'fb8', 'f1a0', 'ff0', 'f128', 'bal', 'pruned', 'oaw', 'tail']
    roles = {}
    for target, role in zip(seq, names):
        if role == 'key':
            kind = 'key'
        elif role in ('begin0', 'begin1'):
            kind = 'begin'
        elif role == 'f64':
            kind = 'f64buf' if var[1] else 'f64'
        elif role == 'ring':
            kind = 'ring'
        elif role == 'pruned' and var[0]:
            kind = 'valued'
        elif role in ('bal', 'pruned', 'oaw'):
            kind = 'named'
        else:
            kind = 'plain'
        if target in roles and roles[target] != (role, kind):
            if not (kind == 'key' and roles[target][1] == 'key'):
                raise Reject('callee 0x%x serves two roles' % target)
        roles[target] = (role, kind)
    return roles


def execute(image, entry, roles, flag, st, serbytes, fail_k, shape, limit=2000):
    _image_snapshot(image)
    if type(entry) is not int or entry not in COPIES:
        raise Reject('serializer copy is not an exact record')
    _roles_snapshot(roles)
    _flag_snapshot(flag)
    _st_snapshot(st, need_raw=True)
    _exact_bytes(serbytes, 'serializer bytes')
    if len(serbytes) != SER_SIZE:
        raise Reject('serializer bytes are not an exact record')
    _exact_int(fail_k, -1, 20 if flag == 1 else 15, 'fail position')
    _shape_snapshot(shape)
    _exact_int(limit, 1, MASK, 'run limit')
    run = Run(fail_k, shape)
    m = Machine(image, make_stubs(roles, run))
    for i in range(0, STATE_SIZE, 8):
        m.store(STATE_ADDR + i, st['raw'][i // 8], 8)
    for i in range(SER_SIZE):
        m.store(SER_ADDR + i, serbytes[i], 1)
    m.store(SER_ADDR + 0xb, flag, 1)
    for i, v in enumerate(CANARY):
        m.store(OUT_ADDR + 8 * i, v, 8)
    m._setreg(7, OUT_ADDR)
    m._setreg(6, STATE_ADDR)
    m._setreg(2, SER_ADDR)
    m.run(entry, limit)
    out = tuple(m.load(OUT_ADDR + 8 * i, 8) for i in range(3))
    if type(m.trace) is not list:
        raise Reject('machine trace is not an exact record')
    return _events_snapshot(run.events), _shape_snapshot(out, 'out words'), len(m.trace)


def make_state(rng, kind):
    _rng_snapshot(rng)
    if type(kind) is not str:
        raise Reject('state kind is not an exact record')
    raw = [_rng_bits(rng, 64) for _ in range(STATE_SIZE // 8)]
    st = {'raw': raw}
    for disp in (0x160, 0x168, 0x170, 0x178, 0x1c0, 0x1c8, 0x1d0, 0x1e4):
        st[disp] = raw[disp // 8] if disp != 0x1e4 else (raw[0x1e0 // 8] >> 32) & 0xffffffff
    return _st_snapshot(st, need_raw=True)


def set_ring(st, w160, w168, w170, w178):
    _st_snapshot(st, need_raw=True)
    for disp, v in ((0x160, w160), (0x168, w168), (0x170, w170), (0x178, w178)):
        _exact_int(v, 0, MASK, 'ring word')
        st[disp] = v
        st['raw'][disp // 8] = v


RING_FIXED = (
    ('niche_null', ERR_NICHE, 0, 5, 9), ('niche_ptr', ERR_NICHE, 0x4000_0000, 5, 9),
    ('niche_ptr_len0', ERR_NICHE, 0x4000_0000, 0, 0), ('niche_ptr_one', ERR_NICHE, 1, 5, 9), ('empty', 3, 0x4000_0000, 8, 0),
    ('head0_full', 0, 0x4000_0000, 8, 8), ('head_mid_wrap', 6, 0x4000_0000, 8, 5),
    ('head_mid_nowrap', 2, 0x4000_0000, 8, 5), ('head_eq_cap', 8, 0x4000_0000, 8, 3),
    ('head_gt_cap', 12, 0x4000_0000, 8, 3), ('len_eq_gap', 5, 0x4000_0000, 8, 3),
    ('len_below_gap', 5, 0x4000_0000, 8, 2), ('len_above_gap', 5, 0x4000_0000, 8, 4),
    ('cap0_len1', 0, 0x4000_0000, 0, 1), ('huge_head', MASK, 0x4000_0000, 8, 2),
    ('huge_cap', 1, 0x4000_0000, MASK, 2), ('huge_len', 1, 0x4000_0000, 8, MASK),
    ('ptr_wrap', 2, MASK - 0x100, 8, 4), ('niche_near', ERR_NICHE + 1, 0x4000_0000, 8, 4),
    ('niche_below', ERR_NICHE - 1, 0x4000_0000, 8, 4),
)


def ring_cases(rng, count):
    _rng_snapshot(rng)
    _exact_int(count, len(RING_FIXED), MASK, 'ring case count')
    out = [(name, a, p, h, l) for name, a, p, h, l in RING_FIXED]
    while len(out) < count:
        cap = _exact_int(rng.choice((0, 1, 2, 7, 8, 16, 64, _rng_bits(rng, 6))), 0, MASK, 'ring capacity')
        head = _exact_int(rng.choice((0, 1, cap, cap + 1, _rng_bits(rng, 7), max(cap - 1, 0))), 0, MASK, 'ring head')
        ln = _exact_int(rng.choice((0, 1, cap, max(cap - head, 0), max(cap - head, 0) + 1, _rng_bits(rng, 7))), 0, MASK, 'ring length')
        ptr = _exact_int(rng.choice((0, _rng_bits(rng, 32) << 4, _rng_bits(rng, 64))), 0, MASK, 'ring pointer')
        out.append(('rand%d' % len(out), head, ptr, cap, ln))
    return out


FAIL_SHAPES = (
    (0, 0x1111, 0x2222), (1, 0x3333, 0x4444), (3, 0x5555, 0x6666), (MASK, 0x7777, 0x8888),
    (OK_MARK, 0x9999, 0xaaaa), (ERR_NICHE, 0xbbbb, 0xcccc), (OK_MARK + 1, 0xdddd, 0xeeee),
    (2, 0x1234, 0x5678),
)


# ---------------------------------------------------------------- bodies, cases, controls

SAMPLE_EVERY = 4
SUBSET_EVERY = 13
PATCH_CASES = 160
RING_COUNT = 40
FLAGS = (0, 1, 2, 0xff)


def _patches_snapshot(patches):
    if type(patches) is not dict:
        raise Reject('image patches are not an exact record')
    for va, value in patches.items():
        _exact_int(va, 0, MASK, 'patch address')
        _exact_int(value, 0, 255, 'patch byte')
    return patches


class PatchedImage(B.Image):
    def __init__(self, data, patches):
        _exact_bytes(data, 'capture data')
        _patches_snapshot(patches)
        super().__init__(data)
        self.patches = dict(patches)

    def read(self, va, n):
        _exact_int(va, 0, MASK, 'image address')
        _exact_int(n, 0, MASK, 'image read length')
        _patches_snapshot(self.patches)
        raw = bytearray(_exact_bytes(super().read(va, n), 'image bytes'))
        if len(raw) != n:
            raise Reject('image bytes are not an exact record')
        for k in range(n):
            if va + k in self.patches:
                raw[k] = self.patches[va + k]
        return bytes(raw)


INLINE_GUESS = {0x291e600: (False, False), 0x44d2370: (True, True), 0x5afb950: (True, False)}


def inline_map(bodies):
    _bodies_snapshot(bodies)
    return {va: bodies[va][3] for va in bodies}


def check_sha(data):
    _exact_bytes(data, 'capture data')
    if hashlib.sha256(data).hexdigest() != SHA115:
        raise Reject('input is not node #115')


def load_bodies(image, recs_by_start, entries=COPIES):
    _image_snapshot(image)
    _recs_snapshot(recs_by_start)
    if type(entries) is not tuple or not entries:
        raise Reject('serializer copies are not an exact record')
    for entry in entries:
        _exact_int(entry, 0, MASK, 'serializer copy')
    bodies = {}
    for va in entries:
        if va not in recs_by_start:
            raise Reject('0x%x is not an FDE start' % va)
        rec = recs_by_start[va]
        rows = _rows_snapshot(B.linear(image, va, rec['end']))
        calls = [r for r in rows if r.op == 'call']
        if len(calls) != 22:
            raise Reject('expected 22 direct calls, found %d' % len(calls))
        for call in calls:
            _exact_int(call.target, 0, MASK, 'call target')
        between = [r for r in rows if calls[18].va < r.va < calls[19].va]
        for r in between:
            if r.op == 'lea':
                _rm_snapshot(r.rm, 'instruction operand')
                if r.rm[0] != 'mem':
                    raise Reject('instruction operand is not a memory record')
        inline = not any(r.op == 'lea' and r.rm[5] for r in between)
        after = next((r for r in rows if r.va > calls[9].va), None)
        if after is None:
            raise Reject('serializer body misses its double member form')
        _rm_snapshot(after.rm, 'instruction operand')
        var = (inline, after.rm[0] == 'mem')
        bodies[va] = (rec, rows, assign_roles(sequence_of(image, rows), var), var)
    return bodies


def role_list(flag, inline=(False, False)):
    _flag_snapshot(flag)
    _var_snapshot(inline)
    dummy = {k: 0 for k in (0x160, 0x168, 0x170, 0x178, 0x1c0, 0x1c8, 0x1d0, 0x1e4)}
    return [e[0] for e in model_events(flag, dummy, inline)]


def possible_shapes(role, var):
    _role_snapshot(role)
    _var_snapshot(var)
    return [i for i, s in enumerate(FAIL_SHAPES) if fail_possible(role, s, var)]


def case_stream(bodies_inline, every=1, offset=0):
    """Deterministic (index, copy, flag, ring row, fail position, shape index, state, ser bytes)."""
    if type(bodies_inline) is not dict or any(type(k) is not int for k in bodies_inline) or set(bodies_inline) != set(COPIES):
        raise Reject('copy variants are not an exact record')
    for copy in COPIES:
        _var_snapshot(bodies_inline[copy])
    _exact_int(every, 1, MASK, 'case stride')
    _exact_int(offset, 0, every - 1, 'case offset')
    rng = random.Random(0x115b21d)
    rings = ring_cases(rng, RING_COUNT)
    idx = 0
    for copy in COPIES:
        for flag in FLAGS:
            roles = role_list(flag, bodies_inline[copy])
            for ri, ring in enumerate(rings):
                st = make_state(rng, ring[0])
                set_ring(st, ring[1], ring[2], ring[3], ring[4])
                ser = bytes(rng.getrandbits(8) for _ in range(SER_SIZE))
                for k in range(-1, len(roles)):
                    if k < 0:
                        picks = [None]
                    else:
                        poss = possible_shapes(roles[k], bodies_inline[copy])
                        picks = [poss[(k + ri) % len(poss)], poss[(k * 3 + ri + 1) % len(poss)]]
                        if picks[0] == picks[1]:
                            picks = picks[:1]
                    for sh in picks:
                        if idx % every == offset:
                            yield idx, copy, flag, ring, k, sh, st, ser
                        idx += 1


def _case_gate(k, sh):
    _exact_int(k, -1, 20, 'fail position')
    if sh is not None:
        _exact_int(sh, 0, len(FAIL_SHAPES) - 1, 'failure shape index')
    if (sh is None) != (k == -1):
        raise Reject('fail position and shape disagree')
    return _shape_snapshot(FAIL_SHAPES[sh] if sh is not None else (0, 0, 0))


def engine_case(image, bodies, copy, flag, st, ser, k, sh):
    _image_snapshot(image)
    _bodies_snapshot(bodies)
    if type(copy) is not int or copy not in COPIES or copy not in bodies:
        raise Reject('serializer copy is not an exact record')
    _flag_snapshot(flag)
    _st_snapshot(st, need_raw=True)
    _exact_bytes(ser, 'serializer bytes')
    if len(ser) != SER_SIZE:
        raise Reject('serializer bytes are not an exact record')
    shape = _case_gate(k, sh)
    return execute(image, copy, bodies[copy][2], flag, st, ser, k, shape)


def model_case(flag, st, k, sh, inline):
    _flag_snapshot(flag)
    _st_snapshot(st)
    _var_snapshot(inline)
    shape = _case_gate(k, sh)
    return model_run(flag, st, k if sh is not None else -1, shape, inline)


class Knobs:
    def __init__(self, **kw):
        for name in kw:
            if name not in DEFAULT_KNOBS:
                raise Reject('reconstruction knob is not an exact record')
        self.kw = kw

    def __enter__(self):
        merged = dict(KNOBS)
        merged.update(self.kw)
        _knobs_snapshot(merged)
        KNOBS.update(self.kw)

    def __exit__(self, *a):
        KNOBS.clear()
        KNOBS.update(DEFAULT_KNOBS)


MUTANTS = (
    ('begin_arms_swapped', dict(arm=lambda f: f == 0)),
    ('named_when_nonzero_bit0', dict(named=lambda f: bool(f & 1))),
    ('named_when_nonzero', dict(named=lambda f: f != 0)),
    ('array_arm_by_bit0', dict(arm=lambda f: bool(f & 1))),
    ('element_size_0x60', dict(elem=0x60)),
    ('niche_off_by_one', dict(niche=ERR_NICHE + 1)),
    ('capacity_compare_strict', dict(cap_ge=False)),
    ('third_slice_off_by_one', dict(third_delta=1)),
    ('swap_f1d8_f80', dict(swap_at=5)),
    ('swap_f1a0_ff0', dict(swap_at=8)),
    ('bal_reads_pruned_word', dict(bal_src=0x1d0)),
    ('oaw_reads_16_bits', dict(oaw_mask=0xffff)),
    ('f64_error_not_wrapped', dict(wrap=('key',))),
    ('eth_error_wrapped', dict(wrap_first=True)),
    ('ok_marker_plus_one', dict(ok=OK_MARK + 1)),
    ('f64_reads_bal_word', dict(f64_src=0x1c8)),
    ('names_dvp_dvpd_swapped', dict(key_swap=True)),
    ('member_count_14', dict(count=0xe)),
    ('niche_some_when_gt1', dict(some_nonzero=False)),
    ('niche_last_always_len', dict(last_len=True)),
    ('ring_out_slot_0x40', dict(ring_out=0x40)),
    ('success_clears_out_words', dict(success_clear=True)),
    ('begin_error_copied', dict(begin_identity=True)),
    ('ring_without_capacity_compare', dict(no_cmp=True)),
    ('tail_arguments_swapped', dict(tail_swap=True)),
    ('bal_name_length_4', dict(bal_len=4)),
    ('pruned_name_length_0x1f', dict(pruned_len=0x1f)),
    ('no_error_wrapped', dict(wrap=())),
)


def find_patch_sites(rows, entry):
    """Byte patches (va -> byte) that each corrupt one decoded operand of the root copy."""
    _rows_snapshot(rows)
    _exact_int(entry, 0, MASK, 'serializer copy')
    out = {}
    for name, disp in (('load_0x1c8', 0x1c8), ('load_0x1d0', 0x1d0), ('load_0x1e4', 0x1e4), ('load_0x1c0', 0x1c0),
                       ('load_0x178', 0x178), ('load_0x160', 0x160), ('lea_0x60', 0x60), ('lea_0x18', 0x18)):
        r = next((x for x in rows if x.rm and x.rm[0] == 'mem' and x.rm[1] == 14 and not x.rm[5] and x.rm[4] == disp), None)
        if r is None:
            raise Reject('serializer body misses patch site %s' % name)
        pos = r.length - (4 if disp > 127 else 1)
        if not 0 <= pos < len(r.raw):
            raise Reject('patch site %s is not an exact record' % name)
        out[name] = (r.va + pos, (r.raw[pos] + 1) & 0xff)
    cmp1 = next((x for x in rows if x.op == 'cmp' and x.ext == 'imm' and x.imm == 1 and x.rm and x.rm[0] == 'mem'), None)
    if cmp1 is None or not 0 <= cmp1.length - 1 < len(cmp1.raw):
        raise Reject('serializer body misses its flag compare')
    out['flag_compare_imm'] = (cmp1.va + cmp1.length - 1, 2)
    imul = next((x for x in rows if x.op == 'imul3'), None)
    if imul is None or not 0 <= imul.length - 1 < len(imul.raw):
        raise Reject('serializer body misses its ring scale')
    out['imul_scale'] = (imul.va + imul.length - 1, 0x60)
    return out


def _subset_snapshot(subset):
    if type(subset) is not list:
        raise Reject('control subset is not an exact record')
    for item in subset:
        if type(item) is not tuple or len(item) != 2:
            raise Reject('control case is not an exact record')
        params, outcome = item
        if type(params) is not tuple or len(params) != 5:
            raise Reject('control case is not an exact record')
        flag, st, k, sh, inline = params
        _flag_snapshot(flag)
        _st_snapshot(st)
        _var_snapshot(inline)
        _case_gate(k, sh)
        if type(outcome) is not tuple or len(outcome) != 2:
            raise Reject('control outcome is not an exact record')
        _events_snapshot(outcome[0])
        _shape_snapshot(outcome[1], 'out words')
    return subset


def run_controls(data, image, bodies, recs_by_start, subset):
    _exact_bytes(data, 'capture data')
    _image_snapshot(image)
    _bodies_snapshot(bodies)
    _recs_snapshot(recs_by_start)
    _subset_snapshot(subset)
    results = []
    # 1. wrong reconstructions against the cached engine results of the subset
    for name, knobs in MUTANTS:
        bad = 0
        with Knobs(**knobs):
            for params, (ev_e, out_e) in subset:
                flag, st, k, sh, inline = params
                if model_case(flag, st, k, sh, inline) != (ev_e, out_e):
                    bad += 1
        results.append((name, 'wrong_reconstruction', len(subset), bad))
    # 2. corrupted bytes in the root copy, base model
    root_rows = bodies[COPIES[0]][1]
    sites = find_patch_sites(root_rows, COPIES[0])
    stream = list(case_stream(inline_map(bodies), every=max(1, 17000 // PATCH_CASES), offset=3))
    for name in sorted(sites):
        va, val = sites[name]
        pimg = PatchedImage(data, {va: val})
        pbod = dict(bodies)
        bad = ran = 0
        for idx, copy, flag, ring, k, sh, st, ser in stream:
            if copy != COPIES[0]:
                continue
            ran += 1
            try:
                ev_e, out_e, _ = engine_case(pimg, pbod, copy, flag, st, ser, k, sh)
            except Reject:
                bad += 1
                continue
            if model_case(flag, st, k, sh, pbod[copy][3]) != (ev_e, out_e):
                bad += 1
        results.append((name, 'byte_corruption', ran, bad))
    # 3. out-of-range inputs
    results.append(('wrong_digest', 'out_of_range', 1, _raises(lambda: check_sha(bytes([data[0] ^ 1]) + data[1:]))))
    results.append(('entry_not_an_fde_start', 'out_of_range',
                    1, _raises(lambda: load_bodies(image, recs_by_start, (COPIES[0] + 1,)))))
    short = dict(recs_by_start)
    short[COPIES[0]] = dict(recs_by_start[COPIES[0]], end=COPIES[0] + 0x200)
    results.append(('fde_end_inside_body', 'out_of_range', 1, _raises(lambda: load_bodies(image, short, (COPIES[0],)))))
    results.append(('callee_without_stub', 'out_of_range', 1, _raises(lambda: _missing_stub(image, bodies))))
    results.append(('step_limit_tiny', 'out_of_range', 1, _raises(lambda: _tiny_limit(image, bodies))))
    results.append(('state_bytes_unset', 'out_of_range', 1, _raises(lambda: _unset_state(image, bodies))))
    return results


def _raises(fn):
    if not callable(fn):
        raise Reject('control is not an exact record')
    try:
        fn()
    except Reject:
        return 1
    except Exception as exc:
        raise Reject('control faulted outside the record gates: %s' % exc)
    return 0


def _case_inputs():
    for idx, copy, flag, ring, k, sh, st, ser in case_stream(INLINE_GUESS, every=997):
        return copy, flag, st, ser, k, sh


def _missing_stub(image, bodies):
    copy, flag, st, ser, k, sh = _case_inputs()
    roles = dict(bodies[COPIES[0]][2])
    roles.pop(next(iter(roles)))
    execute(image, COPIES[0], roles, 1, st, ser, -1, (0, 0, 0))


def _tiny_limit(image, bodies):
    copy, flag, st, ser, k, sh = _case_inputs()
    execute(image, COPIES[0], bodies[COPIES[0]][2], 1, st, ser, -1, (0, 0, 0), limit=40)


def _unset_state(image, bodies):
    copy, flag, st, ser, k, sh = _case_inputs()
    run = Run(-1, (0, 0, 0))
    m = Machine(image, make_stubs(bodies[COPIES[0]][2], run))
    m.regs[7], m.regs[6], m.regs[2] = OUT_ADDR, STATE_ADDR, SER_ADDR
    m.run(COPIES[0])


# ---------------------------------------------------------------- build

def hexs(vals):
    if type(vals) not in (list, tuple):
        raise Reject('word record is not an exact record')
    for v in vals:
        _exact_int(v, 0, MASK, 'word record')
    return ','.join('%x' % v for v in vals)


def build(data):
    check_sha(data)
    image = _image_snapshot(B.Image(data))
    _, recs, _ = fde_extents.fde_extents(data)
    if type(recs) is not list:
        raise Reject('function records are not an exact record')
    by_start = {}
    for r in recs:
        _rec_snapshot(r)
        if r['start'] in by_start:
            raise Reject('function record start is duplicated')
        by_start[r['start']] = r
    bodies = _bodies_snapshot(load_bodies(image, by_start))

    functions, instructions, role_rows, state_rows, literal_rows = [], [], [], [], []
    for va in COPIES:
        rec, rows, roles, _ = bodies[va]
        body = _exact_bytes(image.read(va, rec['end'] - va), 'serializer body bytes')
        if len(body) != rec['end'] - va:
            raise Reject('serializer body bytes are not an exact record')
        functions.append(('0x%x' % va, '0x%x' % rec['end'], rec['end'] - va, len(rows),
                          hashlib.sha256(body).hexdigest(), sum(1 for r in rows if r.op == 'call')))
        for r in rows:
            instructions.append(('0x%x' % va, '0x%x' % r.va, r.length, r.raw.hex(), r.op,
                                 '' if r.target is None else '0x%x' % r.target))
            if r.rm and r.rm[0] == 'mem' and r.rm[1] in (14, 3) and not r.rm[5]:
                state_rows.append(('0x%x' % va, '0x%x' % r.va, 'state' if r.rm[1] == 14 else 'out',
                                   '0x%x' % (r.rm[4] & 0xfff), r.op, r.size))
        for target, (role, kind) in sorted(roles.items()):
            role_rows.append(('0x%x' % va, '0x%x' % target, role, kind))

    # literal key names as they reach the writer, read from the file bytes
    for va in COPIES:
        run = Run(-1, (0, 0, 0))
        m = Machine(image, make_stubs(bodies[va][2], run))
        rng = random.Random(7)
        st = make_state(rng, 'lit')
        set_ring(st, 1, 0x4000_0000, 8, 3)
        ptrs = []
        orig = m.stubs

        for target, fn in list(orig.items()):
            kind = bodies[va][2][target][1]
            if kind in ('key', 'named'):
                def wrap(fn=fn, kind=kind):
                    def stub(mm, args):
                        ptrs.append((args[1] if kind == 'key' else args[2], args[2] if kind == 'key' else args[3]))
                        return fn(mm, args)
                    return stub
                orig[target] = wrap()
        for i in range(0, STATE_SIZE, 8):
            m.store(STATE_ADDR + i, st['raw'][i // 8], 8)
        for i in range(SER_SIZE):
            m.store(SER_ADDR + i, 0x11, 1)
        m.store(SER_ADDR + 0xb, 1, 1)
        for i, v in enumerate(CANARY):
            m.store(OUT_ADDR + 8 * i, v, 8)
        m.regs[7], m.regs[6], m.regs[2] = OUT_ADDR, STATE_ADDR, SER_ADDR
        m.run(va)
        for i, (p, n) in enumerate(ptrs):
            _exact_int(p, 0, MASK, 'literal pointer')
            _exact_int(n, 0, MASK, 'literal length')
            section = _section_snapshot(image.section_of(p))['name']
            raw = _exact_bytes(image.read(p, n), 'literal bytes')
            if len(raw) != n:
                raise Reject('literal bytes are not an exact record')
            try:
                text = raw.decode('ascii')
            except UnicodeDecodeError:
                raise Reject('literal bytes are not an exact record')
            literal_rows.append(('0x%x' % va, i, '0x%x' % p, n, section, text))

    # main comparison
    total = ok = 0
    steps_total = 0
    per_copy = {va: [0, 0] for va in COPIES}
    path_counts = {}
    role_fail = {}
    sampled = []
    subset = []
    ring_classes = {}
    inl = inline_map(bodies)
    for idx, copy, flag, ring, k, sh, st, ser in case_stream(inl):
        ev_e, out_e, steps = engine_case(image, bodies, copy, flag, st, ser, k, sh)
        ev_m, out_m = model_case(flag, st, k, sh, inl[copy])
        match = (ev_e, out_e) == (ev_m, out_m)
        total += 1
        ok += match
        steps_total += steps
        per_copy[copy][0] += 1
        per_copy[copy][1] += match
        stop = ev_e[-1][0] if ev_e else '-'
        pkey = (copy, flag if flag in (0, 1) else 2, stop, 'fail' if sh is not None else 'ok')
        path_counts[pkey] = path_counts.get(pkey, 0) + 1
        if sh is not None:
            role_fail[stop] = role_fail.get(stop, 0) + 1
        cls = ring[0] if not ring[0].startswith('rand') else 'random'
        ring_classes[cls] = ring_classes.get(cls, 0) + 1
        if idx % SAMPLE_EVERY == 0:
            sampled.append((idx, '0x%x' % copy, flag, ring[0], k, '-' if sh is None else sh, steps,
                            len(ev_e), stop, hexs(out_e), 'match' if match else 'MISMATCH'))
        if idx % SUBSET_EVERY == 1:
            subset.append(((flag, st, k, sh, inl[copy]), (ev_e, out_e)))
    controls = run_controls(data, image, bodies, by_start, subset)
    detected = sum(1 for c in controls if c[3] > 0)

    ring_rows = []
    for name, a, p, h, l in RING_FIXED:
        w = ring_words(a, p, h, l)
        ring_rows.append((name, hexs((a, p, h, l)), hexs(w)))

    summary = dict(
        target='node115', sha256=SHA115, component='bridge', task='none',
        copies=['0x%x' % v for v in COPIES], cases=total, matches=ok, steps_total=steps_total,
        per_copy={'0x%x' % va: {'cases': per_copy[va][0], 'matches': per_copy[va][1]} for va in COPIES},
        member_count=0xf, flag_offset=0xb, ok_marker='0x%x' % OK_MARK, error_niche='0x%x' % ERR_NICHE,
        ring_element_size=ELEM, key_names=[k.decode() for k in KEYS],
        tail_names=[k.decode() for k in NAMED_TAIL], failures_by_role=dict(sorted(role_fail.items())),
        negative_controls=len(controls), negative_detected=detected,
        reconstruction_matches_all=(ok == total), all_negative_controls_caught=(detected == len(controls)))
    measure = dict(cases=total, negative_controls=len(controls), negative_detected=detected)
    return _result_snapshot(dict(functions=functions, instructions=instructions, roles=role_rows, state=state_rows,
                literals=literal_rows, ring=ring_rows, sampled=sampled, controls=controls,
                paths=[(('0x%x' % k[0],) + k[1:] + (n,)) for k, n in sorted(path_counts.items())],
                ring_classes=sorted(ring_classes.items()), summary=summary, measure=measure))


def tsv(header, rows):
    if type(header) is not tuple or not header:
        raise Reject('table header is not an exact record')
    for cell in header:
        if type(cell) is not str:
            raise Reject('table header is not an exact record')
        try:
            cell.encode('ascii')
        except UnicodeEncodeError:
            raise Reject('table header is not an exact record')
    if type(rows) is not list:
        raise Reject('table rows are not an exact record')
    for r in rows:
        if type(r) is not tuple or len(r) != len(header):
            raise Reject('table row is not an exact record')
        for c in r:
            if type(c) is str:
                try:
                    c.encode('ascii')
                except UnicodeEncodeError:
                    raise Reject('table cell is not an exact record')
            elif type(c) is int:
                _exact_int(c, -(1 << 64), 1 << 64, 'table cell')
            else:
                raise Reject('table cell is not an exact record')
    return '\t'.join(header) + '\n' + ''.join('\t'.join(str(c) for c in r) + '\n' for r in rows)


def render(result):
    _result_snapshot(result)
    return {
        'functions.tsv': tsv(('entry', 'fde_end', 'bytes', 'instructions', 'sha256', 'direct_calls'), result['functions']),
        'instructions.tsv': tsv(('function', 'va', 'length', 'bytes', 'op', 'target'), result['instructions']),
        'callee-roles.tsv': tsv(('function', 'callee', 'role', 'kind'), result['roles']),
        'state-accesses.tsv': tsv(('function', 'va', 'base', 'displacement', 'op', 'size'), result['state']),
        'key-literals.tsv': tsv(('function', 'ordinal', 'va', 'length', 'section', 'text'), result['literals']),
        'ring-descriptors.tsv': tsv(('case', 'w160,w168,w170,w178', 'descriptor_words'), result['ring']),
        'ring-classes.tsv': tsv(('ring_class', 'cases'), result['ring_classes']),
        'paths.tsv': tsv(('function', 'flag_class', 'last_call', 'outcome', 'cases'), result['paths']),
        'cases-sample.tsv': tsv(('index', 'function', 'flag', 'ring', 'fail_position', 'shape', 'steps', 'calls',
                                 'last_call', 'out_words', 'verdict'), result['sampled']),
        'negative-controls.tsv': tsv(('control', 'kind', 'cases', 'mismatching'), result['controls']),
        'summary.json': json.dumps(result['summary'], indent=2, sort_keys=True) + '\n',
        'measure.json': json.dumps(result['measure'], indent=2, sort_keys=True) + '\n',
    }


def main(argv=None):
    if argv is not None and (type(argv) not in (list, tuple) or any(type(a) is not str for a in argv)):
        print('rejected: arguments are not an exact record', file=sys.stderr)
        return 1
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
    s = result['summary']
    if not s['reconstruction_matches_all'] or not s['all_negative_controls_caught']:
        print('reconstruction or negative controls failed', file=sys.stderr)
        print(json.dumps(s, indent=1, sort_keys=True), file=sys.stderr)
        for c in result['controls']:
            if c[3] == 0:
                print('not caught:', c, file=sys.stderr)
        return 1
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    out.mkdir(parents=True, exist_ok=True)
    for name, text in render(result).items():
        (out / name).write_text(text, encoding='ascii', newline='\n')
    print('cases %d/%d, controls caught %d/%d' % (s['matches'], s['cases'], s['negative_detected'],
                                                s['negative_controls']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
