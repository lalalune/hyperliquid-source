#!/usr/bin/env python3
"""Reconstruct the node #115 HIP-3 DEX `disabled_state` name codec and prove it.

The per-DEX HIP-3 state record serializes a field `disabled_state` whose enum
has the four wire names Na, UserDisabled, ValidatorDisabled and m (tags 0..3
in declaration order; the visitors report "variant index 0 <= i < 4").  The
producer authenticates the #115 capture, locates fourteen bodies by their
unwind (FDE) extents and runs each body's original machine code in a small
interpreter for the fixed x86-64 instruction subset those bodies use:

* eight exact-name visitors in three copy families: `&str` visitors (tagged
  or Result output) and `&[u8]` visitors that dispatch on the input length
  through a 17-entry jump table (lengths 1..17), compare bytes, a word, a
  qword+dword pair or an SSE2 16+1-byte block, and otherwise report an
  unknown variant against the four-name pool (the `&[u8]` form first makes a
  lossy UTF-8 copy and frees it when owned);
* three serde_json unit-variant writers: a 4-entry jump table on the tag byte
  selects (name, length); each writes '"', the escaped name and '"' into the
  output Vec<u8>, growing it through the reserve callee when full;
* three rmp (MessagePack) writers of the enclosing per-DEX state record
  (last_settlement_time, deploy_time, n_reserve_deployments_used,
  disabled_state, m): a header call chosen by the serializer flag byte at
  +0xb, keys written only for flag 1 except the disabled_state key (any
  non-zero flag), the enum name via a 4-entry tag jump table, and every
  callee failure propagated into the 24-byte result.

Every interpreted result is compared with an independent pure-Python
reconstruction.  Visitor literals, all jump tables and the three name pools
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

NAMES = (b'Na', b'UserDisabled', b'ValidatorDisabled', b'm')
# &[&str; 4] pools passed to the unknown-variant callees, one per copy family
VARIANT_POOLS = (0x644cbe8, 0x648a5b8, 0x64a9c70)
CODEC_NAMES = {'disabled_state': NAMES}
CODEC_POOLS = {'disabled_state': VARIANT_POOLS}

# (entry, family, input kind, output form, codec)
VISITORS = (
    (0x2b95310, 1, 'bytes', 'tagged', 'disabled_state'),
    (0x2b954f0, 1, 'str', 'result', 'disabled_state'),
    (0x2b955c0, 1, 'str', 'tagged', 'disabled_state'),
    (0x4446b40, 2, 'bytes', 'tagged', 'disabled_state'),
    (0x4446d20, 2, 'str', 'tagged', 'disabled_state'),
    (0x4446dd0, 2, 'str', 'result', 'disabled_state'),
    (0x546a1a0, 3, 'bytes', 'tagged', 'disabled_state'),
    (0x546a380, 3, 'str', 'tagged', 'disabled_state'),
)
# serde_json unit-variant writers: (entry, family)
WRITERS = (
    (0x2bc4310, 1),
    (0x44a0ca0, 2),
    (0x549f030, 3),
)
FUNCTIONS = ([('hip3_state_rmp_record_writer', va) for va in (0x2bc06a0, 0x449d950, 0x549b410)]
             + [('disabled_state_json_writer', va) for va, _ in WRITERS]
             + [('%s_visitor_%s_%s' % (codec, kind, form), va) for va, _, kind, form, codec in VISITORS])

IN_BASE = 0x1000_0000
OUT_BASE = 0x2000_0000
OWNED_BASE = 0x5000_0000
STACK_TOP = 0x7f00_0000
RETURN_SENTINEL = 0xdead_0000
ERR_SENTINEL = 0xe770_0000_0000_0001
ERR_FILL = bytes(range(0xc0, 0xe0))
DE_BASE = 0x6000_0000
BORROWED = 0x8000000000000000
CLOBBER = 0x5c5c_5c5c_5c5c_5c5c


class Reject(Exception):
    pass

# ------------------------------------------------------------------ exact-record gates

def _exact_int(v, lo, hi, what):
    if type(v) is not int or not lo <= v <= hi:
        raise Reject('%s is not an exact integer in range' % what)
    return v


def _exact_bytes(v, what):
    if type(v) is not bytes:
        raise Reject('%s is not exact bytes' % what)
    return v


def _exact_bool(v, what):
    if type(v) is not bool:
        raise Reject('%s is not an exact boolean' % what)
    return v


def _exact_str(v, what):
    if type(v) is not str:
        raise Reject('%s is not an exact string' % what)
    return v


def _fail_snapshot(fail_at):
    if fail_at is not None:
        _exact_int(fail_at, 0, MASK, 'failure index')
    return fail_at


def _same(a, b):
    if type(a) is not type(b):
        return False
    if type(a) in (tuple, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if type(a) is dict:
        if len(a) != len(b):
            return False
        for k, v in a.items():
            hits = [k2 for k2 in b if type(k2) is type(k) and _same(k, k2)]
            if len(hits) != 1 or not _same(v, b[hits[0]]):
                return False
        return True
    return a == b


def _names_snapshot(names, what='name set'):
    if type(names) is not tuple or not names:
        raise Reject('%s is not an exact tuple of names' % what)
    for n in names:
        _exact_bytes(n, 'variant name')
        if not n:
            raise Reject('variant name is not exact')
    if len(set(names)) != len(names):
        raise Reject('%s has duplicate names' % what)
    return names


def _section_snapshot(sec, data_len):
    if type(sec) is not dict or set(sec) != {'name', 'type', 'flags', 'address', 'offset', 'size'}:
        raise Reject('capture section is not an exact record')
    _exact_str(sec['name'], 'section name')
    for k in ('type', 'flags', 'address', 'offset', 'size'):
        _exact_int(sec[k], 0, MASK, 'section %s' % k)
    if sec['type'] != 8 and sec['offset'] + sec['size'] > data_len:
        raise Reject('capture section lies outside the capture')
    return sec


def _image_snapshot(image):
    if not callable(getattr(image, 'read', None)) or type(getattr(image, 'cache', None)) is not dict:
        raise Reject('capture image is not an exact record')
    if type(image) is Image:
        _exact_bytes(image.data, 'capture data')
        if type(image.secs) is not list or type(image.rela) is not dict:
            raise Reject('capture image is not an exact record')
    return image


def _stub_key_snapshot(key):
    if type(key) is tuple:
        if len(key) != 2 or key[0] != 'slot' or type(key[0]) is not str:
            raise Reject('stub key is not an exact record')
        _exact_int(key[1], 0, MASK, 'stub slot')
        return key
    return _exact_int(key, 0, MASK, 'stub target')


def _stubs_snapshot(stubs):
    if type(stubs) is not dict:
        raise Reject('stub table is not an exact dict')
    for k, fn in stubs.items():
        _stub_key_snapshot(k)
        if not callable(fn):
            raise Reject('stub target is not callable')
    return stubs


def _roles_snapshot(roles, allowed, what):
    if type(roles) is not dict:
        raise Reject('%s roles are not an exact dict' % what)
    for k, v in roles.items():
        _stub_key_snapshot(k)
        if type(v) is not str or v not in allowed:
            raise Reject('%s role is not exact' % what)
    return roles


_OPS = ('add', 'or', 'sbb', 'and', 'sub', 'xor', 'cmp', 'test', 'mov', 'lea', 'shl',
        'movimm', 'movzx8', 'movzx16', 'movups_load', 'movups_store', 'movd',
        'pcmpeqb', 'pand', 'pmovmskb', 'je', 'jne', 'jb', 'jae', 'jbe', 'ja',
        'jle', 'jg', 'jmp', 'call', 'inc', 'dec', 'push', 'pop', 'ret', 'movsxd',
        'neg', 'bt', 'jmpind', 'callslot')


def _rm_snapshot(rm):
    if type(rm) is not tuple or not rm or type(rm[0]) is not str:
        raise Reject('operand is not an exact tuple')
    if rm[0] == 'reg':
        if len(rm) != 2:
            raise Reject('register operand is not an exact pair')
        _exact_int(rm[1], 0, 15, 'register index')
    elif rm[0] == 'mem':
        if len(rm) != 6:
            raise Reject('memory operand is not an exact 6-tuple')
        for reg in (rm[1], rm[2]):
            if reg is not None:
                _exact_int(reg, 0, 15, 'memory operand register')
        if rm[3] not in (1, 2, 4, 8) or type(rm[3]) is not int:
            raise Reject('memory operand scale is not exact')
        _exact_bool(rm[5], 'memory operand rip-relative flag')
        if rm[5]:
            if rm[1] is not None or rm[2] is not None or rm[3] != 1:
                raise Reject('rip-relative operand is not exact')
            _exact_int(rm[4], -(1 << 31), MASK + (1 << 31), 'memory operand target')
        else:
            _exact_int(rm[4], -(1 << 31), (1 << 31) - 1, 'memory operand displacement')
    else:
        raise Reject('operand kind is not exact')
    return rm


def _insn_snapshot(ins):
    if type(ins) is not Insn:
        raise Reject('instruction record is not an exact Insn')
    _exact_int(ins.va, 0, MASK, 'instruction address')
    _exact_int(ins.length, 1, 16, 'instruction length')
    _exact_bytes(ins.raw, 'instruction bytes')
    if len(ins.raw) != ins.length:
        raise Reject('instruction bytes do not match its length')
    if type(ins.op) is not str or ins.op not in _OPS:
        raise Reject('instruction operation is not exact')
    _exact_bool(ins.w, 'instruction width flag')
    if ins.size not in (1, 2, 4, 8, 16) or type(ins.size) is not int:
        raise Reject('instruction operand size is not exact')
    if ins.reg is not None:
        _exact_int(ins.reg, 0, 15, 'instruction register')
    if ins.rm is not None:
        _rm_snapshot(ins.rm)
    if ins.imm is not None:
        _exact_int(ins.imm, -(1 << 31), MASK, 'instruction immediate')
    if ins.target is not None:
        _exact_int(ins.target, -(1 << 32), MASK + (1 << 31), 'instruction target')
    if ins.ext is not None and ins.ext not in ('imm', 'to_reg', 'to_rm'):
        raise Reject('instruction extension is not exact')
    return ins


def _regs_snapshot(m):
    if type(m.regs) is not dict or set(m.regs) != set(range(16)):
        raise Reject('register file is not an exact 16-word record')
    for k, v in m.regs.items():
        _exact_int(k, 0, 15, 'register index')
        _exact_int(v, 0, MASK, 'register word')
    if type(m.xmm) is not dict or set(m.xmm) != set(range(16)):
        raise Reject('vector register file is not an exact 16-word record')
    for k, v in m.xmm.items():
        _exact_int(k, 0, 15, 'vector register index')
        _exact_int(v, 0, (1 << 128) - 1, 'vector register word')
    return m


def _calls_snapshot(calls):
    if type(calls) is not list:
        raise Reject('call log is not an exact list')
    for row in calls:
        if type(row) is not tuple or len(row) != 3:
            raise Reject('call log row is not an exact record')
        _exact_int(row[0], 0, MASK, 'call site')
        _stub_key_snapshot(row[1])
        _args_snapshot(row[2])
    return calls


def _machine_snapshot(m):
    if type(m) is not Machine:
        raise Reject('machine is not an exact Machine record')
    _image_snapshot(m.image)
    _stubs_snapshot(m.stubs)
    _regs_snapshot(m)
    if type(m.mem) is not dict:
        raise Reject('scratch memory is not an exact dict')
    for addr, b in m.mem.items():
        _exact_int(addr, 0x1000_0000, 0x8000_0000 - 1, 'scratch address')
        _exact_int(b, 0, 0xff, 'scratch byte')
    _exact_bool(m.zf, 'machine zero flag')
    _exact_bool(m.cf, 'machine carry flag')
    _exact_bool(m.sf, 'machine sign flag')
    _exact_bool(m.of, 'machine overflow flag')
    _calls_snapshot(m.calls)
    if type(m.trace) is not list:
        raise Reject('instruction trace is not an exact list')
    for pc in m.trace:
        _exact_int(pc, 0, MASK, 'traced address')
    return m


def _args_snapshot(args):
    if type(args) is not tuple or len(args) != 5:
        raise Reject('stub arguments are not an exact 5-tuple')
    for a in args:
        _exact_int(a, 0, MASK, 'stub argument')
    return args


def _writer_events_snapshot(events):
    if type(events) not in (list, tuple):
        raise Reject('writer events are not an exact record')
    for row in events:
        if type(row) is not tuple or len(row) != 2 or type(row[0]) is not str:
            raise Reject('writer event is not an exact record')
        if row[0] == 'reserve':
            _exact_int(row[1], 0, MASK, 'reserve length')
        elif row[0] == 'escape':
            _exact_bytes(row[1], 'escaped name')
        else:
            raise Reject('writer event kind is not exact')
    return events


def _record_log_snapshot(log):
    if type(log) not in (list, tuple):
        raise Reject('record log is not an exact record')
    for row in log:
        if type(row) is not tuple or len(row) != 2 or type(row[0]) is not str:
            raise Reject('record log row is not an exact record')
        if row[0] in ('header_flag_nonzero', 'header_flag_zero'):
            _exact_int(row[1], 0, MASK, 'header field count')
        elif row[0] == 'str':
            _exact_bytes(row[1], 'record text')
        elif row[0] in ('time', 'u64'):
            _exact_int(row[1], 0, MASK, 'record field value')
        elif row[0] == 'u8':
            _exact_int(row[1], 0, 0xff, 'record byte value')
        else:
            raise Reject('record log kind is not exact')
    return log


def _visitor_result_snapshot(r):
    if type(r) is not tuple or len(r) != 4:
        raise Reject('visitor result is not an exact 4-tuple')
    if r[0] == 'ok':
        _exact_int(r[1], 0, MASK, 'visitor result value')
        if r[2] is not None or r[3] is not False:
            raise Reject('visitor ok result is not exact')
    elif r[0] == 'err':
        if r[1] is not None:
            raise Reject('visitor error result is not exact')
        _exact_bytes(r[2], 'visitor error text')
        _exact_bool(r[3], 'visitor freed flag')
    else:
        raise Reject('visitor result status is not exact')
    return r


def _writer_result_snapshot(r):
    if type(r) is not tuple or len(r) != 3:
        raise Reject('writer result is not an exact 3-tuple')
    _exact_bytes(r[0], 'writer output')
    if type(r[1]) is not tuple:
        raise Reject('writer events are not an exact tuple')
    _writer_events_snapshot(r[1])
    _exact_int(r[2], 0, MASK, 'writer final capacity')
    if len(r[0]) > r[2]:
        raise Reject('writer output exceeds its capacity')
    return r


def _record_result_snapshot(r):
    if type(r) is not tuple or len(r) != 2:
        raise Reject('record result is not an exact pair')
    if type(r[0]) is not tuple or len(r[0]) not in (1, 3):
        raise Reject('record result words are not an exact record')
    for w in r[0]:
        _exact_int(w, 0, MASK, 'record result word')
    if type(r[1]) is not tuple:
        raise Reject('record log is not an exact tuple')
    _record_log_snapshot(r[1])
    return r


def _vec_state_snapshot(cap, ptr, length):
    _exact_int(cap, 0, MASK, 'vector capacity')
    _exact_int(ptr, 0x1000_0000, 0x8000_0000, 'vector pointer')
    _exact_int(length, 0, MASK, 'vector length')
    if length > cap or ptr + length > 0x8000_0000:
        raise Reject('vector state is not exact')
    return cap, ptr, length


def _vec_snapshot(vec):
    if type(vec) is not VecModel:
        raise Reject('output vector is not an exact VecModel record')
    if type(vec.m) is not Machine:
        raise Reject('output vector machine is not exact')
    _exact_int(vec.moves, 0, MASK, 'vector move count')
    return vec


def _rows_snapshot(rows, what):
    if type(rows) is not list:
        raise Reject('%s rows are not an exact list' % what)
    for r in rows:
        _insn_snapshot(r)
    return rows


def _exact_json(v):
    if type(v) is str or type(v) is bool:
        return v
    if type(v) is int:
        return v
    if type(v) is list:
        for x in v:
            _exact_json(x)
        return v
    if type(v) is dict:
        for k, x in v.items():
            _exact_str(k, 'summary key')
            _exact_json(x)
        return v
    raise Reject('summary value is not an exact record')


def _result_snapshot(result):
    keys = {'functions', 'instructions', 'literals', 'jump_tables', 'writer_names',
            'variant_refs', 'variant_tables', 'callees', 'writer', 'record',
            'record_keys', 'visitor', 'paths', 'negatives', 'summary'}
    if type(result) is not dict or set(result) != keys:
        raise Reject('build result is not an exact record')
    fns = result['functions']
    if type(fns) is not list or not fns:
        raise Reject('build functions are not an exact record')
    fkeys = {'role', 'entry', 'fde_end', 'fde_bytes', 'decoded_instructions',
             'decoded_bytes', 'lsda', 'sha256', 'callees'}
    for f in fns:
        if type(f) is not dict or set(f) != fkeys:
            raise Reject('function row is not an exact record')
        for k in ('role', 'entry', 'fde_end', 'lsda', 'sha256', 'callees'):
            _exact_str(f[k], 'function %s' % k)
        for k in ('fde_bytes', 'decoded_instructions', 'decoded_bytes'):
            _exact_int(f[k], 0, MASK, 'function %s' % k)
    for k in keys - {'functions', 'summary'}:
        if type(result[k]) is not list:
            raise Reject('build %s rows are not an exact list' % k)
    summary = result['summary']
    skeys = {'target', 'sha256', 'component', 'task', 'functions',
             'decoded_instructions', 'disabled_state_names', 'disabled_state_pools',
             'writers', 'writer_inputs', 'writer_cases', 'writer_matches',
             'writer_reserve_calls', 'record_writers', 'record_inputs',
             'record_cases', 'record_matches', 'record_error_cases', 'record_keys',
             'visitor_inputs', 'accepted_inputs', 'invalid_utf8_inputs',
             'visitor_cases', 'visitor_matches', 'owned_copy_frees', 'callees',
             'distinct_paths', 'negative_controls', 'all_negative_controls_caught',
             'reconstruction_matches_all'}
    if type(summary) is not dict or set(summary) != skeys:
        raise Reject('build summary is not an exact record')
    _exact_json(summary)
    return result


def _tsv_snapshot(header, rows):
    if type(header) not in (tuple, list) or not header:
        raise Reject('table header is not an exact record')
    for h in header:
        _exact_str(h, 'table header cell')
        if not h:
            raise Reject('table header cell is not exact')
    if type(rows) not in (tuple, list):
        raise Reject('table rows are not an exact record')
    for r in rows:
        if type(r) not in (tuple, list) or len(r) != len(header):
            raise Reject('table row is not an exact record')
        for c in r:
            if type(c) is not str and type(c) is not int:
                raise Reject('table cell is not an exact record')
    return header, rows



def u64(x):
    if type(x) is not int:
        raise Reject('machine word is not an exact integer')
    return x & MASK


def sx(value, bits):
    _exact_int(value, 0, MASK, 'sign-extended value')
    if bits not in (8, 16, 32, 64) or type(bits) is not int:
        raise Reject('sign-extension width is not exact')
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class Image:
    def __init__(self, data):
        _exact_bytes(data, 'capture data')
        try:
            all_secs = elf_index.sections(data)
        except (ValueError, struct.error, IndexError, TypeError, KeyError):
            raise Reject('capture sections are not exact records')
        if type(all_secs) is not list:
            raise Reject('capture sections are not exact records')
        for sec in all_secs:
            _section_snapshot(sec, len(data))
        self.data = data
        self.secs = [s for s in all_secs if s['type'] != 8 and s['address']]
        rela = [s for s in all_secs if s['type'] == 4 and s['name'] == '.rela.dyn']
        if len(rela) != 1:
            raise Reject('expected one .rela.dyn')
        self.rela = rela[0]
        self.cache = {}

    def section_of(self, va):
        _exact_int(va, 0, MASK, 'virtual address')
        _exact_bytes(self.data, 'capture data')
        if type(self.secs) is not list:
            raise Reject('capture sections are not exact records')
        hits = []
        for s in self.secs:
            if type(s) is not dict:
                raise Reject('capture section is not an exact record')
            addr = _exact_int(s.get('address'), 0, MASK, 'section address')
            size = _exact_int(s.get('size'), 0, MASK, 'section size')
            if addr <= va < addr + size:
                hits.append(s)
        if len(hits) != 1:
            raise Reject('VA 0x%x is not in exactly one file-backed section' % va)
        return _section_snapshot(hits[0], len(self.data))

    def read(self, va, n):
        _exact_int(va, 0, MASK, 'read address')
        _exact_int(n, 1, MASK, 'read length')
        s = self.section_of(va)
        if va + n > s['address'] + s['size']:
            raise Reject('read crosses section end at 0x%x' % va)
        off = s['offset'] + va - s['address']
        out = self.data[off:off + n]
        _exact_bytes(out, 'capture bytes')
        if len(out) != n:
            raise Reject('read crosses section end at 0x%x' % va)
        return out

    def relative_addends(self, wanted):
        if type(wanted) not in (set, frozenset):
            raise Reject('relocation slots are not an exact set')
        for slot in wanted:
            _exact_int(slot, 0, MASK, 'relocation slot')
        _exact_bytes(self.data, 'capture data')
        _section_snapshot(self.rela, len(self.data))
        out = {}
        base, size = self.rela['offset'], self.rela['size']
        for pos in range(base, base + size - size % 24, 24):
            try:
                r_off, r_info, r_add = struct.unpack_from('<QQq', self.data, pos)
            except struct.error:
                raise Reject('relocation record is truncated')
            if r_off in wanted and (r_info & 0xffffffff) == 8:
                if r_off in out:
                    raise Reject('duplicate relocation at 0x%x' % r_off)
                out[r_off] = (pos, r_add)
        return out


class Insn:
    __slots__ = ('va', 'length', 'raw', 'op', 'w', 'size', 'reg', 'rm', 'imm', 'target', 'ext')

    def __init__(self, **kw):
        if set(kw) - set(self.__slots__):
            raise Reject('instruction record has unknown fields')
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
        _insn_snapshot(self)


JCC8 = {0x74: 'je', 0x75: 'jne', 0x72: 'jb', 0x73: 'jae', 0x76: 'jbe', 0x77: 'ja', 0x7e: 'jle', 0x7f: 'jg',
        0xeb: 'jmp'}
JCC32 = {0x0f84: 'je', 0x0f85: 'jne', 0x0f82: 'jb', 0x0f83: 'jae', 0x0f86: 'jbe', 0x0f87: 'ja', 0x0f8e: 'jle',
         0x0f8f: 'jg'}


def decode(image, va):
    """Decode one instruction of the supported subset; raise Reject otherwise."""
    _image_snapshot(image)
    _exact_int(va, 0, MASK, 'instruction address')
    if va in image.cache:
        ins = _insn_snapshot(image.cache[va])
        if ins.va != va:
            raise Reject('cached instruction does not match its address')
        return ins
    try:
        return _decode(image, va)
    except (IndexError, struct.error):
        raise Reject('truncated instruction window at 0x%x' % va)


def _decode(image, va):
    raw = _exact_bytes(image.read(va, 16), 'instruction window')
    if len(raw) != 16:
        raise Reject('truncated instruction window at 0x%x' % va)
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
    elif not two and op == 0xc0:
        reg, rm, sub = modrm()
        if sub != 4:
            raise Reject('unsupported c0 form at 0x%x' % va)
        kw.update(op='shl', rm=rm, imm=imm(1), size=1, ext='imm')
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
        _image_snapshot(image)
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
        if n not in (1, 2, 4, 8, 16) or type(n) is not int:
            raise Reject('load width is not exact')
        if type(self.mem) is not dict:
            raise Reject('scratch memory is not an exact dict')
        _image_snapshot(self.image)
        out = bytearray()
        for k in range(n):
            a = addr + k
            if a in self.mem:
                out.append(_exact_int(self.mem[a], 0, 0xff, 'scratch byte'))
            elif a < 0x1000_0000 or a >= 0x8000_0000:
                out += _exact_bytes(self.image.read(a, 1), 'capture byte')
            else:
                raise Reject('read of unset scratch byte 0x%x' % a)
        return int.from_bytes(out, 'little')

    def store(self, addr, value, n):
        _exact_int(addr, 0, MASK, 'store address')
        if n not in (1, 2, 4, 8, 16) or type(n) is not int:
            raise Reject('store width is not exact')
        _exact_int(value, 0, (1 << (8 * n)) - 1, 'stored word')
        if type(self.mem) is not dict:
            raise Reject('scratch memory is not an exact dict')
        if not (0x1000_0000 <= addr and addr + n <= 0x8000_0000):
            raise Reject('store outside scratch memory at 0x%x' % addr)
        raw = value.to_bytes(n, 'little')
        for k, b in enumerate(raw):
            self.mem[addr + k] = b

    def ea(self, rm):
        _rm_snapshot(rm)
        _, base, index, scale, disp, riprel = rm
        if riprel:
            return disp
        a = disp
        for reg in (base, index):
            if reg is not None:
                if type(self.regs) is not dict or reg not in self.regs:
                    raise Reject('register file is not an exact record')
                _exact_int(self.regs[reg], 0, MASK, 'register word')
        if base is not None:
            a += self.regs[base]
        if index is not None:
            a += self.regs[index] * scale
        return u64(a)

    def get(self, rm, size):
        _rm_snapshot(rm)
        if size not in (1, 2, 4, 8) or type(size) is not int:
            raise Reject('operand size is not exact')
        if rm[0] == 'reg':
            if type(self.regs) is not dict or rm[1] not in self.regs:
                raise Reject('register file is not an exact record')
            return _exact_int(self.regs[rm[1]], 0, MASK, 'register word') & ((1 << (8 * size)) - 1)
        return self.load(self.ea(rm), size)

    def put(self, rm, value, size):
        _rm_snapshot(rm)
        if size not in (1, 2, 4, 8) or type(size) is not int:
            raise Reject('operand size is not exact')
        _exact_int(value, -(1 << 63), (1 << 65) - 1, 'operand value')
        if rm[0] == 'reg':
            r = rm[1]
            if type(self.regs) is not dict or r not in self.regs:
                raise Reject('register file is not an exact record')
            _exact_int(self.regs[r], 0, MASK, 'register word')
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
            if type(self.xmm) is not dict or rm[1] not in self.xmm:
                raise Reject('vector register file is not an exact record')
            return _exact_int(self.xmm[rm[1]], 0, (1 << 128) - 1, 'vector register word')
        return self.load(self.ea(rm), 16)

    def setflags(self, result, size, cf=False, of=False):
        _exact_int(result, -(1 << 63), (1 << 65) - 1, 'flag result')
        if size not in (1, 2, 4, 8) or type(size) is not int:
            raise Reject('flag width is not exact')
        _exact_bool(cf, 'carry flag')
        _exact_bool(of, 'overflow flag')
        m = (1 << (8 * size)) - 1
        self.zf = (result & m) == 0
        self.sf = bool((result >> (8 * size - 1)) & 1)
        self.cf = cf
        self.of = of

    def run(self, entry, limit=600):
        _machine_snapshot(self)
        _exact_int(entry, 0, MASK, 'entry address')
        _exact_int(limit, 1, MASK, 'step limit')
        self.regs[4] = STACK_TOP - 8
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
            elif op == 'shl':
                a = self.get(ins.rm, size)
                n = ins.imm & 0x1f
                r = (a << n) & m
                self.setflags(r, size, bool(n and (a >> (8 * size - n)) & 1))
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
            elif op == 'neg':
                a = self.get(ins.rm, size)
                r = (-a) & m
                self.setflags(r, size, a != 0, a == (1 << (8 * size - 1)))
                self.put(ins.rm, r, size)
            elif op == 'bt':
                bit = self.regs[ins.reg] & (8 * size - 1)
                self.cf = bool((self.get(ins.rm, size) >> bit) & 1)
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
                if ins.reg is None:
                    raise Reject('push register is not exact')
                _exact_int(self.regs[ins.reg], 0, MASK, 'register word')
                new_sp = self.regs[4] - 8
                if not (0x1000_0000 <= new_sp and new_sp + 8 <= 0x8000_0000):
                    raise Reject('push outside scratch memory')
                self.regs[4] = new_sp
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
                res = self.stubs[key](self, args)
                _machine_snapshot(self)
                if type(res) is tuple:
                    if len(res) != 2:
                        raise Reject('stub pair return is not an exact record')
                    pair = (_exact_int(res[0], 0, MASK, 'stub return word'),
                            _exact_int(res[1], 0, MASK, 'stub return word'))
                else:
                    pair = (_exact_int(res, 0, MASK, 'stub return word'),)
                for r in (1, 2, 6, 7, 8, 9, 10, 11):
                    self.regs[r] = CLOBBER  # caller-saved clobber
                if len(pair) == 2:
                    self.regs[0], self.regs[2] = pair  # (rax, rdx) pair returns
                else:
                    self.regs[0] = pair[0]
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
    _image_snapshot(image)
    _exact_int(entry, 0, MASK, 'body entry')
    _exact_int(end, 0, MASK, 'body end')
    if end < entry:
        raise Reject('body end precedes its entry at 0x%x' % entry)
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

def lossy_stub(machine, args):
    """from_utf8_lossy-shaped callee: writes Cow<str> (cap or borrowed niche, ptr, len) at rdi."""
    _machine_snapshot(machine)
    _args_snapshot(args)
    out, ptr, length = args[0], args[1], args[2]
    if not (0x1000_0000 <= out and out + 24 <= 0x8000_0000):
        raise Reject('lossy output lies outside scratch memory')
    raw = bytes(machine.load(ptr + k, 1) for k in range(length))
    try:
        raw.decode('utf-8')
        cow = (BORROWED, ptr, length)
    except UnicodeDecodeError:
        text = raw.decode('utf-8', 'replace').encode('utf-8')
        if OWNED_BASE + len(text) > 0x8000_0000:
            raise Reject('lossy copy lies outside scratch memory')
        for k, b in enumerate(text):
            machine.store(OWNED_BASE + k, b, 1)
        cow = (len(text), OWNED_BASE, len(text))
    for k, v in enumerate(cow):
        machine.store(out + 8 * k, v, 8)
    return out


def free_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args)
    return 0


def unknown_ptr_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args)
    return ERR_SENTINEL


def unknown_fill_stub(machine, args):
    _machine_snapshot(machine)
    _args_snapshot(args)
    if not (0x1000_0000 <= args[0] and args[0] + len(ERR_FILL) <= 0x8000_0000):
        raise Reject('error fill lies outside scratch memory')
    for k, b in enumerate(ERR_FILL):
        machine.store(args[0] + k, b, 1)
    return args[0]


# ---------------------------------------------------------------- reconstruction

def recon_classify(text, names=NAMES):
    """Exact byte-for-byte match against the name set; declaration order is the tag."""
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    return names.index(text) if text in names else None


def lossy(text):
    _exact_bytes(text, 'variant text')
    try:
        text.decode('utf-8')
        return text, False
    except UnicodeDecodeError:
        return text.decode('utf-8', 'replace').encode('utf-8'), True


def recon_visitor(kind, form, text, classify=recon_classify, names=NAMES):
    """Observable outcome of one visitor: (status, value, error text, freed owned copy)."""
    if type(kind) is not str or kind not in ('bytes', 'str'):
        raise Reject('visitor input kind is not exact')
    if type(form) is not str or form not in ('result', 'tagged'):
        raise Reject('visitor output form is not exact')
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    if not callable(classify):
        raise Reject('visitor classifier is not callable')
    tag = classify(text, names)
    if tag is not None:
        _exact_int(tag, 0, len(names) - 1, 'variant tag')
        return ('ok', tag if form == 'result' else 0x09 | (tag << 8), None, False)
    if kind == 'str':
        return ('err', None, text, False)
    shown, owned = lossy(text)
    return ('err', None, shown, owned)


# Deliberately wrong reconstructions (negative controls).
def wrong_prefix(text, names):
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    for k, n in enumerate(names):
        if text[:len(n)] == n:
            return k
    return None


def wrong_casefold(text, names):
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    low = [n.lower() for n in names]
    return low.index(text.lower()) if text.lower() in low else None


def wrong_swap(text, names):
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    t = recon_classify(text, names)
    return {0: 1, 1: 0}.get(t, t)


def wrong_first4(text, names):
    """Compares only the first dword of each name (drops the trailing word/byte compares)."""
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    for k, n in enumerate(names):
        if len(text) == len(n) and text[:4] == n[:4]:
            return k
    return None


def wrong_length_only(text, names):
    """Selects a name by the length gate alone (drops every byte compare)."""
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    for k, n in enumerate(names):
        if len(text) == len(n):
            return k
    return None


def wrong_first_byte(text, names):
    """Selects a name by its length and first byte alone (drops the remaining compares)."""
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    for k, n in enumerate(names):
        if len(text) == len(n) and text[:1] == n[:1]:
            return k
    return None


def wrong_raw_error(kind, form, text, names):
    if type(kind) is not str or kind not in ('bytes', 'str'):
        raise Reject('visitor input kind is not exact')
    if type(form) is not str or form not in ('result', 'tagged'):
        raise Reject('visitor output form is not exact')
    _exact_bytes(text, 'variant text')
    _names_snapshot(names)
    tag = recon_classify(text, names)
    if tag is not None:
        return recon_visitor(kind, form, text, names=names)
    return ('err', None, text, False)


# ---------------------------------------------------------------- interpretation drivers

VEC = DE_BASE + 0x100
BUF_BASE = 0x3000_0000
BUF_STRIDE = 0x0100_0000


def grow_cap(cap, length, need):
    """Capacity policy of the reserve/escape stand-ins (amortized doubling)."""
    _exact_int(cap, 0, MASK, 'vector capacity')
    _exact_int(length, 0, MASK, 'vector length')
    _exact_int(need, 1, MASK, 'vector growth need')
    if length > cap:
        raise Reject('vector length exceeds capacity')
    out = max(cap * 2, length + need, 8)
    return _exact_int(out, 0, MASK, 'grown vector capacity')


class VecModel:
    """The output Vec<u8> {cap, ptr, len} the writer reaches through `*rsi`."""

    def __init__(self, machine, cap, prefix):
        _machine_snapshot(machine)
        _exact_int(cap, 0, MASK, 'vector capacity')
        _exact_bytes(prefix, 'vector prefix')
        if len(prefix) > cap or BUF_BASE + len(prefix) > 0x8000_0000:
            raise Reject('vector prefix is not an exact record')
        self.m = machine
        self.moves = 0
        machine.store(DE_BASE, VEC, 8)
        machine.store(VEC, cap, 8)
        machine.store(VEC + 8, BUF_BASE, 8)
        machine.store(VEC + 0x10, len(prefix), 8)
        for k, b in enumerate(prefix):
            machine.store(BUF_BASE + k, b, 1)

    def state(self):
        _vec_snapshot(self)
        return _vec_state_snapshot(self.m.load(VEC, 8), self.m.load(VEC + 8, 8),
                                   self.m.load(VEC + 0x10, 8))

    def grow(self, need):
        _exact_int(need, 1, MASK, 'vector growth need')
        cap, ptr, length = self.state()
        new_cap = grow_cap(cap, length, need)
        new_ptr = BUF_BASE + BUF_STRIDE * (self.moves + 1)
        _vec_state_snapshot(new_cap, new_ptr, length)
        self.moves += 1
        for k in range(length):
            self.m.store(new_ptr + k, self.m.load(ptr + k, 1), 1)
        self.m.store(VEC, new_cap, 8)
        self.m.store(VEC + 8, new_ptr, 8)

    def content(self):
        cap, ptr, length = self.state()
        return bytes(self.m.load(ptr + k, 1) for k in range(length))


def writer_stubs(roles, vec, events):
    _roles_snapshot(roles, ('escape_str', 'reserve'), 'writer')
    _vec_snapshot(vec)
    if type(events) is not list:
        raise Reject('writer events are not an exact list')
    _writer_events_snapshot(events)

    def escape(machine, args):
        # format_escaped_str_contents stand-in: the four names need no escape
        _machine_snapshot(machine)
        _args_snapshot(args)
        if args[0] != VEC:
            raise Reject('escape callee writer argument differs')
        text = bytes(machine.load(args[1] + k, 1) for k in range(args[2]))
        if any(c < 0x20 or c in (0x22, 0x5c) or c >= 0x80 for c in text):
            raise Reject('escape callee would need escaping')
        cap, ptr, length = vec.state()
        if cap - length < len(text):
            vec.grow(len(text))
        cap, ptr, length = vec.state()
        for k, b in enumerate(text):
            machine.store(ptr + length + k, b, 1)
        machine.store(VEC + 0x10, length + len(text), 8)
        events.append(('escape', text))
        return 0

    def reserve(machine, args):
        _machine_snapshot(machine)
        _args_snapshot(args)
        cap, ptr, length = vec.state()
        if args != (VEC, length, 1, 1, 1):
            raise Reject('reserve callee arguments differ: %s' % (args,))
        events.append(('reserve', length))
        vec.grow(1)
        return 0
    table = {'escape_str': escape, 'reserve': reserve}
    return {k: table[v] for k, v in roles.items()}


def run_writer(image, entry, roles, tag, cap, prefix):
    _image_snapshot(image)
    _exact_int(entry, 0, MASK, 'writer entry')
    _roles_snapshot(roles, ('escape_str', 'reserve'), 'writer')
    _exact_int(tag, 0, len(NAMES) - 1, 'variant tag')
    _exact_int(cap, 0, MASK, 'writer capacity')
    _exact_bytes(prefix, 'writer prefix')
    if len(prefix) > cap:
        raise Reject('writer prefix exceeds its capacity')
    events = []
    m = Machine(image, {})
    vec = VecModel(m, cap, prefix)
    m.stubs = writer_stubs(roles, vec, events)
    m.store(IN_BASE, tag, 1)
    for k in range(1, 8):
        m.store(IN_BASE + k, 0xa5, 1)
    m.regs[7], m.regs[6] = IN_BASE, DE_BASE
    m.run(entry, limit=200)
    if m.regs[0] != 0:
        raise Reject('writer 0x%x does not return Ok' % entry)
    return _writer_result_snapshot((vec.content(), tuple(events), vec.state()[0])), m


def recon_writer(tag, cap, prefix, names=NAMES, quote=b'"', grow_when_free=0, close=True):
    """Observable effect of one unit-variant writer: (bytes, events, final cap).
    Keyword arguments only exist for the negative controls."""
    _names_snapshot(names)
    _exact_int(tag, 0, len(names) - 1, 'variant tag')
    _exact_int(cap, 0, MASK, 'writer capacity')
    _exact_bytes(prefix, 'writer prefix')
    if len(prefix) > cap:
        raise Reject('writer prefix exceeds its capacity')
    _exact_bytes(quote, 'writer quote')
    if len(quote) != 1:
        raise Reject('writer quote is not an exact byte')
    _exact_int(grow_when_free, 0, MASK, 'writer growth threshold')
    _exact_bool(close, 'writer close flag')
    name = names[tag]
    buf = bytearray(prefix)
    events = []

    def put(byte):
        nonlocal cap
        _exact_bytes(byte, 'writer byte')
        if cap - len(buf) <= grow_when_free:
            events.append(('reserve', len(buf)))
            cap = grow_cap(cap, len(buf), 1)
        buf.extend(byte)
    put(quote)
    if cap - len(buf) < len(name):
        cap = grow_cap(cap, len(buf), len(name))
    buf.extend(name)
    events.append(('escape', name))
    if close:
        put(quote)
    return _writer_result_snapshot((bytes(buf), tuple(events), cap))


def writer_inputs():
    """(tag, cap, prefix) triples: every tag, prefixes of growing length and
    capacities that leave 0, 1, 2, name-length and plenty of free bytes."""
    out = []
    for tag in range(len(NAMES)):
        n = len(NAMES[tag])
        for plen in range(0, 41):
            prefix = bytes((0x30 + (k * 7) % 0x4a) for k in range(plen))
            for slack in sorted(set((0, 1, 2, n, n + 1, n + 2, n + 3, 64))):
                out.append((tag, plen + slack, prefix))
    return out


WRITER_NEGATIVES = {
    'reversed_names': dict(names=tuple(reversed(NAMES))),
    'swap_user_validator': dict(names=(NAMES[0], NAMES[2], NAMES[1], NAMES[3])),
    'single_quote': dict(quote=b"'"),
    'no_closing_quote': dict(close=False),
    'grow_with_one_free_byte': dict(grow_when_free=1),
}


def show_writer(got):
    data, events, cap = _writer_result_snapshot(got)
    try:
        ev = ','.join('%s:%s' % (k, v.decode('ascii') if isinstance(v, bytes) else v) for k, v in events)
        tail = data[-20:].decode('ascii')
    except UnicodeDecodeError:
        raise Reject('writer output is not exact ascii text')
    return '%s|%s|cap=%d' % (tail, ev, cap)


def run_visitor(image, entry, kind, form, codec, stubs, roles, text, pool):
    _image_snapshot(image)
    _exact_int(entry, 0, MASK, 'visitor entry')
    if type(kind) is not str or kind not in ('bytes', 'str'):
        raise Reject('visitor input kind is not exact')
    if type(form) is not str or form not in ('result', 'tagged'):
        raise Reject('visitor output form is not exact')
    if type(codec) is not str or codec not in CODEC_NAMES:
        raise Reject('visitor codec is not exact')
    _stubs_snapshot(stubs)
    _roles_snapshot(roles, ('lossy', 'free', 'unknown_variant_tagged',
                            'unknown_variant_result'), 'visitor')
    _exact_bytes(text, 'visitor text')
    if IN_BASE + max(48, len(text)) > 0x8000_0000:
        raise Reject('visitor text lies outside scratch memory')
    _exact_int(pool, 0, MASK, 'variant pool')
    if pool not in CODEC_POOLS[codec]:
        raise Reject('variant pool is not exact')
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
            return _visitor_result_snapshot(('ok', m.load(OUT_BASE + 1, 1), None, False)), m
        return _visitor_result_snapshot(('ok', m.load(OUT_BASE, 2), None, False)), m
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
    return _visitor_result_snapshot(('err', None, shown, freed)), m


MUTATION_BYTES = (0x00, 0x09, 0x0a, 0x80, 0xc3, 0xe2, 0xff) + tuple(range(0x20, 0x7f, 2))


def visitor_inputs():
    seen = []
    have = set()

    def add(t):
        if t not in have:
            have.add(t)
            seen.append(t)
    add(b'')
    every = NAMES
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
        for v in range(0x30, 0x3a):
            add(n[:3] + bytes([v]) + n[4:])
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


def esc(b):
    _exact_bytes(b, 'escaped input')
    return b.hex() if b else '-'


# ---------------------------------------------------------------- msgpack record writer

# rmp record writers of the HIP-3 per-DEX state record that carries the enum:
# (entry, family).  Field keys are read from the bytes.
RECORDS = (
    (0x2bc06a0, 1),
    (0x449d950, 2),
    (0x549b410, 3),
)
REC_KEYS = (b'last_settlement_time', b'deploy_time', b'n_reserve_deployments_used', b'disabled_state', b'm')
OK_RESULT = 2                      # rmp write result: Ok
OK_NICHE = 0x8000000000000004      # Ok niche of the 24-byte field results
ERR_NICHE = 0x8000000000000000     # niche the record writer stores before an (rax, rdx) error
REC_ROLES = ('header_flag_nonzero', 'header_flag_zero', 'str', 'time_field', 'u64_field', 'u8_field')


def bind_record_roles(image, rows, va):
    """Name each record-writer callee from its call-site shape."""
    _image_snapshot(image)
    _rows_snapshot(rows, 'record writer')
    _exact_int(va, 0, MASK, 'record writer entry')
    roles = {}

    def bind(key, role):
        _exact_int(key, 0, MASK, 'record callee')
        if type(role) is not str or role not in REC_ROLES:
            raise Reject('record role is not exact')
        if roles.get(key, role) != role:
            raise Reject('record callee 0x%x has two roles' % key)
        roles[key] = role
    calls = [k for k, r in enumerate(rows) if r.op == 'call']
    headers = []
    for n, k in enumerate(calls):
        r = rows[k]
        prev = rows[max(0, k - 6, calls[n - 1] + 1 if n else 0):k]
        if any(x.op == 'movimm' and x.reg == 2 and x.imm == len(REC_KEYS) for x in prev):
            headers.append(r.target)
        elif any(x.op == 'lea' and x.reg == 6 and x.rm is not None and x.rm[0] == 'mem' and x.rm[5] for x in prev):
            bind(r.target, 'str')
        elif any(x.op == 'movzx8' and x.reg == 2 for x in prev):
            bind(r.target, 'u8_field')
        elif any(x.op == 'mov' and x.ext == 'to_rm' and x.rm == ('reg', 2) and x.reg == 12 for x in prev):
            bind(r.target, 'u64_field')
        else:
            bind(r.target, 'time_field')
    if len(headers) != 2:
        raise Reject('record writer 0x%x has %d header calls' % (va, len(headers)))
    bind(headers[0], 'header_flag_nonzero')
    bind(headers[1], 'header_flag_zero')
    if sorted(roles.values()) != sorted(REC_ROLES):
        raise Reject('record writer 0x%x roles %s' % (va, sorted(roles.values())))
    return roles


def record_err(k):
    _exact_int(k, 0, 0xffffffff, 'error index')
    return (0x1000 * (k + 1) + 0x11, 0xe0 + k, 0xf0 + k)


def record_stubs(roles, fail_at, log):
    _roles_snapshot(roles, REC_ROLES, 'record')
    _fail_snapshot(fail_at)
    if type(log) is not list:
        raise Reject('record log is not an exact list')
    _record_log_snapshot(log)

    def nth():
        return len(log) - 1

    def header(role):
        return lambda machine, args: header_call(role, machine, args)

    def header_call(role, machine, args):
        _machine_snapshot(machine)
        _args_snapshot(args)
        if args[1] != DE_BASE:
            raise Reject('header serializer argument differs')
        log.append((role, args[2]))
        e = record_err(nth())
        if nth() == fail_at:
            machine.store(args[0], e[0], 8)
            machine.store(args[0] + 8, e[1], 8)
        else:
            machine.store(args[0], OK_RESULT, 8)
        return args[0]

    def text(machine, args):
        _machine_snapshot(machine)
        _args_snapshot(args)
        if args[0] != DE_BASE:
            raise Reject('str serializer argument differs')
        log.append(('str', bytes(machine.load(args[1] + k, 1) for k in range(args[2]))))
        e = record_err(nth())
        return (e[0], e[1]) if nth() == fail_at else (OK_RESULT, CLOBBER)

    def field(kind):
        def stub(machine, args):
            _machine_snapshot(machine)
            _args_snapshot(args)
            if args[1] != DE_BASE:
                raise Reject('%s serializer argument differs' % kind)
            if kind == 'time':
                # family 1 passes (vtable, 4, &field); family 2/3 pass &&field
                if STACK_TOP - 0x1000 <= args[2] < STACK_TOP:
                    ptr = machine.load(machine.load(args[2], 8), 8)
                else:
                    if args[3] != 4:
                        raise Reject('time serializer length argument differs')
                    ptr = args[4]
                _exact_int(ptr, IN_BASE, MASK, 'time field pointer')
                log.append(('time', ptr - IN_BASE))
            elif kind == 'u64':
                log.append(('u64', args[2]))
            else:
                log.append(('u8', _exact_int(args[2], 0, 0xff, 'u8 field value')))
            e = record_err(nth())
            if nth() == fail_at:
                for j, w in enumerate(e):
                    machine.store(args[0] + 8 * j, w, 8)
            elif kind == 'u64':
                machine.store(args[0], OK_RESULT, 8)
            else:
                machine.store(args[0], OK_NICHE, 8)
            return args[0]
        return stub
    table = {'header_flag_nonzero': header('header_flag_nonzero'), 'header_flag_zero': header('header_flag_zero'), 'str': text,
             'time_field': field('time'), 'u64_field': field('u64'), 'u8_field': field('u8')}
    return {k: table[v] for k, v in roles.items()}


def run_record(image, entry, roles, flag, tag, n_reserve, m_byte, fail_at):
    _image_snapshot(image)
    _exact_int(entry, 0, MASK, 'record writer entry')
    _roles_snapshot(roles, REC_ROLES, 'record')
    _exact_int(flag, 0, 0xff, 'serializer flag')
    _exact_int(tag, 0, len(NAMES) - 1, 'variant tag')
    _exact_int(n_reserve, 0, MASK, 'reserve count')
    _exact_int(m_byte, 0, 0xff, 'm byte')
    _fail_snapshot(fail_at)
    log = []
    m = Machine(image, record_stubs(roles, fail_at, log))
    for k in range(24):
        m.store(OUT_BASE + k, 0xa5, 1)
    m.store(IN_BASE, n_reserve, 8)
    for k in range(8, 0x20):
        m.store(IN_BASE + k, 0x40 + k, 1)
    m.store(IN_BASE + 0x20, tag, 1)
    m.store(IN_BASE + 0x21, m_byte, 1)
    for k in range(16):
        m.store(DE_BASE + k, 0x00, 1)
    m.store(DE_BASE + 0xb, flag, 1)
    m.regs[7], m.regs[6], m.regs[2] = OUT_BASE, IN_BASE, DE_BASE
    m.run(entry, limit=400)
    if m.regs[0] != OUT_BASE:
        raise Reject('record writer 0x%x does not return its output pointer' % entry)
    out = tuple(m.load(OUT_BASE + 8 * j, 8) for j in range(3))
    if out[0] == OK_NICHE:
        out = (OK_NICHE,)
    return _record_result_snapshot((out, tuple(log))), m


def recon_record(flag, tag, n_reserve, m_byte, fail_at, keys=REC_KEYS, names=NAMES, enum_key_rule='nonzero',
                 header_rule='nonzero', field_order=('time8', 'time20', 'u64', 'enum', 'u8')):
    """Observable effect of the record writer: (result words, callee log).
    Keyword arguments only exist for the negative controls."""
    _exact_int(flag, 0, 0xff, 'serializer flag')
    _names_snapshot(names)
    _exact_int(tag, 0, len(names) - 1, 'variant tag')
    _exact_int(n_reserve, 0, MASK, 'reserve count')
    _exact_int(m_byte, 0, 0xff, 'm byte')
    _fail_snapshot(fail_at)
    if type(keys) is not tuple or len(keys) != len(REC_KEYS):
        raise Reject('record keys are not an exact record')
    for key in keys:
        _exact_bytes(key, 'record key')
        if not key:
            raise Reject('record key is not exact')
    if type(enum_key_rule) is not str or enum_key_rule not in ('nonzero', 'one'):
        raise Reject('enum key rule is not exact')
    if type(header_rule) is not str or header_rule not in ('nonzero', 'one'):
        raise Reject('header rule is not exact')
    fields = ('time8', 'time20', 'u64', 'enum', 'u8')
    if type(field_order) is not tuple or sorted(field_order) != sorted(fields):
        raise Reject('record field order is not exact')
    name = names[tag]
    log = []

    def call(entry, kind):
        log.append(entry)
        k = len(log) - 1
        if k != fail_at:
            return None
        e = record_err(k)
        if kind in ('header', 'u64', 'str'):
            return (ERR_NICHE, e[0], e[1])
        return e
    hdr = flag != 0 if header_rule == 'nonzero' else flag == 1
    err = call(('header_flag_nonzero' if hdr else 'header_flag_zero', len(keys)), 'header')
    if err:
        return _record_result_snapshot((err, tuple(log)))
    for key, field in zip(keys, field_order):
        write_key = (flag != 0) if (field == 'enum' and enum_key_rule == 'nonzero') else (flag == 1)
        if write_key:
            err = call(('str', key), 'str')
            if err:
                return _record_result_snapshot((err, tuple(log)))
        if field == 'time8':
            err = call(('time', 8), 'time')
        elif field == 'time20':
            err = call(('time', 0x14), 'time')
        elif field == 'u64':
            err = call(('u64', n_reserve), 'u64')
        elif field == 'enum':
            err = call(('str', name), 'str')
        else:
            err = call(('u8', m_byte), 'u8')
        if err:
            return _record_result_snapshot((err, tuple(log)))
    return _record_result_snapshot(((OK_NICHE,), tuple(log)))


RECORD_NEGATIVES = {
    'enum_key_only_when_flag_one': dict(enum_key_rule='one'),
    'header_nonzero_only_when_flag_one': dict(header_rule='one'),
    'reversed_variant_names': dict(names=tuple(reversed(NAMES))),
    'u64_before_times': dict(field_order=('u64', 'time8', 'time20', 'enum', 'u8')),
    'deploy_key_typo': dict(keys=(REC_KEYS[0], b'deploy_times') + REC_KEYS[2:]),
}


def record_inputs():
    out = []
    for flag in (0, 1, 2, 0xff):
        n_calls = 6 + (5 if flag == 1 else (1 if flag else 0))
        for tag in range(len(NAMES)):
            for n_reserve, m_byte in ((0, 0), (MASK, 1), (7, 0xff)):
                for fail_at in [None] + list(range(n_calls)):
                    out.append((flag, tag, n_reserve, m_byte, fail_at))
    return out


def show_record(got):
    words, log = _record_result_snapshot(got)
    parts = []
    for e in log:
        v = e[1]
        try:
            shown = v.decode('ascii') if isinstance(v, bytes) else ('0x%x' % v)
        except UnicodeDecodeError:
            raise Reject('record text is not exact ascii text')
        parts.append('%s:%s' % (e[0], shown))
    return ' '.join('0x%x' % w for w in words), ','.join(parts)


def build(data):
    _exact_bytes(data, 'capture data')
    if hashlib.sha256(data).hexdigest() != SHA115:
        raise Reject('input is not node #115')
    image = Image(data)
    _, recs, _ = fde_extents.fde_extents(data)
    if type(recs) is not list:
        raise Reject('FDE records are not an exact list')
    for r in recs:
        if type(r) is not dict:
            raise Reject('FDE record is not an exact dict')
        _exact_int(r.get('start'), 0, MASK, 'FDE start')
        _exact_int(r.get('end'), 0, MASK, 'FDE end')
        if r['end'] < r['start']:
            raise Reject('FDE end precedes its start')
        if r.get('lsda') is not None:
            _exact_int(r['lsda'], 0, MASK, 'FDE landing pad')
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

    # Visitor callee roles from the body shapes: a bytes visitor's first slot
    # call is the lossy conversion and its second the free; a visitor's
    # direct call is the unknown-variant callee.  _Unwind_Resume sits on
    # landing pads only.
    stubs, roles = {}, {}

    def bind(key, role, fn):
        if roles.get(key, role) != role:
            raise Reject('callee %s has two roles' % (key,))
        roles[key] = role
        stubs[key] = fn
    unwind = set()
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

    # Writer roles from the call-site shape: the call preceded by `mov r8d, 1`
    # is the Vec reserve (len, 1, 1, 1); the other direct call receives the
    # name pointer/length and is the escaped-string writer.  Each writer's tag
    # jump table (4 entries) maps tag -> (name lea, length immediate).
    writer_roles, jt_rows, writer_name_rows = {}, [], []
    for va, fam in WRITERS:
        rows = bodies[va]
        idx = {r.va: k for k, r in enumerate(rows)}
        rr = {}
        for k, r in enumerate(rows):
            if r.op != 'call':
                continue
            prev = rows[max(0, k - 5):k]
            role = 'reserve' if any(x.op == 'movimm' and x.reg == 8 and x.imm == 1 for x in prev) else 'escape_str'
            if rr.get(r.target, role) != role:
                raise Reject('writer callee 0x%x has two roles' % r.target)
            rr[r.target] = role
        if sorted(rr.values()) != ['escape_str', 'reserve']:
            raise Reject('writer 0x%x callee roles %s' % (va, sorted(rr.values())))
        writer_roles[va] = rr
        tabs = [r for r in rows if r.op == 'lea' and r.rm[5] and image.section_of(r.rm[4])['name'] == '.rodata']
        tabs = [r for r in tabs if rows[idx[r.va] + 1].op == 'movsxd']
        if len(tabs) != 1:
            raise Reject('writer 0x%x has no unique jump table' % va)
        table = tabs[0].rm[4]
        for tag in range(len(NAMES)):
            target = u64(table + sx(struct.unpack('<I', image.read(table + 4 * tag, 4))[0], 32))
            if target not in idx:
                raise Reject('writer 0x%x jump target 0x%x is not an instruction' % (va, target))
            k = idx[target]
            seq = rows[k:k + 12]
            lea = [x for x in seq if x.op == 'lea' and x.reg == 6 and x.rm[5]]
            ln = [x for x in seq if x.op == 'movimm' and x.reg == 2]
            if not lea or not ln:
                raise Reject('writer 0x%x arm %d has no name argument' % (va, tag))
            text = image.read(lea[0].rm[4], ln[0].imm)
            if text != NAMES[tag]:
                raise Reject('writer 0x%x arm %d writes %r' % (va, tag, text))
            jt_rows.append(('0x%x' % va, 'writer_tag', '0x%x' % table, tag, '0x%x' % target, text.decode()))
            writer_name_rows.append(('0x%x' % va, fam, tag, '0x%x' % lea[0].va, '0x%x' % lea[0].rm[4], ln[0].imm,
                                     text.decode()))
        quotes = [r for r in rows if r.op == 'mov' and r.ext == 'imm' and r.size == 1 and r.rm[0] == 'mem']
        if len(quotes) != 5 or any(r.imm != 0x22 for r in quotes):
            raise Reject('writer 0x%x quote stores differ' % va)
    callee_rows += sorted(set(('0x%x' % k, 'writer_' + v) for rr in writer_roles.values() for k, v in rr.items()))

    # Visitor length jump tables (17 entries: input lengths 1..17).
    for va, fam, kind, form, codec in VISITORS:
        rows = bodies[va]
        idx = {r.va: k for k, r in enumerate(rows)}
        tabs = [r for r in rows if r.op == 'lea' and r.rm[5] and image.section_of(r.rm[4])['name'] == '.rodata'
                and idx[r.va] + 1 < len(rows) and rows[idx[r.va] + 1].op == 'movsxd']
        gate = [r for r in rows if r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'reg']
        if len(tabs) != 1 or not gate or gate[0].imm != 0x10:
            raise Reject('visitor 0x%x length dispatch differs' % va)
        table = tabs[0].rm[4]
        for k in range(gate[0].imm + 1):
            target = u64(table + sx(struct.unpack('<I', image.read(table + 4 * k, 4))[0], 32))
            if target not in idx:
                raise Reject('visitor 0x%x jump target 0x%x is not an instruction' % (va, target))
            jt_rows.append(('0x%x' % va, 'visitor_length', '0x%x' % table, k + 1, '0x%x' % target,
                            next((n.decode() for n in NAMES if len(n) == k + 1), '-')))

    # Record writers: callee roles, field keys (lea + length before each str
    # call) and the enum's tag jump table.
    record_roles, key_rows = {}, []
    for va, fam in RECORDS:
        if (('hip3_state_rmp_record_writer', va)) not in FUNCTIONS:
            raise Reject('record writer 0x%x is not listed' % va)
        rows = bodies[va]
        idx = {r.va: k for k, r in enumerate(rows)}
        rr = bind_record_roles(image, rows, va)
        record_roles[va] = rr
        keys = []
        for k, r in enumerate(rows):
            if r.op == 'call' and rr[r.target] == 'str':
                lea = [x for x in rows[max(0, k - 4):k] if x.op == 'lea' and x.reg == 6 and x.rm[5]]
                ln = [x for x in rows[max(0, k - 4):k] if x.op == 'movimm' and x.reg == 2]
                if lea and ln:
                    text = image.read(lea[0].rm[4], ln[0].imm)
                    keys.append(text)
                    key_rows.append(('0x%x' % va, fam, '0x%x' % r.va, '0x%x' % lea[0].va, '0x%x' % lea[0].rm[4],
                                     ln[0].imm, text.decode('ascii')))
        tabs = [r for r in rows if r.op == 'lea' and r.rm[5] and image.section_of(r.rm[4])['name'] == '.rodata'
                and idx[r.va] + 1 < len(rows) and rows[idx[r.va] + 1].op == 'movsxd']
        if len(tabs) != 1:
            raise Reject('record writer 0x%x has no unique enum jump table' % va)
        table = tabs[0].rm[4]
        for tag in range(len(NAMES)):
            target = u64(table + sx(struct.unpack('<I', image.read(table + 4 * tag, 4))[0], 32))
            k = idx.get(target)
            lea = rows[k] if k is not None else None
            if lea is None or lea.op != 'lea' or rows[k + 1].op != 'movimm':
                raise Reject('record writer 0x%x arm %d shape differs' % (va, tag))
            text = image.read(lea.rm[4], rows[k + 1].imm)
            if text != NAMES[tag]:
                raise Reject('record writer 0x%x arm %d writes %r' % (va, tag, text))
            jt_rows.append(('0x%x' % va, 'record_enum_tag', '0x%x' % table, tag, '0x%x' % target, text.decode()))
        named = [kk for kk in keys if kk not in NAMES[:3]]
        if named != list(REC_KEYS):
            raise Reject('record writer 0x%x keys %s' % (va, named))
        flags = sorted(set((r.imm, r.rm[4]) for r in rows if r.op == 'cmp' and r.ext == 'imm' and r.size == 1
                           and r.rm[0] == 'mem' and r.rm[1] == 14))
        if flags != [(0, 0xb), (1, 0xb)]:
            raise Reject('record writer 0x%x flag compares differ: %s' % (va, flags))
    callee_rows += sorted(set(('0x%x' % k, 'record_' + v) for rr in record_roles.values() for k, v in rr.items()))

    # Visitor literals and variant-pool references.
    lit_rows, var_rows, pools = [], [], {}
    for va, fam, kind, form, codec in VISITORS:
        rows = bodies[va]
        leas = [r for r in rows if r.op == 'lea' and r.rm[5]
                and image.section_of(r.rm[4])['name'] == '.data.rel.ro']
        if len(leas) != 1:
            raise Reject('visitor 0x%x does not reference exactly one pool' % va)
        pools[va] = leas[0].rm[4]
        var_rows.append(('0x%x' % va, codec, fam, kind, form, '0x%x' % leas[0].va, '0x%x' % pools[va]))
        for r in rows:
            if r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'reg' and r.rm[1] == 2:
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'length_gate', '%d' % r.imm))
            elif r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'mem' and r.size == 1:
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'byte+%d' % r.rm[4], chr(r.imm)))
            elif r.op == 'cmp' and r.ext == 'imm' and r.rm[0] == 'mem' and r.size == 2:
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'word+%d' % r.rm[4], r.imm.to_bytes(2, 'little').decode('ascii')))
            elif r.op == 'xor' and r.ext == 'imm' and r.rm[0] == 'reg':
                lit_rows.append(('0x%x' % va, '0x%x' % r.va, 'xor_imm32', (r.imm & 0xffffffff).to_bytes(4, 'little').decode('ascii')))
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
    for codec in ('disabled_state',):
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

    path_counts = {}
    # Writer comparison: one row per (writer, input).
    winputs = writer_inputs()
    wr_rows, wr_ok, wr_total = [], 0, 0
    neg_wr = {k: 0 for k in WRITER_NEGATIVES}
    reserves = 0
    for va, fam in WRITERS:
        for tag, cap, prefix in winputs:
            got, m = run_writer(image, va, writer_roles[va], tag, cap, prefix)
            want = recon_writer(tag, cap, prefix)
            same = _same(got, want)
            wr_total += 1
            wr_ok += same
            n_res = sum(1 for e in got[1] if e[0] == 'reserve')
            reserves += n_res
            key = (va, len(m.trace), 'ok+reserve%d' % n_res)
            path_counts[key] = path_counts.get(key, 0) + 1
            for name, kw in WRITER_NEGATIVES.items():
                neg_wr[name] += not _same(got, recon_writer(tag, cap, prefix, **kw))
            wr_rows.append(('0x%x' % va, tag, NAMES[tag].decode(), len(prefix), cap, show_writer(got),
                            'match' if same else 'MISMATCH'))

    # Record comparison: one row per (record writer, input).
    rinputs = record_inputs()
    rec_rows, rec_ok, rec_total = [], 0, 0
    neg_rec = {k: 0 for k in RECORD_NEGATIVES}
    rec_errs = 0
    for va, fam in RECORDS:
        for flag, tag, n_reserve, m_byte, fail_at in rinputs:
            got, m = run_record(image, va, record_roles[va], flag, tag, n_reserve, m_byte, fail_at)
            want = recon_record(flag, tag, n_reserve, m_byte, fail_at)
            same = _same(got, want)
            rec_total += 1
            rec_ok += same
            status = 'ok' if got[0] == (OK_NICHE,) else 'err@%d' % (len(got[1]) - 1)
            rec_errs += status != 'ok'
            key = (va, len(m.trace), status)
            path_counts[key] = path_counts.get(key, 0) + 1
            for name, kw in RECORD_NEGATIVES.items():
                neg_rec[name] += not _same(got, recon_record(flag, tag, n_reserve, m_byte, fail_at, **kw))
            words, log = show_record(got)
            rec_rows.append(('0x%x' % va, flag, tag, '0x%x' % n_reserve, m_byte, '-' if fail_at is None else fail_at,
                             words, log, 'match' if same else 'MISMATCH'))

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
            same = _same(got, want)
            vis_total += 1
            vis_ok += same
            key = (va, len(m.trace), got[0] + ('+free' if got[3] else ''))
            path_counts[key] = path_counts.get(key, 0) + 1
            owned_frees += got[3]
            for name, fn in neg_vis.items():
                neg_counts[name] += not _same(got, recon_visitor(kind, form, text, fn, names))
            neg_counts['raw_error_text'] += not _same(got, wrong_raw_error(kind, form, text, names))
            if got[0] == 'ok':
                cell = 'ok:0x%x' % got[1]
            else:
                cell = 'err' + (':lossy' if got[2] != text else '') + (':free' if got[3] else '')
            outcomes.append(cell + ('' if same else '!'))
        lossy_inputs += lossy(text)[1]
        row += outcomes
        tag = recon_classify(text, NAMES)
        row.append('-' if tag is None else NAMES[tag].decode())
        row.append('match' if all(not o.endswith('!') for o in outcomes) else 'MISMATCH')
        vis_rows.append(tuple(row))

    paths = [('0x%x' % va, steps, status, n) for (va, steps, status), n in sorted(path_counts.items())]
    negatives = ([('record', k, v, rec_total) for k, v in sorted(neg_rec.items())]
                 + [('writer', k, v, wr_total) for k, v in sorted(neg_wr.items())]
                 + [('visitor', k, v, vis_total) for k, v in sorted(neg_counts.items())])
    accepted = sum(1 for r in vis_rows if r[-2] != '-')
    summary = dict(
        target='node115', sha256=SHA115, component='dex-registry', task='RE-007',
        functions=len(FUNCTIONS), decoded_instructions=len(insn_rows),
        disabled_state_names=[n.decode() for n in NAMES], disabled_state_pools=['0x%x' % p for p in VARIANT_POOLS],
        writers=len(WRITERS), writer_inputs=len(winputs), writer_cases=wr_total, writer_matches=wr_ok,
        writer_reserve_calls=reserves,
        record_writers=len(RECORDS), record_inputs=len(rinputs), record_cases=rec_total, record_matches=rec_ok,
        record_error_cases=rec_errs, record_keys=[k.decode() for k in REC_KEYS],
        visitor_inputs=len(inputs), accepted_inputs=accepted, invalid_utf8_inputs=lossy_inputs,
        visitor_cases=vis_total, visitor_matches=vis_ok, owned_copy_frees=owned_frees,
        callees={a: b for a, b in callee_rows},
        distinct_paths=len(paths),
        negative_controls={'%s/%s' % (a, b): n for a, b, n, _ in negatives},
        all_negative_controls_caught=all(n > 0 for _, _, n, _ in negatives),
        reconstruction_matches_all=(wr_ok == wr_total and vis_ok == vis_total and rec_ok == rec_total),
    )
    return dict(functions=functions, instructions=insn_rows, literals=lit_rows, jump_tables=jt_rows,
                writer_names=writer_name_rows, variant_refs=var_rows, variant_tables=table_rows, callees=callee_rows,
                writer=wr_rows, record=rec_rows, record_keys=key_rows, visitor=vis_rows, paths=paths, negatives=negatives, summary=summary)


def tsv(header, rows):
    _tsv_snapshot(header, rows)
    return '\t'.join(header) + '\n' + ''.join('\t'.join(str(c) for c in r) + '\n' for r in rows)


def render(result):
    _result_snapshot(result)
    f = result['functions']
    keys = list(f[0].keys())
    return {
        'functions.tsv': tsv(keys, [[row[k] for k in keys] for row in f]),
        'instructions.tsv': tsv(('role', 'function', 'va', 'length', 'bytes', 'op', 'target'), result['instructions']),
        'callees.tsv': tsv(('callee', 'role'), result['callees']),
        'visitor-literals.tsv': tsv(('visitor', 'va', 'form', 'value'), result['literals']),
        'jump-tables.tsv': tsv(('function', 'table_kind', 'table', 'index', 'target', 'name'), result['jump_tables']),
        'writer-names.tsv': tsv(('writer', 'family', 'tag', 'lea_va', 'text_va', 'length', 'text'),
                                result['writer_names']),
        'name-pool-refs.tsv': tsv(('function', 'codec', 'family', 'input', 'output', 'lea_va', 'pool'),
                                  result['variant_refs']),
        'name-pools.tsv': tsv(('codec', 'pool', 'index', 'slot', 'rela_file_offset', 'text_va', 'length', 'text'),
                              result['variant_tables']),
        'record-cases.tsv': tsv(('record_writer', 'flag', 'tag', 'n_reserve', 'm', 'fail_at', 'result_words',
                                 'callee_log', 'verdict'), result['record']),
        'record-keys.tsv': tsv(('record_writer', 'family', 'call_va', 'lea_va', 'text_va', 'length', 'text'),
                               result['record_keys']),
        'writer-cases.tsv': tsv(('writer', 'tag', 'name', 'prefix_len', 'cap', 'tail|events|final_cap', 'verdict'),
                                result['writer']),
        'visitor-cases.tsv': tsv(('input_hex', 'length') + tuple('0x%x' % v[0] for v in VISITORS)
                                 + ('disabled_state', 'verdict'), result['visitor']),
        'paths.tsv': tsv(('function', 'steps', 'outcome', 'inputs'), result['paths']),
        'negative-controls.tsv': tsv(('family', 'wrong_reconstruction', 'mismatching_cases', 'cases'),
                                     result['negatives']),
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
    print('record %d/%d, writer %d/%d, visitor %d/%d, negatives caught: %s' % (
        s['record_matches'], s['record_cases'], s['writer_matches'], s['writer_cases'], s['visitor_matches'], s['visitor_cases'],
        s['all_negative_controls_caught']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
