#!/usr/bin/env python3
"""RE-001 (#3906): static census of the #115 code that reaches the thread_rng TLS slot and its Rc box.

Every claim is re-derived from the pinned ELF bytes:

1. a RIP-relative scan of all of .text (displacement fields followed by 0, 1, 2 or 4 immediate bytes) for
   the thread_rng helpers, their R_X86_64_RELATIVE slots and the fork counter; each hit is decoded with
   Capstone inside a linear sweep of its FDE and kept only if an instruction ends right after the field
   and resolves to the target;
2. a byte scan of .text for the TLS displacements -0x4a8 / -0x4a0, decoded and classified the same way;
3. an interprocedural may-dataflow over registers and rsp-relative stack slots, run on every FDE that can
   hold the slot address, the Rc box pointer or a pointer to a cell holding it. It records every memory
   access whose address is box-relative and every way a tracked value leaves the tracked domain.

The captured node is never executed. --write regenerates verification.json and rows.tsv after review.
"""
import argparse
import collections
import copy
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))

import numpy as np  # noqa: E402
import x86_115 as x  # noqa: E402
from capstone import CS_AC_READ, CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs, __version__ as CAPSTONE  # noqa: E402
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_FS, X86_REG_INVALID, X86_REG_RIP  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TP_BOX = -0x4a8          # fs:0-0x4a8: the Rc pointer of the lazy slot
TP_STATE = -0x4a0        # fs:0-0x4a0: the slot's state byte
TP_SPAN = range(TP_BOX, TP_BOX + 0x10)   # every byte of the 16-byte lazy slot
LAZY = 0x5bb9340         # lazy initializer (thread_local get_or_init slow path)
GETTER = 0x5bb9730       # standalone TLS getter
DTOR = 0x5bb9630         # TLS destructor registered by LAZY
DROP_SLOW = 0x5bb99c0    # Rc drop_slow of the box
REFILL = 0x5bba800
RESEED = 0x5bb9850
SEED = 0x5bb99e0
FORK_HANDLER = 0x5bb99b0
FORK_COUNTER = 0x64fff30
ALLOC_SITE = 0x5bb9476   # call [0x64df480] after mov edi, 0x170: the box allocation in LAZY
REGISTER_SITE = 0x5bb9582  # call [0x64e0510] registering DTOR (lea rsi at 0x5bb9578) for rdi
REGISTER = 0x5ca0d20
DTOR_LEA = 0x5bb9578       # lea rsi, [rip + 0xb1] -> DTOR, the destructor's only reference
DEALLOC = 0x635de30      # sized free behind 0x64df4a0
BASE = 0x150             # ReseedingCore threshold (the "base budget") inside the 0x170-byte box
BOX_SIZE = 0x170
WINDOWS = (0x1501360, 0x1562120, 0x5a70e20, 0x273fe80, 0x2933eb0, 0x57e91c0, 0x5a8a1d0, 0x5a8a350, 0x5a8a610)
RETURNS = (LAZY, GETTER)  # the only functions whose RAX at a return is modelled (pinned)
HELPERS = {LAZY: 'lazy_init', GETTER: 'getter', DTOR: 'tls_dtor', DROP_SLOW: 'rc_drop_slow', REFILL: 'refill',
           RESEED: 'reseed', SEED: 'seed_init', FORK_HANDLER: 'fork_handler', FORK_COUNTER: 'fork_counter'}
ARGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
CALLER_SAVED = ('rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11')
TRACKED = ('tp', 'box', 'ref', 'unk')
STOPS = ('ret', 'ud2', 'int3', 'hlt')
COMPARES = ('cmp', 'test')

GPR = {}
for _r in 'abcd':
    for _n in (f'r{_r}x', f'e{_r}x', f'{_r}x', f'{_r}l', f'{_r}h'):
        GPR[_n] = f'r{_r}x'
for _r in ('si', 'di', 'bp', 'sp'):
    for _n in (f'r{_r}', f'e{_r}', _r, f'{_r}l'):
        GPR[_n] = f'r{_r}'
for _i in range(8, 16):
    for _n in (f'r{_i}', f'r{_i}d', f'r{_i}w', f'r{_i}b'):
        GPR[_n] = f'r{_i}'


def h(value):
    return '%#x' % value


def signed(value):
    return value - (1 << 64) if value >= 1 << 63 else value


def uleb(blob, pos):
    value = shift = 0
    while True:
        byte = blob[pos]
        pos += 1
        value |= (byte & 0x7f) << shift
        shift += 7
        if byte < 0x80:
            return value, pos


class Code:
    """Capstone linear sweeps of whole FDEs of the pinned image, with their LSDA landing pads."""

    def __init__(self, image, lsda=None):
        self.image = image
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.sweeps = {}
        if lsda is None:
            _, fdes = eh_frame_records(image.blob, image.sections)
            lsda = {row['start']: row['lsda'] for row in fdes if row['lsda']}
        self.lsda = lsda

    def pads(self, start):
        """[(begin, end, pad)] of the call-site table of the FDE's LSDA; fails closed on other encodings."""
        if start not in self.lsda:
            return []
        blob, pos = self.image.blob, self.image.offset(self.lsda[start])
        if blob[pos] != 0xff:
            raise x.EvidenceError('LSDA with a landing-pad base: %#x' % start)
        pos += 1
        ttype = blob[pos]
        pos += 1
        if ttype != 0xff:
            _, pos = uleb(blob, pos)
        encoding = blob[pos]
        pos += 1
        length, pos = uleb(blob, pos)
        end, rows = pos + length, []
        while pos < end:
            if encoding == 0x01:
                begin, pos = uleb(blob, pos)
                size, pos = uleb(blob, pos)
                pad, pos = uleb(blob, pos)
            elif encoding == 0x03:
                begin, size, pad = struct.unpack_from('<III', blob, pos)
                pos += 12
            else:
                raise x.EvidenceError('call-site encoding %#x at %#x' % (encoding, start))
            _, pos = uleb(blob, pos)
            if pad:
                rows.append((start + begin, start + begin + size, start + pad))
        return rows

    def fde(self, va):
        return self.image.fde(va)

    def sweep(self, start):
        if start not in self.sweeps:
            begin, end = self.image.exact_fde(start)
            offset = self.image.offset(begin)
            insns = list(self.md.disasm(bytes(self.image.blob[offset:offset + end - begin]), begin))
            complete = bool(insns) and insns[-1].address + insns[-1].size == end
            self.sweeps[start] = (insns, {i.address: n for n, i in enumerate(insns)}, end, complete)
        return self.sweeps[start]

    def covering(self, va):
        start, _ = self.fde(va)
        insns, _, _, _ = self.sweep(start)
        for insn in insns:
            if insn.address <= va < insn.address + insn.size:
                return start, insn
        return start, None

    def symbols(self):
        """Slot -> dynamic symbol for the GLOB_DAT/JUMP_SLOT relocations of .rela.dyn and .rela.plt."""
        if not hasattr(self, '_symbols'):
            image, out = self.image, {}
            dyn, strs = image.named['.dynsym'], image.named['.dynstr']
            for name in ('.rela.dyn', '.rela.plt'):
                rela = image.named[name]
                for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
                    slot, info, _ = struct.unpack_from('<QQq', image.blob, at)
                    if info & 0xffffffff in (6, 7):
                        name_at = struct.unpack_from('<I', image.blob, dyn['offset'] + 24 * (info >> 32))[0]
                        start = strs['offset'] + name_at
                        out[slot] = image.blob[start:image.blob.index(b'\0', start)].decode()
            self._symbols = out
        return self._symbols

    def extern(self, target, slot):
        """Dynamic symbol called through a slot or through a .plt stub, else None."""
        if slot is not None:
            return self.symbols().get(slot)
        plt = self.image.named['.plt']
        if target is not None and plt['address'] <= target < plt['address'] + plt['size']:
            offset = self.image.offset(target)
            stub = next(self.md.disasm(bytes(self.image.blob[offset:offset + 16]), target))
            return self.symbols().get(resolved(stub))
        return None

    def reg(self, reg_id):
        return GPR.get(self.md.reg_name(reg_id)) if reg_id != X86_REG_INVALID else None


def resolved(insn):
    """Direct branch target or RIP-relative effective address of one instruction, else None."""
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return insn.address + insn.size + op.mem.disp
    if insn.mnemonic == 'call' or insn.mnemonic.startswith('j'):
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                return op.imm
    return None


def text_of(insn):
    return ('%s %s' % (insn.mnemonic, insn.op_str)).strip()


SOURCE_FIRST = ('cmp', 'test', 'bt', 'ucomis', 'comis', 'vucomis', 'vcomis', 'ptest', 'vptest', 'push', 'call',
                'jmp', 'div', 'idiv', 'mul', 'nop', 'prefetch', 'clflush', 'lea', 'fld', 'fild', 'fbld', 'fcom',
                'fucom', 'ficom', 'fadd', 'fsub', 'fmul', 'fdiv', 'fiadd', 'fisub', 'fimul', 'fidiv')


def access(insn, position, op):
    """R/W of one memory operand. Capstone 5.0.7 marks some SSE/AVX stores (movups, movq, vmovdqu,
    vmovups m, reg) as reads, so a memory destination (Intel operand 0) also counts as written."""
    read = bool(op.access & CS_AC_READ) or position > 0
    write = bool(op.access & CS_AC_WRITE)
    one_operand_source = insn.mnemonic == 'imul' and len(insn.operands) == 1
    if position == 0 and not insn.mnemonic.startswith(SOURCE_FIRST) and not one_operand_source:
        write = True
    return ('R' if read else '') + ('W' if write else '')


FIELDS = {}


def rip_scan(image, targets):
    """Every .text offset whose 4 bytes, read as a RIP-relative field before 0/1/2/4 imm bytes, name a target.

    For each residue k = offset mod 4 the little-endian int32 fields at k, k+4, ... plus their own offset
    are computed once per image; a hit at offset q satisfies field(q) + q == target - .text VA - 4 - imm.
    """
    textva, text = image.text_bytes()
    key = (id(image.blob), len(text))
    if key not in FIELDS:
        sums = []
        for k in range(4):
            count = (len(text) - k) // 4
            field = np.frombuffer(text, dtype='<i4', count=count, offset=k).astype(np.int64)
            field += np.arange(k, k + 4 * count, 4, dtype=np.int64)
            sums.append(field)
        FIELDS.clear()
        FIELDS[key] = sums
    wanted = {}
    for target in targets:
        for imm in (0, 1, 2, 4):
            wanted.setdefault(target - textva - 4 - imm, []).append((target, imm))
    keys = np.array(sorted(wanted), dtype=np.int64)
    hits = {}
    for k, field in enumerate(FIELDS[key]):
        for j in np.flatnonzero(np.isin(field, keys)):
            q = k + 4 * int(j)
            for target, imm in wanted[int(field[j])]:
                hits.setdefault(target, []).append((textva + q, imm))
    return {t: sorted(v) for t, v in hits.items()}


def references(image, code, targets):
    """Decode every scan hit; return accepted instruction references and the rejected byte coincidences."""
    accepted, rejected = {}, {}
    for target, fields in rip_scan(image, targets).items():
        for field, imm in sorted(fields):
            try:
                start, insn = code.covering(field)
            except x.EvidenceError:
                rejected.setdefault(target, []).append((field, imm, 'outside every FDE'))
                continue
            if insn is None or insn.address + insn.size != field + 4 + imm or resolved(insn) != target:
                rejected.setdefault(target, []).append((field, imm, 'not an instruction field'))
                continue
            accepted.setdefault(target, []).append({'insn': h(insn.address), 'fde': h(start), 'text': text_of(insn)})
    return accepted, rejected


def relative_slots(image, functions):
    slots = {}
    for slot, addend in image.relative().items():
        if addend in functions:
            slots.setdefault(addend, []).append(slot)
    return {k: sorted(v) for k, v in slots.items()}


def raw_pointers(image, values):
    """8-byte little-endian occurrences of the values in file-backed sections other than .text/.rela.dyn."""
    found = []
    for section in image.mapped:
        if section['name'] in ('.text', '.rela.dyn'):
            continue
        blob = bytes(image.blob[section['offset']:section['offset'] + section['size']])
        for value in values:
            needle = value.to_bytes(8, 'little')
            at = blob.find(needle)
            while at >= 0:
                found.append((section['name'], section['address'] + at, value))
                at = blob.find(needle, at + 1)
    return sorted(found)


# ---------------------------------------------------------------------------------------------------------
# Dataflow. A value is (kind, offset): 'tp' = thread pointer + offset, 'box' = Rc box + offset,
# 'ref' = address of a cell holding the box pointer + offset, 'sp' = current rsp + offset.
# State keys are 64-bit register names and ('s', K) for the 8-byte stack cell at rsp + K.
# ---------------------------------------------------------------------------------------------------------

def focus(values):
    """Keep the thread pointer only at fs:0 and inside the 16-byte slot; collapse wide stack sets."""
    kept = [(k, o) for k, o in values if k != 'tp' or o == 0 or o in TP_SPAN]
    stack = [v for v in kept if v[0] == 'sp']
    if len(stack) > 4:
        kept = [v for v in kept if v[0] != 'sp'] + [('sp', None)]
    return frozenset(kept)


def order(value):
    """Deterministic sort key for (kind, offset) values; an unknown offset sorts first."""
    return value[0], -(1 << 70) if value[1] is None else value[1]


def shift(values, delta):
    return focus((kind, None if off is None or delta is None else off + delta) for kind, off in values)


def merge(left, right):
    """Union of two states; returns `left` itself when nothing is added."""
    out = None
    for key, values in right.items():
        old = left.get(key)
        if not values or (old is not None and values <= old):
            continue
        joined = values if old is None else old | values
        if not (isinstance(key, tuple) and key[0] == 'prov'):
            joined = focus(joined)
            if old is not None and joined == old:
                continue
        if out is None:
            out = dict(left)
        out[key] = joined
    return left if out is None else out


class Flow:
    def __init__(self, code, summaries):
        self.code = code
        self.summaries = summaries

    def addresses(self, state, op):
        mem = op.mem
        if mem.segment == X86_REG_FS:
            if mem.base == X86_REG_INVALID and mem.index == X86_REG_INVALID:
                return frozenset({('tp', signed(mem.disp & ((1 << 64) - 1)))})
            return frozenset()
        if mem.base in (X86_REG_INVALID, X86_REG_RIP):
            return frozenset()
        base = self.code.reg(mem.base)
        values = frozenset({('sp', 0)}) if base == 'rsp' else state.get(base, frozenset())
        delta = None if mem.index != X86_REG_INVALID else mem.disp
        return shift(values, delta)

    def load(self, state, addresses):
        out = set()
        for kind, off in addresses:
            if kind == 'tp' and off == 0:
                out.add(('tp', 0))  # fs:[0] holds the thread pointer itself (x86-64 TLS ABI)
            elif (kind == 'tp' and off == TP_BOX) or (kind == 'ref' and off == 0):
                out.add(('box', 0))
            elif kind == 'sp' and off is not None:
                out |= state.get(('s', off), frozenset())
            elif kind == 'sp' and any(isinstance(k, tuple) and ('box', 0) in v for k, v in state.items()):
                out.add(('unk', None))
        return frozenset(out)

    def store(self, state, addresses, size, values, events, insn):
        stack = [off for kind, off in addresses if kind == 'sp']
        for off in stack:
            if off is None:
                continue
            for key in [k for k in state if isinstance(k, tuple) and k[0] == 's' and off - 7 <= k[1] < off + size]:
                if len(addresses) == 1:
                    del state[key]
            if size == 8 and values and len(addresses) == 1:
                state[('s', off)] = values
            elif size == 8 and values:
                state[('s', off)] = state.get(('s', off), frozenset()) | values
        values = frozenset(v for v in values if v[0] in TRACKED)
        if values and any(kind == 'sp' and off is None for kind, off in addresses):
            events.append(('escape', insn.address, sorted(values, key=order), 'unknown stack cell'))
        if values and any(kind != 'sp' for kind, _ in addresses):
            events.append(('escape', insn.address, sorted(values, key=order), sorted(addresses, key=order)))
        if values and not addresses:
            events.append(('escape', insn.address, sorted(values, key=order), 'untracked address'))

    def call_args(self, state):
        args = {}
        for reg in ARGS:
            values = set()
            for kind, off in state.get(reg, frozenset()):
                if kind == 'sp':
                    if off is not None and ('box', 0) in state.get(('s', off), frozenset()):
                        values.add(('ref', 0))
                elif kind in TRACKED and (kind != 'tp' or off in TP_SPAN):
                    values.add((kind, off))
            if values:
                args[reg] = frozenset(values)
        return args

    def transfer(self, insn, state, events):
        state = dict(state)
        mn, ops, reg = insn.mnemonic, insn.operands, self.code.reg
        reads, writes = insn.regs_access()
        written = {reg(r) for r in writes} - {None}
        handled = set()
        address_regs = set()
        for position, op in enumerate(ops):
            if op.type != X86_OP_MEM:
                continue
            address_regs |= {reg(op.mem.base), reg(op.mem.index)} - {None}
            if mn == 'lea':
                continue
            for kind, off in sorted(self.addresses(state, op), key=order):
                if kind in TRACKED and (kind != 'tp' or off is None or off in TP_SPAN):
                    events.append(('mem', insn.address, kind, off, op.size, access(insn, position, op)))
        if mn in ('sub', 'add') and len(ops) == 2 and ops[0].type == X86_OP_REG and reg(ops[0].reg) == 'rsp':
            if ops[1].type == X86_OP_IMM:
                delta = ops[1].imm if mn == 'sub' else -ops[1].imm
                return self.rebase(state, delta), {'rsp'}
            if self.live(state):
                events.append(('rsp', insn.address, text_of(insn)))
            return state, {'rsp'}
        if mn == 'push':
            values = state.get(reg(ops[0].reg), frozenset()) if ops[0].type == X86_OP_REG else frozenset()
            state = self.rebase(state, 8)
            if values:
                state[('s', 0)] = values
            return state, {'rsp'}
        if mn == 'pop':
            values = state.get(('s', 0), frozenset())
            state = self.rebase(state, -8)
            if ops[0].type == X86_OP_REG:
                dst = reg(ops[0].reg)
                state.pop(dst, None)
                if values:
                    state[dst] = values
            return state, {'rsp'}
        if 'rsp' in written and not mn.startswith('ret') and self.live(state):
            events.append(('rsp', insn.address, text_of(insn)))
        if mn in ('mov', 'movabs') and len(ops) == 2:
            dst, src = ops
            if dst.type == X86_OP_REG and dst.size == 8:
                d = reg(dst.reg)
                state.pop(('prov', d), None)
                if src.type == X86_OP_MEM and src.size == 8:
                    addresses = self.addresses(state, src)
                    values = self.load(state, addresses)
                    cells = frozenset(o for k, o in addresses if k == 'sp' and o is not None
                                      and ('box', 0) in state.get(('s', o), frozenset()))
                    if cells and len(addresses) == 1:
                        state[('prov', d)] = cells
                elif src.type == X86_OP_REG and src.size == 8:
                    source = reg(src.reg)
                    values = frozenset({('sp', 0)}) if source == 'rsp' else state.get(source, frozenset())
                else:
                    values = frozenset()
                state.pop(d, None)
                if values:
                    state[d] = values
                handled.add(d)
            elif dst.type == X86_OP_MEM:
                values = state.get(reg(src.reg), frozenset()) if src.type == X86_OP_REG and src.size == 8 \
                    else frozenset()
                self.store(state, self.addresses(state, dst), dst.size, values, events, insn)
                handled.add('mem')
        elif mn == 'lea':
            d = reg(ops[0].reg)
            values = frozenset(v for v in self.addresses(state, ops[1]) if v[0] in TRACKED or v[0] == 'sp')
            for kind, off in sorted(values, key=order):
                if kind == 'tp' and off in TP_SPAN:
                    events.append(('tls-lea', insn.address, off))
            state.pop(d, None)
            if values:
                state[d] = values
            handled.add(d)
        elif mn in ('add', 'sub', 'inc', 'dec') and ops[0].type == X86_OP_REG and ops[0].size == 8:
            d = reg(ops[0].reg)
            if d in state:
                if mn in ('inc', 'dec'):
                    delta = 1 if mn == 'inc' else -1
                elif ops[1].type == X86_OP_IMM:
                    delta = ops[1].imm if mn == 'add' else -ops[1].imm
                else:
                    delta = None
                state[d] = shift(state[d], delta)
                handled.add(d)
        elif mn.startswith('cmov') and ops[1].type == X86_OP_REG and ops[0].size == 8:
            d = reg(ops[0].reg)
            values = state.get(d, frozenset()) | state.get(reg(ops[1].reg), frozenset())
            if values:
                state[d] = values
            handled.add(d)
        elif mn == 'xchg' and all(op.type == X86_OP_REG for op in ops):
            a, b = reg(ops[0].reg), reg(ops[1].reg)
            va, vb = state.pop(a, None), state.pop(b, None)
            if vb:
                state[a] = vb
            if va:
                state[b] = va
            handled |= {a, b}
        else:
            for position, op in enumerate(ops):
                if op.type == X86_OP_MEM and 'W' in access(insn, position, op):
                    self.store(state, self.addresses(state, op), op.size, frozenset(), events, insn)
        value_reads = {reg(r) for r in reads} - {None} - address_regs
        if mn == 'lea':
            value_reads = set()
        live = [r for r in value_reads if state.get(r) and any(k in TRACKED for k, _ in state[r])]
        if live and mn not in COMPARES and not (mn in ('mov', 'movabs', 'add', 'sub', 'inc', 'dec', 'xchg')
                                                 or mn.startswith('cmov')) and mn != 'call' and mn != 'push':
            events.append(('use', insn.address, text_of(insn), sorted(live)))
        if mn == 'dec':
            for op in ops:
                if op.type == X86_OP_MEM and op.mem.disp == 0 and op.mem.index == X86_REG_INVALID:
                    base = reg(op.mem.base)
                    if ('box', 0) in state.get(base, frozenset()):
                        for cell in state.get(('prov', base), frozenset()):
                            state.pop(('s', cell), None)
                            events.append(('release', insn.address, cell))
        for d in written - {'rsp', 'rip'}:
            if d not in handled:
                state.pop(d, None)
            if not (mn in ('mov', 'movabs') and d in handled):
                state.pop(('prov', d), None)
        return state, written

    @staticmethod
    def live(state):
        return any(kind in TRACKED for key, values in state.items()
                   if not (isinstance(key, tuple) and key[0] == 'prov') for kind, _ in values)

    def rebase(self, state, delta):
        out = {}
        for key, values in state.items():
            if isinstance(key, tuple) and key[0] == 'prov':
                out[key] = frozenset(cell + delta for cell in values)
                continue
            if isinstance(key, tuple):
                key = ('s', key[1] + delta)
            out[key] = frozenset(('sp', None if o is None else o + delta) if k == 'sp' else (k, o)
                                 for k, o in values)
        return out

    def run(self, start, entry):
        """Fixpoint over one FDE; returns (events, call records, return values, completeness)."""
        insns, index, end, complete = self.code.sweep(start)
        pads = self.code.pads(start)
        states = {i.address: {} for i in insns}
        states[insns[0].address] = dict(entry)
        work = collections.deque(range(len(insns)))
        queued = set(work)
        records = {}
        while work:
            n = work.popleft()
            queued.discard(n)
            insn = insns[n]
            state = states[insn.address]
            events = []
            unwind = []
            if insn.mnemonic in ('call', 'jmp') and (insn.mnemonic == 'call' or resolved(insn) not in index):
                if insn.mnemonic == 'jmp' and insn.operands[0].type == X86_OP_REG:
                    events.append(('indirect-jump', insn.address, text_of(insn), sorted(
                        str(k) for k, v in state.items()
                        if not (isinstance(k, tuple) and k[0] == 'prov') and any(t in TRACKED for t, _ in v))))
                    out, succ = state, []
                else:
                    out, succ = self.call(insn, state, events), []
                    if insn.mnemonic == 'call' and n + 1 < len(insns):
                        succ = [n + 1]
                    if insn.mnemonic == 'jmp':
                        events.append(('return', insn.address, sorted(out.get('rax', frozenset()), key=order)))
                landing = {k: v for k, v in out.items() if k not in ('rax', 'rdx', ('prov', 'rax'), ('prov', 'rdx'))}
                unwind = [index[pad] for begin, stop, pad in pads if begin <= insn.address < stop and pad in index]
            else:
                out, _ = self.transfer(insn, state, events)
                succ = self.successors(insns, n, index)
                if insn.mnemonic.startswith('ret'):
                    events.append(('return', insn.address, sorted(state.get('rax', frozenset()), key=order)))
            records[insn.address] = events
            edges = [(m, out) for m in succ] + [(m, landing) for m in unwind]
            for m, flowing in edges:
                target = insns[m].address
                merged = merge(states[target], flowing)
                if merged is not states[target]:
                    states[target] = merged
                    if m not in queued:
                        work.append(m)
                        queued.add(m)
        return records, complete

    def successors(self, insns, n, index):
        insn = insns[n]
        mn = insn.mnemonic
        follow = [n + 1] if n + 1 < len(insns) else []
        if mn.startswith(STOPS) or mn.startswith('ret'):
            return []
        if mn == 'jmp':
            target = resolved(insn)
            return [index[target]] if target in index else []
        if mn.startswith('j') or mn.startswith('loop'):
            target = resolved(insn)
            return ([index[target]] if target in index else []) + follow
        return follow

    def call(self, insn, state, events):
        target = resolved(insn)
        slot = None
        if insn.operands and insn.operands[0].type == X86_OP_MEM and insn.operands[0].mem.base == X86_REG_RIP:
            slot = target
            target = self.code.image.relative().get(slot)
        args = self.call_args(state)
        if insn.operands and insn.operands[0].type == X86_OP_REG:
            target = None
        symbol = self.code.extern(target, slot)
        events.append(('call', insn.address, target, slot, {k: sorted(v, key=order) for k, v in sorted(args.items())},
                       symbol))
        out = {k: v for k, v in state.items()
               if k not in CALLER_SAVED and not (isinstance(k, tuple) and k[0] == 'prov' and k[1] in CALLER_SAVED)}
        returned = self.summaries.get(target, frozenset())
        if insn.address == ALLOC_SITE:
            returned = frozenset({('box', 0)})
        if returned:
            out['rax'] = returned
        return out


def analyse(code, image, roots):
    """Interprocedural closure from the root FDEs (empty entry state) over tracked call arguments.

    A function's return summary is the union of the tracked values in RAX at its returns; when it grows,
    the known callers are re-run and, the first time, every RIP-relative reference to the function or to
    a RELATIVE slot holding it adds the referencing FDE as a root.
    """
    summaries, entries, results, callers, untracked, incidental = {}, {r: {} for r in roots}, {}, {}, [], {}
    work = sorted(roots)
    scanned = set()
    flow = Flow(code, summaries)
    runs = 0
    while work:
        runs += 1
        if runs > 5000:
            raise x.EvidenceError('dataflow did not converge')
        start = work.pop(0)
        records, complete = flow.run(start, entries[start])
        results[start] = (records, complete)
        returned = frozenset()
        for events in records.values():
            for event in events:
                if event[0] == 'return':
                    returned |= frozenset(tuple(v) for v in event[2] if v[0] in TRACKED)
                if event[0] != 'call':
                    continue
                _, at, target, slot, args, symbol = event
                if symbol is not None or target is None:
                    if args:
                        untracked.append((start, at, symbol or 'indirect', args))
                    continue
                if at == REGISTER_SITE:
                    seed, callee = {'rdi': frozenset(tuple(v) for v in args.get('rdi', []))}, DTOR
                else:
                    seed, callee = {k: frozenset(tuple(v) for v in vals) for k, vals in args.items()}, target
                if callee is None or callee == DEALLOC:
                    continue
                try:
                    callee, _ = image.exact_fde(callee)
                except x.EvidenceError:
                    if seed:
                        untracked.append((start, at, h(callee), args))
                    continue
                callers.setdefault(callee, set()).add(start)
                if not seed and callee not in summaries:
                    continue
                merged = merge(entries.get(callee, {}), seed)
                if callee not in entries or merged is not entries[callee]:
                    entries[callee] = merged
                    if callee not in work:
                        work.append(callee)
        if start not in RETURNS:
            if returned:
                incidental[start] = returned
            continue
        if summaries.get(start, frozenset()) != returned:
            summaries[start] = returned
            if returned and start not in scanned:
                scanned.add(start)
                slots = relative_slots(image, {start}).get(start, [])
                refs, _ = references(image, code, {start, *slots})
                for rows in refs.values():
                    for row in rows:
                        caller = int(row['fde'], 16)
                        callers.setdefault(start, set()).add(caller)
                        if caller not in entries:
                            entries[caller] = {}
            for caller in sorted(callers.get(start, ())):
                if caller not in work:
                    work.append(caller)
    return results, entries, summaries, untracked, runs, incidental


def tls_census(image, code):
    """Every 4-byte field in .text equal to -0x4a8..-0x499 with the instruction (if any) that holds it."""
    textva, text = image.text_bytes()
    fields = []
    for disp in TP_SPAN:
        needle = (disp & 0xffffffff).to_bytes(4, 'little')
        at = text.find(needle)
        while at >= 0:
            fields.append((textva + at, disp))
            at = text.find(needle, at + 1)
    decoded = []
    for field, disp in sorted(fields):
        try:
            start, insn = code.covering(field)
        except x.EvidenceError:
            decoded.append((field, disp, None, None, None))
            continue
        operand = None
        if insn is not None:
            for op in insn.operands:
                if op.type == X86_OP_MEM and signed(op.mem.disp & ((1 << 64) - 1)) == disp:
                    operand = op
                if op.type == X86_OP_IMM and signed(op.imm & ((1 << 64) - 1)) == disp:
                    operand = op
        decoded.append((field, disp, start, insn, operand))
    return decoded


def events_of(results):
    for start in sorted(results):
        records, _ = results[start]
        for at in sorted(records):
            for event in records[at]:
                yield start, event


def base_writes(code, results):
    """[fde, insn, text] of every recorded box write that covers any byte of the 8-byte base at +0x150
    (bytes +0x150..+0x157).

    The test is an overlap: a write that starts below +0x150 and reaches into it, or starts inside it,
    counts. A write counts whether or not it is also classified as a read ('RW': Capstone 5.0.7 marks
    the memory operand of some VEX stores as read, see access()). census() fills facts['base_writers']
    with this function and controls 1, 2, 6, 7 and 8 use it, so the controls measure the rule that
    check() relies on."""
    out = []
    for start, event in events_of(results):
        if event[0] != 'mem':
            continue
        _, at, what, off, size, acc = event
        if what == 'box' and 'W' in acc and off is not None and off < BASE + 8 and off + size > BASE:
            insns, index, _, _ = code.sweep(start)
            out.append([h(start), h(at), text_of(insns[index[at]])])
    return out


def merge_ranges(rows):
    """Collapse (offset, size) pairs into sorted byte ranges."""
    spans = sorted((off, off + size) for off, size in rows)
    out = []
    for lo, hi in spans:
        if out and lo <= out[-1][1]:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return ['+%#x..+%#x' % (lo, hi) for lo, hi in out]


def incidental_references(image, code, functions):
    """Every reference to a function that can return with the box left in RAX, and whether the
    instruction after each call overwrites RAX without reading it (the left-over value is then dead)."""
    out = {}
    for fn in sorted(functions):
        slots = relative_slots(image, {fn}).get(fn, [])
        refs, _ = references(image, code, {fn} | set(slots))
        rows = []
        for target in sorted(refs):
            for row in refs[target]:
                at = int(row['insn'], 16)
                insns, index, _, _ = code.sweep(int(row['fde'], 16))
                insn = insns[index[at]]
                after = insns[index[at] + 1] if insn.mnemonic == 'call' and index[at] + 1 < len(insns) else None
                killed = None
                if after is not None:
                    read, written = after.regs_access()
                    killed = 'rax' in {code.reg(r) for r in written} and 'rax' not in {code.reg(r) for r in read}
                rows.append([row['fde'], row['insn'], row['text'], None if after is None else text_of(after), killed])
        out[h(fn)] = {'slots': [h(v) for v in slots], 'references': rows}
    return out


def census(image, code):
    facts = {}
    functions = set(HELPERS)
    slots = relative_slots(image, functions)
    facts['relative_slots'] = {HELPERS[k]: [h(s) for s in v] for k, v in sorted(slots.items())}
    names = dict(HELPERS)
    for fn, ss in slots.items():
        for s in ss:
            names[s] = 'slot:' + HELPERS[fn]
    targets = set(functions) | {s for v in slots.values() for s in v}
    refs, rejected = references(image, code, targets)
    facts['references'] = {names[t]: refs.get(t, []) for t in sorted(targets, key=lambda t: names[t])}
    facts['rejected_byte_matches'] = {names[t]: len(v) for t, v in sorted(rejected.items(), key=lambda kv: names[kv[0]])}
    facts['raw_pointers_outside_text_and_rela'] = [[s, h(a), h(v)] for s, a, v in raw_pointers(image, functions)]
    lazy = []
    for row in refs.get(LAZY, []):
        at = int(row['insn'], 16)
        insns, index, _, _ = code.sweep(int(row['fde'], 16))
        lazy.append({'call': row['insn'], 'fde': row['fde'], 'previous': text_of(insns[index[at] - 1])})
    facts['lazy_init_calls'] = lazy
    counter = []
    for row in refs.get(FORK_COUNTER, []):
        start, insn = code.covering(int(row['insn'], 16))
        op = [o for o in insn.operands if o.type == X86_OP_MEM][0]
        counter.append({'insn': row['insn'], 'fde': row['fde'], 'access': access(insn, list(insn.operands).index(op), op),
                        'text': row['text']})
    facts['fork_counter_references'] = counter

    decoded = tls_census(image, code)
    roots = sorted({start for _, _, start, insn, op in decoded if op is not None})
    results, entries, summaries, untracked, runs, incidental = analyse(code, image, roots)
    tls_events = {}
    for start, event in events_of(results):
        if event[0] == 'tls-lea' or (event[0] == 'mem' and event[2] == 'tp'):
            tls_events.setdefault(event[1], set()).add(event[0])
    classes, tls_rows = collections.Counter(), []
    for field, disp, start, insn, operand in decoded:
        if operand is None:
            classes['byte match inside another field or instruction'] += 1
            continue
        fs = operand.type == X86_OP_MEM and operand.mem.segment == X86_REG_FS
        if fs:
            kind = 'fs operand'
        elif insn.address in tls_events:
            kind = 'thread-pointer relative'
        else:
            kind = 'other base'
        classes[kind] += 1
        if kind != 'other base':
            tls_rows.append([h(insn.address), h(disp & ((1 << 64) - 1)), h(start), kind, text_of(insn)])
        else:
            base = insn.reg_name(operand.mem.base) if operand.type == X86_OP_MEM and operand.mem.base else 'imm'
            classes['other base: %s' % base] += 1
    facts['tls_fields'] = dict(sorted(classes.items()))
    facts['tls_slot_instructions'] = tls_rows
    facts['tls_slot_fdes'] = sorted({row[2] for row in tls_rows})

    facts['dataflow'] = {'roots': len(roots), 'runs': runs, 'fdes': len(results),
                         'incomplete_sweeps': sorted(h(s) for s, (_, ok) in results.items() if not ok)}
    rows, users, unknown_writes, live_jumps, rsp, escapes, uses = [], {}, [], [], [], [], []
    for start, event in events_of(results):
        kind = event[0]
        insns, index, _, _ = code.sweep(start)
        if kind == 'mem':
            _, at, what, off, size, acc = event
            text = text_of(insns[index[at]])
            rows.append([h(start), h(at), what, 'var' if off is None else h(off & ((1 << 64) - 1)) if what == 'tp'
                         else ('var' if off is None else h(off)), str(size), acc, text])
            if what == 'tp':
                continue
            user = users.setdefault(h(start), {'writes': [], 'reads': [], 'write_insns': [], 'passes': []})
            if what != 'box':
                user.setdefault('other', []).append([h(at), what, acc])
                continue
            if 'W' in acc:
                if off is None:
                    unknown_writes.append([h(start), h(at), text])
                else:
                    user['writes'].append((off, size))
                    user['write_insns'].append(h(at))
            if 'R' in acc and off is not None:
                user['reads'].append((off, size))
        elif kind == 'call' and event[4]:
            _, at, target, slot, args, symbol = event
            tracked = {k: v for k, v in args.items() if any(t in ('box', 'ref') for t, _ in v)}
            if tracked:
                users.setdefault(h(start), {'writes': [], 'reads': [], 'write_insns': [], 'passes': []})['passes'].append(
                    [h(at), symbol or (h(target) if target is not None else 'indirect'),
                     {k: [[t, 'var' if o is None else h(o)] for t, o in v] for k, v in sorted(tracked.items())}])
        elif kind == 'indirect-jump' and event[3]:
            live_jumps.append([h(start), h(event[1]), event[3]])
        elif kind == 'rsp':
            rsp.append([h(start), h(event[1]), event[2]])
        elif kind == 'escape':
            escapes.append([h(start), h(event[1]), [list(v) for v in event[2]],
                            event[3] if isinstance(event[3], str) else [list(v) for v in event[3]]])
        elif kind == 'use':
            uses.append([h(start), h(event[1]), event[2]])
    for user in users.values():
        user['writes'] = merge_ranges(user['writes'])
        user['reads'] = merge_ranges(user['reads'])
        user['write_insns'] = sorted(set(user['write_insns']))
    facts['box_users'] = {k: users[k] for k in sorted(users, key=lambda v: int(v, 16))}
    facts['entry_states'] = {h(k): {r: sorted([t, 'var' if o is None else h(o)] for t, o in v)
                                    for r, v in sorted(e.items())}
                             for k, e in sorted(entries.items()) if e}
    facts['return_summaries'] = {h(k): sorted([t, h(o)] for t, o in v) for k, v in sorted(summaries.items())}
    facts['incidental_returns'] = {h(k): sorted([t, h(o)] for t, o in v) for k, v in sorted(incidental.items())}
    facts['incidental_return_references'] = incidental_references(image, code, incidental)
    facts['untracked_callees_with_tracked_args'] = [
        [h(a), h(b), c, {k: sorted([t, 'var' if o is None else h(o)] for t, o in vals) for k, vals in d.items()}]
        for a, b, c, d in untracked]
    facts['base_writers'] = base_writes(code, results)
    facts['box_writes_at_unknown_offsets'] = unknown_writes
    facts['indirect_jumps_with_live_values'] = live_jumps
    facts['rsp_changes_with_live_values'] = rsp
    facts['escapes'] = escapes
    facts['other_value_uses'] = uses
    return facts, rows, results, entries


def check(facts):
    """The census statements this packet makes; each must hold on the derived facts."""
    refs = facts['references']
    lazy_fdes = sorted({r['fde'] for r in refs['lazy_init']})
    if not (len(refs['lazy_init']) == 9 and len(lazy_fdes) == 9):
        raise AssertionError(refs['lazy_init'])
    if not (all(row['previous'] == 'xor esi, esi' for row in facts['lazy_init_calls'])):
        raise AssertionError()
    if not (set(facts['tls_slot_fdes']) == set(lazy_fdes)):
        raise AssertionError((facts['tls_slot_fdes'], lazy_fdes))
    rows = facts['tls_slot_instructions']
    if not (len(rows) == 24 and {r[1] for r in rows} == {h(TP_BOX & ((1 << 64) - 1)), h(TP_STATE & ((1 << 64) - 1))}):
        raise AssertionError()
    if not ({r[4].split(',')[0] for r in rows if r[3] == 'fs operand'} == {'cmp byte ptr fs:[0xfffffffffffffb60]'}):
        raise AssertionError()
    other = {k.split(': ')[1] for k in facts['tls_fields'] if k.startswith('other base: ')}
    if not (other <= {'rbp', 'rip'}):
        raise AssertionError(other)
    if not (facts['raw_pointers_outside_text_and_rela'] == []):
        raise AssertionError()
    if not (refs['getter'] == [] and len(refs['slot:getter']) == 2):
        raise AssertionError()
    writers = [r for r in facts['fork_counter_references'] if 'W' in r['access']]
    if not ([w['insn'] for w in writers] == [h(FORK_HANDLER)]):
        raise AssertionError(writers)
    if not (facts['base_writers'] == [[h(LAZY), '0x5bb952c', 'mov qword ptr [rax + 0x150], 0x10000']]):
        raise AssertionError(facts['base_writers'])
    if not (facts['box_writes_at_unknown_offsets'] == []):
        raise AssertionError()
    if not (facts['indirect_jumps_with_live_values'] == []):
        raise AssertionError()
    if not (facts['dataflow']['incomplete_sweeps'] == []):
        raise AssertionError()
    for fn, info in facts['incidental_return_references'].items():
        if not (info['slots'] == []):
            raise AssertionError((fn, info))
        for fde, at, text, after, killed in info['references']:
            if not (killed is True or (fn == h(DTOR) and at == h(DTOR_LEA))):
                raise AssertionError((fn, at, text, after))
    users = {k for k, v in facts['box_users'].items() if v['writes'] or v['reads']}
    if not (len(users) == 26):
        raise AssertionError(sorted(users))
    windows = {k for k, v in facts['box_users'].items() if '+0x110..+0x118' in v['writes']}
    if not (windows == {h(v) for v in WINDOWS}):
        raise AssertionError(sorted(windows))
    if not ({r['fde'] for r in refs['slot:reseed']} == windows):
        raise AssertionError()
    if not ({r['fde'] for r in refs['fork_counter'] if r['text'].startswith('mov')} == windows):
        raise AssertionError()


def controls(image, lsda, entries):
    """Byte patches that must change the census, re-derived on patched copies of the image.

    A patched copy shares the section and FDE tables of the pinned image (no patch touches them). The
    base-writer controls (1, 2, 6, 7, 8) report the writers that base_writes() finds in the patched FDE.
    The patched writes of controls 1, 2, 6 and 7 are pure writes ('W'); control 8's is classified 'RW'."""
    out = []

    def writers(code, start, records, complete):
        return [w[1] for w in base_writes(code, {start: (records, complete)})]

    def patched(va, old, new):
        at = image.offset(va)
        if not (bytes(image.blob[at:at + len(old)]) == old):
            raise AssertionError((h(va), bytes(image.blob[at:at + len(old)]).hex()))
        blob = bytearray(image.blob)
        blob[at:at + len(old)] = new
        clone = copy.copy(image)
        clone.blob = bytes(blob)
        return clone

    # 1. a window store to +0x158 retargeted to +0x150 becomes a second base writer
    img = patched(0x15013d8 + 3, bytes([0x58]), bytes([0x50]))
    code = Code(img, lsda)
    records, complete = Flow(code, {LAZY: frozenset({('tp', TP_BOX)})}).run(0x1501360, {})
    out.append(['0x15013db 58->50 (store +0x158 -> +0x150)', 'base writers in 0x1501360',
                writers(code, 0x1501360, records, complete)])
    # 2. the constructor's base store moved to +0x148 (8 bytes, ends at +0x150) leaves no base writer
    img = patched(0x5bb952c + 3, bytes([0x50]), bytes([0x48]))
    code = Code(img, lsda)
    records, complete = Flow(code, {}).run(LAZY, {'rdi': frozenset({('tp', TP_BOX)})})
    out.append(['0x5bb952f 50->48 (constructor base store -> +0x148)', 'base writers in 0x5bb9340',
                writers(code, LAZY, records, complete)])
    # 3. a consumer that no longer receives the handle: 0x4e36fed mov rdx, rsp -> mov rdx, rbx
    img = patched(0x4e36fed, bytes.fromhex('4889e2'), bytes.fromhex('4889da'))
    code = Code(img, lsda)
    records, _ = Flow(code, {LAZY: frozenset({('tp', TP_BOX)})}).run(0x4e36fb0, {})
    passed = [e for ev in records.values() for e in ev if e[0] == 'call' and e[2] == 0x5a8a610 and e[4]]
    out.append(['0x4e36fed 4889e2->4889da (mov rdx, rsp -> mov rdx, rbx)', 'handle passes to 0x5a8a610', len(passed)])
    # 4. one lazy-init call retargeted by one byte drops out of the RIP-relative census
    img = patched(0x15622b3, bytes([0x89]), bytes([0x88]))
    refs, _ = references(img, Code(img, lsda), {LAZY})
    out.append(['0x15622b3 89->88 (call 0x5bb9340 -> 0x5bb933f)', 'lazy-init references', len(refs.get(LAZY, []))])
    # 5. Capstone's own access flag misses the movups store at 0x5bb950b; the operand-0 rule catches it
    code = Code(image, lsda)
    start, insn = code.covering(0x5bb950b)
    op = insn.operands[0]
    out.append(['none (0x5bb950b movups xmmword ptr [rax + 0x118], xmm0)', 'Capstone write flag / packet rule',
                '%d/%d' % (bool(op.access & CS_AC_WRITE), 'W' in access(insn, 0, op))])
    # 6. a write that starts below the base and reaches only its first byte: the reseed's 16-byte store at
    #    box +0x140 (r14 = box + 0x120, the census entry state) moved to +0x141 covers bytes +0x141..+0x150;
    #    an exact-start rule (off == BASE) or a stricter end test (off + size > BASE + 1) misses it
    img = patched(0x5bb998b + 4, bytes([0x20]), bytes([0x21]))
    code = Code(img, lsda)
    records, complete = Flow(code, {}).run(RESEED, entries[RESEED])
    out.append(['0x5bb998f 20->21 (reseed 16-byte store [r14 + 0x20] -> [r14 + 0x21], box +0x140 -> +0x141)',
                'base writers in 0x5bb9850', writers(code, RESEED, records, complete)])
    # 7. a write that starts at the base's last byte: the window's 8-byte store moved to +0x157 covers
    #    bytes +0x157..+0x15e; a rule that needs off <= BASE or off < BASE + 7 misses it
    img = patched(0x15013d8 + 3, bytes([0x58]), bytes([0x57]))
    code = Code(img, lsda)
    records, complete = Flow(code, {LAZY: frozenset({('tp', TP_BOX)})}).run(0x1501360, {})
    out.append(['0x15013db 58->57 (store +0x158 -> +0x157)', 'base writers in 0x1501360',
                writers(code, 0x1501360, records, complete)])
    # 8. an RW-classified write that reaches the base. Capstone 5.0.7 marks the memory operand of the VEX
    #    store 0x5bbb572 vmovdqa xmmword ptr [rdi + 0x20], xmm1 (c5 f9 7f 4f 20) as read, so access() gives
    #    'RW'. Moved to [rdi + 0x21] (rdi = box + 0x120, the census entry state of 0x5bbb030) it covers
    #    bytes +0x141..+0x150; a rule that counts only pure writes (acc == 'W') misses it. The assertion
    #    keeps the control meaningful: the patched record must still be the RW row at +0x141.
    img = patched(0x5bbb572 + 4, bytes([0x20]), bytes([0x21]))
    code = Code(img, lsda)
    records, complete = Flow(code, {}).run(0x5bbb030, entries[0x5bbb030])
    moved = [e[2:] for e in records.get(0x5bbb572, []) if e[0] == 'mem']
    if not (moved == [('box', 0x141, 16, 'RW')]):
        raise AssertionError(moved)
    out.append(['0x5bbb576 20->21 (16-byte RW store [rdi + 0x20] -> [rdi + 0x21], box +0x140 -> +0x141)',
                'base writers in 0x5bbb030', writers(code, 0x5bbb030, records, complete)])
    return out


EXPECTED_CONTROLS = [['0x15013d8'], [], 0, 8, '0/1', ['0x5bb998b'], ['0x15013d8'], ['0x5bbb572']]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='regenerate verification.json and rows.tsv')
    args = parser.parse_args()
    image = x.load_image()
    code = Code(image)
    facts, rows, _, entries = census(image, code)
    check(facts)
    facts['controls'] = controls(image, code.lsda, entries)
    if not ([c[2] for c in facts['controls']] == EXPECTED_CONTROLS):
        raise AssertionError(facts['controls'])
    document = {
        'binary': {'path': 'artifacts/node/115/hl-node', 'sha256': x.SHA256, 'bytes': len(image.blob)},
        'tools': {'capstone': CAPSTONE, 'python': '%d.%d.%d' % sys.version_info[:3]},
        'method': __doc__.strip().splitlines()[0],
        'facts': facts,
    }
    header = ['fde', 'insn', 'kind', 'offset', 'size', 'access', 'text']
    table = '\t'.join(header) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)
    rendered = json.dumps(document, indent=1, sort_keys=True) + '\n'
    if args.write:
        (PACKET / 'verification.json').write_text(rendered)
        (PACKET / 'rows.tsv').write_text(table)
    recorded = (PACKET / 'verification.json').read_text()
    if json.loads(recorded)['facts'] != json.loads(rendered)['facts']:
        raise SystemExit('verification.json differs from the re-derived census')
    if (PACKET / 'rows.tsv').read_text() != table:
        raise SystemExit('rows.tsv differs from the re-derived census')
    print('census ok: %d box-access rows, %d FDEs analysed, base writers %s' % (
        len(rows), facts['dataflow']['fdes'], [w[1] for w in facts['base_writers']]))


if __name__ == '__main__':
    main()
