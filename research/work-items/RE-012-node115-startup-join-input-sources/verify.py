#!/usr/bin/env python3
"""RE-012 node #115: sources of the inputs of the gossip startup join.

Re-derives every claim of the packet README from the pinned ELF: where the
startup poll function 0x2ad7140 obtains the expected height +0x460, expected
chain byte +0x959, expected digest +0x508 (with +0x4e8, the peer vector
+0x448 and the hash record +0x468), and which thread owns the join handle
stored at +0x578..+0x590.

Method: forward pointer/constant propagation over the normal-flow CFG of a
function (jump tables resolved and bounded), then backward reaching
definitions for registers, frame slots and fields of the polled future.
Fields of the future persist across polls, so their walks cross suspension
points: entering resume arm k continues from the instruction that sets
state k before the single suspend store. The constructor 0x2af45f0, the
GossipConfigInner Debug formatter 0x5656a20, the thread spawn path and the
thread body are checked with the same engine or as exact straight-line bytes.

Static only: the target is read as bytes and decoded with Capstone. It is
never executed or emulated.

    python3 research/work-items/RE-012-node115-startup-join-input-sources/verify.py
    python3 .../verify.py --write   # regenerate records.json (deterministic)
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents  # noqa: E402  repository .eh_frame parser

TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RECORDS = HERE / 'records.json'

POLL, POLL_END = 0x2ad7140, 0x2adce3a          # gossip startup future poll (FDE)
CTOR, CTOR_END = 0x2af45f0, 0x2af652a          # mode-2 child future poll that first polls it (FDE)
DEBUG_FMT = 0x5656a20                          # GossipConfigInner Debug formatter
SPAWN, SPAWN_END = 0x2d46f90, 0x2d4770e        # thread spawn helper called at 0x2ad8f28
MAIN, MAIN_END = 0x2dd68b0, 0x2dd6ab8          # boxed thread main (call_once of vtable 0x64512a0)
BODY, BODY_END = 0x4d99190, 0x4d99275          # user closure run by the thread
LEAF, LEAF_END = 0x5c84210, 0x5c842d6          # callee summarized as writing only through rdi
UNWIND_RESUME = 0x63f0a50                      # _Unwind_Resume PLT stub
MEMCPY_SLOT = 0x64df508                        # GLOB_DAT memcpy
DISPATCH = 0x2ad718a                           # state dispatch jump of the poll function
SUSPEND_STORE = 0x2adbdf3                      # mov byte [rbx+0x58], al (the only state write)
RET = 0x2adbe07


class Fail(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Fail(msg)


def h(v):
    return f'{v:#x}'


# ---------------------------------------------------------------- ELF access
class Elf:
    def __init__(self, data):
        self.data = data
        need(data[:6] == b'\x7fELF\x02\x01', 'not ELF64 LE')
        phoff = struct.unpack_from('<Q', data, 32)[0]
        phentsize, phnum = struct.unpack_from('<HH', data, 54)
        self.loads = []
        for i in range(phnum):
            p_type, _, p_off, p_va, _, p_filesz, _, _ = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
            if p_type == 1:
                self.loads.append((p_va, p_off, p_filesz))
        shoff = struct.unpack_from('<Q', data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 58)
        rows = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
        strtab = rows[shstrndx]
        table = data[strtab[4]:strtab[4] + strtab[5]]
        self.secs = {}
        for row in rows:
            self.secs[table[row[0]:table.index(b'\0', row[0])].decode()] = row
        self.relative, self.globdat = {}, {}
        rela = self.secs['.rela.dyn']
        for pos in range(rela[4], rela[4] + rela[5], 24):
            r_off, info, addend = struct.unpack_from('<QQq', data, pos)
            kind, sym = info & 0xffffffff, info >> 32
            if kind == 8:
                need(r_off not in self.relative, f'duplicate RELATIVE {r_off:#x}')
                self.relative[r_off] = addend
            elif kind == 6:
                self.globdat[r_off] = sym
        self.jumpslot = {}
        plt = self.secs['.rela.plt']
        for pos in range(plt[4], plt[4] + plt[5], 24):
            r_off, info, _ = struct.unpack_from('<QQq', data, pos)
            if info & 0xffffffff == 7:
                self.jumpslot[r_off] = info >> 32

    def off(self, va, n=1):
        hits = [o + va - v for v, o, size in self.loads if v <= va and va + n <= v + size]
        need(len(hits) == 1, f'VA {va:#x} is not uniquely file-backed')
        return hits[0]

    def read(self, va, n):
        o = self.off(va, n)
        return self.data[o:o + n]

    def section_of(self, va):
        for name, row in self.secs.items():
            if row[3] and row[3] <= va < row[3] + row[5]:
                return name
        return None

    def dynsym_name(self, index):
        sym, dstr = self.secs['.dynsym'], self.secs['.dynstr']
        name = struct.unpack_from('<I', self.data, sym[4] + 24 * index)[0]
        start = dstr[4] + name
        return self.data[start:self.data.index(b'\0', start)].decode()

    def relocated(self, va):
        need(va in self.relative, f'{va:#x} has no R_X86_64_RELATIVE relocation')
        return self.relative[va]

    def plt_name(self, va):
        stub = self.read(va, 6)
        need(stub[:2] == b'\xff\x25', f'{va:#x} is not a PLT stub')
        slot = va + 6 + struct.unpack('<i', stub[2:])[0]
        need(slot in self.jumpslot, f'PLT slot {slot:#x} has no JUMP_SLOT relocation')
        return self.dynsym_name(self.jumpslot[slot])


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def decode(elf, lo, hi):
    code = elf.read(lo, hi - lo)
    insns, pos = {}, lo
    for insn in MD.disasm(code, lo):
        need(insn.address == pos, f'decode gap at {pos:#x}')
        insns[insn.address] = insn
        pos += insn.size
    need(pos == hi, f'linear decode of [{lo:#x},{hi:#x}) stopped at {pos:#x}')
    return insns


def rip_target(insn, op):
    return insn.address + insn.size + op.mem.disp


CANON = {}
for full, subs in {'rax': 'eax ax al ah', 'rbx': 'ebx bx bl bh', 'rcx': 'ecx cx cl ch', 'rdx': 'edx dx dl dh',
                   'rsi': 'esi si sil', 'rdi': 'edi di dil', 'rbp': 'ebp bp bpl', 'rsp': 'esp sp spl'}.items():
    for name in [full] + subs.split():
        CANON[name] = full
for n in range(8, 16):
    for suffix in ('', 'd', 'w', 'b'):
        CANON[f'r{n}{suffix}'] = f'r{n}'
for n in range(16):
    CANON[f'xmm{n}'] = f'xmm{n}'
CALLER_SAVED = ['rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'] + [f'xmm{n}' for n in range(16)]
ARG_REGS = ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
READ_ONLY = {'cmp', 'test', 'push', 'bt', 'ucomisd', 'ucomiss', 'comisd', 'comiss', 'nop', 'call', 'jmp',
             'prefetcht0', 'prefetcht1', 'prefetcht2', 'prefetchnta', 'pcmpeqb'}
HIGH8 = {'ah', 'bh', 'ch', 'dh'}
GPR = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
PTR = ('SP', 'F', 'O')      # pointer spaces: the frame, the polled future, the outer (constructor) future
CAP = 8


def canon(insn, reg):
    return CANON.get(insn.reg_name(reg))


def stores(insn):
    """Memory operands the instruction may write (Capstone write flag, or operand 0 of a non-read-only op)."""
    out = []
    for n, op in enumerate(insn.operands):
        if op.type != x86.X86_OP_MEM or insn.mnemonic == 'lea':
            continue
        if op.access & capstone.CS_AC_WRITE or (n == 0 and insn.mnemonic not in READ_ONLY):
            out.append(op)
    return out


def text(insn):
    return f'{h(insn.address)} {insn.mnemonic} {insn.op_str}'.strip()


MOVES = {'mov', 'movups', 'movaps', 'movdqu', 'movdqa', 'movupd', 'movapd', 'movq', 'movd', 'movss', 'movsd'}


def plain_store(insn):
    """A move whose destination (operand 0) is memory: the value written is operand 1 itself."""
    ops = insn.operands
    return insn.mnemonic in MOVES and len(ops) == 2 and ops[0].type == x86.X86_OP_MEM


def store_source(insn):
    """What a store writes, as decoded: the register or immediate of a plain move, else the instruction."""
    if plain_store(insn):
        src, size = insn.operands[1], insn.operands[0].size
        if src.type == x86.X86_OP_REG:
            return insn.reg_name(src.reg)
        if src.type == x86.X86_OP_IMM:
            return h(src.imm & ((1 << (8 * size)) - 1))
    return f'{insn.mnemonic} {insn.op_str}'


def use_role(insn, reg):
    """How the instruction at a hop's use site consumes canonical register reg, or None.

    A plain store must write reg itself ('stored value'); a call must receive it in an argument
    register; any other instruction must read it (Capstone read set), as an address part or operand."""
    if plain_store(insn):
        src = insn.operands[1]
        return 'stored value' if src.type == x86.X86_OP_REG and canon(insn, src.reg) == reg else None
    if insn.mnemonic == 'call':
        return 'call argument' if reg in ARG_REGS else None
    if reg not in {canon(insn, r) for r in insn.regs_access()[0]}:
        return None
    for op in insn.operands:
        if op.type == x86.X86_OP_MEM and op.mem.base and canon(insn, op.mem.base) == reg:
            return 'address base'
        if op.type == x86.X86_OP_MEM and op.mem.index and canon(insn, op.mem.index) == reg:
            return 'address index'
    return 'register operand'


def exact(elf, va, hexbytes, what):
    raw = bytes.fromhex(hexbytes)
    need(elf.read(va, len(raw)) == raw, f'bytes at {va:#x}: {what}')
    return {'va': h(va), 'bytes': hexbytes, 'meaning': what}


def join(a, b):
    if a is None or b is None:
        return None
    u = a | b
    return u if len(u) <= CAP else None


# ---------------------------------------------------------------- flow engine
class Flow:
    """Normal-flow CFG of one FDE with forward value propagation and backward reaching definitions.

    Abstract values are small sets of (space, offset): ('SP', k) frame addresses, ('F', k)/('O', k)
    addresses inside the object passed in a register at entry, ('imm', v), ('slot', got_va),
    ('addr', va) and ('ret', call_site); None is unknown. Landing pads (entered only by unwinding)
    and alignment padding are never reached from the entry and are excluded from every walk."""

    def __init__(self, elf, lo, hi, entry):
        self.elf, self.lo, self.hi = elf, lo, hi
        self.insns = decode(elf, lo, hi)
        self.order = sorted(self.insns)
        self.index = {a: n for n, a in enumerate(self.order)}
        self.summaries = {}
        self.extents = {}
        self.selectors = {}
        self.tables = self._tables()
        self.succ, self.pred = {}, {}
        for a in self.order:
            s = self._successors(a)
            self.succ[a] = s
            for t in s:
                self.pred.setdefault(t, []).append(a)
        self.entry = entry
        self.state = self._propagate()

    def _successors(self, a):
        i = self.insns[a]
        m = i.mnemonic
        if m in ('ret', 'ud2', 'int3', 'hlt'):
            return []
        if m == 'call' and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm == UNWIND_RESUME:
            return []
        if m == 'jmp':
            op = i.operands[0]
            if op.type == x86.X86_OP_IMM:
                need(op.imm in self.insns, f'jump out of the FDE at {h(a)}')
                return [op.imm]
            need(a in self.tables, f'indirect jump without a table at {h(a)}')
            return list(self.tables[a][1])
        if i.group(capstone.CS_GRP_JUMP):
            need(i.operands[0].imm in self.insns, f'branch out of the FDE at {h(a)}')
            return [i.operands[0].imm, a + i.size]
        return [a + i.size]

    def _tables(self):
        bases = {}
        for j in self.order:
            i = self.insns[j]
            if i.mnemonic != 'jmp' or i.operands[0].type == x86.X86_OP_IMM:
                continue
            need(i.operands[0].type == x86.X86_OP_REG, f'indirect jump {h(j)} is not through a register')
            base = None
            for k in range(self.index[j] - 1, max(self.index[j] - 7, -1), -1):
                p = self.insns[self.order[k]]
                if p.mnemonic == 'lea' and p.operands[1].mem.base == x86.X86_REG_RIP:
                    base = rip_target(p, p.operands[1])
                    break
            need(base is not None, f'no table base before {h(j)}')
            need(any(self.insns[self.order[k]].mnemonic == 'movsxd' for k in range(self.index[j] - 3, self.index[j])),
                 f'no movsxd before {h(j)}')
            bases[j] = base
        # Each function's tables are contiguous in .rodata: a table ends where the next one begins.
        starts = sorted(set(bases.values()))
        out = {}
        for j, base in bases.items():
            later = [b for b in starts if b > base]
            limit = (later[0] - base) // 4 if later else 512
            targets = []
            while len(targets) < limit:
                t = base + struct.unpack('<i', self.elf.read(base + 4 * len(targets), 4))[0]
                if t not in self.insns:
                    break
                targets.append(t)
            need(targets, f'empty table at {h(base)}')
            out[j] = (base, targets)
        return out

    def _initial(self):
        regs = {r: None for r in GPR}
        regs.update({k: frozenset([v]) for k, v in self.entry.items()})
        return (regs, {})

    def val(self, st, insn, reg):
        r = canon(insn, reg)
        if r == 'rsp':
            return frozenset([('SP', 0)])
        return st[0].get(r)

    def addr_vals(self, st, insn, op):
        mem = op.mem
        if mem.base == x86.X86_REG_RIP:
            return frozenset([('G', rip_target(insn, op))])
        if mem.base == 0:
            return None
        base = self.val(st, insn, mem.base)
        if base is None:
            return None
        if mem.index != 0:
            idx = self.val(st, insn, mem.index)
            if idx is None or any(v[0] != 'imm' for v in idx):
                return None
            out = {(b[0], b[1] + mem.disp + v[1] * mem.scale) for b in base if b[0] in PTR for v in idx}
        else:
            out = {(b[0], b[1] + mem.disp) for b in base if b[0] in PTR}
        if not out or any(b[0] not in PTR for b in base):
            return None if not out else frozenset(out | {('?', 0)})
        return frozenset(out)

    def memcpy_args(self, st):
        dst, src, n = st[0].get('rdi'), st[0].get('rsi'), st[0].get('rdx')
        if n is not None and len(n) == 1 and next(iter(n))[0] == 'imm':
            return dst, src, next(iter(n))[1]
        return dst, src, None       # not a constant length: unbounded above the destination

    def call_kind(self, st, insn):
        op = insn.operands[0]
        if op.type == x86.X86_OP_IMM:
            return ('direct', op.imm)
        if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            t = rip_target(insn, op)
            return ('memcpy', t) if t == MEMCPY_SLOT else ('slot', t)
        if op.type == x86.X86_OP_REG:
            v = self.val(st, insn, op.reg)
            if v and all(x == ('slot', MEMCPY_SLOT) for x in v):
                return ('memcpy', MEMCPY_SLOT)
            return ('reg', None)
        return ('other', None)

    def _transfer(self, a, st):
        i = self.insns[a]
        regs, slots = dict(st[0]), dict(st[1])
        m = i.mnemonic
        ops = i.operands

        def kill_slots(lo, n):
            for k in [k for k in slots if k < lo + n and lo < k + 8]:
                del slots[k]

        def set_reg(op, value):
            r = canon(i, op.reg)
            if r is None or r == 'rsp' or r.startswith('xmm'):
                return
            regs[r] = value if op.size == 8 or (value is not None and all(v[0] == 'imm' for v in value)) else None

        if m == 'call':
            if self.call_kind(st, i)[0] == 'memcpy':
                dst, _, n = self.memcpy_args(st)
                for sp, off in dst or ():
                    if sp == 'SP':
                        kill_slots(off, n if n is not None else 1 << 40)
            for r in CALLER_SAVED:
                if r in regs:
                    regs[r] = None
            regs['rax'] = frozenset([('ret', a)])
            return (regs, slots)
        for op in stores(i):
            av = self.addr_vals(st, i, op)
            if av is None:
                continue
            for sp, off in av:
                if sp == 'SP':
                    kill_slots(off, op.size)
            if m == 'mov' and op.size == 8 and len(av) == 1 and next(iter(av))[0] == 'SP' and ops[0].type == x86.X86_OP_MEM:
                src, off = ops[1], next(iter(av))[1]
                if src.type == x86.X86_OP_REG:
                    v = self.val(st, i, src.reg)
                    if v is not None:
                        slots[off] = v
                elif src.type == x86.X86_OP_IMM:
                    slots[off] = frozenset([('imm', src.imm & (2 ** 64 - 1))])
        written = {canon(i, r) for r in i.regs_access()[1]} - {None, 'rsp', 'rflags'}
        if m == 'lea':
            dst, src = ops
            if src.mem.base == x86.X86_REG_RIP:
                set_reg(dst, frozenset([('addr', rip_target(i, src))]))
            else:
                av = self.addr_vals(st, i, src)
                set_reg(dst, av if av is not None and all(v[0] in PTR for v in av) else None)
            return (regs, slots)
        if m == 'xor' and len(ops) == 2 and ops[0].type == ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
            set_reg(ops[0], frozenset([('imm', 0)]))
            return (regs, slots)
        if m in ('mov', 'movabs') and ops[0].type == x86.X86_OP_REG:
            src = ops[1]
            if src.type == x86.X86_OP_IMM:
                set_reg(ops[0], frozenset([('imm', src.imm & ((1 << (8 * ops[0].size)) - 1))]))
            elif src.type == x86.X86_OP_REG:
                set_reg(ops[0], self.val(st, i, src.reg))
            elif src.mem.base == x86.X86_REG_RIP:
                set_reg(ops[0], frozenset([('slot', rip_target(i, src))]))
            else:
                av = self.addr_vals(st, i, src)
                v = None
                if src.size == 8 and av is not None and len(av) == 1 and next(iter(av))[0] == 'SP':
                    v = slots.get(next(iter(av))[1])
                set_reg(ops[0], v)
            return (regs, slots)
        if m in ('add', 'sub') and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_IMM and ops[0].size == 8:
            v = self.val(st, i, ops[0].reg)
            d = ops[1].imm if m == 'add' else -ops[1].imm
            if v is not None and all(x[0] in PTR + ('imm',) for x in v):
                set_reg(ops[0], frozenset((x[0], (x[1] + d) & (2 ** 64 - 1) if x[0] == 'imm' else x[1] + d) for x in v))
            else:
                set_reg(ops[0], None)
            return (regs, slots)
        for r in written:
            if r in regs:
                regs[r] = None
        return (regs, slots)

    def _merge(self, x, y):
        regs = {r: join(x[0].get(r), y[0].get(r)) if r in x[0] and r in y[0] else None for r in set(x[0]) | set(y[0])}
        slots = {}
        for k in set(x[1]) & set(y[1]):
            v = join(x[1][k], y[1][k])
            if v is not None:
                slots[k] = v
        return (regs, slots)

    def _propagate(self):
        state = {self.lo: self._initial()}
        work, rounds = [self.lo], 0
        while work:
            rounds += 1
            need(rounds < 2_000_000, 'propagation does not converge')
            a = work.pop()
            out = self._transfer(a, state[a])
            for s in self.succ[a]:
                old = state.get(s)
                new = out if old is None else self._merge(old, out)
                if old is None or new != old:
                    state[s] = new
                    work.append(s)
        return state

    # ------------------------------------------------------------ queries
    def at(self, a, reg):
        need(a in self.state, f'{h(a)} is not on normal flow')
        return self.state[a][0].get(reg)

    def slot_at(self, a, off):
        need(a in self.state, f'{h(a)} is not on normal flow')
        return self.state[a][1].get(off)

    def preds(self, a):
        return [p for p in self.pred.get(a, ()) if p in self.state]

    def effect(self, a, space, lo, n):
        """How instruction a may write [space+lo, +n): None, ('store', a, off, size),
        ('memcpy', a, dst_off, size, src) or ('call', a, escaping args, kind)."""
        i = self.insns[a]
        st = self.state.get(a)
        if st is None:
            return None
        if i.mnemonic == 'call':
            kind = self.call_kind(st, i)
            if kind[0] == 'memcpy':
                dst, src, size = self.memcpy_args(st)
                if dst is None:
                    return None
                span = size if size is not None else 1 << 40
                hits = [(sp, off) for sp, off in dst if sp == space and off < lo + n and lo < off + span]
                if hits:
                    need(len(dst) == 1, f'memcpy at {h(a)} has several destinations')
                    return ('memcpy', a, hits[0][1], size, src)
                return None
            regs = self.summaries.get(kind[1], ARG_REGS) if kind[0] == 'direct' else ARG_REGS
            span = self.extents.get(kind[1]) if kind[0] == 'direct' else None
            esc = tuple(sorted((r, v[1]) for r in regs for v in (st[0].get(r) or ())
                               if v[0] == space and v[1] <= lo + n - 1 and (span is None or lo < v[1] + span)))
            return ('call', a, esc, kind) if esc else None
        for op in stores(i):
            av = self.addr_vals(st, i, op)
            if av is None:
                continue
            for sp, off in sorted(av):
                if sp == space and off < lo + n and lo < off + op.size:
                    # several possible addresses: a may-write that neither covers nor fixes a value;
                    # the decoded source operand travels with the writer so every record pins it
                    return ('store' if len(av) == 1 else 'maystore', a, off, op.size, store_source(i))
        return None

    def writes_reg(self, a, reg):
        i = self.insns[a]
        if i.mnemonic == 'call' and reg in CALLER_SAVED:
            return True
        return any(canon(i, r) == reg for r in i.regs_access()[1])

    def _reachable_back(self, a, fact):
        """Some backward path from a to a function root (no preds) or the dispatch crosses only fact-consistent edges."""
        seen, todo = set(), [a]
        while todo:
            b = todo.pop()
            if b in seen:
                continue
            seen.add(b)
            ps = self.preds(b)
            if not ps or b == DISPATCH:
                return True
            todo.extend(p for p in ps if self.edge_ok(p, b, fact))
        return False

    def reg_defs(self, g, reg, fact=None):
        """Nearest writers of reg reaching g on normal flow. With a fact, prune edges that contradict it and
        drop a writer that no fact-consistent path can reach from a function entry."""
        defs, roots, seen = set(), set(), set()
        todo = [p for p in self.preds(g) if self.edge_ok(p, g, fact)]
        if not todo and self.preds(g):
            roots.add(g)            # all edges into g were pruned: no fact-consistent predecessor
        elif not todo:
            roots.add(g)
        while todo:
            a = todo.pop()
            if a in seen:
                continue
            seen.add(a)
            if self.writes_reg(a, reg):
                if fact is None or self._reachable_back(a, fact):
                    defs.add(a)
                continue
            p = [x for x in self.preds(a) if self.edge_ok(x, a, fact)]
            if p:
                todo.extend(p)
            else:
                roots.add(a)
        return defs, roots

    def edge_ok(self, p, a, fact):
        """False when edge p->a contradicts fact = (reg, imm, 'ne'|'eq') tested by `cmp reg32, imm; je/jne` at p."""
        i = self.insns[p]
        if fact is None or i.mnemonic not in ('je', 'jne'):
            return True
        c = self.insns[self.order[self.index[p] - 1]]
        if not (c.mnemonic == 'cmp' and c.operands[0].type == x86.X86_OP_REG and c.operands[1].type == x86.X86_OP_IMM
                and canon(c, c.operands[0].reg) == fact[0] and c.operands[1].imm == fact[1]):
            return True
        taken = a == i.operands[0].imm and a != p + i.size
        outcome = ('ne' if taken else 'eq') if i.mnemonic == 'jne' else ('eq' if taken else 'ne')
        return outcome == fact[2]

    def mem_defs(self, g, space, lo, n, fact=None):
        """Writers of [space+lo, +n) reaching g within one invocation. A call whose pointer argument may
        cover the range ends the walk on that path and is reported as a writer. With fact, edges that
        contradict it are dropped until an instruction writes the fact register."""
        writers, roots, seen = set(), set(), set()
        todo = [(p, fact) for p in self.preds(g) if self.edge_ok(p, g, fact)]
        if not self.preds(g):
            roots.add(g)
        while todo:
            a, fa = todo.pop()
            if (a, fa) in seen:
                continue
            seen.add((a, fa))
            e = self.effect(a, space, lo, n)
            if e is not None:
                writers.add(e)
                if e[0] == 'call' or (e[0] != 'maystore' and e[3] is not None and e[2] <= lo and lo + n <= e[2] + e[3]):
                    continue
            if fa is not None and self.writes_reg(a, fa[0]):
                fa = None
            p = self.preds(a)
            if p:
                todo.extend((q, fa) for q in p if self.edge_ok(q, a, fa))
            else:
                roots.add(a)
        return writers, roots

    def _mem_key(self, a, op):
        """The single frame or future location ('F'|'SP', offset) of memory operand op at a, or None."""
        av = self.addr_vals(self.state[a], self.insns[a], op)
        if av is None or len(av) != 1:
            return None
        key = next(iter(av))
        return key if key[0] in ('F', 'SP') else None

    def _gpr8(self, insn, op):
        """Canonical name of a register operand whose low byte it is (not ah..dh), or None."""
        if op.type != x86.X86_OP_REG or insn.reg_name(op.reg) in HIGH8:
            return None
        r = canon(insn, op.reg)
        return r if r in GPR else None

    def _step(self, a, cons):
        """Constraints before a, given those after it. A constraint is (key, allowed byte values) with key
        ('F'|'SP', offset) for a byte in memory or ('R', reg) for a register's low byte. A write of a known
        value outside the allowed set returns None (the path is infeasible); a plain move or copy moves the
        constraint to its source; any other possible write drops it."""
        i = self.insns[a]
        keep, moved = dict(cons), []
        for key, ks in cons:
            if key[0] == 'R':
                if not self.writes_reg(a, key[1]):
                    continue
                del keep[key]
                dst = i.operands[0] if i.mnemonic != 'call' and i.operands else None
                if dst is None or self._gpr8(i, dst) != key[1]:
                    continue
                src = i.operands[1] if len(i.operands) == 2 else None
                if i.mnemonic == 'xor' and src.type == x86.X86_OP_REG and src.reg == dst.reg:
                    if 0 not in ks:
                        return None
                elif i.mnemonic in ('mov', 'movzx', 'movsx', 'movsxd') and src is not None:
                    if src.type == x86.X86_OP_IMM:
                        if src.imm & 0xff not in ks:
                            return None
                    elif src.type == x86.X86_OP_REG and self._gpr8(i, src):
                        moved.append((('R', self._gpr8(i, src)), ks))
                    elif src.type == x86.X86_OP_MEM and self._mem_key(a, src):
                        moved.append((self._mem_key(a, src), ks))
                continue
            e = self.effect(a, key[0], key[1], 1)
            if e is None:
                continue
            del keep[key]
            if e[0] == 'memcpy' and e[3] is not None and e[4] is not None and len(e[4]) == 1 and next(iter(e[4]))[0] in ('F', 'SP'):
                sp, off = next(iter(e[4]))
                moved.append(((sp, off + key[1] - e[2]), ks))          # the byte came from the copy source
            elif e[0] == 'store' and i.mnemonic == 'mov':
                src = i.operands[1]
                if src.type == x86.X86_OP_IMM:
                    if (src.imm >> 8 * (key[1] - e[2])) & 0xff not in ks:
                        return None
                elif key[1] == e[2] and self._gpr8(i, src):
                    moved.append((('R', self._gpr8(i, src)), ks))
        for key, ks in moved:
            ks = ks & keep[key] if key in keep else ks
            if not ks:
                return None
            keep[key] = ks
        return frozenset(keep.items())

    def _back(self, a, cons, resume):
        """Backward continuations of a: [(pred, constraints)], and whether the first poll's start is reached."""
        out, construction = [], False
        for p in self.preds(a):
            if p == DISPATCH:
                if a in resume:
                    out.append((resume[a], cons))
                else:
                    construction = True        # the unresumed main arm: this poll is the first
            elif p in self.selectors:
                s, targets = self.selectors[p]
                ks = frozenset(k for k, t in enumerate(targets) if t == a)
                old, s = dict(cons), ('F', s)
                if s in old:
                    ks = ks & old[s]
                    if not ks:
                        continue        # contradicts a later dispatch on the same byte
                old[s] = ks
                out.append((p, frozenset(old.items())))
            else:
                out.append((p, cons))
        return out, (cons if construction else None)

    @staticmethod
    def _start_ok(cons):
        """A constraint set reaching construction holds iff every selector allows index 0 (state bytes start at 0)."""
        return all(0 in ks for _, ks in cons)

    def feasible(self, a, cons, resume):
        """Some backward path from a keeps every pending constraint satisfiable: a store resolves or
        contradicts it, a copy carries it, and reaching construction (assumption A3) satisfies it only when
        every remaining selector allows index 0, the value of a state byte never written since construction."""
        if not cons:
            return True
        todo, start = self._back(a, cons, resume)
        if start is not None and self._start_ok(start):
            return True
        seen = set()
        while todo:
            b, c = todo.pop()
            if (b, c) in seen:
                continue
            seen.add((b, c))
            c = self._step(b, c)
            if c is None:
                continue
            if not c:
                return True
            more, start = self._back(b, c, resume)
            if start is not None and self._start_ok(start):
                return True
            todo.extend(more)
        return False

    def xdefs(self, g, lo, n, resume):
        """Last writers of [F+lo, +n) on normal-flow paths to g, across suspensions.

        resume maps a resume-arm target to the instruction that set its state before the suspend
        store; reaching the unresumed arm (state 0) means the value may come from construction.
        Walking back through a nested dispatch on byte F+s into target index k adds the constraint
        F+s in {k}; a store of another constant to F+s makes the path infeasible, a copy carries the
        constraint to its source byte, and a store of an unknown value or a covering call drops it. A path
        reaching construction (assumption A3) is feasible only when every unresolved selector allows index 0.
        A writer counts only when some path behind it keeps every pending constraint satisfiable.
        Calls receiving a pointer into F at or below the range are recorded and passed (assumption A2)."""
        writers, calls, seen = set(), set(), set()
        todo, start = self._back(g, frozenset(), resume)
        initial = start is not None
        while todo:
            a, cons = todo.pop()
            if (a, cons) in seen:
                continue
            seen.add((a, cons))
            cons = self._step(a, cons)
            if cons is None:
                continue
            e = self.effect(a, 'F', lo, n)
            if e is not None:
                if self.feasible(a, cons, resume):
                    (calls if e[0] == 'call' else writers).add(e)
                if e[0] in ('store', 'memcpy') and e[3] is not None and e[2] <= lo and lo + n <= e[2] + e[3]:
                    continue
            more, start = self._back(a, cons, resume)
            if start is not None and self._start_ok(start):
                initial = True
            todo.extend(more)
        return writers, calls, initial

    def census(self, space, lo, n):
        return [e for e in (self.effect(a, space, lo, n) for a in self.order) if e is not None and e[0] != 'call']


def fmt(e):
    if e[0] in ('store', 'maystore'):
        return f'{e[0]} {h(e[1])} [{h(e[2])}/{e[3]}] <- {e[4]}'
    if e[0] == 'memcpy':
        src = ','.join(f'{s}+{h(o)}' for s, o in sorted(e[4] or ())) or 'unknown'
        return f'memcpy {h(e[1])} dst+{h(e[2])} n {h(e[3]) if e[3] is not None else "var"} src {src}'
    kind = e[3]
    target = h(kind[1]) if isinstance(kind[1], int) else str(kind[1])
    return f'call {h(e[1])} {kind[0]} {target} via ' + ','.join(f'{r}+{h(o)}' for r, o in e[2])


def vals(v):
    return None if v is None else sorted(f'{s}+{h(o)}' if s in PTR else f'{s} {h(o)}' for s, o in v)


# ---------------------------------------------------------------- hop checks
def bind(f, use, reg, what, kind):
    """The register a hop traces must be the one the decoded instruction at use stores, reads or passes."""
    i = f.insns[use]
    role = use_role(i, reg)
    need(role is not None, f'{kind} {reg} at {h(use)} ({what}): {text(i)} does not consume {reg}')
    return text(i), role


def reg_hop(f, use, reg, expect, what, fact=None):
    use_insn, role = bind(f, use, reg, what, 'reaching')
    d, roots = f.reg_defs(use, reg, fact)
    got = sorted(text(f.insns[a]) for a in d)
    need(not roots and got == sorted(expect), f'reaching {reg} at {h(use)} ({what}): {got} roots {[h(r) for r in roots]}')
    rec = {'use': h(use), 'use_insn': use_insn, 'role': role, 'reg': reg, 'defs': got, 'meaning': what}
    if fact:
        rec['path_fact'] = f'{fact[0]}d {"!=" if fact[2] == "ne" else "=="} {fact[1]}'
    return rec


def slot_hop(f, use, lo, n, expect, what, fact=None):
    w, roots = f.mem_defs(use, 'SP', lo, n, fact)
    got = sorted(fmt(e) for e in w)
    need(not roots and got == sorted(expect), f'frame slot rsp+{h(lo)}/{h(n)} at {h(use)} ({what}): {got} roots {[h(r) for r in roots]}')
    rec = {'use': h(use), 'slot': f'rsp+{h(lo)}/{h(n)}', 'writers': got, 'meaning': what}
    if fact:
        rec['path_fact'] = f'{fact[0]}d {"!=" if fact[2] == "ne" else "=="} {fact[1]}'
    return rec


def obj_hop(f, use, space, lo, n, expect, what):
    w, roots = f.mem_defs(use, space, lo, n)
    got = sorted(fmt(e) for e in w)
    need(not roots and got == sorted(expect), f'object {space}+{h(lo)}/{h(n)} at {h(use)} ({what}): {got} roots {[h(r) for r in roots]}')
    return {'use': h(use), 'range': f'{space}+{h(lo)}/{h(n)}', 'writers': got, 'meaning': what}


def value(f, a, reg, expect, what):
    use_insn, role = bind(f, a, reg, what, 'value of')
    got = vals(f.at(a, reg))
    need(got == sorted(expect), f'value of {reg} at {h(a)} ({what}): {got}')
    return {'at': h(a), 'use_insn': use_insn, 'role': role, 'reg': reg, 'values': got, 'meaning': what}


def x_hop(f, resume, use, lo, n, expect, initial, what):
    w, calls, init = f.xdefs(use, lo, n, resume)
    got = sorted(fmt(e) for e in w)
    need(got == sorted(expect) and init == initial,
         f'cross-poll writers of F+{h(lo)}/{h(n)} at {h(use)} ({what}): {got} initial {init}')
    return {'read': h(use), 'field': f'F+{h(lo)}/{h(n)}', 'last_writers': got, 'construction_value_reaches': init,
            'calls_passed_under_A2': sorted(fmt(e) for e in calls), 'meaning': what}


def x_pieces(f, resume, use, pieces, what):
    return [x_hop(f, resume, use, lo, n, [writer], False, f'{what} [{h(lo)},{h(lo + n)})') for lo, n, writer in pieces]


def load_hop(f, a, space, lo, n, what):
    """The instruction at a reads exactly [space+lo, +n): one memory operand, not written, at that address."""
    i = f.insns[a]
    mems = [op for op in i.operands if op.type == x86.X86_OP_MEM]
    need(len(mems) == 1 and not stores(i), f'load at {h(a)} ({what}): {text(i)} is not a single memory read')
    av = f.addr_vals(f.state[a], i, mems[0])
    need(av == frozenset([(space, lo)]) and mems[0].size == n, f'load at {h(a)} ({what}): {text(i)} reads {vals(av)}/{mems[0].size}')
    return {'at': h(a), 'insn': text(i), 'reads': f'{space}+{h(lo)}/{h(n)}', 'meaning': what}


def census_hop(f, space, lo, n, expect, what):
    got = sorted(fmt(e) for e in f.census(space, lo, n))
    need(got == sorted(expect), f'census of {space}+{h(lo)}/{h(n)} ({what}): {got}')
    return {'range': f'{space}+{h(lo)}/{h(n)}', 'all_store_and_memcpy_writers': got, 'meaning': what}


# ---------------------------------------------------------------- the startup poll function
def poll_function(elf, ext):
    need(ext.get(POLL) == POLL_END, 'poll function FDE extent')
    f = Flow(elf, POLL, POLL_END, {'rsi': ('F', 0), 'rdi': ('OUT', 0), 'rdx': ('CX', 0)})
    need(len(f.insns) == 4047, f'instruction count {len(f.insns)}')
    tables = {h(j): {'table': h(b), 'targets': len(t)} for j, (b, t) in sorted(f.tables.items())}
    need(len(tables) == 12, f'jump tables {tables}')
    rec = {'fde': [h(POLL), h(POLL_END)], 'instructions': len(f.insns), 'jump_tables': tables}
    rec['entry'] = exact(elf, 0x2ad7160, '4889942498010000' '4889f3' '4889bc24b8010000' '0fb64658' '488d0d72cdb2fd'
                         '48630481' '4801c8' '4889742410' 'ffe0', 'rbx = rsi = F; [rsp+0x10] = F; dispatch on byte F+0x58')
    base, arms = f.tables[DISPATCH]
    need(base == 0x603ef0 and len(arms) == 6, 'state dispatch table')
    # The only write of the state byte on normal flow, and the state values that reach it.
    writers = [e for e in f.census('F', 0x58, 1)]
    need([fmt(e) for e in writers] == [f'store {h(SUSPEND_STORE)} [0x58/1] <- al'], f'state byte writers {[fmt(e) for e in writers]}')
    d, roots = f.reg_defs(SUSPEND_STORE, 'rax')
    states = {}
    for a in sorted(d):
        i = f.insns[a]
        need(i.mnemonic == 'mov' and i.op_str.startswith('al, '), f'state value at {h(a)} is not an immediate: {text(i)}')
        k = i.operands[1].imm
        need(k not in states, f'state {k} set twice')
        states[k] = a
        b = a
        while b != RET:      # suspend tail: only the state store writes memory before ret
            j = f.insns[b]
            need(len(f.succ[b]) == 1, f'suspend tail of state {k} branches at {h(b)}')
            need(not stores(j) or b == SUSPEND_STORE, f'suspend tail of state {k} writes memory at {h(b)}')
            b = f.succ[b][0]
    need(not roots and sorted(states) == [1, 3, 4, 5], f'suspend state values {sorted(states)}')
    resume = {arms[k]: states[k] for k in (3, 4, 5)}
    for j, (tb, targets) in sorted(f.tables.items()):
        if j == DISPATCH:
            continue
        movs = [f.insns[f.order[q]] for q in range(f.index[j] - 1, f.index[j] - 5, -1) if f.insns[f.order[q]].mnemonic == 'movsxd']
        need(len(movs) == 1, f'table {h(j)} index')
        mov = movs[0]
        d, roots = f.reg_defs(mov.address, canon(mov, mov.operands[1].mem.index))
        loads = [f.insns[a] for a in d]
        if len(loads) == 1 and loads[0].mnemonic == 'movzx' and loads[0].operands[1].size == 1:
            av = f.addr_vals(f.state[loads[0].address], loads[0], loads[0].operands[1])
            if av is not None and len(av) == 1 and next(iter(av))[0] == 'F':
                f.selectors[j] = (next(iter(av))[1], targets)
    need(sorted(f.selectors) == sorted(set(f.tables) - {DISPATCH, 0x2ad851f}), f'nested selectors {sorted(f.selectors)}')
    rec['state_machine'] = {
        'dispatch': f'{h(DISPATCH)} table {h(base)} arms ' + ' '.join(f'{k}:{h(t)}' for k, t in enumerate(arms)),
        'state_byte_writer': h(SUSPEND_STORE),
        'state_values': {str(k): h(a) for k, a in sorted(states.items())},
        'resume_arm_to_state_setter': {h(t): h(a) for t, a in sorted(resume.items())},
        'nested_dispatch_bytes': {h(j): f'F+{h(s)}' for j, (s, _) in sorted(f.selectors.items())}}
    # rbx is the future at every site used below.
    sites = [0x2ad718c, 0x2ad71b3, 0x2ad7221, 0x2ad72d7, 0x2ad7387, 0x2ad7396, 0x2ad7c98, 0x2ad7cc2, 0x2ad7ce1,
             0x2ad83e1, 0x2ad847e, 0x2ad8540, 0x2ad862f, 0x2ad864d, 0x2ad8679, 0x2ad8696, 0x2ad86b2, 0x2ad886e,
             0x2ad8bde, 0x2ad8d3a, 0x2ad8eda, 0x2ad8f4e, 0x2ad9eba, 0x2ad9ec1, 0x2ad9ec8]
    for a in sites:
        need(vals(f.at(a, 'rbx')) == ['F+0x0'], f'rbx at {h(a)} is not the future: {vals(f.at(a, "rbx"))}')
    rec['rbx_is_future_at'] = [h(a) for a in sites]
    return f, resume, rec


def chain_byte(f, resume):
    """+0x959 <- local GossipConfigInner chain byte, through +0x57/+0x7a/+0x962/+0x3aa."""
    hops = [
        reg_hop(f, 0x2ad8679, 'rcx', ['0x2ad7396 movzx ecx, byte ptr [rbx + 0x3aa]', '0x2ad8648 movzx ecx, byte ptr [rsp + 0x30]'],
                'byte stored to +0x959: fresh [rsp+0x30] or the saved +0x3aa'),
        slot_hop(f, 0x2ad8648, 0x30, 1, ['store 0x2ad72de [0x30/1] <- al', 'store 0x2ad8479 [0x30/1] <- bpl'], '[rsp+0x30] chain byte'),
        reg_hop(f, 0x2ad8479, 'rbp', ['0x2ad83e1 movzx ebp, byte ptr [rbx + 0x7a]'], 'fresh path: byte +0x7a'),
        reg_hop(f, 0x2ad72de, 'rax', ['0x2ad72d7 movzx eax, byte ptr [rbx + 0x962]'], 'resume path: saved byte +0x962'),
        reg_hop(f, 0x2ad847e, 'rbp', ['0x2ad83e1 movzx ebp, byte ptr [rbx + 0x7a]'], '+0x962 saves byte +0x7a'),
        reg_hop(f, 0x2ad864d, 'rcx', ['0x2ad8648 movzx ecx, byte ptr [rsp + 0x30]'], '+0x3aa saves [rsp+0x30]'),
        reg_hop(f, 0x2ad7ce1, 'rsi', ['0x2ad7221 movzx esi, byte ptr [rbx + 0x7e]', '0x2ad7c98 movzx esi, byte ptr [rbx + 0x57]'],
                'byte stored to +0x7a'),
        reg_hop(f, 0x2ad7cc2, 'rsi', ['0x2ad7c98 movzx esi, byte ptr [rbx + 0x57]'], '+0x7e saves byte +0x57'),
        reg_hop(f, 0x2ad71b3, 'rcx', ['0x2ad71af movzx ecx, byte ptr [rax + 0x42]'], '+0x57 = byte +0x42 of *[F+0x38]'),
        reg_hop(f, 0x2ad71af, 'rax', ['0x2ad718c mov rax, qword ptr [rbx + 0x38]'], 'rax = [F+0x38] in the unresumed arm'),
    ]
    fields = [
        x_hop(f, resume, 0x2ad9ec1, 0x959, 1, ['store 0x2ad8679 [0x959/1] <- cl'], False, 'join-window read of +0x959'),
        x_hop(f, resume, 0x2ad83e1, 0x7a, 1, ['store 0x2ad7ce1 [0x7a/1] <- sil'], False, 'read of +0x7a'),
        x_hop(f, resume, 0x2ad7c98, 0x57, 1, ['store 0x2ad71b3 [0x57/1] <- cl'], False, 'read of +0x57'),
        x_hop(f, resume, 0x2ad718c, 0x38, 8, [], True, '+0x38 is never written by the poll function'),
    ]
    # The chain byte is also reloaded on the nested resume arms (F+0x963==0 -> +0x962, F+0x958==0 -> +0x3aa).
    # The save instructions are shown by the register hops above; pinning each reload to its save across the
    # layered F+0x7d/F+0x963/F+0x958 sub-state machine needs full sub-state pairing and is left as a limitation.
    saves = [census_hop(f, 'F', lo, 1, expect, what) for lo, expect, what in (
        (0x962, ['memcpy 0x2ad7d9e dst+0x580 n 0x4e0 src F+0x98', 'store 0x2ad847e [0x962/1] <- bpl'], 'writers of saved +0x962'),
        (0x3aa, ['store 0x2ad864d [0x3aa/1] <- cl'], 'writers of saved +0x3aa'),
        (0x7e, ['store 0x2ad7cc2 [0x7e/1] <- sil'], 'writers of saved +0x7e'))]
    census = [census_hop(f, 'F', 0x959, 1, ['memcpy 0x2ad7d9e dst+0x580 n 0x4e0 src F+0x98', 'store 0x2ad8679 [0x959/1] <- cl'],
                         'every store/memcpy writer of +0x959 in the function')]
    return {'register_and_slot_hops': hops, 'cross_poll_fields': fields, 'saved_field_writers': saves, 'census': census}


def leaf_summary(elf, ext):
    """0x5c84210 writes memory only through its first argument (and its own frame)."""
    need(ext.get(LEAF) == LEAF_END, 'summarized callee FDE extent')
    ins = decode(elf, LEAF, LEAF_END)
    rec = [exact(elf, LEAF, '554889e553' '4883ec18' '4889f0' '4889fb', 'prologue: rbp frame, rax = rsi, rbx = rdi')]
    rbx_writes = sorted(a for a in ins if any(canon(ins[a], r) == 'rbx' for r in ins[a].regs_access()[1]))
    need(rbx_writes == [0x5c8421c, 0x5c84290, 0x5c842ba], f'summary of {h(LEAF)}: rbx writers {[h(a) for a in rbx_writes]}')
    rec.append(exact(elf, 0x5c84290, '5b5dc3', 'epilogue: pop rbx; pop rbp; ret'))
    rec.append(exact(elf, 0x5c842ba, '5b5dc3', 'epilogue: pop rbx; pop rbp; ret'))
    out = []
    for a in sorted(ins):
        i = ins[a]
        for op in stores(i):
            need(canon(i, op.mem.base) in ('rbx', 'rbp'), f'summary of {h(LEAF)}: store through another base at {h(a)}')
            out.append(text(i))
        if i.mnemonic == 'call':
            need(a in (0x5c8429d, 0x5c842d0), f'summary of {h(LEAF)}: call at {h(a)}')
    rec.append(exact(elf, 0x5c84293, '488d7de0', 'recursive call output rdi = rbp-0x20 (own frame)'))
    rec.append(exact(elf, 0x5c8429d, 'e86effffff', 'call 0x5c84210 (self)'))
    need(0x5c842d0 + ins[0x5c842d0].size == LEAF_END, f'summary of {h(LEAF)}: indirect call is not last')
    return {'fde': [h(LEAF), h(LEAF_END)], 'checks': rec, 'memory_writes': out,
            'consequence': 'rsi/rdx are read-only: at 0x2ad813c only rdi = rsp+0xd78 may be written'}


def peer_response(f, resume, elf, leaf):
    """+0x460 height, +0x448 vector and +0x468 hash record <- the 0x2b67e50 poll result."""
    f.summaries = {LEAF: ['rdi']}
    fact = ('r14', 2, 'ne')
    rec = {'leaf_summary': leaf}
    rec['result_tag'] = [
        exact(elf, 0x2ad7ff7, 'e854fe0800', 'call 0x2b67e50(rdi = rsp+0xd78, rsi = F+0xa80, rdx = [rsp+0x198])'),
        exact(elf, 0x2ad8001, '4c8bb424180e0000' '4983fe03' '0f847e0a0000', 'r14 = result+0xa0; 3 -> 0x2ad8a91 (pending)'),
        exact(elf, 0x2ad805a, '4183fe02' '7556', 'r14d != 2 -> 0x2ad80b6 (copy the payload); 2 -> timeout error'),
        exact(elf, 0x2ad81e2, '4183fe02' '0f85b5010000', 'r14d != 2 -> 0x2ad83a1 (the payload path)'),
        reg_hop(f, 0x2ad81e2, 'r14', ['0x2ad8001 mov r14, qword ptr [rsp + 0xe18]'], 'r14 is unchanged from the tag load to both tests'),
    ]
    # The path fact r14d != 2 holds at every use below: each lies on the straight line 0x2ad8171..0x2ad81e6
    # or before it, and every path from them to the payload consumer 0x2ad83a1 crosses jne 0x2ad81e6.
    # First segment (tag still live): r14 must not be redefined, so the cmp r14d,2 governs. Second segment
    # (after the branch): r14 may be reloaded for other use; only its straight-line shape matters for the copies.
    for lo, hi, tag_live in ((0x2ad8156, 0x2ad81e2, True), (0x2ad83a1, 0x2ad840b, False)):
        for a in (x for x in f.order if lo <= x <= hi):
            need(f.succ[a] == [a + f.insns[a].size] and not (tag_live and f.writes_reg(a, 'r14')),
                 f'path fact: {h(a)} branches' + (' or writes r14' if tag_live else ''))
            need(a == lo or f.preds(a) == [f.order[f.index[a] - 1]] or lo == 0x2ad8156, f'path fact: {h(a)} has another entry')
    need(f.preds(0x2ad83a1) == [0x2ad81e6], f'path fact: payload arm predecessors {[h(p) for p in f.preds(0x2ad83a1)]}')
    rec['values'] = [
        value(f, 0x2ad7ff7, 'rdi', ['SP+0xd78'], 'poll output buffer'),
        value(f, 0x2ad7ff7, 'rsi', ['F+0xa80'], 'polled request future'),
        value(f, 0x2ad8456, 'rdi', ['F+0x88'], 'memcpy destination via the [rsp+0x28] spill'),
        value(f, 0x2ad8534, 'r14', ['F+0x120'], 'vector source of the payload arm (the F+0x120 image, not the F+0x1c8 copy)'),
        value(f, 0x2ad85e9, 'rsi', ['F+0x88'], 'first part of the record image'),
    ]
    resp = 'call 0x2ad7ff7 direct 0x2b67e50 via rdi+0xd78'
    rec['frame_chain'] = [
        slot_hop(f, 0x2ad8456, 0xd78, 0x138, ['memcpy 0x2ad8446 dst+0xd78 n 0x138 src SP+0x350'], 'F+0x88 image'),
        slot_hop(f, 0x2ad8446, 0x3e8, 0xa0, ['memcpy 0x2ad840b dst+0x3e8 n 0xa0 src SP+0x910'], 'result+0..+0xa0 part'),
        slot_hop(f, 0x2ad840b, 0x918, 0x98, ['memcpy 0x2ad83b6 dst+0x918 n 0x98 src SP+0x1258'], 'result+8..+0xa0', fact),
        slot_hop(f, 0x2ad840b, 0x910, 8, ['store 0x2ad83d1 [0x910/8] <- rbp'], 'result+0 (rbp), payload path overwrites +0x910', fact),
        reg_hop(f, 0x2ad83d1, 'rbp', ['0x2ad8013 mov rbp, qword ptr [rsp + 0xd78]'], 'rbp = result+0 (timeout def pruned by the fact)', fact),
        slot_hop(f, 0x2ad8013, 0xd78, 8, [resp], 'result+0 written by the poll'),
        slot_hop(f, 0x2ad83b6, 0x1258, 0x98, ['memcpy 0x2ad81cc dst+0x1258 n 0x98 src SP+0x100'], 'payload copy'),
        slot_hop(f, 0x2ad81cc, 0x100, 0x98, ['memcpy 0x2ad8190 dst+0x100 n 0x98 src SP+0x2b0'], 'payload copy'),
        slot_hop(f, 0x2ad8190, 0x2b0, 0x98, ['memcpy 0x2ad8156 dst+0x2b0 n 0x98 src SP+0xa50'], 'payload copy', fact),
        slot_hop(f, 0x2ad8156, 0xa50, 0x98, ['memcpy 0x2ad8037 dst+0xa50 n 0x98 src SP+0xd80'], 'payload copy', fact),
        slot_hop(f, 0x2ad8037, 0xd80, 0x98, [resp], 'result+8..+0xa0 written by the poll'),
    ]
    rec['future_fields'] = [
        x_hop(f, resume, 0x2ad84cb, 0x120, 0xa0, ['memcpy 0x2ad8456 dst+0x88 n 0x138 src SP+0xd78'], False, 'F+0x120 = result+0..+0xa0'),
        x_hop(f, resume, 0x2ad8534, 0x120, 0x10, ['memcpy 0x2ad8456 dst+0x88 n 0x138 src SP+0xd78'], False, 'vector cap/ptr read via r14=F+0x120'),
        x_hop(f, resume, 0x2ad8528, 0x130, 8, ['memcpy 0x2ad8456 dst+0x88 n 0x138 src SP+0xd78'], False, 'vector len read via r14=F+0x120'),
        x_hop(f, resume, 0x2ad8540, 0x260, 8, ['memcpy 0x2ad84cb dst+0x1c8 n 0xa0 src F+0x120'], False, 'height read'),
        load_hop(f, 0x2ad8540, 'F', 0x260, 8, 'height load'),
        slot_hop(f, 0x2ad85fc, 0x20, 8, ['store 0x2ad8547 [0x20/8] <- rax'], 'height spill'),
        reg_hop(f, 0x2ad8547, 'rax', ['0x2ad8540 mov rax, qword ptr [rbx + 0x260]'], 'height = F+0x260'),
        reg_hop(f, 0x2ad86b2, 'r14', ['0x2ad7387 mov r14, qword ptr [rbx + 0x3a0]', '0x2ad85fc mov r14, qword ptr [rsp + 0x20]'],
                'value stored to +0x460'),
        reg_hop(f, 0x2ad862f, 'r14', ['0x2ad85fc mov r14, qword ptr [rsp + 0x20]'], '+0x3a0 saves the height'),
        x_hop(f, resume, 0x2ad9eba, 0x460, 8, ['store 0x2ad86b2 [0x460/8] <- r14'], False, 'join-window read of +0x460'),
        slot_hop(f, 0x2ad8601, 0x3e8, 0x10, ['store 0x2ad8538 [0x3e8/16] <- xmm0'], 'vector image cap/ptr'),
        slot_hop(f, 0x2ad8601, 0x3f8, 8, ['store 0x2ad852c [0x3f8/8] <- rax'], 'vector image len'),
        reg_hop(f, 0x2ad8538, 'xmm0', ['0x2ad8534 movups xmm0, xmmword ptr [r14]'], 'vector cap/ptr from F+0x120'),
        reg_hop(f, 0x2ad852c, 'rax', ['0x2ad8528 mov rax, qword ptr [r14 + 0x10]'], 'vector len from F+0x130'),
        load_hop(f, 0x2ad8534, 'F', 0x120, 0x10, 'vector cap/ptr load'),
        load_hop(f, 0x2ad8528, 'F', 0x130, 8, 'vector len load'),
    ]
    # The record image rsp+0x400..+0x480: each 16-byte frame store is bound to the register it writes,
    # that register to its single load, the load to its exact future address, and that address to the
    # response image memcpy 0x2ad8456 at the load itself (review of 2651988aa, finding on +0x468/+0x508).
    for k, (st, reg, ld, insn) in enumerate((
            (0x2ad85c2, 'xmm0', 0x2ad854c, 'movups xmm0, xmmword ptr [rbx + 0x138]'),
            (0x2ad856a, 'xmm1', 0x2ad8553, 'movups xmm1, xmmword ptr [rbx + 0x148]'),
            (0x2ad8572, 'xmm2', 0x2ad855a, 'movdqu xmm2, xmmword ptr [rbx + 0x158]'),
            (0x2ad857b, 'xmm3', 0x2ad8562, 'movupd xmm3, xmmword ptr [rbx + 0x168]'),
            (0x2ad858b, 'xmm1', 0x2ad8584, 'movups xmm1, xmmword ptr [rbx + 0x178]'),
            (0x2ad859a, 'xmm1', 0x2ad8593, 'movups xmm1, xmmword ptr [rbx + 0x188]'),
            (0x2ad85a9, 'xmm1', 0x2ad85a2, 'movups xmm1, xmmword ptr [rbx + 0x198]'),
            (0x2ad85b9, 'xmm1', 0x2ad85b1, 'movdqu xmm1, xmmword ptr [rbx + 0x1a8]'))):
        sp, fo = 0x400 + 0x10 * k, 0x138 + 0x10 * k
        rec['future_fields'] += [
            slot_hop(f, 0x2ad8601, sp, 0x10, [f'store {h(st)} [{h(sp)}/16] <- {reg}'], f'record image +{h(0x10 * k)}'),
            reg_hop(f, st, reg, [f'{h(ld)} {insn}'], f'record image +{h(0x10 * k)} is the load of F+{h(fo)}'),
            load_hop(f, ld, 'F', fo, 0x10, f'record image +{h(0x10 * k)} source'),
            x_hop(f, resume, ld, fo, 0x10, ['memcpy 0x2ad8456 dst+0x88 n 0x138 src SP+0xd78'], False,
                  f'F+{h(fo)} at its load = response image'),
        ]
    rec['future_fields'] += [
        slot_hop(f, 0x2ad861d, 0x12f0, 0x130, ['memcpy 0x2ad8601 dst+0x12f0 n 0x130 src SP+0x350'], 'record image copy'),
        x_hop(f, resume, 0x2ad8696, 0x300, 0x98, ['memcpy 0x2ad861d dst+0x268 n 0x130 src SP+0x12f0'], False, 'vector and record read'),
    ] + x_pieces(f, resume, 0x2ad9eed, [(0x468 + 0x10 * k, 0x10, f'store {h(a)} [{h(0x468 + 0x10 * k)}/16] <- xmm0') for k, a in enumerate(
        (0x2ad86c0, 0x2ad86ce, 0x2ad86dc, 0x2ad86ea, 0x2ad86f8, 0x2ad8706, 0x2ad8714, 0x2ad8723))], 'join-window read of the hash record')
    # record +0x18..+0x98 (8x16 bytes) is copied from F+0x318..+0x398 into F+0x468..+0x4e8; the last pair is movdqu.
    # Each load is pinned to its exact future address and that address to the 0x2ad861d image copy at the load.
    rec['record_copy'] = []
    for k, (a, s, m) in enumerate(((0x2ad86c0, 0x2ad86b9, 'movups'), (0x2ad86ce, 0x2ad86c7, 'movups'),
                                   (0x2ad86dc, 0x2ad86d5, 'movups'), (0x2ad86ea, 0x2ad86e3, 'movups'),
                                   (0x2ad86f8, 0x2ad86f1, 'movups'), (0x2ad8706, 0x2ad86ff, 'movups'),
                                   (0x2ad8714, 0x2ad870d, 'movups'), (0x2ad8723, 0x2ad871b, 'movdqu'))):
        src = 0x318 + 0x10 * k
        rec['record_copy'] += [
            reg_hop(f, a, 'xmm0', [f'{h(s)} {m} xmm0, xmmword ptr [rbx + {h(src)}]'], f'+{h(0x468 + 0x10 * k)}'),
            load_hop(f, s, 'F', src, 0x10, f'hash record +{h(0x10 * k)} source'),
            x_hop(f, resume, s, src, 0x10, ['memcpy 0x2ad861d dst+0x268 n 0x130 src SP+0x12f0'], False, f'F+{h(src)} at its load'),
        ]
    rec['vector_copy'] = [
        reg_hop(f, 0x2ad869d, 'xmm0', ['0x2ad8696 movups xmm0, xmmword ptr [rbx + 0x300]'], '+0x448 = vector cap/ptr'),
        reg_hop(f, 0x2ad86ab, 'rax', ['0x2ad86a4 mov rax, qword ptr [rbx + 0x310]'], '+0x458 = vector len'),
        load_hop(f, 0x2ad8696, 'F', 0x300, 0x10, 'vector cap/ptr source'),
        load_hop(f, 0x2ad86a4, 'F', 0x310, 8, 'vector len source'),
        x_hop(f, resume, 0x2ad86a4, 0x310, 8, ['memcpy 0x2ad861d dst+0x268 n 0x130 src SP+0x12f0'], False, 'F+0x310 at its load'),
        census_hop(f, 'F', 0x448, 0x18, ['store 0x2ad869d [0x448/16] <- xmm0', 'store 0x2ad86ab [0x458/8] <- rax'], 'vector field writers'),
    ] + x_pieces(f, resume, 0x2ad8ee1, [(0x448, 0x10, 'store 0x2ad869d [0x448/16] <- xmm0'), (0x458, 8, 'store 0x2ad86ab [0x458/8] <- rax')],
                 'vector read at the spawn')
    rec['timeout_text'] = timeout_text(f, elf)
    return rec


def timeout_text(f, elf):
    out = []
    for site, target, needle in ((0x2ad809a, 0x4326d0, b'lu::timeout'), (0x2ad82c9, 0x4369e3, b'abci_stream from ')):
        i = f.insns[site]
        need(i.mnemonic == 'lea' and rip_target(i, i.operands[1]) == target, f'timeout message reference at {h(site)}')
        raw = elf.read(target, 40)
        need(needle in raw and (needle != b'abci_stream from ' or b' timed out: ' in raw), f'timeout message at {h(target)}')
        out.append({'site': h(site), 'target': h(target), 'bytes': raw[:raw.index(b'\xc0', len(needle)) + 1].hex()})
    return out


def digest(f, resume, elf):
    """+0x508 <- the 32 bytes at F+0x88+0x438 / +0x440 (hash record +0x58 / +0x60); +0x4e8 <- record +0x38 / +0x40."""
    rec = [
    ] + x_pieces(f, resume, 0x2ad9ec8, [(0x508, 0x10, 'store 0x2ad8d3a [0x508/16] <- xmm0'), (0x518, 0x10, 'store 0x2ad8d41 [0x518/16] <- xmm1')],
                 'join-window read of the digest') + [
        reg_hop(f, 0x2ad8d3a, 'xmm0', ['0x2ad8d2a movaps xmm0, xmmword ptr [rsp + 0x240]'], 'low half'),
        reg_hop(f, 0x2ad8d41, 'xmm1', ['0x2ad8d32 movaps xmm1, xmmword ptr [rsp + 0x250]'], 'high half'),
        slot_hop(f, 0x2ad8d2a, 0x240, 0x10, ['store 0x2ad8d0b [0x240/16] <- xmm0'], 'low half spill'),
        slot_hop(f, 0x2ad8d32, 0x250, 0x10, ['store 0x2ad8d03 [0x250/16] <- xmm1'], 'high half spill'),
        reg_hop(f, 0x2ad8d0b, 'xmm0', ['0x2ad8cf9 movups xmm0, xmmword ptr [rbp + rax]'], 'low half from [rbp+rax]'),
        reg_hop(f, 0x2ad8d03, 'xmm1', ['0x2ad8cfe movups xmm1, xmmword ptr [rbp + rax + 0x10]'], 'high half from [rbp+rax+0x10]'),
        value(f, 0x2ad8cf9, 'rbp', ['F+0x88'], 'rbp = [rsp+8] = F+0x88'),
        slot_hop(f, 0x2ad8cdb, 8, 8, ['store 0x2ad8666 [0x8/8] <- rbp'], 'rbp spill'),
        value(f, 0x2ad8666, 'rbp', ['F+0x88'], 'spilled pointer'),
        value(f, 0x2ad8cf9, 'rax', ['imm 0x438', 'imm 0x440'], 'digest offset: F+0x4c0 or F+0x4c8'),
        reg_hop(f, 0x2ad8cf9, 'rax', ['0x2ad8883 mov eax, 0x438', '0x2ad8cd6 mov eax, 0x440'], 'one offset per greeting arm'),
        value(f, 0x2ad8ce0, 'r14', ['F+0x4a0', 'F+0x4a8'], 'first digest source'),
        reg_hop(f, 0x2ad8ce0, 'r14', ['0x2ad886e lea r14, [rbx + 0x4a0]', '0x2ad8bde lea r14, [rbx + 0x4a8]'], 'one per arm'),
    ] + x_pieces(f, resume, 0x2ad8cf9, [(0x4c0, 8, 'store 0x2ad8706 [0x4b8/16] <- xmm0'), (0x4c8, 0x10, 'store 0x2ad8714 [0x4c8/16] <- xmm0'),
                                         (0x4d8, 0x10, 'store 0x2ad8723 [0x4d8/16] <- xmm0')], 'digest candidates F+0x4c0/F+0x4c8') + \
        x_pieces(f, resume, 0x2ad8d13, [(0x4a0, 8, 'store 0x2ad86ea [0x498/16] <- xmm0'), (0x4a8, 0x10, 'store 0x2ad86f8 [0x4a8/16] <- xmm0'),
                                         (0x4b8, 0x10, 'store 0x2ad8706 [0x4b8/16] <- xmm0')], 'first-digest candidates F+0x4a0/F+0x4a8') + [
        reg_hop(f, 0x2ad8840, 'rbp', ['0x2ad8833 movzx ebp, byte ptr [rsp + 0x30]'], 'quorum checks take the chain byte'),
        slot_hop(f, 0x2ad8833, 0x30, 1, ['store 0x2ad8675 [0x30/1] <- cl'], 'chain byte on the greeting path (re-stored just before +0x959)'),
        reg_hop(f, 0x2ad8675, 'rcx', ['0x2ad7396 movzx ecx, byte ptr [rbx + 0x3aa]', '0x2ad8648 movzx ecx, byte ptr [rsp + 0x30]'], 're-stored [rsp+0x30] is the same rcx that feeds +0x959 (fresh [rsp+0x30] or saved +0x3aa)'),
        reg_hop(f, 0x2ad8bca, 'rsi', ['0x2ad8baa movzx esi, byte ptr [rsp + 0x30]'], 'map check takes the chain byte'),
        slot_hop(f, 0x2ad8baa, 0x30, 1, ['store 0x2ad8675 [0x30/1] <- cl'], 'chain byte on the map path'),
        exact(elf, 0x2ad8842, 'ff158882a003' '84c0' '7465', 'call [0x64e0ad0] (0x1506e40); al == 0 -> 0x2ad88b1'),
        exact(elf, 0x2ad8864, 'ff158682a003' '84c0' '7443' '4c8db3a0040000', 'call [0x64e0af0] (0x1507680); pass -> r14 = F+0x4a0'),
        exact(elf, 0x2ad8bca, 'ff15a0e7a003' '0fb6ac2400010000' '4080fd44' '7534' '4c8db3a8040000',
              'call [0x64e7370] (0x56471b0); tag 0x44 -> r14 = F+0x4a8'),
    ]
    for slot, target in ((0x64e0ad0, 0x1506e40), (0x64e0af0, 0x1507680), (0x64e7370, 0x56471b0)):
        need(elf.relocated(slot) == target, f'slot {h(slot)}')
    return rec


def handle(f, resume, elf, ext):
    """+0x578..+0x590 <- JoinHandle from 0x2d46f90 (std thread spawn) whose closure decodes the peer vector."""
    seventh = vals(f.slot_at(0x2ad8f28, 0))
    need(seventh == ['SP+0x220'], f'value of [rsp] at the spawn: {seventh}')
    rec = {'future': x_pieces(f, resume, 0x2ad9eae, [(0x578, 8, 'store 0x2ad8f4e [0x578/8] <- rcx'), (0x580, 8, 'store 0x2ad8f55 [0x580/8] <- rax'),
                                                    (0x588, 8, 'store 0x2ad8f5c [0x588/8] <- rdx')], 'join-window read of the handle') + [
        reg_hop(f, 0x2ad8f4e, 'rcx', ['0x2ad8f2d mov rcx, qword ptr [rsp + 0x350]'], 'handle word 0'),
        reg_hop(f, 0x2ad8f55, 'rax', ['0x2ad8f35 mov rax, qword ptr [rsp + 0x358]'], 'handle word 1'),
        reg_hop(f, 0x2ad8f5c, 'rdx', ['0x2ad8f46 mov rdx, qword ptr [rsp + 0x360]'], 'handle word 2'),
        slot_hop(f, 0x2ad8f2d, 0x350, 0x18, ['call 0x2ad8f28 direct 0x2d46f90 via rdi+0x350,rsi+0x100'], 'spawn output'),
        value(f, 0x2ad8f28, 'rdi', ['SP+0x350'], 'output'),
        value(f, 0x2ad8f28, 'rsi', ['SP+0x100'], 'builder argument'),
        value(f, 0x2ad8f28, 'rdx', ['imm 0x0'], 'stack size absent'),
        slot_hop(f, 0x2ad8f28, 0, 8, ['store 0x2ad8f0c [0x0/8] <- r15'], 'seventh argument'),
        {'at': '0x2ad8f28', 'slot': 'rsp+0x0', 'values': seventh, 'meaning': 'seventh argument = rsp+0x220'},
        slot_hop(f, 0x2ad8f28, 0x220, 0x10, ['store 0x2ad8ef1 [0x220/16] <- xmm0'], 'closure vector low'),
        slot_hop(f, 0x2ad8f28, 0x230, 8, ['store 0x2ad8ee5 [0x230/8] <- rax'], 'closure vector high'),
        reg_hop(f, 0x2ad8ef1, 'xmm0', ['0x2ad8eed movupd xmm0, xmmword ptr [rcx]'], 'from [rcx]'),
        reg_hop(f, 0x2ad8ee5, 'rax', ['0x2ad8ee1 mov rax, qword ptr [rcx + 0x10]'], 'from [rcx+0x10]'),
        value(f, 0x2ad8eed, 'rcx', ['F+0x448'], 'rcx = F+0x448 (the peer vector)'),
    ]}
    need(ext.get(SPAWN) == SPAWN_END and ext.get(MAIN) == MAIN_END and ext.get(BODY) == BODY_END, 'thread FDE extents')
    g = Flow(elf, SPAWN, SPAWN_END, {'rdi': ('O', 0)})
    need(g.census('SP', 0x260, 8) == [], 'spawn helper writes its seventh argument slot')
    rec['spawn_flow'] = [
        exact(elf, SPAWN, '55' '4157' '4156' '4155' '4154' '53' '4881ec28020000', 'six pushes and a 0x228 frame: argument 7 at rsp+0x260'),
        reg_hop(g, 0x2d47235, 'rdx', ['0x2d47221 mov rdx, qword ptr [rsp + 0x260]'], 'rdx = seventh argument'),
        reg_hop(g, 0x2d47238, 'xmm0', ['0x2d47235 movups xmm0, xmmword ptr [rdx]'], 'vector cap/ptr'),
        reg_hop(g, 0x2d4722d, 'rcx', ['0x2d47229 mov rcx, qword ptr [rdx + 0x10]'], 'vector len'),
        slot_hop(g, 0x2d472dc, 0x78, 8, ['store 0x2d47238 [0x78/16] <- xmm0'], 'closure +0x28 (cap)'),
        slot_hop(g, 0x2d472e1, 0x80, 8, ['store 0x2d47238 [0x78/16] <- xmm0'], 'closure +0x30 (ptr)'),
        slot_hop(g, 0x2d472e1, 0x88, 8, ['store 0x2d4722d [0x88/8] <- rcx'], 'closure +0x38 (len)'),
    ]
    rec['spawn'] = [
        exact(elf, 0x2d46fae, '4989fe', 'r14 = rdi (output)'),
        exact(elf, 0x2d46fe8, '48b8494e5f535441434b' '48898424a6000000' '48b8525553545f4d494e',
              'immediates "IN_STACK" and "RUST_MIN": the RUST_MIN_STACK lookup of std::thread spawn'),
        exact(elf, 0x2d47221, '488b942460020000' '488b4a10' '48898c2488000000', 'rdx = seventh argument; [rsp+0x88] = vector len'),
        exact(elf, 0x2d47235, '0f1002' '0f11442478', '[rsp+0x78] = vector cap/ptr'),
        exact(elf, 0x2d472be, 'bf40000000' 'ff15b7817903', 'allocate the 0x40-byte main closure'),
        exact(elf, 0x2d472d2, '0f28442450' '0f284c2460' '0f28542470' '0f289c2480000000' '0f115830' '0f115020' '0f114810' '0f1100',
              'closure = [rsp+0x50..+0x90] (vector at +0x28)'),
        exact(elf, 0x2d47313, '488d05869f7003', 'vtable 0x64512a0'),
        exact(elf, 0x2d47322, 'bf18000000' 'ff1553817903', 'allocate the 0x18-byte dyn box'),
        exact(elf, 0x2d4734d, '4c89ef' '4889c6' 'ff1527a27903' '4883f801' '7535', 'native spawn through slot 0x64e1580; 1 = error'),
        exact(elf, 0x2d47394, '488b442410' '4d8926' '49894608' '49895610', 'success: output words 0, 1, 2'),
    ]
    need(elf.relocated(0x64df480) == 0x6355830 and elf.relocated(0x64e1580) == 0x5c87b50, 'spawn slots')
    vt = 0x64512a0
    need(struct.unpack('<QQ', elf.read(vt + 8, 16)) == (0x40, 8), 'vtable 0x64512a0 size/align')
    need(elf.relocated(vt + 0x18) == MAIN, 'vtable 0x64512a0 call_once')
    rec['vtable'] = {'va': h(vt), 'drop': h(elf.relocated(vt)), 'size': '0x40', 'align': '0x8', 'call_once': h(MAIN)}
    rec['thread_main'] = [
        exact(elf, 0x2dd68be, '4889fb', 'rbx = closure'),
        exact(elf, 0x2dd68ee, '488d4328' '488b4810' '48898c2480000000' '0f1000' '0f29442470' '488dbc2490000000' '488d742470'
              'ff15971d7103', 'call [0x64e86b0](rsp+0x90, copy of closure +0x28..+0x40)'),
        exact(elf, 0x2dd6972, '4c8b6320', 'r12 = closure +0x20 (result packet)'),
        exact(elf, 0x2dd69b9, '4d897c2458', 'packet +0x58 = result word'),
    ]
    need(elf.relocated(0x64e86b0) == BODY, 'thread body slot')
    rec['thread_body'] = exact(elf, BODY,
                               '4157415653' '4883ec50' '4889f3' '4989fe' '4c8b7e08' '488b4610' '4c893c24' '4889442408' '4c897c2410'
                               '4889442418' 'c644242400' 'c644242001' '66c74424222000' '488d7c2430' '4889e6' '31d2' 'e8063de1ff'
                               '807c243009' '7509' 'b044' '488b4c2438' 'eb49',
                               'reader over the vector bytes; call 0x4bacee0(rsp+0x30, reader, 0); tag 9 -> 0x44 and the value')
    rec['thread_error'] = exact(elf, 0x4d991fd, '0fb60424' '8d48fb' '83f902' '7211' '83f801' '7723', 'error tags 5/6 own a String; 0/1 an io::Error')
    rec['thread_result'] = exact(elf, 0x4d99231, 'b038' '488b5310' '49895658' '0f1003' '410f114648' '418806' '49894e08',
                                 'error -> 0x38; output +0 tag, +8 value, +0x48..+0x60 the vector')
    return rec


# ---------------------------------------------------------------- the constructor and the config record
def constructor(elf, ext):
    need(ext.get(CTOR) == CTOR_END, 'constructor FDE extent')
    f = Flow(elf, CTOR, CTOR_END, {'rsi': ('O', 0), 'rdi': ('OUT', 0), 'rdx': ('CX', 0)})
    return {
        'call': [exact(elf, 0x2af4d07, 'e83424feff', 'call 0x2ad7140'),
                 value(f, 0x2af4d07, 'rsi', ['O+0xf8'], 'polled future F = outer +0xf8')],
        'f_plus_0x38': [
            census_hop(f, 'O', 0x130, 8, ['store 0x2af4cd1 [0x130/16] <- xmm0'], 'F+0x38 (outer +0x130) writers'),
            exact(elf, 0x2af4cca, '488983f0000000' 'f30f7f8330010000', 'outer +0x130 = xmm0 low quadword, then the poll path'),
            reg_hop(f, 0x2af4cd1, 'xmm0', ['0x2af4a4c movdqu xmm0, xmmword ptr [rbx + 0xd8]', '0x2af4cc2 punpcklqdq xmm0, xmm1'],
                    'first poll builds it; the resume arm reloads the saved copy +0xd8'),
            reg_hop(f, 0x2af4cc2, 'xmm0', ['0x2af4cb8 movq xmm0, rdx'], 'low quadword = rdx'),
            value(f, 0x2af4cb8, 'rdx', ['O+0x90'], 'rdx = outer +0x90'),
            census_hop(f, 'O', 0xd8, 8, ['store 0x2af4c95 [0xd8/8] <- rdx'], 'saved copy +0xd8'),
            value(f, 0x2af4c95, 'rdx', ['O+0x90'], 'saved copy is outer +0x90'),
        ],
        'clone_of_config': [
            census_hop(f, 'O', 0xd2, 1, ['store 0x2af4c3d [0xd2/1] <- r14b'], 'outer +0xd2 = clone +0x42'),
            reg_hop(f, 0x2af4c3d, 'r14', ['0x2af4b94 movzx r14d, byte ptr [r13 + 0x42]', '0x2af4bcb movzx r14d, byte ptr [r13 + 0x42]'],
                    'byte +0x42 of the record at r13'),
            reg_hop(f, 0x2af4b94, 'r13', ['0x2af49da mov r13, r14', '0x2af4a8e lea r13, [r15 + 0x20]'], 'record pointer'),
            reg_hop(f, 0x2af4bcb, 'r13', ['0x2af49da mov r13, r14', '0x2af4a8e lea r13, [r15 + 0x20]'], 'record pointer'),
            reg_hop(f, 0x2af49da, 'r14', ['0x2af49d6 lea r14, [r15 + 0x18]'], 'fixed snapshot at +0x18'),
            reg_hop(f, 0x2af4a8e, 'r15', ['0x2af49ce mov r15, qword ptr [rax]'], 'same Arc'),
            reg_hop(f, 0x2af49ce, 'rax', ['0x2af49c9 mov rax, qword ptr [rsp + 0x18]'], 'Arc slot pointer'),
            slot_hop(f, 0x2af49c9, 0x18, 8, ['store 0x2af4707 [0x18/8] <- rdx', 'store 0x2af4720 [0x18/8] <- rcx'], 'Arc slot pointer spill'),
            value(f, 0x2af4707, 'rdx', ['O+0x40'], 'outer +0x40'),
            value(f, 0x2af4720, 'rcx', ['O+0x40'], 'outer +0x40'),
            census_hop(f, 'O', 0x90, 0x10, ['store 0x2af4c4a [0x90/16] <- xmm0'], 'clone +0x00..+0x10 = record +0x00..+0x10'),
            reg_hop(f, 0x2af4c4a, 'xmm0', ['0x2af4c44 movdqu xmm0, xmmword ptr [r13]'], 'clone +0x00..+0x10 = record +0x00..+0x10'),
            reg_hop(f, 0x2af4c44, 'r13', ['0x2af49da mov r13, r14', '0x2af4a8e lea r13, [r15 + 0x20]'], 'record pointer'),
            census_hop(f, 'O', 0xd0, 2, ['store 0x2af4c36 [0xd0/1] <- bpl', 'store 0x2af4c52 [0xd1/1] <- al'], 'clone +0x40/+0x41'),
            reg_hop(f, 0x2af4c36, 'rbp', ['0x2af4b8f movzx ebp, byte ptr [r13 + 0x40]', '0x2af4bc6 movzx ebp, byte ptr [r13 + 0x40]'],
                    'clone +0x40 = record +0x40'),
            reg_hop(f, 0x2af4c52, 'rax', ['0x2af4c1c movzx eax, byte ptr [r13 + 0x41]'], 'clone +0x41 = record +0x41'),
            *[reg_hop(f, a, 'r13', ['0x2af49da mov r13, r14', '0x2af4a8e lea r13, [r15 + 0x20]'], 'record pointer')
              for a in (0x2af4b8f, 0x2af4bc6, 0x2af4c1c)],
            exact(elf, 0x2af49d1, '410fb64710' '4d8d7718' '4d89f5' '88442420' '84c0' '4c89742408' '0f8553010000',
                  'tag byte Arc+0x10 nonzero: record at Arc+0x18 without locking'),
            exact(elf, 0x2af49ee, '498b06' '89c1' '83e108' 'c1e903' '4883f8f0' '0f93c2' '08ca' '747b',
                  'shared-lock fast-path test on the word at Arc+0x18'),
            exact(elf, 0x2af4a7f, '488d4810' 'f0490fb10e' '0f8576ffffff' '4d8d6f20',
                  'add one reader (0x10) with cmpxchg; record at Arc+0x20 under the lock'),
            exact(elf, 0x2af4c5f, '48c7c0f0ffffff' '488b4c2408' 'f0480fc101' '4883e0f2' '4883f812',
                  'release: fetch_sub 0x10, slow path when readers|parked == 0x12'),
        ],
        'initial_state': [
            census_hop(f, 'O', 0x150, 3, ['store 0x2af4ce0 [0x150/2] <- 0x100', 'store 0x2af4ce9 [0x152/1] <- 0x0'], 'F+0x58..+0x5a'),
            exact(elf, 0x2af4ce0, '66c783500100000001' 'c6835201000000', 'F+0x58 = 0 (unresumed), F+0x59 = 1, F+0x5a = 0'),
        ],
    }


def debug_fields(elf, ext):
    """Field offsets named by the GossipConfigInner Debug formatter (straight-line tracker)."""
    end = ext.get(DEBUG_FMT)
    need(end == 0x5656bee, 'Debug formatter FDE extent')
    ins = decode(elf, DEBUG_FMT, end)
    regs, mem, calls = {'rdi': ('S', 0)}, {}, []
    a = 0x5656a2e
    while a < 0x5656b8f:
        i = ins[a]
        m, ops = i.mnemonic, i.operands
        if m == 'lea':
            src = ops[1].mem
            if src.base == x86.X86_REG_RIP:
                v = ('G', rip_target(i, ops[1]))
            elif canon(i, src.base) == 'rsp':
                v = ('SP', src.disp)
            else:
                b = regs.get(canon(i, src.base))
                v = (b[0], b[1] + src.disp) if b and b[0] == 'S' else None
            regs[canon(i, ops[0].reg)] = v
        elif m == 'mov' and ops[0].type == x86.X86_OP_MEM:
            need(canon(i, ops[0].mem.base) == 'rsp', f'Debug tracker store at {h(a)}')
            mem[ops[0].mem.disp] = regs.get(canon(i, ops[1].reg)) if ops[1].type == x86.X86_OP_REG else None
        elif m == 'mov' and ops[1].type == x86.X86_OP_IMM:
            regs[canon(i, ops[0].reg)] = ('imm', ops[1].imm)
        elif m == 'mov' and ops[1].type == x86.X86_OP_REG:
            regs[canon(i, ops[0].reg)] = ('SP', 0) if canon(i, ops[1].reg) == 'rsp' else regs.get(canon(i, ops[1].reg))
        elif m == 'call':
            name = regs.get('rsi')
            size = regs.get('rdx')
            need(name and name[0] == 'G' and size and size[0] == 'imm', f'Debug tracker call at {h(a)}')
            label = elf.read(name[1], size[1]).decode()
            ptr = regs.get('rcx')
            if i.operands[0].type == x86.X86_OP_MEM:
                calls.append(('struct', label))
            else:
                hops = 0
                while ptr[0] == 'SP' and hops < 3:
                    ptr = mem.get(ptr[1])
                    need(ptr is not None, f'Debug field pointer for {label}')
                    hops += 1
                need(ptr[0] == 'S', f'Debug field {label} does not point into the struct')
                calls.append((label, ptr[1]))
            for r in CALLER_SAVED:
                regs.pop(r, None)
        else:
            for r in i.regs_access()[1]:
                regs.pop(canon(i, r), None)
        a += i.size
    got = {k: v for k, v in calls if k != 'struct'}
    need(calls[0] == ('struct', 'GossipConfigInner'), f'Debug struct name {calls[:1]}')
    need(got == {'root_node_ips': 0x10, 'try_new_peers': 0x40, 'chain': 0x42, 'reserved_peer_ips': 0x28,
                 'n_gossip_peers': 0x0, 'split_client_blocks': 0x41}, f'Debug field binding {got}')
    return {'fde': [h(DEBUG_FMT), h(end)], 'struct': 'GossipConfigInner',
            'fields': {k: h(v) for k, v in sorted(got.items(), key=lambda kv: kv[1])}}


def derive(data, ext, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == DIGEST, 'target digest')
    elf = Elf(data)
    need(elf.plt_name(UNWIND_RESUME) == '_Unwind_Resume', 'resume stub')
    need(MEMCPY_SLOT in elf.globdat and elf.dynsym_name(elf.globdat[MEMCPY_SLOT]) == 'memcpy', 'memcpy slot')
    f, resume, poll = poll_function(elf, ext)
    leaf = leaf_summary(elf, ext)
    return {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': DIGEST, 'size': len(data)},
            'poll_function': poll,
            'chain_byte_0x959': chain_byte(f, resume),
            'peer_response_0x460_0x448_0x468': peer_response(f, resume, elf, leaf),
            'digest_0x508_0x4e8': digest(f, resume, elf),
            'join_handle_0x578': handle(f, resume, elf, ext),
            'constructor_0x2af45f0': constructor(elf, ext),
            'gossip_config_debug_fields': debug_fields(elf, ext)}


CONTROLS = [  # (VA, replacement bytes, substring of the expected rejection, what the mutation does)
    (0x2ad71b2, '41', 'reaching rcx at 0x2ad71b3', '+0x57 from record byte +0x41'),
    (0x2ad867b, '5a', 'cross-poll writers of F+0x959', 'fresh chain byte stored to +0x95a'),
    (0x2af4b98, '41', 'reaching r14 at 0x2af4c3d', 'clone +0x42 from record byte +0x41 (first arm)'),
    (0x2ad814d, '58', 'frame slot rsp+0x2b0', 'payload copy reads rsp+0xa58'),
    (0x2ad81e5, '03', 'bytes at 0x2ad81e2', 'payload test against 3 instead of 2 (caught by the pinned compare)'),
    (0x5c8427e, '48894808', 'summary of 0x5c84210', 'timespec helper stores through rax'),
    (0x2ad8cd7, '48', 'value of rax at 0x2ad8cf9', 'map arm digest offset 0x448'),
    (0x2ad8f0e, '34', 'value of [rsp] at the spawn', 'seventh argument from r14'),
    (0x64512a8, '48', 'vtable 0x64512a0 size', 'closure size 0x48'),
    (0x4d991de, '08', 'bytes at 0x4d99190', 'Ok tag 8'),
    (0x5656a3c, '43', 'Debug field binding', 'chain field at +0x43'),
    (0x2adbdf2, '06', 'suspend state values', 'suspend state 6 instead of 3'),
    (0x2ad7ff8, '55', 'bytes at 0x2ad7ff7', 'response poll call target altered (caught by the pinned call)'),
    (0x4369e4, '62', 'timeout message', 'abci_stream text altered'),
    # Store-source controls (review of 2651988aa): only the stored register changes; each must be rejected.
    (0x2ad86b4, 'ab', 'reaching r14 at 0x2ad86b2', '+0x460 stores r13 instead of r14'),
    (0x2ad867a, '93', 'reaching rcx at 0x2ad8679', '+0x959 stores dl instead of cl'),
    (0x2ad8d3c, '93', 'cross-poll writers of F+0x508', '+0x508 stores xmm2 instead of xmm0'),
    (0x2ad869f, '8b', 'reaching xmm0 at 0x2ad869d', '+0x448 stores xmm1 instead of xmm0'),
    (0x2ad86c2, '8b', 'cross-poll writers of F+0x468', '+0x468 stores xmm1 instead of xmm0'),
    (0x2ad8f50, '93', 'cross-poll writers of F+0x578', '+0x578 stores rdx instead of rcx'),
    (0x2ad71b4, '53', 'reaching rcx at 0x2ad71b3', '+0x57 stores dl instead of cl'),
    (0x2af4c3f, 'bb', 'census of O+0xd2', 'clone +0x42 stores r15b instead of r14b'),
    # Record-image controls (review of 2651988aa, +0x468/+0x508 provenance): D1/D3 change the stored register,
    # D2/D4 the address a load reads; D4's range F+0x198 feeds both digest windows (+0x58 and +0x60).
    (0x2ad856c, '94', 'frame slot rsp+0x410', 'record image +0x10 stores xmm2 instead of xmm1'),
    (0x2ad8557, '05', 'reaching xmm1 at 0x2ad856a', 'record image +0x10 loads F+0x548 instead of F+0x148'),
    (0x2ad85c4, '9c', 'frame slot rsp+0x400', 'record image +0x0 stores xmm3 instead of xmm0'),
    (0x2ad85a6, '05', 'reaching xmm1 at 0x2ad85a9', 'record image +0x60 loads F+0x598 instead of F+0x198'),
]


def mutated(image, elf, va, patch):
    raw = bytes.fromhex(patch)
    copy = bytearray(image)
    o = elf.off(va, len(raw))
    need(copy[o:o + len(raw)] != raw, f'control at {va:#x} changes nothing')
    copy[o:o + len(raw)] = raw
    return bytes(copy)


def main():
    write = '--write' in sys.argv[1:]
    data = TARGET.read_bytes()
    _, fdes, _ = fde_extents(data)
    ext = {f['start']: f['end'] for f in fdes}
    records = derive(data, ext)
    elf = Elf(data)
    outcomes = []
    for va, patch, reason, what in CONTROLS:
        try:
            derive(mutated(data, elf, va, patch), ext, authenticate=False)
        except Fail as exc:
            need(reason in str(exc), f'control {va:#x} rejected for another reason: {exc}')
            outcomes.append({'va': h(va), 'patch': patch, 'mutation': what, 'rejected': str(exc)})
            continue
        raise Fail(f'control {va:#x} ({what}) was accepted')
    records['corruption_controls'] = outcomes
    text_out = json.dumps(records, indent=1, sort_keys=True) + '\n'
    if write:
        RECORDS.write_text(text_out)
    else:
        need(RECORDS.exists() and RECORDS.read_text() == text_out, 'records.json differs from the derived records')
    print(f'OK: authenticated {DIGEST[:16]}...; +0x959 <- GossipConfigInner.chain (+0x42) via 0x2af45f0 clone; '
          f'+0x460/+0x448/+0x468 <- 0x2b67e50 poll result; +0x508 <- record +0x58/+0x60; '
          f'+0x578 <- std thread decoding the peer vector; {len(outcomes)}/{len(CONTROLS)} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
