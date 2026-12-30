#!/usr/bin/env python3
"""RE-012 node #115: the run-non-validator (tag 2) startup route through 0x2af0660.

Re-derives every claim of the packet README from the pinned ELF: exact
instruction bytes, jump tables, relocations, Location records, the
control-flow partition of the startup future 0x2af0660 by its mode byte,
the byte carry of that mode byte through the CLI poller 0x2aeaef0, the
transfer of the completed result word +0x380 into the engine builder's
first argument, and the failure exits on the selected arm.

Static only: the target is read as bytes and decoded with Capstone. It is
never executed or emulated.

    python3 research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/verify.py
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


class Fail(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Fail(msg)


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

    def slot(self, va):
        """Resolve a pointer slot to ('relative', target) or ('import', name)."""
        if va in self.relative:
            return ('relative', self.relative[va])
        if va in self.globdat:
            return ('import', self.dynsym_name(self.globdat[va]))
        raise Fail(f'slot {va:#x} has no RELATIVE/GLOB_DAT relocation')

    def table(self, base, count):
        return [base + struct.unpack('<i', self.read(base + 4 * i, 4))[0] for i in range(count)]

    def location(self, va):
        """core::panic::Location {&str file, u32 line, u32 col}; file pointer is relocated."""
        need(self.section_of(va) == '.data.rel.ro', f'Location {va:#x} outside .data.rel.ro')
        kind, ptr = self.slot(va)
        need(kind == 'relative', f'Location {va:#x} file pointer not relocated')
        length = struct.unpack('<Q', self.read(va + 8, 8))[0]
        line, col = struct.unpack('<II', self.read(va + 16, 8))
        return f'{self.read(ptr, length).decode()}:{line}:{col}'


# ------------------------------------------------------------ disassembly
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


def successors(insn):
    """Normal-flow successors. Calls are assumed to return (over-approximation)."""
    m = insn.mnemonic
    if m in ('ret', 'ud2', 'int3', 'hlt'):
        return [], None
    if m == 'jmp':
        op = insn.operands[0]
        if op.type == x86.X86_OP_IMM:
            return [op.imm], None
        return [], 'indirect'
    if insn.group(capstone.CS_GRP_JUMP):
        return [insn.operands[0].imm, insn.address + insn.size], None
    return [insn.address + insn.size], None


def reach(insns, lo, hi, starts, stop=()):
    seen, todo, indirect, external = set(), list(starts), [], set()
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        if not lo <= a < hi:
            external.add(a)
            continue
        need(a in insns, f'branch into the middle of an instruction at {a:#x}')
        seen.add(a)
        if a in stop:
            continue
        nxt, kind = successors(insns[a])
        if kind:
            indirect.append(a)
        todo.extend(nxt)
    return seen, indirect, external


def on_paths(insns, lo, hi, start, goal):
    """Instructions on some normal-flow path from start to goal (goal not expanded)."""
    fwd, indirect, _ = reach(insns, lo, hi, [start], stop={goal})
    need(not indirect, f'indirect jump on the path: {[hex(a) for a in indirect]}')
    need(goal in fwd, f'{goal:#x} not reachable from {start:#x}')
    preds = {}
    for a in fwd:
        if a == goal:
            continue
        for s in successors(insns[a])[0]:
            if s in fwd:
                preds.setdefault(s, set()).add(a)
    back, todo = set(), [goal]
    while todo:
        a = todo.pop()
        if a in back:
            continue
        back.add(a)
        todo.extend(preds.get(a, ()))
    return fwd & back


def order_from(insns, a, count):
    out = []
    while a in insns and len(out) < count:
        out.append(a)
        a += insns[a].size
    return out


def exact(elf, va, hexbytes, what):
    need(elf.read(va, len(hexbytes) // 2).hex() == hexbytes, f'bytes at {va:#x} ({what})')


def call_target(elf, insn):
    op = insn.operands[0]
    if op.type == x86.X86_OP_IMM:
        return ('direct', op.imm)
    need(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP, f'unexpected call form at {insn.address:#x}')
    slot = rip_target(insn, op)
    kind, value = elf.slot(slot)
    return (f'slot {slot:#x} {kind}', value)


CANON = {}
for full, subs in {
        'rax': 'eax ax al ah', 'rbx': 'ebx bx bl bh', 'rcx': 'ecx cx cl ch', 'rdx': 'edx dx dl dh',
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
MOVES = {'mov', 'movups', 'movdqu', 'movaps', 'movdqa', 'movupd', 'movapd', 'movq', 'movd', 'movzx'}


def canon(insn, reg):
    return CANON.get(insn.reg_name(reg))


def writes_reg(insn, name):
    return any(canon(insn, r) == name for r in insn.regs_access()[1])


# --------------------------------------------------------- byte-carry tracker
class Carry:
    """Track one tagged byte through register/memory moves on straight-line windows.

    Registers hold ('ptr', space, offset) or ('bytes', {index: tag}) or None.
    Memory holds tagged bytes and known 8-byte pointer slots. Instructions that
    are not modeled kill the registers they write and the tracked bytes they
    may store over; a store through an unknown base is recorded.
    """

    def __init__(self):
        self.reg, self.mem, self.ptrmem = {}, {}, {}
        self.unknown_stores, self.calls = [], []

    def addr(self, insn, op):
        m = op.mem
        if m.index != 0:
            return None
        if m.base == x86.X86_REG_RIP:
            return ('G', rip_target(insn, op))
        value = self.reg.get(canon(insn, m.base))
        if not value or value[0] != 'ptr':
            return None
        return (value[1], value[2] + m.disp)

    def store(self, insn, where, size, value):
        if where is None:
            self.unknown_stores.append(insn.address)
            return
        space, a = where
        for i in range(size):
            self.mem.pop((space, a + i), None)
        for k in [k for k in self.ptrmem if k[0] == space and a - 7 <= k[1] < a + size]:
            del self.ptrmem[k]
        if value and value[0] == 'bytes':
            for i, tag in value[1].items():
                if i < size:
                    self.mem[(space, a + i)] = tag
        elif value and value[0] == 'ptr' and size == 8:
            self.ptrmem[(space, a)] = value

    def load(self, where, size):
        if where is None:
            return None
        if size == 8 and where in self.ptrmem:
            return self.ptrmem[where]
        tags = {i: self.mem[(where[0], where[1] + i)] for i in range(size) if (where[0], where[1] + i) in self.mem}
        return ('bytes', tags) if tags else None

    def step(self, insn):
        m, ops = insn.mnemonic, insn.operands
        if m == 'call':
            args = {r: self.reg[r] for r in ARG_REGS if self.reg.get(r) and self.reg[r][0] == 'ptr'}
            self.calls.append((insn.address, args))
            for r in CALLER_SAVED:
                self.reg[r] = None
            return
        if m == 'lea':
            dst = canon(insn, ops[0].reg)
            where = self.addr(insn, ops[1])
            self.reg[dst] = ('ptr', where[0], where[1]) if where else None
            return
        if m in ('add', 'sub') and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_IMM:
            dst = canon(insn, ops[0].reg)
            value = self.reg.get(dst)
            if value and value[0] == 'ptr' and ops[0].size == 8:
                delta = ops[1].imm if m == 'add' else -ops[1].imm
                self.reg[dst] = ('ptr', value[1], value[2] + delta)
            else:
                self.reg[dst] = None
            return
        if m in MOVES and len(ops) == 2:
            dst, src = ops
            if dst.type == x86.X86_OP_MEM:
                value = self.reg.get(canon(insn, src.reg)) if src.type == x86.X86_OP_REG else None
                self.store(insn, self.addr(insn, dst), dst.size, value)
                return
            name = canon(insn, dst.reg)
            if src.type == x86.X86_OP_MEM:
                self.reg[name] = self.load(self.addr(insn, src), src.size)
            elif src.type == x86.X86_OP_REG:
                value = self.reg.get(canon(insn, src.reg))
                if value and value[0] == 'bytes':
                    value = ('bytes', {i: t for i, t in value[1].items() if i < min(src.size, dst.size)}) or None
                self.reg[name] = value
            else:
                self.reg[name] = None
            return
        # Unmodeled instruction: kill written registers and possibly-stored bytes.
        for r in insn.regs_access()[1]:
            name = canon(insn, r)
            if name and name != 'rsp':
                self.reg[name] = None
        for op in ops:
            if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE:
                self.store(insn, self.addr(insn, op), op.size, None)


def mode_carry(elf, poller):
    """Re-derive the RE-008 carry of poller byte +0x28 to the first byte at RSI of call 0x2aec151."""
    t = Carry()
    t.reg = {'rbx': ('ptr', 'S', 0), 'rsp': ('ptr', 'SP', 0)}
    t.mem[('S', 0x28)] = 'mode'
    # W1: state-0 entry copy (rbx = rdi = poller state; rsp+0x10 also saves rdi at 0x2aeaf57).
    exact(elf, 0x2aeaf42, '4889fb', 'mov rbx, rdi')
    exact(elf, 0x2aeaf57, '48897c2410', 'mov [rsp+0x10], rdi')
    for a in sorted(a for a in poller if 0x2aeaf5e <= a < 0x2aeaf6d):
        t.step(poller[a])
    need(t.mem.get(('S', 0x38)) == 'mode', 'entry copy does not place the mode byte at +0x38')
    after_w1 = sorted(f'+{a:#x}' for (s, a), tag in t.mem.items() if s == 'S')
    # W2: from the setter-argument copy to the call of 0x2af0660, processed linearly
    # (both arms of in-window branches; calls clobber caller-saved registers).
    t.reg = {'rbx': ('ptr', 'S', 0), 'rsp': ('ptr', 'SP', 0)}
    t.ptrmem = {('SP', 0x10): ('ptr', 'S', 0)}
    for a in sorted(a for a in poller if 0x2aebb0a <= a < 0x2aec151):
        t.step(poller[a])
    rsi = t.reg.get('rsi')
    need(rsi == ('ptr', 'S', 0x1728), f'rsi at 0x2aec151 is {rsi}')
    need(t.mem.get(('S', 0x1728)) == 'mode', 'mode byte is not the first byte at RSI for 0x2af0660')
    final = sorted(f'+{a:#x}' for (s, a), tag in t.mem.items() if s == 'S' and tag == 'mode')
    calls = []
    for addr, args in t.calls:
        target = call_target(elf, poller[addr])
        calls.append({'site': f'{addr:#x}', 'target': f'{target[1]:#x}' if isinstance(target[1], int) else target[1],
                      'via': target[0],
                      'pointer_args': {r: f'{v[1]}{v[2]:+#x}' for r, v in sorted(args.items())}})
    return {'after_entry_copy': after_w1, 'state_bytes_holding_mode_at_call': final,
            'rsi_at_0x2aec151': 'S+0x1728', 'unknown_base_stores': len(t.unknown_stores),
            'calls_in_window': calls}


def readonly_pointer_arg(insns, lo, hi, entry, reg):
    """Forward may-alias pass: the incoming pointer in `reg` is only read, never stored or passed on."""
    state = {entry: frozenset([reg])}
    todo, reads = [entry], set()
    while todo:
        a = todo.pop()
        insn = insns[a]
        held = set(state[a])
        for op in insn.operands:
            if op.type == x86.X86_OP_MEM and insn.mnemonic != 'lea':
                bases = {canon(insn, op.mem.base), canon(insn, op.mem.index)}
                if bases & held:
                    need(not op.access & capstone.CS_AC_WRITE, f'write through the tracked pointer at {a:#x}')
                    reads.add(a)
        if insn.mnemonic == 'call':
            need(not set(ARG_REGS) & held, f'tracked pointer passed to a call at {a:#x}')
            held -= set(CALLER_SAVED)
        elif insn.mnemonic == 'push':
            need(canon(insn, insn.operands[0].reg) not in held if insn.operands[0].type == x86.X86_OP_REG else True,
                 f'tracked pointer pushed at {a:#x}')
        elif insn.mnemonic in ('mov', 'lea') and len(insn.operands) == 2:
            dst, src = insn.operands
            if dst.type == x86.X86_OP_MEM and src.type == x86.X86_OP_REG:
                need(canon(insn, src.reg) not in held, f'tracked pointer stored to memory at {a:#x}')
            elif dst.type == x86.X86_OP_REG:
                name = canon(insn, dst.reg)
                derived = (src.type == x86.X86_OP_REG and canon(insn, src.reg) in held) or \
                          (insn.mnemonic == 'lea' and canon(insn, src.mem.base) in held)
                held.discard(name)
                if derived:
                    held.add(name)
        else:
            for r in insn.regs_access()[1]:
                held.discard(canon(insn, r))
        nxt, kind = successors(insn)
        need(kind is None, f'indirect jump at {a:#x} inside the callee')
        for s in nxt:
            if not lo <= s < hi:
                continue
            merged = state.get(s, frozenset()) | frozenset(held)
            if merged != state.get(s):
                state[s] = merged
                todo.append(s)
    return sorted(reads)


# ------------------------------------------------------------------ checks
def derive(data, extents, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == DIGEST, 'target digest mismatch')
    elf = Elf(data)
    ext = {}
    for start in (0x2ae41e0, 0x2aeaef0, 0x2af0660, 0x2af45f0, 0x5a69e60, 0x595aff0):
        need(start in extents, f'no FDE starts at {start:#x}')
        ext[start] = extents[start]
    rec = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': DIGEST},
           'fde_extents': {f'{s:#x}': f'{s:#x}..{e:#x}' for s, e in sorted(ext.items())}}

    # 1. CLI tag 2 -> executor target -> mode byte 2 -> poller.
    need(elf.table(0x60411c, 1) == [0x2ae45b7], 'executor table entry 0 (tag 2)')
    exact(elf, 0x2ae4604, 'c6834802000002', 'movb $2, 0x248(%rbx)')
    exact(elf, 0x2ae461d, '4c8db320020000' + '4c89f7' + 'e8c4680000', 'lea r14,[rbx+0x220]; mov rdi,r14; call')
    executor = decode(elf, 0x2ae41e0, ext[0x2ae41e0])
    straight = [a for a in sorted(executor) if 0x2ae45b7 <= a <= 0x2ae4627]
    for a in straight[:-1]:
        insn = executor[a]
        need(not insn.group(capstone.CS_GRP_JUMP) and insn.mnemonic != 'call', f'branch/call before poller at {a:#x}')
        need(not writes_reg(insn, 'rbx'), f'rbx rewritten at {a:#x}')
    need(executor[0x2ae4627].operands[0].imm == 0x2aeaef0, 'tag-2 poller call target')
    rec['cli'] = {'tag': 2, 'executor_table': '0x60411c[0] -> 0x2ae45b7', 'mode_store': '0x2ae4604 byte parent+0x248 = 2',
                  'poller_call': '0x2ae4627 -> 0x2aeaef0 with rdi = parent+0x220 (poller +0x28 = parent +0x248)',
                  'straight_line_instructions': len(straight)}

    # 2. Carry of the mode byte to 0x2af0660's input byte +0.
    poller = decode(elf, 0x2aeaef0, ext[0x2aeaef0])
    rec['mode_carry'] = mode_carry(elf, poller)
    vt = decode(elf, 0x5a69e60, ext[0x5a69e60])
    rec['mode_carry']['callee_0x5a69e60_rsi_reads'] = [f'{a:#x}' for a in readonly_pointer_arg(vt, 0x5a69e60, ext[0x5a69e60], 0x5a69e60, 'rsi')]

    # 3. 0x2af0660 dispatch and the mode test.
    start = decode(elf, 0x2af0660, ext[0x2af0660])
    lo, hi = 0x2af0660, ext[0x2af0660]
    exact(elf, 0x2af069e, '4989d5' + '4889f3' + '4989ff', 'mov r13,rdx; mov rbx,rsi; mov r15,rdi')
    exact(elf, 0x2af06a7, '0fb64621' + '488d0df63bb1fd', 'movzx eax,[rsi+0x21]; lea rcx,[0x6042a8]')
    outer = elf.table(0x6042a8, 5)
    need(0x6042a8 + 4 * 5 == 0x6042bc, 'outer table length bound')
    exact(elf, 0x2af0762, '488d0d533bb1fd', 'lea rcx,[0x6042bc] (inner table base)')
    need(outer == [0x2af06bb, 0x2af37fb, 0x2af3808, 0x2af074c, 0x2af071d], f'outer table {outer}')
    inner3 = elf.table(0x6042bc, 4)[3]
    need(inner3 == 0x2af0a45, 'inner table entry 3')
    exact(elf, 0x2af06c2, '0fb613', 'movzx edx, byte [rbx]')
    exact(elf, 0x2af06d9, '80fa02' + '0f8509010000', 'cmp dl,2; jne 0x2af07eb')
    exact(elf, 0x2af0a5f, 'e80c110500', 'call 0x2b41b70')
    state_stores = [a for a, insn in start.items() if insn.mnemonic == 'mov' and insn.operands[0].type == x86.X86_OP_MEM
                    and insn.operands[0].mem.disp == 0x21 and canon(insn, insn.operands[0].mem.base) == 'rbx']
    need(state_stores == [0x2af2438, 0x2af45bc], f'outer state stores {state_stores}')
    exact(elf, 0x2af45bc, 'c6432102' + '488b3c24' + 'e887c48f03', 'landing pad: state 2, _Unwind_Resume path')
    b41 = [a for a, insn in start.items() if insn.mnemonic == 'call' and insn.operands[0].type == x86.X86_OP_IMM
           and insn.operands[0].imm == 0x2b41b70]
    f45 = [a for a, insn in start.items() if insn.mnemonic == 'call' and insn.operands[0].type == x86.X86_OP_IMM
           and insn.operands[0].imm == 0x2af45f0]
    need(b41 == [0x2af0a5f] and f45 == [0x2af072f], f'call census {b41} {f45}')

    # 4. The mode-2 arm and the state-4 resume are closed and never reach 0x2b41b70.
    arm, indirect, external = reach(start, lo, hi, [0x2af06e2, 0x2af071d])
    need(not indirect, f'indirect jump on the mode-2 arm {indirect}')
    need(not external, f'arm leaves the FDE {external}')
    need(0x2af072f in arm and 0x2af0a5f not in arm and 0x2af0a45 not in arm, 'mode-2 partition')
    for a in arm:  # the future pointer (rbx = rsi at 0x2af06a1) is live across the whole arm
        insn = start[a]
        if writes_reg(insn, 'rbx'):
            tail = [start[b] for b in order_from(start, a, 8)]
            need(insn.mnemonic == 'pop' and any(i.mnemonic == 'ret' for i in tail)
                 and all(i.mnemonic in ('pop', 'ret') for i in tail[:[i.mnemonic for i in tail].index('ret') + 1]),
                 f'rbx redefined on the arm at {a:#x}')
    other, _, _ = reach(start, lo, hi, [0x2af07eb])
    need(0x2af0a5f in other and 0x2af072f not in other, 'non-2 arm partition')
    order = sorted(start)
    stored = {}
    for a in arm:
        if 0x2af2438 in successors(start[a])[0]:
            prev = start[order[order.index(a) - 1]]
            need(prev.mnemonic == 'mov' and prev.op_str.startswith('al, '), f'state value before {a:#x}')
            stored[f'{a:#x}'] = prev.operands[1].imm
    need(sorted(stored.values()) == [1, 4], f'arm state values {stored}')
    need(0x2af2436 not in arm, 'state 3 store reachable from the arm')
    need(0x2af45bc not in arm, 'unwind-only state-2 store reachable by normal flow')
    exits = {'ret': sorted(f'{a:#x}' for a in arm if start[a].mnemonic == 'ret'),
             'ud2': sorted(f'{a:#x}' for a in arm if start[a].mnemonic == 'ud2'),
             'calls': [], 'locations': {}}
    for a in sorted(arm):
        insn = start[a]
        if insn.mnemonic == 'call':
            kind, value = call_target(elf, insn)
            exits['calls'].append(f'{a:#x} {kind} -> ' + (f'{value:#x}' if isinstance(value, int) else value))
        if insn.mnemonic == 'lea' and insn.operands[1].mem.base == x86.X86_REG_RIP:
            va = rip_target(insn, insn.operands[1])
            if elf.section_of(va) == '.data.rel.ro':
                try:
                    exits['locations'][f'{a:#x}'] = elf.location(va)
                except (Fail, UnicodeDecodeError, ValueError):
                    pass
    rec['startup_future'] = {
        'outer_table': {'base': '0x6042a8', 'entries': [f'{x:#x}' for x in outer], 'bound': 'entry 5 would be inner table base 0x6042bc'},
        'inner_table_entry_3': '0x6042bc[3] -> 0x2af0a45',
        'mode_test': '0x2af06c2 movzx edx,[rbx]; 0x2af06d9 cmp dl,2; jne 0x2af07eb',
        'state_stores': '0x2af2438 mov [rbx+0x21], al (normal flow); 0x2af45bc mov byte [rbx+0x21], 2 (landing pad before _Unwind_Resume)',
        'mode2_arm_instructions': len(arm), 'non2_arm_instructions': len(other),
        'mode2_arm_state_values': stored, 'mode2_arm_exits': exits,
        'calls_0x2b41b70': ['0x2af0a5f'], 'calls_0x2af45f0': ['0x2af072f']}

    # 5. Completed result transfer on the arm.
    exact(elf, 0x2af06e2, 'c6432300' + '488b16' + 'f048ff02' + '0f8e8c320000', 'Arc clone with overflow trap')
    exact(elf, 0x2af06f3, '48be0000000000000080' + '48897328' + '48894b40' + '48895348', 'future +0x28/+0x40/+0x48')
    exact(elf, 0x2af0709, 'c6832811000001' + '888329110000' + 'c6832a11000000', 'future bytes +0x1128..+0x112a')
    exact(elf, 0x2af071d, '4c8d7328' + '488dbc24f0050000' + '4c89f6' + '4c89ea' + 'e8bc3e0000', 'call 0x2af45f0(O=rsp+0x5f0)')
    exact(elf, 0x2af0734, '83bc24f005000002' + '7545' + '49c70702000000' + 'b004', 'pending: [r15]=2, state 4')
    exact(elf, 0x2af0783, '4c893c24' + '488dbc2458210000' + '488db424f0050000' + 'bab8030000', 'save r15; memcpy args')
    exact(elf, 0x2af07a2, '4c89f7' + 'e84624fdff', 'drop completed inner future 0x2ac2bf0')
    exact(elf, 0x2af07aa, '4c8bb424d8240000' + '498b7618' + '0fb67b22', 'r14 = copy+0x380; rsi=[r14+0x18]; edi=[rbx+0x22]')
    exact(elf, 0x2af07c0, '4885c0' + '488b3c24' + '0f8548300000', 'test rax; rdi=[rsp]; jne 0x2af3815')
    exact(elf, 0x2af07cd, '488db42458210000' + 'bab8030000', 'memcpy(r15, copy, 0x3b8)')
    exact(elf, 0x2af07e0, 'c6432300' + 'b001', 'state 1')
    for va in (0x2af079c, 0x2af07da):
        kind, name = call_target(elf, start[va])
        need(name == 'memcpy', f'{va:#x} is not memcpy')
    need(0x2158 + 0x380 == struct.unpack('<I', elf.read(0x2af07ae, 4))[0], 'copy offset of result +0x380')
    kind, checker = call_target(elf, start[0x2af07ba])
    need(checker == 0x595aff0, 'hardfork checker slot')
    for a in [a for a in sorted(arm) if 0x2af0783 < a < 0x2af07c3]:
        insn = start[a]
        for op in insn.operands:
            if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE and insn.mnemonic != 'lea':
                need(not (canon(insn, op.mem.base) == 'rsp' and op.mem.disp < 8), f'[rsp] overwritten at {a:#x}')
    for a in [a for a in sorted(arm) if a < 0x2af0783]:
        need(not writes_reg(start[a], 'r15'), f'r15 rewritten at {a:#x}')
    rec['result_transfer'] = {
        'inner_call': '0x2af072f 0x2af45f0(rdi=rsp+0x5f0, rsi=rbx+0x28, rdx=r13)',
        'copy': 'memcpy(rsp+0x2158, rsp+0x5f0, 0x3b8) at 0x2af079c',
        'box_word': '0x2af07aa r14 = [rsp+0x24d8] = result+0x380',
        'checker': '0x2af07ba slot 0x64e7468 -> 0x595aff0(edi = byte future+0x22, rsi = [result+0x380]+0x18)',
        'return': 'memcpy([rsp] = r15 = caller output, rsp+0x2158, 0x3b8) at 0x2af07da; state 1'}

    # 6. Poller: result +0x380 -> rbp -> engine builder rdi.
    exact(elf, 0x2aec13a, '4c8db328170000' + '488dbc24e0030000' + '4c89f6' + '488b542418' + 'e80a450000', 'call 0x2af0660')
    exact(elf, 0x2aec156, '83bc24e003000002' + '7509' + '41c60703', 'pending')
    exact(elf, 0x2aec169, '488dbc24d01b0000' + '488db424e0030000' + 'ba80030000', 'memcpy prefix 0x380')
    exact(elf, 0x2aec184, '488bac2460070000', 'mov rbp,[rsp+0x760]')
    need(0x3e0 + 0x380 == 0x760, 'poller result word offset')
    exact(elf, 0x2aec3e9, '4889ef' + '4c89f6' + 'ff154bb09f03', 'mov rdi,rbp; mov rsi,r14; call [slot]')
    kind, builder = call_target(elf, poller[0x2aec3ef])
    need(builder == 0x5a6bfb0, 'engine builder slot target')
    path = on_paths(poller, 0x2aeaef0, ext[0x2aeaef0], 0x2aec18c, 0x2aec3e9)
    writers = [f'{a:#x}' for a in sorted(path) if writes_reg(poller[a], 'rbp')]
    need(not writers, f'rbp written on the path: {writers}')
    path_calls = []
    for a in sorted(path):
        if poller[a].mnemonic == 'call':
            kind, value = call_target(elf, poller[a])
            path_calls.append(f'{a:#x} {kind} -> ' + (f'{value:#x}' if isinstance(value, int) else value))
    rec['poller_handoff'] = {
        'call': '0x2aec151 0x2af0660(rdi=rsp+0x3e0, rsi=S+0x1728, rdx=[rsp+0x18])',
        'pending': '0x2aec156 [rsp+0x3e0]==2 -> byte [r15]=3 -> 0x2aec9fd',
        'box_word': '0x2aec184 rbp = [rsp+0x760] = output+0x380',
        'path_instructions_0x2aec18c_to_0x2aec3e9': len(path), 'rbp_writers_on_path': writers,
        'calls_on_path': path_calls,
        'builder_call': '0x2aec3ef slot 0x64e7440 -> 0x5a6bfb0 (rdi = rbp, rsi = r14 = rsp+0x3e0 copy of S+0xb30, edx = byte S+0x2a1a)'}

    # 7. Failure exits named by Location records.
    for va, text in {0x64480e8: 'node/src/startup.rs:43:15', 0x6448100: 'node/src/startup.rs:60:21'}.items():
        need(elf.location(va) == text, f'Location {va:#x}')
    exact(elf, 0x2af37fb, '488d3de6489503' + 'ff1560db9e03', 'state 1 resume panic')
    exact(elf, 0x2af3808, '488d3dd9489503' + 'ff154bdb9e03', 'state 2 resume panic')
    exact(elf, 0x2af383c, '488d05798494fd', 'lea template 0x43bcbc')
    need(elf.read(0x43bcbc, 39) == b'\x25failed to validate hardfork version: \xc0', 'hardfork template')
    exact(elf, 0x2af38d2, '488d1527489503' + '488db424f0050000' + 'ff15d1bd9e03' + 'e993000000', 'panic_fmt + jmp ud2')
    exact(elf, 0x2af397f, '0f0b', 'ud2')
    slots = {}
    for va in (0x2af3802, 0x2af380f, 0x2af38e1):
        kind, value = call_target(elf, decode(elf, va, va + 6)[va])
        slots[f'{va:#x}'] = f'{kind} -> {value:#x}'
    rec['failure_exits'] = {
        'arc_overflow': '0x2af06ed lock inc [Arc]; jle 0x2af397f -> ud2',
        'pending': 'output tag 2, state 4; resume 0x6042a8[4] -> 0x2af071d re-polls 0x2af45f0',
        'hardfork_version': '0x2af07c7 nonzero 0x595aff0 -> 0x2af3815 format "failed to validate hardfork version: {}" '
                            '-> panic_fmt at node/src/startup.rs:60:21 (0x2af38e1) -> ud2 0x2af397f',
        'resume_after_completion': '0x6042a8[1] -> 0x2af37fb Location node/src/startup.rs:43:15',
        'resume_after_panic': '0x6042a8[2] -> 0x2af3808 Location node/src/startup.rs:43:15',
        'panic_slots': slots}

    # 7b. Named file inputs of the two checks on the route (call shape, names and strings only).
    def name_record(va):
        kind, ptr = elf.slot(va)
        need(kind == 'relative', f'name record {va:#x}')
        return elf.read(ptr, struct.unpack('<Q', elf.read(va + 8, 8))[0]).decode()
    exact(elf, 0x595affb, '4889f3' + '89fd' + '488d3511b8b500', 'checker: rbx=rsi; ebp=edi; lea rsi,[0x64b6818]')
    need(name_record(0x64b6818) == 'node_metadata', 'checker name record')
    exact(elf, 0x595b024, '488d0d4db7b500', 'lea rcx,[0x64b6778]')
    need(elf.location(0x64b6778) == 'base/src/data_cache.rs:97:9', 'checker data-cache Location')
    exact(elf, 0x595b135, '488d3d3d6cadfa', 'lea rdi,[0x431d79]')
    need(elf.read(0x431d79, 37) == b'\x23unexpected state hardfork version: \xc0', 'checker mismatch template')
    exact(elf, 0x5a69e78, '4c8b35996aa700', 'visor check: root cell slot 0x64e0918')
    need(elf.slot(0x64e0918) == ('relative', 0x64f06c0), 'root cell relocation')
    exact(elf, 0x5a69ea0, '488d35bbbe9cfa', 'lea rsi,[0x435d62]')
    need(elf.read(0x435d62, 49) == b'\xc0\x2f/hyperliquid_data/spawn_visor_time_lock_alerter', 'visor template')
    exact(elf, 0x5a69eca, '488d0d1feaa400', 'lea rcx,[0x64b88f0]')
    need(elf.location(0x64b88f0) == 'node/src/visor_time_lock.rs:46:53', 'visor Location')
    exact(elf, 0x5a69f60, '488d052c0fedfa', 'lea rax,[0x93ae93]')
    need(elf.read(0x93ae93, 5) == b'.json', 'visor suffix')
    rec['named_inputs'] = {
        'hardfork_checker_0x595aff0': 'name record 0x64b6818 "node_metadata"; Location 0x64b6778 base/src/data_cache.rs:97:9; '
                                      'mismatch template 0x431d79 "unexpected state hardfork version: {}..."',
        'visor_time_lock_0x5a69e60': 'root cell 0x64f06c0 (slot 0x64e0918) with template 0x435d62 '
                                     '"{}/hyperliquid_data/spawn_visor_time_lock_alerter"; Location node/src/visor_time_lock.rs:46:53; '
                                     'suffix 0x93ae93 ".json"'}

    # 8. Cited prerequisite anchors (RE-009-node115-startup-result-task-state): 0x2af45f0 result +0x380.
    exact(elf, 0x2af4cf0, '4c8db3f8000000' + '488dbc2430030000' + '4c89f6' + '488b542410' + 'e83424feff', 'poll 0x2ad7140')
    exact(elf, 0x2af4d43, '83bc244006000002' + '0f857d110000' + '4c8bbc2470060000', 'discriminant 2; r15 = result+0x30')
    exact(elf, 0x2af523a, '4c897c2410', 'save L')
    exact(elf, 0x2af5c23, '488b442410' + '48898580030000', 'O+0x380 = L')
    rec['cited_anchors'] = {'RE-009-node115-startup-result-task-state': ['0x2af4d07 call 0x2ad7140', '0x2af4d51 L = result+0x30',
                                                                       '0x2af523a save L', '0x2af5c28 O+0x380 = L']}
    return rec


CONTROLS = [
    ('mode immediate 2 -> 3', 0x2af06db, b'\x03'),
    ('outer table entry 4 -> state-3 block', 0x6042b8, struct.pack('<i', 0x2af074c - 0x6042a8)),
    ('pending jump redirected into the non-2 arm', 0x2af0747, b'\xe9' + struct.pack('<i', 0x2af0a45 - 0x2af074c)),
    ('rbp written on the handoff path', 0x2aec369, bytes.fromhex('4889dd')),
    ('result copy reads +0x388', 0x2af07ae, struct.pack('<I', 0x24e0)),
    ('carry reads +0xb18', 0x2aebfb7, struct.pack('<I', 0xb18)),
    ('engine builder slot retargeted', None, None),
    ('Location line 60 -> 61', 0x6448110, struct.pack('<I', 61)),
    ('visor check writes its pointer', 0x5a69f02, bytes.fromhex('c60302')),
    ('second call into 0x2b41b70 on the arm', 0x2af0747, b'\xe8' + struct.pack('<i', 0x2b41b70 - 0x2af074c)),
]


def mutated(image, va, patch):
    elf = Elf(image)
    data = bytearray(image)
    if va is None:  # retarget the RELATIVE addend of slot 0x64e7440
        rela = elf.secs['.rela.dyn']
        for pos in range(rela[4], rela[4] + rela[5], 24):
            r_off, info, _ = struct.unpack_from('<QQq', image, pos)
            if r_off == 0x64e7440 and info & 0xffffffff == 8:
                struct.pack_into('<q', data, pos + 16, 0x5a6bfb0 + 0x10)
        return bytes(data)
    off = elf.off(va, len(patch))
    data[off:off + len(patch)] = patch
    return bytes(data)


def main():
    image = TARGET.read_bytes()
    need(hashlib.sha256(image).hexdigest() == DIGEST, 'target digest mismatch')
    _, fdes, _ = fde_extents(image)
    extents = {}
    for fde in fdes:
        extents.setdefault(fde['start'], fde['end'])
    rec = derive(image, extents)
    controls = []
    for name, va, patch in CONTROLS:
        try:
            derive(mutated(image, va, patch), extents, authenticate=False)
            outcome = 'ACCEPTED'
        except Fail as exc:
            outcome = f'rejected: {exc}'
        controls.append({'control': name, 'outcome': outcome})
        need(outcome != 'ACCEPTED', f'corruption control accepted: {name}')
    rec['corruption_controls'] = controls
    text = json.dumps(rec, indent=1, sort_keys=True) + '\n'
    if '--write' in sys.argv:
        RECORDS.write_text(text, encoding="utf-8")
    else:
        need(RECORDS.read_text(encoding="utf-8") == text, 'records.json differs from the re-derived records')
    print(f"OK: authenticated {DIGEST[:16]}...; tag 2 sets mode 2; carry reaches 0x2af0660 input +0; "
          f"mode-2 arm {rec['startup_future']['mode2_arm_instructions']} instructions never reach 0x2af0a5f; "
          f"result +0x380 reaches 0x5a6bfb0 rdi over {rec['poller_handoff']['path_instructions_0x2aec18c_to_0x2aec3e9']} "
          f"path instructions; {len(controls)}/{len(controls)} corruption controls rejected")


if __name__ == '__main__':
    try:
        main()
    except Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
