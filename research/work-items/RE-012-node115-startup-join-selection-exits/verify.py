#!/usr/bin/env python3
"""RE-012 node #115: selection checks and exits of the startup join helper 0x56467d0.

Re-derives every claim of the packet README from the pinned ELF: the
normal-flow control-flow graph of the join helper, the census of its result
tag stores, the branch edge each exit requires, the dominator chain in front
of the success store, register and stack-slot reaching definitions for every
compared or returned value, and the binding of the helper's arguments to
fields of the gossip startup future 0x2ad7140 at the call 0x2ad9fcc.

Static only: the target is read as bytes and decoded with Capstone. It is
never executed or emulated.

    python3 research/work-items/RE-012-node115-startup-join-selection-exits/verify.py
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

    def slot(self, va):
        """Resolve a pointer slot to ('relative', target) or ('import', name)."""
        if va in self.relative:
            return ('relative', self.relative[va])
        if va in self.globdat:
            return ('import', self.dynsym_name(self.globdat[va]))
        raise Fail(f'slot {va:#x} has no RELATIVE/GLOB_DAT relocation')

    def plt_name(self, va):
        """Name of the import behind a PLT stub `jmp [rip+disp32]` (R_X86_64_JUMP_SLOT)."""
        stub = self.read(va, 6)
        need(stub[:2] == b'\xff\x25', f'{va:#x} is not a PLT stub')
        slot = va + 6 + struct.unpack('<i', stub[2:])[0]
        need(slot in self.jumpslot, f'PLT slot {slot:#x} has no JUMP_SLOT relocation')
        return self.dynsym_name(self.jumpslot[slot])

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


NORETURN = set()   # direct call targets that never return (filled by derive: the _Unwind_Resume PLT stub)


def successors(insn):
    """Normal-flow successors. Calls are assumed to return (over-approximation), except calls into NORETURN."""
    m = insn.mnemonic
    if m in ('ret', 'ud2', 'int3', 'hlt'):
        return [], None
    if m == 'call' and insn.operands[0].type == x86.X86_OP_IMM and insn.operands[0].imm in NORETURN:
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


# ------------------------------------------------------------ graph helpers
JOIN, JOIN_END = 0x56467d0, 0x56471a8          # join helper FDE
GOSSIP, GOSSIP_END = 0x2ad7140, 0x2adce3a      # gossip startup future poll FDE
CALL_SITE, WINDOW = 0x2ad9fcc, 0x2ad9e7a       # call into the join helper; start of its argument window
CALL_SITE_SLOT = 0x64e7388
LOADER = 0x59ffa30                             # db-home checkpoint loader (RE-009 packets)
BUILDER_SLOT, BUILDER = 0x64e73a0, 0x3c13610   # state builder (RE-016 / RE-012 joined-state packets)
GOSSIP_LOC = 0x64aaf58                         # node/src/gossip_config.rs:439:81
UNWIND_RESUME = 0x63f0a50


def preds_of(insns, nodes):
    preds = {}
    for a in nodes:
        for s in successors(insns[a])[0]:
            if s in nodes:
                preds.setdefault(s, set()).add(a)
    return preds


def writes(insn, name):
    """Register write, counting a call as a write of every caller-saved register."""
    if insn.mnemonic == 'call' and name in CALLER_SAVED:
        return True
    return writes_reg(insn, name)


READ_ONLY = {'cmp', 'test', 'push', 'bt', 'ucomisd', 'ucomiss', 'comisd', 'comiss', 'nop', 'call', 'jmp',
             'prefetcht0', 'prefetcht1', 'prefetcht2', 'prefetchnta'}


def stores(insn):
    """Memory operands the instruction may write: Capstone's write flag, or a memory operand 0 of any
    instruction that is not read-only. Capstone 5.0.7 flags some SSE store destinations as read only."""
    out = []
    for n, op in enumerate(insn.operands):
        if op.type != x86.X86_OP_MEM or insn.mnemonic == 'lea':
            continue
        if op.access & capstone.CS_AC_WRITE or (n == 0 and insn.mnemonic not in READ_ONLY):
            out.append(op)
    return out


def mem_write(insn, base, lo, hi):
    """Memory write through base overlapping [base+lo, base+hi); an index register counts as overlap."""
    for op in stores(insn):
        if canon(insn, op.mem.base) == base and (op.mem.index != 0 or (op.mem.disp < hi and lo < op.mem.disp + op.size)):
            return True
    return False


def reaching(insns, preds, goal, is_writer):
    """Writers that reach goal along normal-flow edges without an intervening writer; roots have no predecessor."""
    writers, roots, seen = set(), set(), set()
    todo = list(preds.get(goal, ()))
    if not todo:
        roots.add(goal)
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        if is_writer(insns[a]):
            writers.add(a)
            continue
        p = preds.get(a)
        if p:
            todo.extend(p)
        else:
            roots.add(a)
    return writers, roots


def reach_cut(insns, lo, hi, start, cut_edges=(), cut_nodes=()):
    seen, todo = set(), [start]
    while todo:
        a = todo.pop()
        if a in seen or not lo <= a < hi or a in cut_nodes:
            continue
        seen.add(a)
        for s in successors(insns[a])[0]:
            if (a, s) not in cut_edges:
                todo.append(s)
    return seen


def h(v):
    return f'{v:#x}'


# ------------------------------------------------------------ join helper
# Result tag stores through the saved output pointer r13 (byte or qword at +0).
OUT_STORES = {0x564699b: 0x42, 0x5646ad7: 'rbp', 0x5646b07: 0x3a, 0x5646c37: 0x43, 0x5646ccd: 0x3c, 0x5646ef8: 0x44}

# name -> (site that is reached, branch edges whose removal makes it unreachable, meaning)
EXITS = {
    'join_error_panic': (0x5646f41, [(0x5646815, 0x5646f02)], 'pthread_join status nonzero -> panic_fmt "failed to join thread: {}"'),
    'packet_shared_panic': (0x5646f5c, [(0x5646832, 0x5646f49), (0x5646847, 0x5646f49)],
                            'result packet not exclusively owned -> expect_failed-shaped call "threads should not terminate unexpectedly"'),
    'result_absent_panic': (0x5646f6b, [(0x564686a, 0x5646f64)], 'taken result word was i64::MIN+1 -> unwrap_failed-shaped call, std Location'),
    'thread_panicked': (0x564699b, [(0x56468fd, 0x5646903)], 'result word i64::MIN: drop the payload box, tag 0x42'),
    'thread_error': (0x5646ad7, [(0x56469f3, 0x5646aa2)], 'inner tag byte != 0x44: inner result copied out unchanged (tag byte in rbp)'),
    'height_mismatch': (0x5646b07, [(0x5646a09, 0x5646b07)], 'state +0x28 != third argument: tag 0x3a, +8 state height, +0x10 expected height'),
    'no_local_checkpoint_panic': (0x5646f7a, [(0x5646a41, 0x5646f73)],
                                  '0x59ffa30 result word i64::MIN -> unwrap_failed-shaped call, node/src/gossip_config.rs:439:81'),
    'path_clone_alloc_failure': (0x5646f9c, [(0x5646a83, 0x5646f94)], 'allocation for the cloned path bytes failed'),
    'built_byte_mismatch': (0x5646c37, [(0x5646bb7, 0x5646c37)], 'builder box byte +0xb9a != fourth argument byte: tag 0x43'),
    'digest_mismatch': (0x5646ccd, [(0x5646cad, 0x5646cb3)], '32 computed bytes != 32 bytes at fifth argument: tag 0x3c, +1 computed, +0x21 expected'),
    'aux_alloc_failure': (0x5646f8c, [(0x5646ea8, 0x5646f82)], '0xb0-byte allocation failed'),
    'success': (0x5646ef8, [(0x5646cad, 0x5646df7)], 'tag 0x44, +8 builder box, +0x10..+0x30 loader record, +0x30 0xb0 allocation'),
}

# Instructions that every path to the success store passes, in dominator order.
SUCCESS_CHAIN = [0x564680d, 0x5646815, 0x5646832, 0x5646847, 0x564686a, 0x56468fd, 0x56469f3, 0x5646a09,
                 0x5646a27, 0x5646a41, 0x5646ba2, 0x5646bb7, 0x5646bdb, 0x5646bf0, 0x5646cad, 0x5646e9f, 0x5646ea8]

# (goal, register or (stack lo, hi), expected writers, meaning)
FLOWS = [
    (0x5646a06, 'r14', {0x564687a}, 'expected height = r12 copy'),
    (0x564687a, 'r12', {0x56467ec}, 'r12 = third argument rdx'),
    (0x5646a06, 'rbx', {0x56469fe}, 'state height = [state+0x28]'),
    (0x56469fe, 'r12', {0x5646881}, 'state pointer = [packet+0x18]'),
    (0x56469ef, 'rbp', {0x564687d}, 'inner tag = [packet+0x10]'),
    (0x5646881, 'rax', {0x5646857}, 'packet pointer reloaded from the handle copy'),
    (0x5646857, (0x38, 0x40), {0x56467fd}, 'handle copy: thread word +0x30, packet word +0x38'),
    (0x5646a27, 'rdx', {0x5646a24}, 'loader height argument'),
    (0x5646a24, 'rbp', {0x5646a03}, 'rbp = expected height'),
    (0x5646a27, 'rsi', {0x5646a1c}, 'loader second argument = seventh argument'),
    (0x5646ba2, 'rdi', {0x5646b9f}, 'builder first argument'),
    (0x5646b9f, 'r12', {0x5646881}, 'builder input = joined state pointer'),
    (0x5646b6a, 'rax', {0x5646b62}, 'source of the 0x30-byte builder third argument'),
    (0x5646ba8, 'r15', {0x56467e9}, 'expected byte = fourth argument'),
    (0x5646ba8, 'rax', {0x5646ba2}, 'compared box = builder return'),
    (0x5646c8f, 'rbx', {0x5646bf6, 0x5646c5e}, 'expected digest pointer reloads'),
    (0x5646bf6, (0x58, 0x60), {0x5646875}, 'saved expected digest pointer'),
    (0x5646c5e, (0x58, 0x60), {0x5646875}, 'saved expected digest pointer'),
    (0x5646875, 'rbx', {0x56467e6}, 'rbx = fifth argument r8'),
    (0x5646cd2, 'rbx', {0x5646bf6, 0x5646c5e}, 'digest-mismatch payload source'),
    (0x5646b0c, 'rbx', {0x56469fe}, 'height-mismatch payload +8'),
    (0x5646b10, 'rbp', {0x5646a03}, 'height-mismatch payload +0x10'),
    (0x5646eeb, (0x48, 0x50), {0x5646bc1}, 'success +8 source slot'),
    (0x5646bc1, 'rax', {0x5646ba2}, 'saved builder return'),
    (0x5646ef4, 'rbx', {0x5646eae}, 'success +0x30 = 0xb0 allocation'),
    (0x5646eae, 'rax', {0x5646e9f}, 'allocation return'),
    (0x5646e9f, 'rdi', {0x5646e9a}, 'allocation size 0xb0'),
    (0x5646ec7, (0x20, 0x28), {0x5646a47}, 'success +0x10 = loader word 0'),
    (0x5646ed0, (0x28, 0x30), {0x5646a54}, 'success +0x18 = loader word 1'),
    (0x5646ed9, (0x68, 0x70), {0x5646b48}, 'success +0x20 = loader word 2'),
    (0x5646ee2, (0x50, 0x58), {0x5646a69}, 'success +0x28 = loader word 3'),
    (0x5646e92, 'rbp', {0x5646bb4}, 'height word of the 0xb0 record'),
    (0x5646bb4, 'r14', {0x564687a}, 'r14 still the expected height'),
    (0x5646e0f, 'r15', {0x5646bd6}, '0xb0 record +0x10 source'),
    (0x5646bd6, (0x8, 0x10), {0x5646870}, 'taken result word [packet+0x58]'),
    (0x5646e17, 'r12', {0x5646baf, 0x5646c59}, '0xb0 record +0x18 source (two reloads of [rsp+0x18])'),
    (0x5646baf, (0x18, 0x20), {0x56468b9}, 'word [packet+0x60]'),
    (0x5646c59, (0x18, 0x20), {0x56468b9}, 'word [packet+0x60]'),
    (0x5646e1f, (0x78, 0x80), {0x56469f9}, '0xb0 record +0x20 source'),
    (0x56469f9, 'rbx', {0x56468be}, 'word [packet+0x68]'),
    (0x5646e2c, (0x10, 0x18), {0x56467e1}, '0xb0 record +0x28..+0xa8 from the sixth argument'),
]


def join_helper(elf, ext):
    need(ext.get(JOIN) == JOIN_END, 'join helper FDE extent')
    insns = decode(elf, JOIN, JOIN_END)
    live, indirect, external = reach(insns, JOIN, JOIN_END, [JOIN])
    need(not indirect and not external, 'join helper has indirect or external normal-flow edges')
    preds = preds_of(insns, live)
    rets = sorted(a for a in live if insns[a].mnemonic == 'ret')
    traps = sorted(a for a in live if insns[a].mnemonic == 'ud2')
    need(rets == [0x5646df6] and traps == [0x5646fa2], f'terminals {rets} {traps}')
    rsp_writers = sorted(a for a in live if writes_reg(insns[a], 'rsp') and insns[a].mnemonic not in ('call',))
    need(rsp_writers == [0x56467d0, 0x56467d1, 0x56467d3, 0x56467d5, 0x56467d7, 0x56467d9, 0x56467da,
                         0x5646de5, 0x5646dec, 0x5646ded, 0x5646def, 0x5646df1, 0x5646df3, 0x5646df5, 0x5646df6],
         f'rsp writers {[h(a) for a in rsp_writers]}')

    # 1. Census of result-tag stores through r13 and the provenance of r13.
    census = {}
    for a in sorted(live):
        if mem_write(insns[a], 'r13', 0, 1):
            ops = insns[a].operands
            census[a] = ops[1].imm if ops[1].type == x86.X86_OP_IMM else canon(insns[a], ops[1].reg)
            need(ops[0].mem.disp == 0, f'out-store census: displacement at {h(a)}')
    need(census == OUT_STORES, f'out-store census {[(h(a), v) for a, v in census.items()]}')
    for a in census:
        w, roots = reaching(insns, preds, a, lambda i: writes(i, 'r13'))
        need(w == {0x56467ef} and not roots, f'r13 reaching {h(a)}')

    # 2. The edge each exit requires.
    exits = {}
    for name, (site, edges, meaning) in EXITS.items():
        need(site in live, f'exit {name} unreachable')
        for a, b in edges:
            need(b in successors(insns[a])[0], f'exit {name}: {h(a)}->{h(b)} is not an edge')
        need(site not in reach_cut(insns, JOIN, JOIN_END, JOIN, cut_edges=set(edges)), f'exit {name}: edge cut leaves {h(site)} reachable')
        exits[name] = {'site': h(site), 'requires_edge': [f'{h(a)}->{h(b)}' for a, b in edges], 'meaning': meaning}

    # 3. Dominator chain in front of the success store.
    for c in SUCCESS_CHAIN:
        need(0x5646ef8 not in reach_cut(insns, JOIN, JOIN_END, JOIN, cut_nodes={c}), f'dominator {h(c)} of success store')
    for c, d in zip(SUCCESS_CHAIN, SUCCESS_CHAIN[1:]):
        need(d not in reach_cut(insns, JOIN, JOIN_END, JOIN, cut_nodes={c}), f'dominator order {h(c)} before {h(d)}')

    # 4. Reaching definitions for every compared or returned value.
    flows = []
    for goal, what, expect, meaning in FLOWS:
        if isinstance(what, tuple):
            lo, hi = what
            w, roots = reaching(insns, preds, goal, lambda i, lo=lo, hi=hi: mem_write(i, 'rsp', lo, hi))
            label = f'[rsp+{lo:#x}]'
        else:
            w, roots = reaching(insns, preds, goal, lambda i, r=what: writes(i, r))
            label = what
        need(w == expect and not roots, f'reaching {label} at {h(goal)}: {[h(a) for a in sorted(w)]} roots {len(roots)}')
        flows.append(f'{h(goal)} {label} <- {",".join(h(a) for a in sorted(w))} ({meaning})')
    seventh = sorted(a for a in live if mem_write(insns[a], 'rsp', 0x250, 0x258))
    need(not seventh, 'seventh argument slot written')

    # 5. Call targets through direct displacements and relocated slots.
    calls = {}
    for va in (0x5646a27, 0x5646ba2, 0x5646bdb, 0x5646bf0, 0x5646e9f, 0x5646f41, 0x5646f5c, 0x5646f6b, 0x5646f7a,
               0x5646f8c, 0x5646f9c, 0x5646a7a, 0x5646a97, 0x5646ec1, 0x5646b29, 0x5646cee):
        kind, value = call_target(elf, insns[va])
        calls[h(va)] = f'{kind} -> {value if isinstance(value, str) else h(value)}'
    expected_calls = {0x5646a27: LOADER, 0x5646ba2: BUILDER, 0x5646bdb: 0x4e46090, 0x5646bf0: 0x41c5140,
                      0x5646e9f: 0x6355830, 0x5646f41: 0x1680e80, 0x5646f5c: 0x1680bd0, 0x5646f6b: 0x1680c10,
                      0x5646f7a: 0x1680c10, 0x5646f8c: 0x141e251, 0x5646f9c: 0x141e264, 0x5646a7a: 0x6355830,
                      0x5646b29: 0x5634bf0, 0x5646cee: 0x5642360}
    for va, target in expected_calls.items():
        need(call_target(elf, insns[va])[1] == target, f'call target at {h(va)}')
    need(call_target(elf, insns[0x5646ba2])[0] == f'slot {BUILDER_SLOT:#x} relative', 'builder slot')
    for va in (0x5646a97, 0x5646ec1):
        need(call_target(elf, insns[va])[1] == 'memcpy', f'memcpy at {h(va)}')

    # 5b. Pinned instruction bytes: entry bindings, checks, payloads and calls.
    exact(elf, 0x56467e1, '4c894c2410' '4c89c3' '4189cf' '4989d4' '4989fd' '4c8bb42450020000',
          'entry: [rsp+0x10]=r9, rbx=r8, r15d=ecx, r12=rdx, r13=rdi, r14=[rsp+0x250]')
    exact(elf, 0x56467fa, '0f1006' '0f29442430' '488b7e10' '48897c2440' '31f6' 'ff157dade900' '85c0' '0f85e7060000',
          'copy handle, pthread_join(handle+0x10, NULL), status test')
    need(elf.slot(0x64e1590) == ('import', 'pthread_join'), 'pthread_join import')
    exact(elf, 0x564682c, 'f0480fb15108' '0f8511070000' '488b01' '48c7410801000000' '4883f801' '0f85fc060000',
          'packet weak lock and strong-count test')
    exact(elf, 0x564685c, '488b5058' '48ffc1' '48894858' '4839ca' '0f84f4060000', 'take [packet+0x58], leave i64::MIN+1')
    exact(elf, 0x56468ee, '48b80000000000000080' '4839442408' '0f85a2000000', 'result word i64::MIN test')
    exact(elf, 0x56469ef, '4080fd44' '0f85a9000000' '48895c2478' '498b5c2428' '4c89f5' '4c39f3' '0f85f8000000',
          'inner tag 0x44 and height test')
    exact(elf, 0x5646a14, '488dbc2480000000' '488bb42450020000' '4889ea' 'e804903b00', 'call 0x59ffa30(out, seventh, height)')
    exact(elf, 0x5646a2c, '488b842480000000' '48b90000000000000080' '4839c8' '0f842c050000', 'loader None test')
    exact(elf, 0x5646b07, '41c645003a' '49895d08' '49896d10', 'tag 0x3a payload')
    exact(elf, 0x5646b8f, '488db42440010000' '488d942480000000' '4c89e7' 'ff15f807ea00' '4438b89a0b0000',
          'builder call and byte +0xb9a test')
    exact(elf, 0x5646bb9, '488dbc2480000000' '4889442448' '4889c6' 'ba01000000', 'digest input: box, edx=1')
    exact(elf, 0x5646bdb, 'e8b0f47fff' '488dbc2480010000' '488db42480000000' 'ff152a0cea00', 'digest calls')
    exact(elf, 0x5646c7d, 'f30f6f842480010000' 'f30f6f8c2490010000' 'f30f6f13' '660f74d0' 'f30f6f4310' '660f74c1'
          '660fdbc2' '660fd7c0' '3dffff0000' '0f8444010000', '32-byte equality')
    exact(elf, 0x5646cb3, '0f10842480010000' '0f108c2490010000' '410f114d11' '410f114501' '41c645003c'
          '0f1003' '0f104b10' '410f114521' '410f114d31', 'tag 0x3c payload')
    exact(elf, 0x5646c37, '41c6450043', 'tag 0x43')
    exact(elf, 0x5646df7, '48c784248000000001000000' '48c784248800000001000000', '0xb0 record words 1, 1')
    exact(elf, 0x5646e0f, '4c89bc2490000000' '4c89a42498000000' '488b442478' '48898424a0000000' '488b442410',
          '0xb0 record words')
    exact(elf, 0x5646e92, '4889ac2428010000', '0xb0 record height')
    for va in (0x5646baf, 0x5646c59):
        exact(elf, va, '4c8b642418', 'r12 = [rsp+0x18]')
    exact(elf, 0x5646e9a, 'bfb0000000' 'ff15db85e900' '4885c0' '0f84d4000000', 'allocate 0xb0')
    exact(elf, 0x5646ec7, '488b442420' '49894510' '488b442428' '49894518' '488b442468' '49894520' '488b442450'
          '49894528' '488b442448' '49894508' '49895d30' '41c6450044', 'tag 0x44 payload')
    exact(elf, 0x5646f02, '48c1e020' '4883c802', 'join status as io error repr')
    exact(elf, 0x5646f32, '488d150fc6e700', 'lea Location 0x64c3548')
    exact(elf, 0x5646f64, '488d3d9538e600', 'lea Location 0x64aa800')
    exact(elf, 0x5646f82, 'bf08000000' 'beb0000000', 'allocation failure (8, 0xb0)')
    exact(elf, 0x5646903, '498b0424' '4885c0' '7405' '4889ef' 'ffd0', 'panic payload drop through its vtable')
    exact(elf, 0x5646870, '4889542408' '48895c2458' '4d89e6' '488b6810' '4c8b6018', 'packet words +0x10, +0x18')
    exact(elf, 0x56468b5, '488b4860' '48894c2418' '488b5868', 'packet words +0x60, +0x68')
    exact(elf, 0x5646b14, '4c89e7', 'height mismatch: state pointer to 0x5634bf0')
    exact(elf, 0x5646ce3, '488b442448' '4889c7' '4889c3' 'e86db6ffff' 'bec8420000', 'digest mismatch: box to 0x5642360, 0x42c8 bytes')
    # 6. Messages and Locations named by the panic exits.
    need(elf.read(0x43d3e1, 25) == b'\x17failed to join thread: \xc0', 'join error template')
    exact(elf, 0x5646f2b, '488d3daf64dffa', 'lea template 0x43d3e1')
    need(elf.read(0x92a680, 41) == b'threads should not terminate unexpectedly', 'packet message')
    exact(elf, 0x5646f49, '488d3d30372efb' '488d159138e600' 'be29000000', 'message, Location, length 41')
    locations = {h(va): elf.location(va) for va in (0x64c3548, 0x64aa7e8, 0x64aa800, GOSSIP_LOC)}
    need(locations[h(GOSSIP_LOC)] == 'node/src/gossip_config.rs:439:81', 'gossip_config Location')
    exact(elf, 0x5646f73, '488d3dde3fe600', 'lea Location 0x64aaf58')
    for va in (0x64c3548, 0x64aa7e8, 0x64aa800):
        need(locations[h(va)].startswith('/rustc/') and '/library/std/src/' in locations[h(va)], f'std Location {h(va)}')

    return {
        'fde': [h(JOIN), h(JOIN_END)], 'decoded_instructions': len(insns), 'normal_flow_instructions': len(live),
        'unwind_only_instructions': len(insns) - len(live), 'returns': [h(a) for a in rets], 'traps': [h(a) for a in traps],
        'entry_bindings': {'rdi': 'r13 output', 'rsi': 'JoinHandle {thread Arc, packet Arc, pthread_t} copied to rsp+0x30',
                           'rdx': 'r12 -> r14 expected height', 'ecx': 'r15d expected builder byte',
                           'r8': 'rbx -> [rsp+0x58] expected 32-byte digest pointer',
                           'r9': '[rsp+0x10] 0x80-byte value moved into the 0xb0 record',
                           'stack arg 1': '[rsp+0x250] 0x30-byte value: loader rsi, copied as builder rdx'},
        'out_tag_stores': {h(a): (v if isinstance(v, str) else h(v)) for a, v in census.items()},
        'exits': exits, 'success_dominator_chain': [h(a) for a in SUCCESS_CHAIN], 'flows': flows,
        'calls': calls, 'locations': locations}


# ------------------------------------------------------------ call site in the gossip future
BOUND = [  # (stack lo of the argument buffer, future field lo, length)
    (0x70, 0x578, 0x18), (0x90, 0x508, 0x20), (0x350, 0x468, 0x80), (0x100, 0x548, 0x30)]


INDIRECT = [0x2ad718a, 0x2ad721f, 0x2ad725c, 0x2ad728f, 0x2ad72d5, 0x2ad731d, 0x2ad7376, 0x2ad73e9, 0x2ad7432,
            0x2ad7474, 0x2ad74a3, 0x2ad851f]


def dispatch_tables(elf, insns):
    """Each indirect jump: `lea R,[rip+T]` ... `movsxd ..,[R+idx*4]; add ..,R; jmp`; entries counted while they land on instructions."""
    order = sorted(insns)
    index = {a: n for n, a in enumerate(order)}
    tables = {}
    for j in order:
        if successors(insns[j])[1] != 'indirect':
            continue
        need(insns[j].operands[0].type == x86.X86_OP_REG, f'indirect jump {h(j)} is not through a register')
        base = None
        for k in range(index[j] - 1, max(index[j] - 7, -1), -1):
            i = insns[order[k]]
            if i.mnemonic == 'lea' and i.operands[1].mem.base == x86.X86_REG_RIP:
                base = rip_target(i, i.operands[1])
                break
        need(base is not None, f'no table base before {h(j)}')
        need(any(insns[order[k]].mnemonic == 'movsxd' for k in range(index[j] - 3, index[j])), f'no movsxd before {h(j)}')
        targets = []
        while len(targets) < 512:
            t = base + struct.unpack('<i', elf.read(base + 4 * len(targets), 4))[0]
            if t not in insns:
                break
            targets.append(t)
        need(targets, f'empty table at {h(base)}')
        tables[j] = (base, targets)
    return tables


def window_bindings(insns):
    regs = {'rbx': ('ptr', 'F', 0), 'rsp': ('ptr', 'SP', 0)}
    mem, fstores, calls = {}, [], []

    def address(i, op):
        need(op.mem.index == 0 and op.mem.segment == 0, f'indexed access at {h(i.address)}')
        base = regs.get(canon(i, op.mem.base))
        need(base is not None and base[0] == 'ptr', f'unknown base at {h(i.address)}')
        return base[1], base[2] + op.mem.disp

    a = WINDOW
    while a < CALL_SITE:
        i = insns[a]
        m = i.mnemonic
        need(not i.group(capstone.CS_GRP_JUMP) and m not in ('ret', 'ud2'), f'window is not straight-line at {h(a)}')
        if m == 'call':
            calls.append(h(a))
            for r in CALLER_SAVED:
                regs.pop(r, None)
            mem.clear()
        elif m == 'lea':
            dst, src = i.operands
            space, off = address(i, src)
            regs[canon(i, dst.reg)] = ('ptr', space, off)
        elif m in MOVES:
            dst, src = i.operands
            if src.type == x86.X86_OP_MEM:
                space, off = address(i, src)
                if space == 'F':
                    value = ('F', off, src.size)
                else:
                    hit = mem.get(off)
                    value = hit[1] if hit and hit[0] == src.size else None
            elif src.type == x86.X86_OP_REG:
                value = regs.get(canon(i, src.reg))
            else:
                value = ('imm', src.imm)
            if m == 'movzx':
                value = ('zx', value)
            if dst.type == x86.X86_OP_REG:
                regs[canon(i, dst.reg)] = value
            else:
                space, off = address(i, dst)
                if space == 'F':
                    fstores.append((off, dst.size))
                else:
                    for k in [k for k, (n, _) in mem.items() if k < off + dst.size and off < k + n]:
                        del mem[k]
                    mem[off] = (dst.size, value)
        else:
            need(not stores(i), f'untracked memory write at {h(a)}')
            for r in i.regs_access()[1]:
                regs.pop(canon(i, r), None)
        a += i.size
    need(a == CALL_SITE, 'window end')
    return regs, mem, fstores, calls


def call_site(elf, ext):
    need(ext.get(GOSSIP) == GOSSIP_END, 'gossip future FDE extent')
    insns = decode(elf, GOSSIP, GOSSIP_END)
    nodes = set(insns)
    tables = dispatch_tables(elf, insns)
    need(sorted(tables) == INDIRECT, f'indirect jumps {[h(a) for a in sorted(tables)]}')
    preds = preds_of(insns, nodes)
    exact(elf, 0x2ad7160, '4889942498010000' '4889f3' '4889bc24b8010000' '0fb64658' '488d0d72cdb2fd' '48630481'
          '4801c8' '4889742410' 'ffe0', 'entry: rbx = rsi; [rsp+0x10] = rsi; state dispatch')
    pushes = sorted(a for a in insns if insns[a].mnemonic == 'push')
    need(pushes == [0x2ad7140, 0x2ad7141, 0x2ad7143, 0x2ad7145, 0x2ad7147, 0x2ad7149], 'pushes outside the prologue')
    frame = sorted(a for a in insns if insns[a].mnemonic in ('sub', 'add') and canon(insns[a], insns[a].operands[0].reg
                   if insns[a].operands[0].type == x86.X86_OP_REG else 0) == 'rsp')
    need(frame[:2] == [0x2ad714a, 0x2ad7159] and all(insns[a].mnemonic == 'add' for a in frame[2:]), 'rsp adjustments')
    for a in frame[2:]:
        nxt = insns[a + insns[a].size]
        need(nxt.mnemonic == 'pop' and canon(nxt, nxt.operands[0].reg) == 'rbx', f'add rsp at {h(a)} is not an epilogue')
    slot10 = sorted(a for a in insns if mem_write(insns[a], 'rsp', 0x10, 0x18))
    need(slot10 == [0x2ad7185], f'[rsp+0x10] writers {[h(a) for a in slot10]}')
    # rbx at the window: every reaching writer is the entry move or a reload of [rsp+0x10]; every
    # predecessor-free root is a dispatch-table target, and rbx at that table's jump obeys the same rule.
    target_of = {}
    for j, (base, targets) in tables.items():
        for i, t in enumerate(targets):
            target_of.setdefault(t, []).append((j, i))
    allowed = {a for a in insns if insns[a].bytes.hex() == '488b5c2410'} | {0x2ad7168}
    done, todo, writers, roots_seen, padding = set(), [WINDOW], set(), {}, set()
    while todo:
        g = todo.pop()
        if g in done:
            continue
        done.add(g)
        w, roots = reaching(insns, preds, g, lambda i: writes(i, 'rbx'))
        need(w <= allowed, f'rbx writers reaching {h(g)}: {[h(a) for a in sorted(w - allowed)]}')
        writers |= w
        for r in roots:
            if r not in target_of and insns[r].mnemonic == 'nop':
                padding.add(r)   # alignment padding after an unconditional transfer: never entered
                continue
            need(r in target_of, f'root {h(r)} before {h(g)} is not a dispatch-table target')
            roots_seen[h(r)] = [f'{h(j)}[{i}]' for j, i in target_of[r]]
            todo.extend(j for j, _ in target_of[r])
    w = writers

    regs, mem, fstores, wcalls = window_bindings(insns)
    need(wcalls == ['0x2ad9e93'], f'calls in window {wcalls}')
    need(call_target(elf, insns[CALL_SITE]) == (f'slot {CALL_SITE_SLOT:#x} relative', JOIN), 'call site target')
    need(regs.get('rdi') == ('ptr', 'SP', 0x220), 'rdi')
    need(regs.get('rsi') == ('ptr', 'SP', 0x70), 'rsi')
    need(regs.get('rdx') == ('F', 0x460, 8), 'binding rdx')
    need(regs.get('rcx') == ('zx', ('F', 0x959, 1)), 'binding ecx')
    need(regs.get('r8') == ('ptr', 'SP', 0x90), 'binding r8')
    need(regs.get('r9') == ('ptr', 'SP', 0x350), 'binding r9')
    need(mem.get(0) == (8, ('ptr', 'SP', 0x100)), 'binding stack argument')
    for sp, field, length in BOUND:
        covered = 0
        for off in sorted(k for k in mem if sp <= k < sp + length):
            size, value = mem[off]
            need(off == sp + covered and value == ('F', field + covered, size), f'binding buffer rsp+{sp:#x} at +{covered:#x}')
            covered += size
        need(covered == length, f'binding buffer rsp+{sp:#x} covers {covered:#x}')
    fields = [(0x460, 8), (0x959, 1)] + [(f, n) for _, f, n in BOUND]
    for off, size in fstores:
        need(not any(off < f + n and f < off + size for f, n in fields), f'window stores into bound field +{off:#x}')
    exact(elf, 0x2ad9e7a, '4c8dbb48050000' '488b9360040000' '4c8d742450' '4c89f7' '4c89fe' 'e8b89fafff',
          'call 0x25d3e50(rsp+0x50, F+0x548, [F+0x460])')
    exact(elf, 0x2ad9fd2, '40b544' '80bc242002000044' '0f8439040000', 'result tag 0x44 -> 0x2ada41c')

    leads = {}
    for name, lo, hi in (('+0x460', 0x460, 0x468), ('+0x959', 0x959, 0x95a), ('+0x468..+0x4e8', 0x468, 0x4e8),
                         ('+0x508..+0x528', 0x508, 0x528), ('+0x548..+0x578', 0x548, 0x578), ('+0x578..+0x590', 0x578, 0x590)):
        leads[name] = [h(a) for a in sorted(insns) if mem_write(insns[a], 'rbx', lo, hi)]
    return {
        'fde': [h(GOSSIP), h(GOSSIP_END)], 'decoded_instructions': len(insns),
        'dispatch_tables': {h(j): {'table': h(base), 'entries_landing_on_instructions': len(t)} for j, (base, t) in sorted(tables.items())},
        'rbx_at_window': {'writers': [h(a) for a in sorted(w)], 'jumps_checked': [h(a) for a in sorted(done - {WINDOW})],
                          'roots_and_table_entries': roots_seen, 'padding_roots': [h(a) for a in sorted(padding)],
                          'rsp+0x10_writers': [h(a) for a in slot10]},
        'window': [h(WINDOW), h(CALL_SITE)], 'window_calls': wcalls,
        'window_future_stores': [f'+{off:#x}/{size}' for off, size in fstores],
        'bindings': {'rdi': 'rsp+0x220 output', 'rsi': 'rsp+0x70 = F+0x578..+0x590', 'rdx': 'qword F+0x460',
                     'ecx': 'zero-extended byte F+0x959', 'r8': 'rsp+0x90 = F+0x508..+0x528',
                     'r9': 'rsp+0x350 = F+0x468..+0x4e8', 'stack arg 1': 'rsp+0x100 = F+0x548..+0x578'},
        'result_dispatch': '0x2ad9fd5 tag byte 0x44 -> 0x2ada41c; any other tag falls through to 0x2ad9fe3',
        'rbx_based_field_stores_leads': leads}


def derive(data, extents, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == DIGEST, 'target digest')
    elf = Elf(data)
    need(elf.plt_name(UNWIND_RESUME) == '_Unwind_Resume', 'resume stub')
    NORETURN.clear()
    NORETURN.add(UNWIND_RESUME)
    return {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': DIGEST, 'size': len(data)},
            'noreturn': {h(UNWIND_RESUME): '_Unwind_Resume PLT stub (R_X86_64_JUMP_SLOT)'},
            'join_helper': join_helper(elf, extents), 'call_site': call_site(elf, extents)}


CONTROLS = [  # (VA, replacement bytes, substring of the expected rejection, what the mutation does)
    (0x5646b0b, '3b', 'out-store census', 'height-mismatch tag 0x3a -> 0x3b'),
    (0x5646a71, '0f8490000000', 'edge cut', 'empty-path branch jumps to the 0x3a store'),
    (0x5646bb7, '9090', 'out-store census', 'remove the +0xb9a byte test'),
    (0x56469f9, '4d89f69090', 'reaching r14', 'write r14 before the height compare'),
    (0x5646a69, '4889442458', 'reaching', 'overwrite the saved digest pointer slot'),
    (0x5646ba4, '0008ea00', 'call target', 'builder call through the next slot'),
    (0x64aaf68, 'b8', 'Location', 'gossip_config line 439 -> 440'),
    (0x2ad9ec4, '5a', 'binding ecx', 'fourth argument from byte +0x95a'),
    (0x2ad9f9e, '08', 'binding stack argument', 'seventh argument buffer rsp+0x108'),
    (0x2ad9e21, '10', '[rsp+0x10] writers', 'spill into the future-pointer slot'),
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
    extents = {f['start']: f['end'] for f in fdes}
    records = derive(data, extents)
    elf = Elf(data)
    outcomes = []
    for va, patch, reason, what in CONTROLS:
        try:
            derive(mutated(data, elf, va, patch), extents, authenticate=False)
        except Fail as exc:
            need(reason in str(exc), f'control {va:#x} rejected for another reason: {exc}')
            outcomes.append({'va': h(va), 'patch': patch, 'mutation': what, 'rejected': str(exc)})
            continue
        raise Fail(f'control {va:#x} ({what}) was accepted')
    records['corruption_controls'] = outcomes
    text = json.dumps(records, indent=1, sort_keys=True) + '\n'
    if write:
        RECORDS.write_text(text)
    else:
        need(RECORDS.exists() and RECORDS.read_text() == text, 'records.json differs from the derived records')
    print(f'OK: authenticated {DIGEST[:16]}...; join helper {len(records["join_helper"]["exits"])} exits with required edges; '
          f'{len(SUCCESS_CHAIN)}-step success dominator chain; {len(FLOWS)} reaching-definition checks; '
          f'call 0x2ad9fcc binds future +0x460/+0x959/+0x508/+0x468/+0x548/+0x578; '
          f'{len(outcomes)}/{len(CONTROLS)} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
