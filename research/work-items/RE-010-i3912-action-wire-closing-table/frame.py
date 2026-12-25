"""The call frame program that LLVM's x86-64 frame lowering gives a function without a frame pointer, from its code alone.

program(md, code, pads) returns (program bytes without padding, None) or (None, reason). It follows the stack depth through
the code: every change gives an advance and DW_CFA_def_cfa_offset, the end of a prologue gives the DW_CFA_offset rows of
the pushed registers, and the end of an epilogue in a function whose prologue is not in the entry block gives the restores.
Not modelled: DW_CFA_GNU_args_size, moves to RSP, and stack probes in a loop.
"""
import struct

import capstone
from capstone import x86

NUMBER = {x86.X86_REG_RBX: 3, x86.X86_REG_RBP: 6, x86.X86_REG_R12: 12, x86.X86_REG_R13: 13, x86.X86_REG_R14: 14, x86.X86_REG_R15: 15}
JMP, CALL = x86.X86_INS_JMP, capstone.CS_GRP_CALL


class Unmodelled(Exception):
    pass


class Conflict(Exception):
    pass


def uleb(value):
    out = b''
    while value > 127:
        out += bytes([value & 127 | 128])
        value >>= 7
    return out + bytes([value])


def advance(size):
    if size < 64:
        return bytes([0x40 | size]) if size else b''
    for code, limit, form in ((2, 1 << 8, '<B'), (3, 1 << 16, '<H'), (4, 1 << 32, '<I')):
        if size < limit:
            return bytes([code]) + struct.pack(form, size)


def growth(i):
    """Bytes that an instruction adds to the stack."""
    ops = i.operands
    if i.id == x86.X86_INS_PUSH:
        return 8
    if i.id == x86.X86_INS_POP:
        return -8
    if i.id in (x86.X86_INS_LEAVE, x86.X86_INS_ENTER):
        raise Unmodelled(i.mnemonic)
    if not ops or ops[0].type != x86.X86_OP_REG or ops[0].reg != x86.X86_REG_RSP or i.id in (x86.X86_INS_CMP, x86.X86_INS_TEST):
        return 0
    if i.id in (x86.X86_INS_SUB, x86.X86_INS_ADD) and ops[1].type == x86.X86_OP_IMM:
        return ops[1].imm if i.id == x86.X86_INS_SUB else -ops[1].imm
    if i.id == x86.X86_INS_LEA and ops[1].mem.base == x86.X86_REG_RSP and not ops[1].mem.index:
        return -ops[1].mem.disp
    raise Unmodelled('move to rsp')


def prologue(ins, delta):
    """(first instruction, end, {pushed register: its depth}, frame depth) of the first run of stack growth."""
    first = next((k for k, d in enumerate(delta) if d > 0), None)
    saves, depth, frame, end, k = {}, 8, 8, None, first
    while k is not None and k < len(ins):
        i = ins[k]
        if delta[k] > 0:
            depth += delta[k]
            if i.id == x86.X86_INS_PUSH:
                if i.operands[0].type != x86.X86_OP_REG or i.operands[0].reg in saves:
                    break
                if i.operands[0].reg in NUMBER:
                    saves[i.operands[0].reg] = depth
            frame, end = depth, k + 1
            if i.id == x86.X86_INS_SUB and delta[k] != 4096:  # 4096: one step of an unrolled stack probe.
                break
        elif not (i.id == x86.X86_INS_MOV and i.op_str == 'qword ptr [rsp], 0'):
            break
        k += 1
    return first, end, saves, frame


class Flow:
    """(depth, registers saved) before every instruction."""

    def __init__(self, ins, pads):
        self.ins, self.delta = ins, [growth(i) for i in ins]
        at, n = {i.address: k for k, i in enumerate(ins)}, len(ins)
        self.target, self.stop = [None] * n, [False] * n
        for k, i in enumerate(ins):
            if i.group(capstone.CS_GRP_JUMP):
                self.target[k] = at.get(i.operands[0].imm) if i.operands[0].type == x86.X86_OP_IMM else None
            self.stop[k] = i.id in (JMP, x86.X86_INS_RET, x86.X86_INS_UD2)
        self.first, self.end, self.saves, self.frame = prologue(ins, self.delta)
        self.late = self.first is not None and any(t is not None or s for t, s in zip(self.target[:self.first], self.stop))
        self.pads = [(next((k for k, i in enumerate(ins) if lo <= i.address < lo + size and i.group(CALL)), None), at[pad])
                     for lo, size, pad in pads if pad in at]
        self.landing = {pad for _, pad in self.pads}
        self.starts = self.landing | {t for t in self.target if t is not None}
        self.dead = set()

    def follow(self, k, depth, saved):
        work = [(k, depth, saved)]
        while work:
            k, depth, saved = work.pop()
            while k < len(self.ins):
                saved = bool(self.saves) if k == self.end else saved
                if self.state[k] is not None:
                    if self.state[k][0] != depth:
                        raise Conflict(k)
                    break
                self.state[k] = depth, saved
                depth += self.delta[k]
                if self.delta[k] < 0 and depth == 8 and self.late and k + 2 < len(self.ins):
                    saved = False
                if self.delta[k] > 0 and depth == self.frame:
                    saved = bool(self.saves)
                if self.target[k] is not None:
                    work.append((self.target[k], depth, saved))
                if self.stop[k] or k in self.dead:
                    break
                k += 1

    def once(self):
        n = len(self.ins)
        self.state = [None] * n
        self.follow(0, 8, False)
        for _ in range(3):
            for call, pad in self.pads:
                if call is not None and self.state[call]:
                    self.follow(pad, *self.state[call])
            for k, i in enumerate(self.ins):  # Jump tables: blocks that nothing else reaches have the state of the jump.
                if i.id == JMP and self.target[k] is None and self.state[k] and 'rip' not in i.op_str:
                    for j in range(1, n):
                        if self.state[j] is None and j not in self.landing and (self.stop[j - 1] or j - 1 in self.dead):
                            self.follow(j, *self.state[k])
        for k in range(n):
            if self.state[k] is None:
                self.follow(k, self.frame, bool(self.saves))
        return self.state

    def solve(self):
        while True:
            try:
                return self.once()
            except Conflict as conflict:  # A call that does not return is seen from a depth that does not fit after it.
                k = conflict.args[0]
                while k and not (self.ins[k - 1].group(CALL) and k - 1 not in self.dead and k in self.starts):
                    k -= 1
                if not k or len(self.dead) > 200:
                    raise Unmodelled('stack depth')
                self.dead.add(k - 1)


def program(md, code, pads=()):
    ins = list(md.disasm(code, 0))
    if not ins or ins[-1].address + ins[-1].size != len(code):
        return None, 'decoder'
    try:
        flow = Flow(ins, pads)
        state = flow.solve()
    except Unmodelled as why:
        return None, str(why)
    rows = sorted(flow.saves.items(), key=lambda r: -r[1])
    out, depth, at, saved = b'', 8, 0, False
    for i, (now, held) in zip(ins, state):
        op = b'\x0e' + uleb(now) if now != depth else b''
        if held != saved:
            op += b''.join(bytes([0x80 | NUMBER[r]]) + uleb(d // 8) if held else bytes([0xC0 | NUMBER[r]]) for r, d in rows)
        if op:
            out, at = out + advance(i.address - at) + op, i.address
        depth, saved = now, held
    return out, None
