"""Where do the incoming arguments of a function of node #115 go? Forward must-analysis on its instructions; nothing is run.

A value is (root, offset). Roots: rdi rsi rdx rcx r8 r9 (the incoming arguments), sp (the stack pointer at entry) and '*root+offset' (an 8-byte load through a value).
Two paths that disagree on a register or stack slot leave it unknown. A call forgets the caller-saved registers. It is assumed that a callee does not
change a saved argument in the caller's frame. New code, MIT.
"""
import capstone
from capstone import x86 as X

ARGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
SAVED = {'rbx', 'rbp', 'rsp', 'r12', 'r13', 'r14', 'r15'}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
FULL = {}
for _full, _names in {'rax': 'eax ax al ah', 'rbx': 'ebx bx bl bh', 'rcx': 'ecx cx cl ch', 'rdx': 'edx dx dl dh', 'rsi': 'esi si sil', 'rdi': 'edi di dil',
                      'rbp': 'ebp bp bpl', 'rsp': 'esp sp spl'}.items():
    for _n in [_full] + _names.split():
        FULL[_n] = _full
for _k in range(8, 16):
    for _s in ('', 'd', 'w', 'b'):
        FULL['r%d%s' % (_k, _s)] = 'r%d' % _k


class Flow:
    """calls: address -> (target or None, slot or None, {register: value}); uses: address -> (value of the address, size, 'read', 'write' or 'address')"""

    def __init__(self, code, va):
        self.ins = {i.address: i for i in MD.disasm(code, va)}
        if not self.ins or max(i.address + i.size for i in self.ins.values()) != va + len(code):
            raise SystemExit('%#x: the decoder does not reach the end' % va)
        self.va, self.end = va, va + len(code)
        self.calls, self.uses, self.leaves = {}, {}, set()
        start = {r: (r, 0) for r in ARGS}
        start['rsp'] = ('sp', 0)
        states, todo = {va: start}, [va]
        while todo:
            a = todo.pop()
            after, nexts = self.step(self.ins[a], dict(states[a]))
            for n in nexts:
                if n not in self.ins:
                    if self.va <= n < self.end:
                        raise SystemExit('%#x: branch into an instruction' % n)
                    self.leaves.add(n)
                    continue
                old = states.get(n)
                new = after if old is None else {k: v for k, v in old.items() if after.get(k) == v}
                if old is None or new != old:
                    states[n] = new
                    todo.append(n)
        self.states = states
        self.calls, self.uses = {}, {}
        for a, s in states.items():
            self.step(self.ins[a], dict(s))

    def step(self, i, s):
        name = lambda r: FULL.get(i.reg_name(r))  # noqa: E731

        def place(o):
            if o.mem.index or not o.mem.base or name(o.mem.base) not in s:
                return None
            root, off = s[name(o.mem.base)]
            return root, off + o.mem.disp

        def forget(at, size):
            for k in [k for k in s if isinstance(k, int) and k < at + size and at < k + 8]:
                del s[k]

        for o in i.operands:
            if o.type == X.X86_OP_MEM and (v := place(o)):
                how = 'address' if i.id == X.X86_INS_LEA else 'write' if o.access & capstone.CS_AC_WRITE else 'read'
                self.uses[i.address] = (v, o.size, how)
        ops, follow = i.operands, i.address + i.size
        if i.id in (X.X86_INS_RET, X.X86_INS_UD2):
            return s, []
        if i.group(X.X86_GRP_CALL):
            to = ops[0].imm if ops[0].type == X.X86_OP_IMM else None
            slot = follow + ops[0].mem.disp if ops[0].type == X.X86_OP_MEM and ops[0].mem.base == X.X86_REG_RIP else None
            self.calls[i.address] = (to, slot, {r: s[r] for r in ARGS if r in s}, dict(s))
            return {k: v for k, v in s.items() if isinstance(k, int) or k in SAVED}, [follow] if follow < self.end else []
        if i.group(X.X86_GRP_JUMP):
            if ops[0].type != X.X86_OP_IMM:
                raise SystemExit('%#x: jump through a register or table' % i.address)
            return s, [ops[0].imm] + ([] if i.id == X.X86_INS_JMP else [follow])
        if i.id == X.X86_INS_PUSH:
            v = s.get(name(ops[0].reg)) if ops[0].type == X.X86_OP_REG else None
            root, off = s['rsp']
            s['rsp'] = (root, off - 8)
            forget(off - 8, 8)
            if v:
                s[off - 8] = v
            return s, [follow]
        if i.id == X.X86_INS_POP:
            root, off = s['rsp']
            s.pop(name(ops[0].reg), None)
            if off in s:
                s[name(ops[0].reg)] = s[off]
            s['rsp'] = (root, off + 8)
            return s, [follow]
        # a known value for the destination, if the instruction gives one
        value, dst = None, ops[0] if ops else None
        if i.id == X.X86_INS_MOV and len(ops) == 2 and dst.size == 8:
            src = ops[1]
            if src.type == X.X86_OP_REG:
                value = s.get(name(src.reg))
            elif src.type == X.X86_OP_MEM and (p := place(src)):
                value = s.get(p[1]) if p[0] == 'sp' else ('*%s+%#x' % p, 0)
        elif i.id == X.X86_INS_LEA and dst.size == 8:
            value = place(ops[1])
        elif i.id in (X.X86_INS_ADD, X.X86_INS_SUB) and dst.type == X.X86_OP_REG and dst.size == 8 and ops[1].type == X.X86_OP_IMM and name(dst.reg) in s:
            root, off = s[name(dst.reg)]
            value = root, off + (ops[1].imm if i.id == X.X86_INS_ADD else -ops[1].imm)
        for o in ops:
            if o.type == X.X86_OP_MEM and o.access & capstone.CS_AC_WRITE and (p := place(o)) and p[0] == 'sp':
                forget(p[1], o.size)
                if value and o.size == 8:
                    s[p[1]] = value
        for r in i.regs_access()[1]:
            s.pop(name(r), None)
        if value and dst.type == X.X86_OP_REG:
            s[name(dst.reg)] = value
        if 'rsp' not in s:
            raise SystemExit('%#x: the stack pointer is lost' % i.address)
        return s, [follow] if follow < self.end else []
