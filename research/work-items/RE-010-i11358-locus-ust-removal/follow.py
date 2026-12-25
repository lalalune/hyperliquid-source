#!/usr/bin/env python3
"""Follow the address of Locus `ust` from every place in node #115 that forms it.

    follow.py <budget> <part> <parts>     trace every parts-th address site and print rows of sites.tsv

An address site is an aligned `lea r, [R + d]` or `add r, d` in a function with
an FDE, where d is `ust` (+0x968, or +0x14d8 for a base 0xb70 lower), its entry
pointer (+8), its length (+0x10), its index table (+0x18) or its hasher keys
(+0x38). R may be the base of any structure, not only of Locus.

From each site the address is followed forward through registers, stack slots,
copies on the stack, direct calls and calls through relocated slots, over all
branches and jump tables. Values:
  ('U', k) map address + k        ('D', k) reached through a pointer in the map at k
  ('S', n) address in the stack   ('C', n) constant    ('F', a) function address
Events: writes to the map ("write") or behind its pointers ("dwrite"), calls that
receive such an address and cannot be followed ("indirect", "import",
"runtime"), stores of it outside the stack ("escape"), jumps without a table
("jump?") and the limits "recursion" (a function more than twice on the stack),
"depth" (25 calls) and "budget" (steps for one site).
Static: nothing is executed. Needs capstone.
"""
import bisect
import collections
import os
import pathlib
import re
import struct
import sys


import capstone
from capstone import x86_const as X
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / 'tools'))
import x86_115
IMG = x86_115.load_image(); REL = IMG.relative(); STARTS = IMG.starts; ENDS = IMG.fde_ends
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
TEXT = IMG.text_bytes()
TVA, TB = TEXT[0], bytes(TEXT[1])
ARGS = ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
SAVED = ['rbx', 'rbp', 'r12', 'r13', 'r14', 'r15', 'rsp']
FULL = {}
for q, *n in ('rax eax ax al ah', 'rbx ebx bx bl bh', 'rcx ecx cx cl ch', 'rdx edx dx dl dh', 'rsi esi si sil', 'rdi edi di dil', 'rbp ebp bp bpl', 'rsp esp sp spl') and \
        [s.split() for s in ('rax eax ax al ah', 'rbx ebx bx bl bh', 'rcx ecx cx cl ch', 'rdx edx dx dl dh', 'rsi esi si sil', 'rdi edi di dil', 'rbp ebp bp bpl', 'rsp esp sp spl')]:
    for r in [q] + n: FULL[r] = q
for i in range(8, 16):
    for s in ('', 'd', 'w', 'b'): FULL['r%d%s' % (i, s)] = 'r%d' % i

def rd(va, n):
    o = IMG.offset(va); return IMG.blob[o:o + n]

def func(va):
    i = bisect.bisect_right(STARTS, va) - 1
    s = STARTS[i]; return s, ENDS[s]

CODE = {}
class Op:
    __slots__ = ('type', 'reg', 'imm', 'mem', 'size')
class Mem:
    __slots__ = ('base', 'index', 'scale', 'disp')
NAMES = {}
class Ins:
    __slots__ = ('address', 'size', 'mnemonic', 'op_str', 'operands', 'w')
    def __init__(self, i):
        self.address, self.size, self.mnemonic, self.op_str = i.address, i.size, i.mnemonic, i.op_str
        self.operands = []
        for o in i.operands:
            p = Op(); p.type, p.size = o.type, o.size; p.reg = p.imm = p.mem = None
            if o.type == X.X86_OP_REG: p.reg = o.reg; NAMES[o.reg] = i.reg_name(o.reg)
            elif o.type == X.X86_OP_IMM: p.imm = o.imm
            else:
                m = Mem(); q = o.mem; m.base, m.index, m.scale, m.disp = q.base, q.index, q.scale, q.disp; p.mem = m
                for r in (m.base, m.index):
                    if r: NAMES[r] = i.reg_name(r)
            self.operands.append(p)
        self.w = i.regs_access()[1]
        for r in self.w: NAMES[r] = i.reg_name(r)
    def reg_name(self, r): return NAMES.get(r)
    def regs_access(self): return ((), self.w)

def code(s, e):
    if s not in CODE:
        CODE[s] = {i.address: Ins(i) for i in md.disasm(bytes(rd(s, e - s)), s)}
    return CODE[s]

def table(ins_map, order, at, s, e):
    """targets of `jmp reg` from a rip-relative i32 table named shortly before"""
    k = bisect.bisect_left(order, at); out = []
    for a in reversed(order[max(0, k - 40):k]):
        i = ins_map[a]
        if i.mnemonic == 'lea' and i.operands[1].type == X.X86_OP_MEM and i.operands[1].mem.base == X.X86_REG_RIP:
            t = i.address + i.size + i.operands[1].mem.disp
            if TVA <= t < TVA + len(TB): continue
            n = 0; found = []
            try:
                while n < 4096:
                    v = t + struct.unpack('<i', bytes(rd(t + 4 * n, 4)))[0]
                    if not (s <= v < e and v in ins_map): break
                    found.append(v); n += 1
            except Exception: pass
            if found: return found
    return out

def widen(n):
    if len(n) < 5: return n
    by = collections.Counter(x[0] for x in n); out = set()
    for x in n:
        if x[0] == 'C' and by['C'] > 4: continue
        if x[0] == 'S' and by['S'] > 6: x = ('S?', 0)
        if x[0] == 'U' and by['U'] > 6: x = ('D', 'idx')
        if x[0] == 'G' or x[0] == 'F' and by['F'] > 4: continue
        out.add(x)
    return frozenset(out)

class St:
    __slots__ = ('r', 'm')
    def __init__(self, r=None, m=None): self.r = r or {}; self.m = m or {}
    def copy(self): return St(dict(self.r), dict(self.m))
    def merge(self, o):
        ch = False
        for a, b in ((self.r, o.r), (self.m, o.m)):
            for k, v in b.items():
                w = a.get(k)
                if w is None: a[k] = v; ch = True
                elif not v <= w:
                    n = w | v
                    n = widen(n)
                    if n != w: a[k] = n; ch = True
        return ch

E0 = frozenset()
BUDGET = 2500000
LIBC = 0x6350000  # allocator, unwinder, C runtime
def noreturn(t): return not isinstance(t, tuple) and 0x1680c00 <= t < 0x1681200
def hot(vs): return any(v[0] in 'UD' for v in vs)

class Trace:
    def __init__(self): self.events = collections.OrderedDict(); self.memo = {}; self.stack = []; self.fs = []
    def ev(self, kind, i, what=''):
        self.events.setdefault((kind, func(i.address)[0], i.address, '%s %s' % (i.mnemonic, i.op_str), what), tuple(self.stack))

    def ea(self, i, op, st):
        m = op.mem; out = set()
        if m.base == X.X86_REG_RIP: return {('G', i.address + i.size + m.disp)}
        base = st.r.get(i.reg_name(m.base), E0) if m.base else E0
        idx = st.r.get(i.reg_name(m.index), E0) if m.index else E0
        for v in base:
            if v[0] == 'U': out.add(('U', v[1] + m.disp) if not m.index else ('D', 'idx'))
            elif v[0] == 'S': out.add(('S', v[1] + m.disp) if not m.index else ('S?', 0))
            elif v[0] == 'D': out.add(v)
        for v in idx:
            if v[0] == 'D': out.add(v)
            elif v[0] == 'U' and m.scale == 1: out.add(('D', 'idx'))
        return out

    def load(self, st, eas, size=8):
        out = set()
        for v in eas:
            if v[0] == 'S': out |= st.m.get(v[1], E0)
            elif v[0] == 'U' and 0 <= v[1] < 0x48:
                if v[1] in (8, 0x18): out.add(('D', v[1]))
            elif v[0] == 'D' and size == 8: pass
        return frozenset(out)

    def store(self, i, st, eas, val, size):
        if len(eas) == 1 and next(iter(eas))[0] == 'S':
            n = next(iter(eas))[1]
            if val: st.m[n] = val
            else: st.m.pop(n, None)
            return
        for v in eas:
            if v[0] == 'S' and val: st.m[v[1]] = st.m.get(v[1], E0) | val
            elif v[0] == 'U' and -8 < v[1] < 0x48: self.ev('write', i, 'map+%#x' % v[1])
            elif v[0] == 'D': self.ev('dwrite', i, 'via map+%s' % (v[1],))
        if hot(val) and any(x[0] == 'U' for x in val) and not any(v[0] == 'S' for v in eas): self.ev('escape', i, 'stored outside the stack')

    def run(self, s, st, start=None, depth=0):
        """returns merged exit state or None"""
        e = ENDS[s]; ins = code(s, e); order = sorted(ins)
        states = {}; work = []; ex = [None]
        def push(a, stt):
            if a not in ins:
                return
            if a not in states: states[a] = stt.copy(); work.append(a)
            elif states[a].merge(stt): work.append(a)
        push(start or s, st); n = 0
        while work:
            a = work.pop(); cur = states[a].copy()
            while True:
                n += 1; self.n = getattr(self, 'n', 0) + 1
                if self.n > BUDGET: self.events.setdefault(('budget', s, a, '', ''), tuple(self.stack)); return ex[0]
                i = ins.get(a)
                if i is None: break
                nx = a + i.size; g = i.mnemonic
                if g in ('ret', 'ud2', 'hlt', 'int3'):
                    if g == 'ret':
                        if ex[0] is None: ex[0] = cur.copy()
                        else: ex[0].merge(cur)
                    break
                if g == 'jmp' or g[0] == 'j':
                    op = i.operands[0]
                    if op.type == X.X86_OP_IMM:
                        t = op.imm
                        if s <= t < e: push(t, cur)
                        elif g == 'jmp':
                            r = self.call(i, t, cur, depth, tail=True)
                            if ex[0] is None: ex[0] = r.copy()
                            else: ex[0].merge(r)
                    elif op.type == X.X86_OP_REG:
                        ts = table(ins, order, a, s, e)
                        if not ts and self.live(cur): self.ev('jump?', i)
                        for t in ts: push(t, cur)
                    else:
                        t = self.target(i, op, cur)
                        r = self.call(i, t, cur, depth, tail=True)
                        if ex[0] is None: ex[0] = r.copy()
                        else: ex[0].merge(r)
                    if g == 'jmp': break
                    if nx in states:
                        push(nx, cur); break
                    a = nx; continue
                if g == 'call':
                    op = i.operands[0]
                    t = op.imm if op.type == X.X86_OP_IMM else self.target(i, op, cur)
                    if noreturn(t): break
                    cur = self.call(i, t, cur, depth)
                else: self.step(i, cur)
                a = nx
                if a in states:
                    if states[a].merge(cur): work.append(a)
                    break
                if a in self.leaders(s, ins): push(a, cur); break
        return ex[0]

    LEAD = {}
    def leaders(self, s, ins):
        if s not in self.LEAD:
            self.LEAD[s] = {i.operands[0].imm for i in ins.values() if i.mnemonic[0] == 'j' and i.operands and i.operands[0].type == X.X86_OP_IMM}
        return self.LEAD[s]

    def live(self, st): return any(hot(v) for v in st.r.values()) or any(hot(v) for v in st.m.values())

    def target(self, i, op, st):
        if op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP:
            slot = i.address + i.size + op.mem.disp
            return REL.get(slot, ('slot', slot))
        if op.type == X.X86_OP_REG:
            for v in st.r.get(i.reg_name(op.reg), E0):
                if v[0] == 'F': return v[1]
        return ('ind', i.op_str)

    def call(self, i, t, cur, depth, tail=False):
        st = cur; sp = next((v[1] for v in st.r.get('rsp', E0) if v[0] == 'S'), None)
        out = st.copy()
        for k in list(out.r):
            if k not in SAVED: del out.r[k]
        passed = {}
        for r in ARGS:
            v = frozenset(x for x in st.r.get(r, E0) if x[0] != 'C')
            if any(x[0] in 'UD' for x in v): passed[r] = v
            elif any(x[0] == 'S' for x in v): passed[r] = v
        mem = {k: v for k, v in st.m.items() if hot(v)}
        rootsS = [x[1] for v in passed.values() for x in v if x[0] == 'S']
        # stack memory a callee can reach: from the lowest passed pointer on (0x400 bytes each), its stack arguments, and pointers found there
        reach = {}; todo = list(rootsS); done = set()
        allm = {k: v for k, v in st.m.items() if any(x[0] in 'UDS' for x in v)}
        if sp is not None:
            for k in (range(sp, sp + 0x40, 8) if not tail else range(sp + 8, sp + 0x48, 8)):
                if k in allm: reach[k] = allm[k]; todo += [x[1] for x in allm[k] if x[0] == 'S']
        while todo:
            b = todo.pop()
            if b in done: continue
            done.add(b)
            for k, v in allm.items():
                if b <= k < b + 0x200 and k not in reach:
                    reach[k] = v; todo += [x[1] for x in v if x[0] == 'S']
        direct = any(hot(v) for v in passed.values())
        if not direct and not any(hot(v) for v in reach.values()): 
            return out
        if not isinstance(t, tuple) and t >= LIBC:
            if direct: self.ev('runtime', i, hex(t) + ' ' + ','.join('%s=%s' % (r, sorted(map(str, v))) for r, v in passed.items() if hot(v)))
            return out
        if isinstance(t, tuple):
            name = IMPORT.get(t[1], '?') if t[0] == 'slot' else t[1]
            if name in ('memcpy', 'memmove'):
                n = next((v[1] for v in st.r.get('rdx', E0) if v[0] == 'C'), None)
                d = [v[1] for v in st.r.get('rdi', E0) if v[0] == 'S']; sr = [v[1] for v in st.r.get('rsi', E0) if v[0] == 'S']
                if d and sr:
                    for k, v in st.m.items():
                        if sr[0] <= k < sr[0] + (n or 0x200): out.m[d[0] + k - sr[0]] = v
                    out.r['rax'] = st.r['rdi']
                if any(x[0] in 'UD' for x in st.r.get('rdi', E0)): self.ev('import', i, name + ' into ' + str(sorted(map(str, st.r['rdi']))))
                if any(x[0] == 'U' for x in st.r.get('rsi', E0)): self.ev('import', i, name + ' out of the map')
                return out
            if direct: self.ev('import' if t[0] == 'slot' else 'indirect', i, str(name) + ' ' + ','.join('%s=%s' % (r, sorted(map(str, v))) for r, v in passed.items() if hot(v)))
            elif t[0] != 'slot': self.ev('indirect', i, str(name) + ' closure')
            return out
        if t not in ENDS:
            self.ev('nofde', i, hex(t)); return out
        base = (sp or 0) - (0 if tail else 8)
        ent = {r: v for r, v in passed.items()}
        ent['rsp'] = frozenset([('S', base)])
        norm = lambda v: frozenset((x[0], x[1] - base) if x[0] == 'S' else x for x in v)
        key = (t, tuple(sorted((r, tuple(sorted(map(str, norm(v))))) for r, v in ent.items())), tuple(sorted((k - base, tuple(sorted(map(str, norm(v))))) for k, v in reach.items())))
        self.edges.add((func(i.address)[0], i.address, t))
        if key in self.memo:
            r = self.memo[key]
            if r is None: return out
            b0, r = r
            sh = lambda v: frozenset((x[0], x[1] - b0 + base) if x[0] == 'S' else x for x in v)
            r = St({k: sh(v) for k, v in r.r.items()}, {k - b0 + base: sh(v) for k, v in r.m.items()})
        else:
            if self.fs.count(t) > 1: self.ev('recursion', i, hex(t)); return out
            if depth > 24: self.ev('depth', i, hex(t)); return out
            self.memo[key] = None; self.stack.append(i.address); self.fs.append(t)
            r = self.run(t, St(dict(ent), dict(reach)), depth=depth + 1)
            self.stack.pop(); self.fs.pop(); self.memo[key] = (base, r) if r is not None else None
            if r is None: return out
        if r.r.get('rax'):
            v = frozenset(x for x in r.r['rax'] if x[0] in 'UDS')
            if v: out.r['rax'] = v
        if r.r.get('rdx'):
            v = frozenset(x for x in r.r['rdx'] if x[0] in 'UDS')
            if v: out.r['rdx'] = v
        for k, v in r.m.items():
            if k >= base and hot(v): out.m[k] = out.m.get(k, E0) | v
        return out
    edges = set()

    def step(self, i, st):
        g = i.mnemonic; ops = i.operands
        if not ops: 
            if g.startswith('rep') and any(x[0] in 'UD' for x in st.r.get('rdi', E0)): self.ev('write', i, 'rep')
            return
        def rn(o): return i.reg_name(o.reg)
        o0 = ops[0]
        def setr(name, v):
            f = FULL.get(name, name)
            if v: st.r[f] = frozenset(v)
            else: st.r.pop(f, None)
        def val(o):
            if o.type == X.X86_OP_REG:
                n = rn(o); return st.r.get(n, E0)
            if o.type == X.X86_OP_IMM: return frozenset([('C', o.imm)])
            return self.load(st, self.ea(i, o, st), o.size)
        if g == 'push':
            sp = next((v[1] for v in st.r.get('rsp', E0) if v[0] == 'S'), None)
            if sp is None: return
            v = val(o0); st.r['rsp'] = frozenset([('S', sp - 8)])
            if v: st.m[sp - 8] = v
            else: st.m.pop(sp - 8, None)
            return
        if g == 'pop':
            sp = next((v[1] for v in st.r.get('rsp', E0) if v[0] == 'S'), None)
            if sp is None: return
            setr(rn(o0), st.m.get(sp, E0)); st.r['rsp'] = frozenset([('S', sp + 8)]); return
        if g in ('cmp', 'test', 'nop', 'prefetcht0', 'ucomisd', 'bt'): return
        if g == 'lea':
            v = {x if x[0] != 'G' else ('F', x[1]) for x in self.ea(i, ops[1], st) if x[0] != 'S?'}
            if ops[0].size != 8: v = set()
            setr(rn(o0), v); return
        if o0.type == X.X86_OP_MEM:
            eas = self.ea(i, o0, st)
            if len(ops) > 1 and ops[1].type == X.X86_OP_REG and rn(ops[1]).startswith(('xmm', 'ymm')):
                p = st.r.get(rn(ops[1]) , E0); h = st.r.get(rn(ops[1]) + 'h', E0)
                self.store(i, st, eas, p, 8)
                if o0.size >= 16:
                    self.store(i, st, {(v[0], v[1] + 8) if v[0] in 'US' else v for v in eas}, h, 8)
                return
            v = val(ops[1]) if len(ops) > 1 and g.startswith('mov') and ops[1].size == 8 else E0
            if not g.startswith('mov') and all(x[0] == 'S' for x in eas) and g not in ('xchg',): return
            self.store(i, st, eas, frozenset(x for x in v if x[0] != 'C'), o0.size); return
        n0 = rn(o0)
        if n0.startswith(('xmm', 'ymm')):
            if g in ('movq', 'movsd', 'movd', 'vmovq') and len(ops) == 2:
                v = val(ops[1]); setr(n0, frozenset(x for x in v if x[0] != 'C') if g in ('movq', 'vmovq') else E0); st.r.pop(n0 + 'h', None); return
            if g in ('movups', 'movaps', 'movdqa', 'movdqu', 'movapd', 'movupd') and len(ops) == 2:
                if ops[1].type == X.X86_OP_MEM:
                    ea = self.ea(i, ops[1], st); setr(n0, self.load(st, ea)); setr(n0 + 'h', self.load(st, {(v[0], v[1] + 8) if v[0] in 'US' else v for v in ea}))
                else:
                    m = rn(ops[1]); setr(n0, st.r.get(m, E0)); setr(n0 + 'h', st.r.get(m + 'h', E0))
                return
            if g in ('punpcklqdq', 'movlhps', 'unpcklpd') and len(ops) == 2 and ops[1].type == X.X86_OP_REG:
                setr(n0 + 'h', st.r.get(rn(ops[1]), E0)); return
            if g == 'pshufd' and ops[1].type == X.X86_OP_REG:
                v = st.r.get(rn(ops[1]), E0); vh = st.r.get(rn(ops[1]) + 'h', E0); im = ops[2].imm
                lo = {0x44: v, 0xee: vh, 0x4e: vh}.get(im, E0); hi = {0x44: v, 0xee: vh, 0x4e: v}.get(im, E0)
                setr(n0, lo); setr(n0 + 'h', hi); return
            if g in ('movhps', 'movhpd', 'pinsrq'): setr(n0 + 'h', val(ops[1])); return
            st.r.pop(n0, None); st.r.pop(n0 + 'h', None); return
        f = FULL.get(n0, n0)
        if g in ('mov', 'movabs'):
            v = val(ops[1])
            if o0.size != 8: v = frozenset(x for x in v if x[0] == 'C') if o0.size == 4 else E0
            if ops[1].type == X.X86_OP_MEM and ops[1].mem.base == X.X86_REG_RIP:
                slot = i.address + i.size + ops[1].mem.disp
                v = frozenset([('F', REL[slot])]) if slot in REL else E0
            setr(n0, v); return
        if g.startswith('cmov'):
            if o0.size == 8: setr(n0, st.r.get(f, E0) | val(ops[1]))
            return
        if g in ('add', 'sub') and o0.size == 8 and len(ops) == 2:
            v = st.r.get(f, E0); w = val(ops[1]); sg = 1 if g == 'add' else -1; out = set()
            if ops[1].type == X.X86_OP_IMM:
                for x in v:
                    if x[0] in 'USC': out.add((x[0], x[1] + sg * ops[1].imm))
                    elif x[0] == 'D': out.add(x)
            else:
                for x in list(v) + (list(w) if g == 'add' else []):
                    if x[0] == 'D': out.add(x)
                    elif x[0] == 'U': out.add(('D', 'idx'))
            setr(n0, out); return
        if g == 'and' and o0.size == 8 and f == 'rsp':
            st.r['rsp'] = frozenset((x[0], x[1] & ops[1].imm) for x in st.r['rsp']); return
        if g == 'xchg':
            v, w = val(ops[0]), val(ops[1]); setr(n0, w)
            if ops[1].type == X.X86_OP_REG: setr(rn(ops[1]), v)
            return
        if g in ('inc', 'dec') and hot(st.r.get(f, E0)): return
        # anything else overwrites its destination
        regs = i.regs_access()[1]
        for r in regs:
            n = FULL.get(i.reg_name(r))
            if n and n != 'rsp': st.r.pop(n, None)

def imports():
    out = {}
    d = {s['name']: s for s in IMG.sections}
    sym, stri = d['.dynsym'], d['.dynstr']; b = IMG.blob
    for name in ('.rela.dyn', '.rela.plt'):
        if name not in d: continue
        r = d[name]
        for o in range(r['offset'], r['offset'] + r['size'], 24):
            off, info, add = struct.unpack_from('<QQq', b, o)
            if info & 0xffffffff in (6, 7):
                nm = struct.unpack_from('<I', b, sym['offset'] + 24 * (info >> 32))[0] + stri['offset']
                out[off] = bytes(b[nm:b.index(b'\0', nm)] if isinstance(b, (bytes, bytearray)) else bytes(b[nm:nm + 80]).split(b'\0')[0]).decode()
    return out
IMPORT = imports()

def sites():
    """aligned instructions that form map addresses: lea r,[R+d], add r,d"""
    out = []; cand = collections.defaultdict(set)
    for disp, k in ((0x968, 0), (0x14d8, 0), (0x980, 0x18), (0x14f0, 0x18), (0x970, 8), (0x14e0, 8), (0x978, 0x10), (0x14e8, 0x10), (0x9a0, 0x38), (0x1510, 0x38)):
        for m in re.finditer(re.escape(disp.to_bytes(4, 'little')), TB):
            s, e = func(TVA + m.start())
            if s <= TVA + m.start() < e: cand[s].add(disp)
    ks = {0x968: 0, 0x14d8: 0, 0x980: 0x18, 0x14f0: 0x18, 0x970: 8, 0x14e0: 8, 0x978: 0x10, 0x14e8: 0x10, 0x9a0: 0x38, 0x1510: 0x38}
    wr = []
    for s in sorted(cand):
        for i in md.disasm(bytes(rd(s, ENDS[s] - s)), s):
            if len(i.operands) < 1: continue
            if i.mnemonic == 'lea' and i.operands[1].mem.disp in ks and i.operands[1].mem.base not in (X.X86_REG_RSP, X.X86_REG_RIP, 0) and not i.operands[1].mem.index:
                out.append((s, i.address, ks[i.operands[1].mem.disp], i))
            elif i.mnemonic in ('add', 'sub') and i.operands[0].type == X.X86_OP_REG and i.operands[1].type == X.X86_OP_IMM and i.operands[1].imm in ks and i.reg_name(i.operands[0].reg) != 'rsp':
                out.append((s, i.address, ks[i.operands[1].imm], i))
            elif i.operands[0].type == X.X86_OP_MEM and i.operands[0].mem.disp in ks and i.operands[0].mem.base not in (X.X86_REG_RSP, X.X86_REG_RIP, 0) and i.mnemonic not in ('cmp', 'test', 'call', 'jmp', 'push', 'bt', 'nop'):
                wr.append((s, i.address, i.operands[0].mem.disp, '%s %s' % (i.mnemonic, i.op_str)))
    return out, wr

INSERTERS = {0x26F6BD0, 0x4EF54C0}  # 0x60-byte entries: hash, row, address at +0x48


def run(function, start, register, word):
    """All events after `start`, where `register` holds the map address + word."""
    t = Trace(); t.edges = set(); t.n = 0
    state = St({'rsp': frozenset([('S', 0)]), register: frozenset([('U', word)])})
    t.run(function, state, start=start)
    return list(t.events), t.n


def row(site, events, steps):
    function, address, word, ins = site
    wrote = {(e[2], e[4]) for e in events if e[0] == 'write'}
    length = sorted({a for a, w in wrote if w == 'map+0x10'})
    others = sorted({func(a)[0] for a, w in wrote})
    count = collections.Counter(e[0] for e in events)
    given = sum(1 for e in events if e[0] == 'indirect' and "('U', 0)" in e[4])
    return [hex(function), hex(address), '%s %s' % (ins.mnemonic, ins.op_str), hex(word), str(steps),
            'no' if count['budget'] else 'yes', ','.join(map(hex, length)) or '-', ','.join(map(hex, others)) or '-',
            str(given), str(count['indirect']), str(count['escape']), str(count['recursion'] + count['depth'])]


HEAD = ('function site instruction word steps finished length_writes writing_functions '
        'unfollowed_calls_with_map unfollowed_calls escapes cut_calls').split()

if __name__ == '__main__':
    BUDGET, part, parts = (int(x) for x in sys.argv[1:4])
    sys.setrecursionlimit(20000)
    print('\t'.join(HEAD))
    for n, site in enumerate(sites()[0]):
        if n % parts == part:
            events, steps = run(site[0], site[1] + site[3].size, site[3].reg_name(site[3].operands[0].reg), site[2])
            print('\t'.join(row(site, events, steps)), flush=True)
