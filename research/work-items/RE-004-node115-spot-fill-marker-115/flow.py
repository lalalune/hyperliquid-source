"""Static control and data flow over one node #115 FDE (capstone decode, no execution). MIT licensed.

decode() checks the decode against tools/x86_115.py instruction boundaries; Flow builds the CFG,
tracks registers that hold fixed frame offsets, finds frame writes, pointer escapes and reaching
definitions of frame bytes and registers."""

import capstone
from capstone import x86

X = x86
GPR64 = {X.X86_REG_RAX: 'rax', X.X86_REG_RBX: 'rbx', X.X86_REG_RCX: 'rcx', X.X86_REG_RDX: 'rdx',
         X.X86_REG_RSI: 'rsi', X.X86_REG_RDI: 'rdi', X.X86_REG_RBP: 'rbp', X.X86_REG_R8: 'r8',
         X.X86_REG_R9: 'r9', X.X86_REG_R10: 'r10', X.X86_REG_R11: 'r11', X.X86_REG_R12: 'r12',
         X.X86_REG_R13: 'r13', X.X86_REG_R14: 'r14', X.X86_REG_R15: 'r15'}
ARGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
CALLER_SAVED = ('rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11')
JUMPS = {X.X86_INS_JMP}
# Instructions whose memory first operand is only read. capstone 5.0.7 leaves the write flag off
# the memory destination of some stores (movups m128, xmm and movq m64, xmm), so a memory first
# operand counts as written unless the instruction is one of these.
READS_FIRST = {'cmp', 'test', 'bt', 'ucomiss', 'ucomisd', 'comiss', 'comisd', 'ptest', 'push', 'call', 'jmp',
               'nop', 'prefetcht0', 'prefetcht1', 'prefetcht2', 'prefetchnta', 'prefetchw',
               'mul', 'imul', 'div', 'idiv'}
ONE_OPERAND_WRITES = {'inc', 'dec', 'neg', 'not', 'pop'}


def writes_operand(r, i, op):
    """Does instruction r write its memory operand op (operand index i)?"""
    if op.type != X.X86_OP_MEM:
        return False
    if op.access & capstone.CS_AC_WRITE:
        return True
    if i != 0 or r.mnemonic in READS_FIRST:
        return False
    return len(r.operands) >= 2 or r.mnemonic in ONE_OPERAND_WRITES or r.mnemonic.startswith('set')


def flag_gaps(rows):
    """Memory operands counted as written that capstone does not flag: {mnemonic: count}."""
    out = {}
    for r in rows:
        for i, op in enumerate(r.operands):
            if writes_operand(r, i, op) and not op.access & capstone.CS_AC_WRITE:
                out[r.mnemonic] = out.get(r.mnemonic, 0) + 1
    return dict(sorted(out.items()))


def family(md, reg):
    """The 64-bit register a (sub)register belongs to, or None."""
    name = md.reg_name(reg)
    table = {'al': 'rax', 'ah': 'rax', 'ax': 'rax', 'eax': 'rax', 'bl': 'rbx', 'bh': 'rbx', 'bx': 'rbx',
             'ebx': 'rbx', 'cl': 'rcx', 'ch': 'rcx', 'cx': 'rcx', 'ecx': 'rcx', 'dl': 'rdx', 'dh': 'rdx',
             'dx': 'rdx', 'edx': 'rdx', 'sil': 'rsi', 'si': 'rsi', 'esi': 'rsi', 'dil': 'rdi', 'di': 'rdi',
             'edi': 'rdi', 'bpl': 'rbp', 'bp': 'rbp', 'ebp': 'rbp', 'spl': 'rsp', 'sp': 'rsp', 'esp': 'rsp'}
    if name in table:
        return table[name]
    if name.startswith('r') and name[1:].rstrip('bwd').isdigit():
        return 'r' + name[1:].rstrip('bwd')
    if name in ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp'):
        return name
    return None


def decode(code, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows = list(md.disasm(code, start))
    at = start
    for r in rows:
        if r.address != at:
            raise ValueError('decode gap at %#x' % at)
        at += r.size
    if at != start + len(code):
        raise ValueError('decode stopped at %#x' % at)
    return md, rows


class Flow:
    def __init__(self, md, rows, tables=None):
        """tables: {va of an indirect jmp: [targets]} from the jump tables it reads."""
        self.md, self.rows = md, rows
        self.tables = tables or {}
        self.by_va = {r.address: r for r in rows}
        self.order = [r.address for r in rows]
        self.index = {va: i for i, va in enumerate(self.order)}
        self.start, self.end = rows[0].address, rows[-1].address + rows[-1].size
        self._blocks()

    # -- control flow -------------------------------------------------------------------------
    def target(self, r):
        op = r.operands[0] if r.operands else None
        if op is not None and op.type == X.X86_OP_IMM:
            return op.imm
        return None

    def kind(self, r):
        g = set(r.groups)
        if X.X86_GRP_RET in g or r.id == X.X86_INS_UD2 or r.id == X.X86_INS_HLT:
            return 'stop'
        if r.id == X.X86_INS_JMP:
            return 'jmp'
        if X.X86_GRP_JUMP in g:
            return 'jcc'
        if X.X86_GRP_CALL in g:
            return 'call'
        return 'seq'

    def _blocks(self):
        leaders = {self.start}
        self.indirect = []
        for r in self.rows:
            k = self.kind(r)
            if k in ('jmp', 'jcc'):
                t = self.target(r)
                if t is None:
                    self.indirect.append(r.address)
                    leaders.update(self.tables.get(r.address, ()))
                elif self.start <= t < self.end:
                    leaders.add(t)
                if r.address + r.size < self.end:
                    leaders.add(r.address + r.size)
            elif k == 'stop' and r.address + r.size < self.end:
                leaders.add(r.address + r.size)
        missing = [t for t in leaders if t not in self.by_va]
        if missing:
            raise ValueError('jump into an instruction: %r' % [hex(t) for t in missing])
        self.leaders = sorted(leaders)
        self.block_of = {}
        self.blocks = {}
        for i, lead in enumerate(self.leaders):
            stop = self.leaders[i + 1] if i + 1 < len(self.leaders) else self.end
            vas = [va for va in self.order[self.index[lead]:] if va < stop]
            self.blocks[lead] = vas
            for va in vas:
                self.block_of[va] = lead
        self.succ = {b: [] for b in self.blocks}
        self.external = {b: [] for b in self.blocks}
        for b, vas in self.blocks.items():
            r = self.by_va[vas[-1]]
            k = self.kind(r)
            nxt = r.address + r.size
            if k in ('jmp', 'jcc'):
                t = self.target(r)
                if t is not None:
                    (self.succ[b] if self.start <= t < self.end else self.external[b]).append(t)
                else:
                    self.succ[b].extend(sorted(set(self.tables.get(r.address, ()))))
            if k in ('seq', 'call', 'jcc') and nxt < self.end:
                self.succ[b].append(nxt)
        self.pred = {b: [] for b in self.blocks}
        for b, ss in self.succ.items():
            for s in ss:
                self.pred[s].append(b)

    def reachable(self, src_va, dst_va, avoid=()):
        """Is there a path from just after src_va to dst_va that does not execute an instruction
        in avoid (dst itself excluded)? Instruction granularity."""
        avoid = set(avoid)
        b = self.block_of[src_va]
        vas = self.blocks[b]
        rest = vas[vas.index(src_va) + 1:]
        for va in rest:
            if va == dst_va:
                return True
            if va in avoid:
                return False
        work, seen = list(self.succ[b]), set()
        while work:
            b = work.pop()
            if b in seen:
                continue
            seen.add(b)
            blocked = False
            for va in self.blocks[b]:
                if va == dst_va:
                    return True
                if va in avoid:
                    blocked = True
                    break
            if not blocked:
                work.extend(self.succ[b])
        return False

    def paths_between(self, src_va, dst_va, avoid=()):
        """Instructions that lie on some path from after src_va to dst_va that avoids `avoid`."""
        out = []
        for va in self.order:
            if va in (src_va, dst_va) or va in avoid:
                continue
            if self.reachable(src_va, va, set(avoid) | {dst_va}) and self.reachable(va, dst_va, avoid):
                out.append(va)
        return out


class Frame:
    """Registers holding fixed offsets from the body's rsp, frame writes and pointer escapes.

    Assumptions (stated in the README): the body's rsp is fixed after the prologue (checked);
    a register not tracked here does not point into this frame; a callee writes this frame only
    through a frame pointer it receives in an argument register or that was stored to memory."""

    def __init__(self, flow, prologue, copy_slot=None, outputs=None):
        self.flow = f = flow
        md = f.md
        self.prologue = prologue          # {va: rsp offset of the body after that instruction}
        self.copy_slot = copy_slot        # GOT slot of memcpy: calls through it are modelled
        self.outputs = outputs or {}      # {call va: bytes the callee writes at its frame rdi}
        self.rsp_writers = []
        for r in f.rows:
            _, written = r.regs_access()
            if X.X86_REG_RSP in written and f.kind(r) != 'call':
                self.rsp_writers.append(r.address)
        self.state_in = self._dataflow()
        self.copies = self._copies()
        self.writes, self.escapes, self.wild = self._writes()

    def _transfer(self, r, state):
        """Register values: an int is a frame offset, ('slot',) the memcpy pointer loaded from its
        GOT slot, ('imm', n) a constant. Anything else is unknown (absent)."""
        f, md = self.flow, self.flow.md
        s = dict(state)
        if f.kind(r) == 'call':
            for reg in CALLER_SAVED:
                s.pop(reg, None)
            return s
        ops = r.operands
        dst = None
        if ops and ops[0].type == X.X86_OP_REG:
            dst = family(md, ops[0].reg)
            wide = md.reg_name(ops[0].reg) in GPR64.values()
            dword = ops[0].size == 4
        new = None
        if r.id == X.X86_INS_LEA and dst and wide and ops[1].mem.index == 0:
            base = ops[1].mem.base
            if base == X.X86_REG_RSP:
                new = self.prologue.get(r.address, 0) + ops[1].mem.disp
            elif base and isinstance(s.get(md.reg_name(base)), int):
                new = s[md.reg_name(base)] + ops[1].mem.disp
        elif r.id == X.X86_INS_MOV and dst and wide and len(ops) == 2 and ops[1].type == X.X86_OP_REG:
            src = md.reg_name(ops[1].reg)
            if src == 'rsp':
                new = self.prologue.get(r.address, 0)
            elif src in s:
                new = s[src]
        elif r.id == X.X86_INS_MOV and dst and wide and len(ops) == 2 and ops[1].type == X.X86_OP_MEM \
                and ops[1].mem.base == X.X86_REG_RIP and self.copy_slot is not None \
                and r.address + r.size + ops[1].mem.disp == self.copy_slot:
            new = ('slot',)
        elif r.id == X.X86_INS_MOV and dst and (wide or dword) and len(ops) == 2 and ops[1].type == X.X86_OP_IMM \
                and ops[1].imm >= 0:
            new = ('imm', ops[1].imm)
        elif r.id == X.X86_INS_XOR and dst and (wide or dword) and len(ops) == 2 and ops[1].type == X.X86_OP_REG \
                and ops[1].reg == ops[0].reg:
            new = ('imm', 0)
        elif r.id in (X.X86_INS_ADD, X.X86_INS_SUB) and dst and wide and isinstance(s.get(dst), int) \
                and ops[1].type == X.X86_OP_IMM:
            new = s[dst] + (ops[1].imm if r.id == X.X86_INS_ADD else -ops[1].imm)
        _, written = r.regs_access()
        for reg in written:
            fam = family(md, reg)
            if fam:
                s.pop(fam, None)
        if new is not None and dst:
            s[dst] = new
        return s

    def _dataflow(self):
        f = self.flow
        state_in = {f.start: {}}
        work = [f.start]
        out = {}
        while work:
            b = work.pop()
            s = state_in[b]
            for va in f.blocks[b]:
                s = self._transfer(f.by_va[va], s)
            out[b] = s
            for nb in f.succ[b]:
                if nb not in state_in:
                    state_in[nb] = dict(s)
                    work.append(nb)
                else:
                    merged = {k: v for k, v in state_in[nb].items() if s.get(k) == v}
                    if merged != state_in[nb]:
                        state_in[nb] = merged
                        work.append(nb)
        per_insn = {}
        for b, vas in f.blocks.items():
            s = state_in.get(b, {})
            for va in vas:
                per_insn[va] = s
                s = self._transfer(f.by_va[va], s)
        return per_insn

    def frame_offset(self, va, mem):
        """Frame offset of a memory operand at va, 'wild' for a frame base with an index, else None."""
        md = self.flow.md
        base = mem.base
        if base == X.X86_REG_RSP:
            k = self.prologue.get(va, 0)
        elif base and isinstance(self.state_in.get(va, {}).get(md.reg_name(base)), int):
            k = self.state_in[va][md.reg_name(base)]
        else:
            return None
        if mem.index:
            return 'wild'
        return k + mem.disp

    def _copies(self):
        """memcpy calls (through the GOT slot, directly or via a register holding its value) with
        frame dst/src and a constant size: {call va: (dst, src, size)}."""
        f, md = self.flow, self.flow.md
        out = {}
        if self.copy_slot is None:
            return out
        for r in f.rows:
            if f.kind(r) != 'call':
                continue
            st = self.state_in.get(r.address, {})
            op = r.operands[0]
            direct = op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP \
                and r.address + r.size + op.mem.disp == self.copy_slot
            via = op.type == X.X86_OP_REG and st.get(family(md, op.reg)) == ('slot',)
            size = st.get('rdx')
            if (direct or via) and isinstance(st.get('rdi'), int) and isinstance(st.get('rsi'), int) \
                    and isinstance(size, tuple) and size[0] == 'imm':
                out[r.address] = (st['rdi'], st['rsi'], size[1])
        return out

    def _writes(self):
        f, md = self.flow, self.flow.md
        writes, escapes, wild = [], [], []
        for r in f.rows:
            st = self.state_in.get(r.address, {})
            for i, op in enumerate(r.operands):
                if writes_operand(r, i, op):
                    k = self.frame_offset(r.address, op.mem)
                    if k == 'wild':
                        wild.append(r.address)
                    elif k is not None:
                        writes.append((r.address, k, op.size))
            if r.id in (X.X86_INS_STOSB, X.X86_INS_STOSD, X.X86_INS_STOSQ, X.X86_INS_MOVSB, X.X86_INS_MOVSD,
                        X.X86_INS_MOVSQ) and isinstance(st.get('rdi'), int):
                wild.append(r.address)
            # A frame address stored to memory escapes for the rest of the function.
            if r.id == X.X86_INS_MOV and len(r.operands) == 2 and r.operands[0].type == X.X86_OP_MEM \
                    and r.operands[1].type == X.X86_OP_REG:
                src = md.reg_name(r.operands[1].reg)
                if isinstance(st.get(src), int):
                    escapes.append((r.address, 'memory', st[src]))
                elif src == 'rsp':
                    escapes.append((r.address, 'memory', 0))
            if r.address in self.copies:
                dst, src, size = self.copies[r.address]
                writes.append((r.address, dst, size))
            elif r.address in self.outputs and isinstance(st.get('rdi'), int):
                writes.append((r.address, st['rdi'], self.outputs[r.address]))
            elif f.kind(r) == 'call':
                for reg in ARGS:
                    if isinstance(st.get(reg), int):
                        escapes.append((r.address, reg, st[reg]))
        return writes, escapes, wild

    def defs_of_byte(self, offset):
        return [va for va, k, size in self.writes if k <= offset < k + size]

    def calls(self):
        return [r.address for r in self.flow.rows if self.flow.kind(r) == 'call']

    def call_args(self, va):
        st = self.state_in.get(va, {})
        return {reg: st[reg] for reg in ARGS if isinstance(st.get(reg), int)}

    def reg_writers(self, name):
        md = self.flow.md
        out = []
        for r in self.flow.rows:
            if self.flow.kind(r) == 'call':
                continue
            _, written = r.regs_access()
            if any(family(md, reg) == name for reg in written):
                out.append(r.address)
        return out


    # -- backward value tracing ------------------------------------------------------------------
    def reaching(self, use, writers):
        """Writers whose value reaches use (a path from the writer to use that executes no other
        writer), and whether entry can reach use without executing any writer."""
        f = self.flow
        hits = [w for w in writers if f.reachable(w, use, set(writers) - {w})]
        bare = f.start not in writers and (f.start == use or f.reachable(f.start, use, set(writers)))
        return hits, bare

    def reg_defs(self, name):
        """Instructions that write a register family; calls write the caller-saved ones."""
        md = self.flow.md
        out = []
        for r in self.flow.rows:
            if self.flow.kind(r) == 'call':
                if name in CALLER_SAVED:
                    out.append(r.address)
                continue
            _, written = r.regs_access()
            if any(family(md, reg) == name for reg in written):
                out.append(r.address)
        return out

    def source(self, va, loc):
        """What a def at va stores into loc: ('reg', name), ('frame', offset, width) or
        ('load', base register, displacement, width); None when not modelled."""
        md = self.flow.md
        r = self.flow.by_va[va]
        ops = r.operands
        if va in self.copies:
            dst, src, size = self.copies[va]
            if loc[0] == 'frame' and dst <= loc[1] and loc[1] + loc[2] <= dst + size:
                return ('frame', src + loc[1] - dst, loc[2])
            return None
        if va in self.outputs:
            base = self.state_in[va]['rdi']
            if loc[0] == 'frame' and base <= loc[1] and loc[1] + loc[2] <= base + self.outputs[va]:
                return ('output', va, loc[1] - base)
            return None
        if loc[0] == 'frame':
            if r.id == X.X86_INS_MOV and len(ops) == 2 and ops[1].type == X.X86_OP_REG:
                k = self.frame_offset(va, ops[0].mem)
                if k == loc[1] and ops[0].size >= loc[2]:
                    return ('reg', family(md, ops[1].reg))
            return None
        if r.id in (X.X86_INS_MOVZX, X.X86_INS_MOV) and len(ops) == 2 and ops[1].type == X.X86_OP_MEM:
            k = self.frame_offset(va, ops[1].mem)
            if k == 'wild':
                return None
            if k is not None:
                return ('frame', k, ops[1].size)
            mem = ops[1].mem
            if mem.index == 0 and mem.base not in (0, X.X86_REG_RIP):
                return ('load', family(md, mem.base), mem.disp, ops[1].size)
            return None
        if r.id == X.X86_INS_MOV and len(ops) == 2 and ops[1].type == X.X86_OP_REG:
            return ('reg', family(md, ops[1].reg))
        return None

    def trace(self, va, loc, depth=0):
        """Follow the value loc holds when va executes back to its origin. Every reaching def must
        store the same source, and no def-free path from entry may reach va. Returns the steps;
        the last is ('argument', reg) or a failure ('ambiguous'|'divergent'|'limit', ...)."""
        if depth > 16:
            return [('limit',)]
        if loc[0] == 'frame':
            found = [self.reaching(va, self.defs_of_byte(b)) for b in range(loc[1], loc[1] + loc[2])]
            sets = {tuple(sorted(h)) for h, _ in found}
            hits = list(sets.pop()) if len(sets) == 1 else []
            bare = any(b for _, b in found)
        else:
            hits, bare = self.reaching(va, self.reg_defs(loc[1]))
            if not hits and bare:
                return [('argument', loc[1])]
        if not hits or bare:
            return [('ambiguous', loc, va)]
        srcs = {self.source(d, loc) for d in hits}
        if len(srcs) != 1 or None in srcs:
            return [('ambiguous', loc, va)]
        src = srcs.pop()
        if src[0] == 'output':
            return [('def', loc, tuple(sorted(hits)), src)]
        nxt = ('reg', src[1]) if src[0] == 'load' else src
        tails = [self.trace(d, nxt, depth + 1) for d in sorted(hits)]
        if any(t != tails[0] for t in tails):
            return [('divergent', loc, va)]
        return [('def', loc, tuple(sorted(hits)), src)] + tails[0]
