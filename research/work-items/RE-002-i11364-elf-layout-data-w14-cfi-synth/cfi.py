"""Rebuild the DWARF call-frame program that LLVM emits for an x86-64 function, from its machine code.

MIT. Independent model of LLVM's X86FrameLowering plus CFIInstrInserter (rustc 1.95.0 code, no
frame-pointer by default, SysV x86-64, .eh_frame code alignment 1, data alignment -8):

  prologue   The first run of `push r64` / `sub rsp, imm` in layout order (shrink-wrapping can move
             it out of the entry block). Each instruction that moves the CFA emits
             DW_CFA_def_cfa_offset after it. `push rbp; mov rbp, rsp` emits def_cfa_offset 16,
             DW_CFA_offset rbp and DW_CFA_def_cfa_register rbp; then the CFA no longer moves. After the
             last prologue instruction, DW_CFA_offset is emitted for each pushed callee-saved register,
             in ascending stack-slot order.
  epilogue   `add rsp, imm` and `pop r64` emit def_cfa_offset while the CFA is rsp-based; `pop rbp` of a
             frame-pointer function emits DW_CFA_def_cfa rsp, 8. If the instruction after the final pop
             starts another basic block (the epilogue block had a successor), DW_CFA_restore is
             emitted for each saved register.
  blocks     Basic blocks come from direct branches, jump tables (`lea base, [rip+T]; movsxd; add; jmp`;
             entries read from .rodata) and block ends. Each block's incoming state (CFA register,
             CFA offset, saved registers) is propagated from its predecessors (branches first, then
             fall-through after calls). Where a block's incoming state differs from the outgoing state of
             the block laid out before it, the CFIInstrInserter difference is emitted at the block start.
  landing    Blocks after the prologue that no branch, fall-through or jump table reaches are taken as
  pads       landing pads: they run inside the full frame. Their presence also predicts that the
             function has an LSDA.

The model refuses (raises Fail) on anything it does not cover: stack adjustments in the body, `leave`,
other writes of rsp, branches into an instruction, disagreeing predecessor states.
"""
import capstone

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = False
DW = {'rax': 0, 'rdx': 1, 'rcx': 2, 'rbx': 3, 'rsi': 4, 'rdi': 5, 'rbp': 6, 'rsp': 7,
      **{f'r{i}': i for i in range(8, 16)}}
CSR = {'rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'}
JCC = {'jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja', 'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle',
       'jg', 'jrcxz', 'jecxz', 'loop', 'loope', 'loopne'}
INITIAL = ('rsp', 8, frozenset())


class Fail(Exception):
    pass


def uleb(v):
    if v < 0:
        raise Fail('negative')
    out = bytearray()
    while True:
        b, v = v & 0x7f, v >> 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def num(text):
    try:
        return int(text, 0)
    except ValueError:
        raise Fail('operand ' + text)


def def_cfa(prev, new):
    (pr, po), (nr, no) = prev, new
    if pr != nr and po != no:
        return b'\x0c' + uleb(DW[nr]) + uleb(no)
    if pr != nr:
        return b'\x0d' + uleb(DW[nr])
    return b'\x0e' + uleb(no)


def advance(delta):
    if delta < 64:
        return bytes([0x40 | delta])
    if delta < 256:
        return bytes([2, delta])
    if delta < 65536:
        return b'\x03' + delta.to_bytes(2, 'little')
    return b'\x04' + delta.to_bytes(4, 'little')


def synth(code, start, rodata):
    """(CFA program without padding, predicted has-LSDA) for the function `code` linked at `start`.

    rodata(va, n) returns n bytes of .rodata at va, or None.
    """
    ins = list(MD.disasm_lite(code, 0))
    if not ins or sum(i[1] for i in ins) != len(code):
        raise Fail('decode')
    n = len(ins)
    at = {a: k for k, (a, _, _, _) in enumerate(ins)}

    def skipnop(k):
        while k < n and ins[k][2].startswith('nop'):
            k += 1
        return k

    def target(k):
        a, sz, m, o = ins[k]
        if not o.startswith('0x'):
            return None
        t = num(o)
        if t < 0 or t >= len(code):
            return None  # tail call
        if t not in at:
            raise Fail('branch-mid')
        return at[t]

    leaders = {0}
    for k, (a, sz, m, o) in enumerate(ins):
        if m == 'jmp' or m in JCC:
            t = target(k)
            if t is not None:
                leaders.add(t)
            if k + 1 < n:
                leaders.add(skipnop(k + 1))
        elif m in ('ret', 'ud2', 'int3'):
            if k + 1 < n:
                leaders.add(skipnop(k + 1))
        elif m == 'call' and k + 1 < n:
            leaders.add(k + 1)

    tables = {}
    for k, (a, sz, m, o) in enumerate(ins):
        if not (m == 'jmp' and o in DW and k >= 2 and ins[k - 1][2] == 'add'
                and ins[k - 1][3].startswith(o + ', ')):
            continue
        base = ins[k - 1][3].split(', ')[1]
        tab = bound = None
        for q in range(k - 2, max(-1, k - 10), -1):
            if ins[q][2] == 'lea' and ins[q][3].startswith(base + ', [rip'):
                disp = ins[q][3].split('[rip ')[1].rstrip(']').replace(' ', '')
                tab = start + ins[q][0] + ins[q][1] + num(disp)
                break
        for q in range(k - 1, max(-1, k - 14), -1):
            if ins[q][2] in ('ja', 'jae') and q > 0 and ins[q - 1][2] == 'cmp':
                try:
                    v = num(ins[q - 1][3].split(', ')[1])
                except (Fail, IndexError):
                    break
                bound = v + 1 if ins[q][2] == 'ja' else v
                break
        if tab is None or (bound is not None and bound > 4096):
            raise Fail('jump-table')
        targets = []
        for e in range(bound if bound is not None else 1024):
            raw = rodata(tab + 4 * e, 4)
            if raw is None:
                raise Fail('jump-table-data')
            t = tab + int.from_bytes(raw, 'little', signed=True) - start
            if t not in at:
                if bound is None and e > 0:
                    break  # unbounded table: it ends where entries stop naming this function
                raise Fail('jump-table-target')
            targets.append(at[t])
            leaders.add(at[t])
        tables[k] = targets

    lead = sorted(x for x in leaders if x < n)
    blocks = [(lead[j], lead[j + 1] if j + 1 < len(lead) else n) for j in range(len(lead))]
    bidx = {s: j for j, (s, _) in enumerate(blocks)}

    def last(s, e):
        q = e - 1
        while q > s and ins[q][2].startswith('nop'):
            q -= 1
        return q

    succ = [[] for _ in blocks]
    for j, (s, e) in enumerate(blocks):
        q = last(s, e)
        a, sz, m, o = ins[q]
        nxt = None
        if e < n:
            nxt = bidx.get(skipnop(e), bidx.get(e))
        if m == 'jmp':
            t = target(q)
            if t is not None:
                succ[j].append((bidx[t], 'branch'))
            elif q in tables:
                succ[j] += [(bidx[t], 'branch') for t in tables[q]]
        elif m in JCC:
            t = target(q)
            if t is not None:
                succ[j].append((bidx[t], 'branch'))
            if nxt is not None:
                succ[j].append((nxt, 'branch'))
        elif m in ('ret', 'ud2', 'int3'):
            pass
        elif m == 'call':
            if nxt is not None:
                succ[j].append((nxt, 'call'))
        elif nxt is not None:
            succ[j].append((nxt, 'branch'))

    # prologue
    pk = next((k for k, (a, sz, m, o) in enumerate(ins)
               if (m == 'push' and o in DW) or (m == 'sub' and o.startswith('rsp, '))), None)
    pro_end, pushed, fp = pk, [], False
    if pk is not None:
        k = pk
        while k < n:
            a, sz, m, o = ins[k]
            if m == 'push' and o in DW:
                pushed.append(o)
                if o == 'rbp' and len(pushed) == 1 and k + 1 < n and ins[k + 1][2:] == ('mov', 'rbp, rsp'):
                    fp = True
                    k += 1
            elif not (m == 'sub' and o.startswith('rsp, ')) and not (fp and m == 'and' and o.startswith('rsp, ')):
                break
            k += 1
        pro_end = k
    slots = [(-8 * (i + 2), r) for i, r in enumerate(pushed)]
    saves = [(so, r) for so, r in sorted(slots) if r in CSR and not (fp and r == 'rbp')]
    full = None
    if pk is not None:
        reg, off = 'rsp', 8
        for k in range(pk, pro_end):
            m, o = ins[k][2], ins[k][3]
            if m == 'push' and reg == 'rsp':
                off += 8
            elif m == 'mov' and o == 'rbp, rsp':
                reg = 'rbp'
            elif m == 'sub' and reg == 'rsp':
                off += num(o[5:])
        full = (reg, off, frozenset(r for _, r in saves))

    def run(j, st, ev):
        reg, off, sv = st
        s, e = blocks[j]
        k = s
        while k < e:
            a, sz, m, o = ins[k]
            end = a + sz
            if k == pk:
                if (reg, off) != ('rsp', 8):
                    raise Fail('prologue-state')
                while k < pro_end:
                    a, sz, m, o = ins[k]
                    end = a + sz
                    if m == 'push':
                        if reg == 'rsp':
                            off += 8
                            ev.append((end, def_cfa(('rsp', off - 8), ('rsp', off))))
                        if fp and o == 'rbp' and ins[k + 1][2:] == ('mov', 'rbp, rsp'):
                            ev.append((end, bytes([0x80 | DW['rbp']]) + uleb(2)))
                            k += 1
                            a, sz, m, o = ins[k]
                            end = a + sz
                            ev.append((end, def_cfa(('rsp', off), ('rbp', off))))
                            reg = 'rbp'
                    elif m == 'sub' and reg == 'rsp':
                        v = num(o[5:])
                        off += v
                        ev.append((end, def_cfa(('rsp', off - v), ('rsp', off))))
                    k += 1
                if k > e:
                    raise Fail('prologue-split')
                for so, r in saves:
                    ev.append((end, bytes([0x80 | DW[r]]) + uleb(-so // 8)))
                sv = frozenset(r for _, r in saves)
                continue
            if m == 'push' and o in DW:
                if reg == 'rsp':
                    off += 8
                    ev.append((end, def_cfa(('rsp', off - 8), ('rsp', off))))
            elif m == 'pop' and o in DW:
                if reg == 'rsp':
                    off -= 8
                    ev.append((end, def_cfa(('rsp', off + 8), ('rsp', off))))
                elif o == 'rbp' and reg == 'rbp':
                    ev.append((end, def_cfa((reg, off), ('rsp', 8))))
                    reg, off = 'rsp', 8
                if (reg, off) == ('rsp', 8) and sv and k + 1 < n and (k + 1) in leaders:
                    for so, r in saves:
                        ev.append((end, bytes([0xc0 | DW[r]])))
                    sv = frozenset()
            elif m == 'add' and o.startswith('rsp, '):
                if reg == 'rsp':
                    v = num(o[5:])
                    off -= v
                    ev.append((end, def_cfa(('rsp', off + v), ('rsp', off))))
            elif m == 'sub' and o.startswith('rsp, '):
                if reg == 'rsp':
                    raise Fail('stack-adjust-in-body')
            elif m == 'lea' and o.startswith('rsp, [rbp'):
                if reg != 'rbp':
                    raise Fail('lea-rsp')
            elif m == 'leave':
                raise Fail('leave')
            elif o.startswith('rsp,') and m not in ('cmp', 'test'):
                raise Fail('rsp-write')
            k += 1
        return (reg, off, sv)

    state = [None] * len(blocks)
    out = [None] * len(blocks)
    seen = set()

    def walk(seeds):
        pending = list(seeds)
        while pending:
            j = pending.pop()
            if j in seen:
                continue
            seen.add(j)
            out[j] = run(j, state[j], [])
            for t, kind in succ[j]:
                if kind != 'branch':
                    continue
                if state[t] is None:
                    state[t] = out[j]
                    pending.append(t)
                elif state[t] != out[j]:
                    raise Fail('predecessor-states')
            if not pending:
                for j2 in sorted(seen):
                    for t, kind in succ[j2]:
                        if kind == 'call' and state[t] is None:
                            state[t] = out[j2]
                            pending.append(t)

    state[0] = INITIAL
    walk([0])
    pads = [j for j in range(len(blocks)) if state[j] is None and pk is not None and blocks[j][0] > pk]
    for j in pads:
        state[j] = full
    walk(pads)

    events = []
    for j in range(len(blocks)):
        if state[j] is None:
            state[j] = INITIAL
        out[j] = run(j, state[j], events)
    prev = INITIAL
    inserted = []
    for j, (s, e) in enumerate(blocks):
        cur = state[j]
        if cur != prev:
            loc = ins[s][0]
            if cur[:2] != prev[:2]:
                inserted.append((loc, def_cfa(prev[:2], cur[:2])))
            for so, r in saves:
                if r in cur[2] and r not in prev[2]:
                    inserted.append((loc, bytes([0x80 | DW[r]]) + uleb(-so // 8)))
            for so, r in saves:
                if r in prev[2] and r not in cur[2]:
                    inserted.append((loc, bytes([0xc0 | DW[r]])))
        prev = out[j]
    events = sorted(inserted + events, key=lambda x: x[0])
    prog, loc = bytearray(), 0
    for l, b in events:
        if l > loc:
            prog += advance(l - loc)
        loc = l
        prog += b
    return bytes(prog), bool(pads)
