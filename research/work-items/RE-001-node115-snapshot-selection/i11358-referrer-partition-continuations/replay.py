"""Static scalar dataflow between referrer partition summaries on #115."""
from pathlib import Path
from runpy import run_path

root = Path(__file__).resolve().parents[1]
lib = run_path(str(root / 'i11358-referrer-merge-order/replay.py'))
cs, frame, ins, show, corrupt, rip, slots = (
    lib[k] for k in 'cs frame ins show corrupt rip slots'.split())
for f in (0xf2f3cc, 0xf309a4):
    frame(f)

# Coordinates relative to the first specialization.
for d in (0, 0x1d6e0):
    for lo, hi in [(0x3ce1,0x3d53),(0x3de1,0x3de5),(0x3e3f,0x3e64),
                   (0x3fa9,0x3fc9),(0x40e9,0x413d),(0x4140,0x415b),
                   (0x4289,0x42e1),(0x43ce,0x4414),(0x4426,0x4433)]:
        show(0x4e70000+d+lo, 0x4e70000+d+hi)


def check(code, verbose=False):
    for d in (0, 0x1d6e0):
        base = 0x4e70000+d
        drift = 0x4fa0780 if d else 0x4f9c660
        # Copy loops summarized by partition-order must preserve these inputs.
        for lo, hi, live in [(0x3fc9,0x40e9, {'rsi','r12','r14','r15','rbx'}),
                             (0x42e1,0x43ce, {'r12','r14','r15','rbx','rbp'})]:
            pc = lo
            while pc < hi:
                i = code[base+pc]
                if not (i.mnemonic != 'call'):
                    raise AssertionError()
                if not (not live.intersection(i.reg_name(r) for r in i.regs_access()[1])):
                    raise AssertionError()
                pc += i.size
        # No other direct stack writes to the incoming ancestor or saved budget.
        writes = []
        for addr in sorted(code):
            if not base+0x3ce1 <= addr < base+0x4461:
                continue
            i = code[addr]
            for o in i.operands:
                if o.type == cs.CS_OP_MEM and o.access & cs.CS_AC_WRITE and o.mem.base == cs.x86.X86_REG_RSP:
                    if not (not o.mem.index):
                        raise AssertionError()
                    if any(o.mem.disp <= k < o.mem.disp+o.size for k in (*range(20,24),*range(72,80))):
                        writes.append(addr-base)
        if not (writes == [0x3ce1,0x3d49,0x3de1,0x43dd]):
            raise AssertionError(writes)

        def transfer(n, depth, ancestor, sign, strict, inclusive):
            # Track only scalar operands. Stack keys are byte offsets.
            r = dict(rsp=0, rdi=10000, rsi=n, rdx=50000, rcx=111,
                     r8=depth, r9=ancestor)
            r[256] = 777
            events = []
            pc = 0x3ce1
            for _ in range(150):
                if pc == 0x3d53:
                    if events:
                        events.append(('loop',r['r15'],r['r12'],r[20],r[72]))
                        if not (r[56] == r['r15']):
                            raise AssertionError()
                        break
                    # Pivot helper and row copy already checked separately.
                    pc = 0x3de1
                elif pc == 0x3de5:
                    r[88] = 10800
                    pc = 0x3e3f
                elif pc == 0x3e64:
                    events.append(('strict',))
                    r.update(r14=strict,r15=r[56])
                    r[80] = 50000+80*n
                    pc = 0x3fa9
                elif pc == 0x3fc9:
                    pc = 0x40e9
                elif pc == 0x415b:
                    events.append(('inclusive',))
                    r.update(rbp=inclusive,r15=r[56])
                    r[80] = 50000+80*n
                    pc = 0x4289
                elif pc in (0x42e1,0x4381):
                    pc = 0x43ce
                i = code[base+pc]
                pc += i.size
                op = i.mnemonic
                args = i.operands

                def reg(k):
                    name = i.reg_name(k)
                    return {'eax':'rax','edx':'rdx'}.get(name,name.removesuffix('d'))

                def key(o):
                    if o.type == cs.CS_OP_REG:
                        return reg(o.reg)
                    m = o.mem
                    return (r[reg(m.base)] if m.base else 0) + m.disp + (
                        r[reg(m.index)]*m.scale if m.index else 0)

                def val(o):
                    return o.imm if o.type == cs.CS_OP_IMM else r[key(o)]

                if op == 'nop':
                    continue
                if op.startswith('j'):
                    if op == 'jmp' or {'je':z == 0,'jns':z >= 0,'jae':z >= 0,
                                       'jb':z < 0,'jne':z != 0}[op]:
                        pc = args[0].imm-base
                elif op == 'call':
                    a,b,s,t = (r[k] for k in ('rdi','rsi','rdx','rcx'))
                    if i.disp_size and rip(i) == 0x64dfb50:
                        if not ((a,b,s) == (ancestor,10800,20)):
                            raise AssertionError()
                        r['rax'] = sign
                        continue
                    if not ((s,t) == (50000,111)):
                        raise AssertionError()
                    if i.disp_size:
                        if not (slots[rip(i)] == base+0x3cd0 and r[0] == 777):
                            raise AssertionError()
                        events.append(('recursive',a,b,r['r8'],r['r9']))
                        for k in ('rax','rdi','rsi','rdx','rcx','r8','r9'):
                            r.pop(k,None)
                    else:
                        dest = args[0].imm
                        if dest == drift:
                            if not (r['r8'] == 1 and r['r9'] == 777):
                                raise AssertionError()
                            events.append(('fallback',a,b))
                        else:
                            if not (dest == 0x53f0fd0 and r['r8'] == 777):
                                raise AssertionError()
                            events.append(('small',a,b))
                        break
                elif op in ('cmp','test'):
                    x,y = map(val,args)
                    z = x-y if op == 'cmp' else x & y
                else:
                    dst = key(args[0])
                    if op in ('mov','movabs'):
                        r[dst] = val(args[1])
                    elif op == 'lea':
                        r[dst] = key(args[1])
                    elif op == 'xor':
                        if not (dst == key(args[1])):
                            raise AssertionError()
                        r[dst] = 0
                    else:
                        x = r[dst]
                        y = 1 if op in ('dec','inc') else val(args[1])
                        if op in ('sub','dec'):
                            z = x-y
                        elif op in ('add','inc'):
                            z = x+y
                        elif op == 'shl':
                            z = x << y
                        elif op == 'and':
                            z = x & y
                        else:
                            raise AssertionError(op)
                        r[dst] = z
            else:
                raise AssertionError('unterminated')
            return events

        for n in (0,1,31,32,33,34,97):
            for depth in (0,1):
                if n <= 32 or not depth:
                    expected = 'small' if n <= 32 else 'fallback'
                    if not (transfer(n,depth,0,0,0,0) == [(expected,10000,n)]):
                        raise AssertionError()
                    if verbose:
                        print('entry', hex(base+0x3cd0), n, depth, expected)
        counts = {}
        for n in (33,64,97):
            for depth in (1,2,12):
                for ancestor,sign in ((0,0),(9000,-1),(9000,0)):
                    for k in range(1,n+1):
                        for strict in ((0,k) if sign < 0 or not ancestor else (0,)):
                            if strict == n:
                                continue
                            want = [('strict',)] if not ancestor or sign < 0 else []
                            if strict:
                                want.append(('recursive',10000+80*k,n-k,depth-1,112))
                                ptr,size,parent = 10000,k,ancestor
                            else:
                                want.append(('inclusive',))
                                ptr,size,parent = 10000+80*k,n-k,0
                            kind = 'small' if size < 33 else 'fallback' if depth == 1 else 'loop'
                            want.append((kind,ptr,size) + ((depth-1,parent) if kind == 'loop' else ()))
                            got = transfer(n,depth,ancestor,sign,strict,k)
                            if not (got == want):
                                raise AssertionError((got,want))
                            label = ('left-' if strict else 'right-')+kind
                            counts[label] = counts.get(label,0)+1
                            if verbose and n == 97 and depth in (1,2) and ancestor and sign < 0 and k in (33,64,97):
                                print(hex(base+0x3cd0),n,depth,strict,k,got)
        if verbose:
            print(hex(base+0x3cd0),sum(counts.values()),counts)


check(ins,True)
corrupt(check,0x4e73de1,'ff4c2414','ff442414')
corrupt(check,0x4e7412e,'4983fe21','4983fe20')
corrupt(check,0x4e742a5,'48c1e004','48c1e003')
corrupt(check,0x4e743d8,'b800000000','b801000000')
