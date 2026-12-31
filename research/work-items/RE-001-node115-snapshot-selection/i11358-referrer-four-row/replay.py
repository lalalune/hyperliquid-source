"""Static data flow for the two straight-line four-row networks."""
from itertools import product
from pathlib import Path
import runpy

lib = runpy.run_path(str(Path(__file__).resolve().parents[1]/'i11358-referrer-merge-order/replay.py'))
cs, ins, frame, show, corrupt = (lib[k] for k in 'cs ins frame show corrupt'.split())
for f in (0xf2f3cc, 0xf309a4, 0x134c5f8):
    frame(f)
for site in (0x4e73d10, 0x4e913f0):
    assert ins[site].mnemonic == 'call' and ins[site].operands[0].imm == 0x53f0fd0
    show(site-0x21, site+5)
assert len(lib['bodies'][0x53f0fd0]) == 2507
A, B, S = 0x10000, 0x20000, 0x30000
MEMCMP = 0x64dfb50


def operand(i, op):
    def name(reg):
        if not reg:
            return ''
        n = i.reg_name(reg)
        if n.startswith('e'):
            return 'r'+n[1:]
        return n.rstrip('bd') if n.startswith('r1') else n

    if op.type == cs.CS_OP_REG:
        return name(op.reg)
    if op.type == cs.CS_OP_IMM:
        return op.imm
    m = op.mem
    if name(m.base) == 'rip':
        return ('', '', 1, lib['rip'](i))
    return name(m.base), name(m.index), m.scale, m.disp


def block(code, start, stop):
    while start < stop:
        i = code[start]
        yield i.mnemonic, i.operands[0].size, [operand(i, o) for o in i.operands]
        start += i.size
    assert start == stop


def network(ops, keys, half):
    # Scalar offsets and 16-byte lane provenance. No target data is executed.
    r = {'':0, 'rbx':B, 'rsp':S}
    mem = {S+24:A, S+32:half, S+48:len(keys), MEMCMP:MEMCMP}
    mem.update({A+k:k for k in range(0,80*len(keys),16)})
    calls = []

    def addr(x):
        base, index, scale, disp = x
        return r[base]+r[index]*scale+disp

    def get(x):
        if isinstance(x, tuple):
            return mem[addr(x)]
        return r[x] if isinstance(x,str) else x

    for m, width, args in ops:
        d = args[0]
        mask = (1 << (8*width))-1
        if m == 'call':
            assert get(d) == MEMCMP and r['rdx'] == 20
            x,y = (divmod(r[t]-A,80) for t in ('rdi','rsi'))
            assert x[1] == y[1] == 0
            calls.append((x[0], y[0]))
            diff = keys[x[0]]-keys[y[0]]
            for t in ('rdi','rsi','rdx','rcx','r8','r9','r10','r11'):
                r.pop(t,None)
            r['rax'] = diff & 0xffffffff
            continue
        if m == 'setns':
            assert get(d) == 0
            value = int(not sign)
        elif m == 'lea':
            value = addr(args[1])
        elif m == 'xor':
            assert args[1] == d
            value = 0
        else:
            src = get(args[1])
            if m in ('test','cmp'):
                result = get(d)&src if m == 'test' else get(d)-src
                sign = bool(result & ((mask+1)>>1))
                continue
            if m in ('cmovs','cmovns'):
                if sign != (m == 'cmovs'):
                    continue
                value = src
            elif m in ('mov','movups'):
                value = src
            elif m == 'shr':
                value = get(d)>>src
            elif m == 'shl':
                value = get(d)<<src
            elif m == 'add':
                value = get(d)+src
            else:
                raise ValueError(m)
        if isinstance(d,tuple):
            mem[addr(d)] = value & mask
        else:
            r[d] = value & mask
    assert r['rcx'] == 4 and r['rdx'] == half and r['rsi'] == len(keys)
    expected = {}
    for base in (0,half):
        order = sorted(range(base,base+4),key=keys.__getitem__)
        for j,row in enumerate(order):
            for lane in range(0,80,16):
                expected[B+80*(base+j)+lane] = 80*row+lane
    assert {k:v for k,v in mem.items() if B<=k<S} == expected
    assert len(calls) == 10
    return calls


def check(code, verbose=False):
    ops = list(block(code,0x53f101a,0x53f13cb))
    orders = [p for p in product(range(4),repeat=4) if set(p)==set(range(max(p)+1))]
    assert len(orders) == 75
    for n in (8,9,31,32):
        h = n//2
        for p in orders:
            keys = list(p)+[99]*(h-4)+list(reversed(p))+[98]*(n-h-4)
            calls = network(ops,keys,h)
            if verbose and n == 8:
                print('order',*p,'pairs',*(f'{x}>{y}' for x,y in calls), flush=True)
        if verbose:
            print('length',n,'half',h,'orders per network',len(orders),'lanes per pair',40, flush=True)


if __name__ == '__main__':
    show(0x53f0fd0,0x53f13cd)
    check(ins,True)
    corrupt(check,0x53f10eb,'490f48c5','490f49c5')
    corrupt(check,0x53f10f7,'0f114340','0f114330')
    corrupt(check,0x53f121a,'ba14000000','ba15000000')
    corrupt(check,0x53f12ca,'4d0f48ec','4d0f49ec')
