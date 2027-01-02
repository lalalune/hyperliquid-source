"""Static #115 bulk intake. Only the small fields and opcodes exercised here."""
from pathlib import Path
from runpy import run_path

here = Path(__file__).resolve().parent
g = run_path(str(here.parent/'i11358-referrer-tree-growth/replay.py'))
ins, decode, show, base = (g[k] for k in ('ins','decode','show','BASE'))
sp = base + g['SP']
caller = sp + 0x1c0
data = base + 9216
high = 1 << 63
end, empty = high+2, high+3
code = {a:decode(i) for a,i in ins.items() if 0x1cdea01 <= a < 0x1cdf1c7
        or 0x23b5a9c <= a <= 0x23b5ae5}


def signed(x):
    return (x ^ high)-high


def transfer(t, pc, r, program, stop):
    # ABI stack offsets after the respective prologues.
    r[None] = 0

    def address(v):
        b,j,s,d = v
        return r[b]+r[j]*s+d

    def read(v):
        if isinstance(v, str):
            return r[v]
        if isinstance(v, int):
            return v
        return t.get(address(v), 4 if op == 'movd' else width)

    for _ in range(20000):
        if pc in stop:
            return pc
        op,args,width,pc = program[pc]
        if op == 'nop':
            continue
        a = args[0]
        if op.startswith('j'):
            if op == 'jmp' or {'jne':x!=y,'je':x==y,'jl':signed(x)<signed(y),
                               'jge':signed(x)>=signed(y)}[op]:
                pc = a
            continue
        b = args[1]
        if op in ('cmp','test'):
            x,y = (read(a),read(b)) if op == 'cmp' else (read(a)&read(b),0)
            continue
        if op.startswith('mov'):
            v = read(b)
        elif op == 'lea':
            v = address(b)
        elif op == 'pcmpeqb':
            diff = read(a)^read(b)
            v = sum(255<<i for i in range(0,128,8) if not (diff>>i)&255)
        elif op == 'pmovmskb':
            v = sum(((read(b)>>(8*i+7))&1)<<i for i in range(16))
        elif op == 'pand':
            v = read(a)&read(b)
        elif op == 'add':
            v = read(a)+read(b)
        elif op == 'shl':
            v = read(a)<<read(b)
        else:
            raise AssertionError(op)
        v %= 1<<(8*width)
        if isinstance(a,str):
            r[a] = v
        else:
            t.put(address(a),v,width)
    raise AssertionError('loop')


def intake(rows, capacity, program=code):
    if not (len(rows) <= capacity <= 200):
        raise AssertionError()
    t = g['Tree']()
    if not (base+len(t.mem) == data):
        raise AssertionError()
    t.mem.extend(bytes(capacity*80))
    for i,row in enumerate(rows):
        if not (len(row) == 80):
            raise AssertionError()
        t.put(data+80*i,int.from_bytes(row,'little'),80)
    r = dict(rsp=caller,r12=len(rows),r14=capacity,r15=data)
    transfer(t,0x23b5a9c,r,program,{0x23b5ae5})
    if not ((r['rdi'],r['rsi'],r['rdx']) == (caller+40,caller+56,caller+32)):
        raise AssertionError()
    t.put(r['rdi'],t.cursor)
    r['rsp'] = sp
    pc = 0x1cdea01
    out = []
    for _ in range(len(rows)+1):
        pc = transfer(t,pc,r,program,{0x1cdee2d,0x1cdf1c2})
        if pc == 0x1cdf1c2:
            if not (r['rdi'] == sp+320 and t.get(sp+264) == empty):
                raise AssertionError()
            if not (t.get(caller+32) == len(out)):
                raise AssertionError()
            stored = []

            def visit(node, height):
                length = t.get(node+846,2)
                if not (length <= 11):
                    raise AssertionError()
                for j in range(length+1):
                    if height:
                        visit(t.get(node+848+8*j),height-1)
                    if j < length:
                        stored.append(t.get(node+624+20*j,20).to_bytes(20,'little')+
                                      t.get(node+8+56*j,56).to_bytes(56,'little'))

            visit(t.get(caller+40),t.get(caller+48))
            if not (stored == out):
                raise AssertionError()
            return out,tuple(t.get(r['rdi']+i) for i in range(0,32,8))
        out.append(t.get(sp+352,20).to_bytes(20,'little')+
                   r['rsi'].to_bytes(8,'little')+t.get(sp+192,48).to_bytes(48,'little'))
        r = t.flow(pc,0x1cdeb58,r,g['code'])
        pc = 0x1cdeb58
    raise AssertionError('missing exit')


def row(k, n, tag=high):
    return (k.to_bytes(20,'little')+n.to_bytes(4,'little')+tag.to_bytes(8,'little')+
            bytes((n*13+i)%256 for i in range(48)))


def check(program, verbose=False):
    cases = [([],[]),([row(1,1)],[0]),([row(1,1),row(1,2,high+1)],[1]),
             ([row(1,1),row(2,2),row(1,3)],[0,1,2]),
             ([row(i//3,i,high+i%2) for i in range(48)],list(range(2,48,3)))]
    cases += [([row(0,0),row(1<<(8*i),1)],[0,1]) for i in range(20)]
    for n in (65,143,144,145):
        cases.append(([row(i,i,0) for i in range(n)],list(range(n))))
    for j,(rows,keep) in enumerate(cases):
        out,it = intake(rows,200,program)
        if not (out == [rows[i][:20]+rows[i][24:] for i in keep]):
            raise AssertionError()
        if not (it == (data,data+80*len(rows),200,data+80*len(rows))):
            raise AssertionError()
        if verbose:
            print(j,len(rows),keep,it[1]-data)
    for i in range(6):
        rows = [row(n,n,end if i == n else high) for n in range(6)]
        out,it = intake(rows,8,program)
        if not (out == [x[:20]+x[24:] for x in rows[:i]]):
            raise AssertionError()
        if not (it == (data,data+80*(i+1),8,data+480)):
            raise AssertionError()
        if verbose:
            print('synthetic end',i,len(out),it[1]-data)


if __name__ == '__main__':
    if not (g['lib']['destination'](ins[0x1cdf1c2]) == 0x282b7e0):
        raise AssertionError()
    show(0x23b5a52,0x23b5aea)
    show(0x1cdea01,0x1cdea1b)
    show(0x1cdeadf,0x1cdee2d)
    show(0x1cdf1a0,0x1cdf1c7)
    check(code,True)
    for a,pos,d in [(0x23b5aa7,2,1),(0x1cdeadf,2,1),(0x1cdeb92,-1,8),
                    (0x1cdec49,-1,8),(0x1cdecaf,-1,4),(0x1cdec85,-1,8),
                    (0x1cdedc3,-4,8),(0x1cdece1,1,1)]:
        raw = bytearray(ins[a].bytes)
        raw[pos] ^= d
        i, = g['lib']['md'].disasm(raw,a)
        try:
            check(code | {a:decode(i)})
        except AssertionError as e:
            print('rejected',hex(a),raw.hex(),i.mnemonic,i.op_str,type(e).__name__)
        else:
            raise AssertionError(hex(a))
