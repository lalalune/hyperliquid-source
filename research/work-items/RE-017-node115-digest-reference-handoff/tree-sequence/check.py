"""RE-009 static outer iterator through paired flat releases."""
import contextlib
import io
import runpy
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

assert __debug__
here = Path(__file__).resolve().parent
prev = here.parent/'tree-exhaustion'
with contextlib.redirect_stdout(io.StringIO()) as log:
    d = runpy.run_path(str(prev/'check.py'))
assert log.getvalue() == (prev/'results.log').read_text(encoding="utf-8")
body, sha, decode, prepare = d['prior']['body'], d['sha'], d['decode'], d['prepare']
A, O = 0x51dbd10, 0x52505f0
I, SP = 0x10000, 0x20000
MASK = 2**64-1
assert len(body(A)) == 938 and len(body(O)) == 1920

def machine(a, b):
    ops = decode(a,b)
    rows = prepare(a,b)
    for k,(op,args,end) in rows.items():
        if op == 'movzx':
            assert ops[k].operands[1].size == 2
        if op == 'cmp' and args[0] == 'r14w':
            assert ops[k].operands[1].size == 2
            args[0] = 'r14'
    return {a+k:(op,args,a+end) for k,(op,args,end) in rows.items()}

def fixture(n):
    # Ascending insertion. Split a full right spine before appending.
    root = [[],[]]
    for i in range(n):
        path = [root]
        while path[-1][1]:
            path.append(path[-1][1][-1])
        carry, child = i, None
        for keys,children in reversed(path):
            keys.append(carry)
            if child:
                children.append(child)
            if len(keys)<=11:
                break
            carry,child = keys[6],[keys[7:],children[7:]]
            del keys[6:],children[7:]
        else:
            root = [[carry],[root,child]]
    mem,order,events = {},[],[]
    def visit(tree,parent,index,pool):
        keys,kids = tree
        p = next(pool)
        mem[p+0x420],mem[p+0x428],mem[p+0x42a] = parent,index,len(keys)
        h = 0
        for j in range(len(keys)+1):
            if kids:
                q,h0 = visit(kids[j],p,j,pool)
                mem[p+0x430+j*8] = q
                h = h0+1
            if j<len(keys):
                i = keys[j]
                assert i == len(order)
                order.append((p,h,j))
                for off,cap,stride in [(0,i+1,104),(32,n-i,96)]:
                    ptr = 0x10000000+i*0x40000+off*4096
                    s = p+j*64+off
                    mem[s],mem[s+8] = cap,ptr
                    events.append((ptr,cap*stride,0))
        events.append((p,0x490 if kids else 0x430,0))
        return p,h
    p,h = visit(root,0,0,iter(range(0x100000,0x1000000,4096)))
    mem[I],mem[I+8],mem[I+16],mem[I+24],mem[I+64] = 1,0,p,h,n
    return mem,order,events

def trace(rows,n,seen):
    m,order,expected = fixture(n)
    r = {None:0,'rsp':SP,'rdi':I}
    pc = O+14  # after stack adjustment
    calls, values = [],[]
    def ea(t):
        b,i,s,k = t
        return r[b]+r[i]*s+k
    def get(v):
        if isinstance(v,int):
            return v&MASK
        if isinstance(v,str):
            return r[v]
        if v[0]=='got':
            assert v[1]==d['GOT']
            return d['RELEASE']
        return m[ea(v)]
    def put(x,v):
        if isinstance(x,str):
            r[x] = v&MASK
        else:
            assert ea(x) in (I,I+8,I+16,I+24,I+64,SP-64,SP+8,SP+16,SP+24,SP+32)
            m[ea(x)] = v
    def clobber():
        for k in 'rax rcx rdx rdi rsi r8 r9 r10 r11 xmm0'.split():
            r.pop(k,None)
    for _ in range(300*n+500):
        if pc==O+0x71d:
            assert m[I]==m[I+64]==0 and m[SP+16]==0
            assert calls==expected and values==order
            return calls,values
        if pc==O+0x88:
            assert r['rbx']==order[len(values)-1][0]+64*order[len(values)-1][2]
        seen.add(pc)
        op,args,nxt = rows[pc]
        x,y = (args+[None,None])[:2]
        if op in ('mov','movabs','movzx'):
            put(x,get(y))
        elif op=='lea':
            put(x,ea(y))
        elif op in ('xor','xorps'):
            assert x==y
            put(x,0)
            if op=='xor':
                z,c = True,False
        elif op=='movups':
            assert ea(x)==I+16 and get(y)==0
            m[I+16]=m[I+24]=0
        elif op in ('test','cmp'):
            u,v = get(x),get(y)
            z,c = (u==v,u<v) if op=='cmp' else (u&v==0,False)
        elif op in ('add','dec','inc','sub','and','shl','imul'):
            u = get(y) if op=='imul' else get(x)
            v = get(args[2]) if op=='imul' else 1 if y is None else get(y)
            val = {'add':lambda:u+v,'inc':lambda:u+1,'sub':lambda:u-v,
                   'dec':lambda:u-1,'and':lambda:u&v,'shl':lambda:u<<v,
                   'imul':lambda:u*v}[op]()
            put(x,val)
            z,c = val&MASK==0,None
        elif op=='cmove':
            assert z is not None
            if z:
                put(x,get(y))
        elif op.startswith('j'):
            take = {'je':z,'jne':not z,'jb':c,'jae':not c,'jmp':True}[op]
            assert op=='jmp' or (z if op in ('je','jne') else c) is not None
            if take:
                nxt = x
        elif op=='call':
            if get(x)==A:
                assert (r['rdi'],r['rsi'])==(SP+16,I)
                saved = r.copy(),nxt
                r['rsp'] = SP-64
                nxt = A+11  # seven pushes plus return address
            else:
                assert get(x)==d['RELEASE']
                calls.append(tuple(r[k] for k in ('rdi','rsi','rdx')))
                clobber()
            z=c=None
        elif op=='pop':
            r.pop(x,None)
        elif op=='ret':
            r,nxt = saved
            clobber()
            if m[SP+16]:
                values.append(tuple(m[SP+k] for k in (16,24,32)))
            assert m[I+64]==n-len(values)
            z=c=None
        else:
            assert op=='nop',(hex(pc),op)
        pc = nxt
    raise AssertionError('trace bound')

def local():
    with TemporaryDirectory(dir='work') as tmp:
        exe = Path(tmp)/'outer'
        subprocess.run(['rustc','-O',here/'outer.rs','-o',exe],check=True)
        return subprocess.check_output([exe],text=True)

if __name__=='__main__':
    print('RE-009 #115',sha(d['prior']['data']),sha(log.getvalue().encode()))
    print('rustc -O outer.rs',sha((here/'outer.rs').read_bytes()))
    out = local()
    assert out==local()
    rows = machine(A,body(A)) | machine(O,body(O))
    seen = set()
    total = pairs = 0
    for line in out.splitlines():
        n,*sizes = map(int,line.split())
        calls,values = trace(rows,n,seen)
        assert sizes==[s for _,s,_ in calls],n
        total += len(calls)
        pairs += len(values)
        print(n,len(calls),max(h for _,h,_ in values),sha(repr((calls,values)).encode()))
        if n==12:
            print(values,calls)
    print(len(out.splitlines()),pairs,total,sha(out.encode()))
    for a in (A,O):
        print(hex(a),sha(body(a)))
        for k,i in decode(a,body(a)).items():
            if a+k in seen:
                print(hex(a+k),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    for a,k in [(A,0x20),(A,0x66),(A,0x21a),(A,0x2ac),(A,0x2bc),(O,0x7f),(O,0x83),(O,0x2d5)]:
        b = bytearray(body(a))
        b[k] ^= 1
        bad = machine(a,b)
        try:
            trace(rows|bad,89,set())
        except (AssertionError,KeyError) as e:
            print('rejected',hex(a+k),type(e).__name__)
        else:
            raise AssertionError(hex(a+k))
