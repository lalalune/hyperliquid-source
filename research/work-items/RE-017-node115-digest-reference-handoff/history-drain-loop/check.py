"""RE-009 trace history destruction after a consumed prefix."""
import runpy
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from types import FunctionType

assert __debug__
here = Path(__file__).resolve().parent
root = here.parent
seq = runpy.run_path(str(root/'tree-sequence/check.py'))
body, machine, sha, decode = (seq[k] for k in ('body','machine','sha','decode'))
layout = (root/'history-iterators/layout.rs').read_text(encoding="utf-8")
source = ((root/'tree-sequence/outer.rs').read_text(encoding="utf-8").split('fn main()')[0]
          .replace('2048','8192')
          + layout[layout.index('#[repr(C)]'):layout.index('#[no_mangle]')]
          + (root/'history-cursor/probe.rs').read_text(encoding="utf-8").split('#[no_mangle]')[0]
          + (here/'loop.rs').read_text(encoding="utf-8"))
assert 'SizedRelease' not in source
A = 0x51e32b0
I,SP = 0x10000,0x20000
TAG = 1<<63
owners = (0x5252bc0,0x52546f0,0x51c0b00,0x51c0e20)
release = seq['d']['RELEASE']


def probe():
    with TemporaryDirectory(dir='work') as tmp:
        src = Path(tmp)/'loop.rs'
        src.write_text(source, encoding="utf-8")
        exe = Path(tmp)/'loop'
        subprocess.run(['rustc','--edition=2021','-O',src,'-o',exe],check=True)
        return subprocess.check_output([exe],text=True)


def fixture(n):
    old,order,events = seq['fixture'](n)
    mem = {k:old[k] for k in (I,I+8,I+16,I+24,I+64)}
    nodes = []
    for p,size,_ in events:
        if p>=0x10000000:
            continue
        nodes.append((p,size-0xb0,0))
        for x,y in [(0x420,0),(0x428,0x378),(0x42a,0x37a)]:
            mem[p+y] = old[p+x]
        if size==0x490:
            for j in range(mem[p+0x37a]+1):
                mem[p+0x380+8*j] = old[p+0x430+8*j]
    for i,(p,h,j) in enumerate(order):
        slot = p+96+72*j
        t = i%5
        mem[slot] = 3*t if t<2 else TAG
        if t==1:
            mem[slot+8] = 0x40000000+4096*i
        if t>=2:
            mem[slot+8] = 0
            if t>2:
                inner,_,_ = seq['fixture'](1 if t==3 else 12)
                mem[slot+8] = inner[I+16]
                mem[slot+16] = inner[I+24]
                mem[slot+24] = inner[I+64]
    return mem,order,nodes


def nested(desc):
    if desc[0]==0:
        assert desc==(0,None,None,None)*2+(0,)
        m,order,events = {},[],[]
    else:
        m,order,events = seq['fixture'](desc[-1])
        assert desc==(1,0,m[I+16],m[I+24])*2+(desc[-1],)
    count = desc[-1]
    for i,v in enumerate(desc):
        m[I+8*i] = 0xdead0000+i if v is None else v
    trace = seq['trace']
    local = FunctionType(trace.__code__,dict(trace.__globals__,fixture=lambda n:(m,order,events)))
    calls,_ = local(inner_rows,count,inner_seen)
    return [size for _,size,_ in calls]


def trace(o,rows,n,cut,seen):
    mem,order,nodes = fixture(n)
    r = {None:0,'rdi':I,'rsp':SP}
    mask = (1<<64)-1
    returned = 0
    drops,freed,sizes = [],[],[]
    def ea(x):
        b,i,s,k = x
        return r[b]+r[i]*s+k
    def get(x):
        if isinstance(x,str):
            return r[x]
        if isinstance(x,int):
            return x&mask
        if x[0]=='got':
            assert x[1]==0x64df4a0
            return release
        return mem[ea(x)]
    def put(x,v):
        if isinstance(x,str):
            r[x] = v&mask
        else:
            k = ea(x)
            assert SP-64<=k<SP+104 or k in (I,I+8,I+16,I+24,I+64)
            mem[k] = v&mask
    def clobber():
        for reg in 'rax rcx rdx rdi rsi r8 r9 r10 r11 xmm0'.split():
            r.pop(reg,None)
    pc = o+14
    for _ in range(300*n+500):
        if pc==o+0x105:
            assert returned==n and mem[I]==mem[I+64]==mem[SP+8]==0
            assert freed==nodes and drops==list(range(cut,n))
            return sizes,freed
        seen.add(pc)
        op,args,nxt = rows[pc]
        x,y = (args+[None,None])[:2]
        if op in ('mov','movzx','movabs'):
            put(x,get(y))
        elif op=='lea':
            put(x,ea(y))
        elif op in ('xor','xorps'):
            assert x==y
            put(x,0)
            if op=='xor':
                z,c,of = True,False,False
        elif op=='movups':
            assert ea(x)==I+16 and get(y)==0
            mem[I+16]=mem[I+24]=0
        elif op in ('test','cmp'):
            u,v = get(x),get(y)
            z,c,of = (u==v,u<v,bool((u^v)&(u^(u-v))&TAG)) if op=='cmp' else (u&v==0,False,False)
        elif op in ('add','sub','inc','dec','and','shl'):
            u,v = get(x),1 if y is None else get(y)
            val = {'add':u+v,'sub':u-v,'inc':u+1,'dec':u-1,'and':u&v}.get(op)
            if op=='shl':
                val = u<<v
            put(x,val)
            z,c,of = val&mask==0,None,None
        elif op=='cmove':
            assert z is not None
            if z:
                put(x,get(y))
        elif op.startswith('j'):
            flag = {'je':z,'jne':z,'jb':c,'jae':c,'jo':of,'jmp':True}[op]
            assert flag is not None
            if flag!=(op in ('jne','jae')):
                nxt = x
        elif op=='call':
            dest = get(x)
            if dest==A:
                assert (r['rdi'],r['rsi'])==(SP+8,I)
                saved = r.copy(),nxt
                r['rsp'] = SP-64
                nxt = A+11
            else:
                i = returned-1
                if dest==release:
                    event = tuple(r[k] for k in ('rdi','rsi','rdx'))
                    if A<=pc<A+938:
                        freed.append(event)
                        for k in (0,0x378,0x37a):
                            del mem[event[0]+k]
                    else:
                        assert i%5==1 and event==(0x40000000+4096*i,288,0)
                    sizes.append(event[1])
                else:
                    drops.append(i)
                    if dest==0x585c6e0:
                        p,_,j = order[i]
                        assert i%5<2 and r['rdi']==p+96+72*j
                    else:
                        assert dest==0x52505f0 and i%5>=2 and r['rdi']==SP+32
                        desc = tuple(mem.pop(SP+k,None) for k in range(32,104,8))
                        assert desc[-1]==[0,0,0,1,12][i%5]
                        sizes.extend(nested(desc))
                clobber()
            z=c=of=None
        elif op=='pop':
            r.pop(x,None)
        elif op=='ret':
            r,nxt = saved
            clobber()
            if mem[SP+8]:
                assert tuple(mem[SP+k] for k in (8,16,24))==order[returned]
                returned += 1
                if returned<=cut:
                    sizes.clear()
                    r["rdi"] = I
                    nxt = o+0xe
            assert mem[I+64]==n-returned
            z=c=of=None
        else:
            assert op=='nop',(hex(pc),op)
        pc = nxt
    raise AssertionError('trace bound')


inner_seen = set()
inner_rows = machine(seq['A'],body(seq['A'])) | machine(seq['O'],body(seq['O']))
if __name__=='__main__':
    print('RE-009 #115',sha(seq['d']['prior']['data']))
    print('rustc --edition=2021 -O loop.rs',sha(source.encode()))
    out = probe()
    assert out==probe()
    print('probe',sha(out.encode()))
    seen = set()
    rows = machine(A,body(A))
    for o in owners:
        rows.update(machine(o,body(o)))
    returns = drops = releases = 0
    for line in out.splitlines():
        n,cut,*sizes = map(int,line.split())
        for o in owners:
            actual,freed = trace(o,rows,n,cut,seen)
            assert actual==sizes,(n,cut,actual[:20],sizes[:20])
        print(n,cut,len(sizes),sha(repr((sizes,freed)).encode()))
        if n==12 and cut==6:
            print(sizes,freed)
        returns += n
        drops += n-cut
        releases += len(sizes)
    print('per path',len(out.splitlines()),returns,drops,releases)
    for a in (A,*owners,seq['A'],seq['O']):
        print('FDE',hex(a),len(body(a)),sha(body(a)))
        for k,i in decode(a,body(a)).items():
            if a+k in seen or a+k in inner_seen:
                print(hex(a+k),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
    for a in (A,*owners):
        for k in ([0x20,0x43,0x66,0x215,0x2ac] if a==A else [0xb1,0xc3,0xcb,0x6c,0xf3]):
            bad = bytearray(body(a))
            bad[k] ^= 1
            try:
                actual,_ = trace(owners[0] if a==A else a,rows|machine(a,bad),89,6,set())
                assert actual==trace(owners[0],rows,89,6,set())[0]
            except (AssertionError,KeyError) as e:
                print('rejected',hex(a+k),type(e).__name__)
            else:
                raise AssertionError(hex(a+k))
