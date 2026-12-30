"""RE-009 offline instruction comparison for nested history exhaustion."""
from pathlib import Path
from tempfile import TemporaryDirectory
from itertools import product
import runpy
import subprocess
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

assert __debug__
root = Path(__file__).resolve().parent.parent
prior = runpy.run_path(str(root/'tree-release/check.py'))
a, code, raw, decode, cmd, run, sha = (prior[k] for k in 'a code raw decode cmd run sha'.split())
# Rebuild to inspect earlier GOT references omitted from the exceptional tail.
with TemporaryDirectory(dir='work') as tmp:
    d = Path(tmp)
    s = (root/'history-iterators/layout.rs').read_text(encoding="utf-8")
    s = s.split('#[no_mangle]')[0]+s[s.index('struct SizedRelease;'):].split('#[no_mangle]')[0]
    s += (root/'tree-advance/layout.rs').read_text(encoding="utf-8")
    assert sha(s.encode()) == prior['digest']
    (d/'tree.rs').write_text(s, encoding="utf-8")
    subprocess.run(cmd, cwd=d, check=True)
    obj, = d.glob('*tree*-cgu.*.rcgu.o')
    name = prior['key'][4]
    run('objcopy','--dump-section',name+'='+str(d/'helper'),obj)
    assert (d/'helper').read_bytes()==raw
    rel = run('readelf','-Wr',obj).split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
    fields = {int(l.split()[0],16) for l in rel.splitlines()[2:]
              if l.split()[2:] == ['R_X86_64_GOTPCREL','0000000000000000','release','-','4']}
    assert fields == {0x31,0x67,0x2d6,0x323,0x377,0x5f2,0x64d,0x68a,0x6b2}
    print('release fields',sorted(map(hex,fields)))

MASK = (1<<64)-1
TAG = 1<<63
GOT = 0x64df4a0
RELEASE = 0x635de30
ROW = 0x100000
STACK = 0x200000
# Negative denotes a flat capacity (-1..-3), None denotes a null tree.
def fixture(index, pair):
    m, expected = {}, []
    for j,h in enumerate(pair):
        leaf, parent, stride = [(0x488,0x160,104),(0x400,0,96)][j]
        slot = ROW+index*64+j*32
        p = 0x300000+j*0x100000
        if h is None:
            m[slot],m[slot+8] = TAG,0
        elif h<0:
            cap = (0,1,11)[-h-1]
            m[slot] = cap
            if cap:
                m[slot+8] = p
                expected.append((p,cap*stride,0))
        else:
            m[slot],m[slot+8],m[slot+16],m[slot+24] = TAG,p,h,0
            for depth in range(h+1):
                node = p+4096*depth
                m[node+parent] = node-4096 if depth else 0
                if depth<h:
                    m[node+leaf] = node+4096
                expected.insert(len(expected)-depth,(node,leaf+96*(depth<h),0))
    return m,expected

def prepare(addr,b):
    rows = {}
    for k,i in decode(addr,b).items():
        def operand(o):
            if o.type==X86_OP_IMM:
                return o.imm
            if o.type==X86_OP_REG:
                v = i.reg_name(o.reg)
                return 'r'+v[1:] if v.startswith('e') else v.removesuffix('d')
            assert o.type==X86_OP_MEM
            t = o.mem
            if i.reg_name(t.base)=='rip':
                return ('got', i.address+i.size+t.disp if addr else k+i.disp_offset)
            return (i.reg_name(t.base),i.reg_name(t.index),t.scale,t.disp)
        rows[k] = i.mnemonic,[operand(o) for o in i.operands],k+i.size
    return rows

def trace(addr,rows,index,m,seen):
    r = {None:0,'rsp':STACK}
    if addr:
        r.update(rax=ROW)
        m[STACK+32] = index
        pc = 0x2e
    else:
        r.update(rdi=ROW,rsi=index)
        pc = 0xb
    calls,reads = [],[]
    z=c=overflow=None
    def effective(x):
        base,idx,scale,disp = x
        return r[base]+r[idx]*scale+disp
    def get(x):
        if isinstance(x,int):
            return x & MASK
        if isinstance(x,str):
            return r[x]
        if x[0]=='got':
            assert x[1]==GOT if addr else x[1] in fields
            return RELEASE
        p = effective(x)
        if p!=STACK and p!=STACK+32:
            reads.append(p)
        return m[p]
    for _ in range(5000):
        if addr and pc==0x5e:
            break
        seen.add(pc)
        op,args,nxt = rows[pc]
        x,y = (args+[None,None])[:2]
        if op in ('mov','movabs'):
            if isinstance(x,tuple):
                assert effective(x)==STACK
                m[STACK] = get(y)
            else:
                r[x] = get(y)
        elif op=='lea':
            r[x] = effective(y)
        elif op=='xor':
            assert x==y
            r[x],z,c = 0,True,False
        elif op in ('test','cmp','sub','neg'):
            u,v = (0,get(x)) if op=='neg' else (get(x),get(y))
            z,c = u==v,u<v
            if op=='test':
                z,c = (u&v)==0,False
            if op in ('sub','neg'):
                r[x] = (u-v)&MASK
                overflow = v==TAG if op=='neg' else None
        elif op in ('and','inc','add','imul','shl'):
            if op=='inc':
                result = get(x)+1
            elif op=='imul':
                result = get(y)*get(args[2])
            elif op=='shl':
                result = get(x)<<get(y)
            elif op=='and':
                result = get(x)&get(y)
            else:
                result = get(x)+get(y)
            r[x] = result&MASK
            z = r[x]==0
        elif op in ('cmovb','cmove'):
            if c if op=='cmovb' else z:
                r[x] = get(y)
        elif op=='call' or (op=='jmp' and isinstance(x,tuple)):
            assert get(x)==RELEASE
            calls.append((r['rdi'],r['rsi'],r['rdx']))
            for reg in ('rax','rcx','rdx','rdi','rsi'):
                r.pop(reg,None)
            z=c=overflow=None
            if op=='jmp':
                break
        elif op.startswith('j'):
            take = {'je':z,'jne':not z,'jb':c,'jae':not c,'jo':overflow,'jmp':True}[op]
            if take:
                nxt = x-addr
        elif op=='ret':
            break
        elif op=='pop':
            r.pop(x,None)
        elif op=='xchg':
            assert x==y
        else:
            assert op=='nop', (pc,op)
        pc = nxt
    else:
        raise AssertionError('trace limit')
    return reads,calls

target,source = prepare(a,code),prepare(0,raw)
def check(index,pair,t=target):
    m,expected = fixture(index,pair)
    left = trace(a,t,index,m.copy(),visited[0])
    right = trace(0,source,index,m.copy(),visited[1])
    assert left==right and left[1]==expected
    return len(expected)

visited = set(),set()
cases = [None,-1,-2,-3,0,1,2,7,8,9,15,16,17,33]
counts = [check(i,p) for i in range(11) for p in product(cases,repeat=2)]
print('paired cases',len(counts),'release triples',sum(counts))
for addr,b,rows,seen in ((a,code,target,visited[0]),(0,raw,source,visited[1])):
    print(hex(addr),'visited instructions',len(seen))
    for pc in sorted(seen):
        print(hex(addr+pc),b[pc:rows[pc][2]].hex(),rows[pc][:2])

for va in (0x525062b,0x5250673,0x5250b13,0x5250b73,0x5250bb1,0x5250bc8,
           0x5250c81,0x5250c94,0x5250cca,0x52508bc,0x5250cdf):
    mutated = bytearray(code)
    mutated[va-a] ^= 1
    pair = (-3,-3) if va in (0x52508bc,0x5250cdf) else (9,9)
    changed = prepare(a,mutated)
    try:
        check(10,pair,changed)
    except (AssertionError,KeyError) as error:
        print('rejected',hex(va),pair,type(error).__name__)
    else:
        raise AssertionError(hex(va))
