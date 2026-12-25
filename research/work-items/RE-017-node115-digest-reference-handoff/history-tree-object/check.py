"""Static #115 Nested -> IntoIter drop comparison. Never run either image."""
from pathlib import Path
import runpy
import subprocess
import tempfile
from itertools import product

assert __debug__
root = Path(__file__).resolve().parent.parent
base = runpy.run_path(str(root/'demotion-drain/check.py'))
sha, body, decode = (base[k] for k in ('sha','body','decode'))
N,L,S = 0x57db080,0x51dfbc0,0x51dda90
GOT = 0x64df4a0
row,stack = 0x100000,0x200000
mask = (1<<64)-1
flags = 'rustc --crate-type=lib --emit=obj -Copt-level=3 -Clink-dead-code layout.rs'
run = lambda *cmd: subprocess.check_output(cmd,text=True)


def build(populated=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        p = Path(tmp)
        src = (root/'history-iterators/layout.rs').read_bytes()
        (p/'layout.rs').write_bytes(src)
        subprocess.run(flags.split(),cwd=p,check=True)
        obj = p/'layout.o'
        names = run('nm',obj).splitlines()
        rel = run('readelf','-Wr',obj)
        def extract(name):
            section = '.text.'+name
            out = p/'raw'
            run('objcopy','--dump-section',section+'='+str(out),obj)
            block = rel.split("Relocation section '.rela"+section+"'")[1].split('\n\n')[0]
            records = [line.split() for line in block.splitlines()[2:]]
            return name,out.read_bytes(),records
        name, = [line.split()[-1] for line in names if 'layout..Nested' in line]
        built = {N:extract(name)}
        for a,off in [(L,0x91),(S,0x157)]:
            sym, = [r[4] for r in built[N][2] if int(r[0],16)==off]
            assert 'IntoIter' in sym and '4drop' in sym
            built[a] = extract(sym)
            if populated:
                child, = [r[4] for r in built[a][2] if int(r[0],16)==0x2e]
                assert 'deallocating_next_unchecked' in child
                built[a+0x10000000] = extract(child)
        return built,sha(src)


def program(built=None):
    # Section-local PCs. Object call edges are resolved from RELA only.
    result = {}
    for a in (built or (N,L,S)):
        raw = body(a) if not built else built[a][1]
        rels = {} if not built else {int(r[0],16):r for r in built[a][2]}
        rows = {}
        for k,i in decode(a,raw).items():
            def operand(o):
                if o.type==2:
                    return o.imm
                if o.type==1:
                    reg = i.reg_name(o.reg)
                    if reg.startswith('e'):
                        return 'r'+reg[1:]
                    return reg.rstrip('dw')
                assert o.type==3
                m = o.mem
                if i.reg_name(m.base)=='rip':
                    return ('slot',i.address+i.size+m.disp)
                return (i.reg_name(m.base),i.reg_name(m.index),m.scale,m.disp)
            args = list(map(operand,i.operands))
            op = i.mnemonic
            if built and (i.disp_offset or i.imm_offset):
                pos = k+(i.disp_offset or i.imm_offset)
                if pos in rels:
                    _,_,kind,_,sym,sign,add = rels.pop(pos)
                    assert (sign,add)==('-','4') and raw[pos:pos+4]==bytes(4)
                    if kind=='R_X86_64_PLT32':
                        assert op=='call' and i.imm_size==4
                        args = [next((v for v,b in built.items() if b[0]==sym),sym)]
                    elif kind=='R_X86_64_PC32':
                        assert op=='lea' and args[-1][0]=='slot'
                        args[-1] = ('unresolved',sym)
                    else:
                        assert kind=='R_X86_64_GOTPCREL' and args[-1][0]=='slot'
                        args[-1] = ('slot',GOT if sym=='release' else sym)
            rows[k] = op,args,k+i.size
        assert not rels
        result[a] = rows
    return result


def trace(code,source,m,steps=None,expected=None):
    reads,calls,cursors,seen = [],[],[],set()
    def enter(a,arg,out,sp):
        r = {None:0,'rsp':sp,'rdi':arg,'rsi':out}
        def ea(x):
            b,j,s,d = x
            return r[b]+r[j]*s+d
        def val(x):
            if isinstance(x,int):
                return x&mask
            if isinstance(x,str):
                return r[x]
            if x[0]=='slot':
                assert x[1]==GOT
                return GOT
            ptr = ea(x)
            if not stack-4096<=ptr<=stack:
                reads.append(ptr)
            return m[ptr]
        def put(x,v):
            if isinstance(x,str):
                r[x] = v&mask
            else:
                ptr = ea(x)
                assert stack-4096<=ptr<=stack
                m[ptr] = v&mask
        pc = 0
        z=c=ov=None
        for _ in range(50000):
            seen.add((a,pc))
            op,args,nxt = code[a][pc]
            x,y = (args+[None,None])[:2]
            if op=='push':
                r['rsp'] -= 8
            elif op=='pop':
                r['rsp'] += 8
            elif op=='ret':
                assert r['rsp']==sp
                return
            elif op=='xorps':
                assert x==y=='xmm0'
                r[x] = 0
            elif op=='movups':
                assert y=='xmm0' and val(y)==0
                put(x,0)
                put((*x[:3],x[3]+8),0)
            elif op in ('mov','movabs','movzx'):
                put(x,val(y))
            elif op=='lea':
                put(x,ea(y))
            elif op=='xor':
                assert x==y
                put(x,0)
                z,c=True,False
            elif op=='neg':
                ov = val(x)==1<<63
                c = val(x)!=0
                put(x,-val(x))
            elif op in ('add','sub','and','inc','dec'):
                v = val(x)
                w = 1 if op in ('inc','dec') else val(y)
                t = v+w if op in ('inc','add') else v-w if op in ('sub','dec') else v&w
                put(x,t)
                z = (t&mask)==0
                if op not in ('inc','dec'):
                    c = t<0 or t>mask
            elif op in ('cmp','test'):
                u,v = val(x),val(y)
                z,c = (u==v,u<v) if op=='cmp' else ((u&v)==0,False)
            elif op=='cmove':
                if z:
                    put(x,val(y))
            elif op=='call' or (op=='jmp' and not isinstance(x,int)):
                dest = val(x)
                if dest==GOT:
                    calls.append((r['rdi'],r['rsi'],r['rdx']))
                elif a in (L,S):
                    assert source and dest==a+0x10000000
                    buf,ptr = r['rdi'],r['rsi']
                    enter(dest,buf,ptr,r['rsp']-8)
                    record(a,buf,ptr)
                else:
                    assert a==N and dest in (L,S)
                    ptr = r['rdi' if source else 'rsi']
                    offsets = range(0,72,8) if m[ptr] else (0,32,64)
                    if not m[ptr]:
                        for off in (8,16,24,40,48,56):
                            m.setdefault(ptr+off,0xbadc0de)
                    cursors.append((dest,tuple(m[ptr+j] for j in offsets)))
                    enter(dest,r['rdi'],r.get('rsi'),r['rsp']-8)
                    if not source and steps is not None and m[r['rdi']]:
                        record(dest,r['rdi'],ptr)
                for reg in 'rax rcx rdx rdi rsi r8 r9 r10 r11'.split():
                    r.pop(reg,None)
                z=c=ov=None
                if op=='jmp':
                    assert r['rsp']==sp
                    return
            elif op.startswith('j'):
                if {'jmp':True,'je':z,'jne':not z,'jno':not ov,'jb':c,'jae':not c}[op]:
                    nxt = x-a
            else:
                assert op=='nop',(hex(a),hex(pc),op)
            pc = nxt
        raise AssertionError('loop bound')
    def record(owner,buf,ptr):
        steps.append((owner,*(m[buf+i] for i in (0,8,16)),
                      *(m[ptr+i] for i in (8,16,24,64)),len(calls)))
        if expected is not None:
            assert len(steps)<=len(expected) and steps[-1]==expected[len(steps)-1]
    enter(N,row,None,stack)
    return (reads,calls,cursors),seen


def fixture(pair):
    m,calls,cursors = {},[],[]
    for j,h in enumerate(pair):
        p = 0x300000+j*0x100000
        a,size,parent = [(L,1160,352),(S,1024,0)][j]
        slot = row+32*j
        m[slot] = 1<<63
        m[slot+8] = p if h is not None else 0
        if h is None:
            cursors.append((a,(0,0,0)))
            continue
        cursors.append((a,(1,0,p,h)*2+(0,)))
        m[slot+16],m[slot+24] = h,0
        for k in range(h,-1,-1):
            node = p+4096*k
            m[node+parent] = node-4096 if k else 0
            if k<h:
                m[node+size] = node+4096
            calls.append((node,size+96*(k<h),0))
    return m,calls,cursors


if __name__=='__main__':
    built,digest = build()
    assert (built,digest)==build()
    print('RE-009 #115',sha(base['data']),base['rels'])
    print(run('rustc','-Vv').strip(),flags,digest,sep='\n')
    for a,(name,raw,rels) in built.items():
        print(hex(a),hex(base['frames'][a]),name)
        for b in body(a),raw:
            print(len(b),sha(b),b.hex())
        for r in rels:
            print(' '.join(r))
    sides = program(),program(built)
    visits = set(),set()
    results = []
    def check(pair):
        m,calls,cursors = fixture(pair)
        events = []
        for j,code in enumerate(sides):
            event,seen = trace(code,j,m.copy())
            assert event[1:]==(calls,cursors),(pair,j,event,calls,cursors)
            visits[j].update(seen)
            events.append(event)
        assert events[0]==events[1]
        return events[0]
    for pair in product([None,*range(18)],repeat=2):
        results.append(check(pair))
    print('pairs reads releases hash',len(results),sum(len(t[0]) for t in results),
          sum(len(t[1]) for t in results),sha(repr(results).encode()))
    print('example',check((2,1)))
    for j,side in enumerate(sides):
        for a in side:
            print(j,hex(a),sorted(k for v,k in visits[j] if v==a))
            # Alter the cursor tag or terminal node size in the decoded stream.
            key = 1 if a==N else 1160 if a==L else 1024
            sites = [k for k,(op,args,_) in side[a].items()
                     if op=='mov' and args[-1]==key and (a,k) in visits[j]]
            assert len(sites)==2
            for k in sites:
                args = side[a][k][1]
                args[-1] += 1
                try:
                    check((2,2))
                    check((0,0))
                except (AssertionError,KeyError):
                    print('rejected',j,hex(a),hex(k))
                else:
                    raise AssertionError(k)
                finally:
                    args[-1] -= 1
