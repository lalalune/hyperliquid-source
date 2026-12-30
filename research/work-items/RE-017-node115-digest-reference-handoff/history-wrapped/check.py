"""RE-009 static wrapped history drain. Run with assertions enabled."""
import inspect
import runpy
from pathlib import Path
from types import FunctionType

assert __debug__
here = Path(__file__).resolve().parent
old = runpy.run_path(str(here.parent/'history-drain-loop/check.py'))
body, machine, sha, decode, owners, A = (old[k] for k in 'body machine sha decode owners A'.split())
Q, N = 0x585c6e0, 0x57db080
mask = 2**64-1
rows = {}
for addr in (Q,N,A,*owners):
    rows.update(machine(addr,body(addr)))
seen = set()


def execute(start, ptr, mem, calls, visited):
    r = {None:0,'rdi':ptr,'rsp':0x80000}
    pc = start+(11 if start==Q else 9)
    z = cf = of = None

    def val(x):
        if isinstance(x,int):
            return x & mask
        if isinstance(x,str):
            return r[x]
        if x[0]=='got':
            assert x[1]==0x64df4a0
            return old['release']
        return mem[ea(x)]

    def ea(t):
        b,i,s,k = t
        return r[b]+r[i]*s+k

    for _ in range(300):
        seen.add(pc)
        op,args,end = rows[pc]
        x,y = (args+[None,None])[:2]
        if op=='ret':
            return
        if op in ('mov','movabs','lea'):
            r[x] = ea(y) if op=='lea' else val(y)
        elif op=='cmovae':
            assert cf is not None
            if not cf:
                r[x] = val(y)
        elif op in ('cmp','sub','neg','add','inc','dec','shl','imul','xor','test'):
            if op=='imul' or (op=='xor' and x==y):
                r[x] = 0
            u,v = val(x),1 if y is None else val(y)
            cf = of = None
            if op in ('cmp','sub','neg'):
                if op=='neg':
                    u,v = 0,u
                t = (u-v)&mask
                cf,of = u<v,bool((u^v)&(u^t)&(1<<63))
            elif op=='shl':
                t = u<<v
            elif op=='imul':
                t = v*args[2]
            else:
                t = {'add':u+v,'inc':u+1,'dec':u-1,'test':u&v,'xor':u^v}[op]
            z = t&mask==0
            if op not in ('cmp','test'):
                r[x] = t&mask
        elif op=='call' or (op=='jmp' and not isinstance(x,int)):
            dest = val(x)
            if dest==N:
                assert start==Q and op=='call'
                visited.append(r['rdi'])
                execute(N,r['rdi'],mem,calls,visited)
            else:
                assert start==N and dest==old['release']
                calls.append((r['rdi'],r['rsi'],r['rdx']))
                if op=='jmp':
                    return
            for key in 'rax rcx rdi rsi rdx r8 r9 r10 r11'.split():
                r.pop(key,None)
            z = cf = of = None
        elif op.startswith('j'):
            if op=='ja':
                assert cf is not None and z is not None
            flag = {'je':z,'jne':z,'jae':cf,'jno':of,'ja':cf or z,'jmp':True}[op]
            assert flag is not None
            if flag==(op in ('je','jmp')):
                end = x
        elif op=='pop':
            r.pop(x,None)
        else:
            assert op=='nop',(hex(pc),op)
        pc = end
    raise AssertionError('loop bound')


def fixture(n):
    mem,order,nodes = old['fixture'](n)
    for i,(p,_,j) in enumerate(order):
        if i%5<2:
            slot = p+96+72*j
            mem.setdefault(slot+8,8)
            mem[slot+16] = i//5%3 if i%5 else 0
            mem[slot+24] = i//15%4 if i%5 else 0
    return mem,order,nodes


def drain(mem,slot,i):
    cap,base,head,count = [mem[slot+k] for k in (0,8,16,24)]
    slots,expected,calls,visited = [],[],[],[]
    for j in range(count):
        p = base+96*((head+j)%cap)+32
        slots.append(p)
        for off,c,stride in ((0,i+j+1,104),(32,(i+j+4)%5,96)):
            buf = 0x80000000+i*0x100000+j*0x20000+off*2048
            mem[p+off] = c
            if c:
                mem[p+off+8] = buf
                expected.append((buf,c*stride,0))
    execute(Q,slot,mem,calls,visited)
    assert (visited,calls)==(slots,expected)
    return [s for _,s,_ in calls]


# Insert a single call at the previous argument-only boundary in memory.
def bind(handler):
    text = inspect.getsource(old['trace'])
    point = 'assert i%5<2 and r[\'rdi\']==p+96+72*j'
    assert text.count(point)==1
    scope = dict(old,fixture=fixture,handler=handler)
    exec(text.replace(point,point+'\n                        sizes.extend(handler(mem,r["rdi"],i))'),scope)
    return scope['trace']


def rust(extra):
    source = old['source'].replace(', 630]',']').replace(
        'VecDeque::with_capacity(i % 5 * 3)','if i%5==0 { VecDeque::new() } else { ring(i) }')+extra
    f = old['probe']
    probe = FunctionType(f.__code__,dict(f.__globals__,source=source))
    out = probe()
    assert out==probe()
    print('rustc --edition=2021 -O loop.rs',sha(source.encode()),sha(out.encode()))
    return out


def compare(handler,out):
    trace = bind(handler)
    total = 0
    for line in out.splitlines():
        n,cut,*sizes = map(int,line.split())
        for o in owners:
            actual,_ = trace(o,rows,n,cut,set())
            assert actual==sizes,(hex(o),n,cut,actual[:20],sizes[:20])
        print(n,cut,len(sizes),sha(repr(sizes).encode()))
        if n==89 and cut==44:
            print(sizes)
        total += len(sizes)
    print('per caller',len(out.splitlines()),total)


if __name__=='__main__':
    print('RE-009 #115',sha(old['seq']['d']['prior']['data']))
    compare(drain,rust((here/'ring.rs').read_text(encoding="utf-8")))
    for a in (Q,N):
        print('FDE',hex(a),len(body(a)),sha(body(a)))
        for off,ins in decode(a,body(a)).items():
            if a+off in seen:
                print(hex(a+off),ins.bytes.hex(),(ins.mnemonic+' '+ins.op_str).strip())
    for pc in (0x585c72e,0x585c739,0x585c756,0x585c75d,0x585c76a,0x585c786,
               0x585c78d,0x57db0db,0x57db0e1,0x57db17d,0x57db190):
        a = Q if pc>=Q else N
        k = rows[pc][2]-1
        bad = bytearray(body(a))
        bad[k-a] ^= 1
        rows[pc] = machine(a,bad)[pc]
        try:
            mem,order,_ = fixture(60)
            for i in (51,56):
                p,_,j = order[i]
                drain(mem,p+96+72*j,i)
        except (AssertionError,KeyError) as exc:
            print('rejected',hex(k),type(exc).__name__)
        else:
            raise AssertionError(hex(k))
        finally:
            rows[pc] = machine(a,body(a))[pc]
