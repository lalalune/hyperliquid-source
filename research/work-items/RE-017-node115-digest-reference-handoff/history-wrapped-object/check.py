"""RE-009 compare the two linked drop paths in one unlinked Rust object."""
import inspect
from pathlib import Path
import runpy

assert __debug__
root = Path(__file__).resolve().parent.parent
w = runpy.run_path(str(root/'history-wrapped/check.py'))
obj = runpy.run_path(str(root/'demotion-deque/compare.py'))
sha,body,decode,Q,N = (w[k] for k in ('sha','body','decode','Q','N'))
src = (root/'history-iterators/layout.rs').read_text(encoding="utf-8")
built = obj['build'](src)
assert built==obj['build'](src)
print('RE-009 #115',sha(obj['base']['data']))
print(obj['run']('rustc','-Vv').strip())
print('rustc --crate-type=lib --emit=obj -Copt-level=3 -Clink-dead-code layout.rs',sha(src.encode()))
obj['compare'](Q,body(Q),built)
assert len(body(N))==362 and len(built[N][0])==428
source = {}
for a in (Q,N):
    raw,name,rels = built[a]
    print(hex(a),name)
    for b in (body(a),raw):
        print(len(b),sha(b),b.hex())
    if a==Q:
        print('raw equal',sum(x==y for x,y in zip(body(a),raw)),'normalized',len(raw))
    # Synthetic disjoint section bases for decoded branches. Only resolve
    # operands at actual relocation sites. Do not edit any object bytes.
    source.update(w['machine'](a,raw))
    sites = {}
    for k,ins in decode(a,raw).items():
        if ins.mnemonic=='call':
            sites[k+(ins.imm_offset or ins.disp_offset)] = a+k
    for line in rels:
        pos,_,kind,_,sym,sign,add = line
        print(' '.join(line))
        off = int(pos,16)
        pc = sites.pop(off)
        assert (sign,add)==('-','4') and raw[off:off+4]==bytes(4)
        op,args,end = source[pc]
        if sym==built[N][1]:
            assert a==Q and kind=='R_X86_64_PLT32' and args==[end]
            args[0] = N
        elif sym=='release':
            assert a==N and kind=='R_X86_64_GOTPCREL' and args==[('got',end)]
            args[0] = ('got',0x64df4a0)
        else:
            args[0] = ('unresolved',sym)
    assert not sites

# The object starts its nested body after two pushes and sub rsp,0x58.
# Extend the prior decoder's register-only mov to cover stack spills.
text = inspect.getsource(w['execute'])
assert text.count('else 9)')==1
text = text.replace('else 9)','else 7)')
# Unlike the target imul rsi,rax,104, the object reads and writes rax.
text = text.replace("if op=='imul' or", "if (op=='imul' and x!=y) or")
line = "r[x] = ea(y) if op=='lea' else val(y)"
assert text.count(line)==1
text = text.replace(line,"""if isinstance(x,str):
                r[x] = ea(y) if op=='lea' else val(y)
            else:
                assert start==N and op=='mov' and ea(x) in (0x80008,0x80010)
                mem[ea(x)] = val(y)""")
scope = dict(w,rows=source,seen=set())
exec(text,scope)
rust = scope['execute']


def case(cap,head,count,phase):
    slot,base = 0x10000,0x200000
    mem = {slot:cap,slot+8:base,slot+16:head,slot+24:count}
    visits,expected = [],[]
    for j in range(count):
        p = base+96*((head+j)%cap)+32
        visits.append(p)
        for k,stride in enumerate((104,96)):
            c = (j+1)*(1 if (j+phase)&(1<<k) else 0)
            buf = 0x400000+j*0x10000+k*0x8000
            mem[p+32*k] = c
            if c:
                mem[p+32*k+8] = buf
                expected.append((buf,c*stride,0))
    for run in (w['execute'],rust):
        calls,actual = [],[]
        run(Q,slot,mem.copy(),calls,actual)
        assert (actual,calls)==(visits,expected),(cap,head,count,phase,calls,expected)
    return visits,expected


for cap in (0,1,2,3,4,7,8,11,16,31):
    cases = [case(cap,h,n,t) for h in range(max(1,cap))
             for n in range(cap+1) for t in range(4)]
    print(cap,len(cases),sum(len(v) for v,c in cases),
          sum(len(c) for v,c in cases),sha(repr(cases).encode()))
print('example',case(3,2,3,3))
for a in (Q,N):
    for code,visited in ((body(a),w['seen']),(built[a][0],scope['seen'])):
        pcs = [k for k in decode(a,code) if a+k in visited]
        print(hex(a),len(code),'visited offsets',pcs)

for k in (0x58,0x5c,0xb4,0x114,0x118,0x180):
    raw = bytearray(built[N][0])
    raw[k] ^= 1
    pc = max(p for p in source if N<=p<=N+k)
    saved = source[pc]
    source[pc] = w['machine'](N,raw)[pc]
    try:
        case(3,2,3,3)
    except (AssertionError,KeyError) as exc:
        print('rejected',hex(k),type(exc).__name__)
    else:
        raise AssertionError(hex(k))
    finally:
        source[pc] = saved

# Redirect one normal row call to the guard symbol in the object records.
raw,name,rels = built[Q]
bad = [r.copy() for r in rels]
assert bad[0][4]==built[N][1]
bad[0][4] = built[obj['guard']][1]
try:
    obj['compare'](Q,body(Q),built | {Q:(raw,name,bad)})
except AssertionError:
    print('rejected redirected first row relocation')
else:
    raise AssertionError('wrong row callee accepted')
