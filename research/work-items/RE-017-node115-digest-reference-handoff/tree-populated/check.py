"""RE-009 populated nested history comparison, static #115 and local Rust."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory

assert __debug__
here = Path(__file__).resolve().parent
previous = here.parent/'tree-exhaustion'
with contextlib.redirect_stdout(io.StringIO()) as log:
    d = runpy.run_path(str(previous/'check.py'))
assert log.getvalue()==(previous/'results.log').read_text(encoding="utf-8")
a,code,raw,prepare,trace,decode,sha,ROW,TAG = (
    d[k] for k in 'a code raw prepare trace decode sha ROW TAG'.split())
print('tree-exhaustion replay',sha(log.getvalue().encode()))
print('target',sha(d['prior']['data']),hex(a),len(code),sha(code))
print('helper',len(raw),sha(raw))

def local():
    with TemporaryDirectory(dir='work') as tmp:
        exe = Path(tmp)/'sizes'
        subprocess.run(['rustc','-O',here/'drop.rs','-o',exe],check=True)
        return subprocess.check_output([exe],text=True)

out = local()
assert out==local()
print('rustc -O drop.rs',sha((here/'drop.rs').read_bytes()),sha(out.encode()))
print(out,end='')
observed = {n:sizes for n,*sizes in (map(int,l.split()) for l in out.splitlines())}
assert sorted(observed)==list(range(1,90))

def lower(addr,b):
    # Use the earlier evaluator on u16 fixture words. A decrement is
    # immediately followed by a zero test, so carry is dead there.
    rows = prepare(addr,b)
    ins = decode(addr,b)
    for pc,(op,args,end) in rows.items():
        if op=='movzx':
            assert ins[pc].operands[1].size==2
            rows[pc] = 'mov',args,end
        elif op=='dec':
            assert rows[end][0] in ('je','jne')
            rows[pc] = 'sub',args+[1],end
        elif op=='cmp' and args[0] in ('bp','r12w','r13w'):
            assert ins[pc].operands[1].size==2
            args[0] = {'bp':'rbp','r12w':'r12','r13w':'r13'}[args[0]]
    return rows

def shape(n):
    if n<=11:
        return n,0
    splits = 1+(n-12)//7
    children = [6]*splits+[n-7*splits]
    if splits<=11:
        return children,1
    return [children[:7],children[7:]],2

def fixture(n):
    tree,height = shape(n)
    memory,expected = {},[]
    for j,(leaf,parent,index) in enumerate(((0x488,0x160,0x480),(0x400,0,0x3fc))):
        base = 0x300000+j*0x100000
        nodes = 0
        def place(t,up,edge):
            nonlocal nodes
            p = base+nodes*4096
            nodes += 1
            memory[p+parent] = up
            if up:
                memory[p+index] = edge
            internal = isinstance(t,list)
            count = len(t)-1 if internal else t
            assert (5 if up else 1)<=count<=11
            memory[p+index+2] = count
            if internal:
                for k,child in enumerate(t):
                    q,items = place(child,p,k)
                    memory[p+leaf+8*k] = q
                    count += items
            expected.append((p,leaf+96*internal,0))
            return p,count
        root,count = place(tree,0,0)
        assert count==n
        slot = ROW+10*64+j*32
        for k,v in enumerate((TAG,root,height,n)):
            memory[slot+8*k] = v
    return memory,expected

target,source = lower(a,code),lower(0,raw)
seen = set(),set()
def check(n,t=target):
    m,calls = fixture(n)
    left = trace(a,t,10,m.copy(),seen[0])
    right = trace(0,source,10,m.copy(),seen[1])
    assert left==right and left[1]==calls
    assert [size for _,size,_ in calls]==observed[n]
    return len(calls)

total = sum(check(n) for n in observed)
print('paired sizes',len(observed),'releases per side',total)
for addr,b,rows,pcs,old in ((a,code,target,seen[0],d['visited'][0]),(0,raw,source,seen[1],d['visited'][1])):
    print(hex(addr),'visited',len(pcs),'additional',len(pcs-old))
    for pc in sorted(pcs-old):
        print(hex(addr+pc),b[pc:rows[pc][2]].hex(),rows[pc][:2])
for va in (0x52506dc,0x52507c8,0x52507e7,0x52507fc,0x525091c,0x5250a04,0x5250a23,0x5250a38):
    bad = bytearray(code)
    bad[va-a] ^= 1
    mutated = lower(a,bad)
    try:
        check(89,mutated)
    except (KeyError,AssertionError) as exc:
        print('rejected',hex(va),type(exc).__name__)
    else:
        raise AssertionError(hex(va))

# Keep the memory layout valid and perturb only pre-ascent release sizes.
for va in (0x52507d0,0x5250a0c):
    bad = bytearray(code)
    bad[va-a] ^= 1
    m,expected = fixture(89)
    reads,calls = trace(a,lower(a,bad),10,m.copy(),set())
    assert reads==trace(0,source,10,m.copy(),set())[0]
    diff = [(x,y) for x,y in zip(calls,expected) if x!=y]
    assert len(calls)==len(expected) and len(diff)==1
    (ptr,size,flags),(p,s,f) = diff[0]
    assert ptr==p and flags==f and size==s+1
    print('size mismatch',hex(va),size,'expected',s)
