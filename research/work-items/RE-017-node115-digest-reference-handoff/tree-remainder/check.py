"""RE-009 mixed-end consumption before the history owner runs."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
from types import FunctionType

assert __debug__
here = Path(__file__).resolve().parent
seq = here.parent/'tree-sequence'
advance = here.parent/'tree-advance'
s = runpy.run_path(str(seq/'check.py'))
A,O,I,body,machine,sha = (s[k] for k in 'A O I body machine sha'.split())
with contextlib.redirect_stdout(io.StringIO()) as log:
    built = runpy.run_path(str(advance/'check.py'),run_name='__main__')
assert log.getvalue()==(advance/'results.log').read_text(encoding="utf-8")
compiled = bytes(built['expected'])
print('RE-009 #115',sha(s['d']['prior']['data']),sha(log.getvalue().encode()))
print('advance',hex(A),sha(body(A)),sha(compiled),compiled.hex())
print('owner',hex(O),sha(body(O)))
source = (seq/'outer.rs').read_text(encoding="utf-8").split('fn main()')[0]+(here/'remainder.rs').read_text(encoding="utf-8")

def probe():
    with TemporaryDirectory(dir='work') as tmp:
        src = Path(tmp)/'probe.rs'
        exe = Path(tmp)/'probe'
        src.write_text(source, encoding="utf-8")
        subprocess.run(['rustc','-O',src,'-o',exe],check=True)
        return subprocess.check_output([exe],text=True)

def remainder(n,lo,hi):
    m,order,events = s['fixture'](n)
    # In-order gaps are leaf edges. Keep the ancestor paths for both
    # endpoints and every intervening gap, even with no keys remaining.
    gaps = []
    def edges(p,h):
        for j in range(m[p+0x42a]+1):
            if h:
                edges(m[p+0x430+j*8],h-1)
            else:
                gaps.append((p,j))
    edges(m[I+16],m[I+24])
    assert len(gaps)==n+1
    live = set()
    for p,_ in gaps[lo:hi+1]:
        while p and p not in live:
            live.add(p)
            p = m[p+0x420]
    for i,(p,_,j) in enumerate(order):
        for off in (0,32):
            slot = p+64*j+off
            if lo<=i<hi:
                live.add(m[slot+8])
            else:
                del m[slot],m[slot+8]
    for p,_,_ in events:
        if p<0x10000000 and p not in live:
            for k in (0x420,0x428,0x42a):
                del m[p+k]
    if lo:
        p,j = gaps[lo]
        m[I+8],m[I+16],m[I+24] = p,0,j
    m[I+64] = hi-lo
    return m,order[lo:hi],[e for e in events if e[0] in live]

def run(rows,n,lo,hi,seen):
    def fixture(count):
        assert count==hi-lo
        return remainder(n,lo,hi)
    trace = s['trace']
    local = FunctionType(trace.__code__,dict(trace.__globals__,fixture=fixture))
    return local(rows,hi-lo,seen)

out = probe()
assert out==probe()
print('rustc -O probe.rs',sha(source.encode()),sha(out.encode()))
target = machine(O,body(O)) | machine(A,body(A))
candidate = machine(O,body(O)) | machine(A,compiled)
seen = set(),set()
counts = [0]*5
for line in out.splitlines():
    n,lo,hi,*sizes = map(int,line.split())
    left = run(target,n,lo,hi,seen[0])
    right = run(candidate,n,lo,hi,seen[1])
    assert left==right and sizes==[e[1] for e in left[0]],(n,lo,hi)
    counts = [x+y for x,y in zip(counts,(1,lo==hi,0<lo<=hi<n,hi-lo,len(sizes)))]
    print(n,lo,hi,len(sizes),sha(repr(left).encode()))
    if n==89 and lo==hi and lo in (0,6,7,89):
        print('empty releases',left[0])
print('cases empty mixed values releases',counts)
for b,visited in zip((body(A),compiled),seen):
    for k,i in s['decode'](A,b).items():
        if k+A in visited and (0x50<=k<0x95 or 0x240<=k<0x2c0 or k>=0x2cc):
            print(hex(k+A),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
for pc in (0x51dbd1e,0x51dbde4,0x51dbe29,0x51dbff0,0x51dbf24,0x51dbf42):
    ins = s['decode'](A,body(A))[pc-A]
    k = pc-A+(ins.imm_offset or ins.disp_offset)
    assert k>pc-A
    b = bytearray(body(A))
    b[k] ^= 1
    bad = target | machine(A,b)
    for n,lo,hi in [(89,0,0),(89,6,6),(89,6,89),(89,7,8),(11,0,0)]:
        try:
            run(bad,n,lo,hi,set())
        except (KeyError,AssertionError) as e:
            print('rejected',hex(A+k),n,lo,hi,type(e).__name__)
            break
    else:
        raise AssertionError(hex(pc))
