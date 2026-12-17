"""Static flat branch plus slot and replay differential, Linux node #115."""
import hashlib
import itertools
import runpy
import struct
import subprocess as sp
import tempfile
from collections import deque
from pathlib import Path

here = Path(__file__).resolve().parent
tree = runpy.run_path(str(here.parent/'clock-replay/verify.py'))
cal, normal, exc = (tree[k] for k in ('cal','normal','exc'))
data = cal['data']
for lo,hi,digest in [
    (0x57f1690,0x57f1874,'39e7db956acd03c521aed3311369a58cbf8878403a3df74a4991ac4f6679b2bf'),
    (0x57d44d0,0x57d4aea,'bcd77c3729ac88e93564c0f6f6381255f52648ee6c92d12b5e1ccaa673523843'),
    (0x4de0540,0x4de0907,'4246af445a7dd5ba891ad07eed33c6f3db998766bfe3a77ee1ba905f56215e33'),
    (0x5afa030,0x5afa1ee,'320d4642d9e862f9864e73f0a697647547a7bb3478587363277af03e50ff8327')]:
    bound=f'pc={lo:016x}..{hi:016x}'
    assert bound in cal['frames']
    print(bound)
    cal['witness'](lo,hi,digest)
for sites,slot,dest in [([0x57d4529,0x57d47a6],0x64e0f70,0x15ed960),
                        ([0x57d4589,0x57d47fc],0x64e0f78,0x162a9a0),
                        ([0x57d45ea,0x57d4863],0x64e0aa0,0x16290d0)]:
    for site in sites:
        cal['bind'](site,slot,dest)
assert struct.unpack_from('<d',data,0x459718)==(60.,)
print('secondary',data[0x459718:0x459720].hex())

def check(va,op):
    def matches():
        i = next(cal['api']['md'].disasm(data[va-4096:va-4096+15],va),None)
        return i and i.mnemonic+' '+i.op_str==op
    assert matches(),hex(va)
    data[va-4096] ^= 1
    assert not matches(),hex(va)
    data[va-4096] ^= 1
    print('mutation rejected',hex(va),op)

for va,op in {
    0x4de0562:'jno 0x4de05f7',0x4de05fa:'call 0x57f1690',
    0x57f16f7:'call 0x57d44d0',0x57f178c:'call 0x57d44d0',
    0x57f16fe:'je 0x57f171c',0x57f1793:'jne 0x57f17b0',
    0x57f1805:'mov qword ptr [r15 + 0x10], rax',
    0x57f180e:'movups xmmword ptr [r15], xmm0',
    0x57f1848:'mov qword ptr [r14 + 0x18], r13',
    0x57d4698:'call 0x5377df0',0x57d46a6:'je 0x57d4a48',
    0x57d472c:'mov rcx, qword ptr [rax + 0x58]',
    0x57d490c:'jmp 0x57d4a48',0x57d4968:'call 0x5b7a830',
    0x57d497f:'call 0x4dc0330',0x57d4a48:'xor eax, eax'
}.items():
    check(va,op)

# After the first hole, each keeper displaces the oldest removed slot
# to the end of the displaced queue. Model that permutation without swaps.
def expected_slots(order, kept):
    displaced = deque()
    for h in order:
        if h not in kept:
            displaced.append(h)
        elif displaced:
            displaced.rotate(-1)
    return [f'l{len(kept)}']+[f'p{h}' for h in order if h in kept]+[f'p{h}' for h in displaced]

batch,expected=[],[]
clock,words,deadline=(tree[k] for k in ('clock','words','deadline'))
simulate=tree['simulate']
controls={'sorted','copy','consume','unfiltered','stop','exclusive'}
for n,delay,year in itertools.product([0,1,7,31,32,999,1000,1001,1003],[0.,0.5,60.,90.,2.**64,float('inf')],[0,262142]):
    last = 366 if year==0 else 365
    rows = [(year,last,s,f) for s,f in [(86200,0),(86339,0),(86339,999999999),
                                        (86340,0),(86399,1999999999),(86309,0),(86399,0)]]
    sample = (year,last,86399,999999999) if year else (1,1,0,0)
    now = clock(sample)
    d = delay if delay < 2.**64 else normal['Fraction'](exc['converted'](delay),10**9)
    deadlines = [(deadline(x,d),deadline(x,60.)) for x in rows]
    batch.append(' '.join([str(n),str(exc['bits'](delay)),words(sample)]+
                          [words(rows[h%len(rows)]) for h in reversed(range(n))]))
    simulate.__globals__.update(n=n,rows=rows,now=now,deadlines=deadlines)
    order=range(n-1,-1,-1)
    logical=simulate(order)
    kept={int(x[1:]) for x in logical if x.startswith('p')}
    physical=expected_slots(order,kept)
    output=physical+logical[len(kept):]
    for m in sorted(controls):
        if m=='copy':
            diff=physical[1+len(kept):]!=[f'p{h}' for h in list(order)[len(kept):]]
        else:
            diff=simulate(range(n) if m=='sorted' else order,m)!=logical
        if diff:
            print('distinguished',m,n,delay,year)
            controls.remove(m)
    expected.append(' '.join(output))
assert not controls, controls
with tempfile.TemporaryDirectory() as tmp:
    lib,exe = Path(tmp)/'libhandoff.rlib',Path(tmp)/'compare'
    rust = ['rustc','--edition=2024','-O']
    sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
    sp.run([*rust,here/'compare.rs','--extern','handoff='+str(lib),'-o',exe],check=True)
    actual = sp.check_output([exe],input=('\n'.join(batch)+'\n').encode())
    for index,(got,want) in enumerate(zip(actual.decode().splitlines(),expected,strict=True)):
        assert got == want, (index,got[:80],want[:80])
    print(len(batch),'scans',sum(int(r.split()[0]) for r in batch),'pending keys',hashlib.sha256(actual).hexdigest())
