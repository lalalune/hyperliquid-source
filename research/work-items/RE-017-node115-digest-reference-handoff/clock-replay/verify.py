"""Static capture chain and offline multi-row differential."""
import hashlib
import itertools
import runpy
import struct
import subprocess as sp
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
exc = runpy.run_path(str(here.parent/'exceptional-delay/verify.py'))
normal = exc['normal']
cal = normal['calendar']
data = cal['data']
for a,b in [(0x54897e0,0x548c8e0),(0x5a04e40,0x5a065f8)]:
    bound = f'pc={a:016x}..{b:016x}'
    assert bound in cal['frames']
    print(bound)
ranges = [(0x548bef5,0x548bf50),(0x5afa030,0x5afa0a5),
          (0x4de0540,0x4de05bf),(0x4de074e,0x4de0792),
          (0x5152101,0x5152111),(0x5152173,0x51521b0),
          (0x5152650,0x5152658),(0x5a05c14,0x5a05c6c)]
links = {0x548bf2d:'lea rsi, [r12 + 0x3e50]',0x548bf4b:'call 0x5afa030',
         0x5afa03e:'mov r14, rsi',0x5afa06a:'lea rsi, [r14 + 0x88]',
         0x5afa07f:'mov qword ptr [rsp + 0x18], rsi',0x5afa09d:'mov rsi, rsp',
         0x4de057b:'movups xmm1, xmmword ptr [rsi + 0x10]',
         0x4de058b:'movaps xmmword ptr [rsp + 0x80], xmm1',
         0x4de0755:'lea rdx, [rsp + 0x70]',0x4de075a:'mov qword ptr [rsp + 0x28], rdx',
         0x4de077b:'lea r15, [rsp + 0x28]',0x4de0783:'mov rsi, r15',
         0x4de0790:'jne 0x4de0780',0x5152101:'mov rax, qword ptr [rsi]',
         0x5152104:'mov qword ptr [rsp + 8], rax',0x5152181:'mov rax, qword ptr [rsp + 8]',
         0x5152189:'mov rax, qword ptr [rax + 0x18]',0x515218d:'movsd xmm0, qword ptr [rax]',
         0x5152654:'mov rcx, qword ptr [rax + 0x58]',0x5a05c63:'add r13, 0x68',
         0x5a05c6a:'jne 0x5a05c30'}
code = {i.address:i for a,b in ranges for i in cal['api']['span'](data,a,b)}
for va,op in links.items():
    ins = code[va]
    assert ins.mnemonic+' '+ins.op_str == op, (hex(va),ins.op_str)
    pos = va-4096+ins.size-1
    data[pos] ^= 1
    changed = cal['api']['span'](data,va,va+ins.size,False)[0]
    assert changed.mnemonic+' '+changed.op_str != op
    data[pos] ^= 1
print('capture and sink mutations rejected',len(links))

def clock(x):
    y,n,s,f = x
    return cal['packed'](y,n),s,f

def words(x):
    d,s,f = clock(x)
    return f'{d&0xffffffff} {s} {f}'

def deadline(x,d):
    t = normal['oracle'](*x,d)
    return t if t[0] else (0x7fffd6de,86399,999999999)

batch = []
expected = []
controls = {'reverse','consume','unfiltered','stop','exclusive'}
def simulate(order, mode=''):
    room = max(0,n-1000)
    queue = [3] if n > 3 else []
    kept = []
    for h in order:
        primary, secondary = deadlines[h%len(rows)]
        if (now > primary if mode=='exclusive' else now >= primary):
            if h%7 and (h%5 or mode=='unfiltered'):
                queue.append(h)
            if mode=='consume' and room:
                room -= 1
        elif now >= secondary and room:
            room -= 1
        else:
            kept.append(h)
    comparisons = []
    for h in queue:
        result = 'MissingLocal' if not h%3 else 'Equal' if h%11 else 'Mismatch'
        comparisons.append(f'c{h}{result}')
        if result=='Mismatch':
            break
    if mode=='stop':
        queue = queue[:len(comparisons)]
    return [f'p{h}' for h in sorted(kept)]+[f's{h}' for h in queue]+comparisons+['end']

for n,delay,year in itertools.product([0,999,1000,1001,1003],[0.,0.5,60.,90.,2.**64,float('inf')],[0,262142]):
    last = 366 if year==0 else 365
    rows = [(year,last,s,f) for s,f in [(86200,0),(86339,0),(86339,999999999),
                                        (86340,0),(86399,1999999999),(86309,0),(86399,0)]]
    sample = (year,last,86399,999999999) if year else (1,1,0,0)
    now = clock(sample)
    d = delay if delay < 2.**64 else normal['Fraction'](exc['converted'](delay),10**9)
    deadlines = [(deadline(x,d),deadline(x,60.)) for x in rows]
    batch.append(' '.join([str(n),str(exc['bits'](delay)),words(sample)]+
                          [words(rows[h%len(rows)]) for h in reversed(range(n))]))
    output = simulate(range(n))
    for m in sorted(controls):
        if simulate(reversed(range(n)) if m=='reverse' else range(n),m)!=output:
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
