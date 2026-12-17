"""Resolve driver callers, Linux recv, errno jump tables and notification."""
from pathlib import Path
import sys, struct
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'write-arbitration'))
from check import body, rel, data

def dump(i):
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
for start,end,pc,post in [
    (0x5ce0160,0x5ce01e9,0x5ce01b0,0x5ce01cb),
    (0x5ce0850,0x5ce08dc,0x5ce08a3,0x5ce08be),
    (0x5cfdd00,0x5cfe0e9,0x5cfdfdb,0x5cfdfef)]:
    caller = body(start,end)
    for a,i in caller.items():
        if pc-10 <= a <= post:
            dump(i)
    for a,dest in [(pc,0x5ceed20),(pc+8,0x5ce7380),(post,0x5cee650)]:
        assert caller[a].operands[0].imm==dest
signal = body(0x5ce7380,0x5ce75a6)
kind = body(0x5ce6df0,0x5ce6eb0)
for i in [*signal.values(),*kind.values()]:
    dump(i)
def rip(i):
    return i.address+i.size+i.disp
for pc, symbol in [(0x5ce73da,'recv@'),(0x5ce7414,'__errno_location@'),(0x5ce746e,'5cfcc50')]:
    slot = rip(signal[pc])
    row, = [r for r in rel if r.startswith(f'{slot:016x} ') and symbol in r]
    print(row)
for pc, op in {
    0x5ce7395:'mov byte ptr [rdi + 0x1c], 0',0x5ce739b:'jne 0x5ce7579',
    0x5ce73e1:'mov edx, 0x80',0x5ce73eb:'xor ecx, ecx',0x5ce73ed:'call r15',
    0x5ce73f4:'je 0x5ce7414',0x5ce73f9:'jne 0x5ce73e1',
    0x5ce7427:'call 0x5ce6df0',0x5ce742e:'jne 0x5ce7527',
    0x5ce7496:'xchg byte ptr [r14], al',0x5ce749b:'je 0x5ce7487',
    0x5ce74ab:'je 0x5ce7487',0x5ce7484:'call r13',
}.items():
    i=signal[pc]
    assert i.mnemonic+' '+i.op_str==op
def imm(pc):
    return (kind.get(pc) or signal[pc]).operands[-1].imm
def table(pc,count):
    base = rip(kind[pc])
    raw = data[base:base+4*count]  # read-only data VA equals offset
    print(hex(base),raw.hex())
    return [base+x for x, in struct.iter_unpack('<i',raw)]
tag = imm(0x5ce7420) & imm(0x5ce6df2)
assert table(0x5ce6df5,4)[tag]==0x5ce6e0a
entries = table(0x5ce6e19,imm(0x5ce6e10)+1)
assert len(entries)==122
assert all((kind[a].mnemonic=='mov' or kind[a].bytes.hex()=='31c0') and kind[a+2].mnemonic=='ret' for a in entries)
def classify(a):
    return 0 if kind[a].mnemonic=='xor' else imm(a)
fallback=imm(0x5ce6e13)
rows=[list(map(int,l.split('drain ')[1].split())) for l in
      (here/'tests.log').read_text().splitlines() if 'drain ' in l]
assert sorted(r[0] for r in rows)==sorted(list(range(124))*2)
def score(dest,accepted,increment):
    def expected(e):
        if not e:
            return [-1,3,0,0,1,0]
        k=classify(dest[e-1] if e<=len(dest) else fallback)
        if k==accepted:
            return [0,3,1,0,0,increment]
        return [e,3,0,0,1,0]
    return sum(expected(e)==out for e,*out in rows)
ok=imm(0x5ce742c)
step=imm(0x5ce74ba)
assert step==imm(0x5ce7508)
print('accepted',[e for e,a in enumerate(entries,1) if classify(a)==ok])
print('matches',score(entries,ok,step),len(rows))
assert score(entries,ok,step)==len(rows)
bad=entries.copy()
bad[10]=fallback
for name,n in [('errno11_to_default',score(bad,ok,step)),
               ('kind_xor1',score(entries,ok^1,step)),
               ('increment_xor1',score(entries,ok,step^1))]:
    print('mutated',name,'matches',n)
    assert n<len(rows)
