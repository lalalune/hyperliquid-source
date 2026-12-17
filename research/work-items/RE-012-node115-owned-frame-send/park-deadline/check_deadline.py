"""Check the initialized I/O arm using the two wide multiplies in park_internal."""
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'write-arbitration'))
from check import body, md

c = body(0x5cfdd00, 0x5cfe0e9)
for a,i in c.items():
    print(hex(a), i.bytes.hex(), (i.mnemonic+' '+i.op_str).strip())
for pc,dest in [(0x5cfdd56,0x5cf6390),(0x5cfdd99,0x5cfdf76),
                (0x5cfdddb,0x5c84210),(0x5cfde68,0x5cfdeb5),
                (0x5cfdee1,0x5cfdfdb),(0x5cfdefb,0x5cfdfdb),
                (0x5cfdfc2,0x5cfdfdb),(0x5cfdfdb,0x5ceed20),
                (0x5cfdfe3,0x5ce7380),(0x5cfdfef,0x5cee650),
                (0x5cfe02d,0x5c84210),(0x5cfe088,0x5ceaa20)]:
    assert c[pc].operands[0].imm == dest
rows=[list(map(int,l.split('deadline ')[1].split())) for l in
      (here/'tests.log').read_text().splitlines() if 'deadline ' in l]
assert len(rows)==560 and len({tuple(r[:3]) for r in rows})==280
mask=(1<<64)-1

def score(code):
    def k(pc):
        return code[pc].operands[-1].imm & mask
    unit=k(0x5cfde70)
    def ticks(ns, mul, reciprocal, shift, clamp):
        s,n=divmod(abs(ns),unit)
        wide=s*k(mul)+((n*k(reciprocal))>>k(shift))
        return 0 if ns<0 else min(wide,k(clamp))
    def expected(due,ns,cap):
        cached=0 if due<0 else due+int(due<k(0x5cfdd66))
        after=ticks(ns,0x5cfe036,0x5cfe040,0x5cfe047,0x5cfe065)
        timeout=cap
        if due>=0:
            elapsed=ticks(ns,0x5cfdde0,0x5cfddee,0x5cfddf5,0x5cfde13)
            diff=max(due-elapsed,0)
            sec=((diff>>k(0x5cfde2f))*k(0x5cfde33))>>(64+k(0x5cfde40))
            rem=((diff-sec*k(0x5cfde44))*k(0x5cfde6a)) & 0xffffffff
            if cap<0 or (sec,rem)<divmod(cap,unit):
                timeout=sec*unit+rem
        ms=-1 if timeout<0 else min(2147483647,(timeout+999999)//1000000)
        return [cached,1+int(due>=0),timeout,ms,after]
    return sum(expected(d,n,l)==out for d,n,l,*out in rows)

print('matches',score(c),len(rows))
assert score(c)==len(rows)
for a in (0x5cfdd66,0x5cfdde0,0x5cfddf5,0x5cfde40,0x5cfde6a,0x5cfe065):
    b=bytearray(c[a].bytes)
    b[c[a].imm_offset]^=1
    changed,=md.disasm(b,a)
    n=score({**c,a:changed})
    print('mutated',hex(a),b.hex(),'matches',n)
    assert n<len(rows)
