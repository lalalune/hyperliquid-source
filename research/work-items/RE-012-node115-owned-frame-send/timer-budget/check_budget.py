"""Compare synthetic writer transitions with static #115 branch outcomes."""
import sys
from pathlib import Path
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'write-arbitration'))
from check import body, rel, md

code = {}
for a,b,ranges in [
 (0x5ab5be0,0x5ab6cdc,[(0x5ab66b2,0x5ab6704),(0x5ab67d0,0x5ab68a4)]),
 (0x5ce94c0,0x5ce95b7,[(0,0x6000000)]),
 (0x5cf2d30,0x5cf2fef,[(0x5cf2d85,0x5cf2dc7),(0x5cf2e46,0x5cf2f06),(0x5cf2fd0,0x5cf2fe9)]),
 (0x5cf3190,0x5cf31e5,[(0,0x6000000)]),
 (0x5cf1d10,0x5cf1d65,[(0,0x6000000)]),
 (0x5cf3b90,0x5cf3c32,[(0x5cf3bd1,0x5cf3c25)])]:
    for pc,i in body(a,b).items():
        if any(lo<=pc<hi for lo,hi in ranges):
            code[pc]=i
            print(hex(pc),i.bytes.hex(),i.mnemonic+(' '+i.op_str if i.op_str else ''))
for pc,to in [(0x5ab689a,'5ce94c0'),(0x5ce953e,'5cf2d30'),(0x5ce9595,'5cf2d30'),
              (0x5cf2efe,'5cf3b90'),(0x5ce95a3,'5cf3190')]:
    i=code[pc]
    slot=pc+i.size+i.disp
    row,=[r for r in rel if r.startswith(f'{slot:016x} ')]
    assert row.split()[-2:]==['R_X86_64_RELATIVE',to]
    print(row)
for pc,op in {
 0x5ab66f4:'setne cl',0x5ab66f7:'xor al, 1',0x5ab66f9:'or al, cl',
 0x5ab6837:'jne 0x5ab67d0',0x5ab688d:'and edi, 1',
 0x5ce952b:'mov byte ptr fs:[r15 + 0x44], 0',
 0x5ce956e:'mov word ptr fs:[r15 + 0x44], 1',
 0x5cf2d9f:'dec eax',0x5cf2e46:'call 0x5cead40',
 0x5cf2e9e:'cmp rax, -1',0x5cf2ee0:'mov byte ptr fs:[r15 + 0x45], cl',
 0x5cf2ef0:'xor eax, eax',0x5cf2f04:'mov al, 1',0x5cf2fdc:'call 0x5cf1d10'
}.items():
    i=code[pc]
    assert i.mnemonic+' '+i.op_str==op,(hex(pc),i.op_str)

branches={0x5ce9519:0x5ce9583,0x5ce9521:0x5ce9583,0x5ce9529:0x5ce9583,
          0x5cf2d94:0x5cf2da1,0x5cf2d99:0x5cf2ef4,0x5cf2ea2:0x5cf2ee7,
          0x5cf2eac:0x5cf2f06,0x5ab68a2:0x5ab68d6}
rows=[list(map(int,l.split('matrix ')[-1].split())) for l in (here/'tests.log').read_text().splitlines() if 'matrix ' in l and l.split('matrix ')[-1]!='... ok']
assert len(rows)==80 and len({tuple(r[:3]) for r in rows})==40
def matches(ins):
    def taken(pc,z):
        i=ins[pc]
        assert i.operands[0].imm==branches[pc] and i.mnemonic in ('je','jne')
        return z==(i.mnemonic=='je')
    def expected(start,now,expired):
        # valid live TLS. -1 means tag 0, -2 means no registration
        flag=((int(start>=0)^1)|int(start>0))&1
        guarded=not (taken(0x5ce9519,not flag) or taken(0x5ce9521,now<0)
                     or taken(0x5ce9529,now<=0))
        tag=now>=0 and not guarded
        left=max(0,now)
        if not taken(0x5cf2d94,not tag):
            if taken(0x5cf2d99,left==0):
                return [-2,now,1,int(taken(0x5ab68a2,False))]
            left=(left-1)&255
        seen=left if tag else -1
        ready=taken(0x5cf2ea2,expired)
        if not ready and not taken(0x5cf2eac,not tag):
            left=max(now,0)
        return [seen,now if guarded or not tag else left,0,int(taken(0x5ab68a2,ready))]
    return sum(expected(*r[:3])==r[3:] for r in rows)
print('matches',matches(code),len(rows))
assert matches(code)==80
for pc in branches:
    i=code[pc]
    raw=bytearray(i.bytes)
    raw[int(raw[0]==15)]^=1
    n=matches({**code,pc:next(md.disasm(raw,pc))})
    print('branch inversion',hex(pc),'matches',n)
    assert n<80
