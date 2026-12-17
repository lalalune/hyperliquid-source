"""Static normal paths and owner release targets."""
import sys,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,ops,v

inspect(0x5b2b500,[0x4fadcc0,0x5b0b620,0x63f0a50])
inspect(0x5a8d7c0,None)
inspect(0x5a8b3e0,None)
rows=subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True).splitlines()

def resolve(pc):
    op=ops[pc]
    slot=pc+op.size+op.disp
    row,=[r for r in rows if r.startswith(f'{slot:016x} ')]
    print(hex(pc),row)
    assert 'R_X86_64_RELATIVE' in row
    return int(row.split()[-1],16)

assert resolve(0x5b2b57e)==0x5a8d7c0
assert resolve(0x5b2b592)==resolve(0x5b2b5b6)==0x5a8b3e0
assert resolve(0x5a8b3fc)==0x5a8e7c0
assert {resolve(p) for p in [0x5a8d7da,0x5a8d813,0x5a8b441,0x5a8b469]}=={0x635de30}
for pc,s in [(0x5b2b52e,'byte ptr [rsp + 0x18], 0x2e'),
             (0x5a8d802,'esi, 0x368'),(0x5a8b454,'esi, 0x28')]:
    assert ops[pc].op_str==s
for pc in (0x5a8d7fb,0x5a8b44d):
    assert ops[pc].mnemonic=='lock dec' and ops[pc].op_str=='qword ptr [rbx + 8]'
paths=[]
seen=set()
def walk(pc,actions):
    while True:
        seen.add(pc)
        i=ops[pc]
        nxt=pc+i.size
        if i.mnemonic=='ret':
            print(actions)
            paths.append(actions)
            return
        if i.mnemonic=='jne':
            walk(i.operands[0].imm,actions)
        elif i.mnemonic=='jmp':
            nxt=i.operands[0].imm
        elif i.mnemonic=='lock dec':
            actions=actions+[i.op_str]
        elif i.mnemonic=='call':
            actions=actions+[pc]
        elif '[rbx' in i.op_str:
            dst=i.operands[0]
            actions=actions+[(dst.mem.disp,dst.size,i.op_str.split(', ')[1])]
        pc=nxt
walk(0x5b2b500,[])
assert seen=={p for p in ops if 0x5b2b500<=p<0x5b2b5a5}
start=[0x5b2b529]
expected=[start+[(8,8,'r15'),(16,8,'r14'),(0,1,'0x2e')]]
copy=[(64,8,'rax')]+[(16*i,16,'xmm'+str(i)) for i in reversed(range(4))]
for first in [[],[0x5b2b57e]]:
    for second in [[],[0x5b2b592]]:
        expected.append(start+copy+['qword ptr [r15]']+first+['qword ptr [rax]']+second)
assert paths==expected[1:]+expected[:1]
print('normal paths',len(paths),'instructions',len(seen))
