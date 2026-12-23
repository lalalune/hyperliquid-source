"""Follow attached and separate run values to the common #115 helper."""
import contextlib
import io
import runpy
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
with contextlib.redirect_stdout(io.StringIO()) as out:
    prior = runpy.run_path(str(parent/'long-split/check.py'))
assert out.getvalue() == (parent/'long-split/split.log').read_text()
from settings import img, md, code, span, imm, edge, slot, digest
from lookup import groups, records
print(digest,'long-split replay equal')
for lo,hi in [(0x163a070,0x163a4a8),(0x162fc50,0x162fedf)]:
    img.fde(lo,hi)
    print('FDE',hex(lo),hex(hi))
    for ins in md.disasm(img.read(lo,hi-lo),lo):
        code[ins.address] = ins
    assert ins.address+ins.size == hi

for a,b in [(0x16316a0,0x1631725),(0x1631c96,0x1631cd3),(0x163a2d3,0x163a2dd),(0x163a081,0x163a125),(0x163a195,0x163a215),
            (0x163a215,0x163a268),(0x163a2f3,0x163a338),(0x163a366,0x163a39f),
            (0x162fc61,0x162fc8e),(0x162fca0,0x162fcda)]:
    span(a,b)
for a,op,b in [(0x163a0a7,'je',0x163a0fd),(0x163a0ac,'je',0x163a195),
               (0x163a0c1,'jne',0x163a1a2),(0x163a0e3,'je',0x163a1bd),
               (0x163a0f6,'je',0x163a0e0),(0x163a0f8,'jmp',0x163a1a4),
               (0x163a116,'jne',0x163a215),(0x163a1a0,'jmp',0x163a1e2),
               (0x163a1bb,'jmp',0x163a1e2),(0x163a1c3,'jne',0x163a1e2),
               (0x163a1fa,'call',0x162fc50),(0x1631720,'call',0x162fc50),
               (0x163a305,'je',0x163a366),(0x163a318,'jne',0x163a32e),
               (0x163a378,'je',0x163a32e),(0x162fcd5,'jmp',0x1636270)]:
    edge(a,op,b)
print(img.writer(slot(code[0x163a239]),0x1667540))
assert code[0x163a0ed].op_str=='byte ptr [r13 + rsi + 1], 0x3d'
assert code[0x163a0f3].op_str=='rsi, rdi'
assert code[0x163a1a7].op_str=='r8, rdi'
assert code[0x163a1b0].op_str=='rdi, r13'
assert code[0x1631711].op_str=='rcx, qword ptr [rsp + 0x20]'
assert code[0x1631716].op_str=='r8, qword ptr [rsp + 0x18]'
eq = imm(0x163a0bf)
assert eq==imm(0x163a0ed)==imm(0x163a0b7)==61
empty = imm(0x163a10e)
assert empty==imm(0x163a19b)==imm(0x163a1b6)==imm(0x163a1c0)==4
required = imm(0x163a366)
assert required==imm(0x163a0fd)==8192
assert imm(0x163a307)==2
pending,done = imm(0x163a37a),imm(0x163a32e)
assert (pending,done)==(1,6)

def after_split(value, flags, delim=eq):
    if value is None:
        assert flags & empty and not flags & required
        return pending,None
    pos=0
    while pos<len(value) and value[pos]==delim:
        pos+=1
    assert flags & empty and not flags & imm(0x163a307)
    return done,value[pos:]

cases = [b'',b'=',b'==',b'=actions',b'==actions',b'actions',b'-x',
         b'=--dry-run',b'--dry-run',b'x=y',b'=x=y',b'===-']
for row in records['options']:
    name = row['longName']
    if name not in groups['value']:
        continue
    word=int(row['initialFlags'],16)
    assert word==0x424
    print(name,hex(word),'absent',after_split(None,word))
    changed=corrupted=0
    for val in cases:
        _,suffix=prior['split']('--'+name+'='+val.decode())
        tag,arg=after_split(suffix.encode(),word)
        print('suffix',repr(val),'helper',repr(arg),'success tag',tag)
        changed += val!=arg
        corrupted += after_split(val,word,43)!=(tag,arg)
    assert changed==corrupted==7
    print('12 attached, changes',changed,'delimiter flip',corrupted)
    assert not (word ^ empty) & empty and (word ^ required) & required
    print('mask 4 flip bypasses direct empty acceptance; 0x2000 flip removes unconditional pending')

assert code[0x1631c9b].op_str=='r13, qword ptr [rsp + 0x78]'
assert code[0x1631ca0].op_str=='rax, qword ptr [rsp + 0x80]'
assert code[0x1631cb0].op_str=='rax, qword ptr [rsp + 0x88]'
assert imm(0x16316a0)==pending
assert code[0x163a2f3].operands[1].imm==imm(0x1631cc0)
edge(0x1631ccd,'jne',0x163447e)
edge(0x16316a4,'jne',0x1631a16)
assert slot(code[0x16316fe])==0x64df9f8
assert code[0x16316e9].op_str=='qword ptr [r14 + 0x178], rdx'
assert code[0x16316f2].op_str=='rdi, qword ptr [r14 + 0x170]'
print('return slot and pending comparison agree; internal-name bcmp slot',hex(slot(code[0x16316fe])))
