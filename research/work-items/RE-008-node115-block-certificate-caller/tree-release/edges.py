import hashlib,json,sys,struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'timeout-size'))
from trace import inspect,v,ops,digest

results=[]
for addr,size,sha in [
    (0x524e570,849,'5a032ccb85f06e2a1d2e42e3a66111c87162694d8e4bcbd52b795e8e2a451dfb'),
    (0x51dda90,938,'b6920c3adf7c4ce66354e0bcb2a854b39c80a124c5107899bc33d23bc2fbb1c9')]:
    inspect(addr,[])
    assert v.fde(addr)==(addr,addr+size)
    assert hashlib.sha256(v.read(addr,size)).hexdigest()==sha
    results.append(dict(va=hex(addr),size=size,sha256=sha,dependency='rust-alloc'))
for pc in [0x524e5a0,0x524e823,0x524e87f,0x524e8aa,
           0x51ddb72,0x51ddbb8,0x51ddc80,0x51dde16]:
    i=ops[pc]
    assert pc+i.size+i.disp==0x64df4a0
for pc,reg in [(0x524e6ca,'r12'),(0x524e845,'r12'),(0x51ddb95,'rbx'),(0x51ddcb6,'rbx')]:
    assert ops[pc].mnemonic=='call' and ops[pc].op_str==reg
for pc,x in [(0x524e59a,1112),(0x524e6bf,1208),(0x51ddb6c,1024),(0x51ddb8a,1120)]:
    assert ops[pc].operands[1].imm==x
print(json.dumps(dict(target=digest,existing_bodies=results)))
