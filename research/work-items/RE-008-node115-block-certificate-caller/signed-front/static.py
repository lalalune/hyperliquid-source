from pathlib import Path
import sys,hashlib,json
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,v,digest,ops
start=0x57e8970
inspect(start,[0x57f54e0,0x57e8d40])
assert v.fde(start)==(start,0x57e8bc5)
data=v.read(start,597)
sha=lambda x:hashlib.sha256(x).hexdigest()
assert sha(data)=='ed3df3ecf6e7c2cb88638f090190ede2c8c8c7e69841c18e80c4f8b92750be4c'
for pc,slot in [(0x57e89c2,0x64e64b0),(0x57e8b56,0x64e0ad8),(0x57e8bbd,0x64e64c0)]:
    i=ops[pc]
    assert i.mnemonic=='call' and pc+i.size+i.disp==slot
for pc,s in [(0x57e89a6,'cmove rcx, rax'),(0x57e89b2,'cmovne rax, rcx'),
             (0x57e89b6,'mov rdx, qword ptr [rax + 0x40]'),(0x57e8b9a,'mov byte ptr [rbx], 1'),
             (0x57e8b32,'lea r12, [r15 + 0x130]'),(0x57e8b6b,'call qword ptr [rax]')]:
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==s
for p in (0x4faddcf,0x4fae125):
    assert p+5+int.from_bytes(v.read(p+1,4),'little',signed=True)==start and v.read(p,1)==b'\xe8'
    print(hex(p),v.read(p,5).hex(),'call',hex(start))
print(json.dumps(dict(target=digest,va=hex(start),size=len(data),body=sha(data),source=sha(Path('src/node115-certificate-caller/src/signed.rs').read_bytes()),comparison='semantic only')))
