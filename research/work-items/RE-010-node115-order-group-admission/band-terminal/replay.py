"""Project static operands and table entries. No target execution."""
import capstone as cs
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
import struct
import subprocess
import sys

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", digest, cs.__version__, sys.version)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for a,b in [(0x517bee0,0x517bfd7),(0x4488300,0x44883e3),(0x421a520,0x421a67b)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address == a
        code[a] = i
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
        a += i.size
    assert a == b

def rip(a):
    i=code[a]
    return a+i.size+i.operands[-1].mem.disp

def scalar(a):
    addr=rip(a)
    print(hex(addr),data[addr:addr+8].hex())
    return struct.unpack_from('<d',data,addr)[0]

relocs=subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True)
for call,dest in [(0x517bf0e,0x4488300),(0x448831b,0x421a520)]:
    assert any(line.startswith('%016x '%rip(call)) and 'R_X86_64_RELATIVE' in line
               and line.endswith('%x'%dest) for line in relocs.splitlines())
assert code[0x517bee5].operands[-1].mem.disp==0x4d90
assert [code[a].operands[-1].mem.disp for a in (0x517befc,0x517bf01,0x517bf09)]==[88,40,56]
assert [code[a].mnemonic for a in (0x4488389,0x44883a9,0x44883b3,0x44883cd)]==['jbe']*3+['jae']
assert code[0x517bf1b].operands[0].imm==0x517bf81
assert code[0x44883dc].operands[0].mem.disp==8
assert code[0x517bf14].operands[1].imm==code[0x448838b].operands[1].imm
one,neg,scale=map(scalar,[0x448839d,0x448836b,0x44883cf])
assert scalar(0x44883c1)==neg
assert struct.unpack_from('<Q',data,rip(0x4488373))[0]==2**63-1
parts=[rip(i.address) for i in code.values() if i.mnemonic=='pcmpeqb']
assert len(parts)==16
keys=[]
for t,h in zip(parts[::2],parts[1::2]):
    assert data[t+4:t+16]==bytes(12)
    keys.append(data[h:h+16]+data[t:t+4])
    print('constant VAs',hex(h),hex(t),'SHA256',sha256(keys[-1]).hexdigest())

def result(row,key,mark,p,blocked,mut=''):
    dest=bytearray([0xb4]*112)
    slot=bytearray([0xdf]*112)
    slot[:16]=row[37:53]
    price,size=struct.unpack_from('<QQ',row,16)
    price//=10**8
    trigger=struct.unpack_from('<Q',row)[0]
    limit=row[9]==2
    if mut!='overflow' and size and max(price,mark,0 if limit else trigger//10**8)*(size//100)>(2**64-1)//10:
        slot[:2]=bytes([109,0])
        return slot
    if blocked and (not limit or row[0]) and mut!='skip':
        dest[:3]=bytes([120,0,0])
        return dest
    if not limit:
        trigger//=10**8
    ref=mark if limit or mut=='mark' else trigger
    ratio=(float(price)/ref if ref else float('inf'))+neg
    accepted=key in keys and mut!='key'
    if p>abs(ratio) or (mut=='inclusive' and p==abs(ratio)):
        accepted=True
    elif one>p and ratio>0:
        edge=one/(one-p)+neg
        if edge>ratio or (mut!='strict' and edge==ratio):
            accepted=True
    if not accepted:
        out=dest if mut=='buffer' else slot
        struct.pack_into('<H',out,0,code[0x44883d7].operands[1].imm)
        struct.pack_into('<d',out,8,p*(1 if mut=='percent' else scale))
        return out
    struct.pack_into('<H',dest,0,code[0x517bf77].operands[1].imm)
    struct.pack_into('<QQQ',dest,8,int(size>=100),size//100,trigger)
    dest[32:34]=row[8:10]
    struct.pack_into('<QQ',dest,40,price,7)
    dest[56:59]=bytes([row[53]^1,row[54],row[36]])
    dest[59:75]=row[37:53]
    return dest

inputs,expected=bytearray(),bytearray()
controls=Counter()
counts=Counter()
identities=keys+[k[:j]+bytes([k[j]^1])+k[j+1:] for k in keys for j in range(20)]
def case(key,variant,price,mark,p,blocked,size):
    row=bytearray(56)
    struct.pack_into('<Q',row,0,variant if variant<2 else 200*10**8)
    row[9]=2 if variant<2 else variant-2
    struct.pack_into('<QQI',row,16,price*10**8,size,7)
    row[36:]=bytes([1,*range(1,17),variant%2,1,0])
    args=(row,key,mark,p,blocked)
    out=result(*args)
    counts[int.from_bytes(out[:2],'little')]+=1
    for m in ['overflow','skip','mark','key','inclusive','strict','buffer','percent']:
        controls[m]+=out!=result(*args,m)
    inputs.extend(row+key+struct.pack('<QdB',mark,p,blocked))
    expected.extend(out)

for k in identities:
    case(k,1,300,100,0.5,0,0)
for args in product([keys[0],bytes(20)],range(4),[50,99,100,101,199,200,201,400,401],
        [0,100,200,2**64-1],[0.,0.5,0.49999999999999994,0.5000000000000001,1.,-0.5,float('nan')],[0,1],[0,200]):
    case(*args)
actual=subprocess.run([sys.argv[1]],input=inputs,stdout=subprocess.PIPE,check=True).stdout
assert actual[:160]==b"".join(keys)
actual=actual[160:]
print('cases',len(inputs)//93,counts,'bytes',len(actual),'expected/actual',sha256(expected).hexdigest(),sha256(actual).hexdigest(),controls)
if expected!=actual:
    j=next(i for i,(x,y) in enumerate(zip(expected,actual)) if x!=y)
    print('first mismatch case,offset,expected,actual',j//112,j%112,expected[j],actual[j])
assert expected==actual and min(controls.values())>0
