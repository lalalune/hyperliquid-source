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
for a,b in [(0x59318bc,0x59318c1),(0x517b760,0x517b968),(0x46aac00,0x46aae2e),
            (0x421a3c0,0x421a51b),(0x517b9cd,0x517b9d2),(0x5aed53a,0x5aed53f),
            (0x517bf77,0x517bf7c)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address == a
        code[a] = i
        if sys.argv[2]=='debug':
            print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
        a += i.size
    assert a == b,hex(a)

def imm(a):
    return code[a].operands[-1].imm

assert imm(0x59318bc)==0x517b760
for a,slot in [(0x517b7b3,0x64e5b38),(0x517b87a,0x64e6a80)]:
    i=code[a]
    assert i.address+i.size+i.disp==slot
assert imm(0x517b88c)==0x517b95e and imm(0x517b7ca)==0x517b851
parts=[]
for i in code.values():
    if i.mnemonic=='pcmpeqb':
        a=i.address+i.size+i.disp
        parts.append(data[a:a+16])
        print(hex(a),parts[-1].hex())
assert len(parts)==16 and all(not any(t[4:]) for t in parts[::2])
keys=[h+t[:4] for h,t in zip(parts[1::2],parts[::2])]
assert len(set(keys))==8
assert code[0x517b77c].disp==32 and code[0x517b791].disp==54
assert code[0x517b91e].disp==29
assert imm(0x46aad08)==0xd1b71759 and imm(0x46aad12)==45
width=imm(0x46aacdb)
assert width==imm(0x46aadc1)==10000
def project(row,user,precision,index,spot,mutation=''):
    slot=bytearray([0xdf])*112
    dest=bytearray([0xb4])*112
    k=2**64-1
    def finish(image,a,called=False):
        struct.pack_into('<H',image,0,imm(a))
        return image+struct.pack('<QB',k,called)
    x=struct.unpack_from('<I',row,32)[0]
    if x>imm(0x46aac17) or width<=x<imm(0x46aace3):
        k=x if x>imm(0x46aac17) else x+imm(0x46aaceb)
        return finish(dest,0x517b7d0) if spot else finish(slot,0x46aacf7)
    if x>=width and mutation!='offset':
        x+=imm(0x46aad01)
    d=(x*imm(0x46aad08))>>imm(0x46aad12)
    local=x-d*width
    if d>=2 or local>=[3,1][d]:
        struct.pack_into('<Q',slot,code[0x46aadfc].disp,x)
        return finish(dest if mutation=='copy' else slot,0x46aadf7)
    if not ((~int(user in keys)|row[54])&imm(0x517b88a)) and mutation!='restriction':
        return finish(dest,0x517b95e)
    if not d and index or precision>=imm(0x517b923):
        return bytes([0xe1 if not d and index else 0xe2])*112+struct.pack('<QB',k,False)
    if mutation!='slot':
        struct.pack_into('<QQ',slot,code[0x46aadda].disp,0,x)
    price=struct.unpack_from('<Q',row,16)[0]
    if not price or price%10**(precision+2):
        return finish(dest,0x517b9cd,True)
    if x!=2:
        return finish(slot,0x5aed53a,True)
    assert precision==6
    struct.pack_into('<QQQ',dest,8,1,1000000,0)
    dest[32:34]=row[8:10]
    struct.pack_into('<QQ',dest,40,12345678,x)
    dest[56:58]=bytes([1,row[54]])
    dest[58:75]=row[36:53]
    return finish(dest,0x517bf77,True)

payload=bytearray(b''.join(keys))
expected=bytearray()
counts=Counter()
controls=Counter()
users=keys+[bytes([k[0]^1])+k[1:] for k in keys]+[k[:-1]+bytes([k[-1]^1]) for k in keys]
for x,user,flag,(precision,index,price),spot in product(
        [0,1,2,3,9999,10000,109999,110000,110001,120000,99999999,100000000,2**32-1],
        users,[0,1],[(6,0,1234567800000000),(7,0,0),(6,1,0),(6,0,0),(5,0,10000000)],[0,1]):
    if x==2 and precision==5:
        continue
    row=bytearray(56)
    row[54]=flag
    row[9]=2
    struct.pack_into('<QQI',row,16,price,100000000,x)
    args=row,user,precision,index,spot
    result=project(*args)
    counts[hex(int.from_bytes(result[:2],'little'))]+=1
    for name in ['offset','slot','copy','restriction']:
        controls[name]+=project(*args,name)!=result
    payload+=row+user+bytes([precision,index,spot])
    expected+=result
actual=subprocess.run([sys.argv[1]],input=payload,stdout=subprocess.PIPE,check=True).stdout
assert len(actual)==len(expected)
for off in range(0,len(actual),121):
    assert actual[off:off+121]==expected[off:off+121],(off//121,actual[off:off+121].hex(),expected[off:off+121].hex())
assert all(controls.values())
print(sys.argv[2],len(actual)//121,counts,controls,sha256(actual).hexdigest())
