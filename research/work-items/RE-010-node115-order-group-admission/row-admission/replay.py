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
for a,b in [(0x517b85b,0x517b86c),(0x517b92c,0x517bfd7),(0x593d920,0x593da30),(0x5aed530,0x5aed554),
            (0x5b01032,0x5b01043),(0x44883d7,0x44883e3)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address == a
        code[a] = i
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
        a += i.size
    assert a == b,hex(a)

def imm(a):
    return code[a].operands[-1].imm

def store(a):
    op=code[a].operands[0]
    assert code[a].mnemonic.startswith('mov') and op.type==cs.CS_OP_MEM
    return op.mem.disp-96,op.size

assert [imm(i) for i in [0x517ba7e,0x517bb28,0x517bd5d,0x517be0b]]==[
    0x593d920,0x5aed4a0,0x5a00e70,0x5b00f70]
assert [imm(i) for i in (0x517bb34,0x517be17,0x517bf1b)]==[0x517bf81]*3
assert imm(0x517ba8d)==0x517bbe7
assert [code[a].operands[-1].mem.disp for a in
    [0x517ba6e,0x517bb0b,0x517bdfb,0x517beed]]==[96]*4
assert code[0x517b863].operands[1].mem.disp==1 and imm(0x517ba98)==56
assert store(0x517baa1)==(8,1) and store(0x517baa5)==(0,8)
assert store(0x517bb49)==(0,16)
assert code[0x593d9fa].operands[0].mem.disp==8
print('shared helper address rsp+0x60, trigger and client stores verified')

def project(row,halt,blocked,cap,mutation=''):
    dest=bytearray([0xb4])*112
    slot=bytearray([0xdf])*112
    weight=0
    def finish(image,addr):
        struct.pack_into('<H',image,0,imm(addr))
        return image+bytes([weight])
    raw=struct.unpack_from('<Q',row)[0]
    price,size=struct.unpack_from('<QQ',row,16)
    price,rem=divmod(price,10**8)
    if not price or rem:
        return finish(dest,0x517b9cd)
    lots,rem=divmod(size,100)
    if rem:
        return finish(dest,0x517ba25)
    limit=row[9]==2
    ref=12345678
    if not limit:
        ref,rem=divmod(raw,10**8)
        if not ref or rem:
            return finish(dest if mutation=='local' else slot,0x593d99c)
        struct.pack_into('<Q',slot,8,ref)
        for addr,value in [(0x517baa1,row[8]),(0x517baa5,ref)]:
            if mutation==hex(addr):
                continue
            start,n=store(addr)
            slot[start:start+n]=value.to_bytes(n,'little')
    if not lots and not row[54]:
        return finish(slot,0x5aed530)
    if halt:
        return finish(slot,0x5aed53a)
    if row[36]:
        if not any(row[37:53]):
            return finish(dest,0x517bca7)
        if mutation!='client':
            slot[:16]=row[37:53]
    if limit and raw==4:
        return finish(dest,0x517bccf)
    if lots:
        weight=1 if limit and raw in (1,3) else 10
        basis=price
        if not limit and row[8]:
            # Exact scalar outcomes for 12345678, unit tick, 0.1.
            basis=max(price,13580246 if row[53] else 11111111)
        if basis*lots>cap:
            struct.pack_into('<d',slot,8,cap/1e6)
            return finish(slot,0x5b01032)
    if blocked and (not limit or raw):
        dest[2]=0
        return finish(dest,0x517beca)
    if price*2<=ref or price>ref*2:
        struct.pack_into('<d',slot,8,50.)
        return finish(slot,0x44883d7)
    struct.pack_into('<QQQ',dest,8,int(bool(lots)),lots,raw if limit else ref)
    dest[32:34]=row[8:10]
    struct.pack_into('<QQ',dest,40,price,7)
    dest[56:58]=bytes([row[53]^1,row[54]])
    dest[58:75]=row[36:53]
    return finish(dest,0x517bf77)

payload,expected=bytearray(),bytearray()
controls=Counter()
statuses=Counter()
for variant,price,size,client,side,halt,blocked,cap in product(
    range(7),[1,12345678,25000000,0],[0,1,100,200],range(3),range(2),
    range(2),range(2),[11111110,13580245,50000000]):
    row=bytearray(56)
    struct.pack_into('<Q',row,0,variant if variant<5 else 12345678*10**8+(variant==6))
    row[8:10]=bytes([int(variant>=5),2 if variant<5 else side])
    struct.pack_into('<QQ',row,16,price*10**8,size)
    row[36]=int(client!=0)
    if client==2:
        row[37:53]=bytes(range(1,17))
    row[53]=side
    row[54]=side
    payload+=row+struct.pack('<BBQ',halt,blocked,cap)
    out=project(row,halt,blocked,cap)
    statuses[hex(int.from_bytes(out[:2],'little'))]+=1
    expected+=out
    for m in ['local','0x517baa1','0x517baa5','client']:
        controls[m]+=out!=project(row,halt,blocked,cap,m)
actual=subprocess.check_output([sys.argv[1]],input=payload)
print(statuses,controls,len(actual)//113,sha256(actual).hexdigest())
assert all(controls.values())
if actual!=expected:
    n=next(i//113 for i,(x,y) in enumerate(zip(actual,expected)) if x!=y)
    raise AssertionError((n,payload[n*66:n*66+66].hex(),actual[n*113:n*113+24].hex(),expected[n*113:n*113+24].hex()))
