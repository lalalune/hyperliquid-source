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
for a,b in [(0x517bdfb,0x517be1d),(0x517bf81,0x517bfd7),
            (0x5b00f70,0x5b0104f),(0x3d19870,0x3d19a91)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address == a
        print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str.rstrip() or "-")
        code[a] = i
        a += i.size
    assert a == b

def imm(a):
    op = code[a].operands[-1]
    assert op.type == cs.CS_OP_IMM
    return op.imm

def rip(a):
    i = code[a]
    op = i.operands[-1]
    assert op.mem.base == cs.x86.X86_REG_RIP
    return a + i.size + op.mem.disp

assert imm(0x517be0b) == 0x5b00f70 and imm(0x517be17) == 0x517bf81
for a,slot,target in [(0x5b00fe6,0x64e4e88,0x3d19870),(0x3d19895,0x64e5ae8,0x421a520),
                     (0x3d198f2,0x64e6dc0,0x3c43150)]:
    assert rip(a) == slot and struct.pack("<QQQ",slot,8,target) in data
    print("relative",hex(slot),hex(target))

def load(a,fmt):
    addr = rip(a)
    print(hex(addr),data[addr:addr+struct.calcsize(fmt)].hex())
    return struct.unpack_from(fmt,data,addr)

high = load(0x5b0100e,"<II")
bias = load(0x5b01016,"<dd")
unit, = load(0x5b0102a,"<d")
tiers = [load(a,"<QQ") for a in (0x3d199d5,0x3d199e1,0x3d199ed)]
assert [x for x,_ in tiers] == [imm(0x3d19a01),imm(0x3d199fd)+1,imm(0x3d199f9)+1]
mask = 2**64-1
def base(t,kind,threshold=tiers[0][0]):
    if kind in (0,2,3):
        t = 0
    if t > imm(0x3d199f9):
        return tiers[2][1]
    if t > imm(0x3d199fd):
        return tiers[1][1]
    return tiers[0][1] if t >= threshold else imm(0x3d19a05)

def product_cap(t,kind,special,w,threshold=10):
    factor = code[0x3d1989e].operands[1].mem.scale * special + 1
    return min(mask,base(t,kind,threshold)*factor*w)

def as_double(cap,divisor):
    # punpckldq, subpd, unpckhpd, addsd, divsd
    lo,hi = struct.unpack("<dd",struct.pack("<IIII",cap&0xffffffff,high[0],cap>>32,high[1]))
    return ((hi-bias[1])+(lo-bias[0]))/divisor

rows=[]
for t,k,s,w in product(range(256),range(6),range(2),[1,10,mask]):
    cap = product_cap(t,k,s,w)
    for price in (cap-1,cap,min(mask,cap+1)):
        rows.append((1,price,1,w,0,t,k,s))
for upper,basis,lots,cap in product([0,1,mask//10,mask//10+1,mask],
        [1,2,2**32,2**63-2,2**63-1,mask],
        [0,1,2,10,2**32,mask],[0,1,2**53+1,2**63-2,2**63+1025,mask]):
    rows.append((upper,basis,lots,10,cap,0,6,0))
actual = subprocess.check_output([sys.argv[1]],input=b''.join(struct.pack("<5QBBB",*r) for r in rows))

def project(first=imm(0x5b00f8b),second=imm(0x5b00fec),divisor=unit,
            offset=code[0x5b01037].operands[0].mem.disp,threshold=tiers[0][0],
            overflow=True,tag=imm(0x5b00fcf),strict=True):
    out = bytearray()
    for upper,basis,lots,w,cap,t,k,s in rows:
        image = bytearray(range(71,183))
        high,low = divmod(upper*lots,1<<64)
        if high or low>first:
            status = imm(0x5b00f9f)
            out.extend(bytes(45))
        else:
            if k != 6:
                cap = product_cap(t,k,s,w,threshold)
            out.extend(bytes([tag])+bytes(range(2,22))+struct.pack("<3Q",10234,w,cap))
            high,low = divmod(basis*lots,1<<64)
            if (high and overflow) or low>second or (low>cap if strict else low>=cap):
                status = imm(0x5b01032)
                struct.pack_into("<d",image,offset,as_double(cap,divisor))
            else:
                status = imm(0x5b0103e)
        struct.pack_into("<H",image,0,status)
        out.extend(image)
    return out
assert actual == project()
print("equal",len(rows),len(actual),Counter(struct.unpack_from("<H",actual,i)[0] for i in range(45,len(actual),157)))
for change in [dict(first=mask//10-1),dict(second=2**63-1),dict(divisor=unit+1),
               dict(offset=9),dict(threshold=11),dict(overflow=False),dict(tag=0),dict(strict=False)]:
    bad = project(**change)
    assert actual != bad
    print("detected",change,"first differing byte",next(i for i,(x,y) in enumerate(zip(actual,bad)) if x!=y))
