"""Static #115 operand projection. Execute the independent Rust driver only."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, pack_into
from subprocess import check_output
import sys
import capstone as cs

target = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(target).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", digest, sys.version, cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for a,b in [(0x59316ff,0x593174c),(0x5931791,0x593192c),(0x5931b38,0x5931c55),
            (0x593212c,0x593219c),(0x5932311,0x593233d),(0x59322e8,0x59322ec),
            (0x517b7d0,0x517b7d5),(0x517b9cd,0x517b9d2),(0x517bf1d,0x517bf7c),
            (0x46aadf7,0x46aae00)]:
    for ins in md.disasm(target[a-4096:b-4096],a):
        assert ins.address == a
        code[a] = ins
        if sys.argv[2]=='debug':
            print(hex(a),ins.bytes.hex(),ins.mnemonic,ins.op_str)
        a += ins.size
    assert a==b

def imm(a):
    op=code[a].operands[-1]
    assert op.type==cs.CS_OP_IMM
    return op.imm

def disp(a):
    return code[a].operands[-1].mem.disp

ok=imm(0x59318c6)
assert ok==imm(0x517bf77)==imm(0x5931741)
assert disp(0x5931727)==disp(0x59318a5)==disp(0x59318c1)==64
assert imm(0x5931737)==0x3bf0630 and imm(0x59318bc)==0x517b760
assert imm(0x59318cb)==0x5931b38 and imm(0x593183f)==0x59319c3
assert imm(0x5931822)==imm(0x5931be8)==56 and imm(0x593181e)==72
offset=disp(0x59318d1)-disp(0x59318a5)
assert offset==8
assert [disp(a) for a in (0x5932137,0x593214f)]==[48,40]
assert [code[a].operands[0].mem.disp for a in (0x5932168,0x5932172,0x593217b)]==[25,48,49]

def row(k):
    r=bytearray(56)
    trigger=k in "tuvw"
    r[9]=0 if trigger else 2
    r[53]=int(k in "tu")
    r[54]=2 if k=="!" else int(k in "tvw")
    asset={"s":10000,"m":9,"x":2,"w":1}.get(k,0)
    pack_into("<Q",r,0,12345678*10**8 if trigger else 0)
    pack_into("<QQI",r,16,0 if k=="z" else 12345678*10**8,100,asset)
    r[37:53]=bytes([ord(k)])*16
    return r

def project(mode,keys,seed,mut=""):
    slot=bytearray(seed)
    rows=[]
    visits=caps=0
    out=bytearray([170]*112)
    def result(image,tag=0):
        return bytes([visits,caps,tag])+image+(b"".join(rows) if 0<tag<128 else b"")
    if seed[:2]!=pack("<H",ok):
        return result(slot)
    for i,k in enumerate(keys):
        r=row(k)
        if r[disp(0x5931837)]==imm(0x593183d) and mut!="skip-stop":
            break
        visits+=1
        if k=="x":
            return result(out,128+i)
        if k in "zsm":
            if mut=="clear":
                slot=bytearray(seed)
            if k=="m":
                slot=bytearray([208+i]*112)
                pack_into("<Q",slot,8,9)
            pack_into("<H",slot,0,imm(dict(z=0x517b9cd,s=0x517b7d0,m=0x46aadf7)[k]))
            return result(slot,len(rows) if mut=="retain" else 0)
        caps+=10
        for va,value in [(0x517bf31,1),(0x517bf3a,1),(0x517bf43,12345678 if r[9]!=2 else 0),
                         (0x517bf4f,r[8]),(0x517bf57,r[9]),(0x517bf5a,12345678),
                         (0x517bf63,r[32]),(0x517bf67,r[53]^1),(0x517bf70,r[54]),
                         (0x517bf73,r[36]),(0x517bf2c,int.from_bytes(r[37:53],"little"))]:
            op=code[va].operands[0]
            slot[op.mem.disp:op.mem.disp+op.size]=value.to_bytes(op.size,"little")
        start=offset+(mut=="shift")
        rows.append(slot[start:start+72])
    def group():
        if not rows:
            return imm(0x5931c4c)
        if mode in (0,3):
            return ok
        first=rows[0]
        if mode==1 and first[25]!=2:
            return imm(0x59322e8)
        children=rows[int(mode==1):]
        for r in children:
            if r[25]==2:
                return imm(0x5932327)
            if r[48]!=first[48]^(mode==1):
                return imm(0x5932330)
            if r[49]!=1:
                return imm(0x5932339)
            if r[40:48]!=first[40:48]:
                return imm(0x5932189)
        return ok if (len(children)-1)%2**64<imm(0x5932314) else imm(0x593231e)
    status=group()
    pack_into("<H",out,0,status)
    if status==ok:
        out[8:96]=pack("<QQQQ",8,0x8888,len(rows),1<<63)+bytes(48)+pack("<II",mode,0)
    return result(out,len(rows) if status==ok else 0)

payload=bytearray()
expected=bytearray()
counts=Counter()
controls=Counter()
cases=[]
for mode,n in product(range(4),range(4)):
    for tup in product("ltuvwszmx!",repeat=n):
        keys="".join(tup)
        seed=pack("<H",ok)+bytes(range(2,112))
        if keys=="xxx":
            seed=pack("<H",0xb7)+seed[2:]
        payload+=pack("<BII",n,mode,0)+seed+b"".join(map(row,keys))
        ref=project(mode,keys,seed)
        cases.append((len(expected),mode,keys))
        expected+=ref
        counts[ref[3:5].hex()]+=1
        for mutation in ("clear","skip-stop","retain","shift"):
            controls[mutation]+=ref!=project(mode,keys,seed,mutation)
actual=check_output([sys.argv[1]],input=payload)
if actual!=expected:
    i=next((i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b),min(len(actual),len(expected)))
    raise ValueError(max(c for c in cases if c[0]<=i),i,actual[i:i+16].hex(),expected[i:i+16].hex())
assert min(controls.values())>0
print(sys.argv[2],len(cases),len(actual),sha256(actual).hexdigest(),dict(counts),dict(controls))
