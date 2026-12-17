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
for a,b in [(0x517b77f,0x517b784),(0x517ba93,0x517bae0),(0x517bb8a,0x517bb97),
            (0x517bc6a,0x517beb0),(0x517bed7,0x517bee0),(0x5a01110,0x5a0130b),
            (0x5b00f70,0x5b0104f)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address == a
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or "-")
        code[a] = i
        a += i.size
    assert a == b

def imm(a):
    op = code[a].operands[-1]
    assert op.type == cs.CS_OP_IMM
    return op.imm % 2**64

assert imm(0x517bc84)==imm(0x517be41)==0x5a01110
assert imm(0x517bd5d)==0x5a00e70 and imm(0x517be0b)==0x5b00f70
assert imm(0x517bc77)==0x517bcf4 and imm(0x517be39)==0x517be6f
assert imm(0x517bd31)==0x517be27 and imm(0x517be17)==0x517bf81
assert imm(0x517bd14)==imm(0x517be8b) and imm(0x517bd0b)==imm(0x517be82)
assert imm(0x517bd84)==imm(0x517bed7) and imm(0x517bcf9)==imm(0x517be6f)
assert code[0x517bd79].mnemonic=="cmova"
assert [code[a].operands[0].size for a in (0x517bca2,0x517bcde,0x517be5f,0x517be68)]==[8,4,8,4]
i = code[0x517bd4a]
addr = i.address+i.size+i.operands[-1].mem.disp
fraction = data[addr:addr+8]
print(hex(addr),fraction.hex())
# Tick ladder can stop at 10^6, the maximum metadata cap.
ladder = [(imm(a+5),imm(a)) for a in range(0x5a01111,0x5a0116b,18)]
ladder.append((imm(0x5a01177)<<imm(0x5a0116e),imm(0x5a01172)))
last = imm(0x5a0118a)
caps = []
for d in range(imm(0x5a0129f)):
    n = imm(0x5a012ab)-d
    caps.append((imm(0x5a012b8) if n&1 else 1)*(imm(0x5a012c8) if n&2 else 1)*
                (imm(0x5a012d8) if n&4 else 1))
assert max(caps)==last
print(ladder,last,caps)
def valid(x,d,maximum,delta):
    tick = next((v for threshold,v in ladder if x<threshold+delta),last)
    return x<=maximum and x%min(tick,caps[d])==0

prices = sorted({10**e+j for e in range(5,16) for j in (-1,0,1)} |
                {1,2**32-1,2**32,2**32+1,2**64-1})
cases = []
for x,d,k,side,asset in product(prices,range(7),range(3),range(2),[9999,10000,99899999,99900000]):
    for price,trig,lots,flag in [(x,100000,1,0),(1,x,1,1),(x,x,0,1)]:
        cases.append((asset,price,trig,lots,200,110000,2**63,d,flag,k,side))
for price,trig,lots,mark,bound,cap in product([100000,100001],[100000,100001,10**15],
        [0,1,2,2000],[200,2**63],[1,110000,2**63],[0,100000,109999,110000,220000]):
    cases.append((21,price,trig,lots,mark,bound,cap,0,1,0,0))
actual = subprocess.check_output([sys.argv[1]],input=b''.join(struct.pack("<7Q4B",*r) for r in cases))

def project(maximum=imm(0x517bc6a),delta=0,reason=imm(0x517bd1e),
            cutoff=imm(0x517be82),flip=imm(0x517bb8a),mask=imm(0x517bd3c),
            compare=True,use_mark=True):
    out = bytearray()
    for asset,px,trig,lots,mark,bound,cap,d,flag,k,side in cases:
        dest = bytearray([0x65])*112
        slot = bytearray([0x47])*112
        trace = bytes(25)
        called = 0
        ref = mark if k==2 else trig
        ok = False
        error = None
        if k!=2 and not valid(trig,d,maximum,delta):
            error = reason
        else:
            status = imm(0x5b0103e)
            if lots:
                basis = px
                if k!=2 and flag&mask:
                    trace = struct.pack("<QBQ",asset,side^flip,trig)+fraction
                    basis = max(px,bound) if compare else bound
                if max(px,ref,mark if use_mark else 0)*lots > imm(0x5b00f8b):
                    status = imm(0x5b00f9f)
                else:
                    called = 1
                    if basis*lots > min(cap,imm(0x5b00fec)):
                        status = imm(0x5b01032)
                        struct.pack_into("<d",slot,8,cap/1e6)
                struct.pack_into("<H",slot,0,status)
            if status!=imm(0x517be10):
                dest = slot
            elif valid(px,d,imm(0x517be27),delta):
                ok = True
                dest = slot
            else:
                error = 0
        if error is not None:
            external = asset if asset<=imm(0x517be6f) else asset+imm(0x517bed7) if asset<=cutoff else 0xffffffff
            struct.pack_into("<H",dest,0,imm(0x517be99))
            struct.pack_into("<IQ",dest,4,external,imm(0x517be8b)|error)
        out.extend(trace+struct.pack("<BBQ",called,ok,ref if ok else 0)+dest)
    return out
assert actual == project()
print("equal",len(cases),len(actual),Counter(actual[26::147]))
for change in [dict(maximum=10**15-1),dict(delta=2),dict(reason=8),dict(cutoff=99999999),
               dict(flip=0),dict(mask=0),dict(compare=False),dict(use_mark=False)]:
    bad = project(**change)
    assert actual!=bad
    print("detected",change,"first differing byte",next(i for i,(x,y) in enumerate(zip(actual,bad)) if x!=y))
