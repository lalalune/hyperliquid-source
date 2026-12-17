"""Static #115 scalar projection. Only the independent Rust driver runs."""
import capstone as cs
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
for a,b in [(0x517b77f,0x517b784),(0x517bb8a,0x517bb8e),(0x517bd3c,0x517bd7d),
            (0x5a00e70,0x5a00fb1),(0x63efe40,0x63efeb1),(0x5a01110,0x5a0130b)]:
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

def target(a):
    i = code[a]
    return a+i.size+i.operands[-1].mem.disp

def constant(a):
    address = target(a)
    print(hex(address),data[address:address+8].hex())
    return struct.unpack_from('<d',data,address)[0]

assert imm(0x517bd5d)==0x5a00e70 and imm(0x5a00f53)==0x5a01110
assert target(0x5a00eb9)==0x64e1890
assert code[0x517bd79].mnemonic=='cmova' and code[0x5a00f8b].mnemonic=='cmove'
assert code[0x63efeb0].mnemonic=='ret'
fraction,one,bias=map(constant,[0x517bd4a,0x5a00ead,0x63efe50])
assert one==1 and bias.hex()=='0x1.fffffffffffffp-2'
assert constant(0x5a00e84).hex()=='-0x0.0p+0'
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

def tick(x,d):
    return min(caps[d],next((v for threshold,v in ladder if x<threshold),last))

cases = []
def basis(x,d,side,flag,price,mutation=None):
    if not flag & imm(0x517bd3c):
        return price
    subtract = side ^ (0 if mutation=='side' else imm(0x517bb8a))
    product = float(x)*(one-fraction if subtract else one+fraction)
    raw = max(1,int(product+(0 if mutation=='truncate' else bias)))
    step = tick(x if mutation=='old tick' else raw,d)
    quotient = raw//step
    if subtract and (mutation!='ceil' or raw%step):
        quotient += 1
    return max(price,quotient*step)

for d,side,flag in product(range(7),range(2),range(2)):
    scale = 10**(2+d)
    for x in sorted(set(range(1,32))|{j*10**e+k for e in range(4,16)
                        for j in (1,2,9,11) for k in (-10,-1,0,1,10)}):
        if x>10**15 or x*scale>=2**64 or x%tick(x,d):
            continue
        for price in (1,x):
            bound=basis(x,d,side,flag,price)
            for cap in (bound-1,bound):
                cases.append((x,d,side,flag,price,cap))
payload=b''.join(struct.pack('<QQQBBB',x*10**(2+d),p*10**(2+d),c,d,f,s)
                 for x,d,s,f,p,c in cases)
actual=subprocess.check_output([sys.argv[1]],input=payload)
def expected(mutation=None):
    for x,d,s,f,p,c in cases:
        slot=bytearray([0xbb])*112
        slot[:2]=b'\xa2\x01'
        if basis(x,d,s,f,p,mutation)>c:
            slot[:2]=b'\x6c\x00'
            slot[8:16]=struct.pack('<d',float(c)/1e6)
        yield slot
assert actual==b''.join(expected())
print('cap boundaries',len(cases),sha256(actual).hexdigest())
for mutation in ('side','truncate','old tick','ceil'):
    errors=sum(a!=b for a,b in zip(expected(),expected(mutation)))
    print(mutation,errors)
    assert errors
