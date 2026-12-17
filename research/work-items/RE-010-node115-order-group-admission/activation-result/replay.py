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
for a,b in [(0x517b760,0x517b77f),(0x517b85b,0x517b875),
            (0x517bea6,0x517bed7),(0x55ff970,0x55ff9d4)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address == a
        code[a] = i
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str)
        a += i.size
    assert a == b

def imm(a):
    return code[a].operands[-1].imm

assert imm(0x517beb5)==0x55ff970
assert imm(0x517bec4)==imm(0x517bec8)==0x517bee0
assert imm(0x517bed2)==0x517b83c
assert [code[a].mnemonic for a in (0x55ff97d,0x55ff98b,0x55ff999,
        0x55ff9aa,0x55ff9ba,0x55ff9c9,0x55ff9d0)]==[
        "setl","setb","jae","jae","jb","cmovae","setae"]
assert [i.operands[-1].mem.disp for i in code.values()
        if i.address>=0x55ff970 and i.operands and i.operands[-1].type==cs.CS_OP_MEM
        ]==[96,40,0x4e04,100,0x4e08,104,0x4e0c,0x4d98,16]
assert code[0x517becf].operands[0].mem.disp==2
assert imm(0x517beac)==imm(0x517bec2)==imm(0x55ff9a1)
M=2**64-1
step=imm(0x55ff9bc)
assert imm(0x55ff9b3)&M == M+1-step

def oracle(a,b,x,t,c,v,s,mutation=''):
    # Signed comparison via sign-bit bias; SETB on second, JAE on last.
    for j in range(3):
        bias=1<<31 if j==(1 if mutation=='sign' else 0) else 0
        left,right=a[j]^bias,b[j]^bias
        if left!=right or j==2:
            break
    al=imm(0x55ff9a1)
    if left<right or t<c or (mutation=='strict' and t==c):
        sub=imm(0x55ff9b3)&M
        dx=(x-sub)&M
        if x>=sub and mutation!='wrap':
            dx=M
        al=int(t>=dx) if mutation!='edge' else int(t>dx)
    out=bytearray(i^0xab for i in range(112))
    if al!=imm(0x517bec2) and ((v^imm(0x517beac)) | s if mutation!='variant' else s):
        struct.pack_into('<HB',out,0,imm(0x517beca),al)
        if mutation=='tail':
            out[3]=0
    return out

pairs=[([0]*3,[0]*3)]
for j,(l,r) in product(range(3),[(0,1),(1,0),(2**31,1),(1,2**31)]):
    a,b=[0]*3,[0]*3
    a[j],b[j]=l,r
    if j<2:
        a[j+1],b[j+1]=r,l
    pairs.append((a,b))
inputs,expected=bytearray(),bytearray()
controls=Counter()
for (a,b),x,t,c,v,s in product(pairs,[0,M-step,M-step+1,M],
        [0,step-1,step,step+1,M-1,M],[0,step,M],[0,1,2],[0,1,4,255]):
    args=(a,b,x,t,c,v,s)
    inputs.extend(struct.pack('<6I3QBB',*a,*b,x,t,c,v,s))
    result=oracle(*args)
    expected.extend(result)
    for m in ['sign','strict','wrap','edge','variant','tail']:
        controls[m]+=result!=oracle(*args,m)
actual=subprocess.run([sys.argv[1]],input=inputs,stdout=subprocess.PIPE,check=True).stdout
print('cases',len(inputs)//50,'bytes',len(actual),'expected/actual',sha256(expected).hexdigest(),sha256(actual).hexdigest(),controls)
assert actual==expected and min(controls.values())>0
