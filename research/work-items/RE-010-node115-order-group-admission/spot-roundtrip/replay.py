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
for a,b in [(0x46aa570,0x46aa753),(0x46aac00,0x46aae2e),(0x3c07600,0x3c077a0),
            (0x3c087b0,0x3c08902),(0x517b7b3,0x517b7d7)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address==a
        code[a]=i
        if sys.argv[2]=='debug':
            print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
        a+=i.size
    assert a==b

def imm(a):
    return code[a].operands[-1].imm

for a,slot in [(0x46aa5af,0x64e4ec8),(0x46aac6f,0x64e5a60),(0x517b7b3,0x64e5b38)]:
    i=code[a]
    assert a+i.size+i.disp==slot
assert imm(0x46aac29)==0x46aa570
assert imm(0x46aa5eb)==1 and imm(0x46aa5f5)==32
assert [code[a].disp for a in [0x46aa6d3,0x46aa6e9,0x46aa6f7,0x3c0884b,0x3c088ac]]==[
    24,96,88,24,56]
assert imm(0x46aa6e2)==344 and imm(0x46aa6ee)==1
assert imm(0x46aac7d)==2 and imm(0x46aacc3)==0x46aacf7
assert code[0x46aa5bb].mnemonic=='sete' and imm(0x3c07680)==1
base=imm(0x46aa583)
assert base==imm(0x46aacb2)==100000000
max64=(1<<64)-1

def project(x,id_,left,right,first,mode,link,excluded,mutation=''):
    markets=[2,first]
    pair={id_:[left,right],max64:[first,first]}
    def result(m=max64):
        index=struct.pack('<Q',m)
        if m==max64:
            return index+struct.pack('<H',imm(0x46aacf7))+bytes([0xdf])*110
        if m>max64-3:
            return index+bytes([0xa0+max64-m])*112
        return index+struct.pack('<H',imm(0x517b7d0))+bytes([0xb4])*110
    if x<base:
        m=x+imm(0x46aaceb)
        if m>=len(markets):
            return result()
        token=markets[m]
        tag=0
        if token==first:
            if excluded and mutation!='excluded':
                tag=1
            elif link:
                tag=1 if link==2 else 2
        if tag and not (mutation=='dangling' and tag==1 and not excluded):
            return result()
    else:
        n=x+imm(0x46aa5c3)
        q=(n*(imm(0x46aa5ca)&max64))>>(64+imm(0x46aa5da))
        side=n-10*q
        if side>1 or q not in pair:
            return result()
        t=pair[q][side]
        if t>=3:
            return result(max64-1)
        references=[[[],[1],[1,0],[2]][mode],[0],[1]][t]
        if len(references)!=1 and not (mutation=='many' and references):
            return result()
        m=references[0]
        if m>=len(markets):
            return result(max64-2)
        token=markets[m]
    reverse=m
    if token==first and link:
        owner=[None,id_,id_+1,max64][link]
        if owner in pair and token in pair[owner]:
            side=pair[owner].index(token)
            reverse=min(max64,owner*imm(0x46aac83)+side+base)
    expected=x if x>=base else x+imm(0x46aaceb)
    return result(m if reverse==expected or mutation=='reverse' else max64)

payload,expected=bytearray(),bytearray()
counts,controls=Counter(),Counter()
for args in product([10000,10001,10002,109999,base,base+1,base+2,base+70,base+71,
                     4294967290,4294967291,4294967295],
                    [0,7,419496729],[0,1,3],[0,2,3],[0,1,2],range(4),range(4),range(2)):
    payload+=struct.pack('<II6B',*args)
    value=project(*args)
    expected+=value
    counts[value[8:10].hex()]+=1
    for name in ['excluded','dangling','many','reverse']:
        controls[name]+=value!=project(*args,name)
actual=subprocess.run([sys.argv[1]],input=payload,stdout=subprocess.PIPE,check=True).stdout
assert len(expected)==len(actual)
for off in range(0,len(actual),120):
    i=off//120
    assert actual[off:off+120]==expected[off:off+120],(i,payload[i*14:i*14+14].hex(),
        actual[off:off+10].hex(),expected[off:off+10].hex())
assert all(controls.values())
print(sys.argv[2],len(actual)//120,dict(counts),dict(controls),sha256(actual).hexdigest())
