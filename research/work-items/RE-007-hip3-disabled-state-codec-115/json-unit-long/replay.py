"""Static long integer CFG and differential, no captured execution."""
from pathlib import Path
import struct, sys, hashlib
here=Path(__file__).parent
sys.path.insert(0,str(here.parent/'json-unit-value'))
from replay import img, body, fde, compare

def slot(i):
    return i.address+i.size+i.disp

a=0x5c51b90
for caller,call in [(0x1d76380,0x1d7646d),(0x3ef2440,0x3ef252d)]:
    i=body(caller)[call]
    assert i.mnemonic=='call' and slot(i)==0x64e1340
rel=img.relative_addends([0x64e1340,0x64e1330,0x64e1338])
print(rel)
assert rel[0x64e1340][1]==a and fde[a]==0x5c51d67
c=body(a)
d=body(0x5c50e60)
h=body(0x5c52460)
e=body(0x5c515f0)
def imm(addr):
    return (c|d|h|e)[addr].operands[-1].imm
assert imm(0x5c51c46)==imm(0x5c524b5)==0x5c515f0
assert imm(0x5c51d26)==0x5c50e60
assert rel[slot(d[0x5c510a4])][1]==0x5c52460
assert imm(0x5c51bde)==0x5c51c25 and imm(0x5c51bfd)==0x5c51c22
assert imm(0x5c51c0e)==imm(0x5c51c17)==2
assert [imm(i) for i in (0x5c51c28,0x5c51c36,0x5c51c3b)]==list(b'.Ee')
assert imm(0x5c51bda)==imm(0x5c51bf9)+1==10
assert imm(0x5c5104e)==5 and imm(0x5c51059)==13
count=imm(0x5c51c7a)
raw=img.read(rel[slot(c[0x5c51cbe])][1],8*count)
powers=struct.unpack(f'<{count}d',raw)
print('powers',count,hashlib.sha256(raw).hexdigest())
assert count==309 and c[0x5c51cf2].op_str=='0x5c51d30'

def expect(case,drop=0,reset=False,skip=False):
    sign,prefix,tail,suffix=case
    n=int(prefix)
    scale=len(tail)-drop
    i=len(sign+prefix+tail)
    def error(code):
        return f'3 {code} 0 {i}'
    if suffix.startswith('.'):
        i+=1
        suffix=suffix[1:]
        if not suffix or not suffix[0].isdigit():
            return error(imm(0x5c51059 if suffix else 0x5c5104e))
        if reset:
            scale=0
        while suffix and suffix[0].isdigit():
            x=n*10+int(suffix[0])
            if x<2**64:
                n=x
                scale-=1
            else:
                if skip:
                    break
                while suffix and suffix[0].isdigit():
                    i+=1
                    suffix=suffix[1:]
                break
            i+=1
            suffix=suffix[1:]
    if suffix.startswith(('e','E')):
        scale+=int(suffix[1:-1])
        i+=len(suffix)-1
    f=float(n)
    if scale>=count:
        return error(14)
    while scale<=-count:
        f/=powers[-1]
        scale+=count-1
    f=f*powers[scale] if scale>=0 else f/powers[-scale]
    if f==float('inf'):
        return error(14)
    bits=int.from_bytes(struct.pack('<d',-f if sign else f),'little')
    return f'0 {bits} 0 {i}'

cases=[]
for n in [2**64//10,2*10**18,2**63,2**64-1]:
    for length in [1,2,3,4,17,288,289,290,308,309,310,611]:
        for suffix in ['','}',':','.', '.}', '.0}', '.599}', '.699}', '.999e-3}', '.01E+1}']+[
            f'e{k}}}' for k in (-999,-620,-340,-309,-1,0,1,288,289,290,308,309,-length)]:
            for sign in ('','-'):
                cases.append((sign,str(n),'6'+'9'*(length-1),suffix))
inputs=[''.join(x).encode().hex() for x in cases]
results=list(map(expect,cases))
for change in [dict(drop=1),dict(reset=True),dict(skip=True)]:
    errors=sum(expect(x,**change)!=y for x,y in zip(cases,results))
    print(change,errors)
    assert errors
for lines in (inputs,results):
    print(hashlib.sha256(('\n'.join(lines)+'\n').encode()).hexdigest())
compare(inputs,results,here.parent/'json-unit-exponent'/'probe.rs','dex-long')
