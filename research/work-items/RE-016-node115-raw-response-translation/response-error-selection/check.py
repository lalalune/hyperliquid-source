"""Static selector replay with the prior sibling's ELF and rustc harness."""
from pathlib import Path
import itertools
import json
import runpy

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"response-result-selection/check.py"))
inspect, table, imm, ins, read, compare = (
    base[k] for k in ("inspect","table","imm","ins","read","compare"))
inspect([0x1751380,0x16fdf90,0x16fe920,0x1705900,0x16fe790,0x16fd260,
         0x17023b0,0x17061f0,0x5c4eae0],
        [(0x175140e,0x1751466),(0x16fdf90,0x16fe193),(0x16fe920,0x16fea12),
         (0x16feab0,0x16fed2e),(0x16fedea,0x16fee55),(0x16fef12,0x16fef92),
         (0x16ff05b,0x16ff122),(0x1705900,0x17059d4),(0x16fe790,0x16fe91b),
         (0x16fd260,0x16fd3e2),(0x16fd478,0x16fd545),(0x16fd550,0x16fd5d4),
         (0x16fd62c,0x16fd655),(0x16fd687,0x16fd6e7),(0x16fd798,0x16fd7bf),
         (0x17023b0,0x1702496),(0x1706401,0x1706427),(0x170656d,0x1706570),
         (0x5c4eca4,0x5c4ecac),(0x5c4ed28,0x5c4ed60)])
assert [imm(a) for a in (0x1751436,0x16fe0cf,0x16fe9b7,0x16fec0f,
    0x16fe9f1,0x16fec77,0x16fecff,0x16fee4e,0x16fd5ba,0x17023e6)] == [
    0x16fdf90,0x16fe920,0x1705900,0x1705900,0x16fe790,0x16fe790,0x16fd260,
    0x16fd260,0x16fd260,0x173ea10]
assert read(0x480c41,imm(0x1751453))==b"data did not match any variant of untagged enum JsonRpcResult"
assert table(0x47de30,22)[21]==0x16fdfb7
assert table(0x47dee4,4)[:2]==[0x16fe7bd,0x16fe873]
assert table(0x47e33c,8)[3::4]==[0x1705938,0x1705950]
assert imm(0x170641e).to_bytes(3,"little")==bytes([10,4,8])
assert ins[0x1705954].mnemonic=="movsxd" and imm(0x170595a)==0x170597d
assert imm(0x170656d)==imm(0x16feceb)==imm(0x16fee40)==18
assert imm(0x16fedf3)==2 and imm(0x16ff05b)==3 and imm(0x16ff11c)==0x16ff2d7
assert imm(0x16fecce)==0x16ff255
tags=table(0x47dcec,22)
assert [tags[x] for x in [0,4,8,10,12,13,18,20,21]]==[
    0x16fd35f,0x16fd2d0,0x16fd4d4,0x16fd497,0x16fd2d9,0x16fd478,0x16fd297,0x16fd4f9,0x16fd39d]
assert imm(0x16fd3dc)==0x16b5100
def word(site):
    return imm(site).to_bytes(4,"little")
keys=[word(0x16fe0a3)+bytes([imm(0x16fe0ae)]),word(0x16feb15),
      word(0x16fec4a)[:3]+word(0x16fec54),word(0x16feb21)]
assert keys==[b"error",b"code",b"message",b"data"]
limit=imm(0x170593c)
assert limit==2**31-1
def signed(n):
    return (n+2**31)%2**32-2**31
start=-ins[0x170240e].disp
cats={start+i:imm(a) for i,a in enumerate(table(0x47e0ec,imm(0x1702415)+1))}
cats[signed(imm(0x1702431))]=0
cats[signed(imm(0x170243f))]=imm(0x1702448)
print("category edges",cats)
assert cats=={-32603:6,-32602:5,-32601:3,-32600:2,-32700:0,-32007:1}
def encode(x):
    return json.dumps(x,separators=(",",":"),ensure_ascii=False)

def answer(code,text,data=None):
    if type(code)!=int or signed(code)!=code or type(text)!=str:
        return "mismatch"
    raw="" if data is None else encode(data).encode().hex()
    return f"{1 if raw else 2}/{cats.get(code,imm(0x170243a))}/{code}/{text.encode().hex()}/{raw}"

cases=[]
def add(child,expected):
    cases.append(('{"error":'+child+'}',expected))
codes=[*range(-33000,-31990),*range(-limit-4,-limit+4),*range(limit-4,limit+5),
       -(2**63),2**64-1,False,True,None,0.0,1.0,"1",{},[],0,1]
for n in codes:
    msg="λ\n"
    for data in (None,False,[None,True,-1,2**64-1,-0.0,1.25,"a\t"]):
        expected=answer(n,msg,data)
        add(encode([n,msg,data]),expected)
        add(encode(dict(message=msg,data=data,code=n)),expected)
    add(encode([n,msg]),answer(n,msg))
for fields in itertools.product(['"code":1','"message":""','"data":null','"extra":2'],repeat=4):
    names=[x.split(":")[0] for x in fields]
    valid=names.count('"code"')==names.count('"message"')==1 and names.count('"data"')<=1
    add("{"+",".join(fields)+"}",answer(1,"") if valid else "mismatch")
for token in ("[]","[1]",'[1,"",null,0]','[-0,""]','[1,1]','[1,null]','null','true','"x"'):
    add(token,"mismatch")
for token in ('[1,"",{}]','[1,"",[{}]]'):
    add(token,"object")
h="ab"*32
ok='{"error":[1,""]}'
cases.extend([(ok+" !","tail/"+str(len(ok)+1)),(ok[:-1]+',"error":0}',"mismatch"),
              (ok[:-1]+',"result":"'+h+'"}',"ok/"+h),
              (ok[:-1]+',"result":null}',answer(1,"")),
              (ok[:-1]+',"result":"'+h+'","result":"'+h+'"}',answer(1,"")),
              ('{"err\\u006fr":{"mess\\u0061ge":"\\u0000","cod\\u0065":0}}',answer(0,"\0")),
              (ok[:-1]+',}',"syntax")])
# Mutate every ASCII byte in each key against a non-null data carrier.
for i,key in enumerate(keys):
    for j,prior in enumerate(key):
        for c in range(128):
            if c==prior:
                continue
            changed=key[:j]+bytes([c])+key[j+1:]
            names=[x.decode() for x in keys]
            names[i]=changed.decode()
            e,k,m,d=names
            cases.append((encode({e:{k:1,m:"",d:True}}),answer(1,"") if i==3 else "mismatch"))
compare(here/"probe.rs",cases)
