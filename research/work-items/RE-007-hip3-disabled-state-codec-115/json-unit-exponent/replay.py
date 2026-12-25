"""Static exponent paths. The captured ELF is read as data only."""
from pathlib import Path
import sys, struct, hashlib
here=Path(__file__).parent
sys.path.insert(0,str(here.parent/"json-unit-value"))
from replay import img, body, fde, compare

def rip(ins):
    return ins.address+ins.size+ins.disp

def bits(x):
    return int.from_bytes(struct.pack("<d",x),"little")

def inspect(caller, offsets, a):
    parent=body(caller)
    for off in offsets:
        ins=parent[caller+off]
        assert ins.mnemonic=="call" and ins.op_str==hex(a)
    c={k-a:v for k,v in body(a).items()}
    def imm(k):
        return c[k].operands[-1].imm
    assert [k for k,i in c.items() if i.op_str.startswith("qword ptr [rsi + 0x28],")]==[0x1c,0x4a,0x67,0xa0]
    for k,dest in [(0x54,0x1ec),(0x73,0x257),(0x9e,0xeb),(0xb4,0x236),(0xbe,0x236)]:
        assert imm(k)==a+dest
    assert c[0xbe].mnemonic=="ja" and c[0x111].mnemonic=="cmovo"
    assert [c[k].mnemonic for k in (0x178,0x19f,0x1e2)]==["divsd","mulsd","divsd"]
    assert imm(0x1fd)==imm(0x226) and imm(0x226) in fde
    print("error",hex(imm(0x226)),hex(fde[imm(0x226)]))
    assert c[0x251].mnemonic=="jmp" and c[0x23b].mnemonic=="sete"
    slot,table=rip(c[0x251]),rip(c[0x18e])
    rel=img.relative_addends([slot,table])
    print("relative",rel)
    helper=rel[slot][1]
    assert helper==0x5c525c0 and rel[table][1]==0x945558
    h={k-helper:v for k,v in body(helper).items()}
    assert [h[k].mnemonic for k in (8,12,15,19)]==["xor","or","cmp","jne"]
    assert h[19].op_str==hex(helper+0x73)
    assert h[0x40].op_str=="qword ptr [rsi + 0x28], rdi"
    sign=int.from_bytes(img.read(rip(h[0x5b]),8),"little")
    assert sign==int.from_bytes(img.read(rip(c[0x1c8]),8),"little")==1<<63
    assert h[0x73].operands[-1].imm==imm(0x215)
    count=imm(0x13f)
    raw=img.read(rel[table][1],8*count)
    print("powers",len(raw),hashlib.sha256(raw).hexdigest(),"negative zero",hex(rip(h[0x5b])),hex(sign))
    powers=struct.unpack(f"<{count}d",raw)
    assert img.read(rip(c[0x14a]),8)==raw[-8:]
    assert (rip(c[0x11a]),rip(c[0x122]))==(0x451210,0x450170)
    def model(case,consume=False,cut=0,drain=False):
        prefix,n,scale,suffix=case
        mask=sign if prefix.startswith("-") else 0
        i=len(prefix)+1
        dec=suffix.startswith(chr(imm(0x3e)))
        j=int(dec or suffix.startswith(chr(imm(0x38))))
        def error(k):
            return 3,imm(k),0,i+j
        if j==len(suffix):
            return error(0x1ec)
        x=(ord(suffix[j])+imm(0x6b))%256
        j+=1
        if x>=imm(0x6f):
            j-=consume
            return error(0x257)
        while j<len(suffix):
            d=(ord(suffix[j])+imm(0x96))%256
            if d>=imm(0x9a):
                break
            j+=1
            if x>imm(0xa4) and (x!=imm(0xad) or d>imm(0xba)+cut):
                zero=((int(not dec)^1)|int(n==0))==1
                if drain or zero:
                    while j<len(suffix) and suffix[j].isdigit():
                        j+=1
                return (0,mask,0,i+j) if zero else error(0x215)
            x=x*10+d
        power=max(-2**31,min(imm(0x109),scale+(-x if dec else x)))
        f=float(n)
        while abs(power)>=count and f:
            if power>=0:
                return error(0x215)
            f/=powers[-1]
            power+=imm(0x171)
        if f:
            f=f/powers[-power] if power<0 else f*powers[power]
            if bits(f)==0x7ff0000000000000:
                return error(0x215)
        return 0,bits(f)^mask,0,i+j
    return model

for caller,offsets,a in [(0x1d75ea0,[0x44,0x191],0x1d76760),
                         (0x3ef20f0,[0x44,0x191],0x3ef2820),
                         (0x5c52460,[0x55],0x5c515f0)]:
    model=inspect(caller,offsets,a)
    prefixes=[("0",0,0),("1",1,0),("2",2,0),("0.01",1,-2),("1.25",125,-2)]
    if caller==0x5c52460:
        prefixes=[("18446744073709551615.9",2**64-1,0),("1844674407370955161.599",2**64-1,-1)]
    endings=["","+","-","!","+x","--","0001}","-2147483647}"]
    endings.extend(str(k)+"}" for k in range(-330,312))
    endings.extend(s+str(k)+"88}" for s in ("","+","-") for k in range(2147483643,2147483653))
    cases=[(sgn+p,n,scale,end) for p,n,scale in prefixes for sgn in ("","-") for end in endings]
    results=[model(case) for case in cases]
    for mutation in [dict(consume=True),dict(cut=-1),dict(drain=True)]:
        errors=sum(model(x,**mutation)!=y for x,y in zip(cases,results))
        print(mutation,errors)
        assert errors
    inputs=[(p+("E" if i%2 else "e")+s).encode().hex() for i,(p,_,_,s) in enumerate(cases)]
    compare(inputs,["%d %d %d %d"%r for r in results],here/"probe.rs","dex-exp")
