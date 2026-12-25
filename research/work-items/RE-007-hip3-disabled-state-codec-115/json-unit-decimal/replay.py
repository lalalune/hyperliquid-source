"""Static HIP-3 number paths. Execute only independent Rust."""
from pathlib import Path
import sys, struct, hashlib
here = Path(__file__).parent
sys.path.insert(0,str(here.parent/"json-unit-value"))
from replay import body, img, fde, compare

def relative(i):
    return i.address+i.size+i.disp

def bits(x):
    return int.from_bytes(struct.pack("<d",x),"little")

def check(a, caller, exp):
    x = body(caller)[caller+0x11a]
    assert x.mnemonic=="call" and x.op_str==hex(a)
    c = {k-a:v for k,v in body(a).items()}
    def imm(k):
        return c[k].operands[-1].imm
    assert imm(0x44)==imm(0x191)==exp and exp in fde
    for off,dest in [(0x18,0x65),(0x26,0xc9),(0x34,0x65),(0x6c,0x76),
                     (0x7c,0x168),(0x118,0x2d9),(0x122,0x2d9)]:
        assert imm(off)==a+dest
    assert c[0x79].mnemonic=="neg" and c[0x7c].mnemonic=="js"
    assert c[0x2c5].op_str=="esi, esi" and c[0x2c7].op_str=="qword ptr [rdi], rsi"
    assert c[0x2ca].op_str=="qword ptr [rdi + 8], rax"
    assert c[0x12c].op_str=="qword ptr [rsi + 0x28], r9"
    assert c[0x122].mnemonic=="ja" and c[0x113].mnemonic=="jbe"
    assert c[0x1d9].mnemonic=="jb" and c[0x284].mnemonic=="divsd"
    for off in [0x87,0x8f,0x1b0,0x1b8,0x1df,0x258]:
        addr=relative(c[off])
        print(hex(addr),img.read(addr,16).hex())
    assert relative(c[0x87])==relative(c[0x1b0])
    assert relative(c[0x8f])==relative(c[0x1b8])
    hi=struct.unpack("<II",img.read(relative(c[0x87]),8))
    bias=struct.unpack("<QQ",img.read(relative(c[0x8f]),16))
    sign=int.from_bytes(img.read(relative(c[0x258]),8),"little")
    assert sign==imm(0xa8) % 2**64
    table,slot=relative(c[0x21a]),relative(c[0x2e5])
    rel=img.relative_addends([table,slot])
    print("relative",rel)
    addr,helper=rel[table][1],rel[slot][1]
    assert addr==0x945558 and helper==0x5c52460
    h={k-helper:v for k,v in body(helper).items()}
    assert relative(h[0xca])==table and h[0x2f].op_str=="qword ptr [rsi + 0x28], r9"
    assert h[0x2d].mnemonic=="ja" and h[0x55].op_str=="0x5c515f0"
    assert not any(i.op_str.startswith(("rcx,","r8d,")) for k,i in h.items() if k<0x55)
    count=imm(0x1d3)
    raw=img.read(addr,8*count)
    print("powers",hex(addr),len(raw),hashlib.sha256(raw).hexdigest())
    assert raw==b"".join(struct.pack("<d",float(10**n)) for n in range(count))
    powers=struct.unpack(f"<{count}d",raw)
    step=imm(0x200)
    assert step==count-1 and img.read(relative(c[0x1df]),8)==raw[-8:]
    def convert(n):
        def lane(i):
            word=(hi[i]<<32)|((n>>(32*i))&0xffffffff)
            def double(x):
                return struct.unpack("<d",x.to_bytes(8,"little"))[0]
            return double(word)-double(bias[i])
        return lane(1)+lane(0)

    def model(s,zero=False,limit=0,advance=False):
        neg=s.startswith("-")
        j=int(neg)
        while j<len(s) and s[j].isdigit():
            j+=1
        n=int(s[:j].lstrip("-"))
        scale=0
        decimal=s[j:j+1]==chr(imm(0x23))
        if decimal:
            j+=1
            start=j
            while j<len(s) and (digit:=ord(s[j])+c[0x106].disp) in range(imm(0x10a)):
                if n>imm(0xda) and (n!=imm(0xda)+c[0xf6].disp or digit>imm(0x11e)+limit):
                    while j<len(s) and s[j].isdigit():
                        j+=1
                        scale-=advance
                    break
                n=10*n+digit
                scale-=1
                j+=1
            if j==start:
                return imm(0x27b),imm(0x15a if j==len(s) else 0x28e),0,j
        if j<len(s) and ord(s[j]) in (imm(0x2c),imm(0x31)):
            return 4,n,scale,j
        if not decimal:
            if not neg:
                return imm(0x65),n,0,j
            word=(-n)%2**64
            if word&sign or (zero and n==0):
                return imm(0x168),word,0,j
        f=convert(n)
        while -scale>=count and f:
            f/=powers[step]
            scale+=step
        if f:
            f/=powers[-scale]
        return 0,bits(f)^(sign if neg else 0),0,j
    return model

if __name__=="__main__":
    cases=[sgn+str(x)+suffix for sgn in ("","-") for x in
           (0,1,2**53+1,2**63-1,2**63,2**63+1,2**64-1,2**64//10)
           for suffix in ("","}",".",".!",".0",".5",".6",".59999e",".698E","e","E",".125 ")]
    cases.extend("-0."+"0"*n+"1}" for n in range(650))
    cases.extend("-"+str(2**63+n) for n in range(4097))
    for args in [(0x1d75ea0,0x1d76380,0x1d76760),(0x3ef20f0,0x3ef2440,0x3ef2820)]:
        model=check(*args)
        expected=[model(s) for s in cases]
        for change in [dict(zero=True),dict(limit=-1),dict(advance=True)]:
            errors=sum(model(s,**change)!=r for s,r in zip(cases,expected))
            print(change,errors)
            assert errors
        compare([s.encode().hex() for s in cases],["%d %d %d %d"%r for r in expected],here/"probe.rs","dex-decimal")
        # Locate the independent table by its mathematical sequence,
        # before comparing the two file-backed byte ranges.
        probe=Path("work/dex-decimal/probe").read_bytes()
        pattern=b"".join(struct.pack("<d",float("1e"+str(n))) for n in range(309))
        assert probe.count(pattern)==1
        pos=probe.index(pattern)
        built=probe[pos:pos+len(pattern)]
        target=img.read(0x945558,len(pattern))
        print("probe opt3 file",hex(pos),hashlib.sha256(built).hexdigest(),"equal",sum(x==y for x,y in zip(built,target)))
        assert built==target
        damaged=bytearray(built)
        damaged[-1]^=1
        assert damaged!=target
        print("last-byte corruption rejected")
