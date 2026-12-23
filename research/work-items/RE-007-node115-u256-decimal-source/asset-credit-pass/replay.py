"""RE-004 #3908. Validate three caller setups and the composed asset loop."""
from pathlib import Path
import hashlib
import subprocess as sp
import tempfile
import capstone

p = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
sha = hashlib.sha256(b).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", sha, capstone.__version__, sp.check_output(["rustc","-V"],text=True).strip())
frames = sp.check_output(["readelf","-wf",target],text=True).splitlines()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def cut(start,end):
    code = b[start-4096:end-4096]
    ins = list(md.disasm(code,start))
    assert sum(i.size for i in ins)==len(code)
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return ins

import struct
import math

def constant(i):
    addr=i.address+i.size+i.disp
    data=b[addr:addr+8]
    val=struct.unpack("<d",data)[0]
    print(hex(addr),data.hex(),val)
    return val

for base,start,end,div,emit,loop,stop,pending,last in [
    (0x2c71eb0,0x2c734d6,0x2c73532,0x2c7366a,0x2c736ae,0x2c736e0,0x2c738de,0x2c73b0c,0x2c73b96),
    (0x5486720,0x5487f10,0x5487f6a,0x548809e,0x54880e5,0x5488110,0x5488313,0x5488538,0x5488572),
    (0x54897e0,0x548b041,0x548b0a5,0x548b1e2,0x548b229,0x548b250,0x548b453,0x548b678,0x548b6b2),
]:
    frame,=(s for s in frames if f"pc={base:016x}.." in s)
    print(frame)
    assert base<start<last<=int(frame.split("..")[1],16)
    setup=cut(start,end)
    assert setup[0].disp==0x60 and setup[2].disp==0x6c and setup[3].mnemonic=="jge"
    assert [i.mnemonic for i in setup[-8:]]==[
        "movsd","addsd","xorpd","maxsd","movzx","movsd","minsd","movsd"]
    delta=constant(setup[-7])
    ceiling=constant(setup[-3])
    prep=cut(div,emit)
    assert prep[1].mnemonic=="divsd" and prep[0].disp==setup[-1].disp
    divisor=constant(prep[1])
    assert (delta,ceiling,divisor)==(-0.000085,0.1,365.25)
    code=cut(emit,stop)
    tail=cut(pending,last)
    assert tail[-1].op_str==hex(loop)
    assert sum(i.disp==0x40 and i.op_str.endswith(", 0") for i in tail)==2
    assert sum(i.op_str=="edx, dword ptr [rsp + 0x18]" for i in code)==2
    assert any(i.op_str=="r14d, byte ptr [rdx + 0x98]" for i in code)
    assert any(i.mnemonic=="imul" and i.op_str.endswith("0x158") for i in code)
    assert any(i.mnemonic=="mulsd" and i.disp==prep[2].disp for i in code)

def bits(v):
    return struct.unpack("<Q",struct.pack("<d",v))[0]

day=100*16+b[0x46be3b]
prior=(-8192+365*16+b[0x46be3b+399]) & 0xffffffff
cap=(1<<64)-1
inputs=[]
expected=[]
early=late=carry_count=wrong_div=wrong_forward=0
rates=[None,math.nan,-math.inf,math.inf,-1.,0.,-delta,math.nextafter(-delta,1.),
       0.0037,0.1,ceiling-delta,math.nextafter(ceiling-delta,0.),0.5]
for rate in rates:
    for mode in (2,3):
        threshold,count=(3,2) if mode==2 else (38,30)
        for n in (0,1,2,3,31,32,37,38,63,64):
            for tree in (0,1):
                for scenario in range(9):
                    prev=[day,day+16,prior][min(scenario,2)]
                    hit=int(scenario==8 and n>0)
                    flag=0 if scenario==5 else 255
                    kind={2:1,3:2,4:3}.get(scenario,0)
                    pending=cap if scenario==7 else n%2
                    amount=9_100_000_000_000_001_239
                    args=[day,prev,mode,int(rate is not None),bits(rate or 0.),n,hit,flag,kind,pending,amount,tree]
                    inputs.append(" ".join(map(str,args)))
                    if prev!=prior:
                        expected.append("skip")
                        continue
                    pairs=[(day-16*(n-i-hit),cap if i+hit==n else i+2) for i in range(n)]
                    calls=int(kind!=1)
                    row=(0,0,0,0,0)
                    total=carries=0
                    storage=tree
                    if not kind:
                        w=rate+delta if rate is not None else 0.
                        w=min(w,ceiling) if w>0 else 0.
                        raw=amount//10
                        adj=int(float(raw)*(w/divisor))
                        wrong_div+=adj!=int(float(raw)*(w/365))
                        wrong_forward+=bits(w)!=bits(w/divisor)
                        row=(day,raw,bits(w),adj,flag)
                        if flag:
                            storage=int(n>=32 and (tree or (n>=64 and not hit)))
                            if hit:
                                carries+=adj>0
                            else:
                                pairs.append((day,adj))
                            total,pending=pending,0
                            late+=len(pairs)==64 and not storage
                            if len(pairs)>=threshold:
                                early+=n<threshold
                                for _,v in pairs[:count]:
                                    carries+=total+v>cap
                                    total=min(cap,total+v)
                                pairs=pairs[count:]
                                storage*=len(pairs)>=32
                    carry_count+=carries
                    out=(3,total) if total else (0,0)
                    expected.append(f"{calls} {row} {out} {pending} {carries} {storage} {pairs}")
assert min(early,late,carry_count,wrong_div,wrong_forward)>0
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe=tmp+"/check"
        sp.run(["rustc","--edition=2024","-Copt-level="+opt,p/"check.rs","-o",exe],check=True)
        rows=sp.check_output([exe],input="\n".join(inputs),text=True).splitlines()
        assert len(rows)==len(expected)
        for i,(got,want) in enumerate(zip(rows,expected)):
            assert got==want,(inputs[i],got,want)
        print("opt",opt,"matched",len(rows),"threshold crossed",early,"carries",carry_count,
              "365 mutant",wrong_div,"forward divided mutant",wrong_forward)
