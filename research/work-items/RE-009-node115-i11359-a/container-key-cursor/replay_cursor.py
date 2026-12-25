# SPDX-License-Identifier: MIT
"""Static #115 caller edges and offline probe of unread input and remaining depth."""
import sys
from pathlib import Path
from collections import Counter
import subprocess

sys.path.insert(0,str(Path(__file__).resolve().parent.parent / "marker-continuation"))
from replay import body, code, data, expect, record, struct, hashlib

body(0x26a3610,0x26a392c)
body(0x1b44f30,0x1b463a7)
for lo,hi in [(0x26a3892,0x26a38af),(0x1b45024,0x1b45039),(0x1b45085,0x1b450a9),
              (0x1b4511d,0x1b451d7),(0x1b45211,0x1b452ce),(0x1b45346,0x1b45373),
              (0x1b453ba,0x1b453e7),(0x1b4557f,0x1b455b1),(0x1b45648,0x1b456c8),
              (0x1b45751,0x1b45846),(0x1b45eea,0x1b45ef2),(0x1b45f39,0x1b45f79),
              (0x1b45fcd,0x1b46029),(0x1b4607c,0x1b460aa),(0x1b460f0,0x1b4612a)]:
    for a,i in code.items():
        if lo<=a<hi:
            record(i)
expect(0x26a3897,"mov word ptr [rsp + 0x42], 0x20")
expect(0x26a38aa,"call 0x1b44f30")
expect(0x1b452ab,"jne 0x1b45f39")
expect(0x1b456c2,"jne 0x1b45f39")
expect(0x1b45f5b,"jmp 0x1b45fd5")
expect(0x1b45821,"inc eax")
expect(0x1b45823,"mov word ptr [r14 + 0x22], ax")
expect(0x1b451c6,"jne 0x1b45fd5")
expect(0x1b460a5,"jmp 0x1b45024")
for a in [0x1b45274,0x1b4568b,0x1b457de]:
    expect(a,"je 0x1b45eea")
for a,dest in [(0x1b45291,0x22af980),(0x1b456a8,0x22b05d0),(0x1b4580d,0x22ae730)]:
    expect(a,"call "+hex(dest))

def branch(base,index):
    k = base+4*index
    addr = base+struct.unpack_from("<i",data,k)[0]
    print(hex(k),data[k:k+4].hex(),hex(addr))
    assert addr in code
    return addr

headers = {}
for m,va,w in [(128,0x1b4525a,0),(144,0x1b452c5,0),(220,0x1b45648,2),
               (221,0x1b45346,4),(222,0x1b4557f,2),(223,0x1b453ba,4)]:
    assert branch(0x578718,m)==va
    for marker in range(m,m+(1 if w else 16)):
        headers[marker]=(w,False)
for m,va,w in zip([199,200,201,212,213,214,215,216],
                  [0x1b45233,0x1b45780,0x1b45758,0x1b457ae,0x1b457bc,0x1b45751,
                   0x1b457b5,0x1b457c3],[1,2,4,0,0,0,0,0]):
    assert branch(0x578718,m)==0x1b45211
    assert branch(0x578a9c,m-199)==va
    headers[m]=(w,True)

cases = {}
for marker,(width,ext) in headers.items():
    counts = [0] if not width else [0,1,2,1<<(8*width-1),(1<<(8*width))-1]
    for count in counts:
        header = bytes([marker])+count.to_bytes(width,"big")
        for prefix,path in [('81',''),('82a17800','TS'),('82a865786368616e67652a','TC')]:
            for budget in [2,3,32]:
                def add(wire,tag,tail):
                    key = f"{budget} {prefix}{wire.hex()}"
                    result = f"{path}/{tag}/{tail}"
                    assert cases.setdefault(key,result)==result
                for n in range(1,len(header)):
                    add(header[:n],1,"end")
                tag = 8 if budget==2 else 6
                left = budget-2+int(ext and tag==6)
                add(header,tag,"end")
                add(header+b'\xc1\x2a',tag,"reserved")
                for n in sorted({0,1,max(0,left-1),left,left+1}):
                    # No second container read when the first exhausted depth.
                    if left or not n:
                        add(header+b'\x91'*n+b'\x01\xc1',tag,"ok" if not n or n<left else "depth")

inputs = "".join(k+"\n" for k in cases)
binary = Path(sys.argv[1])
out = subprocess.check_output([binary],input=inputs,text=True)
lines = out.splitlines()
assert len(lines)==len(cases)
trace = []
for (k,want),got in zip(cases.items(),lines):
    assert got==want,(k,want,got)
    trace.append(k+" "+got+"\n")
(binary.parent/"cases.log").write_text("".join(trace))
for r in trace:
    if r.startswith(("32 8180","32 81d4","2 81c9","3 81dc0000")):
        print(r,end="")
for before,after in [("32 8180","32 81d4"),("32 8180","32 8190")]:
    suffix = "91"*30+"01c1"
    assert cases[before+suffix]=="/6/depth"
    assert cases[after+suffix]==("/6/ok" if after.endswith("d4") else "/6/depth")
print("30-level witness distinguishes extension restoration from map and array")
print("headers",len(headers),"passed",len(lines),Counter(x.split('/')[1] for x in lines))
print("inputs/results",*(hashlib.sha256(x.encode()).hexdigest() for x in (inputs,out)))
