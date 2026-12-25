"""RE-011 #3922. Reuse the packet's indexed FDE and expected-type checks."""
from pathlib import Path
import runpy
import struct
import subprocess as sp

here=Path(__file__).resolve().parent
ctx=runpy.run_path(str(here.parent/"expected-response/check.py"))
inspect,ins,rip,relocation,read_va,data=[ctx[k] for k in
    ("inspect","ins","rip","relocation","read_va","data")]
inspect([0x5c55110,0x5c4f380,0x16896b0],
        [(0x5c55110,0x5c55148),(0x5c551ac,0x5c551d0),
         (0x5c4f380,0x5c4f3ce),(0x5c4f607,0x5c4f624),(0x16896b0,0x1689700)])
for pc in [0x17006e7,0x1700785,0x1700863,0x17008c3,0x1700939,0x17009a1]:
    i=ins[pc]
    print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
assert relocation(0x5c54bf8)==0x5c55110
assert relocation(0x5c551c2)==0x5c4f380
assert relocation(0x5c4f3a9)==0x16896b0
assert ins[0x17009a1].operands[0].imm==0x173ed60

def table(pc,index):
    base=rip(pc)
    raw=read_va(data,base+index*4,4)
    dest=base+struct.unpack("<i",raw)[0]
    print(hex(base),index,raw.hex(),hex(dest))
    return dest

for token,entry,store,tag in [
        ("[",0x1700936,0x1700939,10),("n",0x170086b,0x17008c3,7),
        ("t",0x17007f7,0x1700863,256),("f",0x17006f8,0x1700785,0)]:
    assert table(0x17006e7,ord(token)-91)==entry
    assert ins[store].operands[-1].imm==tag
assert ins[0x5c5511f].operands[-1].imm==7
assert table(0x5c4f387,10)==0x5c4f607
assert table(0x5c4f387,0)==0x5c4f397

def literal(pc,n):
    raw=read_va(data,rip(pc),n)
    print(hex(rip(pc)),raw.hex(),raw)
    return raw.decode('latin1')

def template(pc,n):
    raw=literal(pc,n)
    pieces=[]
    while raw!="\0":
        count=ord(raw[0])
        assert 0<count<128
        pieces.append(raw[1:count+1])
        raw=raw[count+1:]
        if raw.startswith("\xc0"):
            pieces.append("{}")
            raw=raw[1:]
    return "".join(pieces)

def value(pc):
    return literal(pc,ins[pc+7].operands[-1].imm)

assert ins[0x16896b6].operands[0].imm==0x16896cd
boolean=template(0x5c4f3bc,14)
outer=template(0x5c54c18,30)
expected=value(0x174c77b)
messages=[outer.format(actual,expected) for actual in (
    value(0x5c4f612),value(0x5c55133),
    boolean.format(value(0x16896b8)),boolean.format(value(0x16896cd)))]
assert len(set(messages))==4
print(messages)
for profile in ["debug","release"]:
    args=["cargo","test","--locked","--offline","--quiet","--manifest-path",
          "src/node115-raw-response-translation/Cargo.toml"]
    if profile=="release":
        args.append("--release")
    result=sp.run(args+["outer_type_messages","--","--nocapture"],check=True,
                  capture_output=True,text=True)
    rows=[s[4:] for s in result.stdout.splitlines() if s.startswith("RPC ")]
    print(profile,rows)
    assert rows==messages
    for k,row in enumerate(rows):
        assert row!=messages[(k+1)%4] and row!=messages[k][:-1]
    print("4 matches, 4 swapped and 4 truncated controls rejected")
