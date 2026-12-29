# SPDX-License-Identifier: MIT
"""Offline #115 key branch and identifier checks."""
import sys
import subprocess
import hashlib
import struct
from collections import Counter
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"marker-continuation"))
from replay import body, code, cs, data, expect, record, target

if not __debug__:
    raise RuntimeError("assertions required")
binary=Path(sys.argv[1])
outer=body(0x1b44f30,0x1b463a7)
for i in outer:
    if any(a<=i.address<b for a,b in [
        (0x1b45186,0x1b451a6),(0x1b452f2,0x1b45346),(0x1b45373,0x1b453ba),
        (0x1b453e7,0x1b45517),(0x1b455b1,0x1b45648),(0x1b45f5d,0x1b45f79),
        (0x1b45fbf,0x1b45fd5)]):
        record(i)
base=0x578718
for m,dest in zip([160,217,218,219,196,197,198],
                  [0x1b45418,0x1b45396,0x1b45315,0x1b452f2,0x1b455b1,0x1b453e7,0x1b45373]):
    pos=base+4*m
    raw=data[pos:pos+4]
    assert base+struct.unpack("<i",raw)[0]==dest and dest in code
    print(hex(m),hex(pos),raw.hex(),hex(dest))

def output(*args):
    return subprocess.check_output(args,text=True)

call=code[0x1b45449]
slot=call.address+call.size+call.operands[0].mem.disp
[rel]=[r for r in output("readelf","-rW",target).splitlines()
       if len(p:=r.split())==4 and p[2]=="R_X86_64_RELATIVE" and int(p[0],16)==slot]
print(rel.strip())
assert slot==0x64dfca8 and int(rel.split()[3],16)==0x16815e0
body(0x16815e0,0x16817d7)
expect(0x1b45457,"jne 0x1b454c4")
expect(0x1b454c2,"jmp 0x1b454ee")
expect(0x1b45643,"jmp 0x1b454ee")
expect(0x1b454f6,"jne 0x1b46138")
expect(0x1b45512,"call 0x199ce60")
expect(0x1b451e7,"call 0x19ccaf0")
name=bytes(code[0x1b454db].bytes[2:])
assert name==b"exchange"
for start,end in [(0x1b45463,0x1b454c2),(0x1b455f4,0x1b45643)]:
    checks=[i for i in outer if start<=i.address<end]
    assert len(checks)==16
    for n,(cmp,jump) in enumerate(zip(checks[::2],checks[1::2])):
        assert cmp.mnemonic=="cmp" and cmp.operands[0].mem.disp==n and cmp.bytes[-1]==name[n]
        assert jump.mnemonic=="jne" and jump.op_str=="0x1b451d7"
[sym]=[l for l in output("nm","-SC",binary).splitlines() if l.endswith(" keys::recognized")]
print(sym)
a,n=[int(x,16) for x in sym.split()[:2]]
raw=binary.read_bytes()[a-4096:a+n-4096]
ins=list(cs.disasm(raw,a))
assert sum(i.size for i in ins)==n
for i in ins:
    record(i)
[imm]=[bytes(i.bytes[2:]) for i in ins if i.mnemonic=="movabs"]
assert imm==name
print("compiled immediate vs three target comparisons",imm.hex())

def encode(m,b):
    if m==160:
        return bytes([m+len(b)])+b
    width=1<<(m-(196 if m<217 else 217))
    return bytes([m])+len(b).to_bytes(width,"big")+b

cases={}
def add(wire,result):
    assert cases.setdefault(wire.hex(),result)==result

prefix=b'\x82\xa1x\x91\xc0'
markers=[160,217,218,219,196,197,198]
for m in markers:
    key=encode(m,name)
    kind="B" if m<217 and m!=160 else "T"
    add(prefix+key+b'*\x07',"TS"+kind+"C/9/07")
    add(prefix+key,"TS"+kind+"C/0/")
    for m2 in markers:
        next_kind="B" if 196<=m2<=198 else "T"
        add(b'\x82'+key+b'*'+encode(m2,name)+b'\x11\x07',kind+"C"+next_kind+"/6/1107")
    for cut in range(len(key)):
        remain=key[len(key)-8:cut]
        add(prefix+key[:cut],"TS/"+("1" if cut else "0")+"/"+remain.hex())
    if m!=160:
        width=len(key)-9
        add(prefix+bytes([m])+b'\xff'*width+name,"TS/1/"+name.hex())
    for b in [b'',name[:-1],name+b'\0',b'\xc3\xa9change']+[
            name[:i]+bytes([x])+name[i+1:] for i in range(8) for x in range(256) if x!=name[i]]:
        try:
            b.decode("utf8")
            route=kind
        except UnicodeDecodeError:
            route="B"
        # For single substitutions in ASCII, any high byte is invalid.
        add(prefix+encode(m,b)+b'*\x07',"TS"+route+"S/6/07")
        add(b'\x82'+encode(m,b)+b'\xc1'+key+b'*',route+"S/2/"+kind+"2a")
inputs="".join(x+"\n" for x in cases)
observed=subprocess.check_output([binary],input=inputs,text=True)
lines=[]
for (wire,expected),actual in zip(cases.items(),observed.splitlines(),strict=True):
    assert expected==actual,(wire,expected,actual)
    lines.append(wire+" "+actual+"\n")
log="".join(lines)
(binary.parent/"cases.log").write_text(log, encoding="utf-8")
print("input and results",*(hashlib.sha256(x.encode()).hexdigest() for x in (inputs,log)))
print("".join(lines[:22]+lines[-4:]),end="")
print(len(lines),"passed",Counter(cases.values()))
