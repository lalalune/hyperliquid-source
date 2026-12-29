# SPDX-License-Identifier: MIT
"""Restart continuation. No target instructions are executed."""
import hashlib
import struct
import subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("run without -O")
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #115", digest)
rows = {int(r[0], 16): r for r in (line.split("\t") for line in
        Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:])}
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
code = {}
# readelf -lW: R VA == file offset; RX VA == offset + 0x1000.
def body(start, end):
    row = rows[start]
    assert int(row[1], 16) == end and row[3] == ".text"
    raw = data[start-4096:end-4096]
    ins = list(cs.disasm(raw, start))
    assert sum(i.size for i in ins) == len(raw)
    print("FDE", *row[:5], hashlib.sha256(raw).hexdigest())
    code.update((i.address, i) for i in ins)
    return ins

def record(i):
    print(f"{i.address:x}", i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())

def expect(at, op):
    i = code[at]
    assert f"{i.mnemonic} {i.op_str}" == op, (hex(at), i.mnemonic, i.op_str)
    record(i)


import sys
from capstone.x86 import X86_REG_RIP
from collections import Counter

def table(image, base, starts):
    raw = image[base:base+900]
    dest = [base+x for x in struct.unpack("<225i",raw)]
    assert set(dest)<=starts
    print("table",hex(base),hashlib.sha256(raw).hexdigest(),raw.hex())
    for a in sorted(set(dest)):
        print(hex(a), "indices", " ".join(f"{k:02x}" for k,x in enumerate(dest) if x==a))
    return dest

def partition(t):
    return [t.index(v) for v in t]

def dispatch(ins, image, base):
    assert any(i.mnemonic=="lea" and i.operands[-1].mem.base==X86_REG_RIP and
               i.address+i.size+i.operands[-1].mem.disp==base for i in ins)
    return table(image,base,{i.address for i in ins})

def trace():
    outer=body(0x1b44f30,0x1b463a7)
    inner=body(0x19ccaf0,0x19cd101)
    for i in outer+inner:
        if (0x1b4511d<=i.address<0x1b45211 or 0x19ccafd<=i.address<0x19ccba2
            or 0x1b454ee<=i.address<=0x1b45512 or 0x19ccdbf<=i.address<0x19ccdd5):
            record(i)
    expect(0x1b451e7,"call 0x19ccaf0")
    expect(0x1b4520c,"jmp 0x1b4511d")
    expect(0x1b45512,"call 0x199ce60")
    expect(0x1b45139,"jne 0x1b45193")
    expect(0x19ccb0b,"jne 0x19ccb74")
    outer_t=dispatch(outer,data,0x578718)
    inner_t=dispatch(inner,data,0x5064dc)
    assert partition(outer_t)==partition(inner_t)
    assert [inner_t[k] for k in (0,128,144,160,193,224)]==[
        0x19ccb88,0x19ccbf5,0x19ccc76,0x19ccdc9,0x19ccdbf,0x19ccb88]
    return inner_t

def compare(binary, t):
    src=binary.read_bytes()
    symbols=subprocess.check_output(["nm","-SC",binary],text=True)
    frames=subprocess.check_output(["readelf","-wf",binary],text=True)
    matches=[]
    for line in symbols.splitlines():
        if not line.endswith("::any_inner"): continue
        a,n=[int(x,16) for x in line.split()[:2]]
        raw=src[a-4096:a+n-4096]
        ins=list(cs.disasm(raw,a))
        if sum(i.mnemonic=="call" and i.op_str==hex(a) for i in ins)!=3: continue
        assert f"pc={a:016x}..{a+n:016x}" in frames and sum(i.size for i in ins)==n
        print("recursive source",line,hashlib.sha256(raw).hexdigest())
        for i in ins:
            if i.mnemonic=="lea" and i.operands[-1].mem.base==X86_REG_RIP:
                base=i.address+i.size+i.operands[-1].mem.disp
                if base+900<=len(src) and all(a<=base+x<a+n for x in struct.unpack_from("<225i",src,base)):
                    record(i)
                    matches.append(dispatch(ins,src,base))
    [s]=matches
    assert partition(s)==partition(t) and len(set(s))==17
    broken=s.copy()
    broken[193]=s[192]
    assert partition(broken)!=partition(t)
    print("225/225 dispatch equivalence classes agree, c1 to nil rejected")

def value(m):
    b=bytes([m])
    if m<128 or m>=224 or 192<=m<=195: return b
    if m<192:
        count=(m&15)*2 if m<144 else m&15 if m<160 else m&31
        return b+b'X'*count
    if 202<=m<=211: return b+b'X'*(4,8,1,2,4,8,1,2,4,8)[m-202]
    if 212<=m<=216: return b+b'\xff'+b'X'*(1<<(m-212))
    size,width=next((n,1<<(m-start+int(start>=220))) for start,n in [(196,1),(199,2),(217,1),(220,1),(222,2)]
                    if start<=m<start+(2 if start>=220 else 3))
    return b+(1).to_bytes(width,"big")+b'X'*size

def run(binary):
    cases={}
    for m in range(256):
        head=b'\x82\x01'+value(m)
        for key in (b'\0',b'\xcc\0',b'\xcd\0\0',b'\xce'+bytes(4),b'\xcf'+bytes(8)):
            cases[head+key+b'*\x07']="9/42/Some(7)" if m!=193 else "2/Some(0)"
        if m!=193:
            cases[head]="0/None"
            cases[head+b'\0']="0/None"
            cases[head+b'\x01*\x07']="6/Some(7)"
            cases[b'\x81'+head[1:]+b'\0*\x07']="6/Some(0)"
    inputs="".join(k.hex()+"\n" for k in cases)
    out=subprocess.check_output([binary],input=inputs,text=True)
    lines=[]
    for (k,v),actual in zip(cases.items(),out.splitlines(),strict=True):
        assert actual.split()==[v,v],(k.hex(),v,actual)
        lines.append(f"{k.hex()} {actual.strip()}\n")
    log="".join(lines)
    (binary.parent/"cases.log").write_text(log, encoding="utf-8")
    print("input, results",*(hashlib.sha256(x.encode()).hexdigest() for x in (inputs,log)))
    print("".join(lines[:9]+lines[-9:]),end="")
    print(len(lines),"maps x 2 modes",Counter(cases.values()))

if __name__=="__main__":
    binary=Path(sys.argv[1])
    compare(binary,trace())
    run(binary)
