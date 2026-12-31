"""Decode the wrapper's call-site table and follow its cleanup branches statically."""
import re
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
import sys
import capstone as cs

node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
digest = sha256(elf).hexdigest()
assert __debug__ and digest=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 #115 Linux x86-64",digest,"Python",sys.version.split()[0],"capstone",cs.__version__, flush=True)
print(check_output(["readelf","--version"],text=True).splitlines()[0], flush=True)
print(check_output(["rustc","+1.95.0","-Vv"],text=True), flush=True)
rel = check_output(["readelf","-rW",node],text=True)
slots = {int(a,16):int(b,16) for a,b in re.findall(
    r"^([a-f0-9]+)\s+\S+\s+R_X86_64_RELATIVE\s+([a-f0-9]+)",rel,re.M)}
base,end = 0x25055d0,0x2505b68
index = Path("work/index/node-115-fde.tsv").read_text().splitlines()
for start,stop in [(base,end),(0x47721f0,0x4772528),(0x4770c30,0x4770c8e),(0x24ae7b0,0x24ae858)]:
    row, = [r for r in index if r.startswith(f"{start:#x}\t{stop:#x}\t")]
    print(row, flush=True)
    if start==base:
        fde = int(row.split()[4],16)
def ptr(i):
    return i+unpack_from("<i",elf,i)[0]
assert ptr(fde+8)==base and unpack_from("<I",elf,fde+12)[0]==end-base
lsda = ptr(fde+17)
assert elf[fde+16]==4 and lsda==0x224644
print("FDE",hex(fde),elf[fde:fde+88].hex(),"LSDA",hex(lsda),elf[lsda:lsda+100].hex(), flush=True)
assert elf[lsda:lsda+5]==bytes.fromhex("ff9b5d0157")
data = iter(elf[lsda+5:lsda+92])
def uleb():
    x=next(data)
    return x if x<128 else (x&127)+(uleb()<<7)

dis = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
dis.detail=True
def decode(lo,hi):
    group = {i.address:i for i in dis.disasm(elf[lo-4096:hi-4096],lo)}
    assert sum(i.size for i in group.values())==hi-lo
    return group
code = decode(base,end)
factory = decode(0x47721f0,0x4772528)
access = decode(0x4770c30,0x4770c8e)
def show(i):
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip(), flush=True)
def rip(i):
    assert i.reg_name(i.operands[-1].mem.base)=="rip"
    return i.address+i.size+i.disp
def dest(i):
    if i.operands[0].type==cs.CS_OP_IMM:
        return i.operands[0].imm
    return slots[rip(i)]

pads = {}
for _ in range(15):
    lo,n,landing,action = uleb(),uleb(),uleb(),uleb()
    pad = base+landing if landing else 0
    assert base+lo in code and (base+lo+n in code or base+lo+n==end)
    assert not pad or pad in code
    print("range",hex(base+lo),hex(base+lo+n),hex(pad),action, flush=True)
    for va,i in code.items():
        if i.mnemonic=="call" and lo<=va-base<lo+n:
            assert va not in pads
            pads[va]=pad
            show(i)
assert not list(data)
assert set(pads)=={va for va,i in code.items() if i.mnemonic=="call"}-{0x2505b62}
for va,i in code.items():
    if va<0x2505737 or 0x250584d<=va<0x250585f or 0x25058fc<=va<0x2505922 or 0x250595c<=va<0x250597f or va>=0x2505a96:
        show(i)
for va,i in factory.items():
    if va<=0x4772267 or 0x47722d6<=va<0x47722fd:
        show(i)
for i in access.values():
    show(i)
assert dest(code[0x250591c])==dest(code[0x2505979])==0x47721f0
assert slots[rip(factory[0x4772241])]==0x4770c30
assert code[0x2505917].op_str=="ecx, 1" and code[0x2505977].op_str=="ecx, ecx"
template = rip(factory[0x4772250])
fmt = elf[template:template+36]
print("format",hex(template),fmt.hex(), flush=True)
def expand(fmt,args):
    out=b""
    while fmt[0]:
        length=fmt[0]
        if length==192:
            out+=next(args)
            fmt=fmt[1:]
        else:
            out+=fmt[1:1+length]
            fmt=fmt[1+length:]
    return out.decode()
labels=[]
for site in (0x2aed824,0x2cb8e44):
    seq=decode(site,site+44)
    assert dest(seq[site+39])==base
    va=rip(seq[site+12])
    size=seq[site+34].operands[1].imm
    labels.append(elf[va:va+size])
    print("label",hex(va),labels[-1], flush=True)
label,=set(labels)
assert len(label)==28
expected=[]
for mode,va in [(1,0x4770c37),(0,0x4770c3e)]:
    s=rip(access[va])
    name=elf[s:s+(mode|4)]
    print(hex(s),name, flush=True)
    expected.append(expand(fmt,iter([label,name])))

drops = {0x24a9f30:"write",0x15516f0:"context",0x635de30:"name",0x24ae7b0:"cache",
         0x24b6c20:"second",0x24ab4c0:"first",0x63f0a50:"resume"}
def trace(pc,length):
    flag=None
    path=[]
    for _ in range(40):
        i=code[pc]
        pc+=i.size
        if i.mnemonic=="call":
            path.append(drops[dest(i)])
            if path[-1]=="resume":
                return " ".join(path)
            assert pads[i.address]==0x2505b62
        elif i.mnemonic=="mov" and i.op_str=="bpl, 1":
            flag=True
        elif i.mnemonic=="xor" and i.op_str=="ebp, ebp":
            flag=False
        elif i.mnemonic=="test":
            zero={"rbx, rbx":length==0,"bpl, bpl":flag is False}[i.op_str]
            assert flag is not None
        elif i.mnemonic in ("jmp","je","jne"):
            if i.mnemonic=="jmp" or (i.mnemonic=="je")==zero:
                pc=dest(i)
        else:
            assert i.mnemonic in ("mov","lea","xor")
    raise AssertionError("missing resume")
for size in (len(label),0):
    for stage,site in [("copy1",0x2505643),("copy2",0x2505ac6),("context",0x25056ff),
                       ("write",0x250591c),("read",0x2505979)]:
        if not size and stage.startswith("copy"):
            continue
        print(stage,hex(site),hex(dest(code[site])),hex(pads[site]), flush=True)
        expected.append(f"{size} {stage} {trace(pads[site],size)}")
print("target-derived",*expected,sep="\n", flush=True)
for binary in sys.argv[1:3]:
    actual=check_output([binary,label.decode()],text=True).splitlines()
    print(binary,*actual,sep="\n", flush=True)
    assert actual==expected
    for idx in range(len(actual)):
        bad=actual.copy()
        bad[idx]=bad[idx].replace("cache ","") if idx>=2 else actual[1-idx]
        assert bad!=expected
    assert trace(pads[0x250591c],28)!=trace(pads[0x2505979],28)
    print("two mode substitutions and eight missing cache drops rejected", flush=True)
    image=Path(binary).read_bytes()
    prefix=b"profiled_rw_lock/"
    assert image.count(prefix)==1
    start=image.index(prefix)-1
    raw=image[start:image.index(b"\0",start)+1]
    print("format file offset",hex(start),raw.hex(),sha256(raw).hexdigest(), flush=True)
    assert raw==fmt and len(raw)==36
    for j in range(len(raw)):
        bad=bytearray(raw)
        bad[j]^=1
        assert bad!=fmt
    print("36/36 raw template, all byte mutations rejected", flush=True)
retain,invert=sys.argv[3:]
for binary,indices in [(retain,[6,9]),(invert,[0,1])]:
    bad=check_output([binary,label.decode()],text=True).splitlines()
    different=[i for i,(x,y) in enumerate(zip(bad,expected,strict=True)) if x!=y]
    print(binary,"mismatches",[(i,bad[i]) for i in different], flush=True)
    assert different==indices
