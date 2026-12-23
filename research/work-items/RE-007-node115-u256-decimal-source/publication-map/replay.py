"""RE-004 #3908. Static publication map comparison, Linux x86-64."""
import hashlib
from pathlib import Path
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

for start,call,dest in [(0x2c73865,0x2c738a0,0x2dc53e0),
                        (0x5488297,0x54882d5,0x4dd2240),
                        (0x548b3d7,0x548b415,0x4dd2240)]:
    ins = cut(start,call+8)
    assert ins[0].disp==32 and ins[-2].address==call and ins[-2].op_str==hex(dest)
    assert [i.disp for i in ins[3:8]]==[48,40 if start==0x2c73865 else 160,56,64,72]
    assert ins[-1].op_str=="r14b, r14b"

for base,lookup in [(0x2dc53e0,0x24c9d70),(0x4dd2240,0x57f6400)]:
    for va,n in [(base,1199),(lookup,320)]:
        frame,=(s for s in frames if f"pc={va:016x}..{va+n:016x}" in s)
        print(frame)
    m={i.address-base:i for i in cut(base,base+1199)}
    def at(addr):
        return m[addr-0x2dc53e0]
    small=at(0x2dc5413).operands[1].imm
    large=at(0x2dc5575).operands[1].imm
    assert (small,large)==(32,64)
    assert at(0x2dc5417).mnemonic=="setb" and at(0x2dc5579).mnemonic=="setae"
    assert at(0x2dc5566).op_str==hex(lookup)
    assert at(0x2dc574a).disp==0x16c and at(0x2dc5752).mnemonic=="setl"
    assert [i.disp for off,i in m.items() if 0x3ba<=off<0x3df]==[0,16,96,16,0,0,16,0,16]
    assert at(0x2dc5823).op_str=="byte ptr [rax + 0x18], 2"
    search=cut(lookup,lookup+320)
    assert [i.mnemonic for i in search].count("cmovg")==2

expected=[]
wrong_signed=wrong_promotion=wrong_return=0
for n in [0,1,2,30,31,32,33,63,64,65,90]:
    for kind in range(3):
        for key in [*range(-n-1,n+2),-(1<<31),(1<<31)-1]:
            records={2*i-n:i for i in range(n)}
            old=records.get(key,-1)
            tree=(kind==2 and n>=small) or (n>=large and old==-1)
            records[key]=999
            order=sorted(records)
            wrong_signed+=order!=sorted(records,key=lambda x:x%2**32)
            wrong_promotion+=kind!=2 and old!=-1 and n>=large
            wrong_return+=old!=-1
            expected.append([n,kind,key,int(tree),old]+[v for k in order for v in (k,records[k])])
assert min(wrong_signed,wrong_promotion,wrong_return)>0
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe=tmp+"/check"
        sp.run(["rustc","--edition=2024","-Copt-level="+opt,p/"check.rs","-o",exe],check=True)
        rows=sp.check_output([exe],text=True).splitlines()
        assert len(rows)==len(expected)
        for got,want in zip(rows,expected):
            assert list(map(int,got.split()))==want,(got,want)
        print("opt",opt,"matched",len(rows),"unsigned order mutant",wrong_signed,
              "promote on hit mutant",wrong_promotion,"return new on hit mutant",wrong_return)
