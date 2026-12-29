"""Static caller operands, differential against independent safe Rust."""
from pathlib import Path
from hashlib import sha256
from itertools import product
from tempfile import TemporaryDirectory
import subprocess as sp
import capstone as cs

here = Path(__file__).resolve().parent
src = Path("src/node115-transient-rollback-branches")
node = Path("artifacts/node/115/hl-node")
b = node.read_bytes()
digest = lambda x: sha256(x).hexdigest()
assert digest(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115",digest(b),"capstone",cs.__version__)
for t in ("python3","rustc","readelf"):
    print(sp.check_output([t,"--version"],text=True).splitlines()[0])
frames=sp.check_output(["readelf","-wf",node],text=True).splitlines()
for extent in ("29837a0..000000000298632d","29710e0..00000000029712bc"):
    line,=[x for x in frames if "pc=000000000"+extent in x]
    print(line)
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ins={}
def window(a,z):
    for x in md.disasm(b[a-4096:z-4096],a):
        ins[x.address]=x
        print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
    assert x.address+x.size==z
window(0x2964595,0x296459a)
for a,z in [(0x3f54,0x3fa4),(0x4368,0x4514),(0x4a2a,0x4abf),(0x5c91,0x5ca9),(0x5cf4,0x5d03)]:
    window(0x2980000+a,0x2980000+z)
def op(a):
    return ins[0x2980000+a].operands[-1]
assert ins[0x2964595].operands[0].imm==0x29837a0
assert [op(a).imm for a in (0x4373,0x4a65,0x4a72,0x4aa2)]==[0x2a6ab20,0x2a19710,0x2327fd0,0x29710e0]
assert op(0x4378).mem.disp-op(0x4368).mem.disp==88
assert op(0x4a97).mem.disp==0x238 and op(0x3f86).mem.disp==0x388
assert [op(a).mem.disp for a in (0x3f59,0x3f60,0x3f67)]==[0x280,0x298,0x2b0]
assert [ins[0x2980000+a].mnemonic for a in (0x439b,0x4436,0x44e4,0x4a41)]==["jne","je","jae","jb"]
stride=(op(0x4a47).mem.scale+1)<<op(0x4a52).imm
assert stride==80
assert [op(a).imm for a in (0x44bb,0x44c7,0x44d3)]==[0,8,0]
mask=(1<<64)-1
lines=[]
for status,(depth,cut,j,s,n,post,fault) in product(range(256),[
    (0,1,1,2,4,1,0),(1,0,0,0,0,0,0),(2,2,2,4,2,3,0),
    (mask-1,0,3,5,4,mask,0),(mask,1,1,2,3,0,0),(1,3,2,2,2,2,0),
    (1,1,0,0,2,2,1),(1,1,1,1,2,2,2),(1,0,2,3,4,2,2)]):
    events=[]
    l,k,m,live,after=n,3,4,0,post
    if depth==op(0x3f8d).imm&mask:
        route=8
    elif status==op(0x4398).imm:
        route=1
    elif not status:
        route=0
    elif status<op(0x44df).imm:
        route=2
        after=(post+op(0x44fa).imm+int(post<op(0x44f6).imm))&mask
    elif n<cut:
        route=4
    else:
        events.append(300)
        route=5
        if fault!=1:
            after=max(0,post-1)
            l=cut
            for ptr in range(cut*stride,n*stride,stride):
                events.append(100+ptr//80)
                if fault==2 and len(events)==3:
                    break
            if fault==2 and n>cut:
                route=5+len(events)-1
            else:
                route=3
                k,m,live=j,min(4,s),int(j<=1)
                events.extend(200+i for i in range(2,j-1,-1) if i!=1)
    lines.append(" ".join(map(str,[status,depth,cut,j,s,n,post,fault,route,after,l,k,m,live,*events])))
cases=("\n".join(lines)+"\n").encode()
print("cases",len(lines),digest(cases))
changes=[("self.depth.checked_add(1)?","self.depth.wrapping_add(1)"),
         ("0x38 =>","0x39 =>"),("1..=4 =>","1..=5 =>"),
         ("self.saved[0]..self.owner.log_len","0..self.owner.log_len"),
         ("self.owner.depth.saturating_sub(1)","self.owner.depth.wrapping_sub(1)"),
         ("self.log_len, self.journal.length","self.log_len, self.log_len")]
for build in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        d=Path(tmp)
        (d/"cases").write_bytes(cases)
        (d/"trial.rs").write_bytes((here/"trial.rs").read_bytes())
        for old,new in [("",""),*(changes if build==0 else [])]:
            for f in src.glob("*.rs"):
                text=f.read_text(encoding="utf-8")
                if old and f.name=="reserve.rs":
                    assert text.count(old)==1,old
                    text=text.replace(old,new)
                (d/f.name).write_text(text, encoding="utf-8")
            args=["rustc","-O","--edition=2024"]
            lib=d/"libmodel.rlib"
            sp.run([*args,"--crate-name=model","--crate-type=lib",d/"lib.rs","-o",lib],check=True)
            sp.run([*args,"--extern",f"model={lib}",d/"trial.rs","-o",d/"trial"],check=True)
            r=sp.run([d/"trial"],capture_output=True,text=True)
            if old:
                assert r.returncode==101 and "assertion" in r.stderr,(old,r.stderr)
                print("rejected",old,"=>",new)
            else:
                assert r.returncode==0,r.stderr
                print("build",build+1,r.stdout.strip())
