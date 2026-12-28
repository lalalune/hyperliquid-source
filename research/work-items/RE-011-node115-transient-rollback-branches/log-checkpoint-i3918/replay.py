"""Static caller operands and LSDA, differential against independent safe Rust."""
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
start = 0x29710e0
frames = sp.check_output(["readelf","-wf",node],text=True).splitlines()
fde, = [x for x in frames if "pc=00000000029710e0..00000000029712bc" in x]
print(fde)
assert fde.startswith("004b67f0 ") and "cie=0039672c" in fde
cie = frames[frames.index(next(x for x in frames if x.startswith("0039672c "))):][:7]
print(*cie,sep="\n")
assert cie[-1].strip().endswith("1b 1b")
# PC-relative signed four-byte LSDA pointer after one-byte augmentation length.
p = 0xca6ed8+0x4b67f0+17
assert b[p-1]==4
lsda = p+int.from_bytes(b[p:p+4],"little",signed=True)
assert lsda==0x2461dc
print("LSDA",hex(lsda),b[lsda:lsda+32].hex())
def sites(data):
    assert data[:5]==bytes.fromhex("ff9b1d0117")
    stream=iter(data[5:28])
    def uleb():
        value=shift=0
        while True:
            x=next(stream)
            value |= (x & 127)<<shift
            if x<128:
                return value
            shift+=7
    result=[]
    for _ in range(4):
        a,n,d,action=(uleb() for _ in range(4))
        result.append((start+a,start+a+n,start+d if d else 0,action))
    assert next(stream,None) is None
    assert result[1:]==[(0x2971257,0x297125a,0x2971295,0),
                        (0x297125a,0x29712a5,0,0),(0x29712a5,0x29712b1,0x29712b6,1)]
    return result
data=b[lsda:lsda+32]
for row in sites(data):
    print("site",*(hex(x) for x in row))
for i in (13,24):
    bad=bytearray(data)
    bad[i]^=1
    try:
        sites(bad)
    except AssertionError:
        print("rejected LSDA byte",i)
    else:
        raise AssertionError(i)
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
body=b[start-4096:0x29712bc-4096]
assert digest(body)=="9efc06c602ba274a085ae45dc96fd27f0dafadab9da77ac0db7fd1015cb8c661"
ins={x.address:x for x in md.disasm(body,start)}
for a,x in ins.items():
    if a<0x2971147 or a>=0x2971215:
        print(hex(a),x.bytes.hex(),x.mnemonic,x.op_str)
def op(a):
    return ins[0x2970000+a].operands[-1]
stride=op(0x1250).imm
shift=op(0x1270).imm
assert stride==op(0x12a5).mem.disp==80 and shift==5
assert op(0x122b).mem.disp+0x2971232==0x64df4a0
assert op(0x12ac).imm==0x29ed2b0
assert op(0x1109).imm==1 and op(0x110d).imm==-1
fields=[op(a).mem.disp//8 for a in (0x126c,0x1240,0x1244,0x124c,0x1248)]
assert fields==[1,3,4,5,6]
# Count forward from the truncated base with the native extra iteration.
mask=(1<<64)-1
lines=[]
for depth,n,cut,j,s,faults in product([0,1,2,mask],range(6),[*range(7),mask],
                                    [0,1,2,3,mask],[0,4,5,mask],[0,1,2,4,8,16,10,31]):
    after=(depth+op(0x110d).imm+int(depth<op(0x1109).imm))&mask
    events=[]
    failures=[]
    logs=n
    if cut<=n:
        logs=cut
        left=n-cut+1
        ptr=cut*stride
        while left!=1:
            i=ptr//80
            cap=[0,3,mask,1<<59,1][i]
            base,table,arg,size,tail=[100*i+f for f in fields]
            if cap:
                events.extend([1,base,(cap<<shift)&mask,0])
            events.extend([2,i,table,arg,size,10-tail%100])
            ptr+=stride
            left-=1
            if faults>>i & 1:
                failures.append(i)
                if len(failures)==2:
                    break
    secondary,k,live=4,3,0
    if not failures:
        if s<=secondary:
            secondary=s
        if j<k:
            k=j
            for i in range(2,j-1,-1):
                if i==1:
                    live=1
                else:
                    events.extend([3,i,1])
    lines.append(" ".join(map(str,[depth,n,cut,j,s,faults,after,logs,k,secondary,
                                  *(failures+[5,5])[:2],live,*events])))
cases=("\n".join(lines)+"\n").encode()
print("cases",len(lines),digest(cases))
changes=[("self.depth.saturating_sub(1)","self.depth.wrapping_sub(1)"),("self.log_len..end","(self.log_len..end).rev()"),
         ("row[0].wrapping_mul(32)","row[0].wrapping_mul(16)"),
         ("table: row[3]","table: row[2]"),("pending = Some(err);","pending = Some(err); break;"),
         ("self.secondary_len.min(secondary)","secondary"),
         (".revert(journal, transient", ".revert(journal.min(logs), transient")]
for build in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        d=Path(tmp)
        (d/"cases").write_bytes(cases)
        (d/"trial.rs").write_bytes((here/"differential.rs").read_bytes())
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
