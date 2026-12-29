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
for extent in ("5be3400..0000000005be3b49","29710e0..00000000029712bc","5be2230..0000000005be2344"):
    line,=[x for x in frames if "pc=000000000"+extent in x]
    print(line)
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ins={}
def window(a,z):
    for x in md.disasm(b[a-4096:z-4096],a):
        ins[x.address]=x
        print(hex(x.address),x.bytes.hex(),(x.mnemonic+" "+x.op_str).rstrip())
    assert x.address+x.size==z
window(0x2971195,0x2971203)
window(0x5be3400,0x5be3427)
window(0x5be3427,0x5be3458)
window(0x5be35dc,0x5be361d)
window(0x5be365e,0x5be36bf)
window(0x5be397e,0x5be39f6)
window(0x5be3a5a,0x5be3a67)
window(0x5be3a74,0x5be3a8e)
window(0x5be3adc,0x5be3ae9)
def relative(a):
    x=ins[a]
    return a+x.size+x.operands[-1].mem.disp
slot=relative(0x2971195)
rel,=[x for x in sp.check_output(["readelf","-Wr",node],text=True).splitlines()
      if x.startswith(f"{slot:016x} ")]
print(rel)
assert "RELATIVE" in rel and rel.endswith("5be3400")
assert ins[0x29711f7].op_str=="rbx" and ins[0x29711b0].mnemonic=="setae"
table=relative(0x5be3417)
for tag,addr in [(0,0x5be3427),(1,0x5be365e),(3,0x5be35dc)]:
    off=table+4*tag
    raw=b[off:off+4]
    print("entry",tag,hex(off),raw.hex(),hex(addr))
    assert table+int.from_bytes(raw,"little",signed=True)==addr
def at(x):
    return ins[0x5be0000+x]
def imm(a):
    return at(a).operands[-1].imm
assert [imm(a) for a in (0x343e,0x35f4,0x3699,0x39c6)]==[0x5be2230]*4
assert [at(x).operands[-1].mem.disp for x in (0x3665,0x3675,0x367d,0x3681,0x368d)]==[2,22,1,48,72]
assert [imm(a) for a in (0x36a9,0x36b2,0x36ba,0x39be)]==[0x5be397e,0x5be3986,0x5be3980,0x5be39e4]
assert [at(x).operands[-1].mem.disp for x in (0x3602,0x3608)]==[24,40]
assert [at(x).operands[0].mem.disp for x in (0x3613,0x360e,0x344c,0x3980)]==[40,56,140,140]
assert [imm(a) for a in (0x397e,0x36b8,0x344c,0x39b9)]==[189,191,16,65535]
limit=1<<256
values=[0,1,2,2**64-1,2**64,2**128-1,2**128,2**192-1,2**192,limit-2,limit-1,
        int.from_bytes(bytes(range(32)),"little"),int.from_bytes(bytes(range(255,223,-1)),"little")]
def limbs(x):
    return [x>>(i*64)&((1<<64)-1) for i in range(4)]
lines=[]
for mode,lane,flags,restore,cold,missing in product((0,1,2,255),range(21),(0,66,239,255),range(2),range(2),range(2)):
    for i,x in enumerate(values):
        y=values[-i-1]
        amount=values[(i+5)%len(values)]
        saved=values[(i+3)%len(values)]
        partial=missing and lane!=20
        expected=flags & {0:imm(0x397e),1:imm(0x36b8)}.get(mode,255)
        if not partial and (cold or not restore):
            expected|=imm(0x344c)
        first=saved if restore and not partial else (x+amount)%limit
        second=y if partial or lane==20 else (y-amount)%limit
        lines.append(" ".join(map(str,[mode,lane,flags,expected,restore,cold,missing,*limbs(x),
            *limbs(y),*limbs(amount),*limbs(saved),*limbs(first),*limbs(second)])))
cases=("\n".join(lines)+"\n").encode()
print("cases",len(lines),digest(cases))
changes=[("0 => 0xbd","0 => 0xbf"),("1 => 0xbf","1 => 0xff"),
         ("first == second","first[..19] == row[start+20..start+39]"),
         ("if row[0] == 1 { 2 }","if row[0] == 1 { 1 }"),
         ("flags |= 0x10","flags |= 0x20"),
         ("zip(row[24..56]","zip(row[23..55]")]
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
