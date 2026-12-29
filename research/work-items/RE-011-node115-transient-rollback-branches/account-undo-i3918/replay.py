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
window(0x5be34be,0x5be3536)
window(0x5be358e,0x5be35dc)
window(0x5be39d4,0x5be39f6)
window(0x5be3a40,0x5be3a4d)
window(0x5be3acf,0x5be3adc)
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
for tag,addr in [(2,0x5be358e),(4,0x5be34be)]:
    off=table+4*tag
    raw=b[off:off+4]
    print("entry",tag,hex(off),raw.hex(),hex(addr))
    assert table+int.from_bytes(raw,"little",signed=True)==addr
def at(x):
    return ins[0x5be0000+x]
assert [at(x).operands[-1].imm for x in (0x34f7,0x351b,0x35c2)]==[0x5be2230]*3
assert [at(x).operands[-1].mem.disp for x in (0x34c5,0x34d5,0x34df,0x34e3,0x34e7,0x34eb)]==[1,21,48,56,64,72]
assert at(0x3523).operands[0].imm==0x5be39d4
for start,ops in [(0x3505,"add adc adc adc"),(0x39d4,"sub sbb sbb sbb")]:
    for i,name in enumerate(ops.split()):
        x=at(start+4*i)
        assert x.mnemonic==name and x.operands[0].mem.disp==40+8*i
mask=at(0x35d0).operands[1].imm
special=at(0x35a7).operands[1].imm>>24
threshold=ins[0x29711ab].operands[1].imm
assert (mask,special,threshold)==(251,3,3)
assert at(0x35b6).operands[0].imm==0x5be39e4
assert at(0x35d0).operands[0].mem.disp==140
limit=1<<256
values=[0,1,2,2**64-1,2**64,2**128-1,2**128,2**192-1,2**192,limit-2,limit-1,
        int.from_bytes(bytes(range(32)),"little"),int.from_bytes(bytes(range(255,223,-1)),"little")]
def limbs(x):
    return [x>>(i*64)&((1<<64)-1) for i in range(4)]
lines=[]
for spec,key,flags,status in product((2,3,13),(3,4),(0x81,0xff),(2,5)):
    for x,amount,y in product(values,values,(0,limit-1,2**192)):
        code=0 if amount>x else 1 if amount+y>=limit else 3
        commit=status==2 and code==3
        # Only the successful credit has a corresponding balance undo.
        debit=x-amount if code==1 or commit else x
        credit=y+amount if commit else y
        touched=flags|4 if amount else flags
        fa=touched if commit or (spec>=threshold and key==special) or flags&4 else touched&mask
        fb=132 if commit else 128
        lines.append(" ".join(map(str,[spec,key,flags,status,code,fa,fb,*limbs(x),*limbs(y),
                                       *limbs(amount),*limbs(debit),*limbs(credit)])))
cases=("\n".join(lines)+"\n").encode()
print("cases",len(lines),digest(cases))
changes=[("first[..19]","first[1..19]"),("first[19] == 3","first[19] == 4"),
         ("flags &= !4","flags &= !2"),("48 + i * 8","47 + i * 8"),
         ("to.balance, amount, true","to.balance, amount, false"),
         ("from.balance, amount, false","from.balance, amount, true")]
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
