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
for extent in ("29714f0..0000000002971759","2970750..0000000002970eab","29837a0..000000000298632d","29710e0..00000000029712bc"):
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
for a,z in [(0x2983fa4,0x2984024),(0x2984514,0x2984554),(0x298522f,0x298523a)]:
    window(a,z)
window(0x2970750,0x2970eab)
window(0x29714f0,0x297151b)
window(0x29716f8,0x2971707)
body=[x for a,x in ins.items() if 0x2970750<=a<0x2970eab]
print("helper",len(body),"instructions",sum(x.size for x in body),"bytes",
      digest(b[0x2970750-4096:0x2970eab-4096]))
assert sum(x.size for x in body)==0x75b
assert [x.address for x in body if x.mnemonic=="ret"]==[0x2970e9d]
assert [x.address for x in body if x.mnemonic=="call"]==[
    0x29709e3,0x2970ce7,0x2970d25,0x2970d32,0x2970d3f,0x2970d6c,0x2970e23,0x2970e88,0x2970ea5]
for x in body:
    if x.mnemonic.startswith("j"):
        assert x.operands[0].imm in ins
def op(a):
    return ins[0x2970000+a].operands[-1]
assert op(0x14015).imm==0x2970750 and op(0x1451f).imm==0x29710e0
assert op(0x1401e).imm==0x2984514 and op(0x13fa8).imm==0x2984024
assert [op(a).imm for a in (0x788,0x7b0,0x881,0x984,0xb64,0xc96)]==[
    0x29708b6,0x2970bc9,0x29709b9,0x2970b99,0x2970d45,0x2970cc7]
assert all(op(a).imm==0x2970e8f for a in (0xa6e,0xa7e,0xbc4,0xcd1,0xd19,0xdd6,0xddf))
assert [op(a).imm for a in (0x9f6,0xcf6,0xd85,0xe36)]==[88]*4
assert op(0xe88).imm==0x29714f0
assert op(0x14fe).imm==14 and op(0x1505).imm==0x29716f8
assert ins[0x2971505].mnemonic=="jb" and ins[0x2971706].mnemonic=="ret"
assert ins[0x29714fe].operands[0].mem.disp==0x126
assert ins[0x2985233].operands[0].mem.disp==256
assert op(0x1522f).mem.disp==32 and ins[0x2984530].operands[0].mem.disp==32
for a in (0x9e3,0xce7,0xd6c,0xe23):
    x=ins[0x2970000+a]
    assert x.address+x.size+op(a).mem.disp==0x64e6cf0
rel,=[x for x in sp.check_output(["readelf","-rW",node],text=True).splitlines()
      if x.startswith("00000000064e6cf0 ")]
assert "RELATIVE" in rel and rel.endswith("43bc980")
print(rel)
flag=op(0x9c5).imm
tag=op(0x9fa).imm
success=op(0x1401c).imm
overflow=op(0xdd1).imm
assert flag==op(0xd48).imm==op(0xccc).imm==4
assert tag==op(0xcfa).imm==op(0xd89).imm==2
assert success==op(0xe8d).imm==op(0xcca).imm==3
assert ins[0x2970a69].op_str=="eax, eax" and ins[0x2970a69].mnemonic=="xor"
# Stack offsets of amount versus first 16-byte journal copy.
assert op(0xdfd).mem.disp==16
def dst(a):
    return ins[0x2970000+a].operands[0].mem.disp
assert dst(0xe6a)+dst(0xe06)-op(0xe60).mem.disp==48
assert dst(0xe79)==72 and op(0xe74).mem.disp==80
limit=1<<256
values=[0,1,2,2**64-1,2**64,2**128-1,2**128,2**192-1,2**192,limit-2,limit-1,
        int.from_bytes(bytes(range(32)),"little"),int.from_bytes(bytes(range(255,223,-1)),"little")]
def limbs(x):
    return [x>>(i*64)&((1<<64)-1) for i in range(4)]
lines=[]
for same,a,b0,provider in product(range(2),(0x81,0x85),(0x42,0x46),(2,5)):
    for i,x in enumerate(values):
        for j,amount in enumerate(values):
            for y in (values[(i+j)%len(values)],limit-1):
                fa,fb=a,b0
                debit,credit=x,y
                rows=[]
                code=success
                if same:
                    code=success*int(x>=amount)
                else:
                    if amount:
                        if not fa&flag:
                            rows.extend([tag,17])
                        fa|=flag
                        if amount>x:
                            code=0
                        else:
                            debit=x-amount
                    if code==success:
                        if not fb&flag:
                            rows.extend([tag,18])
                        fb|=flag
                        if y+amount>=limit:
                            code=overflow
                        elif amount:
                            credit=y+amount
                            rows.extend([op(0xe3a).imm,17])
                translated=(op(0x14527).imm>>((code<<op(0x14524).imm)&31))&255
                lines.append(" ".join(map(str,[same,a,b0,provider,code,translated,fa,fb,len(rows)//2,
                    *limbs(x),*limbs(y),*limbs(amount),*limbs(debit),*limbs(credit),*rows])))
cases=("\n".join(lines)+"\n").encode()
print("cases",len(lines),digest(cases))
changes=[("carry = first || second","carry = first && second"),
         ("from.address == to.address","from.address[..19] == to.address[..19]"),
         ("account.flags & 4","account.flags & 2"),("from.balance = debit;","let _ = debit;"),
         ("row[48..80]","row[47..79]"),("Transfer::Overflow => 0x30","Transfer::Overflow => 0x2f"),
         ("Transfer::Insufficient => 0x12","Transfer::Insufficient => 0x30")]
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
