"""Follow a single synthetic partition between #115 caller and guard."""
from pathlib import Path
from hashlib import sha256
import struct
import sys
import tempfile
import subprocess as sp
import capstone
sys.path.insert(0,"tools")
import x86_115 as x

if not __debug__:
    raise RuntimeError("enable assertions")
blob = x.BINARY.read_bytes()
assert sha256(blob).hexdigest()==x.SHA256
image = x.Image(blob)
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
print("RE-007 #115",x.SHA256,capstone.__version__,sp.getoutput("rustc --version"))
for a in (0x3bf4430,0x3c6ddd0,0x3914b40,0x45584b0,0x4371cb0,0x3d9b8d0,0x3bf4950):
    start,end = image.fde(a)
    assert start==a
    code = blob[image.offset(a):image.offset(end)]
    print("FDE",hex(a),hex(end),sha256(code).hexdigest())
    if a==0x3bf4430:
        for i in md.disasm(code,a):
            if 0x3bf45b1<=i.address<=0x3bf4837:
                print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")

m = x.Machine(image)
m.real = {0x3c6ddd0,0x45584b0,0x4371cb0,0x3d9b8d0}
state = x.HEAP_BASE
accounts,folder,out = state+1024,state+4096,state+4200
put,read = m.memory.put_bytes,m.memory.bytes_at
def words(addr,*values):
    put(addr,struct.pack("<"+"Q"*len(values),*values))

def run(pc,stop):
    for _ in range(50000):
        if pc==stop:
            return
        if pc not in m.cache:
            m.cache[pc]=x.decode(m.read_code,pc)
        m.seen.add(pc)
        pc=m.step(m.cache[pc])
    raise RuntimeError("step bound")

def partition(cpu):
    r=cpu.regs
    vec,src=r[x.RDI],r[x.RSI]
    ptr,count,ctx=struct.unpack("<3Q",read(src,24))
    assert (ptr,count)==(accounts,n)
    words(folder,21,out,0,src+16,0)
    r[x.RDI],r[x.RSI],r[x.RDX],r[x.RCX]=folder,ptr,count,folder
    cpu.push(x.RETURN_SENTINEL)
    run(0x3914b40,x.RETURN_SENTINEL)
    put(vec,read(folder,24))

def compare(cpu):
    assert cpu.regs[x.RDX]==20
    a,b=[read(cpu.regs[j],20) for j in (x.RDI,x.RSI)]
    cpu.regs[x.RAX]=((a>b)-(a<b))&x.MASK[8]

m.calls={0x3d9d170:partition,0x4562de0:lambda cpu:None}
report=0x3bf480c+0x28f069c
memcmp=0x64dfb50
for slot in (report,memcmp):
    m.memory.statics[slot]=slot
print("report",hex(report),hex(image.relative()[report]))
m.slots={report:lambda cpu: reports.append(cpu.regs[x.RDI]),memcmp:compare}
expected=[]
for first,second in [(1,7),(7,1),(7,7),(2**64-1,9)]:
    for n in range(21):
        for span in (3,20):
            reports=[]
            m.seen.clear()
            m.memory.reset(20000)
            r=m.regs=[0]*16
            r[x.RSP]=x.STACK_TOP-0x200
            r[x.RAX],r[x.RCX],r[x.R14],r[x.R15]=first,second,state,(1<<63)+1
            words(r[x.RSP]+128,first)
            words(state+0x378,accounts,n)
            for j in range(n):
                addr=accounts+112*j
                data=state+6000+j*512
                key=[first,second,100+(n-j)%span][min(j,2)]
                put(addr+88,b"2"+bytes(11)+key.to_bytes(8,"big"))
                value=[2**64-1,7,0,13,3][j%5]
                token=first if j%7!=4 else 0
                if j%2:
                    words(addr,1<<63,data,0,1)
                    put(data+0x16a,b"\1\0")
                    words(data+8,token)
                    words(data+96,value,88,99)
                else:
                    words(addr,2,data,1,1)
                    words(data+32,token,value,88,99)
            run(0x3bf45d4,0x3bf4837)
            assert {0x3914b40,0x3d9b8d0,0x3bf4829}<=m.seen
            assert r[x.RSI]==state and all(v==0 for v in reports)
            cap,ptr,head,length=struct.unpack("<4Q",read(r[x.RSP]+16,32))
            assert (cap,ptr,head)==(21,out,0)
            rows=[]
            for j in range(length):
                addr=out+40*j
                rows.append(read(addr,20).hex()+"=%d,%d"%struct.unpack("<QQ",read(addr+24,16)))
            line=f"{first} {second} {n} {span} {read(r[x.RDX],20).hex()} {r[x.RCX]} {r[x.R8]} {len(reports)}"
            expected.append(" ".join([line]+rows))
            print(expected[-1])

src=Path("src/node115-risk-spot-balance-guards/src")
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    for file in src.glob("*.rs"):
        (root/file.name).write_bytes(file.read_bytes())
    for name,file,old,new in [
        ("base","lib.rs","",""),("repeat","lib.rs","",""),
        ("reverse","lib.rs","&mut rows);","&mut rows); rows.reverse();"),
        ("word","storage.rs","r.value[1]","r.value[0]"),
        ("once","caller_inputs.rs","report(0);","if wei != u64::MAX { report(0); }")
    ]:
        code=(src/file).read_text(encoding="utf-8")
        assert old in code
        (root/file).write_text(code.replace(old,new), encoding="utf-8")
        lib=root/"librisk.rlib"
        exe=root/"probe"
        sp.run(["rustc","--edition=2021","-O","--crate-type=lib","--crate-name=risk",root/"lib.rs","-o",lib],check=True)
        sp.run(["rustc","--edition=2021","-O",Path(__file__).with_name("probe.rs"),"--extern",f"risk={lib}","-o",exe],check=True)
        got=sp.check_output([exe],text=True).splitlines()
        assert len(got)==len(expected)
        print(name,sum(a==b for a,b in zip(got,expected)),"/",len(expected))
        assert (got==expected)==(name in ("base","repeat"))
        (root/file).write_text(code, encoding="utf-8")
