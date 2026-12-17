from pathlib import Path
import hashlib
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, "tools")
import re16_path_loader115 as elf

packet = Path(__file__).resolve().parent
data = elf.BINARY.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version.split()[0], sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
image = elf.mat.Image(data)
import struct

entry = 0x5c3e4f0
for start, (_, end) in elf.mat.fde_rows(image,[entry,0x5c3eac0,0x5c3ec00]).items():
    print("FDE",hex(start),hex(end))
    print(sp.check_output(["objdump","-d","-w","-Mintel",f"--start-address={start}",
                           f"--stop-address={end}",elf.BINARY],text=True).split(">:")[-1].rstrip())

print("caller",image.code(0x5c3eec8,7).hex())
assert 0x5c3eecf + struct.unpack("<i",image.code(0x5c3eecb,4))[0] == entry
table = image.read(0x943edc,900)
print("0x943edc",table.hex())
targets = [0x943edc+d for d in struct.unpack("<225i",table)]
assert image.code(0x5c3eab4,2)==b'\x0f\x0b'
tags = [n for n,t in enumerate(targets) if t!=0x5c3eab4]
print("pad integral",hex(image.word(0x64dfa00)))
print("digits",image.read(0x46ea12,200))

def observe(m,tag,value):
    m.reset()
    out=[]
    m.add_region(4096,16,struct.pack("<QBB6x",4104,tag,value))
    m.add_region(8192,24,struct.pack("<3Q",123,12288,0))
    m.add_region(12288,32,struct.pack("<4Q",0,0,0,16384))

    def write(c):
        assert c.regs[7]==123
        ptr,n=c.regs[6],c.regs[2]
        out.append(image.read(ptr,n).decode())
        elf.clobber(c,0)

    def number(c,signed=False):
        assert c.regs[6]==8192
        v=c.load(c.load(c.regs[7],8),1)
        out.append(str(v-256 if signed and v>=128 else v))
        elf.clobber(c,0)

    m.stubs={16384:write,0x5c3eac0:lambda c:number(c,True),0x5c3ec00:number}
    m.regs[7],m.regs[6]=4096,8192
    m.run(entry,limit=200)
    return "".join(out)

machine=elf.mat.TraceMachine(image)
for tag in tags:
    print(hex(tag),hex(targets[tag]),observe(machine,tag,255))

rows=[(tag,v) for tag in tags for v in (range(256) if tag in (0,128,144,160,224) else (0,255))]
expected=[observe(machine,*r) for r in rows]
invalid=[n for n in range(256) if n not in tags]
prefix=image.read(0x44dd06,image.read(0x44dd05,1)[0]).decode()
print("0x44dd05",image.read(0x44dd05,len(prefix)+3).hex())
inputs=[f"{2+(tag<<8)+(v<<16)} 0 0 0" for tag,v in rows+[(n,0) for n in invalid]]
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe=Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet/"probe.rs","-o",exe],check=True)
        actual=sp.check_output([exe],input="\n".join(inputs),text=True).splitlines()
        assert actual==[prefix+x for x in expected]+[""]*len(invalid)
        print("opt",opt,"matched",len(rows),"guarded",len(invalid))
for row,v,w in zip(rows,expected,actual):
    print(*row,v,w,sep=" | ")
for va,bit in [(0x5c3e549,1),(0x5c3e505,8),(0x5c3e743,1)]:
    mutant=elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^bit})
    delta=sum(observe(mutant,*r)!=v for r,v in zip(rows,expected))
    assert delta
    print(hex(va),"differences",delta)
