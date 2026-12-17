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

entry=image.word(0x64e0a40)
assert entry==0x5c3ee30
print("caller",hex(0x422eae0),image.code(0x422eae0,7).hex(),hex(entry))
for start, (_, end) in elf.mat.fde_rows(image,[entry,0x5c3ed30,0x5c3ed40,0x5c3ee10]).items():
    print("FDE",hex(start),hex(end))
    print(sp.check_output(["objdump","-d","-w","-Mintel",f"--start-address={start}",
                           f"--stop-address={end}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for va in (0x1688a20,0x1689420,0x1686ad0,0x5c3e4f0):
    print("formatter prefix",hex(va),image.code(va,32).hex())
print("digit table",image.read(0x46ea12,20))
table=image.read(0x944260,36)
print("0x944260",table.hex(),*[hex(0x944260+x) for x in struct.unpack("<9i",table)])
for at in (0x64df6c8,0x64e0ac0,0x64df720,0x64df4b0,0x64df6f0,0x64e0270):
    print(hex(at),hex(image.word(at)))
for at in (0x431e54,0x4493ae,0x44dd05,0x4426db,0x434f0b,0x43e48f,0x4410b7,0x43ac68):
    print(hex(at),image.read(at,60).split(b'\0')[0]+b'\0')
print("0x944323",image.read(0x944323,51))

def observe(m,row):
    m.reset()
    out=[]
    m.add_region(4096,32,struct.pack("<4Q",*row))
    m.add_region(8192,16,struct.pack("<2Q",123,12288))
    m.add_region(12288,32,struct.pack("<4Q",0,0,0,16384))

    def fmt(c):
        dest,vt,at,args=c.regs[7],c.regs[6],c.regs[2],c.regs[1]
        assert (dest,vt)==(123,12288)
        while c.load(at,1):
            n=c.load(at,1)
            at+=1
            if n!=192:
                out.append(image.read(at,n).decode())
                at+=n
                continue
            arg,fn=c.load(args,8),c.load(args+8,8)
            args+=16
            if fn in widths:
                out.append(str(c.load(arg,widths[fn])))
            elif fn==0x5c3e4f0:
                ptr=c.load(arg,8)
                out.append(f"Marker({c.load(ptr,1)},{c.load(ptr+1,1)})")
            else:
                assert fn in (0x5c3ed30,0x5c3ed40,0x5c3ee10)
                c.regs[7],c.regs[6]=arg,8192
                c.run(fn,limit=200)
        elf.clobber(c,0)

    def write(c):
        assert c.regs[7] in (123,8192)
        ptr,n=c.regs[6],c.regs[2]
        if ptr in (0x944323,0x944342):
            out.append(image.read(ptr,n).decode())
        else:
            out.append(f"Text({ptr},{n})")
        elf.clobber(c,0)

    def io(c):
        assert c.regs[6]==8192
        out.append(f"IO({c.load(c.regs[7],8)})")
        elf.clobber(c,0)

    widths={0x1688a20:4,0x1689420:8,0x1686ad0:1}
    m.stubs={0x1680500:fmt,0x5ca84b0:io,16384:write,0x167fa70:write}
    m.regs[7],m.regs[6]=4096,8192
    m.run(entry,limit=200)
    return "".join(out)

rows=[(tag|(n<<32)|(i<<8)|(17<<16),x,flags,5+i)
      for tag in range(9) for i,(n,x,flags) in enumerate([
          (0,0,0),(1,1,257),(2**31,2**32,513),(2**32-1,2**64-1,769),
          (42,17,0xff00),(999,123,0x102)])]
inputs=[" ".join(map(str,row)) for row in rows]
machine=elf.mat.TraceMachine(image)
expected=[observe(machine,row) for row in rows]
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0", "3"):
        exe = Path(tmp) / "probe"
        sp.run(["rustc", "+1.95.0", "--edition=2024", "-C", "opt-level=" + opt,
                packet / "probe.rs", "-o", exe], check=True)
        actual = sp.check_output([exe], input="\n".join(inputs), text=True).splitlines()
        assert actual == expected, next((r for r in zip(inputs, actual, expected) if r[1]!=r[2]), None)
        print("opt", opt, "matches", len(actual))
for row in zip(inputs, expected, actual):
    print(*row, sep=" | ")
for va,bit in [(0x5c3ee83,4),(0x5c3ed4a,1),(0x5c3efc0,8),(0x5c3efec,1)]:
    mutant=elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^bit})
    delta=sum(observe(mutant,row)!=v for row,v in zip(rows,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
