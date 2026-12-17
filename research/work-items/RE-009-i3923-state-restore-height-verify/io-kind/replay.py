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

entry = 0x5c3ed30
for start, (_, end) in elf.mat.fde_rows(image,[entry,0x5ca84b0]).items():
    print("FDE",hex(start),hex(end))
    print(sp.check_output(["objdump","-d","-w","-Mintel",f"--start-address={start}",
                           f"--stop-address={end}",elf.BINARY],text=True).split(">:")[-1].rstrip())
assert image.word(0x64df4b0)==0x5ca84b0
for va,size in [(0x948ca0,16),(0x94a580,336),(0x94a6d0,168),(0x43b857,2)]:
    print(hex(va),image.read(va,size).hex())
prefix=[]
for site,fmt in [(0x5c3ee57,0x5c3ee6a),(0x5c3ef59,0x5c3ef6c)]:
    def ref(a):
        print(hex(a),image.code(a,7).hex())
        return a+7+struct.unpack("<i",image.code(a+3,4))[0]
    assert ref(site)==entry
    va=ref(fmt)
    prefix.append(image.read(va+1,image.read(va,1)[0]).decode())

def observe(m,word):
    m.reset()
    m.add_region(4096,16,struct.pack("<QQ",4104,word))
    m.add_region(8192,24,struct.pack("<3Q",123,456,0))
    out=[]
    def write(c):
        assert c.regs[2]==0x43b857
        args=c.regs[1]
        assert c.load(args+8,8)==0x5ca7380
        pair=c.load(args,8)
        ptr,n=c.load(pair,8),c.load(pair+8,8)
        assert n<100
        out.append(image.read(ptr,n).decode())
        elf.clobber(c,0)
    m.stubs={image.word(0x64df6f0):write}
    m.regs[7],m.regs[6]=4096,8192
    m.run(entry,limit=100)
    return out[0]

machine=elf.mat.TraceMachine(image)
words=[(i<<32)|low for i in range(42) for low in (3,0xffffffff)]
expected=[observe(machine,w) for w in words]
invalid=[(i<<32)|3 for i in (42,43,255,2**32-1)]
rows=[(stage,w) for stage in (0,1) for w in words+invalid]
inputs=[f"{s} {w} 0 0" for s,w in rows]
wanted=[prefix[s]+expected[words.index(w)] if w in words else "" for s,w in rows]
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe=Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet/"probe.rs","-o",exe],check=True)
        actual=sp.check_output([exe],input="\n".join(inputs),text=True).splitlines()
        assert actual==wanted
        print("opt",opt,"matched including guards",len(rows))
for row,v,w in zip(rows,wanted,actual):
    print(*row,repr(v),repr(w),sep=" | ")
for va,bit in [(0x5ca85be,1),(0x5ca85c8,1)]:
    mutant=elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^bit})
    def changed(w,v):
        try:
            return observe(mutant,w)!=v
        except AssertionError:
            return True
    delta=sum(changed(w,v) for w,v in zip(words,expected))
    assert delta
    print(hex(va),"differences or invalid reads",delta)
