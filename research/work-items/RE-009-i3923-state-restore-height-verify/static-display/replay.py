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
pad = image.word(0x64df720)
assert image.word(0x64df4b0) == 0x5ca84b0 and pad == 0x167fa70
for start, (_, end) in elf.mat.fde_rows(image, [entry, 0x5ca84b0, pad]).items():
    print("FDE", hex(start), hex(end))
for start, end in [(0x5c3ee57,0x5c3ee71),(0x5c3ef59,0x5c3ef73),(entry,entry+9),
                   (0x5ca84b0,0x5ca84fc),(pad,pad+37),(0x167fde0,0x167fe01)]:
    print(sp.check_output(["objdump","-d","-w","-Mintel",f"--start-address={start}",
                           f"--stop-address={end}",elf.BINARY],text=True).split(">:")[-1].rstrip())
prefix = [image.read(v+1,image.read(v,1)[0]).decode() for v in (0x431e54,0x434f0b)]
print("jump offsets", image.read(0x948ca0,16).hex())

def observe(m, word):
    m.reset()
    m.add_region(4096,16,struct.pack("<QQ",4104,word))
    m.add_region(8192,24,struct.pack("<3Q",123,12288,0))
    m.add_region(12288,32,struct.pack("<4Q",0,0,0,16384))
    m.regs[7],m.regs[6]=4096,8192
    m.stops={16384:"write"}
    try:
        m.run(entry,limit=100)
    except elf.mat.Boundary as stop:
        assert m.regs[7]==123
        return m.regs[6],m.regs[2]
    raise AssertionError("missing sink")

machine=elf.mat.TraceMachine(image)
rows=[]
wanted=[]
for word in [0x63f8470,0x6400340,0x64c2ef0,0x64c2dd0,0x64c3308,0x64c2fb8,0x64c39a8]:
    ptr,n=observe(machine,word)
    assert (ptr,n)==(image.relative[word],image.word(word+8))
    raw=image.read(ptr,n)
    print(hex(word),image.read(word,24).hex(),hex(ptr),n,raw.hex())
    for stage in range(2):
        rows.append(" ".join(map(str,[stage,word,ptr,n,*raw])))
        wanted.append(prefix[stage]+raw.decode())
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe=Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet/"probe.rs","-o",exe],check=True)
        actual=sp.check_output([exe],input="\n".join(rows),text=True).splitlines()
        assert actual==wanted
        print("opt",opt,"matched",len(rows))
for a,b in zip(wanted,actual):
    print(repr(a),repr(b))
for va in [0x5ca84e0,0x5ca84e6]:
    mutant=elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^8})
    diff=observe(mutant,word)!=observe(machine,word)
    assert diff
    print(hex(va),"sink changed",diff)
