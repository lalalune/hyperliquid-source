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
tables = [0x63f9a38, 0x6400ec8, 0x6408ad0, 0x640a178]
adapters = [image.relative[t+32] for t in tables]
entries = [entry, 0x5ca84b0, pad, *adapters]
bounds = elf.mat.fde_rows(image, entries)
for start in entries:
    end = bounds[start][1]
    print("FDE", hex(start), hex(end))
    if start in adapters:
        print(image.code(start, end-start).hex())
for start, end in [(0x5ca8624,0x5ca8644), *[(v,bounds[v][1]) for v in adapters]]:
    print(sp.check_output(["objdump","-d","-w","-Mintel",f"--start-address={start}",
                           f"--stop-address={end}",elf.BINARY],text=True).split(">:")[-1].rstrip())
prefix = [image.read(v+1,image.read(v,1)[0]).decode() for v in (0x431e54,0x434f0b)]
print("jump offsets", image.read(0x948ca0,16).hex())

class Trace(elf.mat.TraceMachine):
    def step(self, va):
        if va == 0x5ca8642:
            self.observed_call = self.regs[1],self.regs[7],self.regs[6]
        return super().step(va)

def observe(m, base, data, table, raw, stop=False):
    m.reset()
    m.observed_call = None
    m.add_region(4096,16,struct.pack("<QQ",4104,base+1))
    m.add_region(base-8,32,struct.pack("<4Q",42,data,table,37))
    m.add_region(data,24,struct.pack("<3Q",len(raw)+1,32768,len(raw)))
    m.add_region(32768,len(raw)+1,raw+b"!")
    m.add_region(8192,24,struct.pack("<3Q",123,12288,0))
    m.add_region(12288,32,struct.pack("<4Q",0,0,0,16384))
    m.regs[7],m.regs[6]=4096,8192
    m.stops={16384:"write"}
    if stop:
        m.stops.update({image.word(table+j):"slot" for j in (24,32)})
    try:
        m.run(entry,limit=100)
    except elf.mat.Boundary as boundary:
        f,receiver,formatter=m.observed_call
        assert formatter==8192
        if stop:
            assert boundary.kind=="slot"
            return f,receiver
        assert boundary.kind=="write" and m.regs[7]==123
        return f,receiver,m.load_bytes(m.regs[6],m.regs[2])
    raise AssertionError("missing sink")

machine=Trace(image)
rows=[]
wanted=[]
cases=[]
for table in tables:
    slots=[image.word(table+j) for j in range(0,40,8)]
    print(hex(table), image.read(table,40).hex(), *map(hex,slots))
    for base,data in [(20480,24576),(28672,36864)]:
        for raw in (b"", b"x\0y", "décode".encode(), b"x"*127):
            cases.append((base,data,table,raw))
            f,receiver,msg=observe(machine,*cases[-1])
            assert (f,receiver,msg)==(slots[4],data,raw)
            for stage in range(2):
                rows.append(" ".join(map(str,[stage,base,data,table,*slots,*raw])))
                wanted.append(f"{f:x} {receiver:x} "+prefix[stage]+msg.decode())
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
for va,mask in [(0x5ca8627,8),(0x5ca862f,0x38)]:
    mutant=Trace(image,{va:image.code(va,1)[0]^mask})
    delta=sum(observe(mutant,*case,True)!=observe(machine,*case,True) for case in cases)
    assert delta==len(cases)
    print(hex(va),"changed transfers",delta)
