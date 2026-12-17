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

entry = 0x3266520
helper = image.relative[0x64e4220]
assert helper == 0x341ff00
print("slot",hex(helper))
for bounds in elf.mat.fde_rows(image,[entry,elf.LOOKUP,helper]).values():
    print("FDE", *map(hex,bounds))
print(sp.check_output(["objdump","--version"], text=True).splitlines()[0])
for lo,hi in [(0x422e674,0x422e6b6),(entry,0x3266629),(helper,0x34201bb)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                          f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
widths = dict(zip(range(202,212),[4,8,1,2,4,8,1,2,4,8]))
for marker in [192,194,195,*widths]:
    for base,index in [(0x70087c,marker),(0x77ad80,marker-192)]:
        raw = image.read(base+4*index,4)
        print(hex(marker),hex(base),raw.hex(),hex(base+struct.unpack("<i",raw)[0]))
print("fixneg",image.read(0x77ad80+128,4).hex())
visitors = {
    0x3ba6b40:"u8",0x3bc3d20:"u16",0x3bc5ea0:"u32",0x3bc91d0:"u64",
    0x3ba19a0:"i8",0x3bb1620:"i16",0x3bb5be0:"i32",0x3bbaf50:"i64",
    0x3bac280:"f32",0x3baf150:"f64",0x3b95870:"bool",0x3b96b20:"null",
}
def observe(m, buf):
    m.reset()
    m.add_region(4096,32,b'\xaa'*32)
    m.add_region(8192,40,struct.pack("<4QBBHB",12288,len(buf),12288,len(buf),1,85,32,0))
    m.add_region(12288,len(buf),buf)
    m.regs[7],m.regs[6] = 4096,8192
    m.stops = visitors
    try:
        m.run(entry,limit=120)
        assert m.regs[0]==4096
        result = f"err {m.load(4096,1)} {m.load(4104,8)}"
    except elf.mat.Boundary as stop:
        assert m.regs[7]==4096
        k = stop.kind
        value = m.xmm[0] if k.startswith('f') else 0 if k=='null' else m.regs[6]
        result = f"{k} {value}"
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used
    assert m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    return f"{used} {result}"

cases = [bytes([m,42]) for m in [*range(128),*range(224,256),192,194,195]]
for marker,w in widths.items():
    head = bytes([marker])
    cases.extend(head+bytes(range(k)) for k in range(w))
    high = 1<<(8*w-1)
    values = [0,1,high-1,high,high*2-1,int.from_bytes(bytes(range(1,w+1)),'big')]
    if marker in [202,203]:
        inf = 0x7f800000 if w==4 else 0x7ff0000000000000
        values += [inf,inf+1,inf+high]
    for n in values:
        cases.extend(head+n.to_bytes(w,'big')+suffix for suffix in (b'',b'!'))
machine = elf.mat.TraceMachine(image)
expected = [observe(machine,b) for b in cases]
inputs = ''.join(' '.join(map(str,b))+'\n' for b in cases)
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet/"probe.rs","-o",exe],check=True)
        actual = sp.check_output([exe],input=inputs,text=True).splitlines()
        assert actual==expected, next((r for r in zip(cases,actual,expected) if r[1]!=r[2]),None)
        print("opt",opt,"matches",len(actual))
for buf,want,got in zip(cases,expected,actual):
    print(buf.hex(),want,got,sep=" | ")
for va in [0x3420021,0x3420193,0x342013f,0x34200d5]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^1})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
