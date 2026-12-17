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
for bounds in elf.mat.fde_rows(image, [entry, elf.LOOKUP]).values():
    print("FDE", *map(hex, bounds))
print(sp.check_output(["objdump", "--version"], text=True).splitlines()[0])
for lo, hi in [(0x422e674,0x422e6b6),(entry,0x3266629),(0x3266ef5,0x3266f3d),
               (0x3266fa7,0x3266fb0),(0x3266fd7,0x3266ffe),(0x326702b,0x326709c),
               (0x326719d,0x32671a5),(0x32671e1,0x326729d),(0x3267449,0x326746d)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for marker in (0xc4,0xc5,0xc6,0xd9,0xda,0xdb):
    raw = image.read(0x70087c+4*marker,4)
    print(hex(marker),raw.hex(),hex(0x70087c+struct.unpack("<i",raw)[0]))
ptr, n = image.word(0x64622f0), image.word(0x64622f8)
print("descriptor",hex(ptr),n,image.read(ptr,n))

def observe(m, buf):
    m.reset()
    m.add_region(4096,32,b'\xaa'*32)
    m.add_region(8192,40,struct.pack("<4QBBHB",12288,len(buf),12288,len(buf),1,85,32,0))
    m.add_region(12288,len(buf),buf)
    m.regs[7],m.regs[6] = 4096,8192
    m.stops = {0x3267241:"bin",0x3267467:"str"}
    try:
        m.run(entry,limit=120)
        assert m.regs[0]==4096
        tag = m.load(4096,1)
        result = f"err {tag} {m.load(4104,8)}"
    except elf.mat.Boundary as stop:
        addr = m.regs[6]
        if stop.kind == "bin":
            start,end = m.load(addr,8),m.load(addr+8,8)
            assert m.load(addr+16,8)==0
        else:
            start,end = addr,addr+m.regs[2]
        assert 12288 <= start <= end <= 12288+len(buf)
        result = f"{stop.kind} {start-12288} {list(m.load_bytes(start,end-start))}"
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used
    assert m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    return f"{used} {result}"

cases = []
for n in range(32):
    for size in sorted({max(0,n-1),n,n+1}):
        cases.append(bytes([160+n])+bytes(range(size)))
for m,width in [(196,1),(197,2),(198,4),(217,1),(218,2),(219,4)]:
    cases += [bytes([m])+bytes(range(k)) for k in range(width)]
    for n in [0,1,3,2**(8*width)-1]:
        for size in (0,1,2,3,4):
            cases.append(bytes([m])+n.to_bytes(width,'big')+b'\xff\0AB'[:size])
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
for va in [0x326728c,0x32665e0,0x32671eb,0x3267255]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^1})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
