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
for lo, hi in [(0x422e674,0x422e6b6),(entry,0x3266629),(0x3266671,0x326667a),
               (0x3266e36,0x3266e3f),(0x3266f3d,0x3266fd7),(0x3266ffe,0x3267054)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for marker in (0xc1,0xdc,0xdd,0xde,0xdf):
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
    m.stops = {0x3266675:"map",0x3266e3a:"array"}
    try:
        m.run(entry,limit=120)
        assert m.regs[0]==4096
        tag = m.load(4096,1)
        if tag==2:
            result = f"err {m.load(4096,2)} 0"
        else:
            result = f"err {tag} {m.load(4104,8)}"
    except elf.mat.Boundary as stop:
        result = f"{stop.kind} {m.regs[2 if stop.kind=='map' else 5]}"
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used
    assert m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    return f"{used} {result}"

cases = [b'']+[bytes([m,42]) for m in [*range(128,160),193]]
for m,width in [(220,2),(221,4),(222,2),(223,4)]:
    cases += [bytes([m])+bytes(range(k)) for k in range(width)]
    cases += [bytes([m])+n.to_bytes(width,'big')+b'!' for n in
              [0,1,256,0xabcd,2**(8*width)-1,2**(8*width-1)]]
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
for va in [0x32665b0,0x32665c6,0x3266f59,0x326704e]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^1})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
