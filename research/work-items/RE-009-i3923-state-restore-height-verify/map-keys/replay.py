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
for bounds in elf.mat.fde_rows(image, [entry,0x16815e0,0x31d5e50,0x32caf70]).values():
    print("FDE", *map(hex, bounds))
print(sp.check_output(["objdump", "--version"], text=True).splitlines()[0])
print("UTF8",hex(image.relative[0x64dfca8]))
for lo, hi in [(0x422e6aa,0x422e6af),(0x3266671,0x32666bf),(0x3266718,0x32667dc),
               (0x32668e2,0x3266b07),(0x3266ba1,0x3266c38),(0x3267431,0x3267449),
               (0x326754d,0x3267569),(0x32675af,0x32675fb),(0x326766c,0x326769a)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for marker in (196,197,198,217,218,219):
    raw = image.read(0x700c48+4*marker,4)
    print(hex(marker),raw.hex(),hex(0x700c48+struct.unpack("<i",raw)[0]))
ptr, n = image.word(0x64622f0), image.word(0x64622f8)
print("descriptor",hex(ptr),n,image.read(ptr,n))

def observe(m, pair):
    depth,buf = pair
    m.reset()
    m.add_region(4096,32,b'\xaa'*32)
    m.add_region(8192,40,struct.pack("<4QBBHB",12288,len(buf),12288,len(buf),1,85,depth,0))
    m.add_region(12288,len(buf),buf)
    m.regs[7],m.regs[6] = 4096,8192
    m.stops = {0x32caf70:"Exchange",0x31d5e50:"Unknown"}
    try:
        m.run(entry,limit=3000)
        assert m.regs[0]==4096
        result = f"err {m.load(4096,1)} {m.load(4104,8)}"
    except elf.mat.Boundary as stop:
        assert m.regs[6]==8192 and m.regs[2]==int(stop.kind=="Unknown")
        result = stop.kind
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used
    assert m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    return f"{used} {m.load(8226,2)} {result}"

keys = [b'exchange',b'',b'exchang',b'exchange!',b'EXCHANGE',b'\xff'*8,b'a'*31]
for i in range(8):
    for mask in (1,128):
        key = bytearray(b'exchange')
        key[i] ^= mask
        keys.append(bytes(key))
bodies = [b'']
for marker,w in [(160,0),(196,1),(197,2),(198,4),(217,1),(218,2),(219,4)]:
    def head(n):
        return bytes([marker])+n.to_bytes(w,'big') if w else bytes([marker+n])
    bodies.extend(head(len(k))+k+b'!' for k in keys)
    bodies.extend((head(8)+b'exchange')[:i] for i in range(1,w+9))
    if w:
        bodies.append(head(2**(8*w)-1)+b'!')
cases = [(d,h+b) for d,h in [(32,b'\x81'),(2,b'\xde\0\2'),(32,b'\xdf\xff\xff\xff\xff')] for b in bodies]
machine = elf.mat.TraceMachine(image)
expected = [observe(machine,b) for b in cases]
inputs = ''.join(str(d)+' '+' '.join(map(str,b))+'\n' for d,b in cases)
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet/"probe.rs","-o",exe],check=True)
        actual = sp.check_output([exe],input=inputs,text=True).splitlines()
        assert actual==expected, next((r for r in zip(cases,actual,expected) if r[1]!=r[2]),None)
        print("opt",opt,"matches",len(actual))
for (d,buf),want,got in zip(cases,expected,actual):
    print(d,buf.hex(),want,got,sep=" | ")
for va in [0x3266ad1,0x3266be6,0x3266bdd,0x32675b5]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^1})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
