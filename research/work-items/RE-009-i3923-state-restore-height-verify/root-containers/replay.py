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
for bounds in elf.mat.fde_rows(image, [entry,0x2f7fe90,0x3046740,0x32caf70]).values():
    print("FDE", *map(hex, bounds))
print(sp.check_output(["objdump", "--version"], text=True).splitlines()[0])
for lo, hi in [(0x422e674,0x422e6b6),(entry,0x3266629),(0x3266671,0x32666bf),(0x3266718,0x3266738),(0x32672cd,0x326739f),(0x32674ac,0x32674da),(0x326766c,0x326769a),(0x32677f2,0x326780c),
               (0x3266e36,0x3266ef5),(0x3266f3d,0x3266fd7),(0x3266ffe,0x3267054)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for marker in (0xc1,0xdc,0xdd,0xde,0xdf):
    raw = image.read(0x70087c+4*marker,4)
    print(hex(marker),raw.hex(),hex(0x70087c+struct.unpack("<i",raw)[0]))
ptr, n = image.word(0x64622f0), image.word(0x64622f8)
print("descriptor",hex(ptr),n,image.read(ptr,n))

def observe(m, pair):
    depth,buf = pair
    m.reset()
    m.add_region(4096,32,b'\xaa'*32)
    m.add_region(8192,40,struct.pack("<4QBBHB",12288,len(buf),12288,len(buf),1,85,depth,0))
    m.add_region(12288,len(buf),buf)
    m.regs[7],m.regs[6] = 4096,8192
    m.stops = {0x3266718:"map",0x3266e6b:"array",0x1681e40:"panic"}
    messages = []
    def format_stub(cpu):
        out,t,args = cpu.regs[7],cpu.regs[6],cpu.regs[2]
        obj = cpu.load(args,8)
        if t==0x4325c4:
            assert (cpu.load(obj,8),cpu.load(obj+8,8))==(0x458fc8,8)
            msg = image.read(t+1,15)+image.read(0x458fc8,8)+image.read(t+18,1)
        else:
            assert t==0x44a7ff and cpu.load(obj,8)==0
            pair = cpu.load(args+16,8)
            assert (cpu.load(pair,8),cpu.load(pair+8,8))==(0x64628c0,0x64624d0)
            msg = image.read(t+1,15)+b'0'+image.read(t+18,11)+image.read(0x793e47,33)
        messages.append(msg.decode())
        cpu.store_bytes(out,struct.pack("<3Q",96,16384,63))
        elf.mat.clobber(cpu,out)
    m.stubs = {0x141e3a0:format_stub}
    try:
        m.run(entry,limit=800)
        assert m.regs[0]==4096
        tag = m.load(4096,1)
        if messages:
            assert [m.load(4096+k,8) for k in (8,16,24)]==[96,16384,63]
            msg, = messages
            result = f"err {tag} {msg}"
        else:
            result = f"err {tag} 0"
    except elf.mat.Boundary as stop:
        if stop.kind=="panic":
            assert depth==0 and m.regs[7] in [0x6464fa8,0x6464f78]
            return "panic"
        if stop.kind=='array':
            assert m.regs[6]==8192 and m.regs[2]==0
        result = f"{stop.kind} {m.load(m.regs[4]+0x78,4) if stop.kind=='map' else m.regs[5]}"
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used
    assert m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    return f"{used} {m.load(8226,2)} {result}"

for a,n in [(0x4325c4,20),(0x458fc8,8),(0x44a7ff,31),(0x793e47,33)]:
    print(hex(a),image.read(a,n))
print("underflow slot",hex(image.relative[0x64df848]))
bodies = [bytes([m,42]) for m in range(128,160)]
for marker,w in [(220,2),(221,4),(222,2),(223,4)]:
    bodies += [bytes([marker])+n.to_bytes(w,'big')+b'!' for n in (0,1,2,256,2**(8*w)-1)]
cases = [(d,b) for d in (0,1,2,32,65535) for b in bodies]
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
for va in [0x326668c,0x3266e51,0x32672cf,0x3266694,0x3266e59]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^1})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
