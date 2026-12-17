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
for bounds in elf.mat.fde_rows(image, [entry,0x3bbf120,0x3bc0230,0x3046740,0x31d5e50,0x32caf70]).values():
    print("FDE", *map(hex, bounds))
print(sp.check_output(["objdump", "--version"], text=True).splitlines()[0])
for slot in [0x6474d10,0x64dfed0]:
    print(hex(slot),hex(image.relative[slot]))
assert image.relative[0x6474d10]==0x3c4cf30
for lo,hi in [(0x422e6aa,0x422e6af),(0x3266718,0x3266796),(0x3266823,0x32668e2),
              (0x3266936,0x3266a0c),(0x3266b6f,0x3266ba1),(0x3266c38,0x3266cbd),(0x32674da,0x326754d),(0x326771a,0x3267728),
              (0x3bbf120,0x3bbf189),(0x3bc0230,0x3bc0299),(0x3046740,0x30467cc),
              (0x452a050,0x452a060),(0x3c4cf30,0x3c4cf49),(0x5c4f380,0x5c4f397),
              (0x5c4f607,0x5c4f624),(0x5c4f40d,0x5c4f42a)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for base,indices in [(0x700c48,[193,220,221,222,223]),(0x945134,[10,11])]:
    for index in indices:
        raw=image.read(base+index*4,4)
        print(hex(base),index,raw.hex(),hex(base+struct.unpack("<i",raw)[0]))
for a,n in [(0x44f07a,30),(0x458d38,8),(0x94520c,3),(0x454c20,16)]:
    print(hex(a),image.read(a,n))
def observe(m, pair):
    depth,buf = pair
    m.reset()
    m.add_region(4096,32,b'\xaa'*32)
    m.add_region(8192,40,struct.pack("<4QBBHB",12288,len(buf),12288,len(buf),1,85,depth,0))
    m.add_region(12288,len(buf),buf)
    m.regs[7],m.regs[6] = 4096,8192
    m.stops = {0x3266b02:"map",0x3266e6b:"array"}
    messages = []
    def formatter(cpu):
        out,t,args = cpu.regs[7],cpu.regs[6],cpu.regs[2]
        obj = cpu.load(args,8)
        assert t==0x44f07a and cpu.load(args+8,8)==0x5c4f380
        assert cpu.load(args+24,8)==0x452a050
        assert cpu.load(cpu.load(args+16,8)+8,8)==0x6474cf8
        kind = cpu.load(obj,1)
        name = {10:image.read(0x458d38,8),11:image.read(0x94520c,3)}[kind]
        messages.append((image.read(t+1,14)+name+image.read(t+17,11)+image.read(0x454c20,16)).decode())
        cpu.store_bytes(out,struct.pack("<3Q",96,16384,63))
        elf.mat.clobber(cpu,out)
    m.stubs = {0x141e3a0:formatter}
    m.run(entry,limit=5000)
    assert m.regs[0]==4096
    tag = m.load(4096,1)
    assert tag in (1,2,6,8)
    assert bool(messages)==(tag==6)
    if tag==6:
        assert m.load(4112,8)==16384
        msg, = messages
        result = "owned "+msg
    elif tag==2:
        result = f"marker {m.load(4096,2)}"
    elif tag==8:
        result = "depth"
    else:
        result = f"err {tag} {m.load(4104,8)}"
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used
    assert m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    return f"{used} {m.load(8226,2)} {result}"

keys = [bytes([k]) for k in range(128,160)] + [b'\xc1']
for tag,w in [(220,2),(221,4),(222,2),(223,4)]:
    keys.extend(bytes([tag])+n.to_bytes(w,'big') for n in (0,1,16,2**(8*w)-1))
    keys.extend(bytes([tag])+b'\xff'*i for i in range(w))
cases = [(d,root+k+tail) for d in (2,3,32,65535) for k in keys
         for root in (b'\x81',b'\x82\x01\xc0') for tail in (b'',b'\xc1\x00!')]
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
for va in [0x3bbf12c,0x3bc023c,0x326771f]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^1})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
