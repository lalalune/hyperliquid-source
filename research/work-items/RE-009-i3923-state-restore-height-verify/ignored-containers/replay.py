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
for bounds in elf.mat.fde_rows(image, [entry,0x14ba530,0x3046740,0x31d5e50,0x32caf70]).values():
    print("FDE", *map(hex, bounds))
print(sp.check_output(["objdump", "--version"], text=True).splitlines()[0])
print("UTF8",hex(image.relative[0x64dfca8]))
print("scalar",hex(image.relative[0x64dff68]))
for lo,hi in [(0x326670d,0x3266718),(0x32667c7,0x3266801),(0x3266ade,0x3266b07),
              (0x3266e5e,0x3266e70),(0x32672d5,0x3267330),(0x32673f6,0x3267431),
              (0x31d5e50,0x31d6461)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for base,indices in [(0x6d7238,range(18)),(0x4636c0,range(33)),(0x6d6eb4,range(192,224))]:
    for index in indices:
        raw=image.read(base+index*4,4)
        print(hex(base),index,raw.hex(),hex(base+struct.unpack("<i",raw)[0]))
for a in (0x63f8470,0x64622f0):
    print(hex(a),image.read(a,24).hex(),image.read(image.word(a),image.word(a+8)))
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
        assert t==0x4325c4 and (cpu.load(obj,8),cpu.load(obj+8,8))==(0x458fc8,8)
        messages.append((image.read(t+1,15)+image.read(0x458fc8,8)+image.read(t+18,1)).decode())
        cpu.store_bytes(out,struct.pack("<3Q",96,16384,63))
        elf.mat.clobber(cpu,out)
    m.stubs = {0x141e3a0:formatter}
    try:
        m.run(entry,limit=5000)
        assert m.regs[0]==4096
        result = f"err {m.load(4096,1)} {m.load(4104,8)}"
        if m.load(4096,1)==2:
            result = f"marker {m.load(4096,2)}"
        if m.load(4096,1)==8:
            result = "err 8 0"  # tag only
        if messages:
            assert m.load(4096,1)==6 and m.load(4112,8)==16384
            msg, = messages
            result = "missing "+msg
    except elf.mat.Boundary as stop:
        assert m.regs[6]==8192 and m.regs[2]==0
        n = m.regs[5] if stop.kind=="array" else m.load(m.regs[4]+0x78,4)-m.regs[5]
        result = f"{stop.kind} {n-1}"
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used
    assert m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    return f"{used} {m.load(8226,2)} {result}"

exchange = b'\xa8exchange!'
unknown = b'\xa1x'
bodies = []
for marker,width in ((128,0),(144,0),(220,2),(221,4),(222,2),(223,4)):
    is_map = marker in (128,222,223)
    for count in (0,1,2):
        header = bytes([marker])+count.to_bytes(width,'big') if width else bytes([marker+count])
        for child in ('90','810190','92c3d4ffc1','cd0102','a1ff','c40100','c1'):
            pair = (b'\x91\x01' if is_map else b'') + bytes.fromhex(child)
            value = header + pair*count
            bodies.append(b'\x82'+unknown+value+exchange)
            bodies.extend(b'\x81'+unknown+value[:k] for k in range(1,len(value)+1))
for h in ('92808101cd21','9181d5ff21','df80000000','dfffffffff','ddffffffff','81c1','8191c1','9181c001'):
    bodies.append(b'\x81'+unknown+bytes.fromhex(h))
for n in (29,30,31):
    bodies.append(b'\x82'+unknown+b'\x91'*n+b'!'+exchange)
cases = [(d,b) for d in (2,3,4,32) for b in dict.fromkeys(bodies)]
machine = elf.mat.TraceMachine(image)
expected = [observe(machine,b) for b in cases]
inputs = ''.join(str(d)+' '+' '.join(map(str,b))+'\n' for d,b in cases)
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet.parent/"seek-exchange/probe.rs","-o",exe],check=True)
        actual = sp.check_output([exe],input=inputs,text=True).splitlines()
        assert actual==expected, next((r for r in zip(cases,actual,expected) if r[1]!=r[2]),None)
        print("opt",opt,"matches",len(actual))
for (d,buf),want,got in zip(cases,expected,actual):
    print(d,buf.hex(),want,got,sep=" | ")
for va in [0x31d6123,0x31d63f8,0x31d6404,0x31d5eb2]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^(4 if va==0x31d6404 else 1)})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected)
                if va != 0x31d5eb2 or b[1][0] == 129)
    assert delta
    print(hex(va),"bit flip differences",delta)
