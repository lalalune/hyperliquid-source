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
visitors = [0x3ba5700,0x3bb1210,0x3bb8fb0,0x3bb9d00]
bounds = elf.mat.fde_rows(image, [entry,0x33e4c40,0x31d5e50,0x1689590,*visitors])
for start,end in bounds.values():
    print("FDE",hex(start),hex(end))
assert image.relative[0x64e4228]==0x33e4c40
assert image.relative[0x64e0bc8]==0x1689590
print("helper 64e4228 -> 33e4c40, integer display 64e0bc8 -> 1689590")
print(sp.check_output(["objdump","--version"],text=True).splitlines()[0])
def dump(lo,hi):
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for start,end in bounds.values():
    if start in visitors or start in (0x33e4c40,0x1689590):
        dump(start,end)
for lo,hi in [(0x422e6aa,0x422e6af),(0x3266718,0x32667c7),(0x32674da,0x326754d),
              (0x5c4f380,0x5c4f397),(0x5c4f49f,0x5c4f4be),(0x5c4f551,0x5c4f574),
              (0x3c4cf30,0x3c4cf49)]:
    dump(lo,hi)
for base,indices in [(0x770004,[16,17,18,19,32]),(0x945134,[2])]:
    for index in indices:
        raw=image.read(base+index*4,4)
        print(hex(base),index,raw.hex(),hex(base+struct.unpack("<i",raw)[0]))
for a,n in [(0x44f07a,30),(0x44c06b,14),(0x454c20,16)]:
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
        assert kind==2
        number = struct.unpack("<q",struct.pack("<Q",cpu.load(obj+8,8)))[0]
        name = image.read(0x44c06c,9)+str(number).encode()+image.read(0x44c077,1)
        messages.append((image.read(t+1,14)+name+image.read(t+17,11)+image.read(0x454c20,16)).decode())
        cpu.store_bytes(out,struct.pack("<3Q",96,16384,len(messages[-1])))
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

keys = [bytes([k]) for k in range(224,256)]
for tag,w in enumerate((1,2,4,8),208):
    limit = 1 << (8*w-1)
    values = range(-128,128) if w==1 else (-limit,-129,-1,0,1,128,limit-1)
    keys.extend(bytes([tag])+n.to_bytes(w,'big',signed=True) for n in values)
    keys.extend(bytes([tag])+b'\xff'*i for i in range(w))
cases = [(d,root+k+tail) for d in (2,32) for k in keys
         for root in (b'\x81',b'\x82\x01\xc0') for tail in (b'',b'\xc1\x00!')]
class Machine(elf.mat.TraceMachine):
    # RE-016 lacks MOVSX rax,sil/si. Check the full instruction and
    # its single-bit MOVZX control before interpreting either.
    def step(self, va):
        if va in (0x3ba5708,0x3bb1218):
            code = bytes(self.override.get(va+j,b)
                         for j,b in enumerate(self.image.code(va,4)))
            assert code[:2]==bytes.fromhex("48 0f") and code[3]==0xc6
            assert code[2] in (0xbe,0xbf,0xb6,0xb7)
            bits = 16 if code[2]&1 else 8
            value = self.regs[6] & ((1<<bits)-1)
            if code[2]&8 and value>>(bits-1):
                value -= 1<<bits
            self.regs[0] = value % (1<<64)
            return va+4
        return super().step(va)

machine = Machine(image)
expected = [observe(machine,b) for b in cases]
print("first target row",cases[0],expected[0],flush=True)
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
for va in [0x3ba570a,0x3bb121a,0x33e4e97]:
    mutant = Machine(image,{va:image.code(va,1)[0]^8})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"bit flip differences",delta)
