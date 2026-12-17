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
visitors = [0x3b94270,0x3b9a120]
bounds = elf.mat.fde_rows(image, [entry,0x33e4c40,0x31d5e50,0x16896b0,*visitors])
for start,end in bounds.values():
    print("FDE",hex(start),hex(end))
assert image.relative[0x64e4228]==0x33e4c40
assert image.relative[0x64e0418]==0x16896b0
print("helper 64e4228 -> 33e4c40, bool display 64e0418 -> 16896b0")
print(sp.check_output(["objdump","--version"],text=True).splitlines()[0])
def dump(lo,hi):
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                           f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for start,end in bounds.values():
    if start in visitors or start in (0x33e4c40,0x16896b0):
        dump(start,end)
for lo,hi in [(0x422e6aa,0x422e6af),(0x3266718,0x32667c7),(0x32674da,0x326754d),
              (0x5c4f380,0x5c4f397),(0x5c4f397,0x5c4f3d3),(0x5c4f51a,0x5c4f537),
              (0x3c4cf30,0x3c4cf49)]:
    dump(lo,hi)
for base,indices in [(0x770004,[0,2,3]),(0x945134,[0,7])]:
    for index in indices:
        raw=image.read(base+index*4,4)
        print(hex(base),index,raw.hex(),hex(base+struct.unpack("<i",raw)[0]))
for a,n in [(0x44f07a,30),(0x436ea5,14),(0x9451e8,10),(0x459fd8,4),(0x479247,5),(0x454c20,16)]:
    print(hex(a),image.read(a,n))

def display(value):
    vm = elf.mat.TraceMachine(image, display_override)
    vm.reset()
    vm.add_region(4096,1,bytes([value]))
    vm.regs[7],vm.regs[6] = 4096,8192
    vm.stops = {image.relative[0x64df720]:"write"}
    try:
        vm.run(0x16896b0,limit=20)
    except elf.mat.Boundary:
        assert vm.regs[7]==8192
        return image.read(vm.regs[6],vm.regs[2])
    raise AssertionError("missing string write")

display_override = {}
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
        if kind==7:
            name = image.read(0x9451e8,10)
        else:
            assert kind==0
            value = display(cpu.load(obj+1,1))
            name = image.read(0x436ea6,9)+value+image.read(0x436eb1,1)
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

cases = [(d,root+bytes([k])+tail)
         for d in (2,3,32,65535)
         for root in (b'\x81',b'\x82\x01\xc0',b'\xde\x00\x03',b'\xdf\xff\xff\xff\xff')
         for k in (192,194,195)
         for tail in (b'',b'\xc1',b'\x00\xa8exchange!')]
machine = elf.mat.TraceMachine(image)
expected = [observe(machine,b) for b in cases]
print("first target row",cases[0],expected[0],flush=True)
inputs = ''.join(str(d)+' '+' '.join(map(str,b))+'\n' for d,b in cases)
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet.parent/"signed-keys/probe.rs","-o",exe],check=True)
        actual = sp.check_output([exe],input=inputs,text=True).splitlines()
        assert actual==expected, next((r for r in zip(cases,actual,expected) if r[1]!=r[2]),None)
        print("opt",opt,"matches",len(actual))
for (d,buf),want,got in zip(cases,expected,actual):
    print(d,buf.hex(),want,got,sep=" | ")
for va in [0x33e4e36,0x16896b6]:
    # Change true to false or invert the boolean formatter condition.
    if va==0x33e4e36:
        mutant = elf.mat.TraceMachine(image,{va:0})
    else:
        mutant = machine
        assert image.code(va,1)==bytes([0x74])
        display_override = {va:0x75}
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,expected))
    assert delta
    print(hex(va),"control differences",delta)
