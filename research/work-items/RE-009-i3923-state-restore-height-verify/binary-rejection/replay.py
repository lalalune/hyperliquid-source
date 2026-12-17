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
for slot in [0x6475290,0x64624e8,0x64628c0,0x64df6c8,0x64dfed0,0x64e0a98]:
    print(hex(slot),hex(image.relative[slot]))
addresses = [entry,0x2f909a0,0x3b926b0,0x2f7fe90,0x3046740]
bounds = elf.mat.fde_rows(image,addresses)
for row in bounds.values():
    print("FDE",*map(hex,row))
print(sp.check_output(["objdump","--version"],text=True).splitlines()[0])
for lo,hi in [(0x422e674,0x422e6b6),(entry,0x3266629),(0x32671e1,0x326724b),
              (0x2f909a0,0x2f90a31),(0x3b926b0,0x3b9275c),(0x2f7fe90,0x2f7feed),
              (0x3046740,0x30467cc),(0x3c4d850,0x3c4d869),(0x5c4f180,0x5c4f197),
              (0x5c4f380,0x5c4f397),(0x5c4f537,0x5c4f56f)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                          f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for a,n in [(0x44a7ff,31),(0x44f07a,30),(0x44c06b,14),(0x793e47,33),(0x7ba80b,15),(0x945138,4)]:
    print(hex(a),image.read(a,n))
def observe(m, buf):
    m.reset()
    m.add_region(4096,32,b'\xaa'*32)
    m.add_region(8192,40,struct.pack("<4QBBHB",12288,len(buf),12288,len(buf),1,85,32,0))
    m.add_region(12288,len(buf),buf)
    m.regs[7],m.regs[6] = 4096,8192
    calls = []
    def format_stub(cpu):
        out,template,args = cpu.regs[7],cpu.regs[6],cpu.regs[2]
        obj = cpu.load(args,8)
        vtable = cpu.load(cpu.load(args+16,8)+8,8)
        assert cpu.load(args+24,8)==0x452a050
        if template==0x44a7ff:
            assert vtable==0x64624d0 and cpu.load(args+8,8)==0x1689420
            assert cpu.load(cpu.load(args+16,8),8)==0x64628c0
            value = cpu.load(obj,8)
            text = image.read(template+1,15)+str(value).encode()+image.read(template+18,11)+image.read(0x793e47,33)
        else:
            assert template==0x44f07a and cpu.load(args+8,8)==0x5c4f380
            assert vtable==0x6475278 and cpu.load(obj,1)==1
            value = cpu.load(obj+8,8)
            text = (image.read(template+1,14)+image.read(0x44c06c,9)+str(value).encode()+
                    image.read(0x44c077,1)+image.read(template+17,11)+image.read(0x7ba80b,15))
        calls.append((template,vtable,value,text))
        cpu.store_bytes(out,struct.pack("<3Q",96,16384,63))
        elf.mat.clobber(cpu,out)
    m.stubs = {0x141e3a0:format_stub}
    m.run(entry,limit=3000)
    used = m.load(8208,8)-12288
    assert m.regs[0]==4096 and m.load(8216,8)==len(buf)-used
    assert [m.load(4096+k,8) for k in (8,16,24)]==[96,16384,63]
    (template,vt,value,text), = calls
    off = 1+(1<<(buf[0]-196))
    return (hex(template),hex(vt),value), f"{used} {off} {used-off} {m.load(4096,1)} {text.hex()}"

cases = []
for marker,w in [(196,1),(197,2),(198,4)]:
    for b in [b'',b'\xff\x00\x80',b'\x00'*40]+[bytes([x]) for x in range(256)]:
        cases.append(bytes([marker])+len(b).to_bytes(w,'big')+b+b'!')
machine = elf.mat.TraceMachine(image)
trace,expected = map(list,zip(*(observe(machine,b) for b in cases)))
inputs = ''.join(' '.join(map(str,b))+'\n' for b in cases)
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet/"probe.rs","-o",exe],check=True)
        actual = sp.check_output([exe],input=inputs,text=True).splitlines()
        assert actual==expected, next((r for r in zip(cases,actual,expected) if r[1]!=r[2]),None)
        print("opt",opt,"matches",len(actual))
for buf,row,want,got in zip(cases,trace,expected,actual):
    print(buf.hex(),row,want,got,sep=" | ")
for va,mask in [(0x2f909b1,1),(0x3b926dc,1),(0x2f909d8,1)]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^mask})
    delta = sum(observe(mutant,b)!=(r,w) for b,r,w in zip(cases,trace,expected))
    assert (delta == 0) == (va == 0x2f909d8)
    print(hex(va),"xor",mask,"differences",delta)
