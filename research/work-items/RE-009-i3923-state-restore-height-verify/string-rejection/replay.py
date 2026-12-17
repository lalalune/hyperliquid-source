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
for slot in [0x64dfca8,0x64dfed0,0x64752d0,0x64df700,0x64df6e8,0x64df4a0]:
    print(hex(slot),hex(image.relative[slot]))
addresses = [entry,elf.LOOKUP,0x16815e0,0x3bc1ab0,0x3b9aac0,0x3046740,0x30273d0]
for bounds in elf.mat.fde_rows(image,addresses).values():
    print("FDE",*map(hex,bounds))
print(sp.check_output(["objdump","--version"],text=True).splitlines()[0])
for lo,hi in [(0x422e674,0x422e6b6),(entry,0x32665fd),(0x3266fa7,0x3266fb0),
              (0x326702b,0x326709c),(0x326724b,0x3267287),(0x3267449,0x32674ac),
              (0x32674e2,0x32674ff),(0x3267579,0x32675af),(0x16815e0,0x16817d7),
              (0x3bc1ab0,0x3bc1b23),(0x3b9aac0,0x3b9ab33),(0x3046740,0x30467cc),
              (0x30273d0,0x3027408),(0x3c4d7b0,0x3c4d7c9),(0x5c4f380,0x5c4f397),
              (0x5c4f590,0x5c4f5cd),(0x5c4f5ea,0x5c4f607),(0x5c4f100,0x5c4f113),
              (0x1689750,0x1689781)]:
    print(sp.check_output(["objdump","-dw","-Mintel",f"--start-address={lo}",
                          f"--stop-address={hi}",elf.BINARY],text=True).split(">:")[-1].rstrip())
for a,n in [(0x46ebe7,256),(0x44f07a,30),(0x43e4a7,10),(0x9451de,10),(0x7b9a20,18)]:
    print(hex(a),image.read(a,n))
for base,index in [(0x945134,5),(0x945134,6),(0x659474,6)]:
    raw = image.read(base+index*4,4)
    print(hex(base),index,raw.hex(),hex(base+struct.unpack("<i",raw)[0]))
def observe(m, buf):
    m.reset()
    m.add_region(4096,32,b'\xaa'*32)
    m.add_region(8192,40,struct.pack("<4QBBHB",12288,len(buf),12288,len(buf),1,85,32,0))
    m.add_region(12288,len(buf),buf)
    m.regs[7],m.regs[6] = 4096,8192
    calls = []
    def format_stub(cpu):
        out,template,args = cpu.regs[7],cpu.regs[6],cpu.regs[2]
        assert template==0x44f07a and cpu.load(args+8,8)==0x5c4f380
        assert cpu.load(cpu.load(args+16,8)+8,8)==0x64752b8
        obj = cpu.load(args,8)
        tag = cpu.load(obj,1)
        ptr,size = cpu.load(obj+8,8),cpu.load(obj+16,8)
        assert ptr+size==m.load(8208,8) and ptr>=12289
        calls.append((tag,ptr-12288,size))
        cpu.store_bytes(out,struct.pack("<3Q",96,16384,63))
        elf.mat.clobber(cpu,out)
    def free_stub(cpu):
        assert (cpu.regs[7],cpu.regs[6],cpu.regs[2])==(16384,96,0)
        calls.append("free")
        elf.mat.clobber(cpu,0)
    m.stubs = {0x141e3a0:format_stub,0x635de30:free_stub}
    m.run(entry,limit=3000)
    assert m.regs[0]==4096
    used = m.load(8208,8)-12288
    assert m.load(8216,8)==len(buf)-used and m.load(8192,8)==12288 and m.load(8200,8)==len(buf)
    tag = m.load(4096,1)
    visitor,offset,n = calls[0]
    if tag==6:
        assert [m.load(4096+k,8) for k in (8,16,24)]==[96,16384,63]
        first,second = 0,0
    else:
        first,second = m.load(4104,8),m.load(4112,1)
        if second==1:
            second += m.load(4113,1)<<8
    return f"{used} {visitor} {offset} {n} {len(calls)-1} {tag} {first} {second}"

bodies = [bytes([n]) for n in range(256)]
for s in ["c280","dfbf","e0a080","ed9fbf","ee8080","efbfbf","f0908080","f48fbfbf",
          "c080","e09f80","eda080","f08f8080","f4908080","e18041","f1808041","f5808080"]:
    b = bytes.fromhex(s)
    bodies += [b'ab'+b[:k] for k in range(1,len(b)+1)]
bodies += [b'',b'abc',b'a'*30,b'a'*24+b'\xff',b'\x00"\n\\']
cases = [bytes([160+len(b)])+b+b'!' for b in bodies]
for marker,w in [(217,1),(218,2),(219,4)]:
    cases += [bytes([marker])+len(b).to_bytes(w,'big')+b+b'!' for b in bodies[256:]]
machine = elf.mat.TraceMachine(image)
expected = [observe(machine,b) for b in cases]

def compare(row,buf):
    used,visitor,off,n,frees,tag,a,b = map(int,row.split())
    assert (visitor,frees,tag) in [(5,0,6),(6,1,7)]
    text = '-'
    if tag==6:
        # Separate formatting model for these fixtures only. Unicode
        # printability uses Python for this bounded fixture set.
        s = buf[off:off+n].decode()
        def escape(ch):
            return {0:r'\0',9:r'\t',10:r'\n',13:r'\r',34:r'\"',92:r'\\'}.get(
                ord(ch),('\\u{%x}'%ord(ch)) if not ch.isprintable() else ch)
        body = ''.join(map(escape,s)).encode()
        text = (image.read(0x44f07b,14)+image.read(0x43e4a8,7)+b'"'+body+b'"'+
                image.read(0x44f08b,11)+image.read(0x7b9a20,18)).hex()
    return f"{used} {off} {n} {tag} {a} {b} {text}"

trace = expected
expected = [compare(r,b) for r,b in zip(trace,cases)]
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
for va in [0x16816bf,0x16816f3,0x1681721,0x326758b]:
    mutant = elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^(2 if va==0x326758b else 1)})
    delta = sum(observe(mutant,b)!=r for b,r in zip(cases,trace))
    assert delta
    print(hex(va),"bit flip differences",delta)
