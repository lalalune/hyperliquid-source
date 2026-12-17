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

entry = 0x5c3ed30
for start, (_, end) in elf.mat.fde_rows(image,[entry,0x5ca84b0]).items():
    print("FDE",hex(start),hex(end))
    print(sp.check_output(["objdump","-d","-w","-Mintel",f"--start-address={start}",
                           f"--stop-address={end}",elf.BINARY],text=True).split(">:")[-1].rstrip())
assert image.word(0x64df4b0)==0x5ca84b0
for line in sp.check_output(["readelf","-rW",elf.BINARY],text=True).splitlines():
    if line.startswith(("00000000064e22f0","00000000064df698","00000000064df640","00000000064e02e0")):
        print(line)
print(hex(0x1688c00),image.code(0x1688c00,24).hex())
fmt=image.read(0x43d45c,17)
print(hex(0x43d45c),fmt)
assert fmt==b'\xc0\x0b (os error \xc0\x01)\0'
prefix=[image.read(v+1,image.read(v,1)[0]).decode() for v in (0x431e54,0x434f0b)]

def observe(m,word,status,raw):
    m.reset()
    m.add_region(4096,16,struct.pack("<QQ",4104,word))
    m.add_region(8192,24,struct.pack("<3Q",123,456,0))
    out=[]
    def strerror(c):
        code,buf,n=c.regs[7],c.regs[6],c.regs[2]
        assert code==word>>32 and n==128
        assert all(c.load(buf+i,1)==0 for i in range(n))
        for i,x in enumerate(raw):
            c.store(buf+i,1,x)
        elf.clobber(c,status&0xffffffff)
    def strlen(c):
        elf.clobber(c,next(i for i in range(128) if c.load(c.regs[7]+i,1)==0))
    def lossy(c):
        dst,src,n=c.regs[7],c.regs[6],c.regs[2]
        msg=bytes(c.load(src+i,1) for i in range(n))
        cleaned=msg.decode(errors="replace").encode()
        owned=cleaned!=msg
        if owned:
            c.add_region(16384,len(cleaned),cleaned)
        for j,x in enumerate([len(cleaned) if owned else 1<<63,16384 if owned else src,len(cleaned)]):
            c.store(dst+j*8,8,x)
        elf.clobber(c,dst)
    def copy(c):
        dst,src,n=c.regs[7],c.regs[6],c.regs[2]
        c.add_region(dst,n,bytes(c.load(src+i,1) for i in range(n)))
        elf.clobber(c,dst)
    def write(c):
        assert c.regs[2]==0x43d45c
        args=c.regs[1]
        assert c.load(args+8,8)==0x5cabde0 and c.load(args+24,8)==0x1688c00
        string=c.load(args,8)
        ptr,n=c.load(string+8,8),c.load(string+16,8)
        code=struct.unpack('<i',struct.pack('<I',c.load(c.load(args+16,8),4)))[0]
        msg=bytes(c.load(ptr+i,1) for i in range(n)).decode()
        out.append(msg+fmt[2:13].decode()+str(code)+fmt[15:16].decode())
        elf.clobber(c,0)
    m.stubs={image.word(k):v for k,v in [
        (0x64e22f0,strerror),(0x64df698,strlen),(0x64df640,lossy),
        (0x64df480,lambda c:elf.clobber(c,20480)),(0x64df508,copy),
        (0x64df6f0,write),(0x64df4a0,lambda c:elf.clobber(c,0)),
    ]}
    m.regs[7],m.regs[6]=4096,8192
    m.stops={0x5ca86e0:"negative"}
    try:
        m.run(entry,limit=200)
    except elf.mat.Boundary:
        return None
    return out[0]

machine=elf.mat.TraceMachine(image)
rows=[(s,((code&0xffffffff)<<32)|low,status,msg)
      for s in (0,1) for code in (-2**31,-1,0,2,2**31-1)
      for low in (2,0xfffffffe)
      for status,msg in [(0,b""),(0,b"missing"),(22,b"x\xff\0ignored"),
                         (34,b"a"*127),(0,b"\xe2\x82"),(-1,b"x")]]
def expected(m,row):
    s,w,status,msg=row
    result=observe(m,w,status,msg)
    return "" if result is None else prefix[s]+result
wanted=[expected(machine,row) for row in rows]
inputs=[" ".join(map(str,[s,w,status&0xffffffff,*msg])) for s,w,status,msg in rows]
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe=Path(tmp)/"probe"
        sp.run(["rustc","+1.95.0","--edition=2024","-C","opt-level="+opt,
                packet/"probe.rs","-o",exe],check=True)
        actual=sp.check_output([exe],input="\n".join(inputs),text=True).splitlines()
        assert actual==wanted
        print("opt",opt,"matched including guards",len(rows))
for row,v,w in zip(rows,wanted,actual):
    print(*row,repr(v),repr(w),sep=" | ")
for va,bit in [(0x5ca8502,1),(0x5ca8543,1),(0x5ca8550,1)]:
    mutant=elf.mat.TraceMachine(image,{va:image.code(va,1)[0]^bit})
    def changed(row,v):
        try:
            return expected(mutant,row)!=v
        except AssertionError:
            return True
    delta=sum(changed(row,v) for row,v in zip(rows,wanted))
    assert delta
    print(hex(va),"differences or argument violations",delta)
