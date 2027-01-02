"""Static instruction interpretation only. Run from the checkout root."""
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

if not __debug__:
    raise SystemExit("assertions required")
here = Path(__file__).resolve().parent
v = runpy.run_path(str(here.parent / "RE-005-i3907-wire-encoders-emulation-115/verify.py"))
x = v["x"]
entry, rows = 0x542cc40, 0x4fb5fb0
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = x.load_image(expected=sha)
print("RE-005 #3907 Linux x86-64 #115", sha)
print("python3 -B research/work-items/RE-005-node115-i3907-a/replay.py")
print(sys.version.split()[0], sp.check_output(["rustc","+1.95.0","-V"],text=True).strip())
for start,end in [(0x58230c0,0x5823207),(entry,0x542cfc0),(rows,0x4fb6130)]:
    assert image.exact_fde(start) == (start,end)
    for ins in x.decode_range(image,start,end):
        if ins.op == "call" and (start == rows or ins.target in (entry,rows)):
            print(hex(ins.va),v["raw_bytes"](image,ins.va,5).hex(),"->",hex(ins.target))
rel = image.relative()
slots = v["RELATIVE_SLOTS"]
assert all(rel[a] == t for a,t in slots.items())
assert [(a,k) for a,k,_,_ in image.relocations() if a == v["IMPORT_MEMCPY_SLOT"]] == [(0x64df508,6)]

class Refusal(Exception):
    pass

def refuse(m):
    m.regs[x.RAX] = 0

def fatal(m):
    assert m.regs[x.RDI] == 1
    raise Refusal(m.regs[x.RSI])

def memcpy(m):
    dst, src, n = (m.regs[r] for r in (x.RDI,x.RSI,x.RDX))
    m.memory.copy(dst,src,n)
    m.regs[x.RAX] = dst

def interpret(number,count,n,cap):
    m = x.Machine(image)
    m.real = set(v["ALL_FDES"]) | {entry,rows}
    mem = m.memory
    mem.reset()
    mem.statics.update(slots)
    mem.statics[v["IMPORT_MEMCPY_SLOT"]] = v["MARK_MEMCPY"]
    m.slots = {slots[0x64df480]:refuse, slots[0x64df588]:refuse,
               slots[0x64df498]:fatal, v["MARK_MEMCPY"]:memcpy}
    b = v["Builder"](mem,x.HEAP_BASE+0x1000,x.STACK_MARK)
    result, enc, arg, box = [b.alloc(80) for _ in range(4)]
    out = b.alloc(cap+16)
    mem.put_bytes(out,b"\xca\xfe")
    mem.put_bytes(enc,struct.pack("<5Q",0,0,cap,out,2))
    mem.write(arg,8,box)
    base = b.alloc(count*432)
    mem.put_bytes(box,struct.pack("<Q32sQQQ",2,b"\xab"*32,number,base,count))
    for i in range(count):
        r = base+i*432
        q = dict(v["make_quorum"](1,0),fields=[1,2,3,4,5],hash=bytes([80+i]*32).hex())
        header = v["make_header"](1,0,1970,1,1,125,251,dict(variant="Quorum",quorum=q))
        header.update(address=bytes([32+i]*20).hex(), hashes=["31"*32]*i)
        b.write_block_header(r,header)
        b.write_sig_inline(r+304,dict(limbs=[i,250,251,65535,65536,2**32-1,2**32,2**64-1],recovery=255-i))
        blobs = [] if i%2 else [b"",bytes(j%256 for j in range(n))]
        ptr = b.alloc(40*len(blobs))
        mem.put_bytes(r+376,struct.pack("<3Q",len(blobs),ptr,len(blobs)))
        for j,blob in enumerate(blobs):
            mem.put_bytes(ptr+40*j,bytes([97+j]*32)+struct.pack("<Q",b.alloc_arc_vec_u8(blob)))
        mem.put_bytes(r+400,bytes([16+i]*32))
    try:
        ret = m.run(entry,{x.RDI:result,x.RSI:arg,x.RDX:enc})
        assert ret == result and mem.read(result,8)==8 and rows in m.seen
        if count:
            assert {0x59681d0,0x5967060,0x5b56e10} <= m.seen
        request = 0
    except Refusal as err:
        request, = err.args
        assert request > cap
    assert mem.read(enc+16,8)==cap and mem.read(enc+24,8)==out
    length = mem.read(enc+32,8)
    assert 2 <= length <= cap
    assert mem.bytes_at(out+length,cap+16-length)==bytes([x.STACK_MARK])*(cap+16-length)
    return request,mem.bytes_at(out,length)

def build(d,source,exe):
    sp.run(["rustc","+1.95.0","--edition=2024","-O","-Cpanic=abort","-C","overflow-checks=yes",
            "--extern",f"bincode_fork={d}/release/libbincode_fork.rlib",
            "-L",f"dependency={d}/release/deps",str(source),"-o",str(exe)],check=True)

def run(exe,cases):
    data = "".join(" ".join(map(str,c))+"\n" for c in cases)
    lines = sp.check_output([str(exe)],input=data,text=True).splitlines()
    assert len(lines)==len(cases)
    for line in lines:
        request,length,wire = line.split()
        assert int(length)*2 == len(wire)
        yield int(request),bytes.fromhex(wire)

def check(d):
    sp.run(["cargo","+1.95.0","build","--quiet","--offline","--locked","--release","-j2",
            "--manifest-path","src/bincode-fork/Cargo.toml","--target-dir",str(d)],check=True)
    exe = d/"check"
    build(d,here/"check.rs",exe)
    cases = [(num,count,n,70000) for num,count,n in [
        (0,0,0),(250,1,0),(251,1,250),(65535,1,251),(65536,2,1),
        (2**32-1,1,65535),(2**32,1,65536),(2**64-1,2,251)]]
    focus = (251,2,251)
    total = len(interpret(*focus,2048)[1])
    cases += [(*focus,k) for k in range(2,total+2)]
    print("number rows blob capacity request committed sha256(including cafe) prefix")
    expected = []
    for c,rust in zip(cases,run(exe,cases),strict=True):
        target = interpret(*c)
        expected.append(target)
        req,data = target
        if c[3]==70000 or c[3] in (2,4,37,38,69,70,total-1,total):
            print(*c,req,len(data),hashlib.sha256(data).hexdigest(),data[:12].hex())
        assert rust == target,(c,req,len(data),rust[0],len(rust[1]))
    print("exact matches",len(cases),"refused growth",sum(bool(t[0]) for t in expected))
    (d/"check.rs").write_text((here/"check.rs").read_text(encoding="utf-8"), encoding="utf-8")
    source = (here/"row.rs").read_text(encoding="utf-8")
    for label,old,new in [
        ("extra-proof-marker","self.header.encode(e)?;","self.header.encode(e)?; e.write_u8(0)?;"),
        ("split-fixed","e.write_bytes(&self.fixed)?;","for byte in self.fixed { e.write_u8(byte)?; }")]:
        assert source.count(old)==1
        (d/"row.rs").write_text(source.replace(old,new), encoding="utf-8")
        build(d,d/"check.rs",exe)
        bad = [c for c,a,b in zip(cases,expected,run(exe,cases),strict=True) if a!=b]
        assert bad
        print(label,"rejected",len(bad),"first",bad[0])

with tempfile.TemporaryDirectory(dir="work") as tmp:
    check(Path(tmp))
