"""Offline diagnostic caller LSDA, source location and core operand chain."""
import io
import runpy
import struct
import subprocess
from hashlib import sha256
from pathlib import Path
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parent
h = runpy.run_path(str(root.parent / "scope-release-5ce8660/replay.py"))
window, slot, edge, controls = (h[k] for k in ("window", "slot", "edge", "controls"))
for a, dst in [(0x64df570, 0x16817e0), (0x64df6b8, 0x1680e80),
               (0x64e0a98, 0x1689420), (0x64dfa00, 0x167e9d0), (0x64c6440, 0x43870c)]:
    slot(a, dst)

def refs(obj, section):
    rel = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        sub = obj.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
        name = sym.name or sub.name
        pos = sym["st_value"]
        data = sub.data()[pos:pos+(sym["st_size"] or sub.data_size)] if sub else None
        print(r["r_offset"], r["r_info_type"], name, r["r_addend"], pos)
        yield r["r_offset"], r["r_info_type"], name, r["r_addend"], data, sub

def read_uleb(stream):
    value = 0
    for shift in range(0, 64, 7):
        byte, = stream.read(1)
        value |= (byte & 127) << shift
        if byte < 128:
            return value
    raise ValueError("oversized ULEB")

writer = h["build"]("../scope-stderr-5cf3090/writer.rs", [])
for a, end, fde, key, name, branch, retry, drop, panic in [
    (0x5cf3090,0x5cf3183,0x72d6ac,"rust-vendor-w5-rust-std","write_str",
     0x5cf30f3,0x5cf3125,0x5cf3147,0x5cf3161),
    (0x5cf17c0,0x5cf1934,0x72d298,"rust-vendor-w5-rust-core","write_char",
     0x5cf18a3,0x5cf18d5,0x5cf18f8,0x5cf1912),
]:
    body = h["body"](a, end, key)
    if not (any(x.startswith(f"{fde:08x} ") and f"pc={a:016x}.." in x for x in h["frames"].splitlines())):
        raise AssertionError()
    field = h["target"].get_section_by_name(".eh_frame")["sh_addr"] + fde + 17
    if not (window(field-1, 1) == b"\x04"):
        raise AssertionError()
    addr = field + struct.unpack("<i", window(field,4))[0]
    raw = window(addr,20)
    if not (raw[:4] == bytes.fromhex("ffff0110")):
        raise AssertionError()
    stream = io.BytesIO(raw[4:])
    rows = []
    while stream.tell() < 16:
        start, length, pad, action = [read_uleb(stream) for _ in range(4)]
        rows.append((a+start, a+start+length, a+pad if pad else 0, action))
    print("LSDA", hex(addr), raw.hex(), [[hex(v) for v in row] for row in rows])
    if not (rows == [(a,drop,0,0),(drop,drop+5,end-12,0),(drop+5,end,0,0)]):
        raise AssertionError()
    if not (a <= retry < drop and drop+5 < panic < end-12):
        raise AssertionError()
    edge(retry, 0x5cee460)
    edge(drop, 0x5cf1a20)
    edge(end-5, 0x63f0a50)
    controls(bytes.fromhex("4c89f14829c172")+bytes([panic-branch-2]),window(branch-6,8))
    controls(bytes.fromhex("488d0d")+struct.pack("<i",0x64c6440-panic-7)
             +bytes.fromhex("4889c74c89f64c89f2"),window(panic,16))
    edge(panic+16, 0x64df570)
    controls(bytes.fromhex("49895e084889c7"),window(end-12,7))
    sec, = [s for s in writer.iter_sections() if s.name.startswith(".text.") and name in s.name]
    print("unmatched writer",name,len(sec.data()),len(body))
    if not (len(sec.data()) != len(body)):
        raise AssertionError()
    if name == "write_str":
        refs_list = list(refs(writer, sec))
        if not ("16slice_index_fail" in refs_list[-2][2]):
            raise AssertionError()
        _, kind, _, add, location, section = refs_list[-3]
        if not ((kind,add,len(location)) == (2,-4,24)):
            raise AssertionError()
        (off,k,_,offset,path,_), = refs(writer, section)
        if not ((off,k,offset) == (0,1,0)):
            raise AssertionError()
        print("location",location.hex(),path[:73])
        if not (struct.unpack("<QQII", location) == (0,73,1881,36)):
            raise AssertionError()
        controls(location, window(0x64c6440,24))
        controls(path[:73], window(0x43870c,73))

libdir = Path(subprocess.check_output(["rustc","--print","target-libdir"],text=True).strip())
archive, = libdir.glob("libcore-*.rlib")
member, = [m for m in subprocess.check_output(["ar","t",archive],text=True).splitlines() if m.endswith(".o")]
data = subprocess.check_output(["ar","p",archive,member])
print(archive.name,sha256(archive.read_bytes()).hexdigest(),member,sha256(data).hexdigest())
core = ELFFile(io.BytesIO(data))
display = "3impyNtB9_7Display3fmt"
spec = []
for off, dst, suffix in [(32,0x447d95,".180"), (101,0x43dd52,".179"), (160,0x445a7f,".178")]:
    spec.extend([(off,9,display,0x64e0a98), (off+23,2,suffix,dst), (off+36,9,"9panic_fmt",0x64df6b8)])
for a,end,suffix,plan in [
    (0x16817e0,0x16818a8,"16slice_index_fail",spec),
    (0x1689420,0x168952a,display,[(20,2,".147",0x46ea12),(255,9,"12pad_integral",0x64dfa00)]),
]:
    target = h["body"](a,end,"std")
    sec, = [s for s in core.iter_sections() if s.name.startswith(".text.") and s.name.endswith(suffix)]
    raw = sec.data()
    print(sec.name,raw.hex(),target.hex())
    placed = bytearray(raw)
    for (off,k,name,add,payload,_),(pos,kind,frag,dest) in zip(refs(core,sec),plan,strict=True):
        if not ((off,k,add) == (pos,kind,-4) and name.endswith(frag)):
            raise AssertionError()
        struct.pack_into("<i",placed,pos,dest-a-pos-4)
        print(hex(a+pos),hex(dest))
        if k == 2:
            print("data",len(payload),payload.hex())
            controls(payload,window(dest,len(payload)))
            if frag == ".147":
                if not (payload == b"".join(f"{n:02}".encode() for n in range(100))):
                    raise AssertionError()
    controls(placed,target)
    print("raw",sum(x==y for x,y in zip(raw,target)),"placed",len(target),"masks 0")

# The first format record has two integer holes (0xc0) and a terminator.
import tempfile
record = io.BytesIO(window(0x447d95,57))
def segment():
    length, = record.read(1)
    literal = record.read(length)
    if not (record.read(1) == b"\xc0"):
        raise AssertionError()
    return literal
prefix, middle = segment(), segment()
if not (record.read() == b"\0"):
    raise AssertionError()
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"limits"
    subprocess.run(["rustc","--edition=2021","-O",root/"limits.rs","-o",exe],check=True)
    lines = subprocess.check_output([exe]).splitlines()
    cases = [(n,size) for size in [1,2,3,4,62] for n in [size+1,99,100,9999,10000,2**63-1]]
    for line,(n,size) in zip(lines,cases,strict=True):
        print(line.decode())
        if not (line == f"{n} {size} ".encode()+prefix+str(n).encode()+middle+str(size).encode()):
            raise AssertionError()
    print("30 overcounts, five exact and five zero writes passed")
