"""Static #115 reads and a synthetic differential against the owned example."""
import base64
import json
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

def sha(b):
    return hashlib.sha256(b).hexdigest()

raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(raw) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(raw), "capstone", capstone.__version__, flush=True)
elf = ELFFile(io.BytesIO(raw))
frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
def read(a, n):
    off, = [s["p_offset"] + a - s["p_vaddr"] for s in loads
            if s["p_vaddr"] <= a and a+n <= s["p_vaddr"]+s["p_filesz"]]
    return raw[off:off+n]

cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ops = {}
for a, b in [(0x3152348,0x315235f), (0x3d4818e,0x3d4824f),
             (0x3d482cd,0x3d482dd), (0x3d487a8,0x3d487c9),
             (0x4303544,0x4303548), (0x43035e4,0x43035ef), (0x430361a,0x430362e),
             (0x1607764,0x160776e), (0x3d39fd0,0x3d39fe4),
             (0x5c3ee30,0x5c3ee7c), (0x5c3ef49,0x5c3ef7e),
             (0x5c3efbd,0x5c3efd9), (0x5c3ed30,0x5c3ed39),
             (0x5ca84c2,0x5ca84fc), (0x5ca85bb,0x5ca861f),
             (0x5ca7380,0x5ca7393)]:
    f, = [v for start,v in frames.items() if start <= a < v["end"]]
    start = f["start"]
    assert b <= f["end"]
    body = read(start, f["end"]-start)
    print("FDE",hex(f["fde"]),hex(start),hex(f["end"]),sha(body), flush=True)
    ins = {i.address:i for i in cs.disasm(body,start)}
    while a < b:
        i = ins[a]
        ops[a] = i
        print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str, flush=True)
        a += i.size
    assert a == b

def rel(a):
    i = ops[a]
    return a + i.size + int.from_bytes(i.bytes[-4:],"little",signed=True)

slots = {a:v for a,t,v in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()) if t==8}
for pc, dst in [(0x3d487a8,0x3d48180),(0x3d481d1,0x3151e90),
                (0x3d481f9,0x7bd3aa),(0x3d4820e,0x4303530),
                (0x3d4822c,0x3d39fd0),(0x3d48238,0x4304a5),
                (0x5c3ee37,0x944260),(0x5c3ee57,0x5c3ed30),(0x5c3ef59,0x5c3ed30),
                (0x5ca84ca,0x948ca0),(0x5ca85ca,0x94a580),(0x5ca85d5,0x94a6d0),
                (0x5ca85f6,0x5ca7380)]:
    assert rel(pc)==dst
for pc,dst in [(0x3d4821b,0x5c3ee30),(0x3d48249,0x141e3a0),(0x43035e4,0x1607710),
               (0x5c3ed33,0x5ca84b0),(0x5ca84f6,0x167fa70),(0x5ca738d,0x167fa70),
               (0x3d39fde,0x167fa70),(0x5ca8619,0x1680500)]:
    assert slots[rel(pc)]==dst
    print("relative",hex(pc),hex(rel(pc)),hex(dst), flush=True)

def lookup(table,index):
    data = read(table+4*index,4)
    address = table+int.from_bytes(data,"little",signed=True)
    print("lookup",hex(table),index,data.hex(),hex(address), flush=True)
    return address

assert [lookup(0x944260,j) for j in (0,1,6)]==[0x5c3ee47,0x5c3ef49,0x5c3efbd]
assert lookup(0x948ca0,0)==0x5ca84da
packed = int.from_bytes(ops[0x315234c].bytes[2:],"little")
assert lookup(0x948ca0,packed&3)==0x5ca85bb
index = min(packed>>32,42)
length = int.from_bytes(read(rel(0x5ca85ca)+8*index,8),"little")
eof = read(lookup(rel(0x5ca85d5),index),length)
assert eof == b"unexpected end of file"
assert slots[0x64622f0]==0x7930c4
short = read(slots[0x64622f0], int.from_bytes(read(0x64622f8,8),"little"))
assert short==b"failed to fill whole buffer"
assert read(rel(0x5ca860b),2)==b"\xc0\0"
assert read(rel(0x3d48238),6)==b"\xc0\x02: \xc0\0"
assert read(0x7bd3aa,67)==b"\1\0\1ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
def prefix(pc):
    a = rel(pc)
    n = read(a,1)[0]
    assert read(a+1+n,2)==b"\xc0\0"
    return read(a+1,n)
marker,data = prefix(0x5c3ee6a),prefix(0x5c3ef6c)
print("templates",marker,data,short,eof, flush=True)
assert marker==b"IO error while reading marker: " and data==b"IO error while reading data: "
assert ops[0x3d482cd].op_str=="qword ptr [rbx + 8], 4"
assert ops[0x3d487c3].mnemonic=="inc"
for pc, operands in [(0x3d4818e,"r14, rdx"),(0x3d48191,"r15, rsi"),
                     (0x3d48208,"rsi, r15"),(0x3d4820b,"rdx, r14")]:
    assert ops[pc].mnemonic=="mov" and ops[pc].op_str==operands
print("base64 config",read(0x7bd3aa,67).hex(),"format",read(0x4304a5,6).hex(), flush=True)

crate = Path("src/node115-storage-value-decode")
example = crate/"examples/storage_result.rs"
print("source",sha(example.read_bytes()), flush=True)
def rust(*args):
    subprocess.run(["rustc","+1.95.0","--edition=2021","-O",*args],check=True)

with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libdecoder.rlib"
    rust("--crate-type","rlib","--crate-name","node115_storage_value_decode",crate/"lib.rs","-o",lib)
    objects = []
    for j in range(2):
        out = Path(tmp)/f"result{j}.o"
        rust("-C","relocation-model=pie","--emit=obj","--extern",f"node115_storage_value_decode={lib}",example,"-o",out)
        objects.append(out.read_bytes())
    assert objects[0]==objects[1]
    print("two objects",sha(objects[0]), flush=True)
    obj = ELFFile(io.BytesIO(objects[0]))
    syms = obj.get_section_by_name(".symtab")
    def function(key):
        s, = [s for s in syms.iter_symbols() if key in s.name and s["st_info"]["type"]=="STT_FUNC"]
        section = obj.get_section(s["st_shndx"])
        assert len(section.data())==s["st_size"]
        return section,obj.get_section_by_name(".rela"+section.name)
    # Compare the ordinary String display candidate under identical flags.
    original = obj,syms
    candidate = Path(tmp)/example.name
    candidate.write_text(example.read_text().replace("Encoded(context(input))","context(input)"))
    rust("-C","relocation-model=pie","--emit=obj","--extern",f"node115_storage_value_decode={lib}",
         "-Adead_code",candidate,"-o",out)
    obj = ELFFile(io.BytesIO(out.read_bytes()))
    syms = obj.get_section_by_name(".symtab")
    previous,prevrel = function("6StringNtNt")
    prior, = prevrel.iter_relocations()
    prevname = syms.get_symbol(prior["r_info_sym"]).name
    assert "3fmteNtB5_7Display3fmt" in prevname
    assert previous.data()[:16] != read(0x3d39fd0,16)
    print("before",previous.data().hex(),prevname, flush=True)
    obj,syms = original
    section,table = function("..Encoded")
    present,refs = function("7present")
    ref, = [r for r in refs.iter_relocations() if syms.get_symbol(r["r_info_sym"])["st_shndx"]==obj.get_section_index(section.name)]
    assert ref["r_info_type"]==2 and ref["r_addend"]==-4
    print("present PC32",hex(ref["r_offset"]),section.name, flush=True)
    r, = table.iter_relocations()
    name = syms.get_symbol(r["r_info_sym"]).name
    assert (r["r_offset"],r["r_info_type"],r["r_addend"])==(16,9,-4)
    shard = Path("research/byte-windows/dep-rust-core-01.json")
    row, = [w for w in json.loads(shard.read_text())["windows"] if w["start"]==0x167fa70]
    assert name.endswith("9Formatter3pad") and row["label"]=="rustc 1.95.0 "+name
    src = row["source"]
    assert row["end"]==frames[row["start"]]["end"]==row["start"]+src["length"]
    with open(src["path"],"rb") as f:
        f.seek(src["offset"])
        pad = f.read(src["length"])
    assert pad==read(row["start"],len(pad)) and sha(pad)==row["target_body_sha256"]==src["body_sha256"]
    print("pad",row["id"],len(pad),sha(pad), flush=True)
    code = section.data()
    va = 0x3d39fd0
    target = read(va,frames[va]["end"]-va)
    assert code[16:]==bytes(4)
    linked = code[:16]+struct.pack("<i",0x64df720-va-20)
    assert linked==target
    assert read(va,20)==target and len(code)==20
    assert rel(0x3d39fde)==0x64df720
    assert present.data()[ref["r_offset"]-3:ref["r_offset"]-1]==bytes.fromhex("488d")
    print("GOTPCREL",name,"source",code.hex(),"target",target.hex(),"raw",sum(x==y for x,y in zip(code,target)), flush=True)
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        assert linked!=bad
    print("20 single byte mutations rejected including GOT displacement", flush=True)

def expected(buf):
    if not buf:
        reason = marker+short
    else:
        width = {196:1,197:2,198:4}[buf[0]]
        n = int.from_bytes(buf[1:width+1],"big")
        payload = buf[width+1:]
        if len(buf)<=width:
            reason = data+short
        elif len(payload)<n:
            reason = data+eof
        elif n==32:
            return b"1|"+str(list(struct.unpack(">4Q",payload[:32]))[::-1]).encode()
        else:
            reason = f"invalid length {n}, expected 256 bits of binary data in big endian order".encode()
    return b"2|4|"+reason+b": "+base64.b64encode(buf)

def check(lines):
    seen = set()
    for line in lines:
        h,actual = line.split(b"|",1)
        buf = bytes.fromhex(h.decode())
        assert actual==expected(buf),h
        seen.add(buf)
    assert len(lines)==len(seen)==401

for profile in ([],["--release"]):
    stdout = subprocess.check_output(["cargo","+1.95.0","run","--quiet","--offline","--locked",*profile,
                                      "--manifest-path",str(crate/"Cargo.toml"),"--example","storage_result"])
    lines = stdout.splitlines()
    check(lines)
    print(profile,len(lines),sha(stdout), flush=True)
    for j in (0,2,63,-2,-1):
        print(lines[j].decode().rstrip(), flush=True)
for old,new in [(eof,short),(b"|2|4|",b"|2|3|"),(b"xAD//g==",b"xAA="),(b"|1|",b"|2|")]:
    try:
        check(stdout.replace(old,new).splitlines())
    except AssertionError:
        print("rejected",old,new, flush=True)
    else:
        raise AssertionError(old)
