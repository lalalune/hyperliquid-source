"""Interpret #115 collector decisions and real dedup instructions with synthetic rows."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
import capstone

sys.path.insert(0, "tools")
import x86_115 as x

if not __debug__:
    raise RuntimeError("assertions required")
blob = x.BINARY.read_bytes()
assert sha256(blob).hexdigest() == x.SHA256
image = x.Image(blob)
start, end = image.fde(0x3c6ddd0)
assert (start, end) == (0x3c6ddd0, 0x3c6df5a)
body = blob[image.offset(start):image.offset(start)+end-start]
print("RE-007 #115", x.SHA256, "Capstone", capstone.__version__)
print("FDE", hex(start), hex(end), sha256(body).hexdigest())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for i in md.disasm(body, start):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
assert i.address+i.size == end
m = x.Machine(image)
dest = x.HEAP_BASE
data = dest+128
slot = 0x64e9250
large = image.relative()[slot]
print("sort slot", hex(slot), "->", hex(large))
m.memory.statics[slot] = large
m.real = {0x3d9b8d0, 0x4371cb0}
small, stop = image.fde(0x4371cb0)
assert (small, stop) == (0x4371cb0, 0x4371dce)
for i in md.disasm(blob[image.offset(small):image.offset(stop)], small):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
memcmp = 0x64dfb50
relocs = sp.check_output(["readelf", "-rW", x.BINARY],text=True)
line, = [l for l in relocs.splitlines() if l.startswith(f"{memcmp:016x} ")]
assert "R_X86_64_GLOB_DAT" in line and "memcmp@" in line
print(line.rstrip())
m.memory.statics[memcmp] = memcmp


def compare(cpu):
    assert cpu.regs[x.RDX] == 20
    a,b = [cpu.memory.bytes_at(cpu.regs[r],20) for r in (x.RDI,x.RSI)]
    cpu.regs[x.RAX] = ((a>b)-(a<b)) & x.MASK[8]


m.slots[memcmp] = compare


def words(addr, n):
    return struct.unpack("<"+"Q"*n, m.memory.bytes_at(addr, 8*n))


def produce(cpu):
    assert words(cpu.regs[x.RDI], 3) == (0,8,0)
    cpu.memory.put_bytes(cpu.regs[x.RDI], struct.pack("<QQQ", n+7, data, n))


def sort(cpu):
    assert (cpu.regs[x.RDI], cpu.regs[x.RSI]) == (data, n)
    rows = [cpu.memory.bytes_at(data+40*j,40) for j in range(n)]
    cpu.memory.put_bytes(data, b"".join(sorted(rows, key=lambda r:r[:20])))


def shrink(cpu):
    cap, ptr, head, length = words(cpu.regs[x.RDI],4)
    assert (cap,ptr,head,cpu.regs[x.RSI]) == (n+7,data,0,0)
    observed.append(("R", length))


def tree(cpu):
    assert cpu.regs[x.RDI] == dest+8
    base, ptr, cap, stop = words(cpu.regs[x.RSI],4)
    assert (base, ptr, cap) == (data,data,n+7)
    assert (stop-data)%40 == 0
    observed.append(("T", (stop-data)//40))


m.calls = {0x3d9d170:produce, 0x4562de0:shrink, 0x388e630:tree}
m.slots[large] = sort
expected = []
for n in [0,1,2,3,19,20,21,22,63,64,65,66,80,129]:
    for span in [1,2,19,63,64,65,130]:
        observed = []
        m.memory.reset(8192)
        for j in range(n):
            key = bytes(19)+bytes([(n-1-j)%span])
            m.memory.put_bytes(data+40*j,key+struct.pack("<IQQ",0,j,j+100))
        m.seen.clear()
        assert m.run(start,{x.RDI:dest,x.RSI:dest+64}) == dest
        assert 0x3d9b8d0 in m.seen
        assert (0x4371cb0 in m.seen) == (2 <= n <= 20)
        assert (0x3c6deff in m.seen) == (n >= 21)
        (kind,count), = observed
        assert (words(dest,1)[0] == 1<<63) == (kind == "T")
        rows = [struct.unpack("<20sIQQ",m.memory.bytes_at(data+40*j,40)) for j in range(count)]
        line = f"{n}/{span} {kind} {count}"+"".join(f" {k[19]}={a},{b}" for k,_,a,b in rows)
        print(line)
        expected.append(line)
src = Path("src/node115-risk-spot-balance-guards/src")
print(sp.check_output(["rustc","-V"],text=True).strip())
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for name in ("collector","caller_inputs","selection"):
        (root/(name+".rs")).write_bytes((src/(name+".rs")).read_bytes())
    probe = root/"probe.rs"
    probe.write_text(r"""
#![allow(dead_code)]
mod caller_inputs;
mod selection;
mod storage;
mod collector;
use storage::{pack,Storage};
use collector::Row;
fn main() {
    for n in [0u64,1,2,3,19,20,21,22,63,64,65,66,80,129] {
        for span in [1,2,19,63,64,65,130] {
            let rows = (0..n).map(|j| {
                let mut key = [0;20];
                key[19] = ((n-1-j)%span) as u8;
                Row {key, opaque:[0;4], value:[j,j+100]}
            }).collect();
            print!("{n}/{span} ");
            match pack(rows) {
                Storage::Ring(r) => {
                    print!("R {}",r.len());
                    for x in r {print!(" {}={},{}",x.key[19],x.value[0],x.value[1]);}
                }
                Storage::Tree(t) => {
                    print!("T {}",t.len());
                    for (k,v) in t {print!(" {}={},{}",k[19],v[0],v[1]);}
                }
            }
            println!();
        }
    }
}
""", encoding="utf-8")
    code = (src/"storage.rs").read_text(encoding="utf-8")
    for name, before, after in [("base","",""),("strict","<= 64","< 64"),
            ("early","retain_last(&mut rows);\n    if rows.len()", "let n = rows.len(); retain_last(&mut rows); if n")]:
        assert before in code
        (root/"storage.rs").write_text(code.replace(before,after), encoding="utf-8")
        exe = root/"check"
        sp.run(["rustc","--edition=2021","-O",probe,"-o",exe],check=True)
        got = sp.check_output([exe],text=True).splitlines()
        assert len(got) == len(expected)
        equal = sum(a==b for a,b in zip(got,expected))
        print(name, equal, "/", len(expected))
        assert (got == expected) == (name == "base")
