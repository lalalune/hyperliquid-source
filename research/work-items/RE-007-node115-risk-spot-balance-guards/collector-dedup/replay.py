"""Compare independently compiled Rust to #115 using offline instruction interpretation."""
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
src = Path("src/node115-risk-spot-balance-guards/src/collector.rs")
blob = x.BINARY.read_bytes()
assert sha256(blob).hexdigest() == x.SHA256
image = x.Image(blob)
va = 0x3d9b8d0
assert image.fde(va) == (va, 0x3d9ba35)
body = blob[image.offset(va):image.offset(va)+357]
print("RE-007 #115", x.SHA256, "Capstone", capstone.__version__)
print("FDE", hex(va), hex(va+len(body)), sha256(body).hexdigest())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for pc, dest in [(0x3bf467e, 0x3c6ddd0), (0x3c6de47, va)]:
    off = image.offset(pc)
    call = next(md.disasm(blob[off:off+5], pc))
    assert call.mnemonic == "call" and int(call.op_str, 16) == dest
    print(hex(pc), call.bytes.hex(), call.op_str)
for i in md.disasm(body, va):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
assert i.address+i.size == va+357
m = x.Machine(image)
base = x.HEAP_BASE
data = base+64
cases = []
for length in range(9):
    for bits in range(1 << length):
        cases.append([bytes([bits >> j & 1])*20 for j in range(length)])
for j in range(20):
    key = bytearray(20)
    key[j] = 128
    cases.append([bytes(20)]*3 + [bytes(key)]*2 + [bytes(20)])
for n in (20, 21, 64, 65, 256):
    cases.append([bytes([i//3])*20 for i in range(n)])
inputs = bytearray()
expect = bytearray()
for keys in cases:
    rows = b"".join(k+struct.pack("<IQQ", j, j+7, 2**64-1-j) for j,k in enumerate(keys))
    inputs.extend(struct.pack("<Q", len(keys))+rows)
    m.memory.reset(64+len(rows))
    m.memory.put_bytes(base, struct.pack("<QQQ", len(keys), data, len(keys)))
    m.memory.put_bytes(data, rows)
    m.run(va, {x.RDI:base})
    count = m.memory.read(base+16, 8)
    assert count <= len(keys)
    expect.extend(struct.pack("<Q", count)+m.memory.bytes_at(data, count*40))
print("interpreted", len(cases), "cases", len(m.seen), "PCs", sha256(expect).hexdigest())
run = lambda *args: sp.check_output(args, text=True).strip()
print(run("rustc", "-V"), run("objcopy", "--version").splitlines()[0])
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    obj = root/"rows.o"
    out = root/"body"
    for level in ("2", "3"):
        bodies = []
        for _ in range(2):
            run("rustc", "-Copt-level="+level, "--crate-type=lib", "--emit=obj", src, "-o", obj)
            symbols = run("nm", "-SC", obj).splitlines()
            assert len(symbols) == 1 and symbols[0].endswith(" T collector::retain_last")
            assert "no relocations" in run("readelf", "-r", obj) or ".rela.text" not in run("readelf", "-r", obj)
            run("objcopy", "-O", "binary", "-j", ".text.*", obj, out)
            bodies.append(out.read_bytes())
            assert len(bodies[-1]) == int(symbols[0].split()[1], 16)
        a, b = bodies
        assert a == b
        print("opt", level, len(a), sha256(a).hexdigest(), "raw equal",
              sum(s == t for s,t in zip(a, body)) if len(a)==357 else "extent mismatch", a.hex())
    probe = root/"probe.rs"
    exe = root/"check"
    for name, before, after in [("base","",""), ("first","std::mem::swap(new, prior);",""),
                                ("short","new.key != prior.key","new.key[..19] != prior.key[..19]")]:
        code = src.read_text(encoding="utf-8")
        assert before in code
        (root/"collector.rs").write_text(code.replace(before, after), encoding="utf-8")
        probe.write_text(r"""
mod collector;
use collector::*;
use std::io::{Read, Write};
fn main() {
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    let mut n = [0;8];
    while input.read_exact(&mut n).is_ok() {
        let mut rows = Vec::new();
        for _ in 0..usize::from_le_bytes(n) {
            let mut b = [0;40];
            input.read_exact(&mut b).unwrap();
            rows.push(Row { key:b[..20].try_into().unwrap(), opaque:b[20..24].try_into().unwrap(),
                value:[u64::from_le_bytes(b[24..32].try_into().unwrap()),
                       u64::from_le_bytes(b[32..].try_into().unwrap())] });
        }
        retain_last(&mut rows);
        out.write_all(&rows.len().to_le_bytes()).unwrap();
        for row in rows {
            out.write_all(&row.key).unwrap();
            out.write_all(&row.opaque).unwrap();
            for word in row.value { out.write_all(&word.to_le_bytes()).unwrap(); }
        }
    }
}
""", encoding="utf-8")
        run("rustc", "--edition=2021", "-Copt-level=2", probe, "-o", exe)
        got = sp.check_output([exe], input=inputs)
        print(name, sha256(got).hexdigest(), "equal", got == expect)
        assert (got == expect) == (name == "base")
