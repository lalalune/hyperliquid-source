"""Bounded static CFG model. Only the independently compiled Rust probe runs."""
import hashlib
from pathlib import Path
import subprocess as sp
import sys

import capstone as cs

sys.path.insert(0, "tools")
import hip3_disabled_state_codec_115 as h

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == h.SHA115
img = h.Image(data)
fde = {f["start"]: f["end"] for f in h.fde_extents.fde_extents(data)[1]}
print("RE-010 #3920 Linux x86-64", h.SHA115, "capstone", cs.__version__)
print(sp.check_output(["rustc", "--version"], text=True).strip())
import struct

work = Path("work/reghex")
work.mkdir(exist_ok=True)
src = Path("src/node115-hip3-disabled-state-codec/src/lib.rs")
print("lib.rs", hashlib.sha256(src.read_bytes()).hexdigest())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
def code(start):
    raw = img.read(start, fde[start]-start)
    ins = {i.address-start: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    print("FDE", hex(start), hex(fde[start]))
    for i in ins.values():
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    return ins


def edge(ins, off, dest):
    i = ins[off]
    assert i.operands[0].imm == dest
    print("edge", hex(i.address), hex(dest), i.bytes.hex())


def slot(i, addr):
    assert i.address+i.size+i.disp == addr


unit = code(0x5c571d0)
for va in (0x5c56130, 0x5c56229):
    call = next(md.disasm(img.read(va, 5), va))
    assert call.mnemonic == "call"
    edge({0:call}, 0, 0x5c571d0)
edge(unit, 0x96, 0x5c56760)
edge(unit, 0xab, 0x5c56760)
slots = [0x64ec4f8, 0x64ec500]
rels = img.relative_addends(slots)
tables = []
for off, addr in zip([0x49,0x50], slots):
    slot(unit[off], addr)
    va = rels[addr][1]
    raw = img.read(va, 512)
    print("slot", hex(addr), "table", hex(va), raw.hex())
    tables.append(struct.unpack("<256h", raw))
width = unit[0x18].operands[-1].imm+1
eof, invalid = [unit[k].operands[-1].imm for k in (0x8b,0xa0)]
def model(data, hi=tables[0], lo=tables[1], shift=unit[0x6f].operands[-1].imm):
    if len(data)<width:
        return f"{len(data)} {-eof}"
    a,b,c,d = data[:width]
    result = ((hi[a]|lo[b]) << shift) | hi[c] | lo[d]
    return f"{width} {result if result>=0 else -invalid}"

cases = [f"{n:04X}".encode()+b"!" for n in range(65536)]
for i in range(4):
    cases.extend(b"a"*i+bytes([b])+b"f"*(3-i) for b in range(256))
    cases.extend([b"!"*i,b"0"*i])
expected = list(map(model, cases))
wire = "".join(b.hex()+"\n" for b in cases)
for opt in ("0", "3"):
    flags = ["rustc", "--edition=2021", "-Copt-level="+opt]
    lib = work / "libcodec.rlib"
    sp.run(flags+["--crate-name=codec", "--crate-type=rlib", src, "-o", lib], check=True)
    sp.run(flags+[Path(__file__).with_name("probe.rs"), "--extern", f"codec={lib}",
                  "-o", work/"probe"], check=True)
    got = sp.check_output([work/"probe"], input=wire, text=True).splitlines()
    assert got == expected, next((cases[i], a, b) for i, (a,b) in enumerate(zip(got,expected)) if a!=b)
    print("opt", opt, "matched", len(got))
bad = list(tables[1])
bad[ord('F')] = -1
for change in (dict(lo=bad),dict(shift=7)):
    count = sum(model(b, **change) != exp for b, exp in zip(cases, expected))
    assert count
    print("mutated", list(change), "mismatches", count)
