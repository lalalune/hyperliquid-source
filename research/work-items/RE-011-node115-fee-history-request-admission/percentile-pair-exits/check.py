"""Static branch oracle vs the independently built evm-rpc validator."""
import hashlib
import itertools
import math
from pathlib import Path
import struct
import subprocess as sp
import sys
import capstone

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

packet = Path(__file__).parent
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 Linux x86-64 #115", digest, sys.version.split()[0], capstone.__version__)
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
lo, hi = 0x2a1fd20, 0x2a21c6d
index = {r["fde"] for r in header if r["start"] == lo}
assert any(r["fde"] in index and (r["start"], r["end"]) == (lo, hi) for r in records)
print("indexed FDE", hex(lo), hex(hi))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(read_va(data, lo, hi-lo), lo)}
for a, i in ins.items():
    if 0x2a1fe6b <= a <= 0x2a1fe8b or 0x2a2004c <= a <= 0x2a200b2:
        print(f"{a:x} {i.bytes.hex():22} {i.mnemonic} {i.op_str}")
load = ins[0x2a20083]
addr = load.address + load.size + load.disp
raw = read_va(data, addr, 8)
limit, = struct.unpack("<d", raw)
print(hex(addr), raw.hex(), limit)
assert addr == 0x459498 and limit == 100
assert ins[0x2a1fe85].op_str == "0x2a2004c"
assert ins[0x2a20066].op_str == "bpl, 0x17"
maximum = ins[0x2a20053].operands[1].imm
width = ins[0x2a20090].operands[1].imm
assert (maximum, width) == (100, 2)
assert [ins[a].op_str for a in (0x2a2009f, 0x2a200a8)] == ["xmm1, xmm0", "xmm1, qword ptr [rdi]"]
branches = [ins[a].mnemonic for a in (0x2a20057,0x2a20094,0x2a200a3,0x2a200b0)]
assert branches == ["jbe", "jb", "ja", "jbe"]
assert [ins[a].operands[0].imm for a in (0x2a20057,0x2a20094,0x2a200a3,0x2a200b0,0x2a200b2)] == [
    0x2a20078, 0x2a1fe8b, 0x2a20059, 0x2a20090, 0x2a20059]

def taken(op, x, y):
    unordered = x != x or y != y
    cf, zf = unordered or x < y, unordered or x == y
    return {"jb": cf, "jbe": cf or zf, "ja": not cf and not zf}[op]

def admitted(v, ops=branches):
    n = len(v)
    if not taken(ops[0], n, maximum):
        return False
    while not taken(ops[1], n, width):
        j = len(v) - n
        if taken(ops[2], v[j], limit) or not taken(ops[3], v[j], v[j+1]):
            return False
        n -= 1
    return True

values = [-1, 0, 100, math.nextafter(100., math.inf), 101, math.nan, math.inf]
cases = [v for k in range(4) for v in itertools.product(values, repeat=k)]
cases.extend([(0,)*100, (0,)*101, (0,)*99+(101,), (0,)*98+(101,101)])
expected = list(map(admitted, cases))
for k, mutation in enumerate(["jb", "jbe", "jb", "jb"]):
    ops = branches.copy()
    ops[k] = mutation
    changed = sum(admitted(v, ops) != e for v,e in zip(cases,expected))
    assert changed
    print("mutated branch", k, mutation, "changed", changed)

for cmd in [["rustc","-V"], ["cargo","build","--offline","--locked","--manifest-path",
            "src/evm-rpc/Cargo.toml","--target-dir","work/pair"],
            ["rustc","--edition=2021",str(packet/"probe.rs"),"--extern",
             "evm_rpc=work/pair/debug/libevm_rpc.rlib","-L","dependency=work/pair/debug/deps",
             "-o","work/pair/probe"]]:
    print(*cmd)
    print(sp.check_output(cmd, text=True).strip())
inputs = "".join(" ".join(map(str,v))+"\n" for v in cases)
got = sp.check_output(["work/pair/probe"], text=True, input=inputs).splitlines()
assert len(got) == len(cases)
diff = [(v,e,g) for v,e,g in zip(cases,expected,got) if str(e).lower()!=g]
print("cases", len(cases), "mismatches", len(diff))
for row in diff[:10]:
    print(row)
assert not diff
