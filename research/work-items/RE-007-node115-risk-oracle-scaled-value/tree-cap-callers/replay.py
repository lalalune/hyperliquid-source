"""Offline static instruction model of three risk checks. Run from repository root."""
import hashlib
import subprocess
import sys
from pathlib import Path

import capstone
sys.path.insert(0, "tools")
import x86_115 as x

packet = Path(__file__).resolve().parent
source = Path("src/node115-risk-oracle-scaled-value")
tmp = Path("work/i3916")
tmp.mkdir(parents=True, exist_ok=True)
blob = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-007 #3916 node115", digest, "capstone", capstone.__version__)
image = x.Image(blob)
slot, helper = 0x64e7ca0, 0x4485840
assert image.relative()[slot] == helper
assert image.exact_fde(helper) == (helper, 0x448599f)
starts = [0x2c4efa0, 0x55bbaf0, 0x55bc580]
low, high = 1_000_000, 0xccccccccccccccc
vectors = [
    (10001, 1, -1, c) for c in (0, low-1, high, 2**63, 2**64-1)
] + [
    (10002, 1, 1, high-1), (10012, 0, 1, low), (10012, 0, -1, low),
    (10006, 2**63-1, 2, low), (10007, -2**63, 2, low),
    (10011, -2**63, 1, low), (10006, 2**63-1, 1, high-1),
    (10001, 0, -1, low), (10011, 2**63-1, 0, low),
] + [(key, amount, factor, c)
     for key in (10001, 10006, 10011)
     for amount, factor, c in [
         (low, 2, low), (low+1, 2, low), (2*low+1, 1, low),
         (2**53+3, 1, 2**52+1), (2**53+3, 1, 2**52+2),
         (2**53+5, 1, 2**52+2), (-4_000_000, 1, low)]]

def decision(start, case, patch=None):
    key, amount, factor, cap = case
    m = x.Machine(image, patch)
    m.real = {helper}
    m.memory.statics[slot] = helper
    book = x.HEAP_BASE
    rows, root = book+0x400, book+0x1000
    put = m.memory.write
    for off, value in [(0xf0, 1 << 63), (0xf8, root), (0x100, 1),
                       (0x108, 11), (0x150, rows), (0x158, 13)]:
        put(book+off, 8, value)
    for i in range(13):
        put(rows+i*96+32, 8, factor if i == key % 10000 else -1)
    for n, keys in enumerate([[10006], range(10001, 10006), range(10007, 10012)]):
        node = root + n*0x200
        put(node+0xba, 2, len(keys))
        for i, k in enumerate(keys):
            put(node+8+8*i, 8, k)
            put(node+96+8*i, 8, amount if k == key else 42_000_000)
        if n:
            put(root+0xc0+8*(n-1), 8, node)
    m.regs[x.RSP] = x.STACK_TOP-0x500
    m.regs[x.R12], m.regs[x.R15] = book, key
    m.regs[x.R14], m.regs[x.RBP] = 1, cap
    exits = {0x6f2: "Err(OutOfRange)", 0x974: "Err(TooLow)",
             0x5a6: "Err(BelowHalfOrInvalid)", 0x3a0: "Ok(())"}
    pc = start+0x2bd
    visited = set()
    for _ in range(500):
        off = pc-start
        if off in exits:
            if off == 0x3a0:
                assert (m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]) == (key, 1, cap)
            assert (helper in visited) == (low <= cap < high)
            return exits[off]
        assert 0 <= off < 2691 or helper <= pc < 0x448599f
        visited.add(pc)
        pc = m.step(x.decode(m.read_code, pc))
    raise RuntimeError("step bound")

def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()

print(run("rustc", "-V"), sys.version.split()[0])
data = "".join("%d %d %d %d\n" % case for case in vectors)
for i in (1, 2):
    lib = tmp / "libnode115_risk_oracle_scaled_value.rlib"
    exe = tmp / f"probe{i}"
    run("cargo", "build", "--offline", "--locked", "--release", "--lib",
        "--manifest-path", source/"Cargo.toml", "--target-dir", tmp/f"build{i}")
    lib = tmp/f"build{i}"/"release"/lib.name
    run("rustc", "--edition=2021", "-O", packet/"probe.rs", "--extern",
        f"node115_risk_oracle_scaled_value={lib}", "-o", exe)
    print(i, lib.name, hashlib.sha256(lib.read_bytes()).hexdigest())
    got = subprocess.check_output([exe], input=data, text=True).splitlines()
    if i == 1:
        first = got
    assert first == got
for start in starts:
    assert image.exact_fde(start) == (start, start+2691)
    print("caller", hex(start))
    expected = [decision(start, case) for case in vectors]
    for case, a, b in zip(vectors, expected, got):
        print(*case, a, b)
    assert expected == got
    assert decision(start, (10006, low, 2, low), {start+0x383: 0x7f}) != "Ok(())"
    print("jge to jg rejected")
    # Using integer division would accept the cap one below the rounded half.
    assert (2**53+3)//2 == 2**52+1
    assert decision(start, (10011, 2**53+3, 1, 2**52+1)) == "Err(BelowHalfOrInvalid)"
    # Swap the selected right child for the left child by changing displacement.
    assert decision(start, (10011, low+1, 2, low), {0x448591d: 0xb8}) == "Ok(())"
    print("integer half and displaced child rejected")

def read(va, size):
    offset = image.offset(va)
    return blob[offset:offset+size]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
print("R_X86_64_RELATIVE", hex(slot), hex(helper))
for start in starts + [helper]:
    end = image.exact_fde(start)[1]
    body = read(start, end-start)
    print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())
    for ins in md.disasm(body, start):
        off = ins.address-start
        if start != helper and not (0x2bd <= off < 0x3a5 or 0x3c5 <= off < 0x3fa
                                    or 0x5a6 <= off < 0x612 or 0x6f2 <= off < 0x700
                                    or 0x974 <= off < 0x9c3):
            continue
        print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, *([ins.op_str] if ins.op_str else []))
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                va = ins.address+ins.size+op.mem.disp
                if va < 0x1000000:
                    print(" data", hex(va), read(va, op.size).hex())
                elif off == 0x2ed:
                    assert va == slot
                    print(" slot", hex(va))
print("PASS", len(vectors)*len(starts), "decisions")
