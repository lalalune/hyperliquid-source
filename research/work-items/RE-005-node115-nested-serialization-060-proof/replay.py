"""MIT. Offline, read-only relocation equations for the deque SizeWriter."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
PROBE = HERE.parent / "RE-008-node115-vecdeque-entry-size-encode"
sys.path.insert(0, str(PROBE))
import verify as v  # existing locked build and ELF readers

if not __debug__:
    raise RuntimeError("assertions required")
os.environ.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="2")
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
      "capstone", cs.__version__)
node = v.Elf((v.ROOT / "artifacts/node/115/hl-node").read_bytes())
assert v.sha(node.data) == v.SHA
print("node115", v.SHA)
ends = {f["start"]: f["end"] for f in v.eh_frame_records(node.data)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(start, size):
    assert ends[start] == start + size
    ins = {i.address: i for i in md.disasm(node.read(start, size), start)}
    assert sum(i.size for i in ins.values()) == size
    return ins


def call(ins, at):
    i = ins[at]
    assert i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
    dest = i.operands[0].imm
    assert dest in ends
    return dest


def panic_pair(ins, at):
    a, b = ins[at], ins[at + 7]
    assert (a.mnemonic, b.mnemonic) == ("lea", "call")
    assert all(i.operands[-1].mem.base == X86_REG_RIP for i in (a, b))
    return tuple(i.address + i.size + i.disp for i in (a, b))


# Derive the layout before reading the deque body. The other branch of
# the same record supplies the out-of-line field encoder.
parent = decode(0x4e09dd0, 528)
assert parent[0x4e09eef].mnemonic == "jne"
assert parent[0x4e09eef].operands[0].imm == 0x4e09f02
base = call(parent, 0x4e09f0c)
peer = decode(call(parent, 0x4e09efb), 800)
dt = call(peer, 0x5201a8d)
assert ends[dt] - dt == 290
fixed = decode(0x5967e80, 225)
counter = call(peer, 0x5201867)
assert [call(fixed, a) for a in (0x5967eb1, 0x5967eca, 0x5967ee3, 0x5967efc)] == [counter]*4
prefix = decode(call(fixed, 0x5967e95), 43)
loc, slot = panic_pair(prefix, 0x58223be)
assert panic_pair(parent, 0x4e09fd3) == (loc, slot)
kind, _, panic = node.dynamic_slots()[slot]
assert kind == 8 and ends[panic] - panic == 25
location = node.location(loc)
assert location == ("z_forks/bincode-fork/src/enc/write.rs", 78, 9)
print("parent deque/map", hex(base), hex(min(peer)), "map time/count", hex(dt), hex(counter))
print("fixed20 + parent", location, hex(loc), "GOT", hex(slot), "RELATIVE", hex(panic))

built, patches = v.build()
assert patches == json.loads((PROBE / "records.json").read_text())["patched_sha256"]
elf = v.Elf(built)
name, va, size = v.candidate(elf, v.TARGETS[0])
assert size == 340
print(name, hex(va))
rows = v.relocs(elf, va, size)
assert [r["offset"] for r in rows] == [40, 241, 330, 336]
assert "varint_encode_u64" in rows[0]["symbol"] and "wire..Dt" in rows[1]["symbol"]
assert elf.location(rows[2]["value"]) == location
assert "panic_const_add_overflow" in rows[3]["symbol"]
scalar = rows[0]["value"]
assert any(k == 2 and a == scalar and n == 180 for _, k, a, n in elf.symbols())
tail = v.relocs(elf, scalar, 180)
assert [r["offset"] for r in tail] == [170, 176]
assert [r["symbol"] for r in tail] == [r["symbol"] for r in rows[2:]]


def prove(start, addr, n, fields, targets, types):
    raw = elf.read(addr, n)
    print("build", hex(addr), n, raw.hex())
    symbols = elf.symbols()
    for pos, info, add in struct.iter_unpack("<QQq", elf.sec(".rela.text")):
        if addr <= pos < addr+n:
            sym, _, value, _ = symbols[info >> 32]
            print("RELA", hex(pos), info & 0xffffffff, sym or "<section>", hex(value), hex(add))
    equations = {}
    for r, dest, kind in zip(fields, targets, types, strict=True):
        off = r["offset"]
        assert (r["type"], r["addend"], r["width"]) == (kind, -4, 4)
        # Compare as integers, never rewrite or splice either image.
        p = start + off
        equations[off] = dest + r["addend"] - p
        print("field", off, r["symbol"], hex(dest), "S+A-P", equations[off])

    def accepts(data):
        cursor = 0
        for off, value in equations.items():
            if data[cursor:off] != raw[cursor:off] or struct.unpack_from("<i", data, off)[0] != value:
                return False
            cursor = off + 4
        return data[cursor:] == raw[cursor:]

    actual = node.read(start, n)
    diff = [j for j in range(n) if raw[j] != actual[j]]
    print("target", hex(start), v.sha(actual), "raw", n-len(diff), "/", n, "diff", diff)
    assert accepts(actual)
    # Exhaust all one-bit corruptions of comparison input, after digest check.
    for j in range(n):
        for bit in range(8):
            bad = bytearray(actual)
            bad[j] ^= 1 << bit
            assert not accepts(bad), (j, bit)
    print("verified", n-4*len(fields), "ordinary +", len(fields)*4, "field bytes; rejected", n*8)


prove(counter, scalar, 180, tail, [loc, slot], [2, 9])
prove(base, va, size, rows, [counter, dt, loc, slot], [4, 4, 2, 9])
ins = decode(base, size)
pending, seen = [base], set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    i = ins[pc]
    if i.group(cs.CS_GRP_JUMP):
        pending.append(i.operands[0].imm)
    if i.mnemonic not in ("jmp", "ret") and pc != base+334:
        pending.append(pc+i.size)
padding = sorted(set(ins) - seen)
print("unreachable", [(hex(a), ins[a].mnemonic) for a in padding])
assert all(ins[a].mnemonic == "nop" for a in padding)
assert [a-base for a, i in ins.items() if i.mnemonic == "call"] == [39, 240, 334]
assert call(ins, base+39) == counter and call(ins, base+240) == dt
assert panic_pair(ins, base+327) == (loc, slot)
print("reachable instructions", len(seen))
for off in (23, 27, 36, 39, 44, 49, 209, 216, 220, 222, 226, 230, 237, 240, 250, 254):
    i = ins[base+off]
    print(hex(i.address), i.mnemonic, i.op_str)
