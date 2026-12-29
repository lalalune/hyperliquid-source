"""Compare synthetic Rust snapshots with the static #115 straight-line store sequence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = target.read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
print("RE-009 #115", digest, sys.version.split()[0], cs.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
assert "0x3c12800\t0x3c12af5\t757\t.text\t0x1243300" in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8")
print("FDE 0x1243300 [0x3c12800,0x3c12af5)")
rel = {}
for line in subprocess.check_output(["readelf", "-rW", target], text=True).splitlines():
    if line.startswith(("00000000064e4f08 ", "00000000064e4f10 ")):
        print(line)
        slot, _, kind, addr = line.split()
        assert kind == "R_X86_64_RELATIVE"
        rel[int(slot, 16)] = int(addr, 16)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
start, end = 0x3c128dd, 0x3c12978
code = list(md.disasm(data[start-4096:end-4096], start))
assert sum(i.size for i in code) == end-start
for i in code:
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
mask = (1 << 64)-1


def stores(counter, stale=False):
    words = {24: counter, 48: 17}
    regs = {"r12": 0, "r15": mask}
    calls, writes = [], []
    for i in code:
        dst, *args = i.operands

        def address(op):
            assert op.type == X86_OP_MEM and not op.mem.index
            base = i.reg_name(op.mem.base)
            return (i.address+i.size if base == "rip" else regs[base]) + op.mem.disp

        def value(op):
            if op.type == X86_OP_IMM:
                return op.imm & mask
            if op.type == X86_OP_REG:
                return regs[i.reg_name(op.reg)]
            return words[address(op)]

        name = i.reg_name(dst.reg) if dst.type == X86_OP_REG else None
        if i.mnemonic == "call":
            callee = value(dst) if dst.type == X86_OP_IMM else rel[address(dst)]
            calls.append((callee, regs.pop("rdi"), regs.pop("rsi", None)))
            if len(calls) == 1 and not stale:
                words[48] = 23  # synthetic change at opaque boundary
        elif i.mnemonic == "inc":
            regs[name] = (regs[name]+1) & mask
            nz = regs[name] != 0
        elif i.mnemonic == "cmovne":
            if nz:
                regs[name] = value(args[0])
        elif i.mnemonic == "lea":
            regs[name] = address(args[0])
        else:
            assert i.mnemonic == "mov"
            v = value(args[0])
            if name:
                regs[name] = v
            else:
                writes.append((address(dst), dst.size))
                words[address(dst)] = v
    assert writes == [(o, 8) for o in (16, 24, 32, 0x10e8, 0xdf0, 0xef8)] + [
        (0x3e28, 2), (0x3ee0, 2), (0x39b0, 1)]
    assert calls == [(0x420b9c0, 0xd88, 17), (0x3c374e0, 0xd88, None),
                     (0x420b900, 0xed8, 17 if stale else 23), (0x3bec320, 0x40c0, None)]
    return [words[o] for o, _ in writes]


cmd = "cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_restore_verify"
for release in ("", " --release"):
    args = cmd + release + " -- --show-output --test-threads=1"
    print(args)
    out = subprocess.check_output(args.split(), text=True)
    rows = {}
    for line in out.splitlines():
        if line.startswith("snapshot "):
            _, initial, row = line.split(" ", 2)
            rows[int(initial)] = json.loads(row)
            print(line)
        if line.startswith("test result:"):
            print(line)
    assert list(rows) == [0, 1, mask//2, mask-1, mask]
    assert all(stores(n) == row for n, row in rows.items())
    assert all(stores(n, stale=True) != row for n, row in rows.items())
    wrapped = rows[mask].copy()
    wrapped[1] = 0
    assert wrapped != stores(mask)
    print("5/5 snapshots agree; stale reload and wrapping counter rejected")
