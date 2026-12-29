"""Interpret #115 pending append with supplied collection and clone results."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
import action_wire_signing_digest_115 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = cpu.load_image(expected=SHA)
rig = cpu.Rig(image)
m = rig.m
print(SHA, sys.version.split()[0], capstone.__version__)
assert rig.rel[0x64e7e98] == 0x3becda0
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for start in (0x2c69220, 0x3becda0, 0x3f188f0, 0x27048a0):
    _, end = image.exact_fde(start)
    data = m.read_code(start, end-start)
    print(hex(start), hex(end), hashlib.sha256(data).hexdigest())
    for i in md.disasm(data, start):
        if any(a <= i.address < b for a, b in (
                (0x2c69327, 0x2c69426), (0x3becda0, 0x3beceb3),
                (0x3becff2, 0x3bed031), (0x3bed271, 0x3bed2aa),
                (0x3bed5f5, 0x3bed641), (0x3bed6bd, 0x3bed801),
                (0x3f18976, 0x3f189c3), (0x27049da, 0x2704a5c))):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

sp = cpu.STACK_TOP - 0x1000
base = cpu.ACT
state, count, vec, rows = (base + n for n in (128, 256, 320, 1104))
maximum = 2**64-1

def run(present, seq, local, total, length):
    rig.reset()
    mem = m.memory
    for r, v in ((cpu.RSP, sp), (cpu.RBP, base), (cpu.RBX, state),
                 (cpu.R14, cpu.OUT), (cpu.R12, 0xf6401a),
                 (cpu.R15, 8), (cpu.RDI, 250999999)):
        m.regs[r] = v
    for off, value in ((0x40, 8250), (0x48, 1), (0x210, count), (0x218, base+512)):
        mem.write(sp+off, 8, value)
    mem.write(sp+7, 1, 5)
    mem.put_bytes(sp+0x220, bytes(range(20)))
    mem.write(base, 1, present)
    mem.write(base+8, 8, seq)
    mem.write(base+40, 8, 987)
    mem.write(count, 8, local)
    mem.write(state+96, 8, total)
    mem.put_bytes(vec, struct.pack('<QQQ', 4, rows, length))
    pc = 0x3bed271
    for _ in range(125):
        if pc == 0x3bed2a7:
            assert mem.bytes_at(sp+32, 12) == struct.pack('<III', 0xf6401a, 8, 250999999)
            m.regs[cpu.R13] = m.regs[cpu.RDI]
            pc = 0x3bed6d2
            m.regs[0] = vec
        if pc == 0x3bed6e5:
            assert m.regs[cpu.RSI] == base+512
            mem.put_bytes(m.regs[cpu.RDI], bytes([0x98])+bytes(239))
            pc += 5
        if pc == 0x3bed79f:
            dst = m.regs[cpu.RDI]
            assert dst == rows + length*328 and m.regs[cpu.RDX] == 328
            mem.put_bytes(dst, mem.bytes_at(m.regs[cpu.RSI], 328))
            pc += 6
        if pc == 0x3bed7fe:
            return (mem.read(count,8), mem.read(state+96,8), mem.read(vec+16,8),
                    mem.read(cpu.OUT,1), *struct.unpack('<QQiII',mem.bytes_at(cpu.OUT+8,28)),
                    *struct.unpack('<QQ',mem.bytes_at(dst,16)), mem.read(dst+16,8),
                    mem.bytes_at(dst+256,16).hex(), mem.bytes_at(dst+272,20).hex(),
                    mem.read(dst+292,1), mem.read(dst+293,1))
        if pc not in m.cache:
            m.cache[pc] = cpu.decode(m.read_code, pc)
        pc = m.step(m.cache[pc])
    raise ValueError("step limit")

cases = []
for presence in (0, 1):
    for local in (0, 5, maximum-1, maximum):
        for total in (0, maximum-1, maximum):
            for length in (0, 2):
                args = (presence, 41, local, total, length)
                cases.append(" ".join(map(str, (*args, *run(*args)))))
Path(__file__).with_name("cases.txt").write_text("\n".join(cases)+"\n", encoding="utf-8")
print(len(cases), "append cases")
for pc, offset in ((0x3bed7e8, 3), (0x3bed7c1, 2), (0x3bed7cf, 2)):
    before = run(*args)
    m.cache.pop(pc)
    m.patches[pc+offset] = m.read_code(pc+offset, 1)[0] ^ 1
    after = run(*args)
    assert before != after
    print("mutation", hex(pc+offset), before[:4], after[:4])
    m.patches.clear()
    m.cache.pop(pc)
