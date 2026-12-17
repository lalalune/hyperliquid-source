"""Static Linux x86-64 #115 entry check. Run from repository root."""
from pathlib import Path
import hashlib
import subprocess
import sys
import capstone

if not __debug__:
    raise SystemExit("assertions required")
node = "artifacts/node/115/hl-node"
image = Path(node).read_bytes()
digest = hashlib.sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #115", digest, sys.version.split()[0], capstone.__version__)
print(subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])


def records(option, *patterns):
    lines = subprocess.check_output(["readelf", option, node], text=True).splitlines()
    for pattern in patterns:
        hit, = [line for line in lines if pattern in line]
        print(hit)


records("-WS", ".text             PROGBITS        0000000001419300 1418300")
records("-wf", "pc=00000000044d7b10..00000000044d7f07",
        "pc=00000000045541a0..00000000045544cc", "pc=000000000455a430..000000000455a713",
        "pc=00000000035be450..00000000035be560", "pc=00000000035be980..00000000035bea90")
records("-Wr", "00000000064dfb50  0000000c00000006 R_X86_64_GLOB_DAT")
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x44d7b10, 0x44d7caf), (0x44d7d13, 0x44d7dfa),
                   (0x45541a0, 0x45541d5), (0x4554220, 0x45542c1),
                   (0x4554345, 0x4554365), (0x4554417, 0x4554429),
                   (0x455a4be, 0x455a53c), (0x455a5ba, 0x455a5da)]:
    for i in decoder.disasm(image[start-4096:end-4096], start):
        print(hex(i.address), i.bytes.hex(), f"{i.mnemonic} {i.op_str}".rstrip())
        ins[i.address] = i
    assert i.address + i.size == end, hex(i.address + i.size)


def check(code):
    # Follow mov sources along the helper-success, flat-hit path. Label input
    # bytes 0..87, helper bytes 256..367, and unknown padding -1.
    stack = dict(enumerate(range(256, 368), 96))
    regs = {}
    bases = {"rdx": 0, "r13": 0}
    for va, op in code.items():
        if va == 0x44d7c24:
            assert [stack[16+j] for j in range(28)] == [*range(32,40), *range(48,68)]
        if va == 0x44d7ba0:
            bases["rax"] = op.operands[1].mem.disp
        if va == 0x44d7ba4:
            bases["r13"] = op.operands[1].imm
        if not (0x44d7b24 <= va < 0x44d7b43 or 0x44d7b7c <= va < 0x44d7c24
                or 0x44d7db1 <= va < 0x44d7dcb):
            continue
        if not op.mnemonic.startswith("mov"):
            continue
        dst, src = op.operands
        if src.type == capstone.CS_OP_MEM:
            base = op.reg_name(src.mem.base)
            offsets = range(src.mem.disp, src.mem.disp + src.size)
            data = [stack.get(j, -1) if base == "rsp" else bases[base]+j for j in offsets]
        else:
            data = regs[op.reg_name(src.reg)]
        if dst.type == capstone.CS_OP_MEM:
            assert op.reg_name(dst.mem.base) == "rsp"
            stack.update(enumerate(data, dst.mem.disp))
        else:
            regs[op.reg_name(dst.reg)] = data
    def span(offset, size):
        return [stack.get(offset+i, -1) for i in range(size)]
    assert span(0x38, 28) == [*range(32, 40), *range(48, 68)]
    assert span(0xf0, 28) == [*range(40, 48), *range(68, 88)]
    assert span(0x130, 32) == list(range(32))
    assert span(0x11, 32) == list(range(258, 290))
    assert code[0x44d7dcb].operands[1].imm == 1
    assert code[0x44d7d90].operands[1].imm == 0x94
    for addr in [0x44d7c41, 0x44d7c62, 0x44d7ca4, 0x44d7d26, 0x44d7d2f, 0x44d7d71]:
        assert code[addr].operands[0].imm == 0x44d7d90
    for addr, dest in [(0x44d7d1f, 0x455a430), (0x44d7c9c, 0x45541a0),
                       (0x44d7df5, 0x3f0eb10)]:
        assert code[addr].operands[0].imm == dest
    assert code[0x44d7d4b].operands[2].imm == 104
    assert code[0x44d7d53].operands[1].imm == 32 + 40
    for addr in [0x4554286, 0x455a501]:
        op = code[addr]
        assert addr + op.size + op.operands[0].mem.disp == 0x64dfb50
    assert code[0x455427e].operands[1].imm == code[0x455a4f9].operands[1].imm == 20


check(ins)
for va in [0x44d7b24, 0x44d7ba0, 0x44d7ba4, 0x44d7d53, 0x455427e, 0x44d7d90, 0x44d7dcb]:
    raw = ins[va].bytes.copy()
    raw[-1] ^= 1
    try:
        check({**ins, va: next(decoder.disasm(bytes(raw), va))})
    except AssertionError:
        print("rejected", hex(va), raw.hex())
    else:
        raise ValueError(hex(va))
print("PASS 88 input offsets, 32 helper payload offsets, 7/7 corruptions rejected")
