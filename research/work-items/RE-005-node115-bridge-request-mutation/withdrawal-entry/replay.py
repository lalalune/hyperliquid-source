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
records("-wf", "pc=00000000044d7b10..00000000044d7f07", "pc=00000000036ca5b0..00000000036ca93b")
records("-Wr", "00000000064e6478  0000000000000008 R_X86_64_RELATIVE                         36ca5b0")
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x44d7b10, 0x44d7bc2), (0x44d7caf, 0x44d7d13),
                   (0x44d7d95, 0x44d7daa), (0x44d7daa, 0x44d7dfa),
                   (0x36ca6e1, 0x36ca6f3), (0x36ca906, 0x36ca93b)]:
    for i in decoder.disasm(image[start-4096:end-4096], start):
        print(hex(i.address), i.bytes.hex(), f"{i.mnemonic} {i.op_str}".rstrip())
        ins[i.address] = i
    assert i.address + i.size == end


def check(code):
    assert code[0x44d7b28].operands[1].mem.disp == 40
    assert code[0x44d7b43].operands[1].imm == 922337203685477580
    branch = code[0x44d7b50]
    assert branch.mnemonic == "jae" and branch.operands[0].imm == 0x44d7caf
    assert code[0x44d7caf].operands[1].imm == 0x154
    assert code[0x44d7cb4].op_str == "qword ptr [rbx + 8], rbp"
    call = code[0x44d7b76]
    assert call.address + call.size + call.operands[0].mem.disp == 0x64e6478
    assert code[0x44d7b95].operands[1].imm == code[0x36ca91e].operands[1].imm == 0x1a2
    assert code[0x44d7b9a].mnemonic == "jne" and code[0x44d7b9a].operands[0].imm == 0x44d7cbd
    # Track source offsets through stack temporaries and overlapping vector stores.
    stack = dict(enumerate(range(112), 96))
    regs, output = {}, {}
    for va, op in code.items():
        if not (0x44d7b7c <= va < 0x44d7b95 or 0x44d7cbd <= va <= 0x44d7d0b):
            continue
        dst, src = op.operands
        if src.type == capstone.CS_OP_MEM:
            assert op.reg_name(src.mem.base) == "rsp"
            regs[op.reg_name(dst.reg)] = [stack[src.mem.disp+j] for j in range(src.size)]
        else:
            name = op.reg_name(src.reg)
            data = regs["eax" if name == "ax" else name]
            base = {"rsp": stack, "rbx": output}[op.reg_name(dst.mem.base)]
            assert len(data) == dst.size
            base.update(enumerate(data, dst.mem.disp))
    assert output == dict(enumerate(range(112)))


check(ins)
for va, pos in [(0x44d7b43, 2), (0x44d7b50, 1), (0x44d7b76, 2),
                (0x44d7b95, 1), (0x44d7cc5, 3)]:
    raw = ins[va].bytes.copy()
    raw[pos] ^= 1
    try:
        check({**ins, va: next(decoder.disasm(bytes(raw), va))})
    except AssertionError:
        print("rejected", hex(va), raw.hex())
    else:
        raise ValueError(hex(va))
print("PASS 112/112 forwarded offsets, 5/5 corruptions rejected")
