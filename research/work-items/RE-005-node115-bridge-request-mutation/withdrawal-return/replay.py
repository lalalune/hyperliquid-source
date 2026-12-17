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
        "pc=0000000003f0eb10..0000000003f0ed7a", "pc=000000000368c5b0..000000000368d379",
        "pc=0000000003689fd0..000000000368a570", "pc=00000000036898b0..0000000003689fc5",
        "pc=0000000003ce0ac0..0000000003ce1074", "pc=0000000003935fe0..00000000039362ba")
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
code = {}
for lo, hi in [(0x368d2b1, 0x368d312), (0x3f0eb10, 0x3f0ed7a),
               (0x44d7b10, 0x44d7b61), (0x44d7d95, 0x44d7f07)]:
    for i in decoder.disasm(image[lo-4096:hi-4096], lo):
        code[i.address] = i
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.address + i.size == hi


def check(c):
    for va, text in {
        0x3f0eb1e: "mov r14, rdx", 0x3f0eb21: "mov rbx, rdi",
        0x3f0eb2c: "movabs r12, 0x8000000000000000",
        0x3f0eb3a: "lea rdi, [rsp + 0x118]", 0x3f0eb42: "call 0x368c5b0",
        0x3f0eb47: "lea rax, [r12 + 1]", 0x3f0eb4c: "cmp qword ptr [rsp + 0x118], rax",
        0x3f0eb54: "jne 0x3f0eb62", 0x3f0eb56: "mov qword ptr [rbx], 0",
        0x3f0eb5d: "jmp 0x3f0ed4d", 0x3f0ed46: "mov qword ptr [rbx], 1",
        0x44d7b21: "mov rbx, rdi", 0x44d7b59: "mov r14, rsi",
        0x44d7daa: "lea r13, [r14 + 0xb8]", 0x44d7dd8: "lea rdi, [rsp + 0x60]",
        0x44d7ddd: "lea rdx, [rsp + 0x38]", 0x44d7df5: "call 0x3f0eb10",
        0x44d7dfa: "cmp dword ptr [rsp + 0x60], 1", 0x44d7dff: "jne 0x44d7ef9",
        0x44d7e05: "lea rsi, [r14 + 0x80]", 0x44d7e47: "lea rdx, [rsp + 0xd0]",
        0x44d7e54: "call 0x3689fd0", 0x44d7ea1: "mov rsi, r13",
        0x44d7e97: "lea rdx, [rsp + 0x10]", 0x44d7ea4: "call 0x36898b0",
        0x44d7ec1: "add r14, 0x1a0", 0x44d7ecd: "lea rdx, [rsp + 0x150]",
        0x44d7edd: "call 0x3ce0ac0", 0x44d7ef3: "mov byte ptr [rbx + 2], 1",
        0x44d7ef7: "jmp 0x44d7efd", 0x44d7ef9: "mov byte ptr [rbx + 2], 0",
        0x44d7efd: "mov word ptr [rbx], 0x1a2", 0x44d7f02: "jmp 0x44d7d95",
    }.items():
        assert c[va].mnemonic + " " + c[va].op_str == text, hex(va)

    # Trace vector copies on normal return, abstracting cleanup and calls.
    # Number key lanes 0,1 and helper lanes 2..7.
    mem = {("r14", 0): 0, ("r14", 16): 1}
    mem.update({("rsp", 280+16*j): j+2 for j in range(6)})
    regs = {}
    alias = {}
    for va, i in c.items():
        if va == 0x44d7dfa:
            mem = {("rsp", 96+j): mem["rbx", j] for j in (8, 24, 40, 56)}
        if va in (0x44d7e54, 0x44d7ea4, 0x44d7edd):
            base = {0x44d7e54: 208, 0x44d7ea4: 16, 0x44d7edd: 336}[va]
            assert [mem["rsp", base+j] for j in (0, 16)] == [0, 1]
        if va in (0x44d7e0c, 0x44d7e6b):
            alias[i.reg_name(i.operands[0].reg)] = i.operands[1].mem.disp
        if va < 0x3f0eb62 or 0x3f0ed46 <= va < 0x44d7dfa:
            continue
        if i.mnemonic not in ("movaps", "movups"):
            continue
        dst, src = i.operands
        def location(op):
            name = i.reg_name(op.mem.base)
            if name in alias:
                return ("rsp", alias[name]+op.mem.disp)
            return (name, op.mem.disp)
        if src.type == capstone.CS_OP_MEM:
            regs[dst.reg] = mem[location(src)]
        else:
            mem[location(dst)] = regs[src.reg]
    assert [mem["rbx", j] for j in (3, 19)] == [6, 7]


check(code)
for va in (0x3f0eb2c, 0x3f0eb54, 0x3f0ed36, 0x44d7dff, 0x44d7e54,
           0x44d7e6b, 0x44d7eeb, 0x44d7efd):
    raw = bytearray(code[va].bytes)
    raw[-1] ^= 1
    try:
        check({**code, va: next(decoder.disasm(raw, va))})
    except (AssertionError, KeyError):
        print("rejected", hex(va))
    else:
        raise AssertionError(hex(va))
print("three key transfers and 32 output bytes verified")
