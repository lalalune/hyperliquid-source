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
        "pc=0000000003ce0ac0..0000000003ce1074", "pc=0000000004557490..00000000045577bc",
        "pc=0000000004549930..0000000004549a35", "pc=000000000456f3b0..000000000456f6a6")
records("-Wr", "00000000064dfb50  0000000c00000006 R_X86_64_GLOB_DAT",
        "00000000064df568  0000000800000006 R_X86_64_GLOB_DAT")
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
code = {}
for lo, hi in [(0x44d7b56, 0x44d7b61), (0x44d7ec1, 0x44d7ee2),
               (0x3ce0ac0, 0x3ce0b08), (0x3ce0c41, 0x3ce0c7a),
               (0x3ce0d10, 0x3ce0d7b), (0x3ce0d99, 0x3ce0dd3),
               (0x3ce0f46, 0x3ce0f6a), (0x3ce0fe2, 0x3ce1000),
               (0x4557490, 0x45577bc), (0x4549930, 0x4549a35),
               (0x456f3b0, 0x456f49f)]:
    for i in decoder.disasm(image[lo-4096:hi-4096], lo):
        code[i.address] = i
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.address + i.size == hi


def check(c):
    for va, expected in {
        0x44d7b5c: "mov qword ptr [rsp + 0x58], r9", 0x44d7ec1: "add r14, 0x1a0",
        0x44d7ed5: "mov rsi, r14", 0x44d7ed8: "mov rcx, qword ptr [rsp + 0x58]",
        0x44d7edd: "call 0x3ce0ac0", 0x3ce0ad1: "mov qword ptr [rsp + 0x10], rcx",
        0x3ce0c5a: "call 0x4557490", 0x3ce0c5f: "test rax, rax",
        0x3ce0c62: "setne cl", 0x3ce0c69: "cmp rsi, 0x40", 0x3ce0c6d: "setae dil",
        0x3ce0c71: "test cl, dil", 0x3ce0c74: "je 0x3ce0d10",
        0x3ce0d1e: "je 0x3ce0d99", 0x3ce0d43: "mov qword ptr [rsp + 0xa0], rax",
        0x3ce0d4e: "mov dword ptr [rsp + 0xa8], eax", 0x3ce0d6c: "call 0x4549930",
        0x3ce0db3: "cmovae rdx, rcx", 0x3ce0db7: "sub rsi, rdx",
        0x3ce0dbe: "lea rdx, [rsi + rsi*2]", 0x3ce0dc2: "shl rdx, 4",
        0x3ce0dca: "add r15, 0x20", 0x3ce0dce: "jmp 0x3ce0f46",
        0x3ce0fe8: "mov dword ptr [rax], 0",
        0x455763e: "seta al", 0x455764b: "xor eax, eax", 0x4557707: "mov rdx, r15",
        0x4549954: "jne 0x4549966", 0x4549966: "sub r8, r15",
        0x454996d: "cmp r8, r15", 0x4549970: "jae 0x45499b9",
        0x45499b9: "lea rax, [rdx - 1]", 0x45499c7: "mov qword ptr [r14 + 0x10], rcx",
        0x45499a1: "call 0x456f3b0", 0x45499d2: "call 0x456f3b0",
        0x45499ea: "lea rax, [r15 + r15*2]", 0x45499ee: "shl rax, 4",
        0x45499f6: "inc qword ptr [r14 + 0x18]",
    }.items():
        assert c[va].mnemonic + " " + c[va].op_str == expected, hex(va)
    for va in (0x45574de, 0x4557576, 0x4557614, 0x45576ae, 0x455777b):
        i = c[va]
        assert i.mnemonic == "call" and va+i.size+i.operands[0].mem.disp == 0x64dfb50
    for va in (0x45574d4, 0x455756e, 0x4557607, 0x45576a1, 0x455776e):
        assert c[va].op_str == "edx, 0x14"

    # Label old value bytes 0..11 and incoming bytes 12..23. Track the
    # normal replacement path through the qword and dword transfers.
    mem = {"r15": list(range(12)), "rdx": list(range(12, 24)), "rax": [-1]*12}
    for va, i in c.items():
        if 0x3ce0f4b <= va <= 0x3ce0f61:
            dst, src = i.operands
            assert i.mnemonic == "mov"
            if src.type == capstone.CS_OP_MEM:
                assert dst.reg in (capstone.x86.X86_REG_ECX, capstone.x86.X86_REG_RCX)
                pos = src.mem.disp
                lane = mem[i.reg_name(src.mem.base)][pos:pos+src.size]
            else:
                assert src.reg in (capstone.x86.X86_REG_ECX, capstone.x86.X86_REG_RCX)
                pos = dst.mem.disp
                assert len(lane) == dst.size
                mem[i.reg_name(dst.mem.base)][pos:pos+dst.size] = lane
    assert mem["rax"] == list(range(12)) and mem["r15"] == list(range(12, 24))


check(code)
for va in (0x44d7ed8, 0x3ce0c69, 0x3ce0dca, 0x3ce0f4f, 0x3ce0f61,
           0x3ce0fe8, 0x4557614, 0x455776e, 0x4549970, 0x45499ee):
    raw = bytearray(code[va].bytes)
    raw[-1] ^= 1
    try:
        check({**code, va: next(decoder.disasm(raw, va))})
    except (AssertionError, KeyError):
        print("rejected", hex(va))
    else:
        raise AssertionError(hex(va))
print("five memcmp edges, flat insertion guards and 12-byte exchange verified")
