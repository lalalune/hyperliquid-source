"""RE-015 #3921. Static ELF data flow for the #115 meta success payload."""
import hashlib
import io
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(raw).hexdigest() != SHA:
    raise ValueError("wrong target")
print("RE-015 #115", SHA)
elf = ELFFile(io.BytesIO(raw))
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")
rela = elf.get_section_by_name(".rela.dyn")
slots = {a: v for a, t, v in struct.iter_unpack("<QQq", rela.data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, label):
    if not ok:
        raise ValueError(label)


def offset(section, va):
    pos = va - section["sh_addr"]
    check(0 <= pos < section["sh_size"], "outside section")
    return section["sh_offset"] + pos


def body(start, size, fde, mutation=None):
    # These .eh_frame entries use signed PC-relative 32-bit initial locations.
    _, back, delta, length = struct.unpack_from("<IIiI", raw, offset(eh, fde))
    check(fde + 4 - back in (0x103d604, 0xca6ed8), "CIE")
    check((fde + 8 + delta, length) == (start, size), "FDE")
    pos = offset(text, start)
    buf = bytearray(raw[pos:pos + size])
    if mutation:
        va, old, new = mutation
        check(buf[va - start] == old, "control precondition")
        buf[va - start] = new
    code = {i.address: i for i in md.disasm(bytes(buf), start)}
    check(sum(i.size for i in code.values()) == size, "incomplete decode")
    if not mutation:
        print(f"FDE {fde:#x} {start:#x}..{start+size:#x} decoded={size}")
    return code


def rip(i):
    return i.address + i.size + i.operands[-1].mem.disp


def sequence(code, pc, expected):
    for op in expected:
        i = code[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        if isinstance(op, tuple):
            slot, target = op
            check(actual.startswith("call qword ptr [rip") and rip(i) == slot
                  and slots[slot] == target, f"slot at {pc:#x}")
        else:
            check(actual == op, f"{pc:#x} got {actual}, expected {op}")
        pc += i.size
    return pc


def paths(code, pc):
    """Enumerate normal paths of the acyclic builder, treating calls as returning."""
    route = []
    while True:
        check(pc in code and pc not in route, "unexpected edge")
        route.append(pc)
        i = code[pc]
        pc += i.size
        if i.mnemonic == "ret":
            yield route
            return
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM, "indirect jump")
            dest = i.operands[0].imm
            if i.mnemonic == "jmp":
                pc = dest
            else:
                for tail in paths(code, dest):
                    yield route + tail


def prove(builder_mut=None, handler_mut=None):
    h = body(0x297b760, 341, 0x115e648, handler_mut)
    b = body(0x2f18a60, 416, 0x11bfddc, builder_mut)
    sequence(h, 0x297b76d, [
        "mov r15, rdi", "mov rbx, qword ptr [rsi]", "mov r14, qword ptr [rsi + 8]",
        "mov r12, qword ptr [rsi + 0x10]", "cmp r12, 0x65", "jb 0x297b7a0"])
    sequence(h, 0x297b7a0, [
        "mov r13, rdx", "lea rsi, [rdx + 0x1330]", "mov rdi, rsp", "mov rdx, r14",
        "mov rcx, r12", (0x64e6a68, 0x446af70), "movzx eax, word ptr [rsp]",
        "cmp eax, 0x1a2", "jne 0x297b81c", "mov rsi, qword ptr [rsp + 8]",
        "mov rdx, r13", "add rdx, 0x90", "mov rdi, rsp", (0x64e5090, 0x2f18a60),
        "movups xmm0, xmmword ptr [rsp]", "movups xmm1, xmmword ptr [rsp + 0x10]",
        "movups xmm2, xmmword ptr [rsp + 0x20]", "movups xmm3, xmmword ptr [rsp + 0x30]",
        "movups xmmword ptr [r15 + 0x38], xmm3", "movups xmmword ptr [r15 + 0x28], xmm2",
        "movups xmmword ptr [r15 + 0x18], xmm1", "movups xmmword ptr [r15 + 8], xmm0",
        "mov word ptr [r15], 0x1a2"])
    sequence(b, 0x2f18a6c, [
        "mov r14, rdx", "mov r15, rsi", "mov rbx, rdi", "mov rax, qword ptr [rsi + 8]",
        "mov rcx, qword ptr [rsi + 0x10]", "shl rcx, 5", "add rcx, rax",
        "mov qword ptr [rsp + 0x20], rax", "mov qword ptr [rsp + 0x28], rcx",
        "mov qword ptr [rsp + 0x30], 0", "mov qword ptr [rsp + 0x38], rsi",
        "mov qword ptr [rsp + 0x40], rsi", "lea rdi, [rsp + 8]", "lea rsi, [rsp + 0x20]",
        "call 0x2ee5820", "mov rax, qword ptr [r15 + 0x30]"])
    sequence(b, 0x2f18b70, [
        "lea rdi, [rsp + 0x90]", "lea rsi, [rsp + 0x48]", "call 0x2eed5f0",
        "mov r15, qword ptr [r15 + 0x58]", "add r14, 0x48", "mov rdi, r14",
        "mov rsi, r15", (0x64e4ec8, 0x3c07600), "mov rax, qword ptr [rsp + 0x18]",
        "mov qword ptr [rbx + 0x10], rax", "movups xmm0, xmmword ptr [rsp + 8]",
        "movups xmmword ptr [rbx], xmm0", "movups xmm0, xmmword ptr [rsp + 0x90]",
        "movups xmm1, xmmword ptr [rsp + 0xa0]", "movups xmmword ptr [rbx + 0x18], xmm0",
        "movups xmmword ptr [rbx + 0x28], xmm1", "mov qword ptr [rbx + 0x38], r15",
        "mov rax, rbx", "add rsp, 0xb0", "pop rbx", "pop r14", "pop r15", "ret"])
    routes = list(paths(b, min(b)))
    for route in routes:
        check([a for a in route if b[a].mnemonic == "call"] ==
              [0x2f18aab, 0x2f18b7d, 0x2f18b90], "call order")
        check({0x2f18a6c, 0x2f18b70, 0x2f18bbf} <= set(route), "bypass")
        for a in route:
            if 0x2f18ab0 <= a < 0x2f18b70:
                for reg in b[a].regs_access()[1]:
                    check(b[a].reg_name(reg) not in
                          ("r14", "r14d", "r14w", "r14b", "r15", "r15d", "r15w", "r15b",
                           "rbx", "ebx", "bx", "bl", "bh", "rsp", "esp", "sp", "spl"), "clobber")
    print("normal builder paths", len(routes), "calls 2ee5820 2eed5f0 64e4ec8->3c07600")
    for code, anchors in [(b, [0x2f18b82, 0x2f18b86, 0x2f18b90, 0x2f18bbf]),
                          (h, [0x297b7c4, 0x297b7d6, 0x297b7ea, 0x297b7ef, 0x297b803])]:
        for a in anchors:
            print(f"{a:#x}", code[a].mnemonic, code[a].op_str)


lookup = body(0x446af70, 254, 0x12a4e04)
sequence(lookup, 0x446af7e, ["mov rbx, rdi", "test rcx, rcx", "je 0x446afee"])
sequence(lookup, 0x446af99, ["mov r12, qword ptr [rsi + 8]", "imul r13, rax, 0x510"])
sequence(lookup, 0x446afb0, ["add r12, 0x510"])
sequence(lookup, 0x446afe8, ["test eax, eax", "jne 0x446afb0", "jmp 0x446b007"])
sequence(lookup, 0x446afee, [
    "cmp qword ptr [rsi + 0x10], 0", "je 0x446b02a", "mov r12, qword ptr [rsi + 8]",
    "mov word ptr [rsp], 0x156", "mov rdi, rsp", "call 0x44e0810",
    "mov qword ptr [rbx + 8], r12", "mov cx, 0x1a2", "jmp 0x446b015"])
sequence(lookup, 0x446b015, ["mov word ptr [rbx], cx"])
print("lookup 0x446b007 row +8 stride 0x510 success 0x1a2")
s = body(0x3c40400, 492, 0xe536f0)
sequence(s, 0x3c40417, ["mov rbx, rdi"])
sequence(s, 0x3c40503, ["lea rcx, [rbx + 0x58]", "lea rsi, [rip - 0x3484601]",
                         "lea rdi, [rsp + 8]", "mov edx, 0xf", "call 0x4646890"])
key = rip(s[0x3c40507])
pos = offset(elf.get_section_by_name(".rodata"), key)
check(raw[pos:pos+15] == b"collateralToken", "field")
print(f"row+0x58 key {key:#x} collateralToken")
prove()
for args in [((0x2f18b85, 0x58, 0x50),), ((0x2f18bc2, 0x38, 0x30),),
             (None, (0x297b7ee, 0x30, 0x20))]:
    try:
        prove(*args)
    except ValueError as e:
        check(" got " in str(e), "unexpected rejection")
        print("REJECT", e)
    else:
        raise ValueError("accepted mutation")
