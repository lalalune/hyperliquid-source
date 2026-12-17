"""Static ELF VA checks for the ClientBlocks prefix return, node 115."""
import hashlib
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = Path("artifacts/node/115/hl-node")
# start, exclusive end, .eh_frame record VA
FDE = [
    (0x5A6A640, 0x5A6BFAA, 0x13A9E84),
    (0x58606F0, 0x586082D, 0x1383F60),
    (0x4E465A0, 0x4E46B47, 0x1303AE8),
    (0x5AAC7C0, 0x5AACC22, 0xFC60BC),
    (0x5824F20, 0x5825192, 0x137EFC8),
    (0x5AB7F10, 0x5AB7F5A, 0xFC72F0),
]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inspect_elf():
    with TARGET.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        require(digest == SHA, "wrong target")
        print("RE-012 #3927 node115", digest, "capstone", cs.__version__)
        elf = ELFFile(f)
        eh = elf.get_section_by_name(".eh_frame")
        code = elf.get_section_by_name(".text")
        ins = {}
        for start, end, va in FDE:
            f.seek(eh["sh_offset"] + va - eh["sh_addr"])
            size, back, delta, span = struct.unpack("<IIiI", f.read(16))
            require(size >= 12 and va + 4 - back in (0xCA6ED8, 0x103D604)
                    and va + 8 + delta == start and start + span == end, "FDE")
            f.seek(code["sh_offset"] + start - code["sh_addr"])
            body = f.read(span)
            cursor = start
            for i in md.disasm(body, start):
                require(i.address == cursor, "decode gap")
                ins[cursor] = i
                cursor += i.size
            require(cursor == end, "incomplete disassembly")
            print(f"fde={va:x} [{start:x},{end:x}) sha256={hashlib.sha256(body).hexdigest()}")
        return ins


def check(ins, log=False):
    def seq(pc, *expected):
        for want in expected:
            i = ins[pc]
            got = (i.mnemonic + " " + i.op_str).strip()
            require(got == want, f"{pc:x}: {got} != {want}")
            if log and i.mnemonic in ("call", "sub", "jb", "movups", "ud2"):
                print(f"{pc:x} {i.bytes.hex()} {got}")
            pc += i.size
        return pc

    def path(start, stop, taken):
        # Walk instruction boundaries, taking only the specified conditional edges.
        seen = set()
        pc = start
        while pc != stop:
            require(pc not in seen, "cycle")
            seen.add(pc)
            i = ins[pc]
            require(i.mnemonic not in ("ret", "ud2"), "dead end")
            if i.mnemonic == "jmp" or pc in taken:
                require(i.group(cs.CS_GRP_JUMP), "expected branch")
                pc = i.operands[0].imm
            else:
                pc += i.size
        require(taken <= seen, "missing edge")
        return sorted(seen)

    seq(0x5A6B8A2, "lea rdi, [rsp + 0x2a0]", "mov rsi, rbp", "mov rdx, r14",
        "mov qword ptr [rsp + 0x10], r12", "call 0x58606f0",
        "mov r13, qword ptr [rsp + 0x2a0]", "cmp r13, 5", "jne 0x5a6b8f9")
    seq(0x586070A, "mov rbx, rdi", "mov qword ptr [rsp + 8], rcx")
    seq(0x5860722, "mov qword ptr [rsp + 0x20], r13", "mov qword ptr [rsp + 0x28], r12",
        "lea rax, [rsp + 8]", "mov qword ptr [rsp + 0x30], rax",
        "lea rdi, [rsp + 0x68]", "lea rsi, [rsp + 0x20]", "mov edx, ebp", "call 0x4e465a0",
        "movups xmm0, xmmword ptr [rsp + 0x68]", "movups xmm1, xmmword ptr [rsp + 0x78]",
        "movups xmm2, xmmword ptr [rsp + 0x88]", "movaps xmmword ptr [rsp + 0x40], xmm2",
        "movaps xmmword ptr [rsp + 0x30], xmm1", "movaps xmmword ptr [rsp + 0x20], xmm0")
    # Both diagnostic arms and the short circuit must skip the two metadata qwords.
    for edges in [{0x586079F}, set(), {0x58607A9}]:
        for pc in path(0x5860747, 0x58607D9, edges):
            i = ins[pc]
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and i.reg_name(op.mem.base) == "rsp":
                    d = op.mem.disp
                    require(d >= 0xa8 or d + op.size <= 0x98, f"{pc:x}: metadata access")
    seq(0x58607AB, "movaps xmm0, xmmword ptr [rsp + 0x20]",
        "movaps xmm1, xmmword ptr [rsp + 0x30]", "movaps xmm2, xmmword ptr [rsp + 0x40]",
        "movups xmmword ptr [rbx + 0x20], xmm2", "movups xmmword ptr [rbx + 0x10], xmm1",
        "movups xmmword ptr [rbx], xmm0", "mov rax, rbx")

    path(0x5AAC7C0, 0x5AACC21, {0x5AAC7EC})
    seq(0x5AAC7D5, "call 0x5821150")
    seq(0x5AAC7EA, "test eax, eax", "je 0x5aac93b")
    seq(0x5AAC941, "call 0x5821150")
    seq(0x5AAC964, "test eax, eax", "jne 0x5aaca30")
    lea = ins[0x5AAC96C]
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rdx, [rip")
            and lea.address + lea.size + lea.operands[1].mem.disp == 0x5AB7F10, "callback")
    seq(0x5AAC979, "call 0x5824f20", "movzx ebp, byte ptr [rsp]", "cmp bpl, 0x12",
        "jne 0x5aacbcf", "mov rax, qword ptr [rsp + 8]", "mov r12, qword ptr [rsp + 0x10]",
        "mov rcx, qword ptr [rsp + 0x18]", "xor r15d, r15d", "mov qword ptr [rbx], 3",
        "mov qword ptr [rbx + 8], r15", "mov qword ptr [rbx + 0x10], rax",
        "mov qword ptr [rbx + 0x18], r12", "mov qword ptr [rbx + 0x20], rcx")
    seq(0x5824F2E, "mov r14, rdx")
    seq(0x5825046, "call r14")
    seq(0x5AB7F1B, "call 0x4fbad90")

    seq(0x4E465B1, "mov rbx, rdi", "test edx, edx", "je 0x4e46647",
        "mov r13, qword ptr [rsi]", "mov r15, qword ptr [rsi + 8]")
    seq(0x4E4664A, "mov r14, qword ptr [rsi + 8]")
    for call, reg, edges, sub, borrow, store, done in [
        (0x4E46683, "r14", {0x4E465B6}, 0x4E466E6, 0x4E46A94, 0x4E46723, 0x4E46825),
        (0x4E4675E, "r15", {0x4E465F5, 0x4E46789}, 0x4E467E4, 0x4E46AA3, 0x4E46821, 0x4E46825),
        (0x4E46909, "r15", {0x4E4661C, 0x4E46934, 0x4E46A1C},
         0x4E46998, 0x4E46ABE, 0x4E469E1, 0x4E469E5),
    ]:
        route = path(0x4E465A0, 0x4E46842, edges)
        require({call, sub, store, done} <= set(route), "disconnected return")
        seq(call - 13, "lea rdi, [rsp + 0x80]", "lea rsi, [rsp + 0x58]", "call 0x5aac7c0",
            "mov rax, qword ptr [rsp + 0x80]", "movups xmm0, xmmword ptr [rsp + 0x88]",
            "movaps xmmword ptr [rsp + 0x30], xmm0", "movups xmm0, xmmword ptr [rsp + 0x98]",
            "movaps xmmword ptr [rsp + 0x40], xmm0", "cmp rax, 5")
        scratch = "0x80" if reg == "r15" and call == 0x4E46909 else "0x10"
        upper = hex(int(scratch, 16) + 16)
        require(seq(sub + 11, "lea rdx, [rsp + 0xc0]", "movups xmm0, xmmword ptr [rdx]",
                    "movups xmm1, xmmword ptr [rdx + 0x10]",
                    f"movaps xmmword ptr [rsp + {upper}], xmm1",
                    f"movaps xmmword ptr [rsp + {scratch}], xmm0",
                    "mov qword ptr [rbx], rax", f"movaps xmm0, xmmword ptr [rsp + {scratch}]",
                    f"movaps xmm1, xmmword ptr [rsp + {upper}]",
                    "movups xmmword ptr [rbx + 8], xmm0",
                    "movups xmmword ptr [rbx + 0x18], xmm1",
                    "mov qword ptr [rbx + 0x28], rcx") == store, "payload copy")
        require(seq(sub - 50, "mov rcx, qword ptr [rsp + 0xa8]",
                    "movaps xmm0, xmmword ptr [rsp + 0x30]",
                    "movaps xmm1, xmmword ptr [rsp + 0x40]",
                    "movups xmmword ptr [rsp + 0xc0], xmm0",
                    "movups xmmword ptr [rsp + 0xd0], xmm1",
                    "mov qword ptr [rsp + 0xb8], rax",
                    "mov qword ptr [rsp + 0xe0], rcx") == sub, "payload staging")
        seq(sub, f"sub {reg}, qword ptr [rsp + 0x70]", f"jb {borrow:#x}")
        path(borrow, 0x4E46ACB, set())
        seq(store, f"mov qword ptr [rbx + 0x38], {reg}")
        seq(done, "mov eax, 1", "mov qword ptr [rbx + 0x30], rax")
    seq(0x4E46ACB, "ud2")


original = inspect_elf()
check(original, True)
for pc, offset, new in [(0x4E467E4, -1, 0x78), (0x5860751, -4, 0x98)]:
    data = bytearray(original[pc].bytes)
    data[offset] = new
    changed = next(md.disasm(bytes(data), pc))
    try:
        check({**original, pc: changed})
    except ValueError as error:
        print("rejected", data.hex(), error)
    else:
        raise RuntimeError("corruption passed")
