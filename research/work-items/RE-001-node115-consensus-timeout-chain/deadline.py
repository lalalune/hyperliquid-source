"""Trace the two monotonic clock reads and the normal deadline placement."""
import struct


def memcpy_slot(image):
    # GLOB_DAT is outside Image.slots, which handles RELATIVE and R_X86_64_64.
    slot = 0x64df508
    sec = image.secs[".rela.dyn"]
    raw = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    entries = [(info, add) for at, info, add in struct.iter_unpack("<QQq", raw) if at == slot]
    if len(entries) != 1:
        raise ValueError("ambiguous memcpy relocation")
    info, add = entries[0]
    names = list(image._symtab(".dynsym", ".dynstr"))
    if (info & 0xffffffff, add) != (6, 0) or info >> 32 >= len(names):
        raise ValueError("memcpy GLOB_DAT")
    if names[info >> 32] != ("memcpy", 2, 0):
        raise ValueError("memcpy import")
    return slot


def verify_deadline(code, image):
    """Consume the entire [0x5a774f7,0x5a776ba) slice, including fallback."""
    pc = 0x5a774f7

    def take(expected):
        nonlocal pc
        ins = code.get(pc)
        if ins is None or ins.address != pc or f"{ins.mnemonic} {ins.op_str}" != expected:
            raise ValueError(f"deadline at {pc:#x}: expected {expected}")
        pc += ins.size
        return ins

    def indirect(slot, target, prefix="call"):
        ins = code[pc]
        displacement = slot - (pc + ins.size)
        take(f"{prefix} qword ptr [rip + {displacement:#x}]")
        if target is not None and image.slots.get(slot) != hex(target):
            raise ValueError(f"deadline binding at {slot:#x}")

    copy = memcpy_slot(image)
    take("mov edi, 1")
    take("call 0x5c842e0")
    take("mov qword ptr [rbx + 0xf10], rax")
    take("mov dword ptr [rbx + 0xf18], edx")

    # Seconds helper established in RE-001-i3906-foundation-ownership-grace-carry.
    take("movsd xmm0, qword ptr [rbx + 0x1488]")
    indirect(0x64e0f70, 0x15ed960)
    take("mov r13, rax")
    take("mov r12d, edx")
    take("mov byte ptr [rbx + 0x1491], 0")
    take("lea rdi, [rsp + 0x6c0]")
    take("lea rsi, [rsp + 0xba0]")
    take("mov edx, 0x4e0")
    indirect(copy, None)

    take("mov edi, 1")
    take("call 0x5c842e0")
    take("mov r14, rax")
    take("add r14, r13")
    take("seto al")
    take("test r13, r13")
    take("sets cl")
    take("xor cl, al")
    take("jne 0x5a77585")
    take("mov r15d, edx")
    take("add r15d, r12d")
    take("cmp r15d, 0x3b9ac9ff")
    take("jbe 0x5a77597")
    take("inc r14")
    take("jo 0x5a77585")
    take("add r15d, 0xc4653600")
    take("cmp r15d, 0x3b9aca00")
    take("jne 0x5a77597")

    # Fallback bypasses the explicit deadline stores below.
    take("lea rdi, [rsp + 0xb0]")
    take("xor esi, esi")
    indirect(0x64e1438, 0x5cf1ee0)
    take("jmp 0x5a775fe")
    take("lea rdi, [rip + 0xa40baa]")
    indirect(0x64e0848, 0x5cf2b50)
    take("mov qword ptr [rsp + 0x30], rax")
    take("mov qword ptr [rsp + 0x38], rdx")
    take("lea rcx, [rdx + 0x240]")
    take("lea rsi, [rdx + 0x160]")
    take("test al, 1")
    take("cmovne rcx, rsi")
    take("cmp dword ptr [rcx + 0x90], 0x3b9aca00")
    take("je 0x5a787e7")
    take("mov qword ptr [rsp + 0x110], r14")
    take("mov dword ptr [rsp + 0x118], r15d")
    take("mov qword ptr [rsp + 0xb0], rax")
    take("mov qword ptr [rsp + 0xb8], rdx")
    take("mov qword ptr [rsp + 0xc0], 2")

    # Place the 0x70-byte timer before the 0x4e0-byte work future.
    take("lea rdi, [rsp + 0x1e0]")
    take("lea rsi, [rsp + 0xba0]")
    indirect(copy, None, "mov r15,")
    take("mov edx, 0x4e0")
    take("call r15")
    for lanes in ((0, 1, 2, 3), (4,), (5,), (6,)):
        for n in lanes:
            take(f"movups xmm{n if n < 4 else 0}, xmmword ptr [rsp + {0xb0 + 16*n:#x}]")
        for n in lanes:
            take(f"movaps xmmword ptr [rsp + {0x170 + 16*n:#x}], xmm{n if n < 4 else 0}")
    take("lea r14, [rsp + 0x1080]")
    take("lea rsi, [rsp + 0x170]")
    take("mov edx, 0x550")
    take("mov rdi, r14")
    take("call r15")
    take("lea rdi, [rbx + 0xf20]")
    take("mov edx, 0x550")
    take("mov rsi, r14")
    take("call r15")
    if pc != 0x5a776ba:
        raise ValueError("deadline extent")
    return ("first clock 0x5a774fc -> +0xf10/+0xf18; second 0x5a77549 + "
            "duration via 0x15ed960 -> normal +0xf80/+0xf88; memcpy 0x64df508")
