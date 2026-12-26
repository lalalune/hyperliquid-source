"""Static #115 JSON element path. No input files besides the ELF."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE pointer, start, exclusive end, direct call to the next row.
PATH = (
    (0x13ac7c0, 0x5a96140, 0x5a9679a, 0x5a9631b),
    (0x131ad18, 0x50dc740, 0x50dca9b, 0x50dc95b),
    (0x1337bf4, 0x5258520, 0x5258670, 0x525856c),
    (0x13385fc, 0x525de60, 0x525e063, 0x525df21),
    (0x13875b0, 0x58ce580, 0x58ce758, 0x58ce678),
    (0xf64af4, 0x525f7d0, 0x525f8f3, 0x525f8ac),
    (0xf350ec, 0x4ef71b0, 0x4ef72b8, None),
)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sequence(code, pc, *expected):
    for text in expected:
        i = code[pc]
        check(f"{i.mnemonic} {i.op_str}" == text, hex(pc))
        pc += i.size


def verify(code):
    sequence(code, 0x525dede, "cmp edi, 0x5b", "jne 0x525dfcb")
    sequence(code, 0x58ce61d, "lea rdi, [rsp + 0x50]", "lea rsi, [rsp + 0x68]",
             "call 0x525ca70", "cmp byte ptr [rsp + 0x50], 1", "je 0x58ce6ca",
             "cmp byte ptr [rsp + 0x51], 1", "jne 0x58ce706")
    sequence(code, 0x58ce647, "xorps xmm0, xmm0", "movaps xmmword ptr [rsp + 0x30], xmm0",
             "mov dword ptr [rsp + 0x40], 0", "mov qword ptr [rsp + 0x50], 0",
             "lea rax, [rsp + 0x30]", "mov qword ptr [rsp + 0x58], rax",
             "mov qword ptr [rsp + 0x60], 0x14", "lea rsi, [rsp + 0x50]",
             "call 0x525f7d0", "cmp rax, 1", "je 0x58ce6cf")
    sequence(code, 0x525f7e7, "mov r14, rsi")
    sequence(code, 0x525f844, "cmp r8, 0x22", "jne 0x525f8c1")
    sequence(code, 0x525f892, "mov rcx, qword ptr [r14 + 0x10]",
             "mov qword ptr [rsp + 0x10], rcx", "movups xmm0, xmmword ptr [r14]",
             "movaps xmmword ptr [rsp], xmm0", "mov rdi, rsp", "mov rsi, rdx",
             "mov rdx, rax", "call 0x4ef71b0")
    sequence(code, 0x4ef71ba, "cmp word ptr [rsi], 0x7830", "je 0x4ef71ff",
             "xor eax, eax", "xor r9d, r9d", "mov rcx, qword ptr [rdi]",
             "test rcx, rcx", "je 0x4ef7213")
    sequence(code, 0x4ef71ff, "add rdx, -2", "mov r9d, 2", "mov al, 1",
             "mov rcx, qword ptr [rdi]", "test rcx, rcx", "jne 0x4ef71ce",
             "mov r8, qword ptr [rdi + 0x10]", "test r8, r8", "js 0x4ef72ab",
             "lea rcx, [r8 + r8]", "cmp rdx, rcx", "jne 0x4ef726f",
             "mov rcx, qword ptr [rdi + 8]", "add rsi, r9")
    sequence(code, 0x58ce6aa, "mov rax, qword ptr [rsp + 0x28]",
             "cmp rax, qword ptr [rsp + 0x10]", "jne 0x58ce5d5", "lea rdi, [rsp + 0x10]")
    sequence(code, 0x58ce6c5, "jmp 0x58ce5d0")
    sequence(code, 0x58ce5d0, "mov rbx, qword ptr [rsp + 0x18]",
             "shl rbp, 0x20", "or rbp, r12")
    sequence(code, 0x58ce5fe, "shr rbp, 0x20")
    sequence(code, 0x58ce607, "mov rcx, qword ptr [rsp + 0x28]", "inc rcx",
             "mov qword ptr [rsp + 0x28], rcx", "mov qword ptr [rsp + 0x20], rcx",
             "add r13, 0x14")
    sequence(code, 0x58ce706, "mov rax, qword ptr [rsp + 0x20]",
             "mov rbx, qword ptr [rsp + 0x48]", "mov qword ptr [rbx + 0x10], rax",
             "movups xmm0, xmmword ptr [rsp + 0x10]", "movups xmmword ptr [rbx], xmm0")

    # Follow byte indices through the actual spill and reload widths. The
    # branch either preserves RBX or reloads it. Both retain the same offsets.
    scratch = {}
    lanes = {}
    stores = []
    for begin, end in ((0x58ce683, 0x58ce6aa), (0x58ce5dc, 0x58ce5fe), (0x58ce602, 0x58ce607)):
        pc = begin
        while pc < end:
            i = code[pc]
            a, b = i.operands
            check(i.mnemonic in ("mov", "movzx"), "transfer")
            if b.type == cs.CS_OP_MEM:
                check(i.reg_name(b.mem.base) == "rsp" and not b.mem.index, "stack")
                offset = b.mem.disp
                if offset < 0x30:
                    ids = scratch.get((offset, b.size))
                    check(ids is not None, "spill")
                else:
                    ids = list(range(offset - 0x30, offset - 0x30 + b.size))
                lanes[i.reg_name(a.reg)] = ids
            else:
                reg = i.reg_name(b.reg)
                reg = {"ax": "eax", "r15b": "r15d", "bpl": "ebp",
                       "ebp": "r12d"}.get(reg, reg)
                # The validated shl/or/shr carries R12D in the low dword
                # and the original zero-extended EBP in the high dword.
                ids = lanes[reg]
                check(len(ids) == a.size, "width")
                if i.reg_name(a.mem.base) == "rsp":
                    scratch[a.mem.disp, a.size] = ids
                else:
                    check(i.reg_name(a.mem.base) == "rbx" and i.reg_name(a.mem.index) == "r13"
                          and a.mem.scale == 1, "destination")
                    stores.append((pc, a.mem.disp, ids))
            pc += i.size
        check(pc == end, "boundary")
    pairs = [(offset + j, byte) for _, offset, ids in stores for j, byte in enumerate(ids)]
    check(sorted(pairs) == [(j, j) for j in range(20)], "identity")
    return stores


def main():
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(blob).hexdigest() == SHA, "digest")
    print(SHA)
    sec = {s["name"]: s for s in sections(blob)}

    def read(name, addr, length):
        s = sec[name]
        delta = addr - s["address"]
        check(0 <= delta <= s["size"] - length, name)
        pos = s["offset"] + delta
        return memoryview(blob)[pos:pos + length]

    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    engine.detail = True
    code = {}
    for index, (fde, start, end, call) in enumerate(PATH):
        disp, size = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
        check(fde + 8 + disp == start and start + size == end, "frame")
        ins = list(engine.disasm(read(".text", start, size), start))
        check(sum(i.size for i in ins) == size, "decode")
        code.update((i.address, i) for i in ins)
        if call:
            sequence(code, call, "call " + hex(PATH[index + 1][1]))
            print(hex(start), hex(call), code[call].bytes.hex(), code[call].op_str)
    rela = sec[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"]))
    bindings = [r for r in entries if r[0] in (0x64e0bd0, 0x64ebf60)]
    for pc, slot, dest in ((0x4ef7237, 0x64e0bd0, 0x2eabce0), (0x58ce6bf, 0x64ebf60, 0x5962f50)):
        i = code[pc]
        check(i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip + ") and
              pc + i.size + i.operands[0].mem.disp == slot, "call")
        check([r for r in bindings if r[0] == slot] == [(slot, 8, dest)], "RELA")
        print(hex(pc), i.bytes.hex(), hex(slot), hex(dest))
    stores = verify(code)
    for pc in (0x58ce657, 0x58ce66a, 0x525f844, 0x4ef71ba, 0x4ef7220,
               0x58ce6b4, 0x58ce5d5, 0x58ce5d9, 0x58ce5fe, 0x58ce619):
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    for pc, offset, ids in stores:
        print(hex(pc), code[pc].bytes.hex(), "dst", offset, "src", *ids)
    for pc, reason in ((0x58ce657, "0x58ce657"), (0x58ce66a, "0x58ce66a"),
                       (0x525f844, "0x525f844"), (0x58ce6b4, "0x58ce6b4"),
                       (0x58ce69b, "identity"), (0x58ce602, "identity"),
                       (0x58ce5fe, "0x58ce5fe"), (0x58ce619, "0x58ce619")):
        raw = bytearray(code[pc].bytes)
        raw[-1] ^= 1
        changed = code.copy()
        changed[pc] = next(engine.disasm(raw, pc))
        try:
            verify(changed)
        except ValueError as exc:
            check(str(exc) == reason, "wrong control")
            print("rejected", hex(pc), reason)
        else:
            raise ValueError("control accepted")


if __name__ == "__main__":
    main()
