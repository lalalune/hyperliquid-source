"""Trace both levels of ReadPrecompileCalls from the persisted value decoder in #115."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
sys.path.insert(0, str(WI / "RE-009-i3910-storage-reference-check"))
import refs  # noqa: E402

require = refs.require
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def evidence(target):
    require(hashlib.sha256(target.elf.data).hexdigest() == NODE, "node #115")
    reader = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    reader.detail = True
    facts, cache = {}, {}

    def at(func, offset):
        if func not in cache:
            size = target.elf.fdes[func]["end"] - func
            code = target.read(func, size)
            body = list(reader.disasm(code, func))
            require(sum(i.size for i in body) == size, f"{func:#x} disassembly")
            cache[func] = {i.address - func: i for i in body}
            facts[hex(func)] = {"bytes": size, "sha256": hashlib.sha256(code).hexdigest(), "ops": {}}
        ins = cache[func][offset]
        facts[hex(func)]["ops"][hex(ins.address)] = f"{ins.mnemonic} {ins.op_str}"
        return ins

    def op(func, offset, text):
        ins = at(func, offset)
        require(f"{ins.mnemonic} {ins.op_str}" == text, f"{ins.address:#x} expected {text}")

    def call(func, offset, callee):
        op(func, offset, f"call {callee:#x}")
        require(callee in target.elf.fdes, f"{callee:#x} FDE")

    def lea(func, offset):
        ins = at(func, offset)
        require(ins.mnemonic == "lea" and ins.operands[1].mem.base == cs.x86.X86_REG_RIP, "RIP address")
        return ins.address + ins.size + ins.disp

    # The persisted-value site stores zero in the mode byte at deserializer +0x24.
    root, outer, inner = 0x1968f20, 0x18c9bc0, 0x1bca080
    op(0x26985d0, 0x2b, "mov byte ptr [rsp + 0x44], 0")
    op(0x26985d0, 0x35, "mov word ptr [rsp + 0x42], 0x20")
    op(0x26985d0, 0x41, "lea rsi, [rsp + 0x20]")
    call(0x26985d0, 0x48, root)
    op(root, 0x20, "mov r14, rsi")
    for off, use in [(0x9b0, 0x9b8), (0x16c8, 0x16d8)]:
        op(root, off, "movzx edx, byte ptr [r14 + 0x24]")
        op(root, use - 3, "mov rsi, r14")
        call(root, use, outer)
    call(outer, 0x135, 0x2799980)
    op(0x2799980, 0x114, "movzx edx, byte ptr [r15 + 0x24]")
    call(0x2799980, 0x121, inner)
    call(outer, 0x1e3, 0x27fb8e0)
    call(0x27fb8e0, 0xdf, 0x19505d0)
    op(0x19505d0, 0x259, "movzx edx, byte ptr [rsi + 0x24]")
    call(0x19505d0, 0x262, inner)

    tables = {}
    for func, visitor, readable, report, vtable in [
        (outer, 0x27d3ce0, 0x270f0b0, 0x27208b0, 0x6439758),
        (inner, 0x2813940, 0x270e1e0, 0x2720c20, 0x6439678),
    ]:
        base = lea(func, 0x84)
        op(func, 0x8b, "movsxd r10, dword ptr [rcx + r9*4]")
        op(func, 0x8f, "add r10, rcx")
        op(func, 0x92, "jmp r10")
        arms = {}
        for marker, start in [(0xc4, 0x300), (0xc5, 0x24b), (0xc6, 0x22c)]:
            loc = base + marker * 4
            arm = base + struct.unpack("<i", target.read(loc, 4))[0]
            require(arm == func + start, "bin dispatch")
            arms[hex(marker)] = [hex(loc), hex(arm)]
        op(func, 0x310, "movzx ecx, byte ptr [rax]")
        op(func, 0x31e, f"jmp {func+0x4c2:#x}")
        op(func, 0x257, f"jae {func+0x4a8:#x}")
        op(func, 0x4ac, "movzx ecx, word ptr [rax]")
        op(func, 0x4af, "rol cx, 8")
        op(func, 0x23e, "mov ecx, dword ptr [rax]")
        op(func, 0x244, "bswap ecx")
        op(func, 0x246, f"jmp {func+0x316:#x}")
        op(func, 0x4c4, "sub r8, rcx")
        op(func, 0x4c7, f"jb {func+0x540:#x}")
        op(func, 0x4c9, "lea r9, [rax + rcx]")
        op(func, 0x4d5, "test dl, dl")
        op(func, 0x4d7, f"jne {func+0x727:#x}")
        op(func, 0x4dd, "mov qword ptr [rsp + 0x28], rax")
        op(func, 0x4e2, "mov qword ptr [rsp + 0x30], r9")
        op(func, 0x4e7, "mov qword ptr [rsp + 0x38], 0")
        call(func, 0x4f8, visitor)
        call(func, 0x730, readable)
        call(func, 0x653, report)
        require(lea(report, 0x1b) == vtable, "diagnostic vtable address")
        require(target.node.pointer[vtable + 24] == 0x2772ff0, "expected type formatter")
        tables[hex(func)] = {"base": hex(base), "bin": arms, "vtable": hex(vtable)}

    for func, cmp_off, empty, next_byte, reject, make, constructor in [
        (0x27d3ce0, 0x87, 0x1ce, 0x10c, 0x264b790, 0x1ef, 0x2da77c0),
        (0x2813940, 0x86, 0x245, 0x126, 0x264dc40, 0x26f, 0x2dabca0),
    ]:
        op(func, cmp_off, "cmp r12, r13")
        op(func, cmp_off + 3, f"je {func+empty:#x}")
        op(func, next_byte, "movzx esi, byte ptr [r12]")
        call(func, next_byte + 13, reject)
        call(func, make, constructor)
    fmt = 0x2772ff0
    text = lea(fmt, 0xb)
    op(fmt, 0x12, "mov edx, 0x1d")
    literal = target.read(text, 29).decode("ascii")
    require(literal == "a map or a sequence of tuples", "map expectation")
    return {"node_sha256": NODE, "functions": facts, "tables": tables, "expecting": [hex(text), literal]}


if __name__ == "__main__":
    data = evidence(refs.Target())
    file = HERE / "map.json"
    if sys.argv[1:] == ["--write"]:
        file.write_text(json.dumps(data, indent=2) + "\n")
    require(data == json.loads(file.read_text()), "map record differs")
    print("PASS #115 persisted value, two archive paths, nested map and pair paths, six bin arms, two formatters")
