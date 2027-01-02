"""Static #115 capacity witnesses plus real offline reader tests. Run from root."""
import hashlib
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# .eh_frame record VA, function VA, exclusive end. This image uses pcrel sdata4.
FRAMES = [
    (0x13138d4, 0x4fbad90, 0x4fbb008),
    (0x137ef24, 0x5824840, 0x5824b5b),
    (0xfbadc4, 0x5962770, 0x59627d4),
    (0xfbb39c, 0x5963650, 0x5963739),
]
SLICES = [
    (0x4fbaec1, 0x4fbaed5), (0x5824851, 0x582486b),
    (0x5824878, 0x5824898), (0x58248c7, 0x582490f),
    (0x5824920, 0x5824961), (0x5824985, 0x58249a6),
    (0x58249c2, 0x5824a18), (0x596277a, 0x59627bc),
    (0x5963658, 0x596368a), (0x5963697, 0x59636ad),
    (0x59636c5, 0x59636d3), (0x5963707, 0x596372d),
]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def rip_target(i):
    if not i.operands:
        raise ValueError("rip_target requires an operand")
    operand = i.operands[-1]
    require(operand.type == cs.CS_OP_MEM and operand.mem.base == cs.x86.X86_REG_RIP,
            "expected RIP-relative reference")
    return i.address + i.size + operand.mem.disp


def capacity(ins):
    compare, default, select = (ins[a] for a in (0x58248c7, 0x58248ce, 0x58248d3))
    require(compare.mnemonic == "cmp" and default.mnemonic == "mov"
            and select.mnemonic == "cmovb" and select.op_str == "rbp, r12"
            and compare.operands[1].imm == default.operands[1].imm == 26214,
            "initial capacity mismatch")


def static():
    data = TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "wrong artifact")
    print("RE-005 #3907 node115", SHA, "capstone", cs.__version__, "elftools", elftools.__version__)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        eh = elf.get_section_by_name(".eh_frame")
        code = elf.get_section_by_name(".text")
        for record, start, end in FRAMES:
            offset = eh["sh_offset"] + record - eh["sh_addr"]
            delta, length = struct.unpack_from("<iI", data, offset + 8)
            require(record + 8 + delta == start and length == end - start, "bad FDE")
            pos = code["sh_offset"] + start - code["sh_addr"]
            body = data[pos:pos+length]
            block = {i.address: i for i in md.disasm(body, start)}
            require(sum(i.size for i in block.values()) == length, "partial decode")
            for i in block.values():
                if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                    dest = i.operands[0].imm
                    if start <= dest < end:
                        require(dest in block, "branch inside instruction")
            ins.update(block)
            print(f"FDE {start:x}..{end:x} {len(block)} instructions", hashlib.sha256(body).hexdigest())
        slots = {0x64e5028: 0x5962770, 0x64df588: 0x635a7a0}
        rela = elf.get_section_by_name(".rela.dyn")
        edges = {r["r_offset"]: r["r_addend"] for r in rela.iter_relocations()
                 if r["r_offset"] in slots and r["r_info_type"] == 8}
        require(edges == slots, "relative relocation")
    for site, slot in [(0x58249d4, 0x64e5028), (0x59636cb, 0x64df588)]:
        require(ins[site].mnemonic == "call" and rip_target(ins[site]) == slot, "slot")
        print(f"{site:x} via {slot:x} -> {edges[slot]:x}")
    require(rip_target(ins[0x4fbaec1]) == 0x4e04e90, "callback")
    for site, op, dest in [
        (0x4fbaed0, "call", 0x5824840), (0x5824896, "jbe", 0x58248c7),
        (0x58249a4, "je", 0x5824a18), (0x58249cb, "jne", 0x5824920),
        (0x58249da, "jmp", 0x5824920), (0x59627a5, "call", 0x5963650),
        (0x59627ae, "je", 0x59627c4), (0x59636ab, "jne", 0x59636c5),
    ]:
        require(ins[site].mnemonic == op and ins[site].operands[0].imm == dest, hex(site))
    # Bind the source test oracle to the growth operands and returned field.
    for site, expected in {
        0x58249c7: "cmp rbp, qword ptr [rsp]",
        0x5824a02: "mov rax, qword ptr [rsp]",
        0x5824a06: "mov qword ptr [rbx + 8], rax",
        0x596277d: "lea rax, [rsi + rsi]",
        0x5962781: "cmp rax, 5",
        0x5962785: "mov r14d, 4",
        0x596278b: "cmovae r14, rax",
        0x5962796: "mov r8d, 8",
        0x596279c: "mov r9d, 0x28",
        0x59627b9: "mov qword ptr [rbx], r14",
        0x5963664: "mul rcx",
        0x5963677: "sub rcx, r15",
        0x596367d: "seta cl",
    }.items():
        i = ins[site]
        require(f"{i.mnemonic} {i.op_str}" == expected, hex(site))
    capacity(ins)
    original = ins[0x58248ce]
    damaged = bytearray(original.bytes)
    damaged[original.imm_offset] ^= 1
    try:
        capacity({**ins, original.address: next(md.disasm(damaged, original.address))})
    except ValueError as e:
        require(str(e) == "initial capacity mismatch", "unexpected rejection")
        print("rejected mutated default capacity 26215")
    else:
        raise ValueError("accepted corrupt immediate")
    for a, i in ins.items():
        if any(lo <= a < hi for lo, hi in SLICES):
            print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


if __name__ == "__main__":
    static()
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), flush=True)
    subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
                    "--manifest-path", "src/node115-attachment-reader/Cargo.toml"], check=True)
