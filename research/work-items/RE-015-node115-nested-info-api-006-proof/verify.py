"""Offline ELF data-flow check for the identity model's by-name probe."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
H, R, C = 0x297b760, 0x446af70, 0x2f18a60
EXTENTS = {H: 341, R: 254, C: 416, 0x2ee5820: 253, 0x2eed5f0: 343, 0x3c07600: 416}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(body, va):
    ins = {i.address: i for i in MD.disasm(body, va)}
    require(sum(i.size for i in ins.values()) == len(body), "decode gap")
    # Traverse normal edges only. Calls fall through, indirect jumps exit.
    todo, seen = [va], {}
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        require(pc in ins, f"bad CFG edge {pc:#x}")
        i = seen[pc] = ins[pc]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp", "ud2") and pc + i.size < va + len(body):
            todo.append(pc + i.size)
    return seen


def sequence(code, pc, pattern):
    for want in pattern.split(";"):
        i = code[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        require(actual == want.strip(), f"{pc:#x}: {actual} != {want}")
        pc += i.size
    return pc


def call(code, pc, slot, dest, rel):
    i = code[pc]
    op = i.operands[0]
    require(i.mnemonic == "call" and op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
            and not op.mem.index and pc + i.size + op.mem.disp == slot, hex(pc))
    require(rel[slot] == dest, f"wrong relocation at {slot:#x}")
    print(f"{pc:#x} {i.bytes.hex()} -> {slot:#x} -> {dest if isinstance(dest,str) else hex(dest)}")


def copies(code, start, stop, source, dest, regs):
    # Track 8-byte origins through scalar and vector moves, with no implicit gaps.
    out = {}
    pc = start
    while pc < stop:
        i = code[pc]
        a, b = i.operands
        require(i.mnemonic in ("mov", "movups") and a.size == b.size in (8, 16), hex(pc))
        load = a.type == X86_OP_REG
        reg, mem = (a, b) if load else (b, a)
        require(reg.type == X86_OP_REG and mem.type == X86_OP_MEM and not mem.mem.index
                and i.reg_name(mem.mem.base) == ("rsp" if load else dest), hex(pc))
        offsets = range(mem.mem.disp, mem.mem.disp + a.size, 8)
        if load:
            regs[reg.reg] = [source[x] for x in offsets]
        else:
            for x, origin in zip(offsets, regs[reg.reg], strict=True):
                require(x not in out, "overlapping write")
                out[x] = origin
        pc += i.size
    require(pc == stop, "copy boundary")
    return out


def origins(h, c):
    # r15 survives the third call per SysV AMD64.
    key = c[0x2f18b82]
    a, b = key.operands
    require(key.mnemonic == "mov" and a.type == X86_OP_REG and key.reg_name(a.reg) == "r15"
            and b.type == X86_OP_MEM and key.reg_name(b.mem.base) == "r15"
            and not b.mem.index and b.size == 8, "key load")
    slots = {x: x for x in (8, 16, 24, 144, 152, 160, 168)}
    payload = copies(c, 0x2f18b96, 0x2f18bc3, slots, "rbx", {a.reg: [0x1000 + b.mem.disp]})
    reply = copies(h, 0x297b7dc, 0x297b803, payload, "r15", {})
    result = [reply[x] for x in range(8, 72, 8)]
    require(result[-1] == 0x1058, "last word is not row+0x58")
    return result


def verify(h, r, c, lookup, rel):
    sequence(h, H, "push r15; push r14; push r13; push r12; push rbx; sub rsp, 0x70;"
             "mov r15, rdi; mov rbx, qword ptr [rsi]; mov r14, qword ptr [rsi + 8];"
             "mov r12, qword ptr [rsi + 0x10]; cmp r12, 0x65; jb 0x297b7a0")
    sequence(h, 0x297b794, "mov qword ptr [r15 + 0x18], r12; mov word ptr [r15], 0x158; jmp 0x297b80e")
    sequence(h, 0x297b7a0, "mov r13, rdx; lea rsi, [rdx + 0x1330]; mov rdi, rsp; mov rdx, r14; mov rcx, r12")
    call(h, 0x297b7b3, 0x64e6a68, R, rel)
    sequence(r, 0x446af7e, "mov rbx, rdi; test rcx, rcx; je 0x446afee; mov r14, rcx;"
             "mov rax, qword ptr [rsi + 0x10]; mov cx, 0x156; test rax, rax; je 0x446b015;"
             "mov r15, rdx; mov r12, qword ptr [rsi + 8]; imul r13, rax, 0x510; xor ebp, ebp; jmp 0x446afc0")
    sequence(r, 0x446afb0, "add r12, 0x510; add r13, -0x510; je 0x446b011;"
             "cmp rbp, qword ptr [r12 + 0x378]; jo 0x446afb0; mov rax, qword ptr [r12 + 0x4a0];"
             "cmp qword ptr [rax + 0x10], r14; jne 0x446afb0; mov rdi, qword ptr [rax + 8];"
             "mov rsi, r15; mov rdx, r14")
    call(r, 0x446afe2, 0x64df9f8, "bcmp", rel)
    sequence(r, 0x446afe8, "test eax, eax; jne 0x446afb0; jmp 0x446b007")
    sequence(r, 0x446b007, "mov qword ptr [rbx + 8], r12; mov cx, 0x1a2; jmp 0x446b015;"
             "mov cx, 0x156; mov word ptr [rbx], cx")
    sequence(h, 0x297b7b9, "movzx eax, word ptr [rsp]; cmp eax, 0x1a2; jne 0x297b81c;"
             "mov rsi, qword ptr [rsp + 8]; mov rdx, r13; add rdx, 0x90; mov rdi, rsp")
    call(h, 0x297b7d6, 0x64e5090, C, rel)
    sequence(c, 0x2f18a6c, "mov r14, rdx; mov r15, rsi; mov rbx, rdi;"
             "mov rax, qword ptr [rsi + 8]; mov rcx, qword ptr [rsi + 0x10]; shl rcx, 5;"
             "add rcx, rax; mov qword ptr [rsp + 0x20], rax; mov qword ptr [rsp + 0x28], rcx;"
             "mov qword ptr [rsp + 0x30], 0; mov qword ptr [rsp + 0x38], rsi;"
             "mov qword ptr [rsp + 0x40], rsi; lea rdi, [rsp + 8]; lea rsi, [rsp + 0x20];"
             "call 0x2ee5820; mov rax, qword ptr [r15 + 0x30]; mov rcx, rax; neg rcx; jno 0x2f18ae0")
    sequence(c, 0x2f18ade, "jmp 0x2f18b39; mov rdx, qword ptr [r15 + 0x48]; test rdx, rdx;"
             "je 0x2f18b11; mov rcx, qword ptr [r15 + 0x40]; xor esi, esi; cmp rcx, rax;"
             "cmovae rsi, rax; sub rcx, rsi; mov rdi, rax; sub rdi, rcx; mov rsi, rdx;"
             "sub rsi, rdi; ja 0x2f18b17; add rdx, rcx; xor esi, esi; mov rax, rdx;"
             "jmp 0x2f18b17; xor ecx, ecx; xor eax, eax; xor esi, esi; mov rdx, qword ptr [r15 + 0x38];"
             "lea rcx, [rcx + rcx*8]; lea rdi, [rdx + rcx*8]; lea rax, [rax + rax*8];"
             "lea rax, [rdx + rax*8]; lea rcx, [rsi + rsi*8]; lea rcx, [rdx + rcx*8]; mov r8d, 2;"
             "mov qword ptr [rsp + 0x48], r8; mov qword ptr [rsp + 0x50], rdi;"
             "mov qword ptr [rsp + 0x58], rax; mov qword ptr [rsp + 0x60], rdx;"
             "mov qword ptr [rsp + 0x68], rcx; mov qword ptr [rsp + 0x70], 0;"
             "mov qword ptr [rsp + 0x78], rax; mov qword ptr [rsp + 0x80], rdx;"
             "mov qword ptr [rsp + 0x88], rsi; lea rdi, [rsp + 0x90]; lea rsi, [rsp + 0x48]; call 0x2eed5f0")
    sequence(c, 0x2f18b86, "add r14, 0x48; mov rdi, r14; mov rsi, r15")
    call(c, 0x2f18b90, 0x64e4ec8, 0x3c07600, rel)
    sequence(lookup, 0x3c07609, "mov rdx, rsi; mov qword ptr [rsp], rsi; mov rax, qword ptr [rdi + 0x1b8]")
    sequence(h, 0x297b803, "mov word ptr [r15], 0x1a2")
    return origins(h, c)


def main():
    data = NODE.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "wrong node")
    print("node115", SHA, "capstone", cs.__version__)
    _, records = eh_frame_records(data)
    frames = {f["start"]: f for f in records if f["start"] in EXTENTS}
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        base = text["sh_addr"]
        code = text.data()
        rela = elf.get_section_by_name(".rela.dyn")
        symbols = elf.get_section(rela["sh_link"])
        rel = {}
        for item in rela.iter_relocations():
            slot = item["r_offset"]
            if slot in (0x64e6a68, 0x64e5090, 0x64e4ec8, 0x64df9f8):
                require(slot not in rel, "duplicate slot")
                if item["r_info_type"] == 8 and not item["r_info_sym"]:
                    rel[slot] = item["r_addend"]
                elif item["r_info_type"] == 6 and not item["r_addend"]:
                    rel[slot] = symbols.get_symbol(item["r_info_sym"]).name
    graphs = {}
    for va, size in EXTENTS.items():
        f = frames[va]
        require(f["end"] == va + size and base <= va <= base + len(code) - size, "extent")
        body = code[va-base:va-base+size]
        graphs[va] = decode(body, va)
        print(f"FDE {f['fde']:#x} [{va:#x},{va+size:#x}) normal CFG instructions={len(graphs[va])}")
    words = verify(graphs[H], graphs[R], graphs[C], graphs[0x3c07600], rel)
    print("reply +8..+0x47 origins (row bias 0x1000)", *map(hex, words))
    bad = bytearray(code[C-base:C-base+EXTENTS[C]])
    key = graphs[C][0x2f18b82]
    pos = key.address - C + key.disp_offset
    require(key.disp_size == 1 and bad[pos] == 0x58, "control location")
    bad[pos] = 0x50
    try:
        origins(graphs[H], decode(bytes(bad), C))
    except ValueError as exc:
        require(str(exc) == "last word is not row+0x58", "unexpected rejection")
        print(f"REJECT {key.address:#x} {key.bytes.hex()} -> {bad[pos-3:pos+1].hex()}: {exc}")
    else:
        raise ValueError("accepted corrupt key")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        test = Path(tmp) / "projection"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test", HERE / "projection.rs",
                        "-o", test], check=True)
        result = subprocess.run([test, "--test-threads=1"], check=True, text=True,
                                env=dict(os.environ, TARGET_ORIGINS=",".join(map(str, words))),
                                stdout=subprocess.PIPE)
        print(result.stdout.strip())


if __name__ == "__main__":
    main()
