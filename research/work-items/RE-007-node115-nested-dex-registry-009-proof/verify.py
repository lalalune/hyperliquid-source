"""Static #115 caller proof. Only the independently built layout probe runs."""
import hashlib
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SRC = Path("src/dex-registry/identity/clearinghouses_names")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2b7ca30, 0x2b7cdad
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def probe():
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as directory:
        args = rust + ["--edition=2021", "--out-dir", directory, "-L", directory]
        for name in ("ext", "l1"):
            crate = "dexreg_" + name
            subprocess.run(args + ["--crate-type=rlib", "--crate-name", crate,
                                   SRC / name / "src/lib.rs"], check=True)
            args += ["--extern", f"{crate}={directory}/lib{crate}.rlib"]
        subprocess.run(args + [HERE / "probe.rs"], check=True)
        lines = subprocess.check_output([directory + "/probe"], text=True).splitlines()
    print("probe Vec row error align lookup parse; empty named miss skipped parse")
    print(*lines, sep="\n")
    layout = list(map(int, lines[0].split()))
    check(layout == [24, 1296, 112, 16, 112, 112], "carrier layout")
    return layout, [tuple(map(int, line.split())) for line in lines[1:]]


def frames(elf):
    # Each actual .eh_frame FDE references one of two fixed pcrel/sdata4 CIEs.
    section = elf.get_section_by_name(".eh_frame")
    base, data = section["sh_addr"], section.data()
    cies = {0xca6ed8: "1400000000000000017a5200017810011b",
            0x103d604: "1c00000000000000017a504c5200017810079b11244b051b1b"}
    for va, prefix in cies.items():
        check(data[va-base:].startswith(bytes.fromhex(prefix)), "CIE encoding")
    for va, expected, end in [(0x1186184, START, END), (0xea6fe8, 0x43cd290, 0x43cd582),
                              (0x12a4e04, 0x446af70, 0x446b06e), (0xe8ae34, 0x421a8b0, 0x421a9cc),
                              (0x11bb79c, 0x2ed5b30, 0x2ed62d8), (0xcc3024, 0x1680c30, 0x1680c82)]:
        length, back, delta, size = struct.unpack_from("<IIii", data, va-base)
        start = va + 8 + delta
        check(va+4-back in cies and 12 <= length <= len(data)-(va-base)-4
              and (start, start+size) == (expected, end), "FDE")
        print(f"FDE {va:#x} {start:#x}..{end:#x} {size} B")


def rip(i):
    op = i.operands[-1]
    check(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP, "RIP operand")
    return i.address + i.size + op.mem.disp


def decode(raw):
    ins = {i.address: i for i in md.disasm(raw, START)}
    check(sum(i.size for i in ins.values()) == END-START, "decode coverage")
    for a, i in ins.items():
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].imm in ins and (i.mnemonic == "jmp" or a+i.size in ins),
                  "branch boundary")
    return ins


def error_path(ins, first, width):
    # Track byte origins, including AX retained across both copy sequences.
    base = 0x90 if first else 0x20
    stack = dict(enumerate(range(width), base))
    regs, output = {}, {}
    pc = 0x2b7cad9 if first else 0x2b7cb05
    while pc != 0x2b7cd00:
        i = ins[pc]
        pc += i.size
        if i.mnemonic in ("jne", "jmp"):
            pc = i.operands[0].imm
            check(pc >= i.address+i.size, "forward error edge")
            continue
        if i.mnemonic == "cmp":
            continue
        check(i.mnemonic in ("mov", "movzx", "movaps", "movdqa"), "copy opcode")
        def alias(reg):
            name = i.reg_name(reg)
            return {"eax": "ax", "ecx": "cx", "rcx": "cx"}.get(name, name)
        dst, src = i.operands
        if src.type == X86_OP_REG:
            values = regs[alias(src.reg)][:src.size]
        else:
            check(i.reg_name(src.mem.base) == "rsp" and not src.mem.index, "copy source")
            values = [stack.get(src.mem.disp+j) for j in range(src.size)]
        if dst.type == X86_OP_REG:
            regs[alias(dst.reg)] = values
        else:
            name = i.reg_name(dst.mem.base)
            check(name in ("rbx", "rsp") and not dst.mem.index, "copy destination")
            target = output if name == "rbx" else stack
            for offset, value in enumerate(values, dst.mem.disp):
                check(target is stack or offset not in output, "duplicate output")
                target[offset] = value
    check(output == dict(enumerate(range(width))), "error byte origins")


def verify(raw, rel, layout, samples, log=False):
    ins = decode(raw)
    def sequence(start, stop, expected):
        actual = [i.mnemonic + " " + i.op_str for a, i in ins.items() if start <= a < stop]
        check(actual == expected.splitlines(), f"flow {start:#x}")
    for a, dest in [(0x2b7cad3, 0x446af70), (0x2b7caff, 0x421a8b0),
                    (0x2b7ccf3, 0x2ed5b30), (0x2b7cd87, 0x1680c30)]:
        slot = rip(ins[a])
        check(ins[a].mnemonic == "call" and rel.get(slot) == [(8, dest)], "call relocation")
        if log:
            print(f"{a:#x} {ins[a].bytes.hex()} -> {slot:#x} RELATIVE -> {dest:#x}")
    sequence(START, 0x2b7cad3, """push rbp
push r15
push r14
push r13
push r12
push rbx
sub rsp, 0x148
mov r14, rcx
mov r12, rsi
mov rbx, rdi
lea rbp, [rsi + 0x1330]
mov r15, qword ptr [rdx + 8]
mov r13, qword ptr [rdx + 0x10]
mov qword ptr [rsp + 0x100], r15
mov qword ptr [rsp + 0x108], r13
mov qword ptr [rsp + 0x110], 0
mov qword ptr [rsp + 0x118], r13
mov byte ptr [rsp + 0x128], 1
movabs rax, 0x3a0000003a
mov qword ptr [rsp + 0x120], rax
lea rdi, [rsp + 0x130]
lea rsi, [rsp + 0x100]
call 0x43cd290
xor ecx, ecx
cmp byte ptr [rsp + 0x130], 0
cmovne rcx, qword ptr [rsp + 0x138]
mov edx, 1
cmovne rdx, r15
lea rdi, [rsp + 0x90]
mov rsi, rbp""")
    sequence(0x2b7cad9, 0x2b7caff, """movzx eax, word ptr [rsp + 0x90]
cmp eax, 0x1a2
jne 0x2b7cbea
mov rcx, qword ptr [rsp + 0x98]
lea rdi, [rsp + 0x20]
mov rsi, r15
mov rdx, r13""")
    sequence(0x2b7cb05, 0x2b7cb65, f"""movzx eax, word ptr [rsp + 0x20]
mov r15, qword ptr [rsp + 0x28]
cmp eax, 0x1a2
jne 0x2b7cc5b
movabs rcx, 0x346dc5d63886594b
mov rax, r15
mul rcx
mov r13, rdx
shr r13, 0xb
cmp r13, qword ptr [r12 + 0x1340]
jae 0x2b7cd5b
imul rbp, r13, {layout[1]:#x}
add rbp, qword ptr [r12 + 0x1338]
mov word ptr [rsp + 0x90], 0x156
lea rdi, [rsp + 0x90]
call 0x44e0810""")
    multiplier = ins[0x2b7cb1a].operands[1].imm
    bits = 64 + ins[0x2b7cb2d].operands[1].imm
    excess = multiplier*10000 - (1 << bits)
    check(0 <= excess and excess*((1 << 64)-1) < 1 << bits, "division bound")
    check(len(samples) == 8 and all(x*multiplier >> bits == y for x, y in samples), "division")
    for first in (True, False):
        error_path(ins, first, layout[2])
    check(rip(ins[0x2b7cd65]) == 0x7d3212 and ins[0x2b7cd8d].mnemonic == "ud2",
          "unwrap edge")
    sequence(0x2b7cd5b, 0x2b7cd65, "mov word ptr [rsp + 0x90], 0x156")
    sequence(0x2b7cccd, 0x2b7ccf3, """mov rsi, rsp
mov rdi, r12
mov rdx, r13
xor ecx, ecx
call 0x2c65980
mov r8d, 1
lea rdi, [rbx + 8]
mov rsi, rbp
mov rdx, r15
mov rcx, r14
mov r9, rax""")
    # Follow both conditional successors until the common continuation.
    todo, seen, edges = [0x2b7cb65], set(), set()
    while todo:
        a = todo.pop()
        if a == 0x2b7ccc9 or a in seen:
            continue
        seen.add(a)
        i = ins[a]
        check(i.mnemonic != "ret" and not {i.reg_name(r) for r in i.regs_access()[1]} &
              {"rbp", "r13", "r15", "ebp", "r13d", "r15d"}, "row clobber")
        if i.group(cs.CS_GRP_JUMP):
            edges.add((a, i.operands[0].imm))
            todo.append(i.operands[0].imm)
        if i.mnemonic != "jmp":
            todo.append(a+i.size)
    check(edges == {(0x2b7cb9d, 0x2b7ccae), (0x2b7cbd3, 0x2b7ccae),
                    (0x2b7cbe5, 0x2b7ccc9), (0x2b7ccb6, 0x2b7cd15),
                    (0x2b7cd56, 0x2b7ccb8)}, "success joins")
    sequence(0x2b7ccf9, 0x2b7cd00, """mov ax, 0x1a2
mov word ptr [rbx], ax""")
    if log:
        print(len(ins), "instructions; two independent 112/112 error origins")
        print("mul", hex(multiplier), "shift", bits, "excess", excess, "8/8 indices")
        for a in (0x2b7caa7, 0x2b7cae6, 0x2b7cb14, 0x2b7cb39, 0x2b7cb3f,
                  0x2b7cb46, 0x2b7cca8, 0x2b7ccfd, 0x2b7cd5b):
            i = ins[a]
            print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)


def main():
    print(platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
    with NODE.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "node digest")
        print(SHA)
        elf = ELFFile(f)
        frames(elf)
        section = elf.get_section_by_name(".text")
        f.seek(section["sh_offset"] + START - section["sh_addr"])
        raw = f.read(END-START)
        ro = elf.get_section_by_name(".rodata")
        f.seek(ro["sh_offset"] + 0x7d3212 - ro["sh_addr"])
        check(f.read(43) == b"called `Result::unwrap()` on an `Err` value", "panic text")
        rel = {}
        for slot, info, addend in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
            if slot in (0x64e6a68, 0x64e69b8, 0x64e77b8, 0x64df6a0):
                rel.setdefault(slot, []).append((info, addend))
    layout, samples = probe()
    verify(raw, rel, layout, samples, True)
    for a, reason in [(0x2b7cad5, "call relocation"), (0x2b7cb42, "flow 0x2b7cb05"),
                      (0x2b7cc4f, "error byte origins"), (0x2b7cca7, "error byte origins")]:
        damaged = bytearray(raw)
        damaged[a-START] ^= 1
        try:
            verify(damaged, rel, layout, samples)
        except ValueError as exc:
            check(str(exc) == reason, f"{a:#x} unexpected {exc}")
            print(f"rejected bit flip {a:#x}: {exc}")
        else:
            raise ValueError(f"accepted mutation {a:#x}")


if __name__ == "__main__":
    main()
