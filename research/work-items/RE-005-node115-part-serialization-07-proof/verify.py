"""Static ELF evidence plus differential tests of the independent Rust probe."""
import hashlib
import itertools
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = Path("src/node115-fixed20-record-encoder")
BUILD = Path("work/tag2-07")
PARENT = 0x5823db0
FDE = {PARENT: 0x137ede4, 0x5967d90: 0xfbb994, 0x5967e80: 0xfbb9c4,
       0x58221e0: 0xf9c5b8, 0x58223a0: 0xf9c654, 0x5822910: 0xf9c7a4,
       0x5822b90: 0xf9c7d4}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def require(ok, reason):
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("require label must be non-empty")
    if not ok:
        raise ValueError(reason)


def inspect(elf, mutation=None):
    def read(va, size):
        elf.stream.seek(next(elf.address_offsets(va, size)))
        data = bytearray(elf.stream.read(size))
        if mutation and va <= mutation[0] < va + size:
            data[mutation[0] - va] ^= mutation[1]
        return data

    code = {}
    for start, addr in FDE.items():
        _, back, delta, length = struct.unpack("<IIiI", read(addr, 16))
        cie = addr + 4 - back
        # zR and zPLR CIEs both use DW_EH_PE_pcrel | DW_EH_PE_sdata4.
        offset = {0xca6ed8: 16, 0x103d604: 24}[cie]
        require(read(cie + offset, 1) == b'\x1b' and addr + 8 + delta == start, "FDE")
        body = list(decoder.disasm(read(start, length), start))
        require(sum(i.size for i in body) == length, "decode")
        local = {i.address: i for i in body}
        for i in body:
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                require(i.operands[0].imm in local, f"branch {i.address:x}")
        code.update(local)
        if not mutation:
            print(f"FDE {addr:x} {start:x}..{start+length:x} {len(body)} insns")

    def check(va, expected):
        i = code[va]
        actual = f"{i.mnemonic} {i.op_str}"
        require(actual == expected, f"{va:x} {actual}")
        if not mutation:
            print(f"{va:x} {actual}")

    # Follow the taken count-success and non-null allocation edges. SysV
    # callees preserve RBP/R15. Check the final definitions reaching RSI.
    path = []
    for lo, hi in [(PARENT, 0x5823df6), (0x5823e67, 0x5823e7f),
                   (0x5823ea0, 0x5823efe), (0x5823fdb, 0x5823fff)]:
        path.extend(code[a] for a in sorted(code) if lo <= a <= hi)
    for names, definitions in [
        ({"rbp", "ebp", "bp", "bpl"}, [0x5823dd4]),
        ({"r15", "r15d", "r15w", "r15b"}, [0x5823dc1, 0x5823eec]),
    ]:
        writes = [i.address for i in path if names.intersection(
            i.reg_name(r) for r in i.regs_access()[1])]
        require(writes == definitions, f"definitions {sorted(names)} {list(map(hex, writes))}")
    for va, op in {
        0x5823dc1: "mov r15, rcx", 0x5823dd4: "mov rbp, qword ptr [rsi]",
        0x5823dd7: "mov rax, qword ptr [rbp]", 0x5823ddb: "mov rsi, qword ptr [rbp + 8]",
        0x5823ddf: "mov qword ptr [rsp + 0x40], 1", 0x5823df6: "jmp rax",
        0x5823e6c: "lea rdx, [rsp + 0x30]", 0x5823e71: "call 0x5967e80",
        0x5823e7b: "cmp rax, 8", 0x5823e7f: "je 0x5823ea0",
        0x5823ea0: "mov r13, qword ptr [rsp + 0x40]", 0x5823ea8: "js 0x58241a6",
        0x5823eb3: "je 0x5823f48", 0x5823eb9: "mov rdi, r13",
        0x5823ebc: "call qword ptr [rip + 0xcbb5be]", 0x5823ec5: "je 0x58241b1",
        0x58241b1: "mov edi, 1", 0x58241b6: "mov rsi, r13",
        0x58241b9: "call qword ptr [rip + 0xcbb2d9]",
        0x5823ecb: "mov qword ptr [rsp + 0x18], r13",
        0x5823ed0: "mov qword ptr [rsp + 0x20], rax",
        0x5823ed5: "mov qword ptr [rsp + 0x28], 0",
        0x5823ee3: "mov qword ptr [rsp + 0x10], r15",
        0x5823ee8: "mov rcx, qword ptr [rbp]", 0x5823eec: "mov r15, qword ptr [rbp + 8]",
        0x5823def: "movsxd rax, dword ptr [rcx + rax*4]", 0x5823df3: "add rax, rcx",
        0x5823ef7: "movsxd rcx, dword ptr [rdx + rcx*4]", 0x5823efb: "add rcx, rdx",
        0x5823efe: "jmp rcx", 0x5823fde: "je 0x5824102",
        0x5823fe4: "xor ecx, ecx", 0x5823fe6: "mov byte ptr [rax + rcx], 2",
        0x5823fea: "inc rcx", 0x5823fed: "mov qword ptr [rsp + 0x28], rcx",
        0x5823ff7: "lea rdx, [rsp + 8]", 0x5823ffc: "mov rsi, r15",
        0x5823fff: "call 0x5967d90", 0x5824004: "jmp 0x582405a",
        0x582405f: "cmp rax, 8", 0x5824063: "jne 0x582407e",
        0x5824075: "mov qword ptr [rbx], 8",
        0x5967da2: "add rsi, 0x20", 0x5967da9: "call 0x58221e0",
        0x58221f3: "cmp rcx, 0x13", 0x582220d: "add r9, 0x14",
        0x5967e95: "call 0x58223a0", 0x58223aa: "add rax, 0x14",
        0x5822915: "cmp rdx, 0xfb", 0x582293a: "cmp rdx, 0x10000",
        0x582297e: "shr rax, 0x20", 0x5822b91: "cmp rdx, 0xfb",
        0x5822bb6: "cmp rdx, 0x10000", 0x5822be5: "shr rdx, 0x20",
    }.items():
        check(va, op)

    for lea, arm in [(0x5823de8, 0x5823e67), (0x5823ef0, 0x5823fdb)]:
        i = code[lea]
        base = lea + i.size + i.disp
        dest = base + struct.unpack("<i", read(base + 8, 4))[0]
        require(dest == arm and dest in code, "table")
        if not mutation:
            print(f"{base:x}[2] -> {dest:x}")

    for start, helper in [(0x5967d90, 0x5822910), (0x5967e80, 0x5822b90)]:
        check(start + 12, "mov r15, rsi")
        loads = [i for a, i in code.items() if start <= a < start + 0x80
                 and i.op_str.startswith("rdx, qword ptr [r15")]
        require([i.disp for i in loads] == [0, 8, 16, 24], "word offsets")
        for i in loads:
            check(i.address + i.size + 6, f"call {helper:#x}")
    for a, b, c, marker, reg, width in [
        (0x5822957, 0x5822970, 0x5822bd5, 251, "dx", "word"),
        (0x5822998, 0x58229b1, 0x5822c01, 252, "edx", "dword"),
        (0x58229cf, 0x58229e8, 0x5822c27, 253, "rdx", "qword"),
    ]:
        check(a, f"mov byte ptr [r8 + rax], {marker:#x}")
        check(b, f"mov {width} ptr [r8 + rax], {reg}")
        check(c, f"add rax, {code[b].operands[0].size + 1}")


def compare():
    cmd = ["cargo", "+1.95.0", "build", "--example", "tag2", "--offline", "--locked", "-j2", "--release",
           "--manifest-path", str(SOURCE / "Cargo.toml"), "--target-dir", str(BUILD)]
    print(" ".join(cmd))
    subprocess.run(cmd, check=True)
    lines, expected = [], []
    prefix = bytes(range(20))
    edges = [0, 250, 251, 65535, 65536, 2**32-1, 2**32, 2**64-1]
    for words in itertools.product(edges, repeat=4):
        wire = bytearray([2]) + prefix
        size = 21
        for x in words:
            size += 1 if x < 251 else 3 if x < 65536 else 5 if x < 2**32 else 9
            if x <= 250:
                wire.append(x)
            else:
                for width, marker in [(2, 251), (4, 252), (8, 253)]:
                    if x.bit_length() <= width * 8:
                        wire.append(marker)
                        wire.extend(x.to_bytes(width, "little"))
                        break
        for fail in (0, 1):
            lines.append(f"{fail}\t{','.join(map(str,words))}\n")
            expected.append(f"1|{size}|refused" if fail else f"1|{size}|{size}|{wire.hex()}")
    result = subprocess.check_output([BUILD / "release/examples/tag2"],
                                     input="".join(lines), text=True).splitlines()
    require(len(result) == len(expected), "row count")
    for j, (got, want) in enumerate(zip(result, expected)):
        require(got == want, f"{lines[j]} {got} != {want}")
    print("4096 successes + 4096 first-request refusals, 0 mismatches")
    print(*result[:2], *result[-2:], sep="\n")


with open("artifacts/node/115/hl-node", "rb") as stream:
    require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "SHA256")
    print("RE-005 #115", DIGEST, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    target = ELFFile(stream)
    inspect(target)
    for change, reason in [((0x5823eee, 8), "definitions"),
                           ((0x5823eef, 0x18), "5823eec"), ((0x5823fe9, 1), "5823fe6"),
                           ((0x935c60, 1), "table")]:
        try:
            inspect(target, change)
        except ValueError as exc:
            require(str(exc).startswith(reason), str(exc))
            print(f"rejected XOR at {change[0]:x}: {exc}")
        else:
            raise AssertionError(change)
compare()
