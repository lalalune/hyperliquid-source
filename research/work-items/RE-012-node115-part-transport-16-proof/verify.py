"""Static node #115 xrefs and differential test of the independent Rust crate."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE = {0xcbd018: (0x16087a0, 0x16090ed), 0xcbd204: (0x1609a70, 0x1609aaa),
       0xcbd1dc: (0x1609930, 0x160995f), 0xcbcf18: (0x1607e10, 0x1607fb5),
       0xcbcf44: (0x1607fc0, 0x1608165), 0xcc2ba4: (0x167d950, 0x167dad6)}


def check(ok, label):
    if not ok:
        raise ValueError(label)


with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
    check(hashlib.file_digest(f, "sha256").hexdigest() == PIN, "digest")
    elf = ELFFile(f)
    sections = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".eh_frame")]
    rela = elf.get_section_by_name(".rela.dyn")
    check(rela["sh_entsize"] == 24, "rela")
    rel = {a: dest for a, info, dest in struct.iter_unpack("<QQq", rela.data())
           if info == 8}

    def read(a, n):
        for sec in sections:
            off = a - sec["sh_addr"]
            if 0 <= off <= sec["sh_size"] - n:
                f.seek(sec["sh_offset"] + off)
                return f.read(n)
        raise ValueError(hex(a))

    print("RE-012 #3911", PIN, "capstone", capstone.__version__, "elftools", elftools.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {}
    for va, (start, end) in FDE.items():
        cie, delta, size = struct.unpack("<IiI", read(va + 4, 12))
        check(va + 4 - cie == 0xca6ed8 and va + 8 + delta == start
              and start + size == end, "pcrel FDE")
        ins = list(md.disasm(read(start, size), start))
        check(sum(i.size for i in ins) == size, "decode")
        code.update((i.address, i) for i in ins)
        print(f"FDE {va:x} {start:x}..{end:x} {len(ins)} instructions")


    def rip(a):
        i = code[a]
        m = i.operands[-1].mem
        check(m.base == capstone.x86.X86_REG_RIP, hex(a))
        return a + i.size + m.disp


    def literal(addr, length):
        return read(rip(addr), code[length].operands[-1].imm).decode("ascii")


    def validate(get):
        def require_ins(a, expected):
            i = next(md.disasm(get(a, code[a].size), a), None)
            check(i and i.mnemonic + " " + i.op_str == expected, hex(a))

        check(rip(0x1609a80) == 0x16087a0, "adapter")
        table = rip(0x16087b8)
        require_ins(0x16087b3, "movzx eax, byte ptr [r12]")
        require_ins(0x16087bf, "movsxd rax, dword ptr [rcx + rax*4]")
        require_ins(0x16087c3, "add rax, rcx")
        require_ins(0x16087c6, "jmp rax")
        for tag, dest in [(4, 0x1608902), (9, 0x16089bd), (14, 0x1608873)]:
            slot = table + 4 * tag
            check(table + int.from_bytes(get(slot, 4), "little", signed=True) == dest
                  and dest in code, f"dispatch {tag}")
        require_ins(0x1608902, "inc r12")
        require_ins(0x16089bd, "lea r14, [r12 + 8]")
        require_ins(0x16089c2, "add r12, 0x10")
        require_ins(0x1608873, "add r12, 8")
        for a in (0x1608905, 0x16089c6, 0x1608877):
            require_ins(a, "mov qword ptr [rsp + 0x20], r12")
        for a in (0x1608941, 0x1608b22, 0x1608d07):
            require_ins(a, "lea rcx, [rsp + 0x20]")
        require_ins(0x1608a11, "mov rcx, r14")
        for a, b in [(0x160894b, 0x1608d5d), (0x16088ae, 0x1608d02),
                     (0x1608d11, 0x1608d5d), (0x1608a25, 0x1608b22),
                     (0x1608b32, 0x1608d63), (0x1608d9d, 0x1608db2)]:
            require_ins(a, f"jmp {b:#x}")
        require_ins(0x1608a14, "call r15")
        require_ins(0x1608b2f, "call r15")
        check(rip(0x16089fd) == rip(0x1608d5d) == 0x64dfad0 and
              rel[0x64dfad0] == 0x167d950, "field helper")
        for a, dest in [(0x1608935, 0x1609930), (0x16089f6, 0x1607e10),
                        (0x1608a1e, 0x1607fc0), (0x16088a7, 0x1607fc0)]:
            check(rel[rip(a) + 24] == dest, "Debug slot")
        require_ins(0x1609933, "movzx eax, byte ptr [rax]")
        require_ins(0x1609936, "shl eax, 3")
        require_ins(0x1607e2e, "mov r8, qword ptr [rdi]")
        require_ins(0x1607fc5, "mov rax, qword ptr [rdi]")
        require_ins(0x1607fe3, "mov r8, qword ptr [rax]")
        check(rip(0x1607e36) == rip(0x1607feb) == 0x46ea12 and
              get(0x46ea12, 200) == b"".join(b"%02d" % i for i in range(100)), "digits")
        check(rel[rip(0x1607f1d)] == rel[rip(0x16080cd)] == 0x167e9d0, "pad")


    validate(read)
    for addr, replacement, label in [(0x46a87c, read(0x46a878, 4), "dispatch 4"),
                                     (0x16089c2, bytes.fromhex("4983c408"), "0x16089c2"),
                                     (0x46ea12, b"09", "digits")]:
        try:
            validate(lambda a, n: replacement + read(a, n)[len(replacement):]
                     if a == addr else read(a, n))
        except ValueError as e:
            check(str(e) == label, "wrong rejection")
            print(f"rejected {addr:x}={replacement.hex()} {label}")
        else:
            raise ValueError("accepted mutation")

    for start, end in [(0x16087b0, 0x16087c8), (0x1608873, 0x16088b3),
                       (0x1608902, 0x1608950), (0x16089bd, 0x1608a2a),
                       (0x1608b22, 0x1608b37), (0x1608d02, 0x1608d13),
                       (0x1608d5d, 0x1608d63), (0x1609930, 0x160995f)]:
        for i in code.values():
            if start <= i.address < end:
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

    names = [read(rel[rip(0x1609944) + i*8],
                  int.from_bytes(read(rip(0x1609939) + i*8, 8), "little")).decode()
             for i in range(12)]
    prefix = read(0x444d6e, read(0x444d6d, 1)[0]).decode()
    opening, comma, colon, closing = [read(rip(a), n).decode() for a, n in
                                     [(0x167d9b1, 3), (0x167d9aa, 2),
                                      (0x167d9e7, 2), (0x1608d91, 2)]]
    variants = {4: literal(0x1608911, 0x1608918), 9: literal(0x16089d2, 0x16089d9),
                14: literal(0x1608883, 0x160888a)}
    fields = {4: literal(0x160892e, 0x1608946), 9: literal(0x16089ef, 0x1608a09),
              14: literal(0x16088a0, 0x1608d0c)}
    found = literal(0x1608a17, 0x1608b27)
    print(variants, fields, found, names)


cases = []
for i in range(256):
    raw = bytes([4, i]) + b"\xff"*22
    expected = (prefix + variants[4] + opening + fields[4] + colon + names[i] + closing
                if i < len(names) else f"unsupported integer {i}")
    cases.append((raw, expected))
values = [0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, 2**32, 2**63, 2**64-1]
for required in values:
    for other in values:
        for tag in (9, 14):
            raw = bytes([tag]) + b"\xa5"*7 + struct.pack("<QQ", required, other)
            expected = prefix + variants[tag] + opening + fields[tag] + colon + str(required)
            if tag == 9:
                expected += comma + found + colon + str(other)
            cases.append((raw, expected + closing))

result = subprocess.check_output(["bash", HERE / "run-probe.sh"], cwd=ROOT, text=True,
                                 input="".join(raw.hex()+"\n" for raw, _ in cases)).splitlines()
check(len(result) == len(cases), "count")
for (raw, expected), actual in zip(cases, result):
    check(expected == actual, f"{raw.hex()} {expected!r} != {actual!r}")
for i in (0, 11, 12, -2, -1):
    print(cases[i][0].hex(), result[i])
print("PASS", len(cases), "Rust outcomes: 350 messages and 244 source rejections")
