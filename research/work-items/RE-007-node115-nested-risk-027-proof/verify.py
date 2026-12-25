"""MIT. Static #115 fold -> pricing -> physical override -> impact threshold."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
root = packet.parents[2]
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE section VA, start, size. The CIE specifies pcrel/sdata4.
records = [
    (0x111a3e4, 0x24e5d00, 647),
    (0xec2560, 0x44d9060, 1188),
    (0xef9fa4, 0x47172c0, 371),
    (0xed66f8, 0x45927a0, 471),
    (0xe6e37c, 0x3ed2180, 244),
    (0xef3950, 0x46a6370, 1260),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(elf):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    eh = elf.get_section_by_name(".eh_frame")
    frame = eh.data()
    text = elf.get_section_by_name(".text")
    result = {}
    for addr, start, size in records:
        pos = addr - eh["sh_addr"]
        length, back, delta, span = struct.unpack_from("<IIiI", frame, pos)
        cie = pos + 4 - back
        require(frame[cie+8:cie+12] in (b"\x01zR\0", b"\x01zPL"), "CIE")
        require(frame[cie + (16 if frame[cie+10] == 82 else 24)] == 27, "encoding")
        require(12 <= length <= len(frame)-pos-4 and
                (addr+8+delta, span) == (start, size), "FDE")
        off = start - text["sh_addr"]
        require(0 <= off <= text["sh_size"]-size, "text range")
        elf.stream.seek(text["sh_offset"] + off)
        body = list(md.disasm(elf.stream.read(size), start))
        require(sum(i.size for i in body) == size, "decode")
        starts = {i.address for i in body}
        jumps = [i for i in body if i.group(cs.CS_GRP_JUMP)]
        for ins in jumps:
            require(ins.operands[0].type == cs.CS_OP_IMM and
                    ins.operands[0].imm in starts, hex(ins.address))
        print(f"FDE {start:#x}..{start+size:#x} instructions={len(body)} jumps={len(jumps)}")
        result.update({i.address: i for i in body})
    call = result[0x24e5e57]
    mem = call.operands[0].mem
    require(call.mnemonic == "call" and mem.base == cs.x86.X86_REG_RIP, "fold")
    slot = call.address + call.size + mem.disp
    reloc = elf.get_section_by_name(".rela.dyn").data()
    require([(info, value) for va, info, value in struct.iter_unpack("<QQq", reloc)
             if va == slot] == [(8, 0x44d9060)], "pricing relocation")
    print(f"fold {call.address:#x} -> RELATIVE {slot:#x} -> 0x44d9060")
    return result


def check(code, start, expected, log=True):
    for want in expected.split(";"):
        ins = code[start]
        actual = (ins.mnemonic + " " + ins.op_str).strip()
        require(actual == want, f"{start:#x} got {actual}, expected {want}")
        if log:
            print(hex(start), actual)
        start += ins.size


def binding(code):
    check(code, 0x24e5e44,
          "mov rsi, qword ptr [r15 + 0x10];"
          "mov r9, qword ptr [r15 + 0x20];"
          "lea rdi, [rsp + 0x10];"
          "mov rdx, rbx;"
          "mov rcx, r13")
    check(code, 0x44d906e, "mov rbp, rdx")
    check(code, 0x44d909e, "mov qword ptr [rsp + 0x20], rbp")
    check(code, 0x44d912e, "mov r15, qword ptr [rsi + 0x10];test r15, r15")
    check(code, 0x44d9145,
          "je 0x44d915b;"
          "cmp r15, 1;"
          "jne 0x44d915f;"
          "mov rax, qword ptr [rsi + 8];"
          "xor edx, edx;"
          "cmp rbp, qword ptr [rax + 8];"
          "je 0x44d91a4;"
          "jmp 0x44d91bc;"
          "xor edx, edx;"
          "jmp 0x44d91bc")
    check(code, 0x44d915f,
          "mov qword ptr [rsp + 8], r8;"
          "mov rdi, qword ptr [rsi + 0x38];"
          "mov r13, rsi;"
          "mov rsi, qword ptr [rsi + 0x40];"
          "mov rdx, rbp;"
          "call 0x47172c0;"
          "lea rdx, [rsp + 0x20];"
          "mov r12, r13;"
          "mov rdi, r13;"
          "mov rsi, rax;"
          "call 0x3ed2180;"
          "test al, 1;"
          "je 0x44d91b2")
    check(code, 0x4717336, "mov edx, 8;call 0x45927a0")
    check(code, 0x3ed2184,
          "mov rcx, rsi;"
          "mov r8, qword ptr [rdi + 8];"
          "mov rsi, qword ptr [rdi + 0x10];"
          "mov rax, rcx;"
          "shr rax, 0x39;"
          "mov r9, qword ptr [rdi + 0x20];"
          "mov rdi, qword ptr [rdi + 0x18]")
    check(code, 0x3ed219e,
          "movd xmm0, eax;"
          "punpcklbw xmm0, xmm0;"
          "pshuflw xmm0, xmm0, 0;"
          "pshufd xmm0, xmm0, 0x44")
    check(code, 0x3ed21b0,
          "mov r10, qword ptr [rdx];"
          "xor eax, eax;"
          "pcmpeqd xmm1, xmm1;"
          "xor r11d, r11d;"
          "and rcx, r9;"
          "movdqu xmm2, xmmword ptr [rdi + rcx];"
          "movdqa xmm3, xmm2;"
          "pcmpeqb xmm3, xmm0;"
          "pmovmskb ebx, xmm3;"
          "test bx, bx;"
          "je 0x3ed2210")
    check(code, 0x3ed21d5,
          "tzcnt edx, ebx;"
          "add rdx, rcx;"
          "jb 0x3ed2247;"
          "and rdx, r9;"
          "shl rdx, 3;"
          "mov r14, rdi;"
          "sub r14, rdx;"
          "mov rdx, qword ptr [r14 - 8];"
          "cmp rdx, rsi;"
          "jae 0x3ed2254")
    check(code, 0x3ed21f4, "lea ebp, [rbx - 1];and ebp, ebx")
    check(code, 0x3ed21f9,
          "lea r14, [rdx + rdx*2];"
          "mov ebx, ebp;"
          "cmp r10, qword ptr [r8 + r14*8 + 8];"
          "jne 0x3ed21d0;"
          "jmp 0x3ed2238")
    check(code, 0x3ed2210, "pcmpeqb xmm2, xmm1;pmovmskb edx, xmm2;test edx, edx;jne 0x3ed2242")
    check(code, 0x3ed2222, "add r11, 0x10;add rcx, r11;jae 0x3ed21bc")
    check(code, 0x3ed2238,
          "mov eax, 1;"
          "pop rbx;"
          "pop r14;"
          "pop rbp;"
          "ret;"
          "pop rbx;"
          "pop r14;"
          "pop rbp;"
          "ret")
    check(code, 0x44d918e,
          "cmp rdx, r15;"
          "mov r8, qword ptr [rsp + 8];"
          "jae 0x44d94ee;"
          "mov rsi, r12;"
          "mov rax, qword ptr [r12 + 8]")
    check(code, 0x44d91a4,
          "lea rcx, [rdx + rdx*2];"
          "lea rdx, [rax + rcx*8];"
          "add rdx, 0x10;"
          "jmp 0x44d91bc;"
          "xor edx, edx;"
          "mov r8, qword ptr [rsp + 8];"
          "mov rsi, r12")
    check(code, 0x44d91bc,
          "mov qword ptr [rsp + 8], rsi;"
          "lea rax, [rsi + 0x148];"
          "test rdx, rdx;"
          "cmovne rax, rdx;"
          "mov rax, qword ptr [rax];"
          "mov qword ptr [rsp + 0x10], rax")
    check(code, 0x44d91d7,
          "lea rdx, [r8 + 0xa8];"
          "lea r12, [rsp + 0x10];"
          "mov rdi, r8;"
          "mov rsi, r12;"
          "mov r13, r8;"
          "call 0x46a6370;"
          "mov r15, rax;"
          "lea rdx, [r13 + 0xc8];"
          "mov rdi, r13;"
          "mov rsi, r12;"
          "call 0x46a6370")
    check(code, 0x46a6381, "mov qword ptr [rsp + 0x10], rsi")
    check(code, 0x46a65eb,
          "add rbp, rcx;"
          "jb 0x46a6642;"
          "mov rax, qword ptr [rsp + 0x10];"
          "mov rbx, qword ptr [rax];"
          "cmp rbp, rbx;"
          "jae 0x46a670c")


def main():
    print("RE-007 #3916 nested-risk-027 python3", packet.relative_to(root) / "verify.py", flush=True)
    print("capstone", cs.__version__, "pyelftools", elftools.__version__)
    with (root / "artifacts/node/115/hl-node").open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "node")
        print("node115", digest)
        stream.seek(0)
        code = decode(ELFFile(stream))
    binding(code)
    site = 0x3ed21ff
    bad = bytearray(code[site].bytes)
    bad[-1] = 16
    code[site] = next(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(bytes(bad), site))
    try:
        check(code, site, "cmp r10, qword ptr [r8 + r14*8 + 8]", False)
    except ValueError as error:
        print("corrupt key displacement rejected:", error)
    else:
        raise ValueError("corruption escaped")
    for path in ("src/node115-risk-mark-collect/px/src/pricing.rs", "src/node115-u64-key-hash/lib.rs"):
        print(path, hashlib.sha256((root/path).read_bytes()).hexdigest())
    print("rustc +1.95.0 --edition=2021 --test binding.rs -o <temporary>/test", flush=True)
    with tempfile.TemporaryDirectory(dir=root/"work") as tmp:
        exe = Path(tmp)/"test"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test", packet/"binding.rs", "-o", exe], check=True)
        subprocess.run([exe, "--test-threads=1"], check=True)
    print("PASS physical override binding")


if __name__ == "__main__":
    main()
