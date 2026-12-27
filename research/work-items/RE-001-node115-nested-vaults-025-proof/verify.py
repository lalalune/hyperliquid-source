"""Offline RE-001 indexed creator binding, Linux x86-64 node #115."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import capstone as cs
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x2bdd3b0..0x2bddab2 instructions=363 jumps=43', 'call=0x2bdd6f3 target=0x24cd450 ring=+0xa18 skip=0x2bdd74d', '0x54a45a0..0x54a4ca2 instructions=363 jumps=43', 'call=0x54a48e3 target=0x57f8ff0 ring=+0x1588 skip=0x54a493d', '0x54a4cb0..0x54a53b2 instructions=363 jumps=43', 'call=0x54a4ff3 target=0x57f8ff0 ring=+0xa18 skip=0x54a504d', '0x24cd450..0x24cd62d instructions=137 jumps=17', '0x57f8ff0..0x57f91cd instructions=137 jumps=17', 'helpers equal after resolving five memcmp disp32 fields 0x64dfb50', '0x24cd450..0x24cd62d instructions=137 jumps=17', 'rejected +0x3a=0x13 0x39 expected mov edx, 0x14', '0x24cd450..0x24cd62d instructions=137 jumps=17', 'rejected +0x1ca=0xe6 0x1c8 expected add r14, rbp', 'child hits=1155 wrapped_pivot_hits=120 misses=1485 in_range_misses=1155']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MEMCMP = 0x64dfb50
CALLERS = [(0x2bdd3b0, 0x118831c, 0xa18, 0x24cd450),
           (0x54a45a0, 0x13537b8, 0x1588, 0x57f8ff0),
           (0x54a4cb0, 0x135380c, 0xa18, 0x57f8ff0)]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def extent(elf, start, fde, size):
    unwind = elf.get_section_by_name(".eh_frame")
    def read(va, n):
        offset = va - unwind["sh_addr"]
        require(0 <= offset <= unwind["sh_size"] - n, "unwind range")
        elf.stream.seek(unwind["sh_offset"] + offset)
        return elf.stream.read(n)

    length, back, rel, span = unpack_from("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    # zR and zPLR respectively, FDE encoding DW_EH_PE_pcrel | sdata4.
    expected = ("017a5200017810011b" if size == 477 else
                "017a504c5200017810079b11244b051b1b")
    require(read(cie + 4, 4 + len(expected)//2).hex() == "00000000" + expected, "CIE")
    require(length >= 12 and fde + 8 + rel == start and span == size, "FDE")
    text = elf.get_section_by_name(".text")
    offset = start - text["sh_addr"]
    require(0 <= offset <= text["sh_size"] - span, "text range")
    elf.stream.seek(text["sh_offset"] + offset)
    return elf.stream.read(span)


def decode(start, body):
    code = {i.address-start: i for i in decoder.disasm(body, start)}
    require(sum(i.size for i in code.values()) == len(body), "decode")
    edges = 0
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and
                    i.operands[0].imm - start in code, "branch boundary")
            edges += 1
    print(f"{start:#x}..{start+len(body):#x} instructions={len(code)} jumps={edges}")
    return code


def check(code, expected):
    for off, value in expected.items():
        i = code[off]
        require(i.mnemonic + " " + i.op_str == value, f"{off:#x} expected {value}")


def helper(start, body):
    code = decode(start, body)
    check(code, {
        0xb: "mov rax, qword ptr [rdi + 0x18]", 0x17: "mov r14, qword ptr [rdi]",
        0x1a: "mov rbp, qword ptr [rdi + 0x10]", 0x2a: "sub r14, rbp",
        0x30: "sub r12, r14", 0x33: f"jbe {start+0x8a:#x}",
        0x35: "mov rdi, qword ptr [rdi + 8]", 0x39: "mov edx, 0x14",
        0x55: "movzx eax, cl", 0x5a: f"je {start+0x1cb:#x}",
        0x65: f"jne {start+0x135:#x}", 0x90: "imul rcx, rbp, 0xd0",
        0xcc: "imul rdi, r13, 0xd0", 0xef: "cmovg r13, r12",
        0x118: "shr eax, 0x1f", 0x12b: "xor eax, eax",
        0x16c: "imul rdi, rbp, 0xd0", 0x18d: "cmovg rbp, rbx",
        0x1b8: "shr ecx, 0x1f", 0x1c5: "setne al",
        0x1c8: "add r14, rbp", 0x1cb: "mov rdx, r14",
    })
    calls = [off for off, i in code.items() if i.mnemonic == "call"]
    require(calls == [0x42, 0xe1, 0x10e, 0x17e, 0x1ac], "compare sites")
    normalized = bytearray(body)
    for off in calls:
        i = code[off]
        require(i.bytes[:2] == b"\xff\x15" and i.address+i.size+i.disp == MEMCMP,
                "memcmp target")
        normalized[off+2:off+6] = bytes(4)
    require([i.op_str for i in code.values() if i.mnemonic == "mov"
             and i.op_str.startswith("edx,")] == ["edx, 0x14"]*5, "key widths")
    return normalized


def caller(start, body, base, target):
    code = decode(start, body)
    check(code, {
        0x14: "mov qword ptr [rsp + 0x50], rdx",
        0x21b: "mov rcx, qword ptr [rsp + 0x50]",
        0x220: "mov eax, dword ptr [rcx + 0x10]",
        0x223: "mov dword ptr [rsp + 0x90], eax",
        0x22a: "movdqu xmm0, xmmword ptr [rcx]",
        0x22e: "movdqa xmmword ptr [rsp + 0x80], xmm0",
        0x237: f"mov r12, qword ptr [rbp + {base:#x}]",
        0x23e: "mov rax, r12", 0x241: "neg rax", 0x249: f"jno {start+0x334:#x}",
        0x334: f"lea rdi, [rbp + {base:#x}]", 0x33b: "lea rsi, [rsp + 0x80]",
        0x343: f"call {target:#x}", 0x348: "test al, 1", 0x34a: f"jne {start+0x39d:#x}",
        0x34c: f"cmp rdx, qword ptr [rbp + {base+24:#x}]",
        0x353: f"jae {start+0x39d:#x}", 0x355: f"add rdx, qword ptr [rbp + {base+16:#x}]",
        0x35e: "cmp rdx, r12", 0x361: "cmovae rax, r12", 0x365: "sub rdx, rax",
        0x368: f"mov rax, qword ptr [rbp + {base+8:#x}]",
        0x36f: "imul rcx, rdx, 0xd0", 0x37a: "add rbp, 0x18",
        0x37e: "cmp dword ptr [rbp], 2", 0x382: "mov eax, 0x81",
        0x387: "mov ecx, 0x18", 0x38c: "cmove ecx, eax", 0x38f: "mov word ptr [r14], cx",
    })
    print(f"call={start+0x343:#x} target={target:#x} ring=+{base:#x} skip={start+0x39d:#x}")


with open("artifacts/node/115/hl-node", "rb") as stream:
    require(sha256(stream.read()).hexdigest() == DIGEST, "digest")
    print("RE-001 #115", DIGEST)
    elf = ELFFile(stream)
    rel = elf.get_section_by_name(".rela.dyn")
    syms = elf.get_section(rel["sh_link"])
    require([(r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name)
             for r in rel.iter_relocations() if r["r_offset"] == MEMCMP] == [(6, "memcmp")],
            "memcmp GLOB_DAT")
    for start, fde, base, target in CALLERS:
        caller(start, extent(elf, start, fde, 1794), base, target)
    a = extent(elf, 0x24cd450, 0xd189b0, 477)
    b = extent(elf, 0x57f8ff0, 0xf974a4, 477)
    require(helper(0x24cd450, a) == helper(0x57f8ff0, b), "lookup mismatch")
    print("helpers equal after resolving five memcmp disp32 fields", hex(MEMCMP))
    for off, value, reason in [(0x3a, 19, "0x39 expected mov edx, 0x14"),
                               (0x1ca, 0xe6, "0x1c8 expected add r14, rbp")]:
        bad = bytearray(a)
        bad[off] = value
        try:
            helper(0x24cd450, bytes(bad))
        except ValueError as error:
            require(str(error) == reason, "unexpected rejection")
            print(f"rejected +{off:#x}={value:#x}", error)
        else:
            raise ValueError("accepted corruption")
