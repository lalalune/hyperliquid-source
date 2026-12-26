"""Offline RE-001 #3906. Run from the repository root."""
import hashlib
import platform
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-u128-binary64")
MASK = (1 << 64) - 1
BASE = 0x5c44b40
LEAF = 0x63f00d0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def function(image, fde, expected_start, expected_end):
    # Both records use the zR CIE with pcrel sdata4 encoding.
    length, back, delta, size = struct.unpack_from("<IIiI", image, fde)
    cie = fde + 4 - back
    require(cie == 0xca6ed8 and image[cie+8:cie+17] == b"\x01zR\0\x01\x78\x10\x01\x1b", "CIE")
    start = fde + 8 + delta
    require(length >= 13 and (start, start+size) == (expected_start, expected_end), "FDE")
    code = image[start-0x1000:start-0x1000+size]
    ins = {i.address: i for i in md.disasm(code, start)}
    require(sum(i.size for i in ins.values()) == size, "decode")
    pending, seen = [start], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, "indirect jump")
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret") and pc+i.size != start+size:
            pending.append(pc+i.size)
    require(seen == ins.keys(), "unreachable instructions")
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) {size} bytes CFG {len(seen)} instructions",
          hashlib.sha256(code).hexdigest())
    return ins, code


def rip(i):
    require(i.operands[-1].mem.base == cs.x86.X86_REG_RIP, "RIP operand")
    return i.address + i.size + i.disp


def classify(ins, s):
    # Static case split at the early exits and the three edges to 0x5c44dd0.
    def imm(pc):
        return ins[pc].operands[-1].imm & MASK

    flags = s << 16
    scale = (flags >> imm(0x5c44b58)) & imm(0x5c44b5b)
    if not scale:
        return "direct", "-"
    n = imm(0x5c44ba2) if flags & imm(0x5c44b67) else imm(0x5c44b70)
    if scale == imm(0x5c44baa):
        return "scaled", n
    for test, factor, mask, cmp_pc in [
        (0x5c44bb3, 0x5c44bbc, 0x5c44bca, 0x5c44bd0),
        (0x5c44bdc, 0x5c44be5, 0x5c44bf3, 0x5c44bf9),
        (0x5c44c05, 0x5c44c0e, 0x5c44c1c, 0x5c44c22),
        (0x5c44c2e, 0x5c44c37, 0x5c44c4a, 0x5c44c50),
    ]:
        if flags & imm(test):
            n = (n & MASK) * imm(factor)
            if flags & imm(mask) == imm(cmp_pc):
                return "scaled", n
    if not flags & imm(0x5c44c58):
        return "c5f", "-"
    lo, hi = n & MASK, n >> 64
    a, b = imm(0x5c44c65), imm(0x5c44c88)
    cross = (hi*a + lo*b) & MASK
    upper = (lo*a >> 64) + cross
    if hi*a > MASK or hi or lo*b > MASK or upper > MASK:
        return "cb4", "-"
    if flags & imm(0x5c44cbd) != imm(0x5c44cc3):
        return "cc9", "-"
    return "scaled", (upper << 64) | (lo*a & MASK)


def oracle(ins):
    rows, counts = [], Counter()
    for s in range(256):
        edge, n = classify(ins, s)
        counts[edge] += 1
        if edge == "scaled":
            bits = struct.unpack("<Q", struct.pack("<d", float(n)))[0]
            rows.append(f"{s} {n:032x} {bits:016x}")
        else:
            rows.append(f"{s} " + ("direct" if edge == "direct" else "overflow"))
    return rows, counts


DRIVER = """
mod decimal_divisor;
use decimal_divisor::{decimal_divisor_path, DivisorPath::*};
fn main() {
    for s in 0..=255u32 {
        match decimal_divisor_path(s << 16) {
            Unscaled => println!("{s} direct"),
            Scaled { denominator, bits } => println!("{s} {denominator:032x} {bits:016x}"),
            Overflow => println!("{s} overflow"),
        }
    }
}
"""


def compare(expected):
    with tempfile.TemporaryDirectory(dir="work") as out:
        lib = Path(out) / "libnode115_u128_binary64.rlib"
        exe = Path(out) / "probe"
        for opt in ("0", "3"):
            rust = ["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level="+opt]
            subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_u128_binary64",
                                   SRC/"lib.rs", "-o", lib], check=True)
            (Path(out)/"probe.rs").write_text(DRIVER)
            (Path(out)/"decimal_divisor.rs").write_bytes((SRC/"decimal_divisor.rs").read_bytes())
            subprocess.run(rust + [Path(out)/"probe.rs", "--extern", f"node115_u128_binary64={lib}", "-o", exe],
                           check=True)
            got = subprocess.check_output([exe], text=True).splitlines()
            require(len(got) == 256, "row count")
            errors = [(x, y) for x, y in zip(expected, got) if x != y]
            print("Rust opt", opt, "rows", len(got), "mismatches", len(errors), errors[:1])
            require(not errors, "Rust mismatch")


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'python3 -B research/work-items/RE-001-node115-part-foundation-04-proof/verify.py', '3.12.3 x86_64 capstone 5.0.7 pyelftools 0.32 rustc 1.95.0 (59807616e 2026-04-14)', 'lib.rs sha256 2eaa10515e687a60761912c910abcb8aafd148e23d0c22ce9148b5d290e649c8', 'decimal_divisor.rs sha256 fe55ae74a4883a8bba11f60d5adb9dddd728afe5305b1cce01cb368ad0b1ad2f', 'FDE 0xfde194 [0x5c44b40,0x5c44ddd) 669 bytes CFG 166 instructions 77d250b978dba5e9a6b4b00533c652138383a878d13037766d8008f769e2d6c0', 'FDE 0x103d4c8 [0x63f00d0,0x63f0154) 132 bytes CFG 36 instructions bb4270c19daff730aafd37709cf9fa332cf7a809197157277af90ed0a7d88cdd', 'FDE 0xcc32b0 [0x1681dc0,0x1681dd9) 25 bytes CFG 6 instructions 488afecb60b49b1c2deb8ae50f0b3b7aa71773ba4cdf26c6d9a5ab92f97e89a1', '0x46eaf9 attempt to multiply with overflow', '0x5c44cea -> 0x64dfaf8 RELATIVE 0x63efec0', '0x5c44d31 -> 0x64e61e8 RELATIVE 0x63f00d0', '0x5c44dd7 -> 0x64df870 RELATIVE 0x1681dc0', '5c44b40 55 push rbp', '5c44b41 4157 push r15', '5c44b43 4156 push r14', '5c44b45 4155 push r13', '5c44b47 4154 push r12', '5c44b49 53 push rbx', '5c44b4a 4883ec28 sub rsp, 0x28', '5c44b4e 448b1f mov r11d, dword ptr [rdi]', '5c44b51 448b4704 mov r8d, dword ptr [rdi + 4]', '5c44b55 4489dd mov ebp, r11d', '5c44b58 c1ed10 shr ebp, 0x10', '5c44b5b 81e5ff000000 and ebp, 0xff', '5c44b61 7417 je 0x5c44b7a', '5c44b63 488b7f08 mov rdi, qword ptr [rdi + 8]', '5c44b67 41f7c300000100 test r11d, 0x10000', '5c44b6e 7532 jne 0x5c44ba2', '5c44b70 b801000000 mov eax, 1', '5c44b75 4531ff xor r15d, r15d', '5c44b78 eb39 jmp 0x5c44bb3', '5c44b7a 488b4708 mov rax, qword ptr [rdi + 8]', '5c44b7e 4489c1 mov ecx, r8d', '5c44b81 31f6 xor esi, esi', '5c44b83 4889c7 mov rdi, rax', '5c44b86 48f7df neg rdi', '5c44b89 4819ce sbb rsi, rcx', '5c44b8c 4585db test r11d, r11d', '5c44b8f 480f49f8 cmovns rdi, rax', '5c44b93 480f49f1 cmovns rsi, rcx', '5c44b97 ff15ebcc8900 call qword ptr [rip + 0x89cceb]', '5c44b9d e9c9010000 jmp 0x5c44d6b', '5c44ba2 b80a000000 mov eax, 0xa', '5c44ba7 4531ff xor r15d, r15d', '5c44baa 83fd01 cmp ebp, 1', '5c44bad 0f841c010000 je 0x5c44ccf', '5c44bb3 41f7c300000200 test r11d, 0x20000', '5c44bba 7420 je 0x5c44bdc', '5c44bbc b964000000 mov ecx, 0x64', '5c44bc1 48f7e1 mul rcx', '5c44bc4 4989d7 mov r15, rdx', '5c44bc7 4489d9 mov ecx, r11d', '5c44bca 81e10000fe00 and ecx, 0xfe0000', '5c44bd0 81f900000200 cmp ecx, 0x20000', '5c44bd6 0f84f3000000 je 0x5c44ccf', '5c44bdc 41f7c300000400 test r11d, 0x40000', '5c44be3 7420 je 0x5c44c05', '5c44be5 b910270000 mov ecx, 0x2710', '5c44bea 48f7e1 mul rcx', '5c44bed 4989d7 mov r15, rdx', '5c44bf0 4489d9 mov ecx, r11d', '5c44bf3 81e10000fc00 and ecx, 0xfc0000', '5c44bf9 81f900000400 cmp ecx, 0x40000', '5c44bff 0f84ca000000 je 0x5c44ccf', '5c44c05 41f7c300000800 test r11d, 0x80000', '5c44c0c 7420 je 0x5c44c2e', '5c44c0e b900e1f505 mov ecx, 0x5f5e100', '5c44c13 48f7e1 mul rcx', '5c44c16 4989d7 mov r15, rdx', '5c44c19 4489d9 mov ecx, r11d', '5c44c1c 81e10000f800 and ecx, 0xf80000', '5c44c22 81f900000800 cmp ecx, 0x80000', '5c44c28 0f84a1000000 je 0x5c44ccf', '5c44c2e 41f7c300001000 test r11d, 0x100000', '5c44c35 7421 je 0x5c44c58', '5c44c37 48b90000c16ff2862300 movabs rcx, 0x2386f26fc10000', '5c44c41 48f7e1 mul rcx', '5c44c44 4989d7 mov r15, rdx', '5c44c47 4489d9 mov ecx, r11d', '5c44c4a 81e10000f000 and ecx, 0xf00000', '5c44c50 81f900001000 cmp ecx, 0x100000', '5c44c56 7477 je 0x5c44ccf', '5c44c58 41f7c300002000 test r11d, 0x200000', '5c44c5f 0f846b010000 je 0x5c44dd0', '5c44c65 48bb0000000081efac85 movabs rbx, 0x85acef8100000000', '5c44c6f 4889c1 mov rcx, rax', '5c44c72 4c89f8 mov rax, r15', '5c44c75 48f7e3 mul rbx', '5c44c78 4889c6 mov rsi, rax', '5c44c7b 0f90c0 seto al', '5c44c7e 4d85ff test r15, r15', '5c44c81 410f95c1 setne r9b', '5c44c85 4108c1 or r9b, al', '5c44c88 48ba5b416d2dee040000 movabs rdx, 0x4ee2d6d415b', '5c44c92 4889c8 mov rax, rcx', '5c44c95 48f7e2 mul rdx', '5c44c98 410f90c2 seto r10b', '5c44c9c 4508ca or r10b, r9b', '5c44c9f 4801c6 add rsi, rax', '5c44ca2 4889c8 mov rax, rcx', '5c44ca5 48f7e3 mul rbx', '5c44ca8 4989d7 mov r15, rdx', '5c44cab 4901f7 add r15, rsi', '5c44cae 0f92c1 setb cl', '5c44cb1 4408d1 or cl, r10b', '5c44cb4 0f8516010000 jne 0x5c44dd0', '5c44cba 4489d9 mov ecx, r11d', '5c44cbd 81e10000e000 and ecx, 0xe00000', '5c44cc3 81f900002000 cmp ecx, 0x200000', '5c44cc9 0f8501010000 jne 0x5c44dd0', '5c44ccf 896c2424 mov dword ptr [rsp + 0x24], ebp', '5c44cd3 44895c2414 mov dword ptr [rsp + 0x14], r11d', '5c44cd8 4489c5 mov ebp, r8d', '5c44cdb 4889ee mov rsi, rbp', '5c44cde 4889c2 mov rdx, rax', '5c44ce1 4c89f9 mov rcx, r15', '5c44ce4 4889fb mov rbx, rdi', '5c44ce7 4989c6 mov r14, rax', '5c44cea ff1508ae8900 call qword ptr [rip + 0x89ae08]', '5c44cf0 4989c4 mov r12, rax', '5c44cf3 4889d6 mov rsi, rdx', '5c44cf6 4889542418 mov qword ptr [rsp + 0x18], rdx', '5c44cfb 4889c1 mov rcx, rax', '5c44cfe 490fafcf imul rcx, r15', '5c44d02 49f7e6 mul r14', '5c44d05 4801ca add rdx, rcx', '5c44d08 490faff6 imul rsi, r14', '5c44d0c 4801d6 add rsi, rdx', '5c44d0f 4829c3 sub rbx, rax', '5c44d12 4819f5 sbb rbp, rsi', '5c44d15 4c8b2d6ccb8900 mov r13, qword ptr [rip + 0x89cb6c]', '5c44d1c 4889df mov rdi, rbx', '5c44d1f 4889ee mov rsi, rbp', '5c44d22 41ffd5 call r13', '5c44d25 f20f11442408 movsd qword ptr [rsp + 8], xmm0', '5c44d2b 4c89f7 mov rdi, r14', '5c44d2e 4c89fe mov rsi, r15', '5c44d31 ff15b1148a00 call qword ptr [rip + 0x8a14b1]', '5c44d37 f20f104c2408 movsd xmm1, qword ptr [rsp + 8]', '5c44d3d f20f5ec8 divsd xmm1, xmm0', '5c44d41 f20f114c2408 movsd qword ptr [rsp + 8], xmm1', '5c44dd0 488d3d99c28700 lea rdi, [rip + 0x87c299]', '5c44dd7 ff1593aa8900 call qword ptr [rip + 0x89aa93]', '63f00d0 480fbdc6 bsr rax, rsi', '63f00d4 4883f03f xor rax, 0x3f', '63f00d8 b97f000000 mov ecx, 0x7f', '63f00dd 480fbdcf bsr rcx, rdi', '63f00e1 4883f13f xor rcx, 0x3f', '63f00e5 4883c140 add rcx, 0x40', '63f00e9 4885f6 test rsi, rsi', '63f00ec 480f45c8 cmovne rcx, rax', '63f00f0 4889f2 mov rdx, rsi', '63f00f3 480fa5fa shld rdx, rdi, cl', '63f00f7 4989f9 mov r9, rdi', '63f00fa 49d3e1 shl r9, cl', '63f00fd 31c0 xor eax, eax', '63f00ff f6c140 test cl, 0x40', '63f0102 490f45d1 cmovne rdx, r9', '63f0106 4c0f45c8 cmovne r9, rax', '63f010a 4989d0 mov r8, rdx', '63f010d 49c1e80b shr r8, 0xb', '63f0111 4c0fa4ca35 shld rdx, r9, 0x35', '63f0116 4589c9 mov r9d, r9d', '63f0119 4909d1 or r9, rdx', '63f011c 48c1ea3f shr rdx, 0x3f', '63f0120 4589c2 mov r10d, r8d', '63f0123 41f7d2 not r10d', '63f0126 4421d2 and edx, r10d', '63f0129 4929d1 sub r9, rdx', '63f012c 49c1e93f shr r9, 0x3f', '63f0130 48c1e134 shl rcx, 0x34', '63f0134 48ba000000000000d047 movabs rdx, 0x47d0000000000000', '63f013e 4829ca sub rdx, rcx', '63f0141 4809f7 or rdi, rsi', '63f0144 480f44d0 cmove rdx, rax', '63f0148 4c01c2 add rdx, r8', '63f014b 4c01ca add rdx, r9', '63f014e 66480f6ec2 movq xmm0, rdx', '63f0153 c3 ret', '1681dc0 55 push rbp', '1681dc1 4889e5 mov rbp, rsp', '1681dc4 4889fa mov rdx, rdi', '1681dc7 488d3d2bcddefe lea rdi, [rip - 0x12132d5]', '1681dce be43000000 mov esi, 0x43', '1681dd3 ff15dfd8e504 call qword ptr [rip + 0x4e5d8df]', "edge counts {'direct': 1, 'scaled': 38, 'cb4': 100, 'c5f': 96, 'cc9': 21}", '0 direct direct', '1 0000000000000000000000000000000a 4024000000000000 scaled', '19 00000000000000008ac7230489e80000 43e158e460913d00 scaled', '20 00000000000000056bc75e2d63100000 4415af1d78b58c40 scaled', '23 000000000000152d02c7e14af6800000 44b52d02c7e14af6 scaled', '28 00000000204fce5e3e25026110000000 45c027e72f1f1281 scaled', '29 00000001431e0fae6d7217caa0000000 45f431e0fae6d721 scaled', '31 0000007e37be2022c0914b2680000000 465f8def8808b024 scaled', '32 000004ee2d6d415b85acef8100000000 4693b8b5b5056e17 scaled', '38 4b3b4ca85a86c47a098a224000000000 47d2ced32a16a1b1 scaled', '39 overflow cb4', '64 overflow c5f', '96 overflow cc9', '255 overflow cb4', 'Rust opt 0 rows 256 mismatches 0 []', 'Rust opt 3 rows 256 mismatches 0 []', 'corrupt factor at 0x5c44c8a rejected for scales [32, 33, 34, 35, 36, 37, 38] sample 32 000004ee2d6d415a85acef8100000000 4693b8b5b5056a17']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    path = Path("artifacts/node/115/hl-node")
    image = path.read_bytes()
    require(hashlib.sha256(image).hexdigest() == SHA, "digest")
    print("RE-001 #3906 node #115", SHA)
    print("python3 -B", Path(__file__).relative_to(Path.cwd()))
    print(platform.python_version(), platform.machine(), "capstone", cs.__version__,
          "pyelftools", elftools.__version__, subprocess.check_output(
              ["rustc", "+1.95.0", "-V"], text=True).strip())
    print("lib.rs sha256", hashlib.sha256((SRC/"lib.rs").read_bytes()).hexdigest())
    print("decimal_divisor.rs sha256", hashlib.sha256((SRC/"decimal_divisor.rs").read_bytes()).hexdigest())
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        for section, bias in [(".text", 4096), (".eh_frame", 0)]:
            h = elf.get_section_by_name(section)
            require(h["sh_addr"] - h["sh_offset"] == bias, section)
        rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
    ins, code = function(image, 0xfde194, BASE, 0x5c44ddd)
    leaf, body = function(image, 0x103d4c8, LEAF, 0x63f0154)
    require(body == Path("research/work-items/RE-004-node115-u128-binary64/official-body.bin").read_bytes(),
            "qualified conversion body")
    panic, _ = function(image, 0xcc32b0, 0x1681dc0, 0x1681dd9)
    msg = rip(panic[0x1681dc7])
    require(image[msg:msg+33] == b"attempt to multiply with overflow", "overflow literal")
    print(hex(msg), image[msg:msg+33].decode())
    for pc, dst in [(0x5c44cea, 0x63efec0), (0x5c44d31, LEAF), (0x5c44dd7, 0x1681dc0)]:
        slot = rip(ins[pc])
        require(ins[pc].mnemonic == "call" and rel[slot] == dst, "call relocation")
        print(f"{pc:#x} -> {slot:#x} RELATIVE {dst:#x}")
    for pc in [0x5c44c5f, 0x5c44cb4, 0x5c44cc9]:
        require(ins[pc].operands[0].imm == 0x5c44dd0, "overflow edge")
    for i in [*ins.values(), *leaf.values(), *panic.values()]:
        if i.address <= 0x5c44d41 or i.address >= 0x5c44dd0:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    expected, counts = oracle(ins)
    print("edge counts", dict(counts))
    for s in [0, 1, 19, 20, 23, 28, 29, 31, 32, 38, 39, 64, 96, 255]:
        print(expected[s], classify(ins, s)[0])
    compare(expected)
    # Change only the high limb immediate after authentication and repeat analysis.
    corrupt = bytearray(code)
    corrupt[0x5c44c8a-BASE] ^= 1
    mutant = {i.address: i for i in md.disasm(bytes(corrupt), BASE)}
    altered, _ = oracle(mutant)
    mismatch = [s for s in range(256) if altered[s] != expected[s]]
    print("corrupt factor at 0x5c44c8a rejected for scales", mismatch, "sample", altered[32])
    require(mismatch == list(range(32, 39)), "factor mutation escaped")


if __name__ == "__main__":
    main()
