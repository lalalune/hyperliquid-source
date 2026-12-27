"""Static #115 wait-site binding and offline Rust differential check."""
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")

PACKET = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MASK = (1 << 64) - 1
ENTRY = 0x6367E60
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
FDE = [
    (0x102E898, ENTRY, 4063),
    (0x1037CF8, 0x63BFB60, 8),
    (0x1037D0C, 0x63BFB70, 18),
    (0x1037D34, 0x63BFBA0, 32),
    (0x1037D48, 0x63BFBC0, 45),
    (0x1037D5C, 0x63BFBF0, 11),
    (0x1037D98, 0x63BFC30, 8),
]
# Start, conditional jump, floor, conditional move, copy, remainder, wait, alternate wait.
SITES = [
    (0x636803B, 0x6368084, 0x636808A, 0x636809D, 0x63680EA, 0x6368113, 0x636812D, 0x6368264),
    (0x6368683, 0x63686CC, 0x63686D2, 0x63686E4, 0x636872C, 0x636874E, 0x6368769, 0x63689A6),
]


def read(elf, section, addr, size):
    sec = elf.get_section_by_name(section)
    offset = addr - sec["sh_addr"]
    assert 0 <= offset <= sec["sh_size"] - size
    elf.stream.seek(sec["sh_offset"] + offset)
    return elf.stream.read(size)


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def decode(elf):
    cie = read(elf, ".eh_frame", 0xCA6ED8, 24)
    assert cie.hex() == "1400000000000000017a5200017810011b0c070890010000"
    ins = {}
    for addr, start, size in FDE:
        raw = read(elf, ".eh_frame", addr, 16)
        length, back, delta, extent = struct.unpack("<IIiI", raw)
        assert length >= 12 and addr + 4 - back == 0xCA6ED8
        assert (addr + 8 + delta, extent) == (start, size)  # zR, pcrel sdata4
        body = read(elf, ".text", start, size)
        seq = list(MD.disasm(body, start))
        assert sum(i.size for i in seq) == size
        print(f"fde {addr:x} {raw.hex()} {start:x}+{size} insns={len(seq)}")
        ins.update((i.address, i) for i in seq)
        if start != ENTRY:
            assert seq[-1].mnemonic == "ret"
            assert not any(i.group(cs.CS_GRP_JUMP) or i.mnemonic in ("ret", "call")
                           for i in seq[:-1])
            for i in seq:
                show(i)
    return ins


def imported(elf, addr):
    jump = next(MD.disasm(read(elf, ".plt", addr, 6), addr))
    assert jump.mnemonic == "jmp" and jump.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = addr + jump.size + jump.disp
    rel = elf.get_section_by_name(".rela.plt")
    row, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    assert row["r_info_type"] == 7
    name = elf.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"]).name
    print(f"plt {addr:x} slot {slot:x} {name}")
    return name


def dest(i):
    assert i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


def reachable(ins, omit=None):
    todo, seen = [ENTRY], set()
    while todo:
        pc = todo.pop()
        if pc in seen or pc == omit or not ENTRY <= pc < ENTRY + 4063:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            todo.append(dest(i))
        if i.mnemonic not in ("jmp", "ret", "ud2"):
            todo.append(pc + i.size)
    return seen


def check_site(ins, site):
    start, branch, floor, move, copy, rem, wait, alt = site
    assert ins[branch].mnemonic == "je"
    assert ins[branch - 4].op_str in ("r15, -1", "rbx, -1")
    assert ins[move].mnemonic == ("cmovae" if move == 0x636809D else "cmovb")
    assert ins[floor].operands[1].imm == 100_000_000
    assert dest(ins[rem]) == 0x63BFBC0
    assert dest(ins[wait]) == 0x63F17F0 and dest(ins[alt]) == 0x63F17E0
    assert [dest(i) for a, i in ins.items() if copy <= a <= wait and i.mnemonic == "call"] == [
        0x63BFBF0, 0x63BFC30, 0x63BFBA0, 0x63BFBC0, 0x63F17F0]
    assert {wait, alt} <= reachable(ins)
    for gate in (branch, move, copy, rem):
        assert wait not in reachable(ins, gate)
    # Separate fallthrough from another gettimeofday conversion.
    assert alt in reachable(ins, branch)
    other = ins[dest(ins[branch]) - 5]
    assert other.mnemonic == "call" and dest(other) == 0x63BFB70
    show(other)
    for lo, hi in [(start, wait), (dest(ins[branch]), alt)]:
        for a, i in ins.items():
            if lo <= a <= hi:
                assert a == branch or not i.group(cs.CS_GRP_JUMP)
                show(i)


def differential(ins):
    def imm(a):
        return ins[a].operands[-1].imm

    # Lift the unsigned high multiply and shifts independently for each result.
    def quotient(x, load, pre, post):
        return (((x >> imm(pre)) * imm(load)) >> 64) >> imm(post)

    cases = {}
    for _, branch, floor, move, *_ in SITES:
        scale = branch - 0x14
        assert ins[scale].mnemonic == "imul"
        sentinel = imm(branch - 4) & MASK
        m = imm(floor)
        for sec, us, delay in itertools.product(
                [0, 7, 18_446_744_073, MASK], [0, 1, 899999, 900000, 999999, MASK],
                [0, m-1, m, m+1, 10**9, 1 << 63, MASK-1000, MASK-999, MASK-1, MASK]):
            expect = "none"
            if delay != sentinel:
                if ins[move].mnemonic == "cmovae":
                    interval = delay if delay >= m else m
                else:
                    interval = m if delay < m else delay
                x = (sec * imm(0x63BFB74) + us * imm(scale) + interval) & MASK
                q = quotient(x, 0x63BFBA4, 0x63BFBB1, 0x63BFBBB)
                r = x - quotient(x, 0x63BFBC4, 0x63BFBD4, 0x63BFBDE) * imm(0x63BFBE2)
                expect = f"{q} {r}"
            key = f"{sec} {us} {delay}"
            assert cases.setdefault(key, expect) == expect

    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libremainder.rlib"
        exe = Path(tmp) / "probe"
        rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=remainder",
                               "src/node115-billion-remainder/lib.rs", "-o", lib], check=True)
        subprocess.run(rust + ["--extern", f"remainder={lib}", PACKET / "probe.rs",
                               "-o", exe], check=True)
        out = subprocess.check_output([exe], text=True, input="\n".join(cases)).splitlines()
        for key, actual in zip(cases, out, strict=True):
            assert cases[key] == actual, (key, cases[key], actual)
    print(f"Rust matched {len(cases)} distinct inputs against both site projections")


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 pyelftools 0.32', 'fde 102e898 2c000000c4793800c0953305df0f0000 6367e60+4063 insns=843', 'fde 1037cf8 10000000240e3900607e380508000000 63bfb60+8 insns=3', '63bfb60 f30f1efa endbr64', '63bfb64 488937 mov qword ptr [rdi], rsi', '63bfb67 c3 ret', 'fde 1037d0c 10000000380e39005c7e380512000000 63bfb70+18 insns=5', '63bfb70 f30f1efa endbr64', '63bfb74 4869f600ca9a3b imul rsi, rsi, 0x3b9aca00', '63bfb7b 4801d6 add rsi, rdx', '63bfb7e 488937 mov qword ptr [rdi], rsi', '63bfb81 c3 ret', 'fde 1037d34 10000000600e3900647e380520000000 63bfba0+32 insns=8', '63bfba0 f30f1efa endbr64', '63bfba4 48b8535a9ba02fb84400 movabs rax, 0x44b82fa09b5a53', '63bfbae 488b17 mov rdx, qword ptr [rdi]', '63bfbb1 48c1ea09 shr rdx, 9', '63bfbb5 48f7e2 mul rdx', '63bfbb8 4889d0 mov rax, rdx', '63bfbbb 48c1e80b shr rax, 0xb', '63bfbbf c3 ret', 'fde 1037d48 10000000740e3900707e38052d000000 63bfbc0+45 insns=11', '63bfbc0 f30f1efa endbr64', '63bfbc4 48b8535a9ba02fb84400 movabs rax, 0x44b82fa09b5a53', '63bfbce 488b0f mov rcx, qword ptr [rdi]', '63bfbd1 4889ca mov rdx, rcx', '63bfbd4 48c1ea09 shr rdx, 9', '63bfbd8 48f7e2 mul rdx', '63bfbdb 4889c8 mov rax, rcx', '63bfbde 48c1ea0b shr rdx, 0xb', '63bfbe2 4869f200ca9a3b imul rsi, rdx, 0x3b9aca00', '63bfbe9 4829f0 sub rax, rsi', '63bfbec c3 ret', 'fde 1037d5c 10000000880e39008c7e38050b000000 63bfbf0+11 insns=4', '63bfbf0 f30f1efa endbr64', '63bfbf4 488b06 mov rax, qword ptr [rsi]', '63bfbf7 488907 mov qword ptr [rdi], rax', '63bfbfa c3 ret', 'fde 1037d98 10000000c40e3900907e380508000000 63bfc30+8 insns=3', '63bfc30 f30f1efa endbr64', '63bfc34 480137 add qword ptr [rdi], rsi', '63bfc37 c3 ret', 'plt 63f1440 slot 64ee670 gettimeofday', 'plt 63f17e0 slot 64ee840 pthread_cond_wait', 'plt 63f17f0 slot 64ee848 pthread_cond_timedwait', '63685a7 488d9db0feffff lea rbx, [rbp - 0x150]', '63685bf 48899d48feffff mov qword ptr [rbp - 0x1b8], rbx', '6368230 e83b790500 call 0x63bfb70', '636803b 4c8db5a0feffff lea r14, [rbp - 0x160]', '6368042 488383c000000001 add qword ptr [rbx + 0xc0], 1', '636804a 31f6 xor esi, esi', '636804c 48c783b800000000000000 mov qword ptr [rbx + 0xb8], 0', '6368057 4c89f7 mov rdi, r14', '636805a 4c8dad88feffff lea r13, [rbp - 0x178]', '6368061 e8da930800 call 0x63f1440', '6368066 488bb5a0feffff mov rsi, qword ptr [rbp - 0x160]', '636806d 4c89ef mov rdi, r13', '6368070 486995a8feffffe8030000 imul rdx, qword ptr [rbp - 0x158], 0x3e8', '636807b e8f07a0500 call 0x63bfb70', '6368080 4983ffff cmp r15, -1', '6368084 0f84ab010000 je 0x6368235', '636808a 41b900e1f505 mov r9d, 0x5f5e100', '6368090 4c8da590feffff lea r12, [rbp - 0x170]', '6368097 4d39cf cmp r15, r9', '636809a 4c89e7 mov rdi, r12', '636809d 4d0f43cf cmovae r9, r15', '63680a1 4d89cf mov r15, r9', '63680a4 e8477c0500 call 0x63bfcf0', '63680a9 4c89fe mov rsi, r15', '63680ac 4c89e7 mov rdi, r12', '63680af e87c7b0500 call 0x63bfc30', '63680b4 4c89e7 mov rdi, r12', '63680b7 4c8da598feffff lea r12, [rbp - 0x168]', '63680be e8cd7a0500 call 0x63bfb90', '63680c3 4883f8ff cmp rax, -1', '63680c7 4889c6 mov rsi, rax', '63680ca 410f94c2 sete r10b', '63680ce 4c8b9d68feffff mov r11, qword ptr [rbp - 0x198]', '63680d5 458813 mov byte ptr [r11], r10b', '63680d8 488bbd58feffff mov rdi, qword ptr [rbp - 0x1a8]', '63680df e87c7a0500 call 0x63bfb60', '63680e4 4c89ee mov rsi, r13', '63680e7 4c89e7 mov rdi, r12', '63680ea e8017b0500 call 0x63bfbf0', '63680ef 4c89fe mov rsi, r15', '63680f2 4c89e7 mov rdi, r12', '63680f5 4c8dbdb0feffff lea r15, [rbp - 0x150]', '63680fc e82f7b0500 call 0x63bfc30', '6368101 4c89e7 mov rdi, r12', '6368104 e8977a0500 call 0x63bfba0', '6368109 4c89e7 mov rdi, r12', '636810c 488985b0feffff mov qword ptr [rbp - 0x150], rax', '6368113 e8a87a0500 call 0x63bfbc0', '6368118 488bb560feffff mov rsi, qword ptr [rbp - 0x1a0]', '636811f 488d7b08 lea rdi, [rbx + 8]', '6368123 4c89fa mov rdx, r15', '6368126 488985b8feffff mov qword ptr [rbp - 0x148], rax', '636812d e8be960800 call 0x63f17f0', '6368235 48c7c6ffffffff mov rsi, 0xffffffffffffffff', '636823c 4c8dbdb0feffff lea r15, [rbp - 0x150]', '6368243 488bbd68feffff mov rdi, qword ptr [rbp - 0x198]', '636824a c60701 mov byte ptr [rdi], 1', '636824d 488bbd58feffff mov rdi, qword ptr [rbp - 0x1a8]', '6368254 e807790500 call 0x63bfb60', '6368259 488bb560feffff mov rsi, qword ptr [rbp - 0x1a0]', '6368260 488d7b08 lea rdi, [rbx + 8]', '6368264 e877950800 call 0x63f17e0', '636897c e8ef710500 call 0x63bfb70', '6368683 4c8dada0feffff lea r13, [rbp - 0x160]', '636868a 498387c000000001 add qword ptr [r15 + 0xc0], 1', '6368692 31f6 xor esi, esi', '6368694 49c787b800000000000000 mov qword ptr [r15 + 0xb8], 0', '636869f 4c89ef mov rdi, r13', '63686a2 4c8da588feffff lea r12, [rbp - 0x178]', '63686a9 e8928d0800 call 0x63f1440', '63686ae 488bb5a0feffff mov rsi, qword ptr [rbp - 0x160]', '63686b5 4c89e7 mov rdi, r12', '63686b8 486995a8feffffe8030000 imul rdx, qword ptr [rbp - 0x158], 0x3e8', '63686c3 e8a8740500 call 0x63bfb70', '63686c8 4883fbff cmp rbx, -1', '63686cc 0f84af020000 je 0x6368981', '63686d2 b900e1f505 mov ecx, 0x5f5e100', '63686d7 4c8db590feffff lea r14, [rbp - 0x170]', '63686de 4839cb cmp rbx, rcx', '63686e1 4c89f7 mov rdi, r14', '63686e4 480f42d9 cmovb rbx, rcx', '63686e8 e803760500 call 0x63bfcf0', '63686ed 4c89f7 mov rdi, r14', '63686f0 4889de mov rsi, rbx', '63686f3 e838750500 call 0x63bfc30', '63686f8 4c89f7 mov rdi, r14', '63686fb 4c8db598feffff lea r14, [rbp - 0x168]', '6368702 e889740500 call 0x63bfb90', '6368707 498dbfb0000000 lea rdi, [r15 + 0xb0]', '636870e 4883f8ff cmp rax, -1', '6368712 4889c6 mov rsi, rax', '6368715 0f94c0 sete al', '6368718 488b9550feffff mov rdx, qword ptr [rbp - 0x1b0]', '636871f 8802 mov byte ptr [rdx], al', '6368721 e83a740500 call 0x63bfb60', '6368726 4c89e6 mov rsi, r12', '6368729 4c89f7 mov rdi, r14', '636872c e8bf740500 call 0x63bfbf0', '6368731 4889de mov rsi, rbx', '6368734 4c89f7 mov rdi, r14', '6368737 e8f4740500 call 0x63bfc30', '636873c 4c89f7 mov rdi, r14', '636873f e85c740500 call 0x63bfba0', '6368744 4c89f7 mov rdi, r14', '6368747 488985b0feffff mov qword ptr [rbp - 0x150], rax', '636874e e86d740500 call 0x63bfbc0', '6368753 488b9548feffff mov rdx, qword ptr [rbp - 0x1b8]', '636875a 498d7778 lea rsi, [r15 + 0x78]', '636875e 498d7f08 lea rdi, [r15 + 8]', '6368762 488985b8feffff mov qword ptr [rbp - 0x148], rax', '6368769 e882900800 call 0x63f17f0', '6368981 498dbfb0000000 lea rdi, [r15 + 0xb0]', '6368988 488bb550feffff mov rsi, qword ptr [rbp - 0x1b0]', '636898f c60601 mov byte ptr [rsi], 1', '6368992 48c7c6ffffffff mov rsi, 0xffffffffffffffff', '6368999 e8c2710500 call 0x63bfb60', '636899e 498d7778 lea rsi, [r15 + 0x78]', '63689a2 498d7f08 lea rdi, [r15 + 8]', '63689a6 e8358e0800 call 0x63f17e0', 'rejected 636809d 4d0f42cf cmovb r9, r15', 'rejected 636874e e86c740500 call 0x63bfbbf', 'Rust matched 240 distinct inputs against both site projections']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    with TARGET.open("rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == SHA
        print("RE-001 #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
        f.seek(0)
        elf = ELFFile(f)
        ins = decode(elf)
        for a, name in [(0x63F1440, "gettimeofday"), (0x63F17E0, "pthread_cond_wait"),
                        (0x63F17F0, "pthread_cond_timedwait")]:
            assert imported(elf, a) == name
    assert [a for a, i in ins.items() if i.mnemonic == "call" and
            i.operands[0].type == cs.CS_OP_IMM and dest(i) == 0x63BFBC0] == [s[5] for s in SITES]
    for a in (0x63685A7, 0x63685BF):
        assert 0x6368769 not in reachable(ins, a)
        show(ins[a])
    for site in SITES:
        check_site(ins, site)
    for a, byte in [(0x636809D, 2), (0x636874E, 1)]:
        raw = ins[a].bytes.copy()
        raw[byte] ^= 1
        bad, = MD.disasm(bytes(raw), a)
        try:
            check_site({**ins, a: bad}, SITES[int(a == 0x636874E)])
        except AssertionError:
            print(f"rejected {a:x} {raw.hex()} {bad.mnemonic} {bad.op_str}")
        else:
            raise AssertionError("corrupt instruction accepted")
    differential(ins)


if __name__ == "__main__":
    main()
