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
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip(), flush=True)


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
        print(f"fde {addr:x} {raw.hex()} {start:x}+{size} insns={len(seq)}", flush=True)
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
    print(f"plt {addr:x} slot {slot:x} {name}", flush=True)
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
    print(f"Rust matched {len(cases)} distinct inputs against both site projections", flush=True)


def main():
    with TARGET.open("rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == SHA
        print("RE-001 #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__, flush=True)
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
            print(f"rejected {a:x} {raw.hex()} {bad.mnemonic} {bad.op_str}", flush=True)
        else:
            raise AssertionError("corrupt instruction accepted")
    differential(ins)


if __name__ == "__main__":
    main()
