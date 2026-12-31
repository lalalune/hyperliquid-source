"""Bind the two PLT calls, CPU store and spin decision to node 115."""
import hashlib
import itertools
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
arena = runpy.run_path(str(HERE.parent / "deferred-visit/replay.py"))
pair = arena["pair"]
from verify import TARGET, SHA, MD, ELFFile, show, dest, imported, cs, elftools


def load():
    assert hashlib.sha256(TARGET.read_bytes()).hexdigest() == SHA
    print("RE-001 #3906 #115", SHA, cs.__version__, elftools.__version__, flush=True)
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        code = pair.body(elf, 0x3865ec, 0x634f0b0, 0x825)
        code.update(pair.body(elf, 0x390c8c, 0x63bf680, 366))
        for pc, i in code.items():
            if 0x634f2c4 <= pc < 0x634f30c or 0x63bf6a5 <= pc <= 0x63bf6af:
                show(i)
        for pc, symbol in [(0x634f2dd, "sched_getaffinity"), (0x634f2ea, "__sched_cpucount")]:
            addr = dest(code[pc])
            assert imported(elf, addr) == symbol
            print(hex(addr), symbol, flush=True)
        for pc in [0x634f306, 0x63bf6a5]:
            i = code[pc]
            assert i.reg_name(i.operands[int(pc == 0x63bf6a5)].mem.base) == "rip"
            assert pc + i.size + i.disp == 0x6511730
        assert code[0x634f306].op_str.endswith(", eax")
        assert code[0x63bf6a5].op_str.startswith("rax, ")
        assert dest(code[0x63bf6af]) == 0x63bf720
    return code


def trace(c, status, result):
    regs = {"rsp": 0, "edi": 123}
    for i in c.values():
        if not 0x634f2c4 <= i.address < 0x634f306:
            continue
        op, args = i.mnemonic, i.op_str
        if op == "lea" and args.startswith("r12, [rsp"):
            regs["r12"] = i.disp
        elif op == "xor" and args == "edi, edi":
            regs["edi"] = 0
        elif op == "mov" and "[rip" not in args:
            reg, src = args.split(", ")
            rhs = i.operands[1]
            regs[reg] = rhs.imm if rhs.type == cs.CS_OP_IMM else regs[src]
        elif op == "call":
            if dest(i) == 0x63f0bd0:
                scratch = regs["rdx"]
                assert (regs["edi"], regs["esi"], scratch) == (0, 128, 16)
                regs["eax"] = status
            else:
                assert (dest(i), regs["edi"], regs["rsi"]) == (0x63f1ac0, 128, scratch)
                regs["eax"] = result
        elif op == "cmp" and args.startswith("eax,"):
            eq = regs["eax"] & 0xffffffff == i.operands[1].imm & 0xffffffff
        elif op in ("cmove", "cmovne") and args == "eax, edx":
            if eq == (op == "cmove"):
                regs["eax"] = regs["edx"]
        else:
            assert i.address in (0x634f2d0, 0x634f2ef, 0x634f301)
    word = regs["eax"] & 0xffffffff
    timed = (word == c[0x63bf6ac].operands[1].imm) == (c[0x63bf6af].mnemonic == "je")
    return f"{word} {int(not timed)}"


if __name__ == "__main__":
    rows = list(itertools.product([-1, 0, 22], [-2**31, -2, -1, 0, 1, 2, 31, 32, 63, 64, 127, 128, 255, 256, 511, 512, 1023, 1024, 2**31-1]))
    code = load()
    pair.probe(HERE/"probe.rs", {f"{s} {r}": trace(code, s, r) for s, r in
        itertools.product([-1, 0, 22], [-2**31, -2, -1, *range(1025), 2**31-1])})
    arena["compare"](code, rows, trace, [(0x634f2f6, "ba02000000"),
        (0x634f2fb, "83f8fe"), (0x634f2fe, "0f45"), (0x63bf6af, "75")], HERE/"probe.rs")
