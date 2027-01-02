"""Project the spin prefix to the timed entry or common return epilogue."""
import itertools
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
timed = runpy.run_path(str(HERE.parent / "timed-lock/replay.py"))
from verify import MASK, ELFFile, TARGET, read, dest


def load():
    code = timed["load"]()
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        for pc, addr in [(0x63bf6a5, 0x6511730), (0x63bf6c0, 0x64ffc98)]:
            i = code[pc]
            if not (i.reg_name(i.operands[1].mem.base) == "rip"):
                raise AssertionError()
            if not (pc + i.size + i.disp == addr):
                raise AssertionError()
        raw = read(elf, ".data", 0x64ffc98, 8)
        if not (int.from_bytes(raw, "little", signed=True) == 600):
            raise AssertionError()
        print("initial spin limit 64ffc98", raw.hex())
        if not (code[0x63bf68a].op_str == "r12, rdi"):
            raise AssertionError()
        if not (code[0x63bf68e].op_str == "rbp, [rdi + 0x40]"):
            raise AssertionError()
        if not (code[0x63bf6ac].op_str == "dword ptr [rax], 1"):
            raise AssertionError()
    return code


def trace(code, cpu, limit, later, busy, win, count):
    pc = 0x63bf6af
    z = cpu == code[0x63bf6ac].operands[1].imm
    events = []
    n = 0
    count &= MASK
    for _ in range(15000):
        if pc in (0x63bf720, 0x63bf6fd):
            return f"{int(pc == 0x63bf6fd)} {count} events={''.join(events)}"
        i = code[pc]
        pc += i.size
        op, a = i.mnemonic, i.op_str
        if op in ("je", "jne", "jmp"):
            if op == "jmp" or z == (op == "je"):
                pc = dest(i)
        elif op == "xor" and a == "ebx, ebx":
            index = 0
        elif op == "lea" and a == "rbp, [rdi + 0x40]":
            mutex = i.disp
        elif op == "pause":
            events.append("P")
            n += 1
        elif op == "movzx" and a == "edx, byte ptr [r12 + 0x68]":
            dl = 255 if n <= busy else 0
        elif op == "test":
            if not (a in ("dl, dl", "eax, eax")):
                raise AssertionError()
            z = (dl if a == "dl, dl" else eax) == 0
        elif op == "mov" and a == "rdi, rbp":
            arg = mutex
        elif op == "call":
            if not (dest(i) == 0x63f17b0 and arg == 64):
                raise AssertionError()
            events.append("T")
            eax = 0 if n >= win else 16
        elif op == "mov" and a.startswith("rcx, qword ptr [rip"):
            events.append("L")
            rcx = limit if n == 1 else later
        elif op == "cmp" and a.startswith("rcx, "):
            rhs = index if a == "rcx, rbx" else i.operands[1].imm
            z, gt = rcx == rhs, rcx > rhs
        elif op in ("sete", "setne") and a == "sil":
            sil = z == (op == "sete")
        elif op in ("setg", "setge") and a == "dil":
            dil = gt or (op == "setge" and z)
        elif op == "add" and a.startswith("rbx, "):
            index += i.operands[1].imm
        elif op == "or" and a == "sil, dil":
            z = not (sil or dil)
        elif op == "add" and a.startswith("qword ptr [r12 + 0x18],"):
            count = (count+i.operands[1].imm) & MASK
        else:
            raise ValueError(i.address, op, a)
    raise AssertionError("cycle")


if __name__ == "__main__":
    inputs = [(cpu, a, b, busy, win, count) for cpu, (a, b), busy, win, count in
              itertools.product([0, 1, 2], [(-2, -2), (-1, -1), (0, 0), (1, 1),
                  (2, 2), (-1, 0), (1, 3), (2**63-1, -2**63)], [0, 1, 3], [1, 2, 4], [0, -1])]
    inputs.extend((2, 600, 600, busy, win, 0) for busy, win in [(0, 601), (0, 602), (601, 602)])
    timed["arena"]["compare"](load(), inputs, trace, [(0x63bf6af, "75"), (0x63bf6e9, "74"),
        (0x63bf6cb, "400f95"), (0x63bf6d2, "400f9d"), (0x63bf6f7, "498344241802")],
        HERE/"probe.rs")
