"""Compare symbolic expressions along the five normal broadcast setup paths."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import x86_115 as x

START = 0x57e7b00
LOOP = 0x13d
SCRATCH = {x.R12, x.R15}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def low(value, width):
    if isinstance(value, int):
        return value & x.MASK[width]
    if width == 8:
        return value
    if value[0] == "low" and value[1] <= width or value[0] == "flag":
        return value
    if width == 1 and value[0] == "replace":
        return value[2]
    return ("low", width, value)


def setup(code, decisions):
    # The first twenty bytes are the verified common prologue, including the
    # saves of R12 and R15. Use an abstract stack base after its adjustment.
    regs = [("reg", i) for i in range(16)]
    regs[x.RSP], regs[x.RDI], regs[x.RBX] = ("stack",), ("table",), ("frame",)
    regs[x.RSI] = ("frame",)
    stack, reads, guards, calls = {}, [], [], []
    flags = None

    def read(arg, width):
        if arg[0] == "i":
            return low(arg[1], width)
        if arg[0] == "r":
            return low(regs[arg[1]], width)
        need(arg[0] == "m" and arg[2] is None and not arg[5], "address mode")
        if arg[1] == x.RSP:
            return stack[arg[4], width]
        need(regs[arg[1]] == ("table",) and 0 <= arg[4] <= 40 and width == 8, "table load")
        reads.append(arg[4])
        return ("word", arg[4])

    def write(arg, width, value):
        if arg[0] == "r":
            reg = arg[1]
            need(reg != x.RSP and width in (8, 4, 1), "register write")
            if width == 1 and regs[reg] != 0:
                value = ("replace", regs[reg], low(value, 1))
            regs[reg] = value if width == 1 else low(value, width)
            return
        need(arg[0] == "m" and arg[1:3] == (x.RSP, None) and not arg[5], "stack store")
        off = arg[4]
        need(0 <= off <= 232 - width and width in (4, 8), "stack bounds")
        for n, count in stack:
            need((off, width) == (n, count) or off >= n+count or off+width <= n, "overlap")
        stack[off, width] = low(value, width)

    pc = 0x14
    while pc != LOOP:
        need(0x14 <= pc < 0x130, "prefix branch")
        row = x.decode(lambda va, n: code[va-START:va-START+n], START+pc)
        op, dst, src, size = row.op, row.a, row.b, row.width
        following = row.next - START
        if op == "mov":
            write(dst, size, read(src, size))
        elif op == "call":
            need(pc == 0x21 and row.target == 0x5c842e0 and regs[x.RDI] == 1, "clock")
            calls.append(pc)
            for r in x.VOLATILE:
                regs[r] = ("clobbered", r)
            regs[x.RAX], regs[x.RDX] = ("seconds",), ("nanos_register",)
            flags = None
        elif op == "lea":
            need(size == 8 and src[0] == "m" and src[1] is not None and src[2] is not None
                 and not src[5], "lea")
            write(dst, 8, ("lea", regs[src[1]], regs[src[2]], src[3], src[4]))
        elif op == "xor":
            need(dst == src and size == 4, "zero idiom")
            write(dst, size, 0)
            flags = ("zero",)
        elif op == "neg":
            flags = (op, size, read(dst, size))
            write(dst, size, flags)
        elif op in ("test", "cmp", "sub", "add"):
            flags = (op, size, read(dst, size), read(src, size))
            if op in ("sub", "add"):
                write(dst, size, flags)
        elif op in ("jcc", "cmov", "set"):
            need(flags is not None, "undefined flags")
            cond = ("flag", row.cc, flags)
            if op == "cmov":
                write(dst, size, ("if", cond, read(src, size), read(dst, size)))
            elif op == "set":
                need(size == 1, "set width")
                write(dst, size, cond)
            else:
                if len(guards) == len(decisions):
                    return None
                taken = decisions[len(guards)]
                guards.append((cond, taken))
                if taken:
                    following = row.target - START
        elif op == "jmp":
            following = row.target - START
        else:
            raise ValueError(f"unsupported setup instruction {op}")
        need(following > pc, "forward setup")
        pc = following
    need(calls == [0x21] and len(guards) == len(decisions), "setup shape")
    # The first loop instruction is a compare. Its flags replace any prior flags.
    return guards, reads, stack, {i: v for i, v in enumerate(regs) if i not in SCRATCH}


def suffix(code):
    # Follow normal edges until the two scratch registers have been overwritten.
    # Helper calls obey the x86-64 System V ABI. Neither register is an argument.
    todo = [(LOOP, frozenset(SCRATCH))]
    visited, kills = set(), set()
    while todo:
        pc, pending = todo.pop()
        if not pending or (pc, pending) in visited:
            continue
        visited.add((pc, pending))
        need(0x130 <= pc < len(code), "suffix branch")
        row = x.decode(lambda va, n: code[va-START:va-START+n], START+pc)
        if pc == LOOP:
            need(row.op == "cmp" and row.a == ("r", x.RSI) and row.b == ("i", 2), "loop guard")
        for arg in (row.b, row.a):
            if arg is None:
                continue
            if arg[0] == "m":
                need(not pending.intersection(arg[1:3]), "live address")
            elif arg[0] == "r" and arg[1] in pending:
                need(arg is row.a and row.op in ("mov", "movzx", "pop") and
                     (row.width >= 4 or row.op == "movzx"), "live register")
                kills.add((pc, arg[1]))
                pending = pending - {arg[1]}
        if row.op in ("ud2", "trap"):
            continue
        need(row.op not in ("jmpi", "ret"), "unexpected exit")
        if row.op in ("jmp", "jcc"):
            todo.append((row.target-START, pending))
        if row.op != "jmp":
            todo.append((row.next-START, pending))
    return sorted(kills)


def compare(left, right):
    need(len(left) == len(right) == 1050 and left[:20] == right[:20], "prologue")
    need(left[296:] == right[296:], "common suffix")
    kills = suffix(right)
    todo = [()]
    paths = []
    while todo:
        choices = todo.pop()
        need(len(choices) <= 3, "branch count")
        first, second = setup(left, choices), setup(right, choices)
        need(first == second, f"state differs on {choices}")
        if first is None:
            todo.extend((choices + (False,), choices + (True,)))
        else:
            paths.append("".join("1" if b else "0" for b in choices))
    need(sorted(paths) == ["00", "01", "100", "101", "11"], "setup paths")
    return sorted(paths), kills
