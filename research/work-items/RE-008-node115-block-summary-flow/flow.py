"""Normal-path static def-use comparison specialized to the two summary CFGs."""
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

MASK = (1 << 64) - 1
# Input and result sizes for the four opaque, indirect-return operations.
ABI = {"digest": (16, 32), "keys": (72, 24), "rounds": (72, 24), "build": (24, 32)}


def plus(x, n):
    if isinstance(x, int):
        return (x + n) & MASK
    if not n:
        return x
    if x[0] in ("input", "stack", "out", "offset"):
        return (*x[:-1], x[-1] + n)
    return ("offset", x, n)


def paths(code, roles):
    # Four-byte cells retain unaligned vector transfers including the proposer.
    def walk(pc, regs, mem, flags, predicates, calls):
        def reg(op):
            name = ins.reg_name(op.reg)
            if name in ("sil", "dil", "cl", "dl"):
                return name
            if op.size == 4:
                return "r" + name[1:] if name.startswith("e") else name.removesuffix("d")
            return name

        def addr(op):
            m = op.mem
            assert not m.segment and m.base
            base = regs[ins.reg_name(m.base)]
            if m.index:
                assert not m.disp
                return ("lea", base, regs[ins.reg_name(m.index)], m.scale)
            return plus(base, m.disp)

        def cells(p, size):
            if p[0] in ("stack", "out"):
                return tuple(mem.get(plus(p, i), "inactive") for i in range(0, size, 4))
            return tuple(("load", plus(p, i)) for i in range(0, size, 4))

        def read(op):
            if op.type == X86_OP_IMM:
                return op.imm & MASK
            if op.type == X86_OP_REG:
                return regs[reg(op)]
            assert op.type == X86_OP_MEM
            data = cells(addr(op), op.size)
            return data if op.size == 16 else ("word", data)

        def write(op, value):
            if op.type == X86_OP_REG:
                r = reg(op)
                if op.size == 1 and ins.mnemonic == "mov":
                    # This pair lowers setne + zero extension through a cleared GPR.
                    full = {"dl": "rdx", "cl": "rcx"}[r]
                    assert regs[full] == 0
                    regs[full] = value
                else:
                    regs[r] = value
                return
            p = addr(op)
            assert p[0] in ("stack", "out")
            if op.size == 16:
                data = value
            elif isinstance(value, tuple) and value[0] == "word":
                data = value[1]
            else:
                data = tuple(("part", value, i) for i in range(0, op.size, 4))
            assert len(data)*4 == op.size
            for i, v in enumerate(data):
                mem[plus(p, i*4)] = v

        while True:
            ins = code[pc]
            pc += ins.size
            op, args = ins.mnemonic, ins.operands
            if op in ("push", "pop"):
                continue  # stack coordinates relative to the fixed local frame
            if op == "ret":
                assert regs["rax"] == ("out", 0)
                # None leaves the final 56 bytes of the option unspecified.
                used = [i for i in range(0, 248, 4) if len(calls) == 4 or not 104 <= i < 160]
                yield predicates, calls, {i: mem["out", i] for i in used}
                return
            a = args[0]
            if op == "call":
                role = roles[ins.address]
                n, m = ABI[role]
                dst, src = regs["rdi"], regs["rsi"]
                assert dst[0] == src[0] == "stack"
                calls += ((role, cells(src, n)),)
                for i in range(0, m, 4):
                    mem[plus(dst, i)] = ("result", role, i)
                regs = {k: v for k, v in regs.items()
                        if k in ("rsp", "rbx", "rbp", "r12", "r13", "r14", "r15")}
                regs["rax"] = dst
                flags = None
            elif op == "jmp":
                pc = a.imm
            elif op in ("je", "jne", "ja"):
                assert flags and a.imm > ins.address
                pred = (op, flags)
                yield from walk(a.imm, regs.copy(), mem.copy(), flags,
                                predicates + ((pred, True),), calls)
                predicates += ((pred, False),)
            elif op == "lea":
                write(a, addr(args[1]))
            elif op in ("mov", "movabs", "movaps", "movups"):
                write(a, read(args[1]))
            elif op == "xor":
                assert reg(a) == reg(args[1])
                write(a, 0)
                flags = None
            elif op in ("cmp", "test"):
                flags = (op, a.size, read(a), read(args[1]))
            elif op == "setne":
                assert flags
                write(a, ("ne", flags))
            elif op in ("cmove", "cmovne", "cmovae"):
                assert flags
                write(a, (op, flags, read(args[1]), read(a)))
            elif op in ("add", "sub", "inc", "imul", "shl"):
                if reg(a) == "rsp":
                    continue
                vals = args[1:] if len(args) == 3 else args
                flags = (op, a.size, *(read(v) for v in vals))
                write(a, flags)
            else:
                raise ValueError((hex(ins.address), op, ins.op_str))

    return list(walk(min(code), {"rdi": ("out", 0), "rsi": ("input", 0),
                                 "rsp": ("stack", 0)}, {}, None, (), ()))
