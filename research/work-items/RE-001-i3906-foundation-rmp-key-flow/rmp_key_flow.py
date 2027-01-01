"""Track byte origins on the two successful row-insertion paths, without executing either ELF."""
import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_OP_REG


def check(ok, message):
    if not ok:
        raise ValueError(message)


def decode(body):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    result = {i.address: i for i in md.disasm(body, 0)}
    check(sum(i.size for i in result.values()) == len(body), "incomplete instructions")
    return result


def register(ins, op):
    name = ins.reg_name(op.reg)
    for stem in ("a", "b", "c", "d"):
        if name in (stem + "l", "e" + stem + "x", stem + "x"):
            return "r" + stem + "x"
    if name in ("ebp", "bpl", "bp"):
        return "rbp"
    if name in ("esp", "spl", "sp"):
        return "rsp"
    if name in ("esi", "sil", "si"):
        return "rsi"
    if name in ("edi", "dil", "di"):
        return "rdi"
    if name[:1] == "r" and name[1:].rstrip("bdw").isdigit():
        return "r" + name[1:].rstrip("bdw")
    return name


def trace(code, key_end, grow):
    # Byte i of the decoded key at rsp+0x39+i starts with origin i.
    # Unknown/non-key bytes are None. Only model the path up to the length increment.
    stack = {0x39 + i: i for i in range(20)}
    row, regs, pointers = {}, {}, {"rsp": 0}
    branch = iter((("jne", False), ("je", False), ("jne", True),
                   ("je", False), ("jne", not grow)))
    pc = key_end
    calls = []
    for _ in range(180):
        ins = code[pc]
        pc += ins.size
        m = ins.mnemonic
        if m in ("cmp", "test"):
            continue
        if m in ("je", "jne", "jmp"):
            if m != "jmp":
                expected, take = next(branch)
                check(m == expected, "unexpected branch")
                if not take:
                    continue
            pc = ins.operands[0].imm
            continue
        if m == "call":
            calls.append(ins.address)
            # SysV callee-saved registers. The value decoder writes a new
            # result over the key. The grow helper can update the vector.
            base = 0x38 if len(calls) == 1 else 0x80
            check(pointers["rdi"] == base, "unexpected call argument")
            for at in range(base, 0x80 if base == 0x38 else 0x98):
                stack.pop(at, None)
            regs = {k: v for k, v in regs.items() if k in ("rbx", "rbp", "r12", "r13", "r14", "r15")}
            pointers = {"rsp": 0}
            continue
        if m == "inc":
            break
        dest, source = ins.operands[:2]
        if m == "lea":
            base = ins.reg_name(source.mem.base)
            check(not source.mem.index and base in pointers, "unexpected address")
            name = register(ins, dest)
            pointers[name] = pointers[base] + source.mem.disp
            regs.pop(name, None)
            continue
        if m in ("xor", "imul"):
            name = register(ins, dest)
            regs.pop(name, None)
            pointers.pop(name, None)
            if m == "imul":
                check(ins.op_str.endswith(", 0x38"), "row stride")
            continue
        check(m in ("mov", "movzx", "movups", "movaps", "movss", "movsd"), m)
        if source.type == X86_OP_MEM:
            base = ins.reg_name(source.mem.base)
            check(base in pointers and not source.mem.index, "unknown load")
            at = pointers[base] + source.mem.disp
            data = [stack.get(at + i) for i in range(source.size)]
        else:
            check(source.type == X86_OP_REG, "unexpected source")
            data = regs.get(register(ins, source), [])[:source.size]
        data += [None] * (dest.size - len(data))
        if dest.type == X86_OP_REG:
            name = register(ins, dest)
            regs[name] = data
            pointers.pop(name, None)
        else:
            check(dest.type == X86_OP_MEM, "unexpected destination")
            mem = dest.mem
            base = ins.reg_name(mem.base)
            if mem.index:
                check((base, ins.reg_name(mem.index), mem.scale) == ("rax", "rcx", 1), "row address")
                out, at = row, mem.disp
            else:
                out, at = stack, pointers[base] + mem.disp
            out.update(enumerate(data, at))
    else:
        raise ValueError("no row increment")
    check(next(branch, None) is None and len(calls) == 1 + grow, "path incomplete")
    check(set(row) == set(range(56)), "row coverage")
    check([row[i] for i in range(56)] == list(range(20)) + [None] * 36, "key byte origins")
    return calls
