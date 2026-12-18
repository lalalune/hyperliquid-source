"""Static definitions for the pair, suffix and normal cleanup in two #115 callers."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, CS_OP_IMM, CS_OP_REG

COPY = 0x64df508
FREE = 0x64df4a0


def check(ok, message):
    if not ok:
        raise ValueError(message)


def decode(blob, base):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    code = list(decoder.disasm(blob, base))
    check(sum(i.size for i in code) == len(blob), "instruction extent")
    return code


def compiled(body, ops, n):
    # Check the entire compiler sequence before deriving the permutation.
    # RDI is the destination, RSI the pair, RDX the suffix. RBX preserves
    # the suffix across memcpy, R14 the destination.
    check(ops == [(50, 9, -4, "memcpy")], "update relocation")
    code = decode(body, 0)
    check(code[14].address == 48 and code[14].size == 6, "copy operand")
    order = code[16].operands[-1].imm
    expected = [
        "push rbp", "push r15", "push r14", "push rbx", "push rax",
        "mov rbx, rdx", "mov r14, rdi",
        "movups xmm0, xmmword ptr [rdx + 0x10]", "movups xmm1, xmmword ptr [rdx + 0x20]",
        f"movups xmmword ptr [rdi + {n+32:#x}], xmm1", f"movups xmmword ptr [rdi + {n+16:#x}], xmm0",
        "mov ebp, dword ptr [rdx + 0x30]", "movzx r15d, byte ptr [rdx + 0x34]",
        f"mov edx, {n:#x}", "call qword ptr [rip]",
        "movdqu xmm0, xmmword ptr [rbx]", f"pshufd xmm0, xmm0, {order:#x}",
        f"movdqu xmmword ptr [r14 + {n:#x}], xmm0", f"mov dword ptr [r14 + {n+48:#x}], ebp",
        f"mov byte ptr [r14 + {n+52:#x}], r15b", "mov rax, r14", "add rsp, 8",
        "pop rbx", "pop r14", "pop r15", "pop rbp", "ret",
    ]
    check([f"{i.mnemonic} {i.op_str}".strip() for i in code] == expected, "update sequence")
    shuffled = [4*((order >> (2*i)) & 3)+j for i in range(4) for j in range(4)]
    return list(range(n)) + [n+i for i in shuffled] + list(range(n+16, n+53))


# Caller slice starts with the load of the price and ends after the update.
# The address in R13 (spot) is set on loop entry and the back edge. RBX
# (perp) was set by the initial whole-record copy.
def transfer(blob, begin, stride, clone, skip, canonical):
    spot = stride == 296
    src, dest, cursor = (0xb78, 0x260, 0xd0) if spot else (0x918, 0xf0, 0xb0)
    n = stride*2
    regs = {"rsp": 0, "r13": 0x7f0, "r15": "side"} if spot else {
        "rsp": 0, "rbx": src, "r13": "context", "r14": ("side",), "r12": ("saved",)*8}
    # Nonnegative integers in memory are byte origins. A stack address
    # held as data is a tuple of eight labelled pointer bytes.
    stack = dict(enumerate(range(n+53), src))
    stack.update((src+i, ("uncloned", i)) for i in range(n))
    copies, clones, guards = [], [], []
    last_test = None
    end = begin + len(blob)
    update = 0x64e5b60 if spot else 0x64e5b40

    def ptr(offset):
        return tuple(("stack", offset, i) for i in range(8))

    def load(offset, count):
        return tuple(stack.get(i, ("other", i)) for i in range(offset, offset+count))

    for ins in decode(blob, begin):
        m, args = ins.mnemonic, ins.operands

        def reg(a):
            return canonical(ins.reg_name(a.reg))

        def address(a):
            check(a.type == CS_OP_MEM and not a.mem.index, "simple memory")
            base = canonical(ins.reg_name(a.mem.base))
            return (ins.address+ins.size if base == "rip" else regs[base])+a.mem.disp

        def read(a):
            if a.type == CS_OP_IMM:
                return a.imm
            if a.type == CS_OP_REG:
                val = regs.get(reg(a))
                return val[:a.size] if isinstance(val, tuple) else val
            off = address(a)
            if ins.reg_name(a.mem.base) == "rip":
                check(off in (COPY, update), "call slot")
                return off
            return load(off, a.size)

        if m in ("mov", "movzx", "movaps", "movups", "lea"):
            val = address(args[1]) if m == "lea" else read(args[1])
            if m == "movzx":
                val += ("zero",)*(args[0].size-len(val))
            if args[0].type == CS_OP_REG:
                regs[reg(args[0])] = val
            else:
                width = args[0].size
                if isinstance(val, int):
                    check(width == 8, "pointer store")
                    val = ptr(val)
                if val == "side":
                    val = ("side",)*width
                check(isinstance(val, tuple) and len(val) == width, "store width")
                stack.update(enumerate(val, address(args[0])))
        elif m == "xor":
            check(ins.op_str == "r14d, r14d", "initial count")
            regs["r14"] = 0
        elif m in ("test", "cmp"):
            last_test = (m, read(args[0]), read(args[1]))
        elif m == "je":
            check(args[0].imm == skip and last_test is not None, "skip target")
            guards.append(last_test)
            last_test = None
        elif m == "call":
            callee = read(args[0])
            dst, source, length = [regs.get(k) for k in ("rdi", "rsi", "rdx")]
            if callee == clone:
                i = len(clones)
                check(i < 2 and source == cursor and regs["r14"] == i and
                      load(cursor, 16) == ptr(src+i*stride)+ptr(src+n), "clone cursor")
                check(dst+stride <= src or src+n+53 <= dst, "clone alias")
                stack.update(enumerate(ptr(src+(i+1)*stride), cursor))
                # Label each clone's output separately from the input record.
                stack.update(enumerate(range(i*stride, (i+1)*stride), dst))
                clones.append((ins.address, src+i*stride, dst))
            elif callee == COPY:
                check(abs(dst-source) >= length, "overlapping memcpy")
                stack.update(enumerate(load(source, length), dst))
                copies.append((ins.address, source, dst, length))
            else:
                check(callee == update and ins.address+ins.size == end and source == dest, "update binding")
                price = tuple(range(n+8, n+16))
                check(guards == [("test", price, price), ("cmp", tuple(range(8)), 2)], "price and prefix")
                check(len(clones) == 2 and [x[-1] for x in copies] == [stride]*8+[n-8]*2, "pair chain")
                check(load(cursor, 16) == ptr(src+n)*2, "cursor end")
                return list(load(dest, n+53)), dict(clones=clones, copies=copies, update=ins.address,
                                                     slot=callee, buffer=dest, skip=skip)
            regs = {r: v for r, v in regs.items() if r in ("rsp", "rbp", "rbx", "r12", "r13", "r14", "r15")}
            last_test = None
        else:
            raise ValueError("unexpected transfer instruction "+m)
    raise ValueError("missing update")


def cleanup(blob, base, origin, stride, standalone=False):
    """Check both the inlined fall-through and the separately placed pair drop."""
    code = decode(blob, base)
    pos, edges, releases = 0, [], []

    def take(m, operands=None):
        nonlocal pos
        i = code[pos]
        check(i.mnemonic == m and (operands is None or i.op_str == operands), "cleanup "+m)
        pos += 1
        return i

    def guard(m):
        edges.append(take(m).operands[0].imm)

    def field(off, width="qword"):
        reg = "rbx" if standalone else "rsp"
        return f"{width} ptr [{reg} + {origin+off:#x}]"

    def restore():
        take("add", "rsp, 8")
        take("pop", "rbx")
        take("pop", "r14")

    sentinel = "r14" if standalone else "rax"

    def constant():
        i = take("movabs")
        check(i.reg_name(i.operands[0].reg) == sentinel and
              i.operands[1].imm % (1 << 64) == 1 << 63, "capacity sentinel")

    if standalone:
        take("push", "r14")
        take("push", "rbx")
        take("push", "rax")
        take("mov", "rbx, rdi")
    for k, off in enumerate((stride-104, stride-200, 2*stride-104, 2*stride-200)):
        if k % 2:
            if standalone and k == 1:
                constant()
            take("cmp", field(off-40, "dword")+", 2")
            guard("je")
        mem = field(off)
        if k == 0 and standalone:
            mem = mem.replace("rbx", "rdi")
        take("mov", "rsi, "+mem)
        if not k:
            take("mov", "rax, rsi")
            take("neg", "rax")
            guard("jo")
            guard("jae")
        else:
            if not standalone:
                constant()
            take("cmp", "rsi, "+sentinel)
            guard("je")
            take("test", "rsi, rsi")
            guard("je")
        take("mov", "rdi, "+field(off+8))
        take("shl", "rsi, 5")
        take("xor", "edx, edx")
        tail = standalone and k == 3
        if tail:
            restore()
        i = take("jmp" if tail else "call")
        arg, = i.operands
        check(arg.type == CS_OP_MEM and i.reg_name(arg.mem.base) == "rip" and
              not arg.mem.index and i.address+i.size+arg.mem.disp == FREE, "free slot")
        check(all(x == i.address+i.size for x in edges), "free bypass")
        edges.clear()
        releases.append((off, i.address))
    if standalone:
        restore()
        take("ret")
    check(pos == len(code), "cleanup end")
    return releases
