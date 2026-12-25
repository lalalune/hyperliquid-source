"""Static comparison of the two exchange cursor clones. Adapted from the MIT
RE-010-i3919-exchange-side-clone path checker for checked allocation sizes.
Definitions at tests and calls are labels. Neither code image is executed.
"""
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_MEM, CS_OP_IMM
import struct

HANDLE = (9, "raw_vec", 0x64df498)
ALLOCATE = (9, "_rjem_malloc", 0x64df480)
COPY = (9, "memcpy", 0x64df508)
RESUME = (4, "_Unwind_Resume", 0x63f0a50)
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
CALLS = (HANDLE, ALLOCATE, COPY, HANDLE, ALLOCATE, COPY, HANDLE, RESUME, FREE, RESUME)


def require(value, name):
    if not value:
        raise ValueError(name)


def canonical(name):
    for group in ("rax eax ax al", "rbx ebx bx bl", "rcx ecx cx cl", "rdx edx dx dl",
                  "rsi esi si sil", "rdi edi di dil", "rbp ebp bp bpl"):
        if name in group.split():
            return group[:3]
    return name.rstrip("bdw") if name.startswith("r") else name


def lit(n, size=8):
    return tuple((n >> (8*i)) & 255 for i in range(size))


def tags(x, size=8):
    return tuple((x, i) for i in range(size))


def live(out, stride):
    """Ignore only padding and inactive option payloads. Three layer states."""
    offsets = set()
    shift = stride-296

    def use(off, size):
        offsets.update(range(off+shift, off+shift+size))

    if stride == 296:
        require(out[:8] in (lit(0), lit(1)), "spot prefix")
        use(0, 24 if out[0] else 8)
    else:
        use(8, 16)
    use(24, 40)
    kind = out[56+shift]
    require(kind in (0, 1, 2) and out[56+shift:64+shift] == lit(kind), "layer")
    if kind != 2:
        use(152, 40)
        if kind == 1:
            use(64, 28)
    for i, base in enumerate((192, 96)):
        if i and kind == 2:
            continue
        use(base, 8)
        at = base+shift
        if out[at:at+8] == lit(1 << 63):
            continue
        use(base+8, 44)
        length = tags("input", stride)[at+16:at+24]
        require(out[at:at+8] in (length, lit(0)) and out[at+16:at+24] == length, "vector lengths")
        require(out[at+8:at+16] in (lit(8), tags(("allocation", i))), "fresh owner")
    use(248, 29)
    require(out[276+shift] in (0, 1), "suffix")
    if out[276+shift]:
        use(277, 16)
    require(all(out[i] is not None for i in offsets), "active output definition")
    return tuple((i, out[i]) for i in sorted(offsets))


def decode(code, stride, origin, relas):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(code, 0)}
    require(sum(i.size for i in ins.values()) == len(code), "complete disassembly")
    sites = [i.address for i in ins.values() if i.mnemonic == "call"]
    require(len(sites) == len(CALLS) and (relas is None or len(relas) == len(sites)), "call count")
    for j, (pc, (kind, symbol, dest)) in enumerate(zip(sites, CALLS)):
        inst = ins[pc]
        at = pc + inst.size - 4
        require(inst.bytes[:-4] == (b"\xe8" if kind == 4 else b"\xff\x15"), "call form")
        disp, = struct.unpack_from("<i", code, at)
        if relas is None:
            require(origin + at + 4 + disp == dest, "callee")
        else:
            r = relas[j]
            require((r["offset"], r["kind"], r["addend"], disp) == (at, kind, -4, 0) and
                    symbol in r["symbol"], "compiler call binding")
    base = ins[0x14].op_str.split(",")[0]
    require(base in ("rbp", "r14") and ins[0x11].op_str == "rbx, rdi" and
            ins[0x14].op_str == base+", qword ptr [rsi]" and
            ins[0x17].op_str == f"rax, [{base} + {stride:#x}]" and
            ins[0x1e].op_str == "qword ptr [rsi], rax" and
            [ins[k].mnemonic for k in (0x11, 0x14, 0x17, 0x1e)] == ["mov", "mov", "lea", "mov"], "cursor")
    return ins, sites, base


def paths(ins, sites, base, stride, slot):
    """Collect branch, result and call provenance on every acyclic path."""
    data = tags("input", stride)
    normal, failed = [], []
    init = {base: tags("source"), "rbx": tags("result")}
    todo = [(0x21, init, {}, {}, (), (), None, frozenset())]
    while todo:
        pc, regs, stack, out, guards, effects, flags, seen = todo.pop()
        while True:
            require(pc in ins and pc not in seen, "acyclic")
            seen = seen | {pc}
            inst = ins[pc]
            op, args = inst.mnemonic, inst.operands
            pc += inst.size

            def reg(index):
                return canonical(inst.reg_name(index))

            def memory(arg):
                key = reg(arg.mem.base)
                require(not arg.mem.index, "base plus offset")
                off = arg.mem.disp
                if key == "rsp":
                    return "stack", off
                ptr = regs.get(key)
                if ptr == tags("source"):
                    return "source", off
                if ptr == tags("outer address"):
                    return "source", stride-72+off
                require(ptr == tags("result"), "unresolved address")
                return "result", off

            def read(arg):
                if arg.type == CS_OP_IMM:
                    return lit(arg.imm, arg.size)
                if arg.type == CS_OP_REG:
                    return regs.get(reg(arg.reg), (None,)*arg.size)[:arg.size]
                require(arg.type == CS_OP_MEM, "operand")
                space, at = memory(arg)
                if space == "source":
                    require(0 <= at <= stride-arg.size, "input range")
                    return data[at:at+arg.size]
                require(space == "stack", "stack load")
                return tuple(stack.get(i) for i in range(at, at+arg.size))

            def write(arg, values):
                require(len(values) == arg.size, "width")
                if arg.type == CS_OP_REG:
                    key = reg(arg.reg)
                    if arg.size == 4:
                        values += lit(0, 4)
                    if arg.size < 4:
                        values += regs.get(key, (None,)*8)[arg.size:]
                    regs[key] = values
                    return
                space, at = memory(arg)
                require(space == "stack" or (space == "result" and 0 <= at <= stride-arg.size), "store")
                (stack if space == "stack" else out).update(enumerate(values, at))

            if op in ("mov", "movabs", "movups", "movaps"):
                write(args[0], read(args[1]))
            elif op == "xor":
                require(args[0].reg == args[1].reg, "zero idiom")
                write(args[0], lit(0, args[0].size))
            elif op == "lea":
                key = reg(args[1].mem.base)
                if regs.get(key) == tags("source"):
                    require(memory(args[1]) == ("source", stride-72), "outer address")
                    write(args[0], tags("outer address"))
                else:
                    require(regs[key] == lit(1 << 63) and args[1].mem.disp == -8, "maximum size")
                    write(args[0], lit((1 << 63)-8))
            elif op == "add" and not inst.op_str.startswith("rsp,"):
                require(read(args[0]) == lit(1 << 63) and args[1].imm == -8, "maximum size")
                write(args[0], lit((1 << 63)-8))
            elif op in ("shr", "shl"):
                flags = (op, read(args[0]), args[1].imm)
                write(args[0], tags(flags))
            elif op in ("setne", "seta"):
                require(flags[0] == ("shr" if op == "setne" else "cmp"), "overflow predicate")
                write(args[0], tags((op, flags), 1))
            elif op in ("test", "cmp", "or"):
                flags = (op, read(args[0]), read(args[1]))
                require(None not in flags[1] and None not in flags[2], "known condition")
                if op == "or":
                    write(args[0], tags(flags, 1))
            elif op in ("je", "jne", "jno"):
                require(flags is not None, "predicate")
                todo.append((args[0].imm, regs.copy(), stack.copy(), out.copy(), guards+((flags, op, True),),
                             effects, None, seen))
                guards += ((flags, op, False),)
                flags = None
            elif op == "jmp":
                pc = args[0].imm
            elif op == "call":
                j = sites.index(inst.address)
                if j in (0, 3, 6):
                    layer = int(j == 3)
                    at = stride - (184 if layer else 88)
                    scale = tags(("shl", data[at:at+8], 5))
                    require(regs["rsi"] == scale and regs["rdi"] in (lit(0), lit(8)), "allocation error")
                    saved = regs["rbx"] if j == 3 else ()
                    owner = ()
                    if j == 3:
                        require(saved in (lit(0), lit(1 << 63), data[stride-88:stride-80]), "outer capacity")
                        if saved == data[stride-88:stride-80]:
                            owner = tuple(stack[slot + q] for q in range(8))
                            require(owner == tags(("allocation", 0)), "outer cleanup pointer")
                    failed.append((guards, effects, j, regs["rdi"], regs["rsi"], saved, owner))
                    break
                require(j in (1, 2, 4, 5), "unexpected normal call")
                layer = int(j >= 4)
                at = stride - (184 if layer else 88)
                size = tags(("shl", data[at:at+8], 5))
                allocation = tags(("allocation", layer))
                if j in (1, 4):
                    require(regs["rdi"] == size, "allocation length")
                    args_in = (size,)
                else:
                    args_in = (regs["rdi"], regs["rsi"], regs["rdx"])
                    require(args_in[1:] == (data[at-8:at], size), "copy source and length")
                effects += ((j, args_in),)
                regs = {k: v for k, v in regs.items() if k in ("rbp", "rbx", "r12", "r13", "r14", "r15")}
                regs["rax"] = allocation if j in (1, 4) else args_in[0]
                flags = None
            elif op == "ret":
                require(regs["rax"] == tags("result"), "returned output")
                normal.append((guards, effects, live(tuple(out.get(i) for i in range(stride)), stride)))
                break
            else:
                require(op == "pop" or (op == "add" and inst.op_str.startswith("rsp,")), "instruction "+op)
    return normal, failed


def cleanup(ins, sites, rows):
    """Only the nested allocation error can unwind through an outer owner."""
    require(len(rows) == 3 and rows[0][2] == rows[2][2] == 0 and rows[1][2] and
            [pc for pc in sites if rows[1][0] <= pc < rows[1][1]] == [sites[3]], "exception coverage")
    pad = [i for pc, i in ins.items() if pc >= rows[1][2]]
    require([i.mnemonic for i in pad] == ["lea", "test", "jne", "mov", "call", "shl", "mov", "mov",
                                         "xor", "mov", "call", "mov", "mov", "call"], "failure pad structure")
    require([pad[i].address for i in (4, 10, 13)] == sites[7:] and
            pad[2].operands[0].imm == pad[5].address and
            [pad[i].op_str for i in (0, 1, 3, 5, 7, 8, 9, 11, 12)] ==
            ["rcx, [rbx*2]", "rcx, rcx", "rdi, rax", "rbx, 5", "rsi, rbx", "edx, edx", "rbx, rax",
             "rax, rbx", "rdi, rax"], "saved capacity, sized free and exception resume")
    ptr = pad[6].operands[1]
    require(pad[6].op_str.startswith("rdi, qword ptr [rsp + ") and ptr.mem.index == 0, "pointer slot")
    return ptr.mem.disp


def compare(target, source, origin, stride, relas, target_rows, source_rows):
    decoded = [decode(target, stride, origin, None), decode(source, stride, 0, relas)]
    traces = []
    summary = []
    for (ins, sites, base), rows in zip(decoded, (target_rows, source_rows)):
        slot = cleanup(ins, sites, rows)
        traces.append(paths(ins, sites, base, stride, slot))
        summary.append(dict(sites=sites, slot=slot, landing_pad=rows[1][2]))
    require(traces[0] == traces[1], "branch, call, live byte or error-path definitions changed")
    normal, failed = traces[0]
    multiplier = 2 if stride == 296 else 1
    require((len(normal), len(failed)) == (110*multiplier, 44*multiplier), "complete static paths")
    return dict(target=summary[0], compiler=summary[1], normal=len(normal), errors=len(failed),
                error_sites={str(k): n for k, n in sorted(Counter(row[2] for row in failed).items())})
