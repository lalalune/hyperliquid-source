"""Static comparison of the empty arrival-list path and the capacity slow path."""
from collections import defaultdict
from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_MEM, X86_REG_RSP

SKIP = 0x79D
LOAD, LIMIT, NEXT = 0x8C7, 0x8CF, 0x8E7
RESERVE, CALL, UNWIND = 0x12EC, 0x12FF, 0x13CC
USES = (LOAD, 0x8CB, LIMIT, 0x8D8, 0x8E3, 0x12FC, 0x1304)
FAMILIES = {
    "rbx": {"rbx", "ebx", "bx", "bl", "bh"},
    "r15": {"r15", "r15d", "r15w", "r15b"},
    "rbp": {"rbp", "ebp", "bp", "bpl"},
    "rsp": {"rsp", "esp", "sp", "spl"},
}


def check(test, reason):
    if not test:
        raise ValueError(reason)


def decoded(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    nodes = {op.address: op for op in decoder.disasm(code, 0)}
    check(sum(op.size for op in nodes.values()) == len(code), "incomplete decode")
    return nodes


def edges(nodes):
    successors, incoming, branches = {}, defaultdict(set), []
    for pc, op in nodes.items():
        out = set()
        after = pc + op.size
        if op.mnemonic not in ("ret", "jmp") and after in nodes:
            out.add(after)
        if op.mnemonic.startswith("j"):
            goal = int(op.op_str, 16)
            check(goal in nodes, "internal branch boundary")
            out.add(goal)
            branches.append([pc, goal])
        successors[pc] = out
        for item in out:
            incoming[item].add(pc)
    return successors, incoming, branches


def reach(graph, pc, blocked=None):
    seen, work = set(), [pc]
    while work:
        n = work.pop()
        if n == blocked or n in seen:
            continue
        seen.add(n)
        work.extend(graph[n])
    return seen


def registers(op):
    return tuple({op.reg_name(reg) for reg in group} for group in op.regs_access())


def killed(nodes, successors, pc, which):
    """Reject any path reading the pre-join register before replacing it."""
    work, seen, writes, exits = [pc], set(), set(), set()
    while work:
        site = work.pop()
        if site in seen:
            continue
        seen.add(site)
        op = nodes[site]
        reads, assigned = registers(op)
        check(not reads & FAMILIES[which], f"{which} still read at +{site:#x}")
        if assigned & FAMILIES[which]:
            check(which in assigned and op.mnemonic in ("mov", "pop"), "partial overwrite")
            writes.add(site)
        else:
            if not successors[site]:
                check(site == 0x13E9 and op.mnemonic == "call", "unexplained live exit")
                exits.add(site)
            work.extend(successors[site])
    check(bool(writes or exits), "no overwrite or unwind")
    return {"replaced": sorted(writes), "unwind": sorted(exits)}


def entry(nodes, successors, incoming, cached):
    # The closure proof assumes nonaliasing of the stack slot at RSP,
    # the vector header and its allocation. Calls use the SysV callee-save
    # contract and may not modify the pointer slot through an alias.
    which = "r15" if cached else "rbx"
    expected = {
        0xEC: "mov r15, qword ptr [rsp]",
        0x763: "mov rbp, qword ptr [rbp + 0xb0]",
        0x78F: "mov byte ptr [rax + rsi], 0x5b",
        0x793: "inc rsi",
        0x796: "mov qword ptr [r15 + 0x10], rsi",
        0x79A: "test rbp, rbp",
        SKIP: f"je {LIMIT if cached else LOAD:#x}",
        LOAD: f"mov {which}, qword ptr [rsp]",
        0x8CB: f"mov rsi, qword ptr [{which} + 0x10]",
        LIMIT: f"cmp qword ptr [{which}], rsi",
        0x8D2: "je 0x12ec",
        0x8D8: f"mov rax, qword ptr [{which} + 8]",
        0x8DC: "mov byte ptr [rax + rsi], 0x5d",
        0x8E0: "inc rsi",
        0x8E3: f"mov qword ptr [{which} + 0x10], rsi",
        NEXT: "mov rbx, qword ptr [rsp]",
        RESERVE: "mov edx, 1",
        0x12F1: "mov ecx, 1",
        0x12F6: "mov r8d, 1",
        0x12FC: f"mov rdi, {which}",
        0x1304: f"mov rsi, qword ptr [{which} + 0x10]",
        0x1308: "jmp 0x8d8",
        UNWIND: "mov rbx, rax",
    }
    text = {a: f"{i.mnemonic} {i.op_str}" for a, i in nodes.items()}
    check(expected.items() <= text.items(), "join operations")
    check(SKIP in reach(successors, 0), "unreachable arrival list")
    pred = reach(incoming, SKIP)
    for begin, reg in ((0xEC, "r15"), (0x763, "rbp"), (0x796, "rsp")):
        check(SKIP not in reach(successors, 0, begin), "missing dominating operation")
        region = (reach(successors, begin) & pred) - {begin}
        check(bool(region), "empty region")
        for site in region:
            op = nodes[site]
            _, writes = registers(op)
            check(not writes & FAMILIES[reg], f"{reg} changed at +{site:#x}")
            check(op.mnemonic == "call" or not writes & FAMILIES["rsp"], "stack moves")
            for operand in op.operands:
                if operand.type == X86_OP_MEM and operand.access & CS_AC_WRITE:
                    if operand.mem.base == X86_REG_RSP:
                        check(operand.mem.index == 0 and operand.mem.disp >= 8, "pointer slot write")
    check(incoming[LOAD] == {0x8C1, 0xB25} | (set() if cached else {SKIP}), "reload branch")
    check(incoming[LIMIT] == {0x8CB} | ({SKIP} if cached else set()), "capacity branch")
    check(incoming[0x8D8] == {0x8D2, 0x1308}, "write after growth")
    return {hex(at): {reg: killed(nodes, successors, at, reg) for reg in ("rbx", "r15")}
            for at in (NEXT, UNWIND)}


def analyze(node, compiled, sites):
    """Use fully placed instructions, preserving the complete byte mismatch."""
    check(len(node) == len(compiled) == 5102 and len(sites) == 20, "function and table extents")
    left, right = decoded(node), decoded(compiled)
    check(left.keys() == right.keys() and len(left) == 1202, "instruction starts")
    different = [pc for pc in left if left[pc].bytes != right[pc].bytes]
    check(different == [SKIP, *USES], "unexpected differing instructions")
    check([pc for pc, n, pad, _ in sites if pc <= CALL < pc+n and pad == UNWIND] == [3056],
          "reserve cleanup")
    check(left[CALL].mnemonic == "call" and left[CALL].size == 5, "reserve edge")
    original, incoming, branches = edges(left)
    new, back, updated = edges(right)
    overwrites = entry(left, original, incoming, True)
    check(entry(right, new, back, False) == overwrites, "live register use after join")
    check(len(branches) == len(updated) == 157, "branch count")
    change = [(x, y) for x, y in zip(branches, updated, strict=True) if x != y]
    check(change == [([SKIP, LIMIT], [SKIP, LOAD])], "unexpected redirected edge")
    instructions = list(left.values())
    for i in range(6):
        at = 146+64*i
        update, reload, capacity = instructions[at-1:at+2]
        check((update.mnemonic, update.op_str) == ("mov", "qword ptr [r15 + 0x10], rbx")
              and (reload.mnemonic, reload.op_str) == ("mov", "rsi, qword ptr [r15 + 0x10]")
              and (capacity.mnemonic, capacity.op_str) == ("cmp", "qword ptr [r15], rsi"),
              f"count {i} length and capacity")
    return dict(instructions=len(left), branches=branches, redirected=[SKIP, LIMIT, LOAD],
                changed=different, overwrites=overwrites)
