"""Independent clone-side screen. This one does not inspect is_unique."""
from collections import Counter

from census import cs, detail, flow, register, require, verify_ops, via_rip
from proof import exits, origins

# This is a second, deliberately stated compiler condition, not an x86 ABI rule.
HORIZON = 160


def first_lock(b, addr):
    raw = b.image.body(addr, HORIZON)
    if 0xf0 not in raw:
        return None
    prefix = []
    for i in b.decoder.disasm(raw, addr):
        prefix.append(i)
        if i.mnemonic.startswith(("ret", "call", "j", "ud", "int", "hlt", "loop")):
            return None
        if i.mnemonic.startswith("lock "):
            return prefix
    return None


def misleading_arc(b):
    """This entry really does increment *RSI. Test what it returns on every normal exit."""
    g = flow(b, 0x4770f40)
    verify_ops(g, {0xa: "mov rax, qword ptr [rsi]", 0xd: "lock inc qword ptr [rax]",
                   0x11: "jle 0x477109b", 0x17: "mov rbx, rdi", 0x1a: "mov r15, qword ptr [rsi]",
                   0x1d: "mov qword ptr [rsp + 0x28], r15", 0x22: "mov rax, qword ptr [r15 + 0x30]",
                   0xba: "mov qword ptr [rbx], r15", 0xe4: "mov qword ptr [rbx], 0",
                   0x10c: "mov qword ptr [rbx], 0", 0xeb: "mov rax, rbx", 0xf8: "ret "})
    origins(g, 0xa, "rsi", [(0, "rsi")])
    origins(g, 0x1a, "rsi", [(0, "rsi")])
    origins(g, 0xba, "r15", [(0x1a, "r15")])
    for off in (0xba, 0xe4, 0x10c, 0xeb):
        origins(g, off, "rbx")
    # Check every explicit use of the output base, not just a single returning block.
    users = []
    for i in g.code:
        off = i.address - g.start
        if i.address not in g.live or off < 0x17 or 0xeb <= off < 0xf9 or off >= 0x15b:
            continue
        if any(register(i, reg) == "rbx" for reg in i.regs_access()[0]):
            require(i.mnemonic == "mov" and i.operands[0].type == cs.CS_OP_MEM
                    and register(i, i.operands[0].mem.base) == "rbx" and not i.operands[0].mem.index,
                    "unmodelled copy of result base")
            users.append(off)
    require(users == [0xba, 0xbd, 0xc4, 0xc8, 0xe0, 0xe4, 0x109, 0x10c],
            "all output base stores")
    # The landing pad starting at +0x15d does not reach ret. Calls operate
    # on the internal stack and shared object, never a saved copy of sret.
    results = exits(g, {0xba: "counted allocation", 0xe4: "null", 0x10c: "null"}, [0xf8])
    return dict(returns=results, stores=[detail(g.ins[g.start + k]) for k in users])


def classification(b, code):
    op = code[-1]
    if op.operands[0].size != 8:
        return "narrower than AtomicUsize"
    if op.mnemonic not in ("lock inc", "lock add", "lock xadd"):
        return "different atomic operation"
    addr = code[0].address
    if addr in (0x161bcf0, 0x161cf40):
        offset = 16 if addr == 0x161bcf0 else 32
        require(code[0].op_str == "rax, qword ptr [rsi]" and len(code) == 2
                and op.op_str == f"qword ptr [rax + {offset:#x}]", "shared header")
        return "linked shared header"
    if addr == 0x4770f40:
        require(op.address == addr + 13, "allocation counter")
        return "null or allocation in first word"
    if addr in (0x5a7e360, 0x5a81ed0, 0x5d3efb0):
        operand = {0x5a7e360: "r14, qword ptr [rdi + 0xb0]", 0x5a81ed0: "rax, qword ptr [rdi + 0xf0]",
                   0x5d3efb0: "qword ptr [rdi + 0x38], rax"}[addr]
        require(any(i.op_str == operand for i in code) and not any(
            register(i, reg) == "rdi" for i in code for reg in i.regs_access()[1]), "out-of-bounds receiver")
        return "outside result"
    if addr == 0x5bb6070:
        require(b.rela[via_rip(code[-3])] == (8, 0x64fff20) and code[-2].op_str == "esi, 1" and
                op.op_str == "qword ptr [rax], rsi", "global increment")
        return "global counter"
    if addr == 0x154c700:
        require(op.op_str == "qword ptr [rip + 0x4fb3732], rax", "static counter")
        return "global counter"
    require(addr == 0x47855c0 and code[-2].op_str == "rax, qword ptr [rdi]" and
            op.op_str == "qword ptr [rax + 0x10], rsi", "argument-dependent add")
    return "addend from argument"


def scan(b, groups):
    by_start = {}
    for a, v in groups.items():
        by_start.setdefault(v[0], []).append(a)
    rows = []
    for address, tables in sorted(by_start.items()):
        code = first_lock(b, address)
        if code:
            rows.append(dict(tables=list(map(hex, tables)), entry=hex(address),
                             first_lock=detail(code[-1]), category=classification(b, code),
                             prefix=b"".join(i.bytes for i in code).hex()))
    totals = Counter(r["first_lock"]["op"] for r in rows for _ in r["tables"])
    require(len(rows) == 89 and totals == {"lock inc": 5, "lock xadd": 4, "lock add": 6,
                                           "lock dec": 61, "lock cmpxchg": 16}, "atomic scan")
    return dict(horizon=HORIZON, distinct_entries=len(by_start), first_lock=dict(totals),
                closest=misleading_arc(b), candidates=rows)
