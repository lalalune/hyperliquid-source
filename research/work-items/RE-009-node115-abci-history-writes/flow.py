"""Check selected normal data flow within the #115 end-root FDE."""
from collections import deque
from capstone import CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

START, STOP = 0x2D25620, 0x2D27112
PRODUCERS = {0x2D25712: (0x2BB37C0, 0x110), 0x2D26391: (0x452AAB0, 0x1C0)}
CALLS = {
    0x2D25821: 0x235C070, 0x2D25925: 0x24C7660, 0x2D25989: 0x23B34D0,
    0x2D25A6E: 0x24BC480, 0x2D25C2D: 0x26D9CB0, 0x2D262EA: 0x22ED1F0,
    0x2D26530: 0x2C7D760, 0x2D265FC: 0x237BED0, 0x2D266E0: 0x24C7660,
    0x2D2673F: 0x23A9160, 0x2D26803: 0x24BCD50, 0x2D269BD: 0x26DE2A0,
}
HEIGHT = "state+0x28"
# Facts are exact register contents or exact stack slots (displacement, width).
# Preserve only facts that agree at every incoming normal edge.


def register(name):
    for x in "abcd":
        if name in (x+"l", x+"h", x+"x", "e"+x+"x"):
            return "r"+x+"x"
    for x in ("si", "di", "bp", "sp"):
        if name in (x, x+"l", "e"+x):
            return "r"+x
    if name.startswith("r") and name[1:-1].isdigit() and name[-1] in "dwb":
        return name[:-1]
    return name


def store(state, at, width, value):
    for k in list(state):
        if isinstance(k, tuple) and k[0] < at+width and at < k[0]+k[1]:
            del state[k]
    if value is not None:
        state[at, width] = value


def step(i, before):
    state = before.copy()
    ops = i.operands
    if i.mnemonic == "call":
        for k in list(state):
            if isinstance(k, str) and k not in ("rsp", "rbx", "rbp", "r12", "r13", "r14", "r15"):
                del state[k]
        if i.address in PRODUCERS:
            _, out = PRODUCERS[i.address]
            for part in (0, 16):
                store(state, out+part, 16, (hex(i.address), part))
        return state
    for reg in i.regs_access()[1]:
        state.pop(register(i.reg_name(reg)), None)
    if not ops:
        return state
    value = None
    if i.mnemonic in ("mov", "movups", "movaps", "lea"):
        src = ops[1]
        if src.type == X86_OP_REG:
            value = before.get(i.reg_name(src.reg))
        elif src.type == X86_OP_MEM and not src.mem.index:
            base, off = i.reg_name(src.mem.base), src.mem.disp
            if i.mnemonic == "lea":
                if base == "rsp":
                    value = ("stack", off)
                elif before.get(base) == "context":
                    value = ("map", off)
            elif base == "rsp":
                value = before.get((off, src.size))
            elif before.get(base) == "context" and off == 0x450 and src.size == 8:
                value = "state"
            elif before.get(base) == "state" and off == 0x28 and src.size == 8:
                value = HEIGHT
        if ops[0].type == X86_OP_REG and value is not None:
            state[i.reg_name(ops[0].reg)] = value
    # Capstone 5 marks the movups memory destination as read. Decode operand zero explicitly.
    for n, op in enumerate(ops):
        writes = op.access & CS_AC_WRITE or (n == 0 and i.mnemonic.startswith("mov"))
        if op.type == X86_OP_MEM and writes and i.reg_name(op.mem.base) == "rsp":
            if op.mem.index:
                raise ValueError("indexed stack write")
            store(state, op.mem.disp, op.size, value if n == 0 else None)
    return state


def check(t, body):
    ins = {i.address: i for i in t.disassemble(START, body)}
    if sum(i.size for i in ins.values()) != len(body) or len(body) != 8099:
        raise ValueError("FDE")
    entry = 0x2D25631  # after the prologue, fixed rsp
    states = {entry: {"rsi": "context", "rsp": ("stack", 0)}}
    work = deque([entry])
    while work:
        pc = work.popleft()
        i = ins[pc]
        if pc >= STOP:
            continue
        after = step(i, states[pc])
        if "rsp" not in after:
            raise ValueError(("stack adjustment",hex(pc)))
        edges = [] if i.mnemonic == "jmp" else [pc+i.size]
        if i.mnemonic.startswith("j"):
            if i.operands[0].type != X86_OP_IMM:
                raise ValueError("indirect")
            edges.append(i.operands[0].imm)
        for edge in edges:
            old = states.get(edge)
            joined = after if old is None else {k: v for k, v in old.items() if after.get(k) == v}
            if old != joined:
                states[edge] = joined
                work.append(edge)

    evidence = {}

    def record(pc):
        i = ins[pc]
        evidence[hex(pc)] = [i.bytes.hex(), i.mnemonic + " " + i.op_str]

    def expect(pc, key, value):
        record(pc)
        if states[pc].get(key) != value:
            raise ValueError((hex(pc), key, value, states[pc].get(key)))

    for pc, dst in {**CALLS, **{p: d for p, (d, _) in PRODUCERS.items()}}.items():
        record(pc)
        i = ins[pc]
        if i.mnemonic != "call" or i.operands[0].type != X86_OP_IMM or i.operands[0].imm != dst:
            raise ValueError(hex(pc))
    for pc, (_, out) in PRODUCERS.items():
        expect(pc, "rdi", ("stack", out))
        expect(pc, "r15", HEIGHT)
    expect(0x2D25712, "rsi", "state")
    expect(0x2D26391, (0x58, 8), HEIGHT)
    expect(0x2D26391, (0x10, 8), ("stack", 0x90))
    expect(0x2D26391, (0x18, 8), ("stack", 0x58))
    for part in (0, 16):
        expect(0x2D26391, (0x90+part, 16), ("0x2d25712", part))

    for offset, producer, search, ring, tree, write, guard in [
        (0x400, 0x2D25712, 0x2D25925, 0x2D25A6E, 0x2D25C2D, 0x2D25BEC, 0x2D25C57),
        (0x3E0, 0x2D26391, 0x2D266E0, 0x2D26803, 0x2D269BD, 0x2D2697C, 0x2D269EC),
    ]:
        for pc in (search, ring):
            expect(pc, "rdi", ("map", offset))
        expect(search, "rsi", ("stack", 0xE8))
        expect(search, (0xE8, 8), HEIGHT)
        expect(ring, "rdx", ("stack", 0x90))
        expect(ring, (0x90, 8), HEIGHT)
        expect(tree, "rsi", ("stack", 0))
        expect(tree, (0, 8), ("map", offset+8))
        expect(tree, (8, 8), HEIGHT)
        out = PRODUCERS[producer][1]
        expect(tree, "rdx", ("stack", out))
        for part in (0, 16):
            tag = (hex(producer), part)
            expect(tree, (out+part, 16), tag)
            expect(ring, (0x98+part, 16), tag)
            expect(write, "xmm"+str(part//16), tag)
        expect(guard, "r13", "context")
        for pc, text in [(write, "xmmword ptr [rax], xmm0"),
                         (write+3, "xmmword ptr [rax + 0x10], xmm1")]:
            record(pc)
            if ins[pc].mnemonic != "movups" or ins[pc].op_str != text:
                raise ValueError(hex(pc))
        record(write+7)
        if ins[write+7].mnemonic != "jmp" or ins[write+7].operands[0].imm != guard:
            raise ValueError("overwrite exit")
    # Both tree and ring hits feed the same 32-byte replacement.
    for pc, expected in {
        0x2D25B88: "cmp r15, qword ptr [rax + rdx*8 + 0x170]",
        0x2D26918: "cmp r15, qword ptr [rax + rdx*8 + 0x170]",
        0x2D25AD6: "jmp 0x2d25bce", 0x2D2686F: "jmp 0x2d2695e",
        0x2D25BCA: "add rax, -0x20", 0x2D2695A: "add rax, -0x20",
        0x2D25BCE: "movups xmm0, xmmword ptr [rax]",
        0x2D2695E: "movups xmm0, xmmword ptr [rax]",
        0x2D25742: "cmp rax, 0x20", 0x2D2655B: "cmp rax, 0x20",
        0x2D25938: "cmp rcx, 0x40", 0x2D266F5: "cmp rcx, 0x40",
        0x2D25C5E: "cmp rdx, 0x33", 0x2D269F3: "cmp rdx, 0x33",
        0x2D262AC: "test bl, bl", 0x2D262AE: "je 0x2d27112",
    }.items():
        record(pc)
        if evidence[hex(pc)][1] != expected:
            raise ValueError(evidence[hex(pc)])
        if expected.startswith("cmp r15"):
            expect(pc, "r15", HEIGHT)

    for pc in states:
        i = ins[pc]
        if pc >= STOP:
            continue
        if ("r15" in i.op_str or "0xe8]" in i.op_str or "0x110]" in i.op_str or
                "0x1c0]" in i.op_str or pc in (0x2D25631, 0x2D25637, 0x2D262AC, 0x2D262AE)):
            record(pc)
    return evidence


def recursive_copies(t, row):
    """Check register calls even when several reuse a single relocated load."""
    va = 0x1C80650
    ins = {i.address: i for i in t.disassemble(va, t.body(va))}
    loads = {int(e["instruction"], 16): e for e in row["links"] if "import" in e}
    # A straight-line proof requires excluding every alternate branch entry.
    targets = set()
    for i in ins.values():
        if i.mnemonic.startswith("j"):
            if i.operands[0].type != X86_OP_IMM:
                raise ValueError("unknown edge")
            targets.add(i.operands[0].imm)
    blocks = {0x1C80861: [0x1C80868, 0x1C8087F], 0x1C80C40: [0x1C80C4C],
              0x1C80F34: [0x1C80F3F, 0x1C80F7A, 0x1C80FB9]}
    calls = {pc for pc, i in ins.items() if i.mnemonic == "call" and i.operands[0].type == X86_OP_REG}
    if calls != {pc for sites in blocks.values() for pc in sites}:
        raise ValueError("indirect call set")
    evidence = {}
    for start, sites in blocks.items():
        role = "memcpy" if start == 0x1C80861 else "memmove"
        first = ins[start]
        if (loads[start]["import"] != role or first.mnemonic != "mov" or
                first.operands[0].type != X86_OP_REG or first.operands[0].size != 8):
            raise ValueError("GOT load")
        live = {first.reg_name(first.operands[0].reg)}
        pc = start + first.size
        while pc <= sites[-1]:
            i = ins[pc]
            if pc in targets or i.mnemonic.startswith(("j", "ret")):
                raise ValueError("nonlinear interval")
            if i.mnemonic == "call":
                if pc not in sites or i.op_str not in live:
                    raise ValueError(hex(pc))
                evidence[hex(pc)] = [hex(start), role, i.op_str, i.bytes.hex()]
                live.intersection_update({"rbx", "rbp", "r12", "r13", "r14", "r15"})
            else:
                copy = (i.mnemonic == "mov" and all(x.type == X86_OP_REG and x.size == 8
                                                    for x in i.operands)
                        and i.reg_name(i.operands[1].reg) in live)
                for reg in i.regs_access()[1]:
                    live.discard(register(i.reg_name(reg)))
                if copy:
                    live.add(i.reg_name(i.operands[0].reg))
            pc += i.size
    return evidence
