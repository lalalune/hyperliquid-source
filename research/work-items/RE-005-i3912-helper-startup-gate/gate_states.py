"""Follow the typed state bytes through the executors and the nested outcome poll."""
from gate_capture import (A, B, CTOR, EXECS, OUTCOME, POLLS, VTABLE, direct, expect, fmt, need, rip)
from gate_pair import vtable


def dispatch(c, base):
    ops = c.ops(base)
    rows, ordered = {}, list(ops.values())
    for n, op in enumerate(ordered):
        if fmt(op) != "jmp rax":
            continue
        if base in EXECS and rows:  # The second indirect jump is unrelated to the two calls.
            continue
        before = ordered[n-6:n]
        index, = [i for i in before if fmt(i).startswith("movzx eax, byte ptr [")]
        table, = [i for i in before if fmt(i).startswith("lea rcx, [rip")]
        end = expect(ops, table.address+table.size, "movsxd rax, dword ptr [rcx + rax*4]",
                     "add rax, rcx")
        if end != op.address:
            end = expect(ops, end, "mov qword ptr [rsp + 0x10], rdi")
        need(end == op.address and index.address < table.address, "table sequence")
        field = index.operands[1].mem.disp
        need(field not in rows, "duplicate state offset")
        rows[field] = dict(load=index.address, jump=op.address, table=rip(table))
    bases = sorted(r["table"] for r in rows.values())
    for field, row in rows.items():
        addr = row["table"]
        # Adjacent relative tables are densely packed. Decode only the five used
        # executor entries, and check the final poll table stops at an invalid target.
        if base in EXECS:
            count = 5
        elif addr != bases[-1]:
            count = (bases[bases.index(addr)+1]-addr)//4
        else:
            count = 4 if base == OUTCOME else 5
            need(c.slots(addr, count+1)[-1] not in ops, "table boundary")
        slots = c.slots(addr, count)
        need(4 <= count <= 7 and all(p in ops for p in slots), "state destinations")
        locations = []
        for pc, target in zip(slots[1:3], (0x1681E60, 0x1681E80)):
            for _ in range(4):
                ins = ops[pc]
                pc += ins.size
                if ins.mnemonic == "lea":
                    break
                need(ins.mnemonic == "mov", "unexpected pre-panic instruction")
            need(fmt(ins).startswith("lea rdi, [rip") and ops[pc].mnemonic == "call"
                 and c.rel.get(rip(ops[pc])) == target, "resume panic")
            locations.append(c.location(rip(ins)))
        need(locations[0] and locations[0] == locations[1], "resume Location")
        row.update(targets=slots, source=locations[0])
    return rows


def callers(c, k, parent, child):
    executor = EXECS[k]
    base = ("rbx", "r13")[k]
    ops = c.ops(executor)
    need(parent["source"] == "node/src/hl_node.rs:165:47"
         and child["source"] == "node/src/hl_node.rs:405:97", "startup provenance")
    expect(ops, parent["load"], f"movzx eax, byte ptr [{('rdi', 'r13')[k]} + 0x21a]")
    expect(c.ops(POLLS[k]), child["load"], "movzx eax, byte ptr [rdi + 0x71]")
    expect(c.ops(POLLS[k]), child["targets"][0],
           "movzx eax, byte ptr [rbx + 0x70]", "mov byte ptr [rbx + 0x72], al",
           "movups xmm0, xmmword ptr [rbx + 0x28]", "movups xmmword ptr [rbx + 0x38], xmm0")
    result = []
    for mode, store in enumerate(((0x2AE5469, 0x2AE4604), (0x2CDF567, 0x2CDE6D0))[k], 1):
        pc = expect(ops, store, f"mov byte ptr [{base} + 0x248], {mode}",
                    f"mov byte ptr [{base} + 0x290], al", f"mov byte ptr [{base} + 0x291], 0")
        if k == 0:
            pc = expect(ops, pc, "mov rsi, qword ptr [rsp + 8]")
        need(parent["targets"][mode+2] == pc, "wrong executor resume")
        receiver = "r12" if k == 1 and mode == 1 else "r14"
        site = expect(ops, pc, f"lea {receiver}, [{base} + 0x220]", f"mov rdi, {receiver}")
        if k == 1:
            site = expect(ops, site, "mov rsi, rbx")
        branch = expect(ops, site, f"call {POLLS[k]:#x}", "test al, al")
        ready = direct(ops[branch])
        need(ops[branch].mnemonic == "je" and ready in ops, "executor ready")
        pending = (0x2AE5E5D, 0x2CDFF24)[k]
        expect(ops, branch+ops[branch].size, f"mov al, {k+1}", f"mov cl, {mode+2}", f"jmp {pending:#x}")
        expect(ops, pending, f"mov byte ptr [{base} + 0x21a], cl")
        result.append(dict(mode=mode, store=store, resume=pc, call=site, ready=ready,
                           pending=pending, state=mode+2, pending_al=k+1))
    return result


def outcome(c, left, right, inner):
    # The state byte is +0x18 in an outlined frame, or +0x1ab0+0x18 in the parent.
    nested = right[0x1AC8]
    need(inner["source"] == nested["source"] == "info_server/src/abci_state_info_handler.rs:693:1"
         and len(nested["targets"]) == len(inner["targets"]) == 4, "outcome states")
    a, b, helper, box = map(c.ops, (A, B, OUTCOME, CTOR))
    expect(a, 0x2AED9A2, "mov rax, qword ptr [rsp + 0x40]", "mov qword ptr [rbx + 0x1ab0], rax",
           "mov byte ptr [rbx + 0x1ac8], 0", "mov r15, qword ptr [rsp + 0x30]",
           "lea r14, [rbx + 0x1ab0]", "lea rdi, [rsp + 0x1f50]", "mov rsi, r14",
           "mov rdx, qword ptr [rsp + 0x18]", "call 0x2a6a660",
           "movabs rax, 0x8000000000000000", "cmp qword ptr [rsp + 0x1f50], rax",
           "jne 0x2aeda46", "mov al, 4", "mov byte ptr [rbp], al")
    expect(a, left[0x13D9]["targets"][4], "mov qword ptr [rsp + 0x28], r14", "jmp 0x2aed9ba")
    expect(b, right[0x13D9]["targets"][4], "mov qword ptr [rsp + 0x38], r14",
           "lea rbp, [rbx + 0x1ac8]", "movzx eax, byte ptr [rbx + 0x1ac8]",
           "lea r14, [rbx + 0x1ab0]")
    expect(b, 0x2CB8FC2, "lea r14, [rbx + 0x1ab0]", "mov rdi, qword ptr [rsp + 0x40]",
           "mov qword ptr [rbx + 0x1ab0], rdi", "lea rbp, [rbx + 0x1ac8]",
           "mov byte ptr [rbx + 0x1ac8], 0", "mov r15, qword ptr [rsp + 0x20]")
    expect(b, nested["targets"][0], "mov rdi, qword ptr [r14]", "jmp 0x2cb8fe8")
    expect(b, nested["targets"][3], "mov rsi, qword ptr [rbx + 0x1ab8]",
           "mov rax, qword ptr [rbx + 0x1ac0]", "jmp 0x2cb900d")
    expect(helper, 0x2A6A668, "mov rbx, rsi", "mov r14, rdi", "movzx eax, byte ptr [rsi + 0x18]")
    expect(helper, inner["targets"][0], "mov r15, rdx", "mov r12, qword ptr [rbx]", "mov edi, 0x20")
    expect(helper, 0x2A6A69C, "mov rsi, rax", "mov qword ptr [rax], r12")
    expect(helper, 0x2A6A6A9, "mov qword ptr [rsi + 8], rax", "mov qword ptr [rsi + 0x10], 0x14",
           "mov byte ptr [rsi + 0x18], 0", "mov qword ptr [rbx + 8], rsi")
    expect(helper, 0x2A6A6C4, "mov qword ptr [rbx + 0x10], rax", "mov rdx, r15", "jmp 0x2a6a6d5")
    expect(helper, inner["targets"][3], "mov rsi, qword ptr [rbx + 8]", "mov rax, qword ptr [rbx + 0x10]",
           "mov rdi, r14", "call qword ptr [rax + 0x18]", "mov bpl, 3", "xor eax, eax",
           "cmp rax, qword ptr [r14]", "jo 0x2a6a72a")
    expect(helper, 0x2A6A72A, "mov byte ptr [rbx + 0x18], bpl")
    expect(helper, 0x2A6A700, "mov bpl, 1")
    expect(b, 0x2CB8FEF, "mov edx, 0x14", "call 0x2978090", "mov rsi, rax", "mov rax, rdx",
           "mov qword ptr [rbx + 0x1ab8], rsi", "mov qword ptr [rbx + 0x1ac0], rax",
           "lea rdi, [rsp + 0x1bd0]", "mov rdx, qword ptr [rsp + 8]", "call qword ptr [rax + 0x18]",
           "movabs rax, 0x8000000000000000", "cmp qword ptr [rsp + 0x1bd0], rax", "jne 0x2cb9092",
           "mov byte ptr [rbp], 3", "mov al, 4", "mov byte ptr [r12], al")
    expect(b, 0x2CB90E1, "mov byte ptr [rbp], 1")
    expect(box, 0x2978095, "mov rbx, rdx", "mov r14, rsi", "mov r15, rdi", "mov edi, 0x20")
    expect(box, 0x29780AE, "mov qword ptr [rax], r15", "mov qword ptr [rax + 8], r14",
           "mov qword ptr [rax + 0x10], rbx", "mov byte ptr [rax + 0x18], 0")
    need(rip(helper[0x2A6A68D]) == rip(box[0x29780A3]) == 0x64DF480 and
         rip(helper[0x2A6A724]) == rip(b[0x2CB90DB]) == 0x64DF4A0, "allocation slots")
    key = [rip(helper[0x2A6A6A2]), rip(b[0x2CB8FE8])]
    need(c.data(key[0], 20) == c.data(key[1], 20) == b"outcome_meta_compute", "cache label")
    table = vtable(c, VTABLE)
    need(rip(helper[0x2A6A6BD]) == rip(box[0x29780BD]) == VTABLE and
         table == [0x29EC2E0, 32, 8, 0x29780E0], "shared outcome vtable")
    return dict(keys=key, table=VTABLE, entries=table, initial=[0x2AED9AE, 0x2CB8FDC],
                poll=[0x2A6A6D8, 0x2CB901A], pending=[0x2A6A72A, 0x2CB9031])


def states(c):
    a, b, e, f, child = (dispatch(c, start) for start in POLLS+EXECS+(OUTCOME,))
    need(set(b) - set(a) == {0x1AC8} and len(a) == 10 and len(b) == 11, "state offsets")
    for field, row in a.items():
        need(row["source"] == b[field]["source"] and len(row["targets"]) == len(b[field]["targets"]),
             f"state signature {field:#x}")
    return dict(tables=[a,b,e,f,child], callers=[callers(c,0,e[0x21A],a[0x71]),
                callers(c,1,f[0x21A],b[0x71])], outcome=outcome(c, a, b, child[0x18]))
