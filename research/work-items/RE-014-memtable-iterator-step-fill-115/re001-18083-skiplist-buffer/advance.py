"""Check the normal-return cut and post-advance StepFill event gate."""
from capstone import CS_GRP_JUMP, CS_OP_IMM
from resolve import load

PLAIN, LOOK, STEP = 0x6063060, 0x6063df0, 0x5f08790
windows = {PLAIN: 0x6063070, LOOK: 0x60643c0, STEP: 0x5f08a2b}
_, code, rel = load(windows, {f"{a+s:016x}" for a in (0x64d2618, 0x64d2680)
                              for s in (16, 24, 32)})


def graph(start):
    end = windows[start]
    edges = {}
    for a, i in code.items():
        if not start <= a < end:
            continue
        dest = set()
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type == CS_OP_IMM
            dest.add(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret") and a != 0x60643bb:
            dest.add(a+i.size)
        edges[a] = dest
    assert all(d <= edges.keys() for d in edges.values())
    return edges


def reachable(edges, start, omit=None):
    pending, seen = [start], set()
    while pending:
        a = pending.pop()
        if a != omit and a not in seen:
            seen.add(a)
            pending.extend(edges[a])
    return seen


def check(edges, start, update, field, ret):
    seen = reachable(edges, start)
    assert {a for a in seen if code[a].mnemonic == "ret"} == {ret}
    base = "rdi" if start == PLAIN else "rbx"
    location = f"qword ptr [{base} + {field:#x}]"
    for a, op in [(update, f"rax, {location}"), (update+4, "rax, qword ptr [rax]"),
                  (update+7, f"{location}, rax")]:
        assert code[a].mnemonic == "mov" and code[a].op_str == op
        assert ret not in reachable(edges, start, omit=a), hex(a)
    assert update not in reachable(edges, update+11)
    if start == LOOK:
        assert code[0x6063dfa].op_str == "rbx, rdi"
        writes = {a for a in seen if any(code[a].reg_name(r) in
                  ("rbx", "ebx", "bx", "bl", "bh") for r in code[a].regs_access()[1])}
        assert writes == {0x6063dfa, 0x6064262}
        assert ret in reachable(edges, start, omit=0x6064230)
        assert ret in reachable(edges, 0x6064230) and 0x6064230 in seen
    print(f"{start:x} reachable={len(seen)}/{len(edges)} normal_ret={ret:x}",
          f"mandatory_update={update:x} field={field:#x}")


assert code[0x5f08806].op_str == "byte ptr [rbx + 0x58], al"
assert code[0x5f08829].op_str == "byte ptr [rbx + 0x58], 0"
assert code[0x5f088b7].op_str == "eax, eax" and code[0x5f088b7].mnemonic == "xor"
assert code[0x60643bb].mnemonic == "call" and code[0x60643bb].op_str == "0x63f0d70"
for vt, start, update, field, ret in [
        (0x64d2618, PLAIN, 0x6063064, 16, 0x606306f),
        (0x64d2680, LOOK, 0x6064239, 56, 0x6064268)]:
    assert rel[vt+32] == start
    edges = graph(start)
    check(edges, start, update, field, ret)
    try:
        check({**edges, update+4: {ret}}, start, update, field, ret)
    except AssertionError as exc:
        assert str(exc) == hex(update+7)
        print(f"rejected synthetic store bypass {update+4:x}->{ret:x}")
    else:
        raise AssertionError("store bypass accepted")

    # Restrict to zero width, known predicate, clean status and default provider.
    # Test both possibilities for the level-zero successor, with a valid old node.
    for successor in (0, 0x2000):
        branches = {0x5f0880c: False, 0x5f08823: False, 0x5f0882d: successor == 0,
                    0x5f08837: False, 0x5f08844: False}
        a, calls = 0x5f087ee, []
        while a not in (0x5f088b7, 0x5f0885e):
            i = code[a]
            if i.mnemonic == "call":
                calls.append(rel[vt+i.operands[0].mem.disp])
            if i.group(CS_GRP_JUMP):
                assert i.mnemonic == ("je" if a == 0x5f0882d else "jne")
                if branches[a]:
                    a = i.operands[0].imm
                    continue
            a += i.size
        assert calls == [start, rel[vt+16]] + ([rel[vt+24]] if successor else [])
        assert a == (0x5f0885e if successor else 0x5f088b7)
        print(f"vt={vt:x} successor={successor:#x} stop={a:x}",
              "calls", *(hex(c) for c in calls))
