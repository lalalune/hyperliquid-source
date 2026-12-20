"""Check the #115 registration branch and its connection to commit, statically."""
from hashlib import sha256
from pathlib import Path
import sys

import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_REG_RSP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTER, CLEANUP = 0x2E1DA10, 0x2E210F0
TEST, BRANCH, CALL, JOIN = 0x2E1F0F0, 0x2E1F0FA, 0x2E1F0FF, 0x2E1F104


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == SHA, "unexpected node capture")
    print("Static Linux x86-64 node #115", SHA)
    text, = [s for s in sections(data) if s["name"] == ".text"]
    _, fdes = eh_frame_records(data)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    images = {}
    for start in (REGISTER, CLEANUP, 0x2E157C0, 0x2E1F9B0):
        end, = [f["end"] for f in fdes if f["start"] == start]
        off = start - text["address"]
        require(0 <= off < end-text["address"] <= text["size"], "text extent")
        a = text["offset"] + off
        raw = data[a:a+end-start]
        code = {i.address: i for i in decoder.disasm(raw, start)}
        require(sum(i.size for i in code.values()) == end-start, "incomplete decode")
        print(f"{start:#x}..{end:#x}", len(raw), sha256(raw).hexdigest())
        images[start] = code
    return images


def expect(ops, address, *instructions):
    for text in instructions:
        op = ops[address]
        require((op.mnemonic+" "+op.op_str).strip() == text, f"operand at {address:#x}")
        print(f"  {address:#x} {op.bytes.hex()} {text}")
        address += op.size


def edges(i):
    if i.mnemonic in ("ret", "ud2", "int3"):
        return ()
    fallthrough = i.address+i.size
    if not i.group(cs.CS_GRP_JUMP):
        return (fallthrough,)
    require(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
    dest = i.operands[0].imm
    return (dest,) if i.mnemonic == "jmp" else (dest, fallthrough)


def check_paths(ops):
    # Each scan writes a key pointer. The test of that same register
    # distinguishes a real entry from exhaustion on both representations.
    writes = []
    for op in ops.values():
        for arg in op.operands:
            if (arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RSP
                    and arg.mem.disp < 0x60 and arg.mem.disp+arg.size > 0x58
                    and arg.access & cs.CS_AC_WRITE):
                writes.append(op.address)
    require(writes == [0x2E1DAE6, 0x2E1E0A9, 0x2E1E0CE, 0x2E1E111], "scan slot writes")
    for addr, jump in ((0x2E1E0A9, "jne 0x2e1e0d8"), (0x2E1E0CE, "je 0x2e1e11b"),
                       (0x2E1E111, "jne 0x2e1e0d8")):
        expect(ops, addr, "mov qword ptr [rsp + 0x58], rcx", "test rcx, rcx", jump)
    expect(ops, 0x2E1E0B3, "jmp 0x2e1e11b")
    expect(ops, 0x2E1E040, "cmp rcx, rbp", "je 0x2e1e193")
    expect(ops, 0x2E1E193, "mov rax, qword ptr [rsp + 0x58]", "movups xmm0, xmmword ptr [rax]")
    expect(ops, 0x2E1E11B, "mov dword ptr [rsp + 0x44], 0")
    expect(ops, 0x2E1E1BF, "jbe 0x2e1eb60")
    expect(ops, 0x2E1EB55, "cmp eax, 0xffff", "je 0x2e1ec7f")
    expect(ops, 0x2E1F47C, "mov al, 1", "mov dword ptr [rsp + 0x44], eax")
    expect(ops, TEST, "cmp qword ptr [rsp + 0x58], 0", "mov r13, qword ptr [rsp]",
           "je 0x2e1f104", "mov rdi, r13", "call 0x2e210f0", "mov eax, dword ptr [rsp + 0x44]",
           "mov byte ptr [rsp + 0x271], al")

    # Follow normal successors only. Treat ordinary calls as returning.
    # State consists of the latest scan result, displacement bit, ordered
    # progress through the insertion path and the cleanup call count.
    todo = [(REGISTER, None, None, 0, 0)]
    seen, results = set(), set()
    steps = (0x2E1E156, 0x2E1E61A, 0x2E1E913, 0x2E1E942)
    stores = {0x2E1EFCB, 0x2E1F0AB}
    reached = set()
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        pc, found, displaced, step, calls = state
        if pc in steps:
            require(step < len(steps) and steps[step] == pc, "registration order")
            step += 1
        if pc in stores:
            require(step == len(steps), "store before send or repeated store")
            reached.add(pc)
            step += 1
        if pc == TEST:
            require(step == len(steps)+1, "cleanup test before block store")
            step += 1
        if pc == 0x2E1E11B:
            require(found is False, "exhausted scan")
            displaced = False
        if pc == 0x2E1F47C:
            require(found is True, "displaced without finding an entry")
            displaced = True
        if pc == CALL:
            calls += 1
            require(calls == 1, "repeated cleanup")
        if pc == JOIN:
            require(step == len(steps)+2 and displaced is not None, "incomplete registration")
            results.add((found, displaced, calls))
            continue
        dests = edges(ops[pc])
        if pc == BRANCH:
            require(found is not None, "undetermined slot")
            dests = (dests[1 if found else 0],)
        for dest in dests:
            value = found
            if pc in (0x2E1E0B1, 0x2E1E0D6, 0x2E1E119):
                value = dest == 0x2E1E0D8
            todo.append((dest, value, displaced, step, calls))
    require(results == {(False, False, 0), (True, True, 1)}, "conditional retention")
    require(reached == stores, "missing storage path")
    print("At successful return construction (found, displaced, cleanup calls)", sorted(results))


def main():
    images = decode()
    ops = images[REGISTER]
    expect(ops, 0x2E1DA29, "mov r13, rsi")
    expect(ops, 0x2E1DA92, "mov qword ptr [rsp], r13")
    expect(ops, 0x2E1E156, "call 0x2e20b00")
    expect(ops, 0x2E1E61A, "call 0x2383660")
    expect(ops, 0x2E1E913, "call 0x2cedf60")
    expect(ops, 0x2E1E942, "cmp qword ptr [rdi], rax", "mov r15, qword ptr [rsp]", "je 0x2e1eecf")
    require(0x2E1EFAA + ops[0x2E1EFAA].size + ops[0x2E1EFAA].disp == 0x64DF508, "copy slot")
    expect(ops, 0x2E1EFAA, "mov rbx, qword ptr [rip + 0x36c0557]", "mov edx, 0x178",
           "mov rsi, r13", "call rbx", "lea rsi, [rsp + 0xd0]", "mov edx, 0x178",
           "mov rdi, r13", "call rbx")
    expect(ops, 0x2E1F0AB, "call 0x26d97e0")
    check_paths(ops)
    calls = [pc for code in images.values() for pc, i in code.items()
             if i.mnemonic == "call" and i.op_str == hex(CLEANUP)]
    require(sorted(calls) == [0x2E18CE0, 0x2E18E69, CALL, 0x2E1FDCA], "shared callee")
    print("Direct calls in these four frames", *map(hex, sorted(calls)))
    ops = images[CLEANUP]
    expect(ops, 0x2E21101, "cmp qword ptr [rdi + 0x200], 0", "je 0x2e21590",
           "mov r14, rdi", "lea rbx, [rdi + 0x1e8]", "movabs r15, 0x8000000000000000",
           "mov rax, qword ptr [rdi + 0x208]")
    expect(ops, 0x2E2121E, "call 0x22bc9a0")
    expect(ops, 0x2E2129C, "mov rdi, rbx", "call 0x24c1880")
    expect(ops, 0x2E21590, "add rsp, 0x138", "pop rbx", "pop r12", "pop r13", "pop r14",
           "pop r15", "pop rbp", "ret")


if __name__ == "__main__":
    main()
