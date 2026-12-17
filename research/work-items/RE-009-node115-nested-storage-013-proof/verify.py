"""Offline #115 checkpoint scan cursor and tail edges. Run from checkout root."""
import hashlib
import struct
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_MEM
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# constructor, scan, pending-batch target, fold
SCANS = {
    "Es": (0x3c28210, 0x3d4a640, 0x3d4aafa, 0x3d4c090),
    "Ea": (0x3c27f30, 0x3d4acf0, 0x3d4b21a, 0x3d4be10),
    "Ec": (0x3c284f0, 0x3d4b410, 0x3d4b8c2, 0x3d4bb90),
}
OPTIONS, CREATE, SEEK, NEXT, VALID, KEY, VALUE, DROP, FREE = (
    0x64e61a0, 0x64e5bb8, 0x64e5bb0, 0x64e50e0, 0x64e20a8,
    0x64e20b0, 0x64e20b8, 0x64e50a8, 0x64e5b88)
WRAPPERS = {
    OPTIONS: (0x5d34c90, None), CREATE: (0x5d34520, None),
    SEEK: (0x5d34840, 0x28), NEXT: (0x5d348e0, 0x38),
    VALID: (0x5d34810, 0x10), KEY: (0x5d34900, 0x48),
    VALUE: (0x5d34920, 0x50), DROP: (0x5d347e0, 8), FREE: (0x5d34d20, None),
}
COPY = 0x64df508
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def slot(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return i.address + i.size + op.mem.disp
    return None


def body(start):
    # Index supplies a candidate FDE pointer. Re-read the pcrel sdata4
    # initial location and range from .eh_frame, never the next index row.
    end, fde = index[start]
    off = fde - frame["sh_addr"]
    size, back, delta, length = struct.unpack_from("<IIiI", frames, off)
    cie = off + 4 - back
    require(size >= 12 and frames[cie+4:cie+8] == bytes(4)
            and fde + 8 + delta == start and start + length == end, "FDE")
    pos = start - section["sh_addr"]
    ins = list(md.disasm(code[pos:pos+length], start))
    require(ins[-1].address + ins[-1].size == end, "incomplete decode")
    return ins


def reachable(ins):
    by_va = {i.address: i for i in ins}
    seen, todo = set(), [ins[0].address]
    while todo:
        pc = todo.pop()
        if pc in seen or pc not in by_va:
            continue
        seen.add(pc)
        i = by_va[pc]
        if i.mnemonic.startswith("j"):
            todo.append(int(i.op_str, 16))
        if i.mnemonic not in ("ret", "jmp", "ud2", "int3"):
            todo.append(pc + i.size)
    return seen


def check(name, ctor, scan, tail, fold, emit=print):
    caller = body(ctor)
    live = reachable(caller)
    sites = [i.address for i in caller if i.address in live
             and i.mnemonic == "call" and i.op_str == hex(scan)]
    require(len(sites) == 1, "constructor edge")
    ins = body(scan)
    live = reachable(ins)
    at = {i.address: n for n, i in enumerate(ins)}
    refs = [(n, slot(i)) for n, i in enumerate(ins)
            if i.address in live and slot(i) in WRAPPERS]
    middle = ([NEXT, VALID, VALID, KEY, VALID] if name == "Es"
              else [VALID, VALID, NEXT, KEY])
    require([s for n, s in refs] == [OPTIONS, CREATE, SEEK, *middle, VALUE, DROP, FREE],
            "cursor slots")
    pos = {s: n for n, s in refs}
    for n, s in refs:
        require(ins[n].mnemonic == ("mov" if s == VALID and name != "Es"
                and n == pos[VALID] else "call"), "slot use")
    require(ins[pos[CREATE]-1].op_str == "rsi, rax" and
            ins[pos[CREATE]-2].op_str.endswith(" + 0x40]") and
            pos[CREATE] == pos[OPTIONS]+4, "DB and options")
    require(any(i.op_str == "r15, rax" for i in ins[pos[CREATE]:pos[SEEK]])
            and ins[pos[SEEK]-3].op_str == "rdi, rax", "cursor capture")
    saved = "r13" if name == "Ec" else "r12"
    require(ins[pos[OPTIONS]+1].op_str == f"{saved}, rax" and
            any(i.op_str == f"qword ptr [rsp + 0x30], {saved}"
                for i in ins[pos[CREATE]:pos[SEEK]]), "saved options")
    advance = ins[pos[NEXT]-1].address
    require(ins[pos[NEXT]-1].op_str == "rdi, r15", "advance")
    if name != "Es":
        require(ins[pos[VALID]].op_str.startswith("r14, ") and
                all(cs.x86.X86_REG_R14 not in i.regs_access()[1]
                    for i in ins[pos[VALID]+1:at[tail]]), "cached validity")
    guards = []
    for n, i in enumerate(ins[:at[tail]]):
        if i.mnemonic != "call" or i.address not in live:
            continue
        s = VALID if i.op_str == "r14" else slot(i)
        if s not in (VALID, KEY, VALUE):
            continue
        if i.op_str == "r14":
            require(name != "Es" and n > pos[VALID], "validity source")
        reg = "al" if s == VALID else "rax"
        test, branch = ins[n+1:n+3]
        require(ins[n-(1 if s == VALID else 2)].op_str == "rdi, r15"
                and test.mnemonic == "test" and test.op_str == f"{reg}, {reg}"
                and branch.mnemonic == "je", "cursor guard")
        guards.append((s, int(branch.op_str, 16)))
        emit(f" {i.address:x} {i.bytes.hex()} slot={s:x} {branch.address:x} "
             f"{branch.bytes.hex()} zero->{branch.op_str}")
    expected = [(VALID, tail)] * (2 if name == "Es" else 3)
    require(guards == expected + [(KEY, tail), (VALID, advance), (VALUE, advance)],
            "wrong cursor zero edge")
    t = at[tail]
    require([(i.mnemonic, i.op_str) for i in ins[t:t+3]] == [
        ("mov", "rcx, qword ptr [rsp + 0x20]"), ("test", "rcx, rcx"),
        ("mov", "r14, qword ptr [rsp + 0x38]")], "pending count")
    d = pos[DROP]
    require(ins[t+3].mnemonic == "je" and ins[t+3].op_str == hex(ins[d-5].address)
            and ins[d-4].op_str == "edx, 0x810" and ins[d-3].op_str == "rdi, r14"
            and ins[d-1].op_str == "rdi, r15" and pos[FREE] == d+2
            and ins[d+1].op_str == "rdi, qword ptr [rsp + 0x30]", "copy/drop")
    path = ins[t:d+3]
    require(all(i.address in live for i in path), "tail reachability")
    calls = [i for i in path if i.mnemonic == "call"]
    require([slot(i) or i.op_str for i in calls] ==
            [hex(fold), "rbx", "rbx", COPY, COPY, DROP, FREE], "tail calls")
    require([i.mnemonic for i in path if i.mnemonic.startswith("j")] == ["je", "jne"]
            and any(i.mnemonic == "mov" and slot(i) == COPY and i.op_str.startswith("rbx,")
                    for i in path if calls[0].address < i.address < calls[1].address),
            "merge control")
    back = next(i for i in path if i.mnemonic == "jne")
    require(calls[2].address < int(back.op_str, 16) < back.address < calls[3].address
            and int(back.op_str, 16) in at, "merge back edge")
    require(ins[d-5].mnemonic == "lea" and
            ins[d-5].op_str == ins[at[calls[1].address]-3].op_str,
            "copy accumulator source")
    emit(f"{name} ctor={ctor:x}@{sites[0]:x} scan={scan:x}..{index[scan][0]:x} "
         f"tail={tail:x} calls=" + " ".join(f"{i.address:x}" for i in calls))
    emit(" refs " + " ".join(f"{ins[n].address:x}->{s:x}" for n, s in refs))


if __name__ == "__main__":
    with open("artifacts/node/115/hl-node", "rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "digest")
        elf = ELFFile(f)
        section = elf.get_section_by_name(".text")
        code = bytearray(section.data())
        frame = elf.get_section_by_name(".eh_frame")
        frames = frame.data()
        rela = elf.get_section_by_name(".rela.dyn")
        rel = {va: (info, addend) for va, info, addend in
               struct.iter_unpack("<QQq", rela.data()) if va in WRAPPERS or va == COPY}
        info, addend = rel[COPY]
        require(info & 0xffffffff == 6 and addend == 0 and
                elf.get_section(rela["sh_link"]).get_symbol(info >> 32).name == "memcpy",
                "memcpy relocation")
    index = {}
    with Path("work/index/node-115-fde.tsv").open() as rows:
        next(rows)
        for row in rows:
            a, b, _, _, p, *_ = row.split()
            index[int(a, 16)] = int(b, 16), int(p, 16)
    print("RE-009 #3910 node115", SHA)
    for s, (target, offset) in WRAPPERS.items():
        require(rel[s] == (8, target), "relative relocation")
        wrapper = body(target)
        if offset is not None:
            require(any(i.mnemonic in ("call", "jmp") and
                        i.operands[0].type == X86_OP_MEM and
                        i.operands[0].mem.base == cs.x86.X86_REG_RAX and
                        i.operands[0].mem.disp == offset for i in wrapper),
                    "virtual dispatch")
        print(f"{s:x} -> {target:x}..{index[target][0]:x} virtual={offset}")
    for name, args in SCANS.items():
        check(name, *args)
    # Repoint Es null-value JE to the null-key exit, still a valid block.
    disp = 0x3d4a89a + 2 - section["sh_addr"]
    struct.pack_into("<i", code, disp, 0x3d4aafa - 0x3d4a8a0)
    try:
        check("Es", *SCANS["Es"], emit=lambda _: None)
    except ValueError as exc:
        require(str(exc) == "wrong cursor zero edge", "unexpected rejection")
        print("PASS rejected Es 3d4a89a -> 3d4aafa:", exc)
    else:
        raise AssertionError("accepted changed null-value branch")
