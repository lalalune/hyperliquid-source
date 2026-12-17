"""RE-007 static row -> omh -> Main -> guard proof. Run from repository root."""
import hashlib
import io
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOOP, ROW, KEY, MAIN, GUARD = 0x226cbc0, 0x274fba0, 0x282fca0, 0x2bc2700, 0x2c7dea0
FRAMES = {
    LOOP: (0x10e73dc, 935), ROW: (0xd52328, 1868), KEY: (0xd5a244, 179),
    MAIN: (0xd841c4, 1844), GUARD: (0xd87cf4, 521),
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_target():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, "digest")
    elf = ELFFile(io.BytesIO(data))
    eh = elf.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh["sh_size"], eh["sh_addr"],
                           DWARFStructs(True, 32, 8), True)
    text = elf.get_section_by_name(".text")
    bodies = {}
    for start, (record, size) in FRAMES.items():
        fde = frames._parse_entry_at(record - eh["sh_addr"])
        check((fde["initial_location"], fde["address_range"]) == (start, size), "FDE")
        pos = start - text["sh_addr"]
        check(0 <= pos <= text["sh_size"] - size, "text bounds")
        off = text["sh_offset"] + pos
        bodies[start] = data[off:off + size]
        print(f"fde {record:x} [{start:x},{start+size:x}) {size}")
    witness = Path(__file__).resolve().parents[1] / "RE-007-node115-part-dex-registry-03-proof"
    check(bytes.fromhex((witness / "placed.hex").read_text()) == bodies[GUARD], "guard placement")
    return bodies


def successors(i):
    if i.address == 0x226cf62 and i.mnemonic == "call" and i.op_str == "0x63f0a50":
        return []  # Last instruction in the loop FDE. No in-frame continuation.
    if i.group(cs.CS_GRP_JUMP):
        check(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
        target = i.operands[0].imm
        if i.address == 0x282fcf3:
            check(target == MAIN, "tail target")
            return []
        if i.mnemonic == "jmp":
            return [target]
        return [target, i.address + i.size]
    return [] if i.mnemonic in ("ret", "ud2", "int3") else [i.address + i.size]


ALIASES = {name: group.split()[0] for group in (
    "rax eax ax ah al", "rbx ebx bx bh bl", "rcx ecx cx ch cl", "rdx edx dx dh dl",
    "rsi esi si sil", "rdi edi di dil", "rbp ebp bp bpl", "rsp esp sp spl",
    *(f"r{n} r{n}d r{n}w r{n}b" for n in range(8, 16)),
) for name in group.split()}


def transfer(i, state):
    # Only full-width copies, base+disp addresses and qword loads carry facts.
    # Invalidate partial writes as well, including aliases of saved registers.
    out = state.copy()
    for reg in i.regs_access()[1]:
        name = i.reg_name(reg)
        out.pop(ALIASES.get(name, name), None)
    if i.mnemonic == "call":
        return {k: v for k, v in out.items() if k in ("rbx", "rbp", "r12", "r13", "r14", "r15")}
    if i.mnemonic in ("mov", "lea"):
        dst, src = i.operands
        if dst.type == cs.CS_OP_REG and dst.size == 8:
            value = None
            if src.type == cs.CS_OP_REG:
                value = state.get(i.reg_name(src.reg))
            elif src.type == cs.CS_OP_MEM and not src.mem.index and not src.mem.segment:
                base = state.get(i.reg_name(src.mem.base))
                if base and base[0] == "row":
                    value = ("row" if i.mnemonic == "lea" else "qword", base[1] + src.mem.disp)
            if value:
                out[i.reg_name(dst.reg)] = value
    return out


def flow(start, body, entry):
    ins = {i.address: i for i in MD.disasm(body, start)}
    check(sum(i.size for i in ins.values()) == len(body), "decode")
    states, todo = {start: entry}, [start]
    while todo:
        pc = todo.pop()
        i = ins[pc]
        out = transfer(i, states[pc])
        for dest in successors(i):
            check(dest in ins, f"branch {pc:x}->{dest:x}")
            old = states.get(dest)
            merged = out if old is None else {k: v for k, v in old.items() if out.get(k) == v}
            if merged != old:
                states[dest] = merged
                todo.append(dest)
    return {pc: ins[pc] for pc in states}, states


def reaches(code, start, end, avoid=None):
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc == avoid or pc in seen:
            continue
        if pc == end:
            return True
        seen.add(pc)
        todo.extend(successors(code[pc]))
    return False


def verify(bodies, verbose=False):
    writer = ("writer", 0)
    entry = {}
    code, facts = {}, {}
    for start, site, target in [(LOOP, 0x226ce1b, ROW), (ROW, 0x2750112, KEY),
                                (KEY, 0x282fcf3, MAIN), (MAIN, 0x2bc2864, GUARD),
                                (GUARD, 0x2c7df3e, 0x25e9f10)]:
        ins, states = flow(start, bodies[start], entry)
        code.update(ins)
        facts.update(states)
        if verbose:
            print(f"{start:x} reachable {len(ins)} instructions")
        edge = ins[site]
        check(edge.mnemonic == ("jmp" if start == KEY else "call") and
              edge.operands[0].type == cs.CS_OP_IMM and edge.operands[0].imm == target,
              f"edge {site:x}")
        if start == LOOP:
            entry = {"rsi": ("row", 0), "rdx": writer}
        else:
            entry = {r: states[site][r] for r in ("rsi", "rdx") if r in states[site]}
    for site, offset in [(0x2c7df3e, 0x3c8), (0x2c7dfae, 0x3c0)]:
        check(facts[site].get("rsi") == writer, "writer provenance")
        check(facts[site].get("rdx") == ("qword", offset), f"row source {site:x}")
    expected = {
        0x226cc00: "mov r14, qword ptr [r8 + 8]",
        0x226cc08: "imul rbp, rdx, 0x510",
        0x226ce15: "mov rsi, r14", 0x226ce18: "mov rdx, r15",
        0x226ce43: "add r14, 0x510", 0x226ce59: "jne 0x226ce10",
        0x282fca8: "cmp byte ptr [rsi + 0x1b], 1", 0x282fcac: "jne 0x282fce8",
        0x282fcbe: "mov byte ptr [r8 + rsi], 0xa3",
        0x282fcd3: "mov byte ptr [r8 + rsi + 2], 0x68",
        0x282fcd9: "mov word ptr [r8 + rsi], 0x6f6d",
        0x2bc2717: "movabs rbp, 0x8000000000000004", 0x2bc2721: "lea r13, [rbp - 4]",
        0x2bc2725: "cmp qword ptr [rsi], r13", 0x2bc2728: "jne 0x2bc28bd",
        0x2bc2775: "mov dword ptr [rcx + rsi], 0x6e69614d",
        0x2c7dfae: "call 0x25e9f10",
    }
    for pc, want in expected.items():
        i = code[pc]
        check(i.mnemonic + " " + i.op_str == want, f"instruction {pc:x} {i.mnemonic} {i.op_str}")
    check(reaches(code, 0x226ce20, 0x226ce1b) and
          not reaches(code, 0x226ce20, 0x226ce1b, 0x226ce43), "row stride")
    check(not reaches(code, MAIN, 0x2bc2864, 0x2bc2775) and
          not reaches(code, 0x2bc28bd, 0x2bc2864), "Main selector")
    check(not reaches(code, GUARD, 0x2c7dfae, 0x2c7df3e), "write order")
    for store in (0x282fcbe, 0x282fcd3, 0x282fcd9):
        check(not reaches(code, 0x282fcae, 0x282fcf3, store) and
              not reaches(code, 0x282fce8, store), "key branch")
    if verbose:
        for pc in sorted(set(expected) | {
            0x226ce1b, 0x274fbae, 0x274fbb1, 0x2750105, 0x275010f, 0x2750112,
            0x282fce8, 0x282fceb, 0x282fcf3, 0x2bc2711, 0x2bc2806, 0x2bc2861,
            0x2bc2864, 0x2c7deaf, 0x2c7dee1, 0x2c7df3e, 0x2c7dfa5,
        }):
            i = code[pc]
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        for pc in (0x2c7df3e, 0x2c7dfae):
            print(f"{pc:x} writer unchanged, qword row+{facts[pc]['rdx'][1]:#x}")


if __name__ == "__main__":
    print("RE-007 #3920 node115", SHA, sys.version.split()[0], cs.__version__, elftools.__version__)
    original = read_target()
    verify(original, True)
    for start, pc, reason in [(LOOP, 0x226ce46, "instruction 226ce43"),
                              (ROW, 0x2750108, "row source 2c7df3e"),
                              (KEY, 0x282fcf4, "tail target"),
                              (KEY, 0x282fcde, "instruction 282fcd9")]:
        altered = bytearray(original[start])
        altered[pc - start] ^= 1
        try:
            verify({**original, start: bytes(altered)})
        except ValueError as exc:
            check(str(exc).startswith(reason), str(exc))
            print(f"rejected xor 1 at {pc:x}: {exc}")
        else:
            raise ValueError("accepted mutation")
