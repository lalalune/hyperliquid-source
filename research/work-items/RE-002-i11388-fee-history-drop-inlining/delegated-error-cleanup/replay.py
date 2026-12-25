"""MIT. RE-002 #11388. Compose constructor guard and inner payload dispatch."""
from pathlib import Path
import io
import contextlib
import runpy
import struct
import itertools

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as trace:
    base = runpy.run_path(str(here.parent / "poll-owner-transfer/replay.py"))
print(trace.getvalue().splitlines()[0])
p = base["p"]
frame, check, show = p["frame"], p["check"], p["show"]
ctor = frame(0x13c8a0c, 0x5bdbf30, 4239, 0x3fcd00)
inner = frame(0x13c8b70, 0x5bdd8a0, 388, 0x3fce94)
other = frame(0x1166968, 0x29ef330, 388, 0x24d1fc)
show(ctor, 0x5bdc8e1, 0x5bdc905)
show(inner, 0x5bdd8a0, 0x5bdd8e2)
show(inner, 0x5bdd982, 0x5bdd998)
for a, expected in [(0x5bdc8e1, "movzx eax, byte ptr [rbx]"), (0x5bdc8e4, "cmp rax, 0x24"),
                    (0x5bdc8e8, "ja 0x5bdc8fa"), (0x5bdc8f4, "bt rcx, rax"),
                    (0x5bdc8f8, "jb 0x5bdc902"), (0x5bdc8fa, "mov rdi, rbx"),
                    (0x5bdc8fd, "call 0x5bdd8a0")]:
    check(ctor, a, expected)


def table(body):
    start = min(body)
    check(body, start+5, "movzx eax, byte ptr [rdi]")
    check(body, start+8, "cmp rax, 0x23")
    check(body, start+12, f"ja {start+248:#x}")
    check(body, start+25, "movsxd rax, dword ptr [rcx + rax*4]")
    check(body, start+29, "add rax, rcx")
    check(body, start+32, "jmp rax")
    addr = start+25+body[start+18].disp
    raw = p["read"](addr, 144)
    offsets = [addr+d-start for d in struct.unpack("<36i", raw)]
    assert all(start+n in body for n in offsets)
    print(hex(addr), raw.hex(), offsets)
    return offsets


offsets = table(inner)
assert offsets == table(other)
slot = 0x5bdd8e2 + inner[0x5bdd8dc].disp
rel, = [r for r in p["elf"].get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_offset"] == slot]
print(hex(slot), rel.entry)
assert (slot, rel["r_info"], rel["r_addend"]) == (0x64df4a0, 8, 0x635de30)
mask = ctor[0x5bdc8ea].operands[1].imm


def walk(tag, a, b, bits=mask, entries=offsets, code=inner):
    if bits >> tag & 1:
        return "skip"
    pc = 0x5bdd8a0 + entries[tag]
    regs = {}
    payload = {8: a, 16: b, 24: 555}
    for _ in range(16):
        i = code[pc]
        pc += i.size
        if i.mnemonic == "ret":
            return "return"
        if i.mnemonic == "pop":
            assert i.op_str in ("rbx", "r14", "r15")
        elif i.mnemonic == "mov":
            dst, src = i.operands
            assert i.reg_name(src.mem.base) == "rdi" and not src.mem.index
            regs[i.reg_name(dst.reg)] = payload[src.mem.disp]
        elif i.mnemonic == "test":
            assert i.op_str == "rsi, rsi"
            zero = regs["rsi"] == 0
        elif i.mnemonic in ("je", "jne"):
            if zero == (i.mnemonic == "je"):
                pc = i.operands[0].imm
        elif i.mnemonic == "xor":
            assert i.op_str == "edx, edx"
            regs["rdx"] = 0
        else:
            assert i.mnemonic == "jmp"
            if i.address == 0x5bdd8dc:
                assert pc+i.disp == slot
                return "release {rdi} {rsi} {rdx}".format(**regs)
            pc = i.operands[0].imm
    raise AssertionError(pc)


samples = (0, 1, 1 << 63, (1 << 64)-1)
cases = list(itertools.product(range(37), samples, samples))
rows = base["build"](here / "cleanup.rs")
for case, row in zip(cases, rows, strict=True):
    assert walk(*case) == row
    if case[1:] == (1, 1 << 63):
        print(case[0], row)
print("matched", len(rows))
swapped = offsets.copy()
swapped[9], swapped[30] = swapped[30], swapped[9]
for change in (dict(bits=mask ^ 512), dict(entries=swapped)):
    print("rejected", next(iter(change)), next(c for c, r in zip(cases, rows) if walk(*c, **change) != r))
for addr, idx, value in [(0x5bdd982, -1, 8), (0x5bdd98f, -1, 16), (0x5bdd8cf, 0, 0x75)]:
    data = inner[addr].bytes.copy()
    data[idx] = value
    i, = p["decoder"].disasm(bytes(data), addr)
    assert i.size == inner[addr].size
    bad = {**inner, addr: i}
    try:
        assert all(walk(*c, code=bad) == r for c, r in zip(cases, rows))
    except AssertionError:
        print("rejected", hex(addr), data.hex())
    else:
        raise ValueError(addr)
