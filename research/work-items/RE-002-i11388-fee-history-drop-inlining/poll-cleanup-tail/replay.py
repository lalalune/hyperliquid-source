"""MIT. Static #115 cleanup CFG comparison. Run from project root."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    p = runpy.run_path(str(here.parent / "error-dispatch/replay.py"))
print(*log.getvalue().splitlines()[:2], sep="\n")
body = p["poll"]
p["show"](body, 0x2a2197c, 0x2a21989)
p["check"](body, 0x2a2197c, "mov r13, qword ptr [rsp + 8]")
p["check"](body, 0x2a21981, "mov r14, r15")
p["check"](body, 0x2a21984, "jmp 0x2a21ac8")
p["show"](body, 0x2a21ac8, 0x2a21c61)
slot, = [r for r in p["elf"].get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_offset"] == 0x64df4a0]
print(slot.entry)
assert (slot["r_info"], slot["r_addend"]) == (8, 0x635de30)

# Symbolic pointer tokens identify the source field, never dereferenced.
flags_at = [0x2e9, 0x2ea, 0x2eb, 0x2ec, 0x2ed, 0x2ee, 0x2f2, 0x2f1]
counts_at = [0x110, 0xf8, 0xe0, 0xc8, 0xa8, 0x1d0, 0x10]
high = 1 << 63
mask = high * 2 - 1


def trace(code, flags, counts, visited):
    fields = {a: (flags >> i) & 1 for i, a in enumerate(flags_at)}
    mem = {}
    for i, (a, n) in enumerate(zip(counts_at, counts)):
        reg = "rsp" if i == 5 else "r13"
        mem[reg, a] = n
        mem[reg, a + (32 if i == 5 else 8)] = f"free{i}"
    regs = {"rbx": "owner", "r14": "resume"}
    pc = 0x2a21ac8
    events = []
    for _ in range(100):
        visited.add(pc)
        ins = code[pc]
        pc += ins.size
        op = ins.mnemonic
        x = ins.operands[0]
        if op == "cmp":
            assert ins.reg_name(x.mem.base) == "r13" and ins.operands[1].imm == 0
            value = fields[x.mem.disp]
        elif op == "test":
            assert ins.op_str in ("rsi, rsi", "rax, rax")
            value = regs[ins.reg_name(x.reg)]
        elif op in ("je", "jle"):
            if value == 0 or (op == "jle" and value >= high):
                pc = x.imm
        elif op == "mov":
            y = ins.operands[1]
            if x.type == 3:
                assert ins.reg_name(x.mem.base) == "r13" and x.size == 1 and y.type == 2
                fields[x.mem.disp] = y.imm
                events.append(f"{x.mem.disp:x}={y.imm}")
            elif y.type == 3:
                regs[ins.reg_name(x.reg)] = mem[ins.reg_name(y.mem.base), y.mem.disp]
            else:
                regs[ins.reg_name(x.reg)] = regs[ins.reg_name(y.reg)]
        elif op == "lea" and ins.op_str == "rdi, [r13 + 0x128]":
            regs["rdi"] = "field128"
        elif op == "lea" and ins.op_str in ("rax, [rax*2]", "rax, [rax]"):
            regs["rax"] = (regs["rax"] * ins.operands[1].mem.scale) & mask
        elif op == "shl":
            assert ins.reg_name(x.reg) == "rsi"
            regs["rsi"] = (regs["rsi"] << ins.operands[1].imm) & mask
        elif op == "xor" and ins.op_str == "edx, edx":
            regs["rdx"] = 0
        elif op == "call":
            if x.type == 3:
                assert ins.reg_name(x.mem.base) == "rip" and pc+x.mem.disp == 0x64df4a0
                assert regs["rdx"] == 0
                events.append(f'{regs["rdi"]}:{regs["rsi"]}')
            else:
                name = {0x29f1000: "field128", 0x29eaf30: "owner", 0x63f0a50: "resume"}[x.imm]
                assert regs["rdi"] == name
                events.append(name)
                if name == "resume":
                    return " ".join(events)
            regs = {k: regs[k] for k in ("rbx", "r14")}
        else:
            raise ValueError((op, ins.op_str))
    raise AssertionError("no terminal call")


cases = [(flags, [n]*7) for flags in range(256)
         for n in (0, 1, 3, high//8, high//4, high-1, high, high+1, mask)]
cases.extend((255, list(range(1, 8))[:i]+[0]+list(range(1, 8))[i+1:]) for i in range(7))
data = "".join(" ".join(map(str, [f]+c))+"\n" for f, c in cases)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = str(Path(tmp) / "tail")
    subprocess.run(["rustc", "+1.95.0", "-O", str(here/"tail.rs"), "-o", exe], check=True)
    lines = subprocess.check_output([exe], input=data, text=True).splitlines()
assert len(lines) == len(cases)
seen = set()
for (f, counts), expected in zip(cases, lines):
    actual = trace(body, f, counts, seen)
    assert actual == expected, (f, counts, actual, expected)
    if f == 255 and counts[0] in (0, 1, high, high+1):
        print(f, counts, actual)
assert seen == {a for a in body if 0x2a21ac8 <= a < 0x2a21c61}
print("PASS", len(lines), "cases", len(seen), "instructions reached")


def control(addr, index, byte):
    changed = bytearray(body[addr].bytes)
    changed[index] = byte
    ins, = p["decoder"].disasm(bytes(changed), addr)
    mutated = {**body, addr: ins}
    for (f, counts), expected in zip(cases, lines):
        if trace(mutated, f, counts, set()) != expected:
            print("rejected", hex(addr), ins.mnemonic, ins.op_str, f, counts)
            return
    raise AssertionError(hex(addr))


control(0x2a21bbe, 0, 0x74)
control(0x2a21b34, -1, 3)
control(0x2a21bfd, 3, 5)
control(0x2a21c51, -1, 1)
