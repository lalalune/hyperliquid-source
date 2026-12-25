"""MIT. Static projection of dynamic drop and exception paths, RE-002 #11388."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    packet = runpy.run_path(str(here.parent / "nested-payload/replay.py"))
p = packet["parent"]
print("RE-002 #11388 #115", p["digest"])
read, elf = p["read"], p["elf"]
code = packet["code"]
for lo, hi in [(0x29ef3a7, 0x29ef3c2), (0x29ef428, 0x29ef470),
               (0x29ef47d, 0x29ef4b4), (0x29f1c79, 0x29f1cf2)]:
    p["show"](code, lo, hi)
nested = p["sites"](0x24d658, 0x29f1c10, packet["inner"], 255)
pads = {}
for call, rows in [(0x29ef3be, p["inner"]), (0x29ef43b, p["inner"]), (0x29f1c8c, nested)]:
    landing, action = p["route"](rows, code, call)
    assert action == 0 and landing
    pads[call] = landing
assert pads[0x29f1c8c] == 0x29f1cbd


def relocation(section, slot):
    sec = elf.get_section_by_name(section)
    raw = sec.data()
    matches = [off for off in range(0, len(raw), 24)
               if struct.unpack_from("<Q", raw, off)[0] == slot]
    off, = matches
    print(section, hex(sec["sh_addr"]+off), raw[off:off+24].hex())
    return struct.unpack_from("<Qq", raw, off+8)


assert relocation(".rela.dyn", 0x64df4a0) == (8, 0x635de30)
plt = 0x63f0a50
stub, = p["decoder"].disasm(read(plt, 6), plt)
assert stub.mnemonic == "jmp" and stub.op_str.startswith("qword ptr [rip + ")
slot = plt+stub.size+stub.disp
info, addend = relocation(".rela.plt", slot)
assert info & 0xffffffff == 7 and addend == 0
name = elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name
assert name == "_Unwind_Resume"
print(hex(plt), stub.bytes.hex(), hex(slot), name)

# (entry, payload displacement relative to current RDI)
entries = [(0x29ef3a7, 24), (0x29ef428, 8), (0x29f1c79, 8)]


def trace(ins, pc, offset, mode, size, align):
    data, table, callback, exception = 200, 300, 400, 500
    memory = {100+offset: data, 108+offset: table, table: 0 if mode == "absent" else callback,
              table+8: size, table+16: align}
    regs = {"rdi": 100}
    events = []
    visited = set()
    while pc not in visited:
        visited.add(pc)
        i = ins[pc]
        pc += i.size
        op = i.mnemonic
        args = i.op_str.replace("edx", "rdx").replace("ecx", "rcx").split(", ")
        dst = args[0]
        if op == "mov":
            if "[" in args[1]:
                m = i.operands[1].mem
                regs[dst] = memory[regs[i.reg_name(m.base)]+m.disp]
            else:
                regs[dst] = regs[args[1]]
        elif op == "test":
            zero = regs[dst] & regs[args[1]] == 0
        elif op == "je":
            if zero:
                pc = int(dst, 0)
        elif op == "cmp":
            a = regs[dst]
            b = regs[args[1]] if args[1] in regs else int(args[1], 0)
        elif op in ("cmova", "cmovae"):
            if (a > b if op == "cmova" else a >= b):
                regs[dst] = regs[args[1]]
        elif op == "tzcnt":
            x = regs[args[1]]
            regs[dst] = (x & -x).bit_length()-1
        elif op == "xor":
            assert args[1] == dst
            regs[dst] = 0
        elif op == "pop":
            regs.pop(dst, None)
        elif op == "ret":
            events.append("return")
            break
        elif op == "call" and dst == "rax":
            assert regs["rax"] == callback and regs["rdi"] == data
            events.append("drop")
            regs = {k: v for k, v in regs.items() if k in ("r14", "r15", "rbx")}
            if mode == "throw":
                regs["rax"] = exception
                pc = pads[i.address]
        elif op in ("jmp", "call") and "[rip" in dst:
            assert pc+i.disp == 0x64df4a0 and regs["rdi"] == data
            events.append("release(%d,%d)" % (regs["rsi"], regs["rdx"]))
            if op == "jmp":
                events.append("return")
                break
            regs = {k: v for k, v in regs.items() if k in ("r14", "r15", "rbx")}
        elif op == "jmp":
            pc = int(dst, 0)
        elif op == "call":
            assert int(dst, 0) == plt and regs["rdi"] == exception
            events.append("resume")
            break
        else:
            raise ValueError(i.op_str)
    return "/".join(events), visited


print(subprocess.check_output(["rustc", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    builds = []
    for n in range(2):
        exe = Path(tmp)/str(n)
        subprocess.run(["rustc", "--edition=2021", "-O", str(here/"model.rs"), "-o", exe], check=True)
        builds.append((exe.read_bytes(), subprocess.check_output([exe], text=True)))
    assert builds[0] == builds[1]
    rows = builds[0][1].splitlines()
assert len(rows) == 297 and len(set(rows)) == 297
print("two identical builds", hashlib.sha256(builds[0][1].encode()).hexdigest())


def compare(ins):
    seen = set()
    for row in rows:
        mode, size, align, expected = row.split()
        for entry, offset in entries:
            actual, path = trace(ins, entry, offset, mode, int(size), int(align))
            assert actual == expected, (hex(entry), row, actual)
            seen.update(path)
    return seen


visited = compare(code)
print(*rows, sep="\n")
print("passed", len(rows)*len(entries), "visited", *map(hex, sorted(visited)))
for va, off, bit in [(0x29ef458, 1, 4), (0x29f1cda, 3, 16),
                     (0x29ef4a6, 2, 8), (0x29f1ced, 1, 1)]:
    raw = bytearray(code[va].bytes)
    raw[off] ^= bit
    changed, = p["decoder"].disasm(bytes(raw), va)
    p["reject"](hex(va)+" "+raw.hex(), compare, code | {va: changed})
