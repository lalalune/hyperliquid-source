"""Static #115 book-row to average-sample dataflow."""
import hashlib
import json
import platform
import re
import struct
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(target.read_bytes()).hexdigest() == sha
print(sha, platform.python_version(), cs.__version__, elftools.__version__)
elf = ELFFile(target.open("rb"))
section = elf.get_section_by_name(".text")
base, text = section["sh_addr"], section.data()
dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
# caller FDE -> first length load, batch call, stack Vec offset, state pointer offset
cases = {
    0x2bf2ed0: (0x2bf410a, 0x2bf42d6, 0xd0, 0x7c8),
    0x54cfa90: (0x54d0d5a, 0x54d0f22, 0x570, 0x1338),
    0x54d57b0: (0x54d6a48, 0x54d6bf9, 0x570, 0x7c8),
}
batch, price, malloc = 0x447f950, 0x38d26a0, 0x6355830
slots = {0x64e79e0: batch, 0x64e4e78: price, 0x64df480: malloc}
wanted = set(cases) | set(slots.values()) | {0x38b7320, 0x3d73330, 0x44e0810,
                                          0x3cd4600, 0x3f15ab0, 0x4525f90, 0x452aec0}
bounds = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    row = line.split()
    start = int(row[0], 16)
    if start in wanted:
        h = frames._parse_entry_at(int(row[4], 16) - eh.address).header
        end = int(row[1], 16)
        assert (h.initial_location, h.address_range) == (start, end - start)
        bounds[start] = end
assert bounds.keys() == wanted
print("decoded FDEs", len(bounds))


def body(start):
    end = bounds[start]
    code = {i.address: i for i in md.disasm(text[start-base:end-base], start)}
    assert sum(i.size for i in code.values()) == end - start
    return code


def relocations(records):
    found = {}
    for addr, info, value in struct.iter_unpack("<QQq", records):
        if addr in slots:
            assert addr not in found and info == 8 and value in bounds, "invalid RELATIVE"
            found[addr] = value
    return found


rela = elf.get_section_by_name(".rela.dyn").data()
got = relocations(rela)
assert got == slots
for addr, value in got.items():
    print("RELATIVE", hex(addr), "->", hex(value))
calls = [base + m.start() for m in re.finditer(b"\xff\x15", text)
         if base + m.start() + 6 + struct.unpack_from("<i", text, m.end())[0] == 0x64e79e0]
assert calls == [v[1] for v in cases.values()]


def witness(code, facts):
    for pc, expected in facts.items():
        i = code[pc]
        assert i.mnemonic + " " + i.op_str == expected, (hex(pc), i.op_str)


witness(body(price), {
    0x38d26a7: "mov rbx, rdi", 0x38d26aa: "lea rsi, [rdi + 0xa8]",
    0x38d26fb: "mov rbx, qword ptr [rbx + 0x108]",
    0x38d271b: "mov qword ptr [rax + r14*8], rbx", 0x38d272f: "call 0x452aec0",
    0x38d2734: "mov r14, rax", 0x38d2751: "test r14, r14",
    0x38d2754: "cmovne rbx, r14", 0x38d2758: "mov rax, rbx",
})
witness(body(batch), {
    0x447f963: "mov rax, qword ptr [rdx]", 0x447f96a: "mov rax, qword ptr [rdx + 8]",
    0x447f973: "mov r13, qword ptr [rdx + 0x10]", 0x447f97a: "je 0x447fa68",
    0x447f980: "mov r12, rdi", 0x447f9a0: "add rbp, 0x10",
    0x447f9ad: "mov r14, qword ptr [rbp]", 0x447f9b1: "mov rbx, qword ptr [rbp + 8]",
    0x447f9b5: "mov rax, qword ptr [r12 + 0x4c8]",
    0x447fa23: "lea rsi, [r12 + 0x238]", 0x447fa2b: "mov rdx, r14",
    0x447fa2e: "call 0x3cd4600", 0x447fa36: "call 0x3f15ab0",
    0x447fa55: "mov rdx, rbx", 0x447fa58: "mov rcx, r14", 0x447fa5b: "mov r8, r12",
    0x447fa5e: "call 0x4525f90", 0x447fa63: "jmp 0x447f9a0",
})

# Only interpret the caller slices. Opaque calls return distinct tags and
# invalidate caller-saved registers. Unknown input words get stable tags.
def replay(code, case, n, table):
    pc, stop, vec, field = case
    regs = {r: 0x1000000 * k for k, r in enumerate(
        "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15".split(), 1)}
    stack = regs["rsp"]
    rows, out = 0x30000000, 0x40000000
    mem = {}

    def store(addr, value, width=8):
        for k in range(width):
            mem[addr+k] = value >> (8*k) & 255

    def load(addr, width=8):
        if addr not in mem:
            store(addr, 0x50000000 + len(mem))
        return int.from_bytes(bytes(mem[addr+k] for k in range(width)), "little")

    for addr, value in table.items():
        store(addr, value)
    src = regs[code[pc].reg_name(code[pc].operands[1].mem.base)]
    store(src + 8, rows)
    store(src + 16, n)
    for k in range(n):
        store(rows + k*288 + 272, 0xabc00000000 + k)
    trace = []
    visits = []
    edges = []
    owner = now = state = None
    z = None

    def name(reg):
        r = i.reg_name(reg)
        return "r" + r[1:] if r.startswith("e") else r.removesuffix("d")

    def address(o):
        assert not o.mem.index
        return (after if name(o.mem.base) == "rip" else regs[name(o.mem.base)]) + o.mem.disp

    def get(o):
        if o.type == X86_OP_IMM:
            return o.imm
        if o.type == X86_OP_MEM:
            return load(address(o), o.size)
        assert o.type == X86_OP_REG
        return regs[name(o.reg)] & ((1 << (8*o.size)) - 1)

    for step in range(200):
        i = code[pc]
        after = pc + i.size
        nxt = after
        op, args = i.mnemonic, i.operands
        if op.endswith("nop") or (op == "xchg" and i.op_str == "ax, ax"):
            pass
        elif op in ("mov", "lea", "add", "shl", "dec"):
            dst = args[0]
            if op == "dec":
                value = get(dst) - 1
                z = value == 0
            elif op == "lea":
                value = address(args[1])
            else:
                value = get(args[1])
                if op == "add":
                    value += get(dst)
                    z = value == 0
                elif op == "shl":
                    value = get(dst) << value
                    z = value == 0
            if dst.type == X86_OP_MEM:
                store(address(dst), value, dst.size)
            else:
                regs[name(dst.reg)] = value
        elif op == "test":
            z = get(args[0]) & get(args[1]) == 0
        elif op == "cmp":
            assert args[1].mem.disp == field + 8
            state = address(args[1]) - field - 8
            z = None
        elif op in ("je", "jne", "jmp", "jae"):
            dest = get(args[0])
            assert dest in code
            edges.append((pc, dest))
            if op == "jae":
                assert state is not None and dest > stop  # assume in bounds
            elif op == "jmp" or (z is not None and z == (op == "je")):
                nxt = dest
            else:
                assert z is not None
        elif op == "call":
            callee = get(args[0])
            trace.append(callee)
            a, b, c = (regs.get(r) for r in ("rdi", "rsi", "rdx"))
            ret = None
            if pc == stop:
                assert callee == batch, "batch destination"
            if callee == malloc:
                assert a == n * 16
                ret = out
            elif callee == price:
                assert a == rows + len(visits)*288, "book input"
                ret = 0xdef00000000 + len(visits)
                visits.append(a)
            elif callee == 0x38b7320:
                owner = regs["r8"]
                assert a == owner + 0x1f8 and regs["rcx"] == owner + 0x4c8
                assert owner == load(state + field) + load(stack + (0x60 if vec == 0xd0 else 0x48))
                now = load(b, 12)
            elif pc == stop:
                assert trace == ([malloc] if n else []) + [price]*n + [
                    0x44e0810, 0x3d73330, 0x38b7320, batch]
                assert a == owner and load(b, 12) == now and c == stack + vec
                assert [load(c+j) for j in (0, 8, 16)] == [n, out if n else 8, n]
                for k in range(n):
                    assert load(out+16*k) == 0xabc00000000 + k, "asset source"
                    assert load(out+16*k+8) == 0xdef00000000 + k, "price source"
                return edges, b-stack
            else:
                assert callee in (0x44e0810, 0x3d73330), "helper destination"
            for r in "rax rcx rdx rdi rsi r8 r9 r10 r11".split():
                regs.pop(r, None)
            if ret is not None:
                regs["rax"] = ret
            z = None
        else:
            raise ValueError((hex(pc), op))
        pc = nxt
    raise ValueError("no batch call")


for start, case in cases.items():
    code = body(start)
    lo, call, vec, field = case
    for n in (0, 1, 3):
        edges, time = replay(code, case, n, got)
    back, = {(p, q) for p, q in edges if q < p}
    loop = text[back[1]-base:back[0]+code[back[0]].size-base]
    print(f"FDE {start:x}..{bounds[start]:x} slice {lo:x}..{call+6:x} "
          f"state+{field:x} time+{time:x} vec+{vec:x} n=0,1,3 PASS")
    print(f"loop {back[1]:x} {loop.hex()} call {call:x} {code[call].bytes.hex()}")

# Corrupt only private copies of ELF data records. Substitute another valid
# FDE so the parser still accepts it and the dataflow itself has to fail.
for slot, wrong, reason in [(0x64e79e0, price, "batch destination"),
                            (0x64e4e78, batch, "helper destination")]:
    record = struct.pack("<QQq", slot, 8, got[slot])
    assert rela.count(record) == 1
    bad = relocations(rela.replace(record, struct.pack("<QQq", slot, 8, wrong)))
    for start, case in cases.items():
        try:
            replay(body(start), case, 3, bad)
        except AssertionError as err:
            assert str(err) == reason, err
        else:
            raise AssertionError("accepted corrupt relocation")
    print(f"rejected RELATIVE {slot:x}->{wrong:x} 3/3 ({reason})")

# Recount the already registered child without modifying either side.
prior = Path(__file__).resolve().parent.parent / "RE-007-node115-risk-average-samples"
record, = json.loads((prior / "records.json").read_text())["records"]
built = (prior / "bodies.bin").read_bytes()
actual = text[batch-base:bounds[batch]-base]
assert hashlib.sha256(built).hexdigest() == record["source_body_sha256"]
assert len(actual) == len(built) == 360
diff = {k for k, (a, b) in enumerate(zip(actual, built)) if a != b}
fields = set()
for r in record["relocations"]:
    off = r["offset"]
    assert r["width"] == 4 and r["addend"] == -4 and r["kind"] in (4, 9)
    dest = batch + off + 4 + struct.unpack_from("<i", actual, off)[0]
    assert dest == int(r["resolved"], 16)
    fields.update(range(off, off + 4))
    print(f"child +{off:x} type={r['kind']} built={built[off:off+4].hex()} "
          f"target={actual[off:off+4].hex()} -> {dest:x}")
assert len(diff) == 23 and len(fields) == 24 and not diff - fields
print("registered child 337/360 equal raw, 23 differences in 24 field bytes, 0 outside")
