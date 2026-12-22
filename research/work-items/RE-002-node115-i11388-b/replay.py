# SPDX-License-Identifier: MIT
"""Static predicate and payload extraction. Only the independent Rust probe runs."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

assert __debug__
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
stream = node.open("rb")
elf = ELFFile(stream)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    return stream.read(size)


def rip(i):
    return i.address + i.size + i.disp


def fde(start, end, record):
    with open("work/index/node-115-fde.tsv") as rows:
        row, = (r.split() for r in rows if r.startswith(hex(start) + "\t"))
    assert row[:5] == [hex(start), hex(end), str(end-start), ".text", hex(record)]
    raw = read(record, 16)
    assert record + 8 + int.from_bytes(raw[8:12], "little", signed=True) == start
    assert int.from_bytes(raw[12:], "little") == end-start
    ins = list(md.disasm(read(start, end-start), start))
    assert ins[-1].address + ins[-1].size == end
    print("fde", hex(record), hex(start), hex(end), len(ins), "instructions")
    return {i.address: i for i in ins}


builder = fde(0x5bccf90, 0x5bcd9e5, 0x13c78e0)
body = fde(0x5bcd9f0, 0x5bce4c1, 0x13c7938)
call = builder[0x5bcd167]
assert call.mnemonic == "call" and rip(call) == 0x64ec230
rela = elf.get_section_by_name(".rela.dyn")
slots = {r["r_offset"]: r for r in rela.iter_relocations()
         if r["r_offset"] in (rip(call), 0x64dfb50)}
link = slots[rip(call)]
assert link["r_info_type"] == 8 and link["r_addend"] == min(body)
cmp_slot = slots[0x64dfb50]
assert cmp_slot["r_info_type"] == 6
assert elf.get_section(rela["sh_link"]).get_symbol(cmp_slot["r_info_sym"]).name == "memcmp"
print("builder call 5bcd167 -> RELATIVE 64ec230 -> 5bcd9f0, memcmp GLOB_DAT 64dfb50")


def match(ins, pc, *sequence):
    for expected in sequence:
        i = ins[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        assert actual == expected, (hex(pc), actual, expected)
        pc += i.size
    return pc


def payload(ins, dest, regs):
    data = {}
    for i in ins.values():
        if not (0x5bce291 <= i.address < 0x5bce46a and i.mnemonic == "movups"):
            continue
        if "[rip " in i.op_str:
            data[i.op_str.split(",")[0]] = read(rip(i), 16)
        elif "[rax +" in i.op_str and i.disp in (dest+1, dest+17):
            reg = i.op_str.split(", ")[1]
            assert reg == regs[(i.disp-dest-1)//16]
            data[i.disp] = data[reg]
    return (data[dest+1] + data[dest+17]).hex()


# key LEA, memcmp, equality, exhausted, stack spill, result load, field, halves
paths = [
    (0x5bcdb84, 0x5bcdbe6, 0x5bcdc47, 0x5bcdc2e, 0x50, 0x5bce3d9, 0x27c, ("xmm3","xmm4")),
    (0x5bcddd5, 0x5bcde36, 0x5bcde97, 0x5bcde7e, 0x48, 0x5bce42a, 0x2be, ("xmm2","xmm2")),
    (0x5bcdf29, 0x5bcdf86, 0x5bcdfe7, 0x5bcdfce, 0x18, 0x5bce451, 0x2df, ("xmm1","xmm0")),
    (0x5bce038, 0x5bce096, 0x5bce0fb, 0x5bce0e3, 8, 0x5bce46a, 0x30, None),
]


def extract(ins, path):
    lea, cmp_pc, hit, miss, spill, load, dest, regs = path
    keyreg, value, base = ("r12","r15","rdx") if regs else ("r15","r14","rbx")
    key = ins[lea]
    assert key.mnemonic == "lea" and key.op_str.startswith(keyreg + ", [rip -")
    length = ins[cmp_pc-19].operands[1].imm
    name = read(rip(key), length).decode("ascii")
    match(ins, cmp_pc-19, f"sub rbp, {length}", f"mov eax, {length}", "cmovae rdx, rax",
          "neg rbp", f"mov rdi, {keyreg}")
    assert ins[cmp_pc].mnemonic == "call" and rip(ins[cmp_pc]) == 0x64dfb50
    match(ins, cmp_pc+6, "cdqe", "test eax, eax", "cmovne rbp, rax", "test rbp, rbp",
          "sets cl", "setg al", "sub al, cl", f"add {value}, 0x38")
    match(ins, cmp_pc+43, "movzx eax, al", "test eax, eax", f"je {hit:#x}")
    branch = ins[hit+8]
    assert branch.mnemonic == "jne"
    active = branch.operands[0].imm
    match(ins, hit, f"mov rax, qword ptr [{value} - 8]", "cmp rax, 6")
    stack = f"qword ptr [rsp + {spill:#x}]" if regs else "qword ptr [rsp + 8]"
    match(ins, hit+10, f"mov {stack}, 0")
    match(ins, miss, f"jb {hit+10 if regs else 0x5bce1ab:#x}")
    tag = ins[active+3].operands[1].imm
    pc = match(ins, active, f"mov rcx, qword ptr [{value}]", f"cmp rax, {tag}", "sete al",
               f"mov {base}, qword ptr [rsp + 0x28]", f"cmp qword ptr [{base} + 0x310], rcx")
    test = ins[pc].mnemonic
    assert test in ("setae", "seta")
    tail = [] if regs else ["movzx eax, cl"]
    match(ins, pc, test+" cl", "and cl, al", *tail, f"mov {stack}, "+("rcx" if regs else "rax"))
    match(ins, load, f"mov rcx, {stack}", f"mov byte ptr [rax + {dest:#x}], cl" if regs
          else "mov qword ptr [rax + 0x30], rcx")
    if regs:
        data = payload(ins, dest, regs)
    else:
        match(ins, 0x5bce473, "mov qword ptr [rax + 0x38], 0")
        data = "0"
    return name, tag, test, data


match(body, 0x5bcda0d, "mov qword ptr [rsp + 0x28], rsi")
match(body, 0x5bce24c, "mov rax, qword ptr [rsp + 0x78]")
match(body, 0x5bcda01, "mov qword ptr [rsp + 0x78], rdi")
match(body, 0x5bce02f, "mov qword ptr [rsp + 8], 0")
rules = [extract(body, path) for path in paths]
for path, rule in zip(paths, rules):
    print(hex(path[0]), hex(path[2]), hex(path[5]), hex(path[6]), *rule)

keys = ("Shanghai", "Prague", "Amsterdam")
times = [0, 1, 2**63-1, 2**63, 2**64-2, 2**64-1]
rows = [(time, dict(zip(keys, zip(tags, starts))))
        for time in times
        for tags in itertools.product((0, 1, 2, 4, 5, 6), repeat=3)
        for starts in (times[:3], times[3:], [time]*3, [times[-1], 0, time])]
stdin = "".join(" ".join(map(str, [t, *itertools.chain.from_iterable(row.values())]))+"\n"
                for t, row in rows)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    binary = Path(tmp)/"genesis"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Clto=thin",
                    "-Coverflow-checks=yes", packet/"genesis.rs", "-o", binary], check=True)
    got = subprocess.check_output([binary], input=stdin, text=True).splitlines()


def differences(predicates):
    def field(rule, t, row):
        name, required, op, data = rule
        kind, start = row[name]
        passed = t >= start if op == "setae" else t > start
        return data if kind == required and passed else "-"
    wanted = [" ".join(field(r, t, row) for r in predicates) for t, row in rows]
    return sum(a != b for a, b in zip(wanted, got, strict=True))


assert differences(rules) == 0
print("Rust vs decoded predicates", len(rows), "rows, mismatches 0")
for pc in [0x5bcdcd1, 0x5bcdf11, 0x5bce012, 0x5bce134]:
    # Change unsigned >= to unsigned > in an isolated instruction buffer.
    raw = bytearray(body[pc].bytes)
    assert raw[1] == 0x93
    raw[1] ^= 4
    changed = dict(body)
    changed[pc], = md.disasm(raw, pc)
    count = differences([extract(changed, path) for path in paths])
    assert count > 0
    print(hex(pc), "seta mismatches", count)

for pc, index in [(0x5bce456, 2), (0x5bce473, 3)]:
    raw = bytearray(body[pc].bytes)
    raw[-1] ^= 1
    changed = dict(body)
    changed[pc], = md.disasm(raw, pc)
    try:
        extract(changed, paths[index])
    except AssertionError as error:
        assert error.args[0][0] == hex(pc)
        print(hex(pc), "rejected", *error.args[0][1:])
    else:
        raise AssertionError("corrupt store admitted")
