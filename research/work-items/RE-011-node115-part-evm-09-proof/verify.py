"""Offline differential check of the map value continuation, Linux #115."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import check_output
import csv
import sys

import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_OP_IMM
from elftools.elf.elffile import ELFFile

assert sys.flags.optimize == 0
packet = Path(__file__).parent
src = Path("src/node115-read-precompile-result/src")
work = Path("work/evm09")
work.mkdir(parents=True, exist_ok=True)
file = open("artifacts/node/115/hl-node", "rb")
digest = sha256(file.read()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(file)
sections = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".eh_frame")]


def read(a, n):
    for s in sections:
        off = a - s["sh_addr"]
        if 0 <= off <= s["sh_size"] - n:
            file.seek(s["sh_offset"] + off)
            return file.read(n)
    raise ValueError(hex(a))


visitor = 0x2692070
roots = {0x27b4150, 0x17b0ce0, visitor, 0x18e9330, 0x19abd80, 0x2692850, 0x2692a20}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="	"):
        a = int(row["start_va"], 16)
        if a not in roots:
            continue
        fde = int(row["fde_va"], 16)
        cie, delta, size = unpack("<IiI", read(fde + 4, 12))
        assert fde + 4 - cie == int(row["cie_va"], 16)
        assert fde + 8 + delta == a and a + size == int(row["end_va"], 16)
        raw = read(a, size)
        body = list(md.disasm(raw, a))
        assert sum(i.size for i in body) == size
        code.update((i.address, i) for i in body)
        print(f"FDE {a:x}+{size} insns={len(body)}")
        if a == visitor:
            assert sha256(raw).hexdigest() == "fda38b9832e0c0b72c7efb99d1c4afe85065cee956623a9c801e24fec332572a"
            inner = body

for site, target in [(0x27b42ad, 0x17b0ce0), (0x17b0d4a, visitor),
                     (0x2692087, 0x18e9330), (0x18e9751, 0x2692850),
                     (0x18e97db, 0x2692850), (0x18e9806, 0x2692a20),
                     (0x26920b8, 0x19abd80)]:
    i = code[site]
    assert i.mnemonic == "call" and i.operands[0].imm == target and target in code
    print(f"{site:x} {i.bytes.hex()} call {target:x}")
assert read(0x5f41a9, 20) == b"ReadPrecompileResult"
assert code[0x27b429f].disp + 0x27b42a6 == 0x5f41a9
assert code[0x27b42a6].disp + 0x27b42ad == 0x64373c8
table = 0x26920a7 + code[0x26920a0].disp
assert table == 0x5f2a08
branches = [table + x for x in unpack("<4i", read(table, 16))]
assert all(x in {i.address for i in inner} for x in branches)
print(f"table {table:x}", read(table, 16).hex(), *(hex(x) for x in branches))
for i in inner:
    if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
        assert i.operands[0].imm in {j.address for j in inner}
    if i.address in (0x2692096, 0x26920ae, 0x2692110, 0x269211a, 0x2692150,
                     0x2692162, 0x26921c0, 0x26921f4, 0x26921f6, 0x26921f9,
                     0x26921fc, 0x26921ff, 0x269220a, 0x2692251):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

# Follow the decoded post-key CFG. Only the low portions of partial
# registers are written, except that dword writes clear the high half.
aliases = {k: r for r, names in {
    "rax": ["al", "eax"], "rcx": ["cl", "ecx"], "rdx": ["dl", "edx"],
    "rsi": ["sil", "esi"]}.items() for k in names}
seen = set()


def trace(word, data):
    out, reader, stack, start = 100, 200, 300, 400
    regs = dict(rbx=out, r14=reader, rsp=stack, rip=0, rax=0, rcx=0, rdx=0, rsi=0)
    memory = {}

    def store(addr, size, val):
        memory.update(enumerate(val.to_bytes(size, "little"), addr))

    def load(addr, size):
        if table <= addr < table + 16:
            return int.from_bytes(read(addr, size), "little")
        return int.from_bytes(bytes(memory[addr+j] for j in range(size)), "little")

    def reg(num):
        name = i.reg_name(num)
        return aliases.get(name, name)

    def address(op):
        m = op.mem
        return regs[reg(m.base)] + m.disp + (regs[reg(m.index)] * m.scale if m.index else 0)

    def value(op):
        if op.type == X86_OP_MEM:
            return load(address(op), op.size)
        if op.type == X86_OP_REG:
            return regs[reg(op.reg)] % (1 << (8 * op.size))
        assert op.type == X86_OP_IMM
        return op.imm

    store(stack+8, 2, word)
    store(reader+16, 8, start)
    store(reader+24, 8, len(data))
    memory.update(enumerate(data, start))
    pc = 0x269208c
    for _ in range(70):
        seen.add(pc)
        i = code[pc]
        pc = regs["rip"] = pc + i.size
        m, ops = i.mnemonic, i.operands
        if m in ("call", "ret"):
            used = load(reader+16, 8) - start
            assert load(reader+24, 8) == len(data) - used
            if m == "call":
                assert value(ops[0]) == 0x19abd80 and regs["rsi"] == reader and regs["rdx"] == 0
                return used, "fields"
            tag = load(out, 8)
            if tag != 4:
                return used, str(tag)
            error = load(out+8, 1)
            assert load(out+16, 8) == 0x644b120
            if error == 0:
                return used, "4/0"
            assert error == 2
            marker = load(out+9, 1)
            # Only compact marker classes have a meaningful associated byte.
            suffix = f"/{load(out+10, 1)}" if marker in (0,128,144,160,224) else ""
            return used, f"4/2/{marker}{suffix}"
        if m == "pop":
            continue  # epilogue only
        dst = ops[0]
        if m.startswith("j"):
            if m == "jmp" or {"je": z, "jne": not z, "ja": not c and not z,
                              "jb": c, "jae": not c, "js": s, "jns": not s}[m]:
                pc = value(dst)
            continue
        if m in ("test", "cmp"):
            a, b = map(value, ops)
            diff = a-b if m == "cmp" else a & b
            z, c, s = diff == 0, m == "cmp" and a < b, bool(diff & (1 << (8*dst.size-1)))
            continue
        if m == "lea":
            v = address(ops[1])
        elif m in ("mov", "movzx", "movsxd"):
            v = value(ops[1])
            if m == "movsxd" and v >= 2**31:
                v -= 2**32
        elif m in ("inc", "dec"):
            v = value(dst) + (1 if m == "inc" else -1)
        else:
            a, b = map(value, ops)
            v = {"add": a+b, "and": a & b, "xor": a ^ b}[m]
        mask = (1 << (8*dst.size))-1
        if dst.type == X86_OP_MEM:
            store(address(dst), dst.size, v & mask)
        else:
            r = reg(dst.reg)
            regs[r] = (v & mask) | (regs[r] & ~mask if dst.size < 4 else 0)
    raise ValueError("no exit")


rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
obj, lib = work/"result.o", work/"libresult.rlib"
check_output(rust + ["--crate-name", "node115_read_precompile_result", "--crate-type=lib",
                     "-Clink-dead-code", f"--emit=obj={obj},link={lib}", src/"lib.rs"])
with obj.open("rb") as f:
    built = ELFFile(f)
    [(idx, section)] = [(j, sec) for j, sec in enumerate(built.iter_sections())
                        if sec.name.startswith(".text.") and "read_mapped_value" in sec.name]
    assert not any(sec["sh_type"] in ("SHT_REL", "SHT_RELA") and sec["sh_info"] == idx
                   for sec in built.iter_sections())
    assert not any(i.mnemonic == "call" for i in md.disasm(section.data(), 0))
    print("Rust read_mapped_value relocations=0 calls=0", section.data().hex())
check_output(rust + [packet/"probe.rs", "--extern", f"node115_read_precompile_result={lib}",
                     "-o", work/"probe"])
actual = check_output([work/"probe"])
expected = []
for tag in range(4):
    word = 9 + 256*tag
    for n in range(257):
        consumed, outcome = trace(word, bytes([n, 192, 126]) if n < 256 else b"")
        expected.append(f"{word} {n} {consumed} {outcome}" + chr(10))
        if tag == 1 and n in (128,191,192,193,255,256):
            print("control", expected[-1].strip())
assert actual == "".join(expected).encode()
print("matched", len(expected), "visited instructions", len(seen), "rows sha256", sha256(actual).hexdigest())
# Flip the nil payload's low bit, keeping the same key and suffix.
for tag in range(1, 4):
    assert trace(9 + 256*tag, b"\xc0\x7e") == (1, str(tag))
    assert trace(9 + 256*tag, b"\xc1\x7e") == (1, "4/2/193")
    assert trace(9 + 256*tag, b"") == (0, "4/0")
print("nil -> reserved mutation and truncation rejected for all 3 unit keys")
