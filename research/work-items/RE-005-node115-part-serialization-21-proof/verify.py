"""RE-005 #3907. Static data flow from #115 collector entry to first call."""
import csv
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "serialization-rmp-newtype-forward-115"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MASK = (1 << 64) - 1
MAX = (1 << 32) - 1
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def rows(path):
    with path.open() as f:
        yield from csv.DictReader(f, delimiter="\t")


def read(section, address, size):
    offset = address - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - size
    section.stream.seek(section["sh_offset"] + offset)
    return section.stream.read(size)


def body(elf, index, start, end):
    # Check the actual pcrel sdata4 FDE start and range behind the index.
    loc, cie, limit = index[start]
    size, back, delta, span = struct.unpack("<IIiI", read(elf.get_section_by_name(".eh_frame"), loc, 16))
    assert size >= 12 and loc + 4 - back == cie
    assert loc + 8 + delta == start and start + span == end == limit
    data = read(elf.get_section_by_name(".text"), start, span)
    code = list(md.disasm(data, start))
    assert sum(i.size for i in code) == span
    return code


def path(code, words):
    # Slice on the record pointer, integer registers, and ZF. Stack copies
    # do not feed the decision. No target instruction is run.
    reg = {"rdx": 0x1000, "rdi": 0, "rsi": 0, "rsp": 0x8000}
    ip = min(code)
    zero = None
    for _ in range(80):
        ins = code[ip]
        ip += ins.size
        op, args = ins.mnemonic, ins.operands

        def value(arg):
            if arg.type == cs.CS_OP_IMM:
                return arg.imm & MASK
            if arg.type == cs.CS_OP_REG:
                return reg[ins.reg_name(arg.reg)]
            m = arg.mem
            assert not m.index and reg[ins.reg_name(m.base)] == 0x1000
            assert m.disp % 8 == 0 and 0 <= m.disp <= 64
            return words[m.disp // 8] & ((1 << (arg.size * 8)) - 1)

        if op == "call":
            if args[0].type == cs.CS_OP_IMM:
                assert value(args[0]) in {0x25e7940, 0x25e7c10, 0x3d50270, 0x3d50540,
                                          0x57ceba0, 0x57cee80}
                return str(reg["rdx"])
            assert reg["edi"] == 128
            assert ins.reg_name(args[0].mem.base) == "rip"
            assert ip + args[0].mem.disp == 0x64df480
            return "buffer"
        if op in ("jmp", "jne"):
            assert zero is not None
            if op == "jmp" or not zero:
                ip = value(args[0])
        elif op == "cmp":
            zero = value(args[0]) == value(args[1])
        elif op in ("push", "movups", "lea"):
            assert op != "lea" or ins.op_str.startswith("rdi, [rsp")
        elif args[0].type == cs.CS_OP_MEM:
            assert op == "mov" and ins.reg_name(args[0].mem.base) == "rsp"
        else:
            dst = ins.reg_name(args[0].reg)
            rhs = value(args[1])
            if op in ("mov", "movabs"):
                reg[dst] = rhs
            else:
                lhs = reg[dst]
                result = {"sub": lambda: lhs - rhs, "shr": lambda: lhs >> rhs,
                          "add": lambda: lhs + rhs, "imul": lambda: lhs * rhs}[op]()
                reg[dst] = result & MASK
                zero = None if op == "imul" else reg[dst] == 0
    raise AssertionError("no call reached")


def cases(stride):
    if isinstance(stride, bool) or stride <= 0:
        raise ValueError("cases stride must be positive: %r" % (stride,))
    for n in (0, 1, MAX - 1, MAX, MAX + 1, MAX + 2):
        yield [1, 0, 8, 0, 1, 0, 8, 0, n]
        # Cross address zero in the first slice. Split across the u32 limit.
        first = min(1, n)
        yield [2, MASK - 7, (MASK - 7 + first * stride) & MASK, 8, 8 + (n - first) * stride]
    yield [0] * 9
    for span in (stride - 1, stride + 1, MASK):
        yield [2, 0, span, 8, 8]


def run():
    rust = ["rustc", "+1.95.0"]
    print("RE-005 #3907 node115", SHA, "capstone", cs.__version__, "elftools", elftools.__version__)
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    bodies = [r for r in rows(BASE / "bodies.tsv") if r["family"] == "seq"]
    assert len({r["inner"] for r in bodies}) == len(bodies) == 29
    wanted = {r[k] for r in bodies for k in ("body", "inner")}
    index = {int(r["start_va"], 16): tuple(int(r[k], 16) for k in ("fde_va", "cie_va", "end_va"))
             for r in rows(Path("work/index/node-115-fde.tsv")) if r["start_va"] in wanted}
    samples = list(rows(BASE / "cases-sample.tsv"))
    inputs, expected = [], []
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == SHA
        f.seek(0)
        elf = ELFFile(f)
        for row in bodies:
            a, b, c, d, stride = (int(row[k], 16) for k in
                                  ("body", "fde_end", "inner", "inner_fde_end", "element_or_fields"))
            call, = [i for i in body(elf, index, a, b) if i.mnemonic == "call"]
            assert call.op_str == hex(c)
            code = {i.address: i for i in body(elf, index, c, d)}
            split = next(i for i in code.values() if i.mnemonic == "shr" and i.op_str == "rcx, 0x20")
            print(f"{a:#x} call@{call.address:#x}->{c:#x} stride={stride} split={split.address:#x}")
            if c == 0x22402e0:
                for i in code.values():
                    if 0x22402fa <= i.address <= 0x2240340 or 0x224037f <= i.address <= 0x2240389 or 0x22403a9 <= i.address <= 0x22403b3:
                        print(f"  {i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
            records = [[int(x, 16) for x in r["inner_args"].split(",")]
                       for r in samples if r["body"] == row["body"]]
            assert len(records) == 50
            records.extend(cases(stride))
            for record in records:
                inputs.append(" ".join(map(str, [stride] + record)))
                expected.append(path(code, record + [MASK] * (9 - len(record))))
            # Flip the actual shift immediate from 32 to 33, then re-decode.
            bad = bytearray(split.bytes)
            bad[-1] ^= 1
            mutant = code.copy()
            mutant[split.address], = md.disasm(bytes(bad), split.address)
            boundary = [1, 0, 8, 0, 1, 0, 8, 0, MAX + 1]
            assert path(code, boundary) == "buffer" and path(mutant, boundary) == str(MAX + 1)

    with tempfile.TemporaryDirectory(dir="work") as folder:
        lib = str(Path(folder) / "libring.rlib")
        exe = str(Path(folder) / "compare")
        flags = rust + ["--edition=2021", "-O"]
        subprocess.run(flags + ["--crate-type=rlib", "--crate-name=ring",
                                "src/node115-rmp-ring-slices/src/lib.rs", "-o", lib], check=True)
        subprocess.run(flags + [HERE / "compare.rs", "--extern", "ring=" + lib, "-o", exe], check=True)
        got = subprocess.check_output([exe], input="\n".join(inputs) + "\n", text=True).splitlines()
    assert len(got) == len(expected)
    for n, (actual, want) in enumerate(zip(got, expected)):
        assert actual == want, (n, inputs[n], actual, want)
    print(f"{len(got)} matched, {expected.count('buffer')} buffered, 29/29 shift corruptions detected")


if __name__ == "__main__":
    run()
