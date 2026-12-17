"""Static #115 special builder comparison. Run from repository root."""
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
P = Path(__file__).resolve().parent
S = Path("src/node115-snapshot-selectors")
MASK = (1 << 64) - 1
SPECIAL = (1 << 63) + 1
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(start, end, fde):
    # CIE zPLR, last augmentation byte 1b = PC-relative signed dword.
    _, back, delta, length = struct.unpack_from("<IIiI", raw, fde)
    cie = fde + 4 - back
    assert raw[cie+4:cie+25].hex() == "00000000017a504c5200017810079b11244b051b1b"
    assert (fde + 8 + delta, length) == (start, end - start)
    data = raw[start-bias:end-bias]
    code = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in code.values()) == length
    print(f"FDE {fde:x} [{start:x},{end:x}) {len(code)} instructions {sha(data)}")
    return code


def show(i):
    print(f"{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())


def extract(wrapper, wf, base, bf, producer):
    caller = decode(wrapper, wrapper + 521, wf)
    for k in (0x23, 0x2d, 0x30, 0x33, 0x90, 0x9a, 0x9d, 0xa0, 0xa7, 0xcd):
        show(caller[wrapper+k])
    for k in (0x23, 0x90):
        assert caller[wrapper+k].op_str == "rax, 0x8000000000000000"
        assert caller[wrapper+k+10].mnemonic == "inc"
        assert caller[wrapper+k+13].op_str == "qword ptr [rdi], rax"
    assert caller[wrapper+0x33].mnemonic == "je"
    assert caller[wrapper+0x33].op_str == hex(wrapper+0xa2)
    assert caller[wrapper+0xa0].mnemonic == "jne"
    load, call = caller[wrapper+0xa7], caller[wrapper+0xcd]
    assert load.op_str.startswith("xmm0, xmmword ptr [rsi + ")
    assert (call.mnemonic, call.op_str) == ("call", hex(base))
    code = decode(base, base + 779, bf)
    assert code[base+0x98].op_str == "rdi, [rsp + 0x70]"
    assert code[base+0xb1].mnemonic == "call"
    assert code[base+0xb1].op_str == hex(producer)
    for a, i in code.items():
        if 0x94 <= a-base < 0x110 or 0x295 <= a-base < 0x2b1:
            show(i)
    assert code[base+0x2ac].op_str == hex(base+0x110)
    assert code[base+0x105].mnemonic == "ud2"
    return load.disp, base, code


def trace(owner, case):
    """Interpret the selected basic blocks over synthetic qwords, stopping at calls."""
    offset, base, code = owner
    _, selector, head, count, first, link, second = case
    if selector != SPECIAL:
        return "other"
    stack = 0x8000
    mem = {stack+0x68: head, stack+0x78: count,
           0x1010: first, 0x1018: link, 0x2010: second, 0x2018: 0}
    regs = {"rsp": stack}
    reads = []
    pc = base + 0xba
    for _ in range(128):
        if pc == base + 0x110:
            result = "skip"
            break
        i = code[pc]
        pc += i.size
        regs["rip"] = pc
        op = i.mnemonic
        args = i.operands
        if op == "nop":
            continue
        dst = args[0]

        def address(arg):
            m = arg.mem
            assert not m.index and not m.segment
            return regs[i.reg_name(m.base)] + m.disp

        def value(arg):
            if arg.type == cs.CS_OP_IMM:
                return arg.imm
            if arg.type == cs.CS_OP_REG:
                return regs[i.reg_name(arg.reg)]
            addr = address(arg)
            assert arg.size == 8
            if addr < stack:
                reads.append(addr)
            return mem[addr]

        if op in ("jb", "je", "jae", "jne"):
            if {"jb": carry, "je": zero, "jae": not carry, "jne": not zero}[op]:
                pc = value(dst)
        elif op == "call":
            if dst.type == cs.CS_OP_IMM:
                assert regs["rdi"] == stack+0x28 and regs["rsi"] == 0
                result = (f"reserve {value(dst):x} {regs['rdx']} "
                          f"{regs['rcx']} {regs['r8']}")
            else:
                result = f"overflow {regs['rdi']:x} {address(dst):x}"
            break
        elif op == "test":
            zero = value(dst) & value(args[1]) == 0
            carry = False
        elif dst.type == cs.CS_OP_MEM:
            assert op == "mov" and dst.size == 8
            mem[address(dst)] = value(args[1])
        else:
            name = i.reg_name(dst.reg)
            name = {"edx": "rdx", "ecx": "rcx", "esi": "rsi", "r8d": "r8"}.get(name, name)
            if op == "xor":
                assert dst.reg == args[1].reg
                regs[name], carry, zero = 0, False, True
            elif op == "lea":
                regs[name] = address(args[1])
            elif op == "mov":
                regs[name] = value(args[1])
            else:
                assert op in ("add", "sub") and dst.size == 8
                n = regs[name] + (1 if op == "add" else -1) * value(args[1])
                carry = not 0 <= n <= MASK
                regs[name] = n & MASK
                zero = regs[name] == 0
    else:
        raise AssertionError("trace limit")
    return f"{offset:x} {base:x} {result}" + "".join(f" {a:x}" for a in reads)


def compare(tmp):
    cases = list(itertools.product(range(2), [SPECIAL], [0, 4096], [0, 1, 2, 3, MASK],
                                   [0, 1, MASK-1, MASK], [0, 4096, 8192], [0, 1, 2, MASK]))
    # Only exercise cyclic input with a small finite bound.
    cases = [c for c in cases if not (c[3] == MASK and c[5] == 4096)]
    cases += [(k, s, 4096, 1, 1, 0, 0) for k in range(2) for s in (SPECIAL-1, SPECIAL+1)]
    expected = [trace(owners[c[0]], c) for c in cases]
    stdin = "".join(" ".join(map(str, c))+"\n" for c in cases)
    for opt in (0, 3):
        flags = ["rustc", "+1.95.0", "--edition=2021", "-C", f"opt-level={opt}"]
        lib = tmp/"libnode115_snapshot_selectors.rlib"
        subprocess.run(flags + ["--crate-name=node115_snapshot_selectors", "--crate-type=rlib",
                                S/"lib.rs", "-o", lib], check=True)
        subprocess.run(flags + [P/"probe.rs", "--extern", f"node115_snapshot_selectors={lib}",
                                "-o", tmp/"probe"], check=True)
        out = subprocess.check_output([tmp/"probe"], input=stdin, text=True)
        actual = out.splitlines()
        assert len(actual) == len(expected)
        for c, a, e in zip(cases, actual, expected):
            assert a == e, (c, a, e)
        print(f"opt={opt} {len(actual)} identical traces sha256={sha(out.encode())}")
    for c in [(0, SPECIAL, 4096, 1, MASK, 8192, 1),
              (1, SPECIAL, 4096, 2, MASK, 8192, 1),
              (1, SPECIAL, 4096, 2, 0, 0, 1)]:
        print(c, actual[cases.index(c)])
    for k, (_, base, code) in enumerate(owners):
        # Corrupt the decoded input copy: load link instead of length.
        pc = base + 0xf2
        ins = code[pc]
        assert ins.bytes.hex() == "48035610"
        code[pc] = next(md.disasm(ins.bytes[:-1]+b"\x18", pc))
        bad = [c for c, a in zip(cases, actual) if c[0] == k and trace(owners[k], c) != a]
        assert bad
        print(f"REJECT {pc:x} 48035610->48035618 {len(bad)} mismatches; first {bad[0]}")
        code[pc] = ins


with open("artifacts/node/115/hl-node", "rb") as f:
    raw = f.read()
    elf = ELFFile(f)
    section = elf.get_section_by_name(".text")
    bias = section["sh_addr"] - section["sh_offset"]
    eh = elf.get_section_by_name(".eh_frame")
    assert eh["sh_addr"] == eh["sh_offset"]
assert sha(raw) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(raw), "capstone", cs.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for path in (S/"lib.rs", S/"Cargo.toml", S/"Cargo.lock"):
    print(path, sha(path.read_bytes()))
owners = [
    extract(0x273bb10, 0x11366b4, 0x231ef30, 0x10f6ee0, 0x29fb190),
    extract(0x273bd20, 0x113675c, 0x231e880, 0x10f6da0, 0x29fa060),
]
with tempfile.TemporaryDirectory(dir="work") as tmp:
    compare(Path(tmp))
