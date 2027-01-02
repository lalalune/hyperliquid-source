"""Static #115 instruction replay on synthetic nodes. Run from the repository root."""
import hashlib
import io
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

PACKET = Path(__file__).resolve().parent
BIN = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1562670, 0x1563a5c
ENTRY, BACK = 0x1562c2d, 0x1562d2c
HIT, GAP = 0x1562d8d, 0x1562e56
SLOT = 0x64dfb50
MASK = (1 << 64) - 1


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def decode(data):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    return {i.address: i for i in decoder.disasm(data, START)}


def extract():
    if not (hashlib.sha256(BIN.read_bytes()).hexdigest() == SHA):
        raise AssertionError()
    print("RE-001 #3906 node115", SHA)
    print(sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__,
          command("rustc", "+1.95.0", "-V"))
    with BIN.open("rb") as f:
        elf = ELFFile(f)
        s = elf.get_section_by_name(".eh_frame")
        frames = CallFrameInfo(io.BytesIO(s.data()), s.data_size, s["sh_addr"],
                               elf.get_dwarf_info().structs, for_eh_frame=True)
        hdr = frames._parse_entry_at(0x1051428 - s["sh_addr"]).header
        if not ((hdr.initial_location, hdr.address_range) == (START, END - START)):
            raise AssertionError()
        t = elf.get_section_by_name(".text")
        f.seek(t["sh_offset"] + START - t["sh_addr"])
        data = f.read(END - START)
    rel = [line for line in command("readelf", "-Wr", BIN).splitlines()
           if line.startswith(f"{SLOT:016x} ")]
    if not (len(rel) == 1 and "R_X86_64_GLOB_DAT" in rel[0] and "memcmp@GLIBC_2.2.5" in rel[0]):
        raise AssertionError()
    print(rel[0])
    code = decode(data)
    if not (sum(i.size for i in code.values()) == END - START):
        raise AssertionError()
    print(f"FDE 0x1051428 {START:#x}..{END:#x}", len(code), "instructions")
    if not (code[0x1562c17].mnemonic == "call" and code[0x1562c17].operands[0].imm == 0x167ccb0):
        raise AssertionError()
    if not (code[0x1562c27].operands[0].imm == 0x1562d31):
        raise AssertionError()
    if not (code[BACK].mnemonic == "jmp" and code[BACK].operands[0].imm == 0x1562c61):
        raise AssertionError()
    for pc, i in code.items():
        if 0x1562bf5 <= pc <= BACK or HIT <= pc <= 0x1562da7 or GAP <= pc <= 0x1562e64:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return data, code


def replay(code, height, query, keys, seen):
    # Synthetic disjoint address spaces. Only known-width initialized loads allowed.
    stack, node, src = 0x10000, 0x20000, 0x30000
    regs = dict(rsp=stack, r13=len(query), r14=src)
    mem = {(stack+0x170, 8): 99, (stack+0x118, 8): node,
           (stack+0x120, 8): height, (node+0x21a, 2): len(keys)}
    buf = {src: query.encode()}
    for j, key in enumerate(keys):
        ptr = 0x40000 + j*64
        buf[ptr] = key.encode()
        mem[node+16+j*24, 8] = ptr
        mem[node+24+j*24, 8] = len(key)
    for j in range(len(keys)+1):
        mem[node+0x220+j*8, 8] = 0x50000 + j*1024
    aliases = dict(eax="rax", al="rax", ecx="rcx", cl="rcx")

    def name(r):
        reg = ins.reg_name(r)
        return aliases.get(reg, reg)

    def addr(op):
        m = op.mem
        base = nxt if ins.reg_name(m.base) == "rip" else regs[name(m.base)] if m.base else 0
        return (base + (regs[name(m.index)] * m.scale if m.index else 0) + m.disp) & MASK

    def read(op):
        if op.type == X86_OP_IMM:
            return op.imm
        if op.type == X86_OP_MEM:
            return mem[addr(op), op.size]
        if not (op.type == X86_OP_REG):
            raise AssertionError()
        return regs[name(op.reg)] & ((1 << (8*op.size))-1)

    def write(op, v):
        v &= (1 << (8*op.size))-1
        if op.type == X86_OP_MEM:
            mem[addr(op), op.size] = v
        else:
            if not (op.type == X86_OP_REG):
                raise AssertionError()
            r = name(op.reg)
            if op.size == 1:
                # Upper RCX is dead until the next full-width definition.
                v |= regs.get(r, 0) & ~255
            regs[r] = v

    pc = ENTRY
    for _ in range(512):
        if pc == HIT:
            return f"match {regs['rbp']}"
        if pc == GAP:
            return f"gap {regs['rbp']}"
        ins = code[pc]
        seen.add(pc)
        nxt = pc + ins.size
        m, ops = ins.mnemonic, ins.operands
        if pc == BACK:
            edge = regs["rbp"]
            if not (regs["rcx"] == 0x50000 + edge*1024):
                raise AssertionError()
            return f"child {edge} {mem[stack+0x108, 8]}"
        a = ops[0] if ops else None
        if m in ("mov", "movabs", "movzx"):
            write(a, read(ops[1]))
        elif m == "lea":
            write(a, addr(ops[1]))
        elif m in ("test", "cmp", "sub", "add", "inc"):
            x, y = read(a), 1 if m == "inc" else read(ops[1])
            bits = a.size*8
            v = (x & y if m == "test" else x+y if m in ("add", "inc") else x-y)
            v &= (1 << bits)-1
            z, sign = v == 0, bool(v >> (bits-1))
            if m != "inc":
                carry = m in ("sub", "cmp") and x < y
            if m in ("sub", "add", "inc"):
                write(a, v)
        elif m in ("cmovb", "cmovne"):
            if (carry if m == "cmovb" else not z):
                write(a, read(ops[1]))
        elif m in ("sets", "setg"):
            # Both consume TEST (OF cleared).
            write(a, int(sign if m == "sets" else not sign and not z))
        elif m in ("je", "jne", "jb", "jmp"):
            if {"je": z, "jne": not z, "jb": carry, "jmp": True}[m]:
                nxt = read(a)
        elif m == "call":
            if not (addr(a) == SLOT):
                raise AssertionError()
            left, right, n = buf[regs["rdi"]], buf[regs["rsi"]], regs["rdx"]
            if not (n <= len(left) and n <= len(right)):
                raise AssertionError()
            diff = next((x-y for x, y in zip(left[:n], right[:n]) if x != y), 0)
            for r in ("rcx", "rdx", "rsi", "rdi"):
                regs.pop(r, None)
            regs["rax"] = diff & 0xffffffff
        elif m == "cdqe":
            x = regs["rax"] & 0xffffffff
            regs["rax"] = (x - ((x >> 31) << 32)) & MASK
        elif m == "nop" or (m == "xchg" and ins.op_str == "ax, ax"):
            pass
        else:
            raise ValueError((hex(pc), m))
        pc = nxt
    raise ValueError("step limit")


def main():
    data, code = extract()
    pool = sorted(["10.0.0.1", "10.0.0.10", "10.0.0.100", "2.0.0.1", "255.255.255.255"])
    queries = pool + ["0.0.0.0", "10.0.0.2", "9.0.0.1", "255.255.255.25"]
    nodes = [k for n in range(6) for k in itertools.combinations(pool, n)]
    nodes.append(tuple(sorted(f"10.0.0.{i}" for i in range(11))))
    cases = list(itertools.product([0, 1, 2, MASK], queries, nodes))
    stdin = "".join("\t".join([str(h), q, *k])+"\n" for h, q, k in cases)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp)/"libnode115_host_ip_gates.rlib"
        exe = Path(tmp)/"driver"
        rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        command(*rust, "--crate-name=node115_host_ip_gates", "--crate-type=rlib",
                "src/node115-host-ip-gates/lib.rs", "-o", lib)
        command(*rust, PACKET/"driver.rs", "--extern", f"node115_host_ip_gates={lib}", "-o", exe)
        actual = command(exe, input=stdin).splitlines()
    seen = set()
    expected = [replay(code, *case, seen) for case in cases]
    if not (len(actual) == len(expected)):
        raise AssertionError()
    for case, x, y in zip(cases, expected, actual):
        if not (x == y):
            raise AssertionError((case, x, y))
    missed = {pc for pc in code if ENTRY <= pc <= BACK} - seen
    if not (missed == {0x1562ce5}):
        raise AssertionError(missed)
    print("visited", len(seen), "padding skipped 0x1562ce5")
    print("Rust matches", len(actual), hashlib.sha256("\n".join(actual).encode()).hexdigest())
    for tag in ["match", "gap", "child"]:
        rows = [i for i, x in enumerate(actual) if x.startswith(tag)]
        print(tag, len(rows), "example", cases[rows[-1]], actual[rows[-1]])
    # Corrupt the equal-vs-less split in a private copy, preserving the branch offset.
    bad = bytearray(data)
    pos = 0x1562cde - START
    if not (bad[pos:pos+2] == b"\x75\x18"):
        raise AssertionError()
    bad[pos] = 0x74
    mutant = decode(bytes(bad))
    failures = [(case, x, y) for case, x in zip(cases, actual)
                if (y := replay(mutant, *case, set())) != x]
    if not (failures):
        raise AssertionError()
    print("0x1562cde jne->je mismatches", len(failures), "first", failures[0])


if __name__ == "__main__":
    main()
