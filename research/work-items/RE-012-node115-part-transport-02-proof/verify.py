"""Static wrapper dataflow differential. Run from the repository root."""
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ELF = Path("artifacts/node/115/hl-node")
LIB = Path("src/node115-ipv6-groups/prefix.rs")
START, END, GROUP = 0x167D090, 0x167D1E5, 0x1686080
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def command(*args):
    return subprocess.check_output(args, text=True)


def extract():
    assert digest(ELF.read_bytes()) == SHA
    print("Linux x86-64", SHA, "capstone", cs.__version__)
    frames = command("readelf", "-wf", ELF)
    for lo, hi in [(START, END), (GROUP, 0x168625D)]:
        print(next(line for line in frames.splitlines()
                   if f"pc={lo:016x}..{hi:016x}" in line))
    reloc = next(line for line in command("readelf", "-rW", ELF).splitlines()
                 if line.startswith("00000000064df508 "))
    assert "memcpy@" in reloc
    print(reloc)
    with ELF.open("rb") as f:
        section = ELFFile(f).get_section_by_name(".text")
        f.seek(section["sh_offset"] + START - section["sh_addr"])
        body = f.read(END - START)
    assert digest(body) == "ab35dd8630c3c39702f68bc8a57a1a3b336c4e735bc95f687e98c2336bcaae4b"
    return body


def decode(body):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {i.address: i for i in md.disasm(body, START)}
    assert sum(i.size for i in code.values()) == END - START
    for i in code.values():
        if i.mnemonic.startswith("j"):
            assert i.operands[0].imm in code
    assert [(a, i.operands[0].imm) for a, i in code.items()
            if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM] == [
                (0x167D0C1, GROUP), (0x167D152, GROUP)]
    return code


# Independent summary of the previously recovered group helper.
def groups(data, capacity):
    words = []
    pos = 0
    while len(words) < capacity:
        if words and data[pos:pos+1] != b":":
            break
        start = pos + bool(words)
        ip = re.match(rb"([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)", data[start:])
        if ip and capacity - len(words) >= 2 and all(
                len(v) <= 3 and int(v) <= 255 and str(int(v)).encode() == v
                for v in ip.groups()):
            a, b, c, d = map(int, ip.groups())
            return words + [256*a+b, 256*c+d], start + ip.end(), 1
        part = re.match(rb"[a-fA-F0-9]+", data[start:])
        if not part or part.end() > 4:
            break
        words.append(int(part[0], 16))
        pos = start + part.end()
    return words, pos, 0


def check_summary():
    fixture = PACKET.parent / "RE-012-ipv6-groups-115/target-smoke.tsv"
    assert digest(fixture.read_bytes()) == "d6e19c7272f45a4ed52f6c55ad7f39d5460751c40f658205df0a244ab0073fcb"
    rows = fixture.read_text().splitlines()
    for line in rows:
        cap, _, raw, *result = line.split("\t")
        data = bytes.fromhex(raw)
        words, used, flag = groups(data, int(cap))
        assert list(map(int, result[:4+len(words)])) == [
            len(words), flag, used, len(data)-used, *words]
    print("group summary fixture rows", len(rows))


def model(code, data, visited):
    # Begin after the saved-register prologue. All addresses are synthetic.
    desc, out, base = 256, 512, 4096
    regs = dict(rbp=1024, rsi=desc, rdi=out)
    mem = dict(enumerate(data, base))

    def load(addr, size):
        return int.from_bytes(bytes(mem[a] for a in range(addr, addr+size)), "little")

    def store(addr, size, value):
        mem.update(enumerate(value.to_bytes(size, "little"), addr))

    def reg(index):
        name = ins.reg_name(index)
        return {"edi": "rdi", "esi": "rsi", "sil": "rsi",
                "edx": "rdx", "dl": "rdx"}.get(name, name)

    def address(op):
        m = op.mem
        return ((regs[reg(m.base)] if m.base else 0) + m.disp
                + (regs[reg(m.index)] * m.scale if m.index else 0))

    def read(op):
        if op.type == X86_OP_REG:
            return regs[reg(op.reg)] % (1 << (8*op.size))
        if op.type == X86_OP_MEM:
            return load(address(op), op.size)
        assert op.type == X86_OP_IMM
        return op.imm

    def write(op, value):
        value %= 1 << (8*op.size)
        if op.type == X86_OP_REG:
            assert op.size >= 4
            regs[reg(op.reg)] = value
        else:
            assert op.type == X86_OP_MEM
            store(address(op), op.size, value)

    store(desc, 8, base)
    store(desc+8, 8, len(data))
    pc = 0x167D09F
    while pc != 0x167D191:
        assert pc < 0x167D19E
        visited.add(pc)
        ins = code[pc]
        pc += ins.size
        m, ops = ins.mnemonic, ins.operands
        dst = ops[0]
        if m in ("mov", "movzx", "movdqa", "movdqu"):
            write(dst, read(ops[1]))
        elif m == "lea":
            write(dst, address(ops[1]))
        elif m == "pxor":
            assert dst.reg == ops[1].reg
            write(dst, 0)
        elif m in ("psllw", "psrlw"):
            lanes = read(dst).to_bytes(16, "little")
            shift = read(ops[1])
            value = 0
            for k in range(0, 16, 2):
                word = int.from_bytes(lanes[k:k+2], "little")
                word = word << shift if m == "psllw" else word >> shift
                value |= (word & 65535) << (8*k)
            write(dst, value)
        elif m == "por":
            write(dst, read(dst) | read(ops[1]))
        elif m in ("sub", "cmp", "test", "add"):
            a, b = map(read, ops)
            result = a & b if m == "test" else a+b if m == "add" else a-b
            zero, below = result == 0, a < b
            if m in ("sub", "add"):
                write(dst, result)
        elif m.startswith("j"):
            if {"jne": not zero, "je": zero, "jmp": True,
                    "jb": below, "jae": not below}[m]:
                pc = read(dst)
        elif m == "call":
            if dst.type == X86_OP_IMM:
                assert regs["rdi"] == desc
                ptr, n = load(desc, 8), load(desc+8, 8)
                assert ptr+n == base+len(data)
                words, used, flag = groups(data[ptr-base:], regs["rdx"])
                for k, word in enumerate(words):
                    store(regs["rsi"]+2*k, 2, word)
                store(desc, 8, ptr+used)
                store(desc+8, 8, n-used)
                regs.update(rax=len(words), rdx=flag)
            else:
                assert pc + dst.mem.disp == 0x64DF508
                n = regs["rdx"]
                store(regs["rdi"], n, load(regs["rsi"], n))
        else:
            raise AssertionError(m)
    payload = load(out+1, 16).to_bytes(16, "little").hex() if load(out, 1) else "-"
    return f"{load(desc, 8)-base} {load(desc+8, 8)} {payload}"


def corpus():
    cases = {b"", b":", b"1:Z", b":::", b"::1::2", b"\xff::", b"::\x00",
             b"1:2:3:4:5:6:7:8:9", b"1:2:3:4:5:6:7::9", b"1:2:3:4:5:6:7:8::"}
    for count in range(9):
        head = b":".join(f"{0xAB10+i:X}".encode() for i in range(count))
        for n in range(9):
            tail = b":".join(f"{0x1200+i:x}".encode() for i in range(n))
            for end in [b"", b":192.0.2.255]", b":10000", b"%eth0"]:
                cases.add(head + b"::" + tail + end)
        for sep in [b"", b":", b"::", b":;", b":::"]:
            for end in [b"", b"ffff", b"0.1.2.3::", b"192.0.2.128]",
                        b"01.2.3.4", b"256.1.2.3", b"12345", b"\xff"]:
                cases.add(head + sep + end)
    return sorted(cases)


def main():
    if not __debug__:
        raise RuntimeError("checks require Python assertions")
    print(command("readelf", "--version").splitlines()[0])
    print(command("rustc", "+1.95.0", "-V").strip(), "prefix", digest(LIB.read_bytes()), "groups", digest(LIB.with_name("lib.rs").read_bytes()))
    body = extract()
    code = decode(body)
    check_summary()
    cases = corpus()
    visited = set()
    expected = [model(code, data, visited) for data in cases]
    assert visited == {pc for pc in code if 0x167D09F <= pc < 0x167D191}
    print("instructions decoded", len(code), "visited in modeled region", len(visited))
    for pc in sorted(visited):
        ins = code[pc]
        if ins.mnemonic in ("call", "jne", "cmp", "psrlw", "psllw", "sub", "test",
                            "movdqu") or pc in (0x167D13D, 0x167D18A, 0x167D18D):
            print(f"{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    print("cases", len(cases), "failures with rollback", sum(x.endswith("-") for x in expected))
    for data in (b"1:Z", b":::", b"1:2:3:4:5:6:7::9", b"1:2:3:4:5:6:7:8:9",
                 b"AB10::192.0.2.128]", b"AB10:0.1.2.3::"):
        print(data, expected[cases.index(data)])
    inputs = "".join(data.hex()+"\n" for data in cases)
    print("input sha256", digest(inputs.encode()))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libnode115_ipv6_groups.rlib"
        exe = Path(tmp) / "driver"
        for opt in ("0", "3"):
            rust = ["rustc", "+1.95.0", "--edition=2021", "-C", f"opt-level={opt}",
                    "-C", "overflow-checks=yes"]
            command(*rust, "--crate-type=rlib", "--crate-name=node115_ipv6_groups", LIB, "-o", lib)
            command(*rust, PACKET / "driver.rs", "--extern", f"node115_ipv6_groups={lib}", "-o", exe)
            result = subprocess.check_output([exe], input=inputs, text=True)
            actual = result.splitlines()
            assert len(actual) == len(cases)
            for data, row, want in zip(cases, actual, expected):
                assert row == want, (data, row, want)
            print("opt", opt, "mismatches 0 output sha256", digest(result.encode()))
    for address, old, new in [(0x167D12A, 58, 59), (0x167D13E, 7, 6)]:
        damaged = bytearray(body)
        assert damaged[address-START] == old
        damaged[address-START] = new
        mutant = decode(damaged)
        changed = []
        for data, row in zip(cases, actual):
            # The reduced capacity would underflow at head count seven.
            if old == 7 and len(groups(data, 8)[0]) == 7:
                continue
            if model(mutant, data, set()) != row:
                changed.append(data)
        assert changed
        print(f"corruption {address:x} {old}->{new} mismatches", len(changed), changed[0])


if __name__ == "__main__":
    main()
