"""Static #115 interval query. Only the compiled Rust probe runs."""
import hashlib
import itertools
from pathlib import Path
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as v


def probe(path, cases):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libremainder.rlib"
        exe = Path(tmp) / "probe"
        rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        sp.run(rust + ["--crate-type=rlib", "--crate-name=remainder",
                       "src/node115-billion-remainder/lib.rs", "-o", lib], check=True)
        sp.run(rust + ["--extern", f"remainder={lib}", path, "-o", exe], check=True)
        out = sp.check_output([exe], text=True, input="\n".join(cases)).splitlines()
        for key, actual in zip(cases, out, strict=True):
            if not (cases[key] == actual):
                raise AssertionError((key, cases[key], actual))
        print("Rust matches", len(out), "inputs")


def body(elf, offset, start, size):
    addr = 0xca6ed8 + offset
    raw = v.read(elf, ".eh_frame", addr, 16)
    length, back, delta, extent = v.struct.unpack("<IIiI", raw)
    if not (length >= 12 and back == offset + 4):
        raise AssertionError()
    if not ((addr + 8 + delta, extent) == (start, size)):
        raise AssertionError()
    data = v.read(elf, ".text", start, size)
    seq = list(v.MD.disasm(data, start))
    if not (sum(i.size for i in seq) == size):
        raise AssertionError()
    print("fde", hex(addr), raw.hex(), hex(start), size, hashlib.sha256(data).hexdigest())
    return {i.address: i for i in seq}


def load():
    print("RE-001 #3906 #115", v.SHA, v.cs.__version__, v.elftools.__version__)
    with v.TARGET.open("rb") as stream:
        if not (hashlib.sha256(stream.read()).hexdigest() == v.SHA):
            raise AssertionError()
        elf = v.ELFFile(stream)
        if not (v.read(elf, ".eh_frame", 0xca6ed8, 24).hex() == (
            "1400000000000000017a5200017810011b0c070890010000")):
            raise AssertionError()
        caller = body(elf, 0x3879c0, v.ENTRY, 4063)
        helper = body(elf, 0x39129c, 0x63c0450, 79)
        return caller, helper


def project(ins, a, flag, b):
    # Interpret register copies, tests, branches and unsigned selection.
    regs = {"rdi": 12, "rsi": 1000}
    mem = {1016: flag}
    calls = {1072: (1024, a), 1000 + 0xf3e0: (1000 + 0xf3b0, b)}
    pc = 0x63c0450
    trace = []
    for _ in range(40):
        i = ins[pc]
        pc += i.size
        op = i.mnemonic
        args = i.op_str.split(", ")
        if op in ("push", "pop", "endbr64"):
            continue  # pops restore saved registers after their last use
        if op == "mov":
            regs[args[0]] = regs[args[1]]
        elif op == "add":
            regs[args[0]] += i.operands[1].imm
        elif op in ("lea", "movzx", "call"):
            m = i.operands[-1].mem
            if not (not m.index):
                raise AssertionError()
            addr = regs[i.reg_name(m.base)] + m.disp
            if op == "lea":
                regs[args[0]] = addr
            elif op == "movzx":
                if not (args[0] == "eax" and i.operands[1].size == 1):
                    raise AssertionError()
                regs["rax"] = mem[addr]
                trace.append("read")
            else:
                arg, result = calls[addr]
                if not (regs["rsi"] == arg and regs["rdi"] == 12):
                    raise AssertionError()
                trace.append(addr)
                regs["rax"] = result
                del regs["rdi"], regs["rsi"]
        elif op == "test":
            if not (args[0] == args[1] and args[0] in ("al", "rax")):
                raise AssertionError()
            zero = (regs["rax"] & ((1 << (8*i.operands[0].size))-1)) == 0
        elif op in ("je", "jne"):
            if zero == (op == "je"):
                pc = v.dest(i)
        elif op == "cmp":
            above = regs[args[0]] > regs[args[1]]
        elif op in ("cmova", "cmovbe"):
            if above == (op == "cmova"):
                regs[args[0]] = regs[args[1]]
        elif op == "ret":
            if not (trace == [1072, "read", 1000+0xf3e0][:len(trace)] and trace):
                raise AssertionError()
            return f"{regs['rax']} {int(len(trace)>1)} {int(len(trace)>2)}"
        else:
            raise ValueError(op)
    raise AssertionError(pc)


def main():
    caller, ins = load()
    sites = [i for i in caller.values() if i.mnemonic == "call"
             and i.operands[0].type == v.cs.CS_OP_IMM and v.dest(i) == min(ins)]
    if not ([i.address for i in sites] == [0x6368023, 0x63682b9, 0x636866b, 0x6368a0a]):
        raise AssertionError()
    for i in sites + list(ins.values()):
        v.show(i)
    values = [0, 1, 256, 99999999, 100000000, 100000001, 1 << 63, v.MASK]
    inputs = list(itertools.product(values, [0, 1, 128, 255], values))
    cases = {"%d %d %d" % x: project(ins, *x) for x in inputs}
    probe(HERE / "probe.rs", cases)
    for pc, pos in [(0x63c046b, 0), (0x63c047e, 0), (0x63c0494, 2)]:
        raw = bytearray(ins[pc].bytes)
        raw[pos] ^= 1
        changed = next(v.MD.disasm(bytes(raw), pc))
        bad = ins.copy()
        bad[pc] = changed
        if not (any(project(bad, *x) != cases["%d %d %d" % x] for x in inputs)):
            raise AssertionError()
        print("rejected", hex(pc), changed.mnemonic)


if __name__ == "__main__":
    main()
