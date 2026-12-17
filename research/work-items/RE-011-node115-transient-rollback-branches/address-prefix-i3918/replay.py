"""Static comparison of the two straight-line hash writer CFGs, no target execution."""
from pathlib import Path
import importlib.util
import sys
import tempfile

import capstone as cs
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def combine(op, x, y):
    if op in ("xor", "or"):
        if x == 0 or y == 0:
            return y if x == 0 else x
        if x == y:
            return 0 if op == "xor" else x
    return (op, *sorted((x, y), key=repr))


def decode(data):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {i.address: i for i in md.disasm(data, 0)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


def stores(code, bits, seen, *, slot=False):
    # Pointer bases and byte offsets are distinct from symbolic u64 values.
    reg = {"rdi": 1000, "rsi": 2000, "rbx": "saved"}
    mem = {(1000, 8): "a", (1008, 8): "b", (1016, 4): "tail32",
           (2000, 8): "lo", (2008, 8): "hi", (2016, 8): 3000,
           (2024, 8): "acc", (2032, 1): bits, (3000, 8): "seed"}
    if slot:
        del mem[1016, 4]
        mem[1016, 8], mem[1024, 8] = "c", "d"
    out = {}
    stack = []
    pc = 0
    for _ in range(len(code)):
        seen.add(pc)
        i = code[pc]
        op, args = i.mnemonic, i.operands
        pc += i.size

        def name(arg):
            s = i.reg_name(arg.reg)
            if s in ("cl", "al", "dl"):
                return "r"+s[0]+"x"
            return "r"+s[1:] if s.startswith("e") else s.removesuffix("d")

        def addr(arg):
            m = arg.mem
            assert not m.index and not m.segment
            return reg[i.reg_name(m.base)] + m.disp

        def read(arg):
            if arg.type == X86_OP_IMM:
                return arg.imm
            if arg.type == X86_OP_MEM:
                return mem[addr(arg), arg.size]
            assert arg.type == X86_OP_REG
            v = reg[name(arg)]
            if isinstance(v, tuple) and v[0] == "byte":
                assert arg.size == 1
                return v[1]
            if arg.size < 8:
                assert isinstance(v, int)
                return v & ((1 << (8*arg.size))-1)
            return v

        def put(arg, v):
            if arg.type == X86_OP_MEM:
                k = addr(arg), arg.size
                assert k in [(2000, 8), (2008, 8), (2024, 8), (2032, 1)] and k not in out
                out[k] = mem[k] = v
            else:
                assert arg.type == X86_OP_REG
                # A byte immediate defines only the low byte. No later wide read allowed.
                if arg.size == 1:
                    assert isinstance(v, int) and 0 <= v < 256
                    reg[name(arg)] = ("byte", v)
                else:
                    assert arg.size in (4, 8)
                    reg[name(arg)] = v

        if op == "ret":
            assert not stack and reg["rbx"] == "saved" and len(out) == 4
            return tuple(out[k] for k in sorted(out))
        x, *rest = args
        if op == "push":
            stack.append(read(x))
        elif op == "pop":
            put(x, stack.pop())
        elif op in ("jb", "je", "jmp"):
            if op == "jmp" or flag:
                pc = read(x)
        else:
            y = rest[0] if rest else None
            if op in ("mov", "movzx"):
                v = read(y)
                put(x, v)
            elif op == "lea":
                put(x, addr(y))
            elif op == "add":
                put(x, read(x)+read(y))
            elif op == "xor" and x.type == y.type == X86_OP_REG and x.reg == y.reg:
                put(x, 0)
            elif op in ("xor", "or"):
                put(x, combine(op, read(x), read(y)))
            elif op == "mul":
                product = combine("mul", reg["rax"], read(x))
                reg["rax"], reg["rdx"] = ("low", product), ("high", product)
            elif op in ("shl", "shld"):
                n = read(rest[-1]) & 63
                if n and op == "shld":
                    assert read(x) == 0
                    put(x, ("shr", read(y), 64-n))
                elif n:
                    put(x, ("shl", read(x), n))
            elif op == "cmp":
                flag = read(x) < read(y)
            elif op == "test":
                flag = not (read(x) & read(y))
            elif op == "cmovne":
                if not flag:
                    put(x, read(y))
            else:
                raise ValueError(i.op_str)
    raise AssertionError("missing return")


def compare(data, *, slot=False):
    code = decode(data)
    seen = set()
    states = [stores(code, n, seen, slot=slot) for n in range(129)]
    assert seen == set(code)
    print("covered instructions", len(seen), "states SHA256", r.digest(repr(states).encode()))
    for n in (0, 1, 64, 65, 128):
        print(n, states[n])
    return states


def local(folder, name):
    _, _, obj = r.build(folder, "address_entry")
    line, = [x for x in r.run("nm", "-S", obj).splitlines() if name in x]
    print(line)
    section = ".text."+line.split()[-1]
    assert "R_X86" not in r.run("objdump", "-r", "-j", section, obj)
    path = folder/"writer"
    r.run("objcopy", "--dump-section", f"{section}={path}", obj)
    raw = path.read_bytes()
    assert len(raw) == int(line.split()[1], 16)
    print(len(raw), r.digest(raw), raw.hex())
    print(r.run("objdump", "-d", "-Mintel", "-j", section, obj))
    return raw


if __name__ == "__main__":
    print("capstone", cs.__version__)
    body = r.target(0x5be2e00, 0x5be2eab, [(0x5be195a, 0x5be2e00), (0x5be1b5f, 0x5be2e00)])
    print("target", r.digest(body), body.hex())
    states = compare(body)
    assert [s[-1] for s in states] == [32]+[96]*64+[32]*64
    for trial in range(2):
        with tempfile.TemporaryDirectory(dir="work") as tmp:
            raw = local(Path(tmp), "rehash_address")
            assert r.digest(raw) == "d0f396f7593baa66d40222a81d7c91cbc31ed81fbcdd827055cc9d863eb59797"
            assert len(raw) == 174 and compare(raw) == states
            if trial:
                assert raw == first
            first = raw
    for offset, old, new in [(0x19, 65, 64), (0x7d, 96, 32), (0x9c, 32, 96)]:
        assert body[offset] == old
        mutated = decode(body[:offset]+bytes([new])+body[offset+1:])
        delta = [n for n in range(129) if stores(mutated, n, set()) != states[n]]
        print("mutated", hex(offset), "changed prefixes", delta)
        assert len(delta) == {0x19: 1, 0x7d: 64, 0x9c: 65}[offset]
    print("129/129 prefix states equal, 174 vs 171 bytes")


def test_copy(packet):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        dst = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock", "lib.rs", "remove.rs"):
            (dst/name).write_bytes((r.S/name).read_bytes())
        (dst/"vendor").symlink_to((r.S/"vendor").resolve())
        with (dst/"lib.rs").open("a") as f:
            f.write("\n"+(packet/"prefix.rs").read_text())
        print(r.run("cargo", "test", "--release", "--offline", "--locked",
                    "--manifest-path", dst/"Cargo.toml"))


if __name__ == "__main__":
    test_copy(here)
