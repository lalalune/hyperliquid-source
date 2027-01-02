"""Offline #115 round size path. Decode as data, never load target code."""
import hashlib
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SRC = Path("src/node115-varint-size-state")
TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROUND, NESTED, SCALAR = 0x542cb90, 0x59680a0, 0x5822850
MAX = (1 << 64) - 1
if not __debug__:
    raise RuntimeError("run without -O")


def decode():
    with TARGET.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST
        elf = ELFFile(stream)
        frame = elf.get_section_by_name(".eh_frame")
        text = elf.get_section_by_name(".text")
        data = frame.data()
        base = frame["sh_addr"]
        # Shared zR CIE, pcrel signed four-byte start.
        assert data[:24].hex().startswith("1400000000000000017a5200017810011b")
        decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        decoder.detail = True
        bodies = {}
        for fde, start, size in [(0xf7d640, ROUND, 176), (0xfbba28, NESTED, 299),
                                 (0xf9c778, SCALAR, 180)]:
            length, cie, delta, span = struct.unpack_from("<IIiI", data, fde - base)
            assert fde + 4 - cie == base and length >= 13
            assert (fde + 8 + delta, span) == (start, size)
            offset = start - text["sh_addr"] + text["sh_offset"]
            stream.seek(offset)
            bodies[start] = stream.read(size)
            print(f"FDE {fde:#x} VA {start:#x} file {offset:#x} size {size}")
    return decoder, bodies


def program(decoder, bodies, log=False):
    code = {}
    calls = []
    for start, raw in bodies.items():
        pc = start
        for ins in decoder.disasm(raw, start):
            if ins.size <= 0:
                raise ValueError("program instruction size must be positive")
            assert pc == ins.address
            pc += ins.size
            args = []
            for op in ins.operands:
                if op.type == cs.CS_OP_REG:
                    args.append(ins.reg_name(op.reg))
                elif op.type == cs.CS_OP_IMM:
                    args.append(op.imm & MAX)
                else:
                    assert op.type == cs.CS_OP_MEM and not op.mem.index
                    args.append((ins.reg_name(op.mem.base), op.mem.disp, op.size))
            code[ins.address] = ins.mnemonic, args, pc
            if ins.mnemonic == "call" and isinstance(args[0], int):
                calls.append(args[0])
            if log:
                print(f"{ins.address:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
        assert pc == start + len(raw)
    assert calls == [SCALAR, NESTED] + [SCALAR] * 8
    for name, args, pc in code.values():
        if name.startswith("j"):
            assert args[0] in code
    return code


def interpret(code, initial, words, visited):
    # Separate synthetic objects. No value supplied at input+72.
    src, state, counter, result, stack = 0x1000, 0x2000, 0x3000, 0x4000, 0x8008
    mem = {src + 8*i: v for i, v in enumerate(words)}
    mem.update({state + 16: counter, counter: initial, stack: 0})
    reg = dict(rdi=result, rsi=src, rdx=state, rsp=stack, rbx=0, r14=0, r15=0, rax=0)

    def address(arg):
        return reg[arg[0]] + arg[1]

    def read(arg):
        if isinstance(arg, int):
            return arg
        if isinstance(arg, str):
            return reg[arg]
        ptr = address(arg)
        if arg[2] == 16:
            return mem[ptr], mem[ptr + 8]
        assert arg[2] in (4, 8)
        return mem[ptr] & ((1 << (arg[2]*8)) - 1)

    def write(arg, value):
        if isinstance(arg, str):
            reg["rax" if arg == "eax" else arg] = value
        else:
            ptr = address(arg)
            if arg[2] == 16:
                mem[ptr], mem[ptr + 8] = value
            else:
                assert arg[2] == 8
                mem[ptr] = value

    pc, index = ROUND, -1
    for _ in range(512):
        visited.add(pc)
        op, args, nxt = code[pc]
        reg["rip"] = nxt
        a = args[0] if args else None
        if op in ("mov", "movaps", "movups"):
            write(a, read(args[1]))
        elif op == "lea":
            write(a, address(args[1]))
        elif op == "cmp":
            left, right = map(read, args)
            zero, carry = left == right, left < right
        elif op == "shr":
            value = read(a) >> read(args[1])
            write(a, value)
            zero = value == 0
        elif op in ("add", "sub", "inc"):
            delta = 1 if op == "inc" else read(args[1])
            write(a, (read(a) + (-delta if op == "sub" else delta)) & MAX)
        elif op in ("je", "jne", "jae", "jmp"):
            if op == "jmp" or (op == "je" and zero) or (op == "jne" and not zero) or (
                    op == "jae" and not carry):
                nxt = a
        elif op == "call" and isinstance(a, tuple):
            assert reg["rdi"] == 0x64b0ef0 and address(a) == 0x64df520
            assert pc in (0x58228fe, 0x59681c5) and result not in mem
            return (index if pc == 0x58228fe else 9), mem[counter]
        elif op in ("push", "call"):
            reg["rsp"] -= 8
            mem[reg["rsp"]] = nxt if op == "call" else read(a)
            if op == "call":
                nxt = a
                if a == SCALAR:
                    index += 1
                    assert reg["rsi"] == counter
        elif op in ("pop", "ret"):
            v = mem[reg["rsp"]]
            reg["rsp"] += 8
            if op == "pop":
                write(a, v)
            elif v:
                nxt = v
            else:
                assert reg["rax"] == result and mem[result] == 8 and index == 8
                return 10, mem[counter]
        else:
            raise ValueError((pc, op))
        pc = nxt
    raise ValueError("step limit")


def compare(rows, expected):
    inputs = "".join(" ".join(map(str, (c, *w))) + "\n" for c, w in rows)
    print("input sha256", hashlib.sha256(inputs.encode()).hexdigest())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libnode115_varint_size_state.rlib"
        driver = Path(tmp) / "driver"
        for level in (0, 3):
            rust = ["rustc", "+1.95.0", "--edition=2021", "-C", f"opt-level={level}",
                    "-C", "overflow-checks=yes"]
            subprocess.run([*rust, "--crate-name=node115_varint_size_state", "--crate-type=rlib",
                            SRC / "lib.rs", "-o", lib], check=True)
            subprocess.run([*rust, PACKET / "driver.rs", "--extern",
                            f"node115_varint_size_state={lib}", "-o", driver], check=True)
            out = subprocess.run([driver], input=inputs, stdout=subprocess.PIPE,
                                 text=True, check=True).stdout
            actual = [tuple(map(int, line.split())) for line in out.splitlines()]
            assert len(actual) == len(rows)
            for row, got, want in zip(rows, actual, expected):
                assert got == want, (row, got, want)
            print(f"O{level} {len(rows)} matched output sha256", hashlib.sha256(out.encode()).hexdigest())


def main():
    print("RE-005 #115", DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    decoder, bodies = decode()
    code = program(decoder, bodies, True)
    values = [0, 250, 251, 65535, 65536, 2**32 - 1, 2**32, MAX]
    vectors = [[v]*9 for v in values]
    vectors += [[values[(i+k) % 8] for i in range(9)] for k in range(8)]
    vectors += [[0]*i + [v] + [0]*(8-i) for i in range(9) for v in values[1:]]
    rows = [(c, w) for w in vectors for c in [0] + [MAX-n for n in range(84)]]
    seen = set()
    expected = [interpret(code, c, w, seen) for c, w in rows]
    stops = Counter(i for i, _ in expected)
    assert set(stops) == set(range(11))
    print("stops", sorted(stops.items()))
    print("visited", len(seen), "of", len(code), "unvisited", *map(hex, sorted(code.keys()-seen)))
    compare(rows, expected)

    # Redirect the last nested input load from +56 to +48, retaining a valid instruction.
    bad = bytearray(bodies[NESTED])
    at = 0x5968170 - NESTED
    assert bad[at] == 56
    bad[at] = 48
    altered = program(decoder, {**bodies, NESTED: bytes(bad)})
    row = MAX - 16, [0]*8 + [2**32]
    before = interpret(code, *row, set())
    after = interpret(altered, *row, set())
    assert before == (8, MAX-7) and after == (10, MAX-6)
    print("corrupt 0x5968170 38->30", before, "->", after)


if __name__ == "__main__":
    main()
