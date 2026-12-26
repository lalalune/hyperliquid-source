"""Static trace of the #115 CLI cleanup FDE. Opaque calls are never followed."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from unwind_compare_115 import SHA256, load_target, require

START, END, TABLE = 0x2a9ae10, 0x2a9b4be, 0x603404
FREE, RESUME, PANIC = 0x635de30, 0x63f0a50, 0x1680cab
COUNT, STACK, BASE = 0x10000, 0x20000, 0x30000
SLOTS = {0x64df4a0: FREE, 0x64df4c0: PANIC, 0x64dfdc8: 0x5ce8da0, 0x64dfdb8: 0x5ce86d0}


def decode(image, start, end):
    require(image.fdes[start]["end"] == end, "FDE")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ops = list(decoder.disasm(image.body(start, end - start), start))
    require(sum(op.size for op in ops) == end - start, "incomplete decode")
    return ops


def operands(op):
    for x in op.operands:
        if x.type == X86_OP_IMM:
            yield x.size, x.imm
        elif x.type == X86_OP_REG:
            yield x.size, {"eax": "rax", "edx": "rdx"}.get(op.reg_name(x.reg), op.reg_name(x.reg))
        else:
            require(x.type == X86_OP_MEM and not x.mem.segment, "memory")
            yield x.size, (op.reg_name(x.mem.base), op.reg_name(x.mem.index), x.mem.scale, x.mem.disp)


class Trace:
    def __init__(self, image):
        self.ops = {op.address: (op.address + op.size, op.mnemonic, list(operands(op)))
                    for op in decode(image, START, END)}
        frame = image.frame(START)
        self.handlers = {}
        for begin, size, pad, action in frame["sites"]:
            if not pad:
                continue
            require(not action or frame["filters"][action] == (-1,), "filter")
            for pc, (_, name, _) in self.ops.items():
                if name == "call" and START + begin <= pc < START + begin + size:
                    self.handlers[pc] = (START + pad, action)
        self.data = {}
        for va, size in [(TABLE, 44), (0x457d20, 32)]:
            pos = image._offset(".rodata", va)
            blob = image.data[pos:pos+size]
            self.data.update(enumerate(blob, va))
            print(hex(va), blob.hex())
        for slot, addr in SLOTS.items():
            require(image.slots[slot] == hex(addr), "GOT")
            self.data.update(enumerate(pack("<Q", addr), slot))
        self.visited = set()
        self.unwinds = set()

    def trace(self, row):
        faults = row[0]
        frame = bytearray(row[9:])
        local = bytearray(32)
        counter = bytearray(row[1:9])
        regs = {"rdi": BASE, "rsp": STACK, None: 0}
        calls = []
        pending = False
        zf = cf = of = None

        def result(status):
            return bytes([status, len(calls)]) + b"".join(calls) + counter + frame

        def addr(ref):
            base, index, scale, disp = ref
            return regs[base] + regs[index]*scale + disp

        def region(va, width):
            for start, buf in ((BASE, frame), (STACK, local), (COUNT, counter)):
                if start <= va and va+width <= start+len(buf):
                    return buf, va-start
            raise ValueError(f"outside fixture {va:#x}")

        def read(arg):
            width, ref = arg
            if isinstance(ref, int):
                return ref & ((1 << (8*width))-1)
            if isinstance(ref, str):
                return regs[ref]
            va = addr(ref)
            if va in self.data:
                return int.from_bytes(bytes(self.data[va+i] for i in range(width)), "little")
            buf, off = region(va, width)
            return int.from_bytes(buf[off:off+width], "little")

        def write(arg, value):
            width, ref = arg
            value %= 1 << (8*width)
            if isinstance(ref, str):
                regs[ref] = value
            else:
                buf, off = region(addr(ref), width)
                buf[off:off+width] = value.to_bytes(width, "little")

        pc = START
        for _ in range(len(self.ops)):
            self.visited.add(pc)
            here = pc
            pc, name, args = self.ops[here]
            regs["rip"] = pc
            # RSP is relative to the frame after the fixed prologue.
            if name in ("push", "pop", "sub") or (name == "add" and args[0][1] == "rsp"):
                continue
            if name in ("mov", "movzx", "movabs", "movaps", "movups"):
                write(args[0], read(args[1]))
            elif name == "movsxd":
                value = read(args[1])
                write(args[0], value - (1 << 32) if value >> 31 else value)
            elif name == "lea":
                write(args[0], addr(args[1][1]))
            elif name == "add":
                write(args[0], read(args[0]) + read(args[1]))
            elif name in ("xor", "xorps"):
                require(args[0] == args[1], "clear")
                write(args[0], 0)
            elif name in ("test", "cmp"):
                a, b = map(read, args)
                zf = a == b if name == "cmp" else not (a & b)
                cf = name == "cmp" and a < b
                of = False
            elif name == "neg":
                value = read(args[0])
                of, cf = value == 1 << 63, value != 0
                write(args[0], -value)
            elif name == "lock dec":
                write(args[0], read(args[0])-1)
                zf = read(args[0]) == 0
            elif name.startswith("j"):
                take = {"jmp": True, "jo": of, "jae": not cf, "ja": not cf and not zf,
                        "je": zf, "jne": not zf}[name]
                if take:
                    pc = read(args[0])
            elif name == "call":
                target = read(args[0])
                if target == RESUME:
                    require(pending and regs["rdi"] == 0xdead, "resume")
                    return result(1)
                if target == PANIC:
                    require(pending, "nested failure")
                    return result(2)
                arg = regs["rdi"]
                if target == FREE:
                    calls.append(pack("<4Q", target, arg, regs["rsi"], regs["rdx"]))
                else:
                    calls.append(pack("<4Q", target, arg-BASE if BASE <= arg <= BASE+1024 else arg, 0, 0))
                    if faults & 1:
                        pc, action = self.handlers[here]
                        require(bool(action) == pending, "landing pad type")
                        self.unwinds.add(here)
                        pending = True
                    faults >>= 1
                for key in ("rdi", "rsi", "rdx", "rcx"):
                    regs.pop(key, None)
                regs["rax"] = 0xdead
            elif name == "ret":
                require(not pending, "lost unwind")
                return result(0)
            else:
                raise ValueError(name)
        raise ValueError("cycle")


def fixtures():
    def case(tag, faults=0, cap=11, flags=7, count=1, a=3, b=3, handle=0):
        buf = bytearray([0x55]*1024)
        buf[0x21a] = tag
        for i in range(3):
            buf[0x205+i] = (flags >> i) & 1
        for at in (0xa8, 0x138, 0x220, 0x260):
            buf[at:at+16] = pack("<QQ", cap, 0x40000+at)
        if tag in (11, 12):
            for at in (0x228, 0x240):
                buf[at:at+16] = pack("<QQ", cap, 0x40000+at)
        if tag == 9:
            buf[0x2c8], buf[0x2c0], buf[0x250] = a, b, handle
            buf[0x258:0x260] = pack("<Q", COUNT)
        return pack("<BQ", faults, count) + buf

    # Distinct capacities and indirect arguments catch accidental aliasing.
    for tag in (9, 10, 11, 12):
        for faults in range(4):
            fixture = bytearray(case(tag, faults))
            offsets = [0xa8, 0x220] if tag < 11 else [0xa8, 0x138, 0x228, 0x240, 0x260]
            for at in offsets:
                fixture[9+at:17+at] = pack("<Q", at+17)
            if tag in (10, 11):
                at = 0x238 if tag == 10 else 0x258
                fixture[9+at:17+at] = pack("<Q", 0x90000+at)
            yield fixture
    for tag in range(256):
        yield case(tag)
    for tag in range(3, 14):
        for faults in range(4):
            for flags in range(8):
                for cap in (0, 1, 1 << 63, (1 << 63)-1):
                    yield case(tag, faults, cap, flags)
    for count in (1, 2):
        for a in (2, 3):
            for b in (3, 4):
                for handle in (0, 1):
                    for faults in range(4):
                        yield case(9, faults, count=count, a=a, b=b, handle=handle)


def verify():
    image = load_target()
    callers = decode(image, 0x2ae1690, 0x2ae27b2)
    sites = [op.address for op in callers if op.mnemonic == "call" and
             op.operands[0].type == X86_OP_IMM and op.operands[0].imm == START]
    require(len(sites) == 9, "caller")
    print("RE-012 #3927 Linux x86-64 #115", SHA256)
    print("calls", *(hex(site) for site in sites))
    print("FDE", hex(START), hex(END), sha256(image.body(START, END-START)).hexdigest())
    print("bindings", *(f"{slot:#x}->{dest:#x}" for slot, dest in SLOTS.items()))
    print("LSDA", image.frame(START)["sites"])
    model = Trace(image)
    rows = list(fixtures())
    traces = [model.trace(row) for row in rows]
    require(model.visited == model.ops.keys(), f"unvisited {model.ops.keys()-model.visited}")
    require(model.unwinds == model.handlers.keys(), "untested unwind")
    expected = b"".join(traces)
    print("instructions", len(model.ops), "unwinding calls", len(model.unwinds))
    print("fixtures", len(rows), "return/resume/double panic", sorted(Counter(t[0] for t in traces).items()))
    for tag in range(3, 14):
        t = next(t for row, t in zip(rows, traces) if row[9+0x21a] == tag and row[0] == 0)
        print(tag, *(f"{va:#x}({arg:#x})" for va,arg in
                     (unpack_from("<QQ", t, 2+i*32) for i in range(t[1]))))
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for label, text in [("original", None), ("debug", None), ("guard", ("6..=8", "6..=7")),
                            ("sentinel", ("1 << 63", "1 << 62")),
                            ("nested_unwind", ("self.exit == Exit::Resume", "self.exit == Exit::DoublePanic")),
                            ("reset_offset", ("0x348, 0x2d0, 0x238", "0x348, 0x2d0, 0x240"))]:
            source = (HERE / "cleanup.rs").read_text()
            if text:
                require(source.count(text[0]) == 1, "mutation")
                source = source.replace(*text)
            (root / "cleanup.rs").write_text(source)
            opt = "-Copt-level=0" if label == "debug" else "-O"
            subprocess.run(["rustc", "+1.95.0", "--edition=2021", opt, "cleanup.rs"], cwd=root, check=True)
            actual = subprocess.check_output([root / "cleanup"], input=b"".join(rows))
            require((actual == expected) == (text is None), f"model {label}")
            print(label, sha256(actual).hexdigest(), "equal" if actual == expected else "rejected")


if __name__ == "__main__":
    verify()
