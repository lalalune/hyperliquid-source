"""Static #115 instruction projection and offline differential against the Rust crate."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs

if not __debug__:
    raise RuntimeError("run without -O")
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
os.chdir(ROOT)
sys.dont_write_bytecode = True
sys.path.insert(0, str(P.parent / "RE-014-packed-millis-115"))
import native

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
C = 0x4230000
T = 0x422D000
MASK = (1 << 64) - 1
STATE, STACK, OUT, CONTEXT, ASSETS, DATE = (i << 32 for i in range(1, 7))
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def decode(view, start, end):
    if not (view.fde(start) == (start, end)):
        raise AssertionError()
    data = view.read(start, end - start)
    code = {i.address: i for i in decoder.disasm(data, start)}
    if not (sum(i.size for i in code.values()) == len(data)):
        raise AssertionError()
    edges = [(i.address, i.operands[0].imm) for i in code.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    if not (all(dst in code for _, dst in edges)):
        raise AssertionError()
    print(f"FDE {start:#x}..{end:#x} bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()}"
          f" direct branches={len(edges)}")
    return code


def double(bits):
    return struct.unpack("<d", bits.to_bytes(8, "little"))[0]


def bits(value):
    return int.from_bytes(struct.pack("<d", value), "little")


class Projection:
    """Only reached scalar instructions and the caller's packed SSE2 lanes."""
    def __init__(self, image, code, row):
        self.image = image
        self.code = code
        self.words = row[:3]
        tag, amount, period, last, mult, value, idx, default, pending, token, scale = row[3:]
        self.regs = dict(r15=STATE, r14=token, rbx=OUT, rsp=STACK, rsi=CONTEXT)
        self.mem = {}
        self.put(STACK+80, 0, 16)  # scratch for absent payload (ignored below)
        self.seen = set()
        self.put(CONTEXT, CONTEXT+16)
        self.put(CONTEXT+16, CONTEXT+32)
        self.put(CONTEXT+24, DATE)
        self.put(CONTEXT+64, ASSETS)
        self.put(CONTEXT+72, 2)
        self.put(ASSETS+73, 3, 1)
        self.put(ASSETS+344+73, scale, 1)
        for j, x in enumerate((tag, amount, period, last, mult, value, idx, default)):
            self.put(STATE+j*8, x)
        self.put(STATE+64, pending, 5)
        self.put(STATE+69, 0xaaaaaaaaaa, 5)
        self.put(OUT, int("cc"*32, 16), 32)
        self.pc = C+0x704  # after saved arguments
        self.flags = None

    def put(self, addr, value, size=8):
        for j, b in enumerate(value.to_bytes(size, "little")):
            self.mem[addr+j] = b

    def get(self, addr, size=8):
        if addr < STATE:
            return int.from_bytes(self.image.view.read(addr, size), "little")
        return int.from_bytes(bytes(self.mem[addr+j] for j in range(size)), "little")

    def reg(self, r):
        name = decoder.reg_name(r)
        if name.startswith("e"):
            return "r"+name[1:]
        return "rax" if name == "al" else name.removesuffix("d").removesuffix("b")

    def address(self, op):
        m = op.mem
        base = self.pc if m.base == cs.x86.X86_REG_RIP else self.regs[self.reg(m.base)]
        return base+m.disp+(self.regs[self.reg(m.index)]*m.scale if m.index else 0)

    def read(self, op):
        if op.type == cs.CS_OP_IMM:
            return op.imm
        if op.type == cs.CS_OP_REG:
            return self.regs[self.reg(op.reg)] & ((1 << (8*op.size))-1)
        return self.get(self.address(op), op.size)

    def write(self, op, value):
        value &= (1 << (8*op.size))-1
        if op.type == cs.CS_OP_REG:
            if not (op.size >= 4):
                raise AssertionError()
            self.regs[self.reg(op.reg)] = value
        else:
            self.put(self.address(op), value, op.size)

    def step(self):
        i = self.code[self.pc]
        self.seen.add(self.pc)
        self.pc += i.size
        m = i.mnemonic
        a, *rest = i.operands
        if m in ("mov", "movzx", "movsd", "movaps", "movups", "movapd"):
            # The high lane stored at stack+88 is dead.
            self.write(a, self.read(rest[0]))
        elif m == "lea":
            self.write(a, self.address(rest[0]))
        elif m == "xor":
            if not (a.reg == rest[0].reg):
                raise AssertionError()
            self.write(a, 0)
            self.flags = 0
        elif m in ("cmp", "test"):
            x, y = self.read(a), self.read(rest[0])
            self.flags = x-y if m == "cmp" else x & y
        elif m in ("je", "jne", "jae", "ja", "jbe", "jno", "jo", "jmp"):
            if m == "jmp" or {"je": self.flags == 0, "jne": self.flags != 0,
                             "jae": self.flags >= 0, "ja": self.flags > 0,
                             "jbe": self.flags <= 0, "jo": self.flags != 0, "jno": self.flags == 0}[m]:
                self.pc = a.imm
        elif m in ("seta", "setae"):
            self.write(a, int(self.flags > 0 or (m == "setae" and self.flags == 0)))
        elif m == "or":
            self.write(a, self.read(a) | self.read(rest[0]))
        elif m == "shr":
            self.flags = self.read(a) >> self.read(rest[0])
            self.write(a, self.flags)
        elif m == "div":
            if not (self.regs["rdx"] == 0):
                raise AssertionError()
            mask = (1 << (a.size*8))-1
            self.regs["rax"], self.regs["rdx"] = divmod(self.regs["rax"] & mask, self.read(a))
        elif m == "imul":
            self.write(a, self.read(rest[0])*self.read(rest[1]))
        elif m == "mul":
            hi, lo = divmod(self.regs["rax"]*self.read(a), 1 << 64)
            self.regs.update(rdx=hi, rax=lo)
            self.flags = hi
        elif m == "unpcklps":
            x, y = self.read(a), self.read(rest[0])
            self.write(a, sum(((v >> (32*j)) & 0xffffffff) << (64*j+32*k)
                              for j in range(2) for k, v in enumerate((x, y))))
        elif m == "subpd":
            x, y = self.read(a), self.read(rest[0])
            self.write(a, sum(bits(double(x >> n & MASK)-double(y >> n & MASK)) << n
                              for n in (0, 64)))
        elif m == "unpckhpd":
            self.write(a, (self.read(a) >> 64) | ((self.read(rest[0]) >> 64) << 64))
        elif m in ("addsd", "divsd"):
            x, y = double(self.read(a) & MASK), double(self.read(rest[0]) & MASK)
            self.write(a, bits(x+y if m == "addsd" else x/y))
        else:
            raise ValueError((hex(i.address), m))

    def run(self):
        for _ in range(180):
            if self.pc == C+0x772:
                if not (self.regs["rcx"] == DATE and self.regs["rdx"] == 0):
                    raise AssertionError()
                (_, ms), _ = native.evaluate(self.image, 1, self.words)
                self.regs["rax"] = ms
                self.pc = C+0x818
            elif self.pc == C+0x891:
                if not (self.code[self.pc].operands[0].imm == T-16):
                    raise AssertionError()
                if not (self.image.view.read(self.get(self.regs["rdi"]), 19) == b"gas_auction_restart"):
                    raise AssertionError()
                self.pc = T+1
            elif self.pc == T+0x16:
                self.pc = T+0x25  # first clock read
            elif self.pc == T+0x55:
                self.pc = T+0x38c  # normal observer return, restored r14b
            elif self.pc == T+0x38f:
                self.regs["r14"] = self.regs["r14_saved"]
                self.regs["r12"] = self.regs["r12_saved"]
                self.regs["rbx"] = self.regs["rbx_saved"]
                self.pc = C+0x896
            elif self.pc == C+0x90e:
                raise IndexError("asset bounds edge")
            elif self.pc == C+0x8ec:
                if not (self.regs["rax"] == OUT):
                    raise AssertionError()
                tag = self.get(STATE)
                def raw(addr, size):
                    return self.get(addr, size).to_bytes(size, "little").hex()
                # With tag 0 the payload lane is unspecified, even on a restart.
                if self.get(OUT+16) == 0:
                    self.put(OUT+24, 0xcccccccccccccccc)
                return " ".join(map(str, (tag, self.get(STATE+8) if tag else 0,
                    self.get(STATE+24), self.get(STATE+40), raw(STATE+64, 5),
                    raw(STATE+69, 5), raw(OUT, 32))))
            else:
                if self.pc == T+1:
                    self.regs["r14_saved"] = self.regs["r14"]
                    self.regs["r12_saved"] = self.regs["r12"]
                    self.regs["rbx_saved"] = self.regs["rbx"]
                self.step()
        raise ValueError("step bound")


def cases():
    epoch = (1970 << 13) + 16
    for stamp, period, last in [
        ((0x80000000, 0, 0), 1, 0),
        (((1969 << 13)+365*16, 86399, 999999999), 1, 0),
        ((epoch, 0, 999999), 1, 0),
        ((epoch, 0, 1000000), 1, 0),
        ((epoch, 10, 0), 10, 999),
        ((epoch, 10, 0), 10, 1000),
        ((epoch, 10, 0), 10, 1001),
        ((epoch, 4294967, 295000000), 1, 0),
        ((epoch, 4294967, 296000000), 1, 0),
        ((epoch, 4294967, 296000000), 1 << 32, 1),
        ((epoch, 1, 0), MASK, 0),
        ((0x7fffffff, 0xffffffff, 0xffffffff), 1 << 32, 0),
        ((0x7fffffff, 0xffffffff, 0xffffffff), 1, MASK),
    ]:
        for tag, amount, mult, index, scale in [
            (0, 77, 2, MASK, 0), (1, 0, MASK, 0, 0), (1, MASK, 1, 1, 25),
            (1, MASK, 2, 1, 255), (1, (1 << 53)+1, 7, 1, 9),
            (1, (1 << 63)+1, 2, 1, 0), (1, 15, 3, 1, 2),
        ]:
            yield [*stamp, tag, amount, period, last, mult, 117, index, 88,
                   0x9876543201, 0x89abcdef01234567, scale]
    for scale in range(256):
        yield [epoch, 1, 0, 1, MASK-1024, 1, 0, 2, 8, 1, 9, 0x1122334400, 42, scale]


def check(image, work):
    if not (hashlib.sha256(image.data).hexdigest() == SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", SHA, "Capstone", cs.__version__)
    code = decode(image.view, C+0x6f0, C+0x91b)
    code.update(decode(image.view, T-16, T+0x41f))
    for addr, i in code.items():
        if (C+0x6fb <= addr < C+0x772 or C+0x80f <= addr < C+0x91b or
                T+1 <= addr < T+0x55 or addr in (T+0x1f5,T+0x2ef,T+0x38c,T+0x3cc)):
            print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    rows = list(cases())
    expected = []
    seen = set()
    for row in rows:
        model = Projection(image, code, row)
        expected.append(model.run())
        seen.update(model.seen)
    if not ({C+x for x in (0x82e, 0x8fa, 0x83a, 0x89f, 0x8e5)} <= seen):
        raise AssertionError()
    if not ({T+x for x in (0x38, 0x3d, 0x3f, 0x4b)} <= seen):
        raise AssertionError()
    crate = Path("src/node115-packed-millis")
    cargo = ["cargo", "+1.95.0", "build", "--manifest-path", str(crate/"Cargo.toml"),
             "--release", "--offline", "--locked", "-j2", "--target-dir", str(work)]
    subprocess.run(cargo, check=True)
    rustc = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rustc+["-V"], text=True).strip())
    driver = work/"driver"
    subprocess.run(rustc+["--edition=2021", "-O", str(P/"driver.rs"), "--extern",
                   f"node115_packed_millis={work}/release/libnode115_packed_millis.rlib",
                   "-o", str(driver)], check=True)
    def run(inputs):
        return subprocess.run([driver], input="".join(" ".join(map(str, r))+"\n" for r in inputs),
                              capture_output=True, text=True)
    result = run(rows)
    if not (result.returncode == 0):
        raise AssertionError(result.stderr)
    actual = result.stdout.splitlines()
    if not (len(actual) == len(expected)):
        raise AssertionError()
    for n, (a, b) in enumerate(zip(actual, expected)):
        if not (a == b):
            raise AssertionError((n, rows[n], a, b))
    for n in (21, 23, 24, 35, 56):
        print("row", n, *rows[n], "=>", actual[n])
    print(len(rows), "equal rows, all 256 scales, Rust stdout SHA256",
          hashlib.sha256(result.stdout.encode()).hexdigest())
    bad = rows[36].copy()
    bad[9] = 2
    try:
        Projection(image, code, bad).run()
    except IndexError as error:
        if not (str(error) == "asset bounds edge"):
            raise AssertionError()
    else:
        raise AssertionError("missing bounds edge")
    failed = run([bad])
    if not (failed.returncode != 0 and "index out of bounds" in failed.stderr):
        raise AssertionError()
    print("present index=length on equal bucket: target 0x423090e, Rust bounds panic")
    for addr, offset, before, after in [(C+0x862, 1, 0x97, 0x93), (C+0x8b0, 3, 0x40, 0x41),
                                        (T+0x3b, 0, 0x71, 0x70)]:
        data = bytearray(code[addr].bytes)
        if not (data[offset] == before):
            raise AssertionError()
        data[offset] = after
        mutant, = decoder.disasm(bytes(data), addr)
        changed = {**code, addr: mutant}
        count = sum(Projection(image, changed, r).run() != a for r, a in zip(rows, actual))
        if not (count):
            raise AssertionError()
        print(f"mutant {addr:#x} {mutant.mnemonic} {mutant.op_str}: {count}/{len(rows)} mismatches")


if __name__ == "__main__":
    image = native.Image()
    try:
        Path("work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir="work") as d:
            check(image, Path(d).resolve())
    finally:
        image.close()
