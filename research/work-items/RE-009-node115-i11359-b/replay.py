# SPDX-License-Identifier: MIT
"""Static branch and store comparison. Only the independent Rust probe runs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import operator
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
N = 0x10f8
H = N
B = H + 0x44
MAX = 2**64 - 1


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def evidence():
    require(sha256(target.read_bytes()).hexdigest() == digest, "wrong ELF")
    print("RE-009 #11359", digest)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    code = {}
    with target.open("rb") as f, open("work/index/node-115-fde.tsv") as index:
        section = ELFFile(f).get_section_by_name(".text")
        spans = {(0x5a04e40, 0x5a065f8), (0x5483850, 0x5483f43)}
        next(index)
        for row in index:
            a, b = (int(x, 16) for x in row.split()[:2])
            if (a, b) in spans:
                spans.remove((a, b))
                f.seek(a - section["sh_addr"] + section["sh_offset"])
                data = f.read(b-a)
                print(hex(a), hex(b), sha256(data).hexdigest())
                code.update((i.address, i) for i in decoder.disasm(data, a))
        require(not spans, spans)
    for pc in (0x5a04e71, 0x5a04e93, 0x5a04ebb, 0x5a04fde, 0x5a04fe6,
               0x5a04fe9, 0x5483867, 0x548386f):
        print(hex(pc), code[pc].mnemonic, code[pc].op_str)
    require(code[0x5a04fe9].operands[0].imm == 0x5483850, "call")
    return code


def predicates(code):
    # Source loads for left and right sides of each unsigned comparison.
    # Origins follow header in rax, state in rcx and payload reloaded via rsp.
    def field(pc, base=0, operand=1):
        op = code[pc].operands[operand]
        at = base + op.mem.disp
        return lambda buf: int.from_bytes(buf[at:at+op.size], "little")

    pairs = [
        (field(0x5a04ec3), lambda _: code[0x5a04ed1].operands[1].imm),
        (field(0x5a04eca), field(0x5a04ed7)),
        (field(0x5a04e93, H), field(0x5a04e97, H)),
        (field(0x5a04ef3), field(0x5a04e97, H)),
        (field(0x5a04f05), field(0x5a04ea3, H)),
        (field(0x5a04f09), field(0x5a04ea7, H)),
        (field(0x5a04f29, H), field(0x5a04f3d, B)),
        (field(0x5a04f52, operand=0), lambda _: code[0x5a04f52].operands[1].imm),
    ]
    ops = dict(jne=operator.ne, jb=operator.lt, je=operator.eq, jbe=operator.le)
    rules = []
    idx = -1
    for pc, i in sorted(code.items()):
        if 0x5a04ec3 <= pc < 0x5a04f5f:
            if i.mnemonic == "cmp":
                idx += 1
            if i.mnemonic.startswith("j"):
                dst = i.operands[0].imm
                print(hex(pc), i.mnemonic, hex(dst))
                rules.append((pc, ops[i.mnemonic], dst, *pairs[idx]))
    require(len(rules) == 9 and idx == 7, "guard shape")
    return rules


def oracle(buf, rules, code):
    state = bytearray(buf[:N])
    skip = 0
    for pc, test, dest, left, right in rules:
        if pc >= skip and test(left(buf), right(buf)):
            if dest >= 0x5a04f5f:
                return dest, state
            skip = dest

    # First differing lane decides. SETcc true skips rotation, JA takes it.
    for k, pc in enumerate([0x5483890, 0x548389d, 0x54838aa]):
        cond = code[pc].mnemonic
        def lane(at):
            start = at + 4*k
            return int.from_bytes(buf[start:start+4], "little", signed=cond == "setle")
        x, y = lane(H+0x38), lane(0x60)
        if x != y:
            if x > y:
                state[0x6c:0x78] = buf[0x60:0x6c]
                state[0x60:0x6c] = buf[H+0x38:H+0x44]
            break
    inc = (int.from_bytes(buf[40:48], "little")+1) & MAX
    for pc in (0x54838e5, 0x54838e9, 0x54838f1, 0x54838f5, 0x54838fc):
        i = code[pc]
        at = i.operands[0].mem.disp
        value = {"rdx": (inc or MAX).to_bytes(8, "little"),
                 "rcx": buf[H+24:H+32], "0": bytes(8)}[i.op_str.split(", ")[1]]
        state[at:at+8] = value
    return 0, state


def cases():
    def put(b, off, v, width=8):
        b[off:off+width] = v.to_bytes(width, "little")
    base = bytearray([0xa5])*(B+24)
    for at, v in [(40, 73), (48, 8), (H+24, 9), (H+32, 8),
                  (0x10e8, 1), (0x10f0, 74), (H+16, 2), (B+16, 2)]:
        put(base, at, v)
    base[0xb9a] = 3
    base[24:40] = base[H+40:H+56] = bytes(range(16))
    base[96:108] = bytes(12)
    put(base, H+56, 1, 12)
    for mask in range(128):
        b = base.copy()
        for j, (at, v) in enumerate([(0x10f0, 72), (H+24, 8), (48, 7),
                                     (H+40, 0), (H+48, 0), (B+16, 1), (0xb9a, 4)]):
            if mask >> j & 1:
                put(b, at, v, 1 if j == 6 else 8)
        yield "combined", b
    for at in range(H+16, B):
        for bit in range(8):
            b = base.copy()
            b[at] ^= 1 << bit
            yield "header-" + ("count", "round", "parent", "time", "time", "clock", "clock")[(at-H-16)//8], b
    for tag in range(256):
        b = base.copy()
        b[0xb9a] = tag
        yield "feature", b
    for height in [73, MAX-1, MAX]:
        for tag in [0, 1]:
            for stop in [0, 73, MAX]:
                b = base.copy()
                for at, v in [(40, height), (0x10e8, tag), (0x10f0, stop),
                              (H+24, MAX), (48, MAX-1), (H+32, MAX-1)]:
                    put(b, at, v)
                yield "boundary", b
    for k in range(3):
        for x in [0, 1, 2**31, 2**32-1]:
            for y in [0, 1, 2**31, 2**32-1]:
                b = base.copy()
                put(b, H+56, 0, 12)
                put(b, H+56+k*4, x, 4)
                put(b, 96+k*4, y, 4)
                yield "clock", b


def main():
    code = evidence()
    rules = predicates(code)
    inputs = list(cases())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        exe = tmp + "/probe"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", packet/"replay.rs",
                        "-o", exe], check=True)
        raw = subprocess.check_output([exe], input=b"".join(b for _, b in inputs))
    require(len(raw) == len(inputs)*(N+1), "output length")
    exits = [0, 0x5a062d4, 0x5a06235, 0x5a0621d, 0x5a0624a,
             0x5a0626d, 0x5a06290, 0x5a062b6]
    counts = Counter()
    for index, (name, buf) in enumerate(inputs):
        dest, expected = oracle(buf, rules, code)
        pos = index*(N+1)
        actual = raw[pos+1:pos+1+N]
        require(exits[raw[pos]] == dest and actual == expected, (name, index, hex(dest)))
        counts[name, dest] += 1
    require(set(d for n, d in counts) == set(exits), "missing outcome")
    for (name, dest), count in sorted(counts.items()):
        print(name, hex(dest) if dest else "begin", count)
    print("PASS", len(inputs), "records", N, "state bytes compared per record")


if __name__ == "__main__":
    main()
