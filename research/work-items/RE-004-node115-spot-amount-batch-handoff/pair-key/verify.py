"""Static branch reference, with synthetic native-layout singleton rows."""
import hashlib
import itertools
import platform
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, platform.python_version(), cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, end in [(0x3c087b0, 0x3c08902), (0x2a80cb0, 0x2a8113f)]:
    cursor = start
    for i in md.disasm(elf[start-4096:end-4096], start):
        assert cursor == i.address
        ops[cursor] = i
        if (start == 0x3c087b0 or cursor < 0x2a80e4a
                or 0x2a8100c <= cursor < 0x2a81022 or 0x2a81092 <= cursor < 0x2a810d5
                or 0x2a810e4 <= cursor < 0x2a81100):
            print(hex(cursor), i.bytes.hex(), i.mnemonic, *i.op_str.split())
        cursor += i.size
    assert cursor == end


def rip(pc):
    i = ops[pc]
    assert i.reg_name(i.operands[-1].mem.base) == 'rip'
    return pc + i.size + i.disp


relocs = {a: v for a, t, v in struct.iter_unpack('<QQQ', elf[0x6be8:0x6be8+0x163cc8]) if t == 8}
for pc, target in [(0x2a80d47, 0x3c087b0), (0x2a80dc1, 0x168a370),
                   (0x2a80dec, 0x168a370), (0x2a80e02, 0x1689420), (0x2a80e22, 0x141e3a0)]:
    assert relocs[rip(pc)] == target
    print("relative", hex(pc), hex(rip(pc)), hex(target))

for pc, target in [(0x3c087c9, 0x3c08855), (0x3c087e3, 0x3c08855),
                   (0x3c0882f, 0x3c088b7), (0x3c08849, 0x3c088b7),
                   (0x3c0884f, 0x3c088aa), (0x3c088b0, 0x3c088d1),
                   (0x2a80d56, 0x2a80d9e), (0x2a80d62, 0x2a810e4),
                   (0x2a80da6, 0x2a81092), (0x2a80db3, 0x2a80dd4)]:
    assert ops[pc].operands[0].imm == target

low, high = [chr(struct.unpack_from('<I', elf, rip(pc))[0]) for pc in (0x2a80db5, 0x2a80de0)]
zero = (elf[rip(0x2a810bb):rip(0x2a810bb)+8] + elf[rip(0x2a810af):rip(0x2a810af)+1]).decode()
assert (low, high, zero) == ('@', '#', 'PURR/USDC')
print(low, high, zero, "template", elf[rip(0x2a80e0e):rip(0x2a80e0e)+3].hex())
offset = ops[0x2a80dac].operands[1].imm
factor = ops[0x2a80d58].operands[1].imm
assert offset == 100000000 and factor == 10
maximum = 2**64-1


def reference(case, swapped=False, wrap=False):
    tag, route, pair, base, n, key, value, count, ident, first, second = case
    if tag != 418 or route == 2:
        return 'skip'
    if pair >= 2:
        return 'PairIndex'
    row = struct.pack('<QQQ', 0, key, value)
    other = bytearray(160)
    for pos, word in [(24, first), (56, second), (152, ident)]:
        struct.pack_into('<Q', other, pos, word)

    def read(pc, buf):
        mem = next(op.mem for op in ops[pc].operands if op.type == cs.CS_OP_MEM)
        return struct.unpack_from('<Q', buf, mem.disp)[0]

    result = 2
    if n and read(0x3c087df, row) == base:
        v = read(0x3c0881c, row)
        result = 3
        if count and read(0x3c08842, other) == v:
            if read(0x3c0884b, other) == base:
                result = int(swapped)
            elif read(0x3c088ac, other) == base:
                result = int(not swapped)
    index = pair
    if result < 2:
        def narrow(x):
            return x & maximum if wrap else min(maximum, x)
        index = narrow(narrow(narrow(factor*v) + result) + offset)
    if index == 0:
        return zero
    if index >= offset:
        return high + str(index-offset)
    return low + str(index)


values = [0, 1, maximum] + [v+j for v in [maximum//10, (maximum-offset)//10] for j in range(-2, 3)]
cases = []
for base, pair, value, n, count, k, v, a, b in itertools.product(
        [0, 7, maximum], [0, 1], values, *([[0, 1]]*6)):
    cases.append((418, 1, pair, base, n, base ^ k, value, count, value ^ v, base ^ a, base ^ b))
for tag, route, pair in itertools.product([417, 418], [2, 255], [0, 2, maximum]):
    cases.append((tag, route, pair, *cases[0][3:]))
expected = [reference(c) for c in cases]
stream = ''.join(' '.join(map(str, c))+'\n' for c in cases)
output = subprocess.check_output([sys.argv[1]], input=stream.encode())
actual = output.decode().splitlines()
assert len(actual) == len(expected)
for c, got, want in zip(cases, actual, expected):
    assert got == want, (c, got, want)
print("matched", len(actual), "of", len(expected), hashlib.sha256(output).hexdigest())
print(sorted(set(actual)))
for mutant in [dict(swapped=True), dict(wrap=True)]:
    errors = sum(reference(c, **mutant) != want for c, want in zip(cases, expected))
    assert errors
    print(mutant, errors, "disagreements")
