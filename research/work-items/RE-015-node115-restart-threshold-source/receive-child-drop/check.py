"""Compare synthetic Rust traces to the static branch tree of #115."""
import hashlib
import itertools
import subprocess
import sys
from pathlib import Path

import capstone as cs

base = 0x2ac0140
elf = Path('artifacts/node/115/hl-node').read_bytes()
body = elf[base-4096:base-4096+181]
assert hashlib.sha256(body).hexdigest() == 'bcb2383ef8962f1d081c83b1b2151edc52b0c73601972128178b7a79fac19bfe'
# LSDA cleanup-only row at +126, length 3, landing +149.
assert elf[0x25bc0c:0x25bc1a].hex() == 'ffff010a7e039501008101340000'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {i.address-base: i for i in md.disasm(body, base)}
print('capstone', cs.__version__)
for at in (0x2c, 0x5a, 0xa7):
    i = ops[at]
    assert i.address+i.size+i.operands[0].mem.disp == 0x64df4a0
assert ops[0xb0].operands[0].imm == 0x63f0a50
assert ops[0x7e].operands[0].mem.disp == 0x20
assert ops[0x73].mnemonic == 'lock cmpxchg'
assert [ops[o].operands[0 if o == 50 else 1].mem.disp for o in
        (7, 0x32, 0x3b, 0x17, 0x1f, 0x4b, 0x54, 0x62, 0x98, 0xa1)] == [
            160, 152, 144, 0, 8, 72, 80, 136, 32, 40]
for at, name, dest in [(17,'je',50),(21,'jne',141),(29,'je',141),
                       (57,'jne',129),(69,'je',98),(73,'jne',129),
                       (82,'je',129),(120,'je',129),(139,'jne',31),(159,'je',173)]:
    assert ops[at].mnemonic == name and ops[at].operands[0].imm == base+dest
outer_live, middle_live, inner_live, old, new = (
    ops[o].operands[1].imm for o in (14, 50, 66, 110, 105))
print('suspended tags, expected, replacement',outer_live,middle_live,inner_live,old,new)


def trace(case, expected=old, replacement=new):
    outer, middle, inner, mask, state, panic = case
    events = []
    unwound = 0

    def release(bit):
        if mask & bit:
            events.extend([bit, bit*10, 0])

    if outer == outer_live:
        if middle == middle_live:
            if inner == inner_live:
                if state == expected:
                    state = replacement
                else:
                    events.append(99)
                    unwound = panic
            elif inner == 0:
                release(4)
        release(2)
    elif outer == 0:
        release(1)
    return f'{state} {unwound} {events}'


tags = (0, 1, 2, 3, 4, 255)
cases = list(itertools.product(tags, tags, tags, range(8),
                               (204, 132, 205, 2**64-1), range(2)))
want = [trace(x) for x in cases]
for binary in sys.argv[1:]:
    raw = subprocess.check_output([binary])
    rows = raw.decode().splitlines()
    for case, actual, expected in zip(cases, rows, want, strict=True):
        assert actual == expected, (case, actual, expected)
    print(binary, len(rows), 'equal rows', hashlib.sha256(raw).hexdigest())
    for pair in [(old ^ 1, new), (old, new ^ 1)]:
        missed = sum(trace(x, *pair) != y for x,y in zip(cases, rows))
        assert missed
        print('mutated CAS', pair, 'mismatches', missed)
