"""Static arithmetic projection of 38e0c3e..38e0ce3 vs independent Rust."""
import hashlib
import itertools
import subprocess
import sys
from pathlib import Path

import capstone

target = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(target).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
base = 0x38e0c3e
body = target[base-4096:0x38e0ce3-4096]
ins = {i.address: i for i in md.disasm(body, base)}
assert sum(i.size for i in ins.values()) == len(body)
print("capstone", capstone.__version__, "block", hashlib.sha256(body).hexdigest())
def imm(pc):
    op = ins[0x38e0000 + pc].operands[-1]
    assert op.type == capstone.CS_OP_IMM
    return op.imm

assert ins[0x38e0c53].mnemonic == "jg" and imm(0xc53) == 0x38e0c7a
assert ins[0x38e0cdf].mnemonic == "cmovg"
def signed(value):
    return ((value + 2**31) % 2**32) - 2**31

def projected(date, sec, ns, divisor_shift):
    year = date >> imm(0xc3e)
    x = year - 1
    adjust = 0
    if year <= 0:
        cycles = (((1-year) * imm(0xc5d)) >> imm(0xc64)) + 1
        x += cycles * imm(0xc6a)
        adjust = cycles * signed(imm(0xc74))
    centuries = (x * imm(0xc91)) >> imm(0xc9f)
    days = ((date >> imm(0xc7a)) & imm(0xc7d)) + adjust
    days += ((x * imm(0xc85)) >> imm(0xc8b)) - centuries + (centuries >> imm(0xca8))
    days += signed(imm(0xcaf))
    total = (days * imm(0xcb8) + sec) * imm(0xccf) + ((ns * imm(0xcc4)) >> divisor_shift)
    return max(total, 0)

rows = [((y<<13) | (d<<4) | f,s,n) for y,d,f,s,n in itertools.product(
    [-262144,-400,-1,0,1,1900,1969,1970,1971,1999,2000,2001,2100,2101,2401,262143],
    [0,1,59,60,365,366,511], [0,15], [0,1,86399,2**32-1],
    [0,999999,1000000,999999999,1001000000,1999999999,2**32-1])]
data = ''.join('%d %d %d\n' % r for r in rows).encode()
expected = [projected(*r,imm(0xccb)) for r in rows]
wrong = [projected(*r,imm(0xccb)-1) for r in rows]
bad = sum(a != b for a,b in zip(expected,wrong))
assert bad > 0
print("wrong fractional shift rejected",bad,"of",len(rows))
for exe in sys.argv[1:]:
    raw = subprocess.check_output([exe],input=data)
    assert list(map(int,raw.splitlines())) == expected
    print(exe,len(rows),"matched",hashlib.sha256(raw).hexdigest())
print("sample",rows[-1],expected[-1])
