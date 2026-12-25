"""Use the actual MOVQ and MOVAPD operands to model the two SSE2 conversions."""
from pathlib import Path
import math
import runpy
import struct
import subprocess

base = Path(__file__).resolve().parent.parent
j = runpy.run_path(str(base / 'member-sum-location/overflow.py'))['j']
check, read, rel32 = (j[k] for k in ('check', 'read', 'rel32'))


def operands(image, va):
    code = read(image, va, 511)
    slot = rel32(code, va, 135)
    rows = subprocess.check_output(['readelf', '-Wr', image.stream.name], text=True)
    row, = [line for line in rows.splitlines() if line.startswith(f'{slot:016x} ')]
    print(row)
    check(row.split()[2:] == ['R_X86_64_GLOB_DAT', '0000000000000000',
                              'memcmp@GLIBC_2.2.5', '+', '0'])
    check(code[132:135] == bytes.fromhex('4c8b2d'))
    check(code[281:294] == bytes.fromhex('ba14000000488d7c242041ffd5'))
    values = []
    for off, width in ((406, 8), (418, 16)):
        addr = rel32(code, va, off)
        value = read(image, addr, width)
        print(hex(va+off), hex(addr), value.hex())
        values.append(value)
    return b''.join(values)


target = operands(j['elf'], j['caller'])
local = operands(j['exe'], j['cv'])
check(target == local)
for i in range(len(local)):
    bad = bytearray(local)
    bad[i] ^= 1
    check(bad != target)
high0, high1, bias0, bias1 = struct.unpack('<IIdd', target)


def convert(n):
    lanes = struct.pack('<4I', n & 0xffffffff, high0, n >> 32, high1)
    low, high = struct.unpack('<dd', lanes)
    return (high - bias1) + (low - bias0)


for n in [0, 1, 2**32-1, 2**32, 2**53-1, 2**53, 2**53+1, 2**53+3, 2**64-1]:
    print(n, convert(n).hex())
    check(convert(n) == float(n))
out = Path('work/member_joint/threshold.tsv')
different = 0
with out.open('w') as f:
    for n in range(1, 65):
        for m in range(1, n+1):
            q = m/n
            for x in (math.nextafter(q, 0), q, math.nextafter(q, math.inf)):
                product = x * convert(n)
                result = convert(m) > product
                different += result != (m/n > x)
                if (m, n) == (15, 22):
                    print('15/22', x.hex(), product.hex(), result)
                print(n, m, struct.pack('>d', x).hex(), int(result), file=f)
check(different > 0)
print('ratio disagreements', different, 'of 6240; 24 operand mutations rejected')
