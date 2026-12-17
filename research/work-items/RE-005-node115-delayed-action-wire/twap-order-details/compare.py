"""Check the delayed TWAP order handoff and all five optional shapes."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(36, b'twapOrder', 0x28bd1a0)
d['trace']([36], [0x28bd1a0, 0x292bc40, 0x292c3c0, 0x41c57f0])


def cases():
    base = d['signing'].STR
    missing = 1 << 63
    values = d['delayed'].NUMBERS
    quantities = [0, 1, 10, 100, 1000, 10000, 100000, 1000000, 10000000,
                  99999999, 100000000, 100000001, 123450000, 2**32, 10**18, missing-1]
    for flags in range(32):
        k = flags // 2
        size = [0, 1, 31, 32, 255, 256][k % 6]
        pool = b'!' + b'4'*size + b'0.01'
        for shape in range(5):
            r = bytearray(b'\xa5'*87)
            struct.pack_into('<Q', r, 0, 170)
            struct.pack_into('<QQI3B', r, 64, quantities[k], values[k % 10],
                             values[k % 8], k & 1, k >> 1 & 1, k >> 2 & 1)
            bad = [(64, '<Q', missing), (84, 'B', 2), (85, 'B', 255), (86, 'B', 2)]
            if shape == 0:
                struct.pack_into('<Q', r, 8, missing+1)
            elif shape in (1, 2):
                struct.pack_into('<Q', r, 8, missing)
            else:
                struct.pack_into('<3QB', r, 8, 4, base+1+size, 4, k >> 3)
                bad.extend([(16, '<Q', base-1), (32, 'B', 2)])
            if shape in (2, 4):
                struct.pack_into('<3Q', r, 40, size, base+1, size)
                bad.append((56, '<Q', 2**32))
            elif shape:
                struct.pack_into('<Q', r, 40, missing)
            corrupt = []
            for at, fmt, val in bad:
                b = r.copy()
                struct.pack_into(fmt, b, at, val)
                corrupt.append(bytes(b))
            yield bytes(r), pool, flags, corrupt


d['compare'](cases())
