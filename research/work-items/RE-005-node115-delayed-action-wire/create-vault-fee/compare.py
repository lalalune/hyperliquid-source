"""Slot 7, two string spans and omitted versus present maxUsdcFee."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
base = d['signing'].STR
assert base == 0x600000100
elf.arm(7, b'createVault', 0x28fb6e0)
d['trace']([7], [0x28fb6e0, 0x293ec10])
for pos, key in [(0x28fb887-0x22fd1a6, b'nonce'), (0x28fb8ca-0x22fc790, b'maxUsdcFee')]:
    raw = elf.binary[pos:pos+len(key)]
    print(hex(pos), raw.hex(), raw)
    assert raw == key


def cases():
    numbers = d['delayed'].NUMBERS
    for flags in range(32):
        n = flags // 2
        name = b'N' * [0, 1, 31, 32][n % 4]
        desc = b'D' * [255, 256, 0, 1][n % 4]
        pool = desc + name
        fields = [141, 0, 2**64-1, len(name), base+len(desc), len(name),
                  len(desc), base, len(desc), numbers[n % 10], numbers[(n+3) % 10]]
        for fee in (None, numbers[(n+7) % 10]):
            if fee is not None:
                fields[1:3] = [1, fee]
            def record(**changes):
                values = fields.copy()
                for index, value in changes.items():
                    values[int(index)] = value
                return struct.pack('<11Q', *values)
            bad = [record(**{str(index): value}) for index, value in [
                (1, 2), (1, 1 << 32), (5, len(name)+1), (8, len(pool)+1),
                (5, 1 << 32), (8, 2**64-1)]]
            yield record(), pool, flags, bad


d['compare'](cases())
