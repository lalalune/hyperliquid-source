"""Native asset offsets, leverage representation and signed ntli thresholds."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
base = d['signing'].STR
assert base == 0x600000100
arms = {
    37: (b'updateIsolatedMargin', 0x25e4cd0),
    38: (b'topUpIsolatedOnlyMargin', 0x291a670),
    39: (b'updateLeverage', 0x25e3080),
}
for index, (name, va) in arms.items():
    elf.arm(index, name, va)
d['trace'](arms, [va for name, va in arms.values()] + [0x25e8e80])


def cases():
    unsigned = d['delayed'].NUMBERS[:8]
    signed = [-2**63, -2**31-1, -2**31, -32769, -32768, -129, -128, -33, -32,
              -1, 0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**63-1]
    for flags in range(32):
        n = flags // 2
        asset = unsigned[n % 8]
        flag = n // 8
        for value in (signed[n % 10], signed[n % 10 + 10]):
            head = struct.pack('<QqI', 171, value, asset)
            yield head+bytes([flag]), b'', flags, [head+b'\x02', head+b'\xff']
        pool = b'!' + b'9' * [1, 31, 32, 255, 256][n % 5]
        length = len(pool)-1
        def topup(ptr, size):
            return struct.pack('<4QI', 172, length, ptr, size, asset)
        yield topup(base+1, length), pool, flags, [
            topup(base-1, 1), topup(base+1, length+1), topup(base, 2**32)]
        head = struct.pack('<QII', 173, unsigned[(n+3) % 8], asset)
        yield head+bytes([1-flag]), b'', flags, [head+b'\x02', head+b'\xff']


d['compare'](cases())
