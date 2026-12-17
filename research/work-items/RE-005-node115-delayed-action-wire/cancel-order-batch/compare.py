"""Native cancellation vector through Action and both DelayedAction writers."""
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(3, b'cancel', 0x25e5dd0)
d['trace']([3], [0x25e5dd0, 0x2271a40, 0x25e5290, 0x25e7c10])


def cases():
    base = d['signing'].STR
    numbers = d['delayed'].NUMBERS
    for flags in range(32):
        count = [0, 1, 2, 15, 16, 17, 10, 3][flags // 4]
        pool = b'padding!' + b''.join(
            struct.pack('<QI4s', numbers[i % 10], numbers[(i+2) % 8], b'junk')
            for i in range(count))
        def native(ptr, length, flag):
            return struct.pack('<4QB', 137, count+4, ptr, length, flag)
        ptr = base+8 if count else 2**64-1
        for flag in (0, 1):
            bad = [native(ptr, count, 2), native(ptr, count+1, flag),
                   native(base, 2**32, flag), native(base-1, 1, flag),
                   native(2**64-2, 1, flag)]
            yield native(ptr, count, flag), pool, flags, bad


d['compare'](cases())
