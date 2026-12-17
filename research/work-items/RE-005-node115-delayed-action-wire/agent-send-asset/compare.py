"""Paired agent and chain-bearing asset records on the same synthetic pool."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
driver = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
driver['elf'].packet = here
base = driver['signing'].STR
assert base == 0x600000100
driver['trace']([81, 69], [0x2409e80, 0x2409a20, 0x24586c0, 0x2459630])


def cases():
    sizes = [0, 1, 31, 32, 255, 256, 257]
    for flags in range(32):
        pool, spans = bytearray(), bytearray()
        for i in range(6):
            size = sizes[(flags//2 + i) % len(sizes)]
            spans.extend(struct.pack('<3Q', size, base+len(pool), size))
            pool.extend(bytes([65+i])*size)
        nonce = driver['delayed'].NUMBERS[flags//2 % 10]
        for tag in (0xd7, 0xcb):
            action = struct.pack('<Q', tag) + spans
            if tag == 0xcb:
                action += bytes(range(32))
            action += struct.pack('<Q', nonce)
            if tag == 0xcb:
                action += bytes([flags//2 % 4])
            invalid = []
            for i in range(6):
                for pointer, size in [(base-1, 1), (base+len(pool), 1),
                                      (2**64-1, 2), (base, 2**32)]:
                    bad = bytearray(action)
                    struct.pack_into('<2Q', bad, 16+i*24, pointer, size)
                    invalid.append(bytes(bad))
            yield action, pool, flags, invalid


driver['compare'](cases())
