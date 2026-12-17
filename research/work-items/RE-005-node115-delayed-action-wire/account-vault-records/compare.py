"""Address, transfer direction and option niches in six action records."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here
base = d['signing'].STR
assert base == 0x600000100
arms = {31: 0x2914d00, 32: 0x240c760, 33: 0x2919850, 42: 0x290c0a0, 43: 0x28fe2f0, 44: 0x2909df0}
d['trace'](arms, list(arms.values()))
for index, expected in arms.items():
    table = 0x6095dc
    at = table + 4*index
    start = table + int.from_bytes(elf.binary[at:at+4], 'little', signed=True)
    call = elf.code(start, start+106)[-1]
    assert call.mnemonic == 'call' and call.operands[0].imm == expected


def cases():
    for flags in range(32):
        addr = bytes((flags*11+i*13) % 256 for i in range(20))
        usd = struct.pack('<Q', d['delayed'].NUMBERS[flags//2 % 10])
        deposit = bytes([(flags//2) % 2])
        pool = b'COIN:0xFE12.00'
        token = struct.pack('<3Q', 9, base, 9)
        amount = struct.pack('<3Q', 5, base+9, 5)
        invalid = struct.pack('<3Q', 1, base-1, 1)
        for slot, payload in [(32, usd+addr), (44, usd+addr), (33, token+amount+addr)]:
            head = struct.pack('<Q', slot+134)
            bad = [head+payload+bytes([n]) for n in (2, 255)]
            if slot == 33:
                bad.extend([head+invalid+amount+addr+deposit, head+token+invalid+addr+deposit])
            yield head+payload+deposit, pool, flags, bad
        yield struct.pack('<Q', 176)+usd+addr, pool, flags, []
        modify = struct.pack('<Q', 165)
        for name in [struct.pack('<Q', 1 << 63)+b'\xff'*16, bytes(24), amount]:
            yield modify+name+addr, pool, flags, [modify+invalid+addr]
        vault = struct.pack('<Q', 177)
        for x in range(3):
            for y in range(3):
                yield vault+bytes([x,y])+addr, pool, flags, [
                    vault+bytes([3,y])+addr, vault+bytes([x,255])+addr]


d['compare'](cases())
