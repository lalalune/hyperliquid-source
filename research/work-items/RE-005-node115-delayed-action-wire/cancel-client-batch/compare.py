"""Native cancellation vector through Action and both DelayedAction writers."""
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(4, b'cancelByCloid', 0x25e2180)
call = elf.code(0x25e2bf8, 0x25e2bfe)[0]
slot = call.address + call.size + call.operands[0].mem.disp
formatter = elf.image.relative[slot]
print('R_X86_64_RELATIVE', hex(slot), hex(formatter))
assert (slot, formatter) == (0x64e4d08, 0x2eabb50)
for va in (0x2eabb89, 0x2eabbaa):
    lea = elf.code(va, va+7)[0]
    table = va+7+lea.operands[1].mem.disp
    digits = elf.image.read(table, 16)
    print(hex(va), hex(table), digits.hex())
    assert digits == b"0123456789abcdef"
d['trace']([4], [0x25e2180, 0x22784d0, 0x25e2ae0, 0x25e7c10, formatter])


def cases():
    base = d['signing'].STR
    numbers = d['delayed'].NUMBERS
    for flags in range(32):
        count = [0, 1, 2, 15, 16, 17, 10, 3][flags // 4]
        pool = b'padding!' + b''.join(
            struct.pack('<16sI', bytes((i*17+j) % 256 for j in range(16)), numbers[i % 8])
            for i in range(count))
        def native(ptr, length, flag):
            return struct.pack('<4QB', 138, count+4, ptr, length, flag)
        ptr = base+8 if count else 2**64-1
        for flag in (0, 1):
            bad = [native(ptr, count, 2), native(ptr, count+1, flag),
                   native(base, 2**32, flag), native(base-1, 1, flag),
                   native(2**64-2, 1, flag)]
            yield native(ptr, count, flag), pool, flags, bad


d['compare'](cases())
