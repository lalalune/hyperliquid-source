"""Static #115 comparison through both delayed callers and the direct adapter."""
import csv
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
arms = [(59, b'SystemUsdClassTransferAction', 0x2410a50),
        (82, b'hip3LiquidatorTransfer', 0x2918c90)]
ctx['trace']([59, 82], [va for _, _, va in arms])
for index, name, va in arms:
    elf.arm(index, name, va)
    for entry in (ctx['delayed'].BORROWED, ctx['delayed'].INLINE):
        for ins in elf.code(entry, elf.extents[entry]):
            if ins.mnemonic == 'call' and ins.op_str in ('0x2bcbbf0', '0x2bce570'):
                elf.show(ins)
    with (here.parent / 'records.tsv').open() as f:
        frozen = [r for r in csv.DictReader(f, delimiter='\t') if int(r['index']) == index]
    assert len(frozen) == 4
    for r in frozen:
        flags = int(r['flags'])
        result = ctx['oracle'].wire(index, bytes(232), [], flags & 1, flags >> 1 & 1)
        assert result == r['action']
        print('frozen', index, flags, result)


def cases():
    base = ctx['signing'].STR
    for i, n in enumerate(ctx['delayed'].NUMBERS):
        length = (0, 1, 3, 7, 15, 31, 32, 254, 255, 256)[i]
        dex = (b'dex1' * 64)[:length]
        for sample in range(64):
            flags = sample & 31
            for index, _, _ in arms:
                head = struct.pack('<Q', 134 + index)
                pool = b''
                bad = []
                tail = struct.pack('<QB', n, sample >> 5)
                if index == 82:
                    pool = b'_' + dex
                    if length:
                        for ptr, size in [(base-1, length), (base+2, length),
                                          (2**64-1, length), (base, 2**32)]:
                            bad.append(head + struct.pack('<3Q', length, ptr, size) + tail)
                    head += struct.pack('<3Q', length, base+1, length)
                native = head + tail
                bad.extend(native[:-1] + bytes([b]) for b in (2, 255))
                yield native, pool, flags, bad


ctx['compare'](cases())
