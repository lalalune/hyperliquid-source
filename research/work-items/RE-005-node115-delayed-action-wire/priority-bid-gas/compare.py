"""Static #115 comparison through both delayed callers and the direct adapter."""
import csv
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
arms = [(80, b"gossipPriorityBid", 0x2915520)]
ctx["trace"]([i for i, _, _ in arms], [va for _, _, va in arms])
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
    numbers = ctx['delayed'].NUMBERS
    for i, slot in enumerate(numbers):
        ip = bytes(range(256))[:(0, 1, 4, 15, 31, 32, 39, 128, 255, 256)[i]]
        for present in (0, 1):
            data = struct.pack('<QII5Q', 214, present, 0, numbers[-1-i],
                               len(ip), ctx['signing'].STR, len(ip), slot)
            bad = [data[:8] + struct.pack('<I', 2) + data[12:],
                   data[:40] + struct.pack('<Q', len(ip)+1) + data[48:]]
            for flags in range(32):
                yield data, ip, flags, bad


ctx['compare'](cases())
