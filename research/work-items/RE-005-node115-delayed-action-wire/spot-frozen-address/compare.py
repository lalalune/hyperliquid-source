"""Static #115 comparison through both delayed callers and the direct adapter."""
import csv
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
arms = [(57, b'SystemSpotSendAction', 0x290b620),
        (58, b'deployerSendToEvmForFrozenUser', 0x291c1a0)]
ctx['trace']([a[0] for a in arms], [a[2] for a in arms])
for index, name, va in arms:
    elf.arm(index, name, va)
    for caller in (ctx['delayed'].INLINE, ctx['delayed'].BORROWED):
        target = 0x2bcbbf0 if caller == ctx['delayed'].INLINE else 0x2bce570
        calls = [i for i in elf.code(caller, elf.extents[caller])
                 if i.mnemonic == 'call' and i.op_str == hex(target)]
        assert len(calls) == 1
        elf.show(calls[0])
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
    for i, n in enumerate(numbers):
        address = bytes(20) if not i else bytes(range(i, i+19)) + b'\xff'
        for index, _, _ in arms:
            native = struct.pack('<QQ', index+134, n)
            if index == 57:
                native += struct.pack('<Q', numbers[-i] if i else 0)
            for flags in range(32):
                yield native + address, b'', flags, []


ctx['compare'](cases())
