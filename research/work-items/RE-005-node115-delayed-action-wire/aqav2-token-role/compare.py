"""Static #115 comparison through both delayed callers and the direct adapter."""
import csv
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
arms = [(84, b"authorizeAqav2Role", 0x29acc40)]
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
    for token in ctx['delayed'].NUMBERS:
        head = struct.pack('<QQ', 0xda, token)
        for role in (0, 1):
            for flags in range(32):
                yield head + bytes([role]), b'', flags, [head+b'\x02', head+b'\xff']


ctx['compare'](cases())
