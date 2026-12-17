"""Static #115 comparison through both delayed callers and the direct adapter."""
import csv
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
arms = [(89, b"trailingStop", 0x2915ec0)]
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


ctx['trace']([], [0x293d1a0, 0x2916310])
for ins in elf.code(0x2bd0e72, 0x2bd0edc):
    elf.show(ins)
assert ins.mnemonic == 'call' and ins.op_str == '0x2916310'


def cases():
    ptr = ctx['signing'].STR
    for flags in range(32):
        for kind in (0, 1):
            for price in (None, b'', b'89.10'):
                for side in range(4):
                    asset = ctx['delayed'].NUMBERS[(flags+side) % 8]
                    size = b'S'*[1, 31, 32, 256][side]
                    pool = b'7.5' + size + (price or b'')
                    activation = ((1 << 63, 2**64-1, 2**64-1) if price is None
                                  else (len(price), ptr+3+len(size), len(price)))
                    data = struct.pack('<QII9QIBB', 0xdf, kind, 0xfeedbeef,
                                       3, ptr, 3, len(size), ptr+3, len(size),
                                       *activation, asset, side & 1, side >> 1)
                    bad = []
                    for at in (8, 11, 92, 93, 31, 55, 87 if price is not None else 71):
                        corrupt = bytearray(data)
                        corrupt[at] = 2
                        bad.append(bytes(corrupt))
                    yield data, pool, flags, bad


ctx['compare'](cases())
