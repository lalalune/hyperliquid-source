"""Static #115 comparison through both delayed callers and the direct adapter."""
import csv
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
arms = [(86, b"voteL1Hash", 0x28ff2d0), (87, b"voteAbciDigest", 0x29aba80)]
ctx["trace"]([i for i, _, _ in arms], [va for _, _, va in arms] + [0x2dd30f0])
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
    for i, height in enumerate(ctx['delayed'].NUMBERS):
        digest = bytes((j*7 + i) % 256 for j in range(32))
        r = (height << (i*21)).to_bytes(32, 'little')
        s = bytes(range(32)) if i % 2 else bytes(reversed(r))
        v = (0, 1, 27, 28, 126, 127, 128, 129, 254, 255)[i]
        for index, _, _ in arms:
            data = struct.pack('<Q32sQ32s32sB', index+134, digest, height, r, s, v)
            for flags in range(32):
                yield data, b'', flags, []


ctx['compare'](cases())
