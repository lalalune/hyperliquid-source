"""Static #115 comparison through both delayed callers and the direct adapter."""
import csv
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
arms = [(88, b"activateOutcomeDeployer", 0x269fc10)]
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


ctx["trace"]([], [0x269fa30])
for ins in elf.code(0x2bce92e, 0x2bce998):
    elf.show(ins)
assert ins.mnemonic == "call" and ins.op_str == "0x269fa30"


def cases():
    ptr = ctx['signing'].STR
    for flags in range(32):
        yield struct.pack('<QQ', 0xde, 1 << 63), b'', flags, []
        for n in (0, 1, 31, 32, 255, 256):
            pool = b'!' + b'V'*n
            def record(p, length):
                return struct.pack('<4Q', 0xde, n, p, length)
            yield record(ptr+1, n), pool, flags, [
                record(ptr+1, n+1), record(ptr-1, 1), record(2**64-1, 2),
                record(ptr, 1 << 32)]


ctx['compare'](cases())
