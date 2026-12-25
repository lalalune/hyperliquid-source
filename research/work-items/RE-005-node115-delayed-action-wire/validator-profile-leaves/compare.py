"""Static node #115 profile leaf differential. Run from repository root."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
base = ctx['signing'].STR


def trace():
    elf.arm(30, b'SignValidatorSetUpdateAction', 0x29acf90)
    elf.arm(46, b'VoteEthFinalizedValidatorSetUpdateAction', 0x29ad750)
    ctx['trace']([30, 46], [0x29acf90, 0x29ad750, 0x23cbaa0, 0x220b550,
                           0x238cb30, 0x2699d20])
    fmt = elf.binary[0x447160:0x447168]
    assert fmt == bytes.fromhex('c0012dc0012dc000')
    print('format 0x447160', fmt.hex())


def node(pool, offset, start, count, parent=0, index=0):
    struct.pack_into('<QHH', pool, offset + 528, parent, index, count)
    for i in range(count):
        k = start + i
        n = [0, 127, 128, 255, 999, 100][k % 6]
        struct.pack_into('<Q20s20s', pool, offset + 48*i, n,
                         bytes([k])*20, bytes(range(k+1, k+21)))


def records(flags, pool, height, count):
    for tag in (0xa4, 0xb4):
        record = struct.pack('<5Q', tag, base, height, count, 65536)
        if tag == 0xa4:
            record += bytes(range(65))
        bad = []
        for at, value in [(8, base-1), (8, base+len(pool)), (24, count+1),
                          (24, count-1), (16, 64)]:
            bad.append(record[:at] + struct.pack('<Q', value) + record[at+8:])
        yield record, bytes(pool), flags, bad


def cases():
    for flags in range(8):
        count = [1, 2, 6, 11][flags // 2]
        pool = bytearray(540)
        node(pool, 0, flags, count)
        yield from records(flags * 5 % 32, pool, 0, count)


if __name__ == '__main__':
    trace()
    ctx['compare'](cases())
