"""Compare two staking layouts through direct and delayed callers."""
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf, oracle, delayed = d['elf'], d['oracle'], d['delayed']
elf.packet = here.parent / 'account-vault-records'
elf.arm(11, b'linkStakingUser', 0x2d3ea40)
elf.arm(34, b'tokenDelegate', 0x2408af0)
d['trace']([11,34], [0x2d3ea40, 0x2408af0, 0x226a340])
lines, want = [], []
pool = b''
objects = []


def add(record, mode, output=None):
    lines.append(f'{keys} {mode} {record.hex()} \n')
    want.append('rejected' if output is None else output.hex())


edges = (0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1)
for flags in range(32):
    keys, human, front, present, actor = [(flags >> i) & 1 for i in range(5)]
    for slot in (11, 34):
        for j, nonce in enumerate(edges):
            native = bytearray(struct.pack('<Q', 134+slot))
            native += (0, 16, 2**130, 2**256-1)[flags % 4].to_bytes(32, 'little')
            if slot == 34:
                native += struct.pack('<Q', edges[9-j])
            native += struct.pack('<Q', nonce)
            native += bytes((i*173*j) % 256 for i in range(20))
            native += bytes([(flags+j) % 4, (flags+j//4) % 2])
            body = native[8:].ljust(232, b'\xa5')
            inner = bytes.fromhex(oracle.wire(slot, body, objects, keys, human))
            r = bytearray(326 if not actor else 314)
            struct.pack_into('<2Q', r, 0, present, 128)
            r[16:256] = native[:8]+body
            struct.pack_into('<2Q', r, 256, 65536, 127)
            r[292:294] = bytes([front, actor])
            r[294:] = bytes(range(len(r)-294))
            a, b = [delayed.envelope(oracle, va, r, objects, keys, human)
                    for va in (delayed.INLINE, delayed.BORROWED)]
            assert a == b and a.count(inner) == 1
            print(flags, slot, nonce, len(inner), inner[:22].hex(), hashlib.sha256(a).hexdigest())
            if not human:
                add(native, '-', b'pre'+inner)
            add(r, human, a)
            add(native[:-1], '-')
            for offset, bad_value in ((7, 1), (-2, 4), (-1, 2)):
                bad = native.copy()
                bad[offset] = bad_value
                add(bad, '-')
                r[16:16+len(bad)] = bad
                add(r, human)
with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(lines),
                                     text=True).splitlines()
assert len(actual) == len(want)
print('pairs', 32*2*len(edges), 'matches', sum(x == y and x != 'rejected' for x,y in zip(actual,want)),
      'rejects', actual.count('rejected'), hashlib.sha256('\n'.join(actual).encode()).hexdigest())
for i, (x, y) in enumerate(zip(actual, want)):
    assert x == y, (i, x, y)
