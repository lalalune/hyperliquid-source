"""Compare raw byte payloads through direct and delayed serializers."""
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
elf.arm(8, b'evmRawTx', 0x29aad30)
d['trace']([8], [0x29aad30, 0x22781c0, 0x2a315b0, 0x25e80c0])
base = d['signing'].STR
lines, want = [], []


def add(record, mode, output=None):
    lines.append(f'{keys} {mode} {record.hex()} {pool.hex()}\n')
    want.append('rejected' if output is None else output.hex())


def action(ptr, n):
    return struct.pack('<4Q', 142, length+8, ptr, n)


for flags in range(32):
    keys, human, front, present, actor = [(flags >> i) & 1 for i in range(5)]
    for length in (0, 1, 14, 15, 126, 127, 255, 256):
        pool = b'offset!!' + bytes((i*199) % 256 for i in range(length))
        ptr = base+8 if length else 2**64-1
        native = action(ptr, length)
        objects = [(base, pool)]
        body = native[8:].ljust(232, b'\xa5')
        inner = bytes.fromhex(oracle.wire(8, body, objects, keys, human))
        r = bytearray(326 if not actor else 314)
        struct.pack_into('<2Q', r, 0, present, 128)
        r[16:256] = native[:8]+body
        struct.pack_into('<2Q', r, 256, 65536, 127)
        r[292:294] = bytes([front, actor])
        r[294:] = bytes(range(len(r)-294))
        a, b = [delayed.envelope(oracle, va, r, objects, keys, human)
                for va in (delayed.INLINE, delayed.BORROWED)]
        assert a == b and a.count(inner) == 1
        print(flags, length, len(inner), inner[:22].hex(), hashlib.sha256(a).hexdigest())
        if not human:
            add(native, '-', b'pre'+inner)
        add(r, human, a)
        add(native[:-1], '-')
        for bad in (action(base-1, 1), action(base+8, length+1),
                    action(2**64-1, 2), action(base, 2**32),
                    native[:7]+b'\xff'+native[8:]):
            add(bad, '-')
            r[16:48] = bad
            add(r, human)

with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(lines),
                                     text=True).splitlines()
assert len(actual) == len(want)
print('pairs', 32*8, 'matches', sum(x == y and x != 'rejected' for x,y in zip(actual,want)),
      'rejects', actual.count('rejected'), hashlib.sha256('\n'.join(actual).encode()).hexdigest())
for i, (x, y) in enumerate(zip(actual, want)):
    assert x == y, (i, x, y)
