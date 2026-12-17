"""Compare sendToEvmWithData payloads through direct and delayed serializers."""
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
elf.arm(75, b'sendToEvmWithData', 0x240f270)
d['trace']([75], [0x240f270, 0x2458f40, 0x245b4b0, 0x22781c0, 0x2a315b0, 0x25e80c0])
base = d['signing'].STR
lines, want = [], []


def add(record, mode, output=None):
    lines.append(f'{keys} {mode} {record.hex()} {pool.hex()}\n')
    want.append('rejected' if output is None else output.hex())


for flags in range(32):
    keys, human, front, present, actor = [(flags >> i) & 1 for i in range(5)]
    for j, length in enumerate((0, 1, 14, 15, 126, 127, 255, 256)):
        pool = b'offset!!'
        native = bytearray(190)
        native[0] = 209
        for i, value in enumerate((b'TOK', b'1.25', b'dex' if j else b'', b'z'* (31+j),
                                   bytes(k*199 % 256 for k in range(length)))):
            ptr = base+len(pool) if value else 2**64-1
            struct.pack_into('<3Q', native, 8+i*24, len(value)+3, ptr, len(value))
            pool += value
        native[136:168] = (0, 15, 16, 255, 256, 2**64, 2**128, 2**256-1)[j].to_bytes(32, 'little')
        numbers = (0, 127, 128, 255, 256, 65536, 2**32, 2**64-1)
        struct.pack_into('<QQIBB', native, 168, numbers[j], numbers[7-j],
                         numbers[j] & 0xffffffff, j & 1, (j >> 1) & 3)
        objects = [(base, pool)]
        body = native[8:].ljust(232, b'\xa5')
        inner = bytes.fromhex(oracle.wire(75, body, objects, keys, human))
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
        for offset in (7, 188, 189, 16, 40, 64, 88, 112, 120):
            bad = native.copy()
            bad[offset:offset+(1 if offset in (7,188,189) else 8)] = (
                b'\xff' if offset in (7,188,189) else b'\xff'*8)
            if offset in (16,40,64,88,112):
                struct.pack_into('<Q', bad, offset+8, 1)
            add(bad, '-')
            r[16:206] = bad
            add(r, human)
with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(lines),
                                     text=True).splitlines()
assert len(actual) == len(want)
print('pairs', 32*8, 'matches', sum(x == y and x != 'rejected' for x,y in zip(actual,want)),
      'rejects', actual.count('rejected'), hashlib.sha256('\n'.join(actual).encode()).hexdigest())
for i, (x, y) in enumerate(zip(actual, want)):
    assert x == y, (i, x, y)
