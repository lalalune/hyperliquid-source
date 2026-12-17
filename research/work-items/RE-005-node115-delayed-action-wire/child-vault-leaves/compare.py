"""Compare native child vault trees against both #115 envelope paths."""
from pathlib import Path
import hashlib
import runpy
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf, oracle, delayed = d['elf'], d['oracle'], d['delayed']
elf.packet = here.parent / 'account-vault-records'
base = d['signing'].STR
d['trace']([13], [0x2768e70, 0x2236530, 0x2270e30, 0x2387b20, 0x23885b0])
elf.arm(13, b'NetChildVaultPositionsAction', 0x2768e70)
lines, want = [], []


def add(data, pool, mode='-', output=None):
    lines.append(f'{keys} {mode} {data.hex()} {pool.hex()}\n')
    want.append('rejected' if output is None else output.hex())


def leaf(width, count):
    data = bytearray(12 + 11*width)
    struct.pack_into('<H', data, len(data)-2, count)
    for j in range(count):
        n = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**31, 2**32-2, 2**32-1)[j]
        key = n.to_bytes(4, 'little') if width == 4 else bytes([j])+bytes(range(237,256))
        start = 8+j*width
        data[start:start+width] = key
    return data


def fixtures():
    for a, b in [(0,0), (1,0), (0,1), (1,1), (5,8), (11,11)]:
        pool = leaf(20,a)+leaf(4,b)
        r = bytearray(struct.pack('<7Q', 147, base, 0, a, base+232, 0, b))
        bad = [(r[:-1], pool), (r, pool[:-1])]
        for offset, value in [(1,1), (8,base-1), (16,1), (24,a+1), (32,2**64-1),
                              (40,1), (48,2**32)]:
            x = r.copy()
            struct.pack_into('<Q', x, offset, value)
            bad.append((x,pool))
        yield r, pool, bad
    yield bytearray(struct.pack('<5Q',147,0,99,99,0)), b'', []


for native, pool, bad in fixtures():
    for flags in range(32):
        keys, human, front, present, actor = [(flags >> i) & 1 for i in range(5)]
        objects = [(base, pool)] if pool else []
        body = native[8:].ljust(232, b'\xa5')
        inner = bytes.fromhex(oracle.wire(13, body, objects, keys, human))
        r = bytearray(314 if actor else 326)
        struct.pack_into('<2Q',r,0,present,255)
        r[16:256] = native[:8]+body
        struct.pack_into('<2Q',r,256,128,65536)
        r[292:294] = bytes([front, actor])
        r[294:] = bytes(range(len(r)-294))
        a,b = [delayed.envelope(oracle, va, r, objects, keys, human)
               for va in (delayed.INLINE, delayed.BORROWED)]
        assert a == b and a.count(inner) == 1
        if flags < 2:
            print('wire',native.hex(),inner.hex())
        print(flags,len(inner),hashlib.sha256(a).hexdigest())
        add(native,pool,output=b'pre'+inner)
        add(r,pool,human,a)
        for x,p in bad:
            add(x,p)
            if len(x)==len(native):
                add(r[:16]+x+r[16+len(x):],p,human)
with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)],input=''.join(lines),
                                     text=True).splitlines()
assert len(actual)==len(want)
print('matches',sum(x==y and x!='rejected' for x,y in zip(actual,want)),
      'rejections',sum(x==y=='rejected' for x,y in zip(actual,want)),
      'total',len(actual),hashlib.sha256('\n'.join(actual).encode()).hexdigest())
for i,(x,y) in enumerate(zip(actual,want)):
    assert x==y,(i,x,y)
