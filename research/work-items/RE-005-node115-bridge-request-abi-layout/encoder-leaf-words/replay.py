"""Offline synthetic descriptor comparisons against #115."""
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, 'research/work-items/RE-011-node115-bridge-request-abi-emulation')
import verify as v
import x86_115 as x

image = v.load_image()
rel = image.relative()
assert rel[0x64e0140] == 0x169e350


def record(starts, table, count):
    for start in starts:
        a, b = image.exact_fde(start)
        off = image.offset(a)
        print('FDE', hex(a), hex(b), image.blob[off:off+b-a].hex())
    off = image.offset(table)
    raw = image.blob[off:off+4*count]
    print('table', hex(table), raw.hex(),
          [hex(table+i) for i in struct.unpack(f'<{count}i', raw)])


def compare(rows):
    for exe in sys.argv[1:]:
        got = subprocess.check_output([exe], input=''.join(k+'\n' for k in rows),
                                      text=True).splitlines()
        for key, value in zip(rows, got, strict=True):
            assert rows[key] == value, (key, rows[key], value)
        print(Path(exe).name, 'equal', len(got), 'of', len(rows))


def store(h, p, tag, data):
    native = bytearray([tag]+[0xdb]*39)
    if tag in (1, 2, 6):
        n = len(data)
        q = h._alloc(n)
        h.mem.put_bytes(q, data)
        struct.pack_into('<3Q', native, 8, n, q, n)
    else:
        start = 8 if tag in (3, 4) else 1
        native[start:start+len(data)] = data
    h.mem.put_bytes(p, native)


def observe(tag, data, patch=None):
    h = v.Harness(image, rel, patch)
    store(h, v.REQ_ADDR, tag, data)
    h.mem.put_bytes(v.VEC_ADDR, bytes([0xa5])*32+bytes([0xcc])*480)
    h.mem.put_bytes(v.OUT_ADDR, struct.pack('<3Q', 16, v.VEC_ADDR, 1))
    h.m.run(0x169df80, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR})
    n = h.mem.read(v.OUT_ADDR+16, 8)*32
    assert 32 <= n < 512
    assert h.mem.bytes_at(v.VEC_ADDR+n, 512-n) == bytes([0xcc])*(512-n)
    return h.mem.bytes_at(v.VEC_ADDR, n).hex()


if __name__ == '__main__':
    record([0x169df80, 0x169de60, 0x169e5a0, 0x169e1d0], 0x47b754, 7)
    rows = {}
    for t in range(7):
        for n in {0: [20], 3: [32], 4: [32], 5: [1]}.get(t, [0, 1, 31, 32, 33, 63, 64, 65, 256, 257]):
            for seed in ([0, 1, 17, 255] if t == 5 else [17, 255] if n else [0]):
                b = bytes((seed+37*i) % 256 for i in range(n))
                key = f'{t} {b.hex()}'
                rows[key] = observe(t, b)
                print(key, '=>', rows[key])
    for va, value, tag, length in [(0x169e047, 2, 0, 20), (0x169dfe6, 204, 3, 32),
                                   (0x169e16a, 30, 5, 1), (0x169dead, 27, 6, 33)]:
        data = bytes((17+37*i) % 256 for i in range(length))
        changed = observe(tag, data, {va: value})
        assert changed != rows[f'{tag} {data.hex()}']
        print('mutation', hex(va), value, changed)
    compare(rows)
