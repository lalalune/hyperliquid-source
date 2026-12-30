"""Static #115 restart call and unwind edges. Run from project root."""
import hashlib, json, struct, subprocess
from pathlib import Path

target = Path('artifacts/node/115/hl-node')
b = target.read_bytes()
digest = hashlib.sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-012 #3927 #115', digest)


def code(a, n):
    return b[a-4096:a-4096+n]


def fde(at, start, size, lsda):
    rel, length, aug, ptr = struct.unpack_from('<iIBi', b, at+8)
    assert (at+8+rel, length, aug, at+17+ptr) == (start, size, 4, lsda)
    print('FDE', hex(at), b[at:at+21].hex(), hex(start), length, hex(lsda))


fde(0x117c598, 0x2aeaef0, 22372, 0x25f180)
fde(0x116fce4, 0x2a90a50, 955, 0x255d04)
fde(0x1179238, 0x2abccf0, 126, 0x25b62c)


def landing(base, lsda, pc, expected):
    assert b[lsda:lsda+2] == bytes.fromhex('ff9b')
    pos = lsda + 2

    def leb():
        nonlocal pos
        value = shift = 0
        while True:
            c = b[pos]
            pos += 1
            value |= (c & 127) << shift
            if c < 128:
                return value
            shift += 7

    leb()
    assert leb() == 1
    end = leb() + pos
    while pos < end:
        start = pos
        offset, length, pad, action = (leb() for _ in range(4))
        if base+offset <= pc < base+offset+length:
            print('LSDA', hex(start), b[start:pos].hex(), hex(pc), hex(base+pad))
            assert action == 0 and base+pad == expected
            return
    raise AssertionError(hex(pc))


landing(0x2aeaef0, 0x25f180, 0x2af017d, 0x2af04dc)
for pc, pad in [(0x2a90c51, 0x2a90dcc), (0x2a90ce1, 0x2a90dd8),
                (0x2a90d03, 0x2a90db6), (0x2a90d16, 0x2a90db6)]:
    landing(0x2a90a50, 0x255d04, pc, pad)


landing(0x2abccf0, 0x25b62c, 0x2abcd1f, 0x2abcd51)
landing(0x2abccf0, 0x25b62c, 0x2abcd38, 0x2abcd51)

def relative(raw, base):
    return base + int.from_bytes(raw, 'little', signed=True)


def check(raw, base, expected):
    assert relative(raw, base) == expected
    for bit in range(32):
        bad = (int.from_bytes(raw, 'little') ^ (1 << bit)).to_bytes(4, 'little')
        assert relative(bad, base) != expected
    print(hex(base), raw.hex(), '->', hex(expected), '32/32 single-bit changes rejected')


for a, dest in [(0x2af017d, 0x2a90a50), (0x2af04e2, 0x2abccf0),
                (0x2af01d3, 0x2abc7e0), (0x2a90d23, 0x2abc7e0),
                (0x2a90dde, 0x2a9e950), (0x2a90deb, 0x2ac0e00)]:
    assert code(a, 1) == b'\xe8'
    check(code(a+1, 4), a+5, dest)
assert code(0x2abcd4c, 1) == b"\xe9"
check(code(0x2abcd4d, 4), 0x2abcd51, 0x2abc7e0)
for a, slot in [(0x2abcd1f, 0x64dfdc8), (0x2abcd38, 0x64dfdb8),
                (0x2a90c51, 0x64e13a0), (0x2a90ce1, 0x64e0858),
                (0x2a90d03, 0x64dfdc8), (0x2a90d16, 0x64dfdb8)]:
    assert code(a, 2) == b'\xff\x15'
    check(code(a+2, 4), a+6, slot)
for table, index, dest in [(0x604294,4,0x2af016e), (0x603368,0,0x2a90a7e),
                           (0x603368,3,0x2a90a9d), (0x603378,3,0x2a90cd7)]:
    at = table + index*4
    check(b[at:at+4], table, dest)

slots = {0x64e13a0:0x5cf2150, 0x64e0858:0x5cf2d30,
         0x64dfdc8:0x5ce8da0, 0x64dfdb8:0x5ce86d0}
for line in subprocess.check_output(['readelf','-Wr',target], text=True).splitlines():
    fields = line.split()
    if 'R_X86_64_RELATIVE' in fields and int(fields[0],16) in slots:
        print(line)
        assert slots.pop(int(fields[0],16)) == int(fields[-1],16)
assert not slots

# Compare existing placed Rust images, never use their bytes in the implementation.
for shard, starts in [
    ('fp-foundation', [0x2a90a50]),
    ('dep-rust-core-01', [0x2abccf0,0x2a9e950,0x2ac0e00,0x2abc7e0]),
    ('dep-rust-alloc-01', [0x5ce86d0,0x5ce8da0]),
    ('dep-vendored-crates-01', [0x5cf2150,0x5cf2d30]),
]:
    rows = json.loads(Path('research/byte-windows',shard+'.json').read_text(encoding="utf-8"))['windows']
    for a in starts:
        row, = [r for r in rows if r['start']==a]
        src = row['source']
        n = row['end']-a
        with open(src['path'],'rb') as f:
            f.seek(src['offset'])
            raw = f.read(n)
        assert n == src['length'] and raw == code(a,n)
        assert hashlib.sha256(raw).hexdigest() == src['body_sha256'] == row['target_body_sha256']
        print(hex(a), row['id'], n, 'placed equal', src['body_sha256'])
