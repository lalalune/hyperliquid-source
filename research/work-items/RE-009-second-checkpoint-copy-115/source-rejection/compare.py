"""Compare the actual source-rejection formatter, writer table and dispatch."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, "research/work-items/RE-009-node115-db-shard-guards")
from verify import SHA256, at, load_image

if not __debug__:
    raise SystemExit("assertions required")
image = load_image()
assert hashlib.sha256(image.blob).hexdigest() == SHA256
print(SHA256)
target_rel = image.relative()
exe = sys.argv[1]
blob = Path(exe).read_bytes()


def output(*args):
    return subprocess.check_output([*args, exe], text=True).splitlines()


def read(addr, size):
    for line in output("readelf", "-lW"):
        f = line.split()
        if f and f[0] == "LOAD":
            off, va, _, length = [int(x, 16) for x in f[1:5]]
            if va <= addr and addr + size <= va + length:
                start = addr - va + off
                return blob[start:start + size]
    raise ValueError(hex(addr))


symbols = {}
for line in output("nm", "-S"):
    f = line.split()
    if len(f) == 4 and f[2] in ("t", "T"):
        symbols[int(f[0], 16)] = (int(f[1], 16), f[3])
rel, fields = {}, {}
for line in output("readelf", "-rW"):
    f = line.split()
    if len(f) >= 4 and f[2] == "R_X86_64_RELATIVE":
        rel[int(f[0], 16)] = int(f[3], 16)
    if len(f) == 7 and f[2] in ("R_X86_64_GOTPCREL", "R_X86_64_PC32"):
        fields[int(f[0], 16)] = f


def dest(body, va, off):
    return va + off + 4 + struct.unpack_from("<i", body, off)[0]


def compare(src, va, edges):
    size, name = symbols[src]
    end = image.exact_fde(va)[1]
    a, b = read(src, size), at(image, va, end - va)
    print(name, hex(src), hex(va), len(a), len(b))
    print("source", a.hex())
    print("target", b.hex())
    assert len(a) == len(b)
    mask = set()
    assert {x-src for x in fields if src <= x < src+size} == set(edges)
    for off, expected in edges.items():
        f = fields[src + off]
        print("relocation", off, *f)
        assert f[5:] == ["-", "4"]
        l, r = dest(a, src, off), dest(b, va, off)
        assert r == expected
        if f[2] == "R_X86_64_GOTPCREL":
            assert rel[l] == int(f[3], 16)
            assert target_rel[r] == {0x64e0120: 0x1688720, 0x64df6f0: 0x1680500}[r]
            print("callee", hex(rel[l]), hex(target_rel[r]))
        else:
            assert l == int(f[3], 16)
        mask.update(range(off, off+4))
    print("raw equal", sum(x == y for x, y in zip(a, b)), "masked", len(mask))
    def matches(candidate):
        return (len(candidate) == len(a)
                and all(i in mask or x == y for i, (x, y) in enumerate(zip(a, candidate)))
                and all(dest(candidate, va, off) == expected for off, expected in edges.items()))

    assert matches(b)
    for i in range(size):
        assert not matches(b[:i] + bytes([b[i] ^ 1]) + b[i+1:])
    print("low-bit flips rejected", size)
    return a


assert image.exact_fde(0x15028f0)[1] == 0x1502b78
for pc, expected in [(0x1502af8, 0x15ebba0), (0x1502b04, 0x438840), (0x1502b24, 0x14ce760)]:
    raw = at(image, pc, 7)
    print(hex(pc), raw.hex(), hex(expected))
    assert raw[:3] == bytes.fromhex("488d05") and dest(raw, pc, 3) == expected
    damaged = raw[:3] + bytes([raw[3] ^ 1]) + raw[4:]
    assert dest(damaged, pc, 3) != expected
assert at(image, 0x438840, 25) == b"\x16copy_dir_with_options \xc0\0"
base, = (v for v, (_, name) in symbols.items() if name == "display_copy")
a = compare(base, 0x14ce760, {26: 0x64e0120, 38: 0x63fa498, 45: 0x43b857,
                              61: 0x64df6f0, 103: 0x464cab})
for off, va, data in [(45, 0x43b857, b"\xc0\0"), (103, 0x464cab, b"[...]")]:
    assert read(dest(a, base, off), len(data)) == at(image, va, len(data)) == data
    print(hex(va), data.hex())
table = dest(a, base, 38)
header = read(table, 24)
print("writer header", header.hex())
assert header == at(image, 0x63fa498, 24) == struct.pack("<QQQ", 0, 16, 8)
for off, va, edges in [(24, 0x14cd3b0, {}), (32, 0x14c3e40, {}),
                       (40, 0x14c3f60, {9: 0x63fa498, 15: 0x64df6f0})]:
    assert target_rel[0x63fa498 + off] == va
    slot = rel[table + off]
    body = compare(slot, va, edges)
    if off == 40:
        assert dest(body, slot, 9) == table
        assert dest(body, slot, 15) == dest(a, base, 61)
