"""Interpret the #115 Display dispatch with a recording string sink."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as e

x = e.x
image = x.load_image()
assert hashlib.sha256(image.blob).hexdigest() == e.TARGET
e.static_checks(image)
rel = image.relative()
writer = rel[e.STRING_WRITE_VTABLE + 24]
assert writer == 0x2cefa50
assert image.exact_fde(writer)[1] == 0x2cefabc
assert image.exact_fde(e.FORMAT)[1] == 0x41c9f5b
assert rel[0x64df6f0] == 0x1680500 and rel[0x64e0a78] == 0x1688740
m = e.machine(image)
mem = m.memory
obj, fmt, buf = x.HEAP_BASE, x.HEAP_BASE + 64, x.HEAP_BASE + 128
mem.statics[e.STRING_WRITE_VTABLE + 24] = writer
mem.statics[0x64df6f0] = rel[0x64df6f0]
mem.statics[0x64e0a78] = rel[0x64e0a78]
mem.put_bytes(fmt, struct.pack("<QQQ", buf, e.STRING_WRITE_VTABLE, e.FORMAT_OPTIONS))


def sink(mm):
    r = mm.regs
    assert r[x.RDI] == buf
    result.append(mem.bytes_at(r[x.RSI], r[x.RDX]).decode())
    r[x.RAX] = fail


def formatted(mm):
    r = mm.regs
    assert (r[x.RDI], r[x.RSI]) == (buf, e.STRING_WRITE_VTABLE)
    args = r[x.RCX]
    template = mem.bytes_at(r[x.RDX], 64)
    assert template[0] == 56 and template[57:] == b'\xc0\x01@\xc0\x01.\0'
    values = []
    for i in range(2):
        ref = mem.read(args + i * 16, 8)
        assert mem.read(args + i * 16 + 8, 8) == 0x44dbe80
        assert mem.read(ref, 8) == obj + 8 + 8 * i
        nested.memory.write(nested_ref, 8, mem.read(ref, 8))
        nested.run(0x44dbe80, {x.RDI: nested_ref, x.RSI: fmt})
        values.append(str(struct.unpack("<d", mem.bytes_at(mem.read(ref, 8), 8))[0]).removesuffix(".0"))
    result.append(template[1:57].decode() + "@".join(values) + ".")
    r[x.RAX] = fail


def scalar(mm):
    r = mm.regs
    assert mm.memory.bytes_at(r[x.RDX], 2) == b'\xc0\0'
    assert mm.memory.read(r[x.RCX], 8) == obj + 8 + 8 * len(seen)
    assert mm.memory.read(r[x.RCX] + 8, 8) == 0x1688740
    seen.append(True)
    r[x.RAX] = 0


nested = e.machine(image)
nested.memory.statics.update(mem.statics)
nested.memory.put_bytes(fmt, mem.bytes_at(fmt, 24))
nested.slots = {0x1680500: scalar}
nested_ref = obj + 256
m.slots = {writer: sink, 0x1680500: formatted}
mask = mem.read(0x2d302eb, 4)
for i in range(27):
    if not (mask >> i & 1):
        continue
    for a, b in ([(12.25, -0.0), (0.125, 2500.5), (1.0, 0.0)] if i == 6 else [(99.0, -1.0)]):
        mem.put_bytes(obj, struct.pack("<Qdd", (1 << 63) + i, a, b))
        for fail in (0, 1):
            result, seen = [], []
            assert m.run(e.FORMAT, {x.RDI: obj, x.RSI: fmt}) & 255 == fail
            assert len(result) == 1
            print(i, a, b, fail, result[0])
