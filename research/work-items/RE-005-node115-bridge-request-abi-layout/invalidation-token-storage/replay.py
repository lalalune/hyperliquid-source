"""Compare allocation events and complete synthetic snapshots at return or error entry."""
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       "RE-011-node115-bridge-request-abi-emulation"))
import verify as v

image = v.load_image()
rel = image.relative()
entry = 0x3da7c40
for start in (entry, 0x3d3a240):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print("FDE", hex(a), hex(b), image.blob[off:off+b-a].hex())


class ErrorEntry(Exception):
    pass


def observe(count, capacity, fail, patches=None):
    h = v.Harness(image, rel, patches)
    events = []

    def malloc(m):
        n = m.regs[v.RDI]
        events.append(f" alloc={n}")
        if len(h.allocs) == fail:
            m.regs[v.RAX] = 0
        else:
            assert n <= 1280
            ptr = h._alloc(n)
            h.mem.put_bytes(ptr, b"\xa5" * n)
            m.regs[v.RAX] = ptr

    def release(m):
        assert m.regs[v.RDX] == 0
        events.append(f" free={m.regs[v.RDI]:x}/{m.regs[v.RSI]}")

    def error(m):
        align, n = m.regs[v.RDI], m.regs[v.RSI]
        events.append(f" error={align}/{n}" if align else " overflow")
        raise ErrorEntry

    for slot, fn in [(v.SLOT_ALLOC_ERR, error), (v.SLOT_MALLOC, malloc),
                     (v.SLOT_FREE, release)]:
        addr = rel[slot]
        h.m.calls[addr] = h.m.slots[addr] = fn
    h.mem.put_bytes(v.REQ_ADDR, struct.pack("<QQQ", capacity, v.VEC_ADDR, count))
    h.mem.put_bytes(v.VEC_ADDR, bytes((37*i + 97*j) % 256
                                     for i in range(min(32, count)) for j in range(32)))
    h.mem.put_bytes(v.OUT_ADDR, b"\xa5"*40)
    try:
        h.m.run(entry, {v.RDI: v.OUT_ADDR, v.RSI: v.REQ_ADDR})
        events.append(" ok")
    except ErrorEntry:
        pass
    for addr, size in [(v.OUT_ADDR, 40), *h.allocs.items()]:
        events.append(" " + h.mem.bytes_at(addr, size).hex())
    return "".join(events)


limit = 0x333333333333333
cases = [(0, 0, 99), (0, 7, 99)] + [(n, n+3, 99) for n in (1, 2, 3, 8, 17, 32)]
cases += [(3, 5, fail) for fail in range(4)]
cases += [(n, n, 0) for n in (limit-1, limit, limit+1, (1 << 58)-1)]
# Capture the actual cloned vector passed by the tag-seven dispatcher.
for n in (0, 1, 3):
    h = v.Harness(image, rel)
    data = bytes((37*i+97*j) % 256 for i in range(n) for j in range(32))
    h.mem.put_bytes(v.REQ_ADDR, struct.pack("<QQQQQ", 7, 42, n+7, v.VEC_ADDR, n))
    h.mem.put_bytes(v.VEC_ADDR, data)

    def capture(m):
        raw = h.mem.bytes_at(m.regs[v.RSI], 24)
        capacity, ptr, length = struct.unpack("<QQQ", raw)
        assert capacity == length == n
        if n:
            assert ptr != v.VEC_ADDR and h.mem.bytes_at(ptr, 32*n) == data
        print("dispatcher clone", raw.hex(), data.hex() or "empty")
        raise ErrorEntry

    h.m.calls[entry] = capture
    try:
        h.m.run(v.INNER_HASH_VA, {v.RDI: v.OUT_ADDR, v.RSI: v.REQ_ADDR})
    except ErrorEntry:
        if n:
            cases.append((n, n, 99))
    else:
        raise AssertionError("conversion not reached")
inputs, expected = [], []
for n, cap, fail in cases:
    inputs.append(f"{n} {cap} {v.VEC_ADDR} {v.ALLOC_START} {fail}\n")
    expected.append(observe(n, cap, fail))
    print(inputs[-1].strip(), expected[-1])
for va, byte, case in [(0x3d3a2b8, 2, (3, 6, 99)), (0x3da7d0c, 7, (0, 0, 99)),
                       (0x3da7c78, 0x32, (limit, limit, 0))]:
    changed = observe(*case, {va: byte})
    assert changed != expected[cases.index(case)]
    print("mutation", hex(va), byte, case, changed)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input="".join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got[:200], want[:200])
    print(Path(exe).name, "equal", len(actual), "of", len(expected))
