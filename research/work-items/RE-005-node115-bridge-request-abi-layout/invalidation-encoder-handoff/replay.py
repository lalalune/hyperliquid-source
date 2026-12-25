"""Static tuple replay. Arena and hooks adapted from MIT invalidation-token-storage."""
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       "RE-011-node115-bridge-request-abi-emulation"))
import verify as v

image = v.load_image()
rel = image.relative()
entry = 0x44e6c40
encoder = rel[0x64e0140]
for start in (entry, 0x3da7c40, 0x3d3a240, encoder):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print("FDE", hex(a), hex(b), image.blob[off:off+b-a].hex() if start == entry else "bounds")
for pc, dest in [(0x4526c36, entry), (0x44e6c88, 0x3da7c40), (0x3da7cf4, 0x3d3a240)]:
    code = image.blob[image.offset(pc):image.offset(pc)+5]
    assert code[0] == 232 and pc+5+int.from_bytes(code[1:], 'little', signed=True) == dest
    print("call", hex(pc), code.hex(), hex(dest))
for slot in [v.SLOT_MALLOC, v.SLOT_REALLOC, v.SLOT_ALLOC_ERR, v.SLOT_FREE, 0x64e0140]:
    print("RELATIVE", hex(slot), hex(rel[slot]))


class Stop(Exception):
    pass


def observe(row, patches=None):
    n, cap, ptr, heap, fail, lc, label, length, nonce = row
    h = v.Harness(image, rel, patches)
    events = []
    h.heap = heap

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
        raise Stop

    for slot, fn in [(v.SLOT_ALLOC_ERR, error), (v.SLOT_MALLOC, malloc),
                     (v.SLOT_REALLOC, error), (v.SLOT_FREE, release)]:
        addr = rel[slot]
        h.m.calls[addr] = h.m.slots[addr] = fn

    def capture(m):
        assert m.regs[v.RDI] == v.OUT_ADDR
        events.append(f" encoder={m.regs[v.RSI]:x}/{m.regs[v.RDX]}")
        raise Stop

    h.m.calls[encoder] = h.m.slots[encoder] = capture
    h.mem.put_bytes(v.REQ_ADDR, struct.pack("<7Q", lc, label, length, cap, ptr, n, nonce))
    if n:
        h.mem.put_bytes(ptr, bytes((37*i + 97*j) % 256
                                  for i in range(min(32, n)) for j in range(32)))
    try:
        h.m.run(entry, {v.RDI: v.OUT_ADDR, v.RSI: v.REQ_ADDR})
    except Stop:
        pass
    else:
        raise AssertionError("missed encoder or error")
    for addr, size in h.allocs.items():
        events.append(" " + h.mem.bytes_at(addr, size).hex())
    return "".join(events)


def case(n, fail=99):
    return n, n+3, v.VEC_ADDR, v.ALLOC_START, fail, 29, v.VEC_ADDR-256, 21, 0xfedcba9876543210


cases = [case(n) for n in (0, 1, 2, 3, 8, 32)]
cases.extend(case(3, i) for i in range(5))
cases += [case(0x333333333333333, 1), case(0x333333333333334)]
# Derive additional inputs at the real dispatcher's tuple call.
for n, nonce in [(0, 0), (1, 1), (5, 2**64-1)]:
    h = v.Harness(image, rel)
    h.mem.put_bytes(v.REQ_ADDR, struct.pack("<5Q", 7, nonce, n+7, v.VEC_ADDR, n))
    data = bytes((37*i+97*j) % 256 for i in range(n) for j in range(32))
    h.mem.put_bytes(v.VEC_ADDR, data)

    def tuple_call(m):
        raw = h.mem.bytes_at(m.regs[v.RSI], 56)
        lc, label, length, cap, ptr, count, scalar = struct.unpack("<7Q", raw)
        assert cap == count == n and scalar == nonce
        assert h.mem.bytes_at(label, length) == b"invalidateWithdrawals"
        if n:
            assert h.mem.bytes_at(ptr, n*32) == data
        print("dispatcher", raw.hex())
        cases.append((n, cap, ptr, h.heap, 99, lc, label, length, nonce))
        raise Stop

    h.m.calls[entry] = tuple_call
    try:
        h.m.run(v.INNER_HASH_VA, {v.RDI: v.OUT_ADDR, v.RSI: v.REQ_ADDR})
    except Stop:
        pass
    else:
        raise AssertionError("missed tuple")

inputs, expected = [], []
for row in cases:
    inputs.append(" ".join(map(str, row))+"\n")
    expected.append(observe(row))
    print(inputs[-1].strip(), expected[-1])
for va, byte in [(0x44e6c80, 5), (0x44e6c90, 40), (0x44e6cd7, 3),
                 (0x44e6cf3, 2), (0x44e6d49, 4)]:
    row = case(3, 0) if va == 0x44e6d49 else case(3)
    changed = observe(row, {va: byte})
    assert changed != expected[cases.index(row)]
    print("mutation", hex(va), byte, changed)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input="".join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got[:400], want[:400])
    print(Path(exe).name, "equal", len(actual), "of", len(expected))
