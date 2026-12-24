"""Trace real ABI code and drops statically using the sibling handoff fixtures."""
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
for start in (entry, 0x3d8fae0, encoder):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print("FDE", hex(a), hex(b), image.blob[off:off+b-a].hex())
table = 0x3d8faff + int.from_bytes(image.blob[image.offset(0x3d8fafb):image.offset(0x3d8faff)],
                                  'little', signed=True)
for tag in (1, 4, 6, 8):
    off = image.offset(table+4*tag)
    raw = image.blob[off:off+4]
    dest = table+int.from_bytes(raw, 'little', signed=True)
    print("drop table", hex(table), tag, raw.hex(), hex(dest))
    if tag == 8:
        recurse = dest
for pc, dest in [(0x44e6d1d, 0x3d8fae0), (0x3d8fb6d, 0x3d8fae0),
                 (0x4526c36, entry), (0x44e6c88, 0x3da7c40), (0x3da7cf4, 0x3d3a240)]:
    code = image.blob[image.offset(pc):image.offset(pc)+5]
    assert code[0] == 232 and pc+5+int.from_bytes(code[1:], 'little', signed=True) == dest
    print("call", hex(pc), code.hex(), hex(dest))
for slot in [v.SLOT_MALLOC, v.SLOT_REALLOC, v.SLOT_ALLOC_ERR, v.SLOT_FREE, 0x64e0140]:
    print("RELATIVE", hex(slot), hex(rel[slot]))


def observe(row, patches=None):
    n, cap, ptr, heap, lc, label, length, nonce = row
    h = v.Harness(image, rel, patches)
    h.heap = heap
    h.mem.put_bytes(v.REQ_ADDR, struct.pack("<7Q", lc, label, length, cap, ptr, n, nonce))
    h.mem.put_bytes(label, b"invalidateWithdrawals")
    if n:
        h.mem.put_bytes(ptr, bytes((37*i+97*j) % 256 for i in range(n) for j in range(32)))
    events, internal, drops = [], [], []
    phase = 0
    step = h.m.step

    def trace(ins):
        nonlocal phase
        m = h.m
        if ins.va == encoder:
            assert phase == 0
            events.append(f" encoder={m.regs[v.RSI]:x}/{m.regs[v.RDX]}")
            phase = 1
        if ins.va == 0x44e6d03:
            assert phase == 1
            phase = 2
        if phase == 2 and ins.va == 0x3d8fae0:
            drops.append((hex(m.regs[v.RDI]), h.mem.read(m.regs[v.RDI], 1)))
        return step(ins)

    def release(m):
        assert m.regs[v.RDX] == 0
        dest = internal if phase == 1 else events
        dest.append(f" free={m.regs[v.RDI]:x}/{m.regs[v.RSI]}")

    h.m.step = trace
    addr = rel[v.SLOT_FREE]
    h.m.calls[addr] = h.m.slots[addr] = release
    result = h.m.run(entry, {v.RDI: v.OUT_ADDR, v.RSI: v.REQ_ADDR})
    assert result == v.OUT_ADDR and phase == 2
    raw = h.mem.bytes_at(result, 24)
    capacity, data, size = struct.unpack("<3Q", raw)
    assert size == 192+32*n and capacity >= size
    print("out", raw.hex(), "drops", drops, "internal", "".join(internal))
    if not patches:
        assert [tag for _, tag in drops] == [6, 8] + [1]*n + [4]
    if not patches and n:
        assert recurse in h.m.seen
        print("recursive call", [hex(pc) for pc in (0x3d8fb3d, 0x3d8fb6d, 0x3d8fb9d)
                                 if pc in h.m.seen])
    return "".join(events)+" "+h.mem.bytes_at(data, size).hex()


cases = [(n, n+extra, v.VEC_ADDR, v.ALLOC_START, 21+extra,
          v.VEC_ADDR-256, 21, nonce)
         for n in (0, 1, 2, 3, 7, 8, 17, 32)
         for extra, nonce in [(0, 0), (7, 2**64-1), (1, 0x807060504030201)]]
inputs, expected = [], []
for row in cases:
    inputs.append(" ".join(map(str, row))+"\n")
    expected.append(observe(row))
    print(inputs[-1].strip(), expected[-1])
for va, byte in [(0x44e6d28, 119), (0x3d8fbb4, 2), (0x3d8fb0b, 24), (0x44e6d05, 2)]:
    changed = observe(cases[10], {va: byte})
    assert changed != expected[10]
    print("mutation", hex(va), byte, changed)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input="".join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got[:400], want[:400])
    print(Path(exe).name, "equal", len(actual), "of", len(expected))
print("ABI bytes", sum(192+32*r[0] for r in cases),
      "token drops", sum(3+r[0] for r in cases))
