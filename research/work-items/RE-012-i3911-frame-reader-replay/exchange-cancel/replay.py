"""Connect suspended RPC read storage to the exchange drop in the offline interpreter."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify as v

x = v.X
image = x.load_image()
for va in (0x5a44990, 0x5a52490, 0x5a6a640, 0x5ab4390, 0x5a41000, 0x5a47120, 0x5a462f0, 0x5a50650):
    print("FDE", *map(hex, image.exact_fde(va)))

base = v.FUT - 0x118
stream = base + 0x30

def cancel(timed, prefix, patch=None):
    run = v.Run(image, "rpc", dict(time_header=timed, desc="cancel", limit=9), patch)
    m = run.m
    mem = m.memory
    mem.write(stream + 0x60, 8, v.TRAFFIC)
    mem.write(v.FUT, 8, stream)
    poll = run.poll([("d", prefix), ("p", None)], False)
    assert poll["status"] == "P" and not run.frees
    mem.write(base + 0xc8, 1, 5)
    mem.write(base + 0x361, 1, 3)
    # Give the enclosing description a distinct synthetic allocation.
    mem.write(base + 0xd0, 8, 6)
    mem.write(base + 0xd8, 8, v.DESC)
    before = mem.read(v.HANDLE, 8)
    events = []
    step = m.step

    def trace(row):
        arg = m.regs[x.RDI]
        if row.va == 0x5a52490 and arg == base - 0x60:
            events.append(("outer", before - mem.read(v.HANDLE, 8)))
        if row.va == 0x5a50650:
            assert arg == stream
            events.append("stream")
            return m.pop()
        if row.va in (0x5a47120, 0x5a462f0):
            events.append((hex(row.va), hex(arg - v.FUT)))
        if row.va in (0x5a410f8, 0x5a4111c):
            assert arg == (v.BUMP if row.va == 0x5a410f8 else v.DESC)
            events.append(("free", m.regs[x.RSI], before - mem.read(v.HANDLE, 8)))
        return step(row)

    m.step = trace
    m.real |= {0x5a41000}
    outer = base - 0x70
    mem.write(outer + 8, 8, v.HANDLE)
    mem.write(outer + 16, 4, 2)  # no registered timer entry, as in parent
    m.run(0x5a44990, {x.RDI: outer})
    assert mem.read(v.TRAFFIC + 16, 8) == poll["requested"]
    print(timed, prefix.hex(), patch, poll, "handle delta", before - mem.read(v.HANDLE, 8),
          "body flag", mem.read(v.FUT + 0x49, 1), events)
    return events

header = b"\x00"
raw = bytes.fromhex(v.frame(9, 0)) + b"a"
encoded = bytes.fromhex(v.frame(9, 1)) + b"a"
tail = [("free", 6, 1), "stream", ("outer", 2)]
assert cancel(True, header) == [("0x5a47120", "0x50")] + tail
for data in (raw, encoded):
    assert cancel(True, data) == [("0x5a462f0", "0x88"), ("free", 9, 1)] + tail
# Synthetic untimed reader and damaged nested-state comparisons.
skip = [("free", 6, 0), "stream", ("outer", 1)]
assert cancel(False, header) == skip
for site, old, data in ((0x5a4103b, 5, raw), (0x5a41044, 3, header), (0x5a4102b, 3, encoded)):
    assert image.blob[image.offset(site)] == old
    assert cancel(True, data, {site: 7}) == skip
