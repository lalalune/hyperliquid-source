"""Static #115 worker through real selection and spot deque reader."""
from pathlib import Path
import hashlib
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import selection_emu as e

x = e.x
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(blob).hexdigest() == e.SHA
print("#", e.SHA)
img = x.Image(blob)
got = img.relative()
worker, selector = 0x5b359e0, 0x54c2af0
for a in (worker, selector, e.WINDOW, 0x4551c20, e.READER, got[0x64e0aa0]):
    _, end = img.exact_fde(a)
    print("# FDE", hex(a), hex(end), hashlib.sha256(blob[img.offset(a):img.offset(end)]).hexdigest())
for a, end in [(0x5b35b43, 0x5b35b77), (0x54c33d6, 0x54c3534), (0x3674702, 0x3674708)]:
    print("# bytes", hex(a), blob[img.offset(a):img.offset(end)].hex())
assert got[e.SLOT_READER] == e.READER
e.TODAY = 0xfc8011
x.decode = e.decode_local


def run(denom, maker, patches=None):
    mm = ((0.001, -1e-6), (0.005, -1e-5))
    fixture = e.Run(img, ("worker", (), (), mm, (), None, denom, None, (), None),
                    hex(selector), patches)
    m = fixture.m
    mem = m.memory
    m.real |= {selector, e.WINDOW, 0x4551c20, got[0x64e0aa0]}
    del m.calls[e.WINDOW]
    mem.statics.update({0x64e0aa0: got[0x64e0aa0], 0x64e4d10: x.MARK_BASE+2048,
                        0x64df480: x.MARK_BASE+2304})
    m.slots[x.MARK_BASE+2048] = fixture.on_grow
    def alloc(machine):
        assert machine.regs[x.RDI] == 40
        machine.regs[x.RAX] = e.H+0x18000
    m.slots[x.MARK_BASE+2304] = alloc
    row = e.USER_AT
    mem.put_bytes(row+72, e.USER)
    cap = e.H+0x15000
    mem.put_bytes(cap, struct.pack("<9Q", cap+8, e.EXCHANGE, cap+40, cap+48, cap+56,
                                  e.TODAY, denom, 0, 0))
    buf = cap+256
    mem.put_bytes(e.VOLUME_ROWS+32, struct.pack("<4Q", 4, buf, 3, 2))
    mem.put_bytes(buf+72, struct.pack("<QQQ", 0xfc76df, maker, 10000000))
    mem.put_bytes(buf, struct.pack("<QQQ", e.TODAY, 99999999, 0))
    m.run(worker, {x.RDI:e.OUT, x.RSI:1, x.RDX:0, x.RCX:1, x.R8:1, x.R9:row},
          (1, cap, cap+128))
    assert {selector, e.WINDOW, 0x54c3498, 0x5b35b48} <= m.seen
    assert not fixture.reports
    q = lambda a: mem.read(a, 8)
    if not q(e.OUT+16):
        return "-"
    assert q(e.OUT+16) == 1
    node = q(e.OUT)
    group = q(node+8)
    assert q(node+16) == q(group+40) == 1 and mem.bytes_at(group, 20) == e.USER
    rec = q(group+32)
    assert mem.bytes_at(rec+128, 20) == e.USER
    return " ".join(map(str, [mem.read(rec, 1), mem.read(rec+4, 4)] +
                        [q(rec+i) for i in (8,16,24,32,40,120)]))


for denom in [0, 1700, 1000000001, (1<<53)+1, (1<<63)+1, (1<<64)-1]:
    points = {0}
    for frac in [0.001, 0.005]:
        center = int(frac*denom)
        points.update(range(max(0, center-1), center+2))
    for maker in sorted(points):
        print(denom, maker, run(denom, maker))
for addr, val in [(0x54c3498, 0x77), (0x54c34de, 0)]:
    mutant = run(1000000001, 5000000, {addr:val})
    assert mutant != run(1000000001, 5000000)
    print("# mutation", hex(addr), hex(val), mutant)
