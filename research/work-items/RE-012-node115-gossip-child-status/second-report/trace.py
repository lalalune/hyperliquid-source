"""RE-012 #3927. Keep one synthetic #115 poll task alive across reports."""
from datetime import datetime
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from child import PEERS, SOURCE, TASK, Report, require, x
from compare import timestamp
from verify import evidence


class Trace(Report):
    def free(self, machine):
        ptr, size, _, _ = self.args()
        super().free(machine)
        if size == 24:
            self.released.append(ptr)


ip = bytes([192, 0, 2, 10])
a, b, raw, two = [(ip, flag, count) for flag, count in [(0, 1), (1, 1), (3, 1), (0, 2)]]
stamp = timestamp(datetime(2026, 1, 2, 3, 4, 5), 0)
im = x.load_image()
evidence(im)
print("RE-012 #3927 Linux x86-64 #115", x.SHA256)
for start, end in [(0x5a61f11, 0x5a61f30), (0x4e06b40, 0x4e06b4a),
                   (0x4e56e3e, 0x4e56e5e), (0x5079d6c, 0x5079d72),
                   (0x5a6200a, 0x5a6201f), (0x5a620e6, 0x5a620fc)]:
    print(hex(start), im.blob[im.offset(start):im.offset(end)].hex())


def replay(patches):
    m = Trace(im)
    m.released = []
    m.sample(None, ("ring", [a]), stamp)
    print("initial", m.line)
    # Mutate only the resumed poll, retaining the first valid publication.
    m.patches.update(patches)
    if 0x5a620fa in patches:
        del m.cache[0x5a620f8]
    for i, (row, changed) in enumerate([(b, True), (b, False), (raw, True), (raw, False),
                                       (a, True), (two, True), (two, False),
                                       (None, True), (None, False)], 2):
        old = m.raw(TASK + 16, 32)
        previous, fresh = m.read(TASK + 24, 8), m.cursor
        m.events, m.line, m.released = [], None, []
        m.layout(PEERS + 24, SOURCE, "ring", [row] if row else [])
        m.poll(True)
        new = m.raw(TASK + 16, 32)
        ptr = m.read(TASK + 24, 8)
        print(i, row, m.events, hex(ptr), list(map(hex, m.released)), m.line)
        require(("report" in m.events) == changed, f"decision {i}")
        require(("clock" in m.events) == changed == (m.line is not None), "clock/line")
        require((old != new) == changed and m.events[-2:] == ["arm", "wait"], "commit")
        require(m.read(TASK + 40, 8) == int(bool(row)), "cached length")
        if row:
            require(ptr == (fresh if changed else previous), "cache pointer")
            require(m.raw(ptr, 4) == ip and m.read(ptr + 16, 1) == row[1]
                    and m.read(ptr + 8, 8) == row[2], "cached row")
        released = [previous] if changed else ([fresh] if row else [])
        require(m.released == released, "wrong allocation released")


replay({})
for pc, old, new, failure in [(0x5a61f2b, 0x84, 0x85, "decision 2"),
                              (0x4e56e56, 0x08, 0x20, "decision 2"),
                              (0x5a620fa, 0x11, 0x10, "commit")]:
    require(im.blob[im.offset(pc)] == old, "control byte")
    try:
        replay({pc: new})
    except ValueError as error:
        require(str(error) == failure, "unexpected control failure")
        print(f"rejected {pc:#x} {old:02x}->{new:02x}", error)
    else:
        raise AssertionError("control escaped")
