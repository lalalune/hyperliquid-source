"""Trace allocation failures separately from synthetic unwinder transfers."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"collector-growth"))
from check import Collection, collectors, image, raw, t, state, out

if not __debug__:
    raise SystemExit("assertions required")
print("RE-007 #115", t.SHA256)
relative = image.relative()
error, swap, swap2, pack, final, free = 0x64df498, 0x64df490, 0x64df6a8, 0x64ec700, 0x64ec5d0, 0x64df4a0
for slot in (error, swap, swap2, pack, final, free):
    a, b = image.exact_fde(relative[slot])
    print(hex(slot), hex(a), hex(b), raw(a, min(b-a, 32)).hex())
assert (relative[error], relative[swap], relative[free]) == (0x141e264, 0x141e251, 0x635de30)
token = 0xf0123456789abcde


class Boundary(Exception):
    pass


class Trace(Collection):
    def __init__(self, entry, patches=None):
        super().__init__(patches)
        self.entry = entry
        m = self.machine
        m.real |= {relative[error], relative[swap], relative[swap2], relative[pack]}
        for slot in (error, swap, swap2, pack, final, free):
            m.memory.statics[slot] = relative[slot]
        m.slots[relative[free]] = self.release
        m.slots[relative[final]] = self.stop_error
        m.calls[0x63f0a50] = self.resume
        self.normal = m.step
        m.step = self.step

    def alloc(self, m):
        if self.fail == 128:
            assert m.regs[t.RDI] == 128
            m.regs[t.RAX] = 0
        else:
            super().alloc(m)

    def move(self, m):
        if self.fail == m.regs[t.RSI]:
            assert m.regs[t.RDI] == self.ptr
            m.regs[t.RAX] = 0
        else:
            super().move(m)

    def stop_error(self, m):
        addr = m.regs[t.RDI]
        assert addr == m.regs[t.RBP] - 16
        raise Boundary("allocation", m.memory.read(addr, 8), m.memory.read(addr+8, 8))

    def release(self, m):
        self.frees.append((m.regs[t.RDI], m.regs[t.RSI], m.regs[t.RDX]))
        m.regs[t.RAX] = t.POISON

    def resume(self, m):
        raise Boundary("resume", m.regs[t.RDI])

    def step(self, row):
        m = self.machine
        if row.va == relative[error]:
            self.input = m.regs[t.RDI], m.regs[t.RSI]
        if row.va == relative[swap2]:
            self.middle = m.regs[t.RDI], m.regs[t.RSI]
        # Model a transfer at the collector frame, without assuming OOM unwinds.
        if row.va == self.entry + self.site and self.sizes[-1] == self.live:
            assert row.op == "call"
            assert m.memory.read(m.regs[t.RSP]+8, 8) == self.ptr
            if self.zero:
                m.memory.write(m.regs[t.RSP], 8, 0)
            m.regs[t.RAX] = token
            return self.entry + 332
        return self.normal(row)

    def trace(self, fail=0, site=-1, live=0, zero=False):
        self.prepare(35)
        self.fail, self.site, self.live, self.zero = fail, site, live, zero
        self.input, self.middle, self.frees = None, None, []
        try:
            self.machine.run(self.entry, {t.RDI: out, t.RSI: state})
        except Boundary as result:
            return self.input, self.middle, result.args, self.frees
        raise AssertionError("unexpected normal return")


for entry in collectors:
    rig = Trace(entry)
    print("collector", hex(entry), raw(entry+316, 53).hex())
    for size in [128, 256, 512, 1024, 2048]:
        observed = rig.trace(fail=size)
        assert observed == ((8, size), (size, 8), ("allocation", 8, size), [])
        assert (entry + 316 in rig.machine.seen) == (size == 128)
        assert (0x5963a8e in rig.machine.seen) == (size != 128)
        print("null", size, rig.sizes, observed)
    for site in [197, 237]:
        for live in [128, 256, 512, 1024, 2048]:
            if site == 237 and live == 2048:
                continue  # 35 hits cannot fill 64 slots.
            observed = rig.trace(site=site, live=live)
            assert observed == (None, None, ("resume", token), [(rig.ptr, live, 0)])
            print("transfer", hex(entry+site), live, observed)
    assert rig.trace(site=197, live=128, zero=True) == (None, None, ("resume", token), [])
    print("forced zero capacity skipped free")
    for off, old, new in [(317, 8, 4), (352, 5, 4), (342, 0x74, 0x75)]:
        assert raw(entry+off, 1) == bytes([old])
        bad = Trace(entry, {entry+off: new})
        if off == 317:
            result = bad.trace(fail=128)
            assert result == ((4, 128), (128, 4), ("allocation", 4, 128), [])
        else:
            result = bad.trace(site=237, live=512)
            assert result == (None, None, ("resume", token), [(bad.ptr, 256, 0)] if off == 352 else [])
        print("detected", hex(entry+off), old, new, result)
