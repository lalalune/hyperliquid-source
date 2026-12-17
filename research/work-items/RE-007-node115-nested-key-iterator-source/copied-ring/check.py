"""Follow a differing ring word through both vector specializations."""
import hashlib
from pathlib import Path
import sys

parent = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(parent / name) for name in ("collector-growth", "inline-walk")]
import check as growth
import compare as c

t = c.t
t.filter_word = lambda k, salt=0: k % 2
state, out = growth.state, growth.out


class Rig(growth.Collection):
    def copy(self, m):
        super().copy(m)
        dst = m.regs[t.RAX]
        mem = m.memory
        assert mem.read(dst+80, 8) == 2
        self.word = mem.read(dst+144, 8)
        if self.change == "ring":
            mem.write(dst+144, 8, t.U64)
        if self.change == "selection":
            mem.write(t.FILTER_CELL+8, 8, 1)
            mem.write(dst+152, 8, t.FILTER_CELL+8)
        fetch = mem.bytes_at

        def watch(addr, n):
            if addr < dst+152 and addr+n > dst+144:
                tag = int.from_bytes(fetch(dst+80, 8), "little")
                assert tag in (0, 1)
                self.reads += 1
            return fetch(addr, n)
        mem.bytes_at = watch

    def collect(self, entry, length, head, change=None):
        self.change, self.reads = change, 0
        self.ptr, self.sizes, self.snapshot = 8, [], None
        ring = t.InnerCollection("ring", range(length), capacity=15, head=head)
        tree = t.InnerCollection("tree", tree=t.Node([(k.to_bytes(20, "big"), 0x55) for k in range(6)]))
        outer = t.OuterCollection("ring", [(b"A"*20, ring), (b"B"*20, tree)],
                                  capacity=2, head=1)
        phase = t.NestedPhase(outer, t.InnerCollection("ring", [0, 1], capacity=2,
                                                     head=1), b"C"*20)
        self.prepare_filtered(t.FilteredCase("copy", phase, 0))
        m = self.machine
        mem = m.memory
        original = mem.bytes_at
        assert m.run(entry, {t.RDI: out, t.RSI: state}) == out
        mem.bytes_at = original
        assert self.snapshot == original(state, 288) and self.reads
        cap, ptr, n = (mem.read(out+i, 8) for i in (0, 8, 16))
        assert ptr == self.ptr and n <= cap and cap*32 == self.sizes[-1]
        rows = [(original(p, 20), mem.read(p+24, 8)) for p in range(ptr, ptr+32*n, 32)]
        return rows, self.sizes, self.reads


raw, fields, mapping = c.bind(c.Object("inline/probe.libkeys.*rcgu.o"))
for entry, va in growth.collectors.items():
    print("collector", hex(entry), c.body(entry).hex())
    linked = c.link(raw, fields, mapping, va)
    target = Rig()
    built = Rig(dict(enumerate(linked, va)))
    digest = hashlib.sha256()
    count = unequal = rejected = 0
    for length in range(1, 16):
        for head in range(15):
            expected = target.collect(entry, length, head)
            actual = built.collect(entry, length, head)
            assert actual == expected
            rows, sizes, reads = expected
            assert rows == ([(b"A"*20, k) for k in range(0, length, 2)]
                            + [(b"B"*20, k) for k in (0, 2, 4)] + [(b"C"*20, 0)])
            x, y = target.snapshot, built.snapshot
            assert x[:144] == y[:144] and x[152:] == y[152:]
            assert target.word == max(0, head+length-15)
            unequal += x != y
            digest.update(x+y+repr(expected).encode())
            if head in (0, 14) and length in (1, 4, 15):
                print(length, head, target.word, built.word, sizes, reads, rows)
            for rig in (target, built):
                assert rig.collect(entry, length, head, "ring") == expected
                if length > 1:
                    bad = rig.collect(entry, length, head, "selection")[0]
                    assert bad[0] == rows[0] and bad[1] == (b"A"*20, 1)
                    rejected += 1
            count += 1
    print(hex(entry), count, "different copies", unequal, "rejected", rejected,
          "trace", digest.hexdigest())
