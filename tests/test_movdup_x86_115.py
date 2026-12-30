import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


# Dword lanes [0x11111111, 0x22222222, 0x33333333, 0x44444444].
LANES = 0x44444444333333332222222211111111


class MovdupTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[1] = LANES
        return m

    def test_movsldup_duplicates_even_lanes(self):
        # F3 0F 12 MOVSLDUP xmm, xmm/m128 duplicates lanes 0 and 2.
        m = self.machine()
        step(m, [0xF3, 0x0F, 0x12, 0xC1])
        self.assertEqual(m.xmm[0], 0x33333333333333331111111111111111)

    def test_movshdup_duplicates_odd_lanes(self):
        # F3 0F 16 MOVSHDUP xmm, xmm/m128 duplicates lanes 1 and 3.
        m = self.machine()
        step(m, [0xF3, 0x0F, 0x16, 0xC1])
        self.assertEqual(m.xmm[0], 0x44444444444444442222222222222222)

    def test_movdup_memory_source_and_decode_names(self):
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, LANES.to_bytes(16, "little"))
        row = x86_115.decode(window([0xF3, 0x0F, 0x12, 0x00]), 0)
        self.assertEqual((row.op, row.size), ("movsldup", 4))
        m.step(row)
        self.assertEqual(m.xmm[0], 0x33333333333333331111111111111111)
        row = x86_115.decode(window([0xF3, 0x0F, 0x16, 0xC1]), 0)
        self.assertEqual((row.op, row.size), ("movshdup", 4))

    def test_sibling_movlps_unchanged(self):
        # Plain 0F 12 is MOVLPS (low qword load), not a duplicate.
        m = self.machine()
        m.xmm[0] = (0xAAAAAAAAAAAAAAAA << 64) | 0x1111
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, (0xBBBBBBBBBBBBBBBB).to_bytes(8, "little"))
        step(m, [0x0F, 0x12, 0x00])
        self.assertEqual(m.xmm[0], (0xAAAAAAAAAAAAAAAA << 64) | 0xBBBBBBBBBBBBBBBB)


if __name__ == "__main__":
    unittest.main()
