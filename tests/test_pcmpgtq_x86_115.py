import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class PcmpgtqTests(unittest.TestCase):
    def test_pcmpgtq_signed_qword_lanes(self):
        # 66 0F38 37 PCMPGTQ xmm, xmm/m128: signed qword compare,
        # all-ones lane where dest > src, zero otherwise.
        m = x86_115.Machine(None)
        m.xmm[0] = 5 | (0xFFFFFFFFFFFFFFFF << 64)          # [5, -1]
        m.xmm[1] = 3 | (0xFFFFFFFFFFFFFFFE << 64)          # [3, -2]
        step(m, [0x66, 0x0F, 0x38, 0x37, 0xC1])
        self.assertEqual(m.xmm[0], (1 << 128) - 1)         # 5>3, -1>-2

    def test_pcmpgtq_false_and_equal_lanes(self):
        m = x86_115.Machine(None)
        m.xmm[0] = 3 | (7 << 64)
        m.xmm[1] = 5 | (7 << 64)
        step(m, [0x66, 0x0F, 0x38, 0x37, 0xC1])
        self.assertEqual(m.xmm[0], 0)

    def test_pcmpgtq_memory_source_and_decode_name(self):
        m = x86_115.Machine(None)
        m.xmm[0] = 0x8000000000000000                     # INT64_MIN, 0
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, (((1 << 128) - 1)).to_bytes(16, "little"))
        row = x86_115.decode(window([0x66, 0x0F, 0x38, 0x37, 0x00]), 0)
        self.assertEqual((row.op, row.size), ("pcmpgtq", 5))
        m.step(row)
        # INT64_MIN > -1 is false; 0 > -1 is true.
        self.assertEqual(m.xmm[0], 0xFFFFFFFFFFFFFFFF << 64)

    def test_sibling_pcmpeqd_unchanged(self):
        m = x86_115.Machine(None)
        m.xmm[0] = 1 | (2 << 32) | (3 << 64) | (4 << 96)
        m.xmm[1] = 1 | (9 << 32) | (3 << 64) | (9 << 96)
        step(m, [0x66, 0x0F, 0x76, 0xC1])                  # pcmpeqd
        self.assertEqual(m.xmm[0], 0xFFFFFFFF | (0xFFFFFFFF << 64))


if __name__ == "__main__":
    unittest.main()
