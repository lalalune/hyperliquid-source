import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class PclmulqdqTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        # low qword 0xB, high qword 1<<63; source low 0x5, high 2.
        m.xmm[0] = (1 << 63) << 64 | 0xB
        m.xmm[1] = 2 << 64 | 0x5
        return m

    def test_low_low_carryless(self):
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x00]))  # pclmulqdq xmm0, xmm1, 0
        self.assertEqual(m.xmm[0], 0x27)  # 0b1011 ^ (0b1011 << 2), no carries

    def test_high_high_and_lane_selects(self):
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x11]))  # imm[4]=imm[0]=1
        self.assertEqual(m.xmm[0], 1 << 64)  # (1<<63) carry-less times 2
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x01]))  # dest low, source high
        self.assertEqual(m.xmm[0], 0x16)  # 0xB carry-less times 2
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x10]))  # dest high, source low
        self.assertEqual(m.xmm[0], (1 << 63) ^ (1 << 65))

    def test_memory_source_and_wrong_prefix_refused(self):
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, (0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + bytes(8))
        m.xmm[0] = 1
        m.step(dec([0x66, 0x0F, 0x3A, 0x44, 0x00, 0x00]))  # pclmulqdq xmm0, [rax], 0
        self.assertEqual(m.xmm[0], 0xFFFFFFFFFFFFFFFF)
        for raw in ([0x0F, 0x3A, 0x44, 0xC1, 0x00],
                    [0xF2, 0x0F, 0x3A, 0x44, 0xC1, 0x00],
                    [0xF3, 0x0F, 0x3A, 0x44, 0xC1, 0x00]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
