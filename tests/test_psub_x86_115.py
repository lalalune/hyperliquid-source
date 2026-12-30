import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class PsubTests(unittest.TestCase):
    def machine(self, left, right):
        m = x86_115.Machine(None)
        m.xmm[0] = left
        m.xmm[1] = right
        return m

    def test_psubb_wraps_each_byte_lane(self):
        m = self.machine(0xFFA090807F70605040302010007F80FF,
                         0x0207060504030201C0D0E0F0FF010101)
        step(m, [0x66, 0x0F, 0xF8, 0xC1])  # psubb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFD998A7B7B6D5E4F80604020017E7FFE)

    def test_psubw_wraps_each_word_lane(self):
        m = self.machine(0x00FFFFFE8001123400007FFF8000FFFF,
                         0xFF0100027FFF4321FFFF000100010001)
        step(m, [0x66, 0x0F, 0xF9, 0xC1])  # psubw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x01FEFFFC0002CF1300017FFE7FFFFFFE)

    def test_psubd_wraps_each_dword_lane(self):
        m = self.machine(0x000000007FFFFFFF80000000FFFFFFFF,
                         0xFFFFFFFF000000010000000100000001)
        step(m, [0x66, 0x0F, 0xFA, 0xC1])  # psubd xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x000000017FFFFFFE7FFFFFFFFFFFFFFE)

    def test_psubq_wraps_each_qword_lane(self):
        m = self.machine(0x8000000000000000FFFFFFFFFFFFFFFF,
                         0x7FFFFFFFFFFFFFFF0000000000000001)
        step(m, [0x66, 0x0F, 0xFB, 0xC1])  # psubq xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x0000000000000001FFFFFFFFFFFFFFFE)

    def test_memory_source(self):
        m = self.machine(0x000000007FFFFFFF80000000FFFFFFFF, 0)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE,
                           (0xFFFFFFFF000000010000000100000001).to_bytes(16, "little"))
        step(m, [0x66, 0x0F, 0xFA, 0x00])  # psubd xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x000000017FFFFFFE7FFFFFFFFFFFFFFE)

    def test_sibling_paddb_unchanged(self):
        m = self.machine(0xFFA090807F70605040302010007F80FF,
                         0x0207060504030201C0D0E0F0FF010101)
        step(m, [0x66, 0x0F, 0xFC, 0xC1])  # paddb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x01A796858373625100000000FF808100)


if __name__ == "__main__":
    unittest.main()
