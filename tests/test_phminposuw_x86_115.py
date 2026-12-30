import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class PhminposuwTests(unittest.TestCase):
    def test_phminposuw_minimum_and_index(self):
        # 66 0F38 41 PHMINPOSUW xmm, xmm/m128: dest word0 = smallest
        # unsigned word, word1 = its index, words 2-7 = 0.
        m = x86_115.Machine(None)
        words = [0x1234, 0x0007, 0xFFFF, 0x0007, 0x8000, 0x0100, 0x00FF, 0x0008]
        m.xmm[1] = sum(w << (16 * i) for i, w in enumerate(words))
        m.xmm[0] = (1 << 128) - 1
        step(m, [0x66, 0x0F, 0x38, 0x41, 0xC1])
        # Minimum 0x0007 first occurs at index 1 (not the later tie).
        self.assertEqual(m.xmm[0], 0x0007 | (1 << 16))

    def test_phminposuw_unsigned_and_last_lane(self):
        m = x86_115.Machine(None)
        words = [0x8000] * 7 + [0x7FFF]
        m.xmm[1] = sum(w << (16 * i) for i, w in enumerate(words))
        step(m, [0x66, 0x0F, 0x38, 0x41, 0xC1])
        self.assertEqual(m.xmm[0], 0x7FFF | (7 << 16))

    def test_phminposuw_memory_source_and_decode_name(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        words = [9, 8, 7, 6, 5, 4, 3, 2]
        value = sum(w << (16 * i) for i, w in enumerate(words))
        m.memory.put_bytes(x86_115.HEAP_BASE, value.to_bytes(16, "little"))
        row = x86_115.decode(window([0x66, 0x0F, 0x38, 0x41, 0x00]), 0)
        self.assertEqual((row.op, row.size), ("phminposuw", 5))
        m.step(row)
        self.assertEqual(m.xmm[0], 2 | (7 << 16))


if __name__ == "__main__":
    unittest.main()
