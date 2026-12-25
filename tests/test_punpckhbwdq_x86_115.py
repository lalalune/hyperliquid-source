import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


# Byte lanes 0x10..0x1f (left) and 0x80..0x8f (right), little-endian.
LEFT = 0x1F1E1D1C1B1A19181716151413121110
RIGHT = 0x8F8E8D8C8B8A89888786858483828180


class PunpckHighTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = LEFT
        m.xmm[1] = RIGHT
        return m

    def test_punpckhbw_high_bytes(self):
        # 66 0F 68 is PUNPCKHBW xmm, xmm/m128; the vector map decoded
        # only the low forms 0x60/0x61/0x62 (and 0x6D punpckhqdq),
        # so this was "undecodable opcode". High bytes interleave:
        # 18 88 19 89 ... 1f 8f.
        m = self.machine()
        step(m, [0x66, 0x0F, 0x68, 0xC1])  # punpckhbw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x8F1F8E1E8D1D8C1C8B1B8A1A89198818)

    def test_punpckhwd_high_words(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x69, 0xC1])  # punpckhwd xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x8F8E1F1E8D8C1D1C8B8A1B1A89881918)

    def test_punpckhdq_high_dwords(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x6A, 0xC1])  # punpckhdq xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x8F8E8D8C1F1E1D1C8B8A89881B1A1918)

    def test_memory_source(self):
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, RIGHT.to_bytes(16, "little"))
        step(m, [0x66, 0x0F, 0x68, 0x00])  # punpckhbw xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x8F1F8E1E8D1D8C1C8B1B8A1A89198818)

    def test_sibling_unpacks_unchanged(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x60, 0xC1])  # punpcklbw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x87178616851584148313821281118010)
        m = self.machine()
        step(m, [0x66, 0x0F, 0x6D, 0xC1])  # punpckhqdq xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x8F8E8D8C8B8A89881F1E1D1C1B1A1918)


if __name__ == "__main__":
    unittest.main()
