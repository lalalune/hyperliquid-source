import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


LEFT = 0x80017FFFFFFE000280004000C0001234
RIGHT = 0x80007FFFFFFF00027FFF4000C0001235


class PackedCompareTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = LEFT
        m.xmm[1] = RIGHT
        return m

    def test_pcmpeqw_word_lanes(self):
        # 66 0F 75 is PCMPEQW xmm, xmm/m128; the vector map decoded
        # only 0x74 PCMPEQB and 0x76 PCMPEQD, so this was
        # "undecodable opcode".
        m = self.machine()
        step(m, [0x66, 0x0F, 0x75, 0xC1])  # pcmpeqw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFFFF0000FFFF0000FFFFFFFF0000)

    def test_pcmpgtb_signed_byte_lanes(self):
        # 66 0F 64 is PCMPGTB; only 0x66 PCMPGTD was decoded.
        # Signed lanes: 0x80 (-128) is not > 0x7F, 0xFF (-1) is
        # not > 0x00, so only genuinely greater signed bytes set.
        m = self.machine()
        step(m, [0x66, 0x0F, 0x64, 0xC1])  # pcmpgtb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFF00000000000000FF000000000000)

    def test_pcmpgtw_signed_word_lanes(self):
        # 66 0F 65 is PCMPGTW: 0x8001 (-32767) > 0x8000 (-32768)
        # in the top lane, while 0x8000 is not > 0x7FFF and
        # 0xFFFE (-2) is not > 0xFFFF (-1).
        m = self.machine()
        step(m, [0x66, 0x0F, 0x65, 0xC1])  # pcmpgtw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFFFF0000000000000000000000000000)

    def test_memory_source(self):
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, RIGHT.to_bytes(16, "little"))
        step(m, [0x66, 0x0F, 0x75, 0x00])  # pcmpeqw xmm0, [rax]
        self.assertEqual(m.xmm[0], 0xFFFF0000FFFF0000FFFFFFFF0000)

    def test_sibling_compares_unchanged(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x74, 0xC1])  # pcmpeqb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFF00FFFFFF00FFFF0000FFFFFFFFFF00)
        m = self.machine()
        step(m, [0x66, 0x0F, 0x66, 0xC1])  # pcmpgtd xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFFFFFFFF000000000000000000000000)


if __name__ == "__main__":
    unittest.main()
