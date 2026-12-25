import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


# Signed word lanes [0, 1, 127, 128, -129, -128, 1000, -1000] (left) and
# [255, -1, 32767, -32768, 42, -42, 128, -129] (right), little-endian.
WORDS_LEFT = 0xFC1803E8FF80FF7F0080007F00010000
WORDS_RIGHT = 0xFF7F0080FFD6002A80007FFFFFFF00FF
# Signed dword lanes [0, 32767, 32768, -32769] (left) and
# [-32768, 100000, -100000, 12345] (right), little-endian.
DWORDS_LEFT = 0xFFFF7FFF0000800000007FFF00000000
DWORDS_RIGHT = 0x3039FFFE7960000186A0FFFF8000


class PackSignedSaturateTests(unittest.TestCase):
    def machine(self, left=WORDS_LEFT, right=WORDS_RIGHT):
        m = x86_115.Machine(None)
        m.xmm[0] = left
        m.xmm[1] = right
        return m

    def test_packsswb_saturates_words_to_bytes(self):
        # 66 0F 63 is PACKSSWB xmm, xmm/m128; the vector map decoded
        # only the unsigned sibling 0x67 packuswb, so this was
        # "undecodable opcode". Words clamp to [-128, 127], left
        # lanes into the low 8 bytes, right lanes into the high 8.
        m = self.machine()
        step(m, [0x66, 0x0F, 0x63, 0xC1])  # packsswb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x807FD62A807FFF7F807F80807F7F0100)

    def test_packssdw_saturates_dwords_to_words(self):
        # 66 0F 6B is PACKSSDW xmm, xmm/m128; dwords clamp to
        # [-32768, 32767], left lanes into the low 4 words.
        m = self.machine(DWORDS_LEFT, DWORDS_RIGHT)
        step(m, [0x66, 0x0F, 0x6B, 0xC1])  # packssdw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x303980007FFF800080007FFF7FFF0000)

    def test_memory_source(self):
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, WORDS_RIGHT.to_bytes(16, "little"))
        step(m, [0x66, 0x0F, 0x63, 0x00])  # packsswb xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x807FD62A807FFF7F807F80807F7F0100)

    def test_sibling_packuswb_unchanged(self):
        m = self.machine()
        step(m, [0x66, 0x0F, 0x67, 0xC1])  # packuswb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x80002A00FF00FF00FF0000807F0100)


if __name__ == "__main__":
    unittest.main()
