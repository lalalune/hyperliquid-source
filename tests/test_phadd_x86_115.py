import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def dec(raw):
    return x86_115.decode(window(raw), 0)


RAX, RCX, RDX, RBX, RSP = 0, 1, 2, 3, 4
HEAP = x86_115.HEAP_BASE


class PhaddTests(unittest.TestCase):
    W = 0x0001FFFE753075300005000600070008
    W2 = 0x000A0014001E00280032003C00460050

    def test_decode_and_step(self):
        cases = (([0x66, 0x0F, 0x38, 0x01, 0xCA], "phaddw"),
                 ([0x66, 0x0F, 0x38, 0x02, 0x08], "phaddd"),
                 ([0x66, 0x0F, 0x38, 0x03, 0xCA], "phaddsw"))
        for raw, op in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, len(raw), 16), raw)
        m = x86_115.Machine(None)
        m.xmm[1] = self.W
        m.xmm[2] = self.W2
        m.step(dec([0x66, 0x0F, 0x38, 0x01, 0xCA]))         # phaddw xmm1, xmm2
        self.assertEqual(m.xmm[1], 0x001E0046006E0096FFFFEA60000B000F)
        m.xmm[1] = self.W
        m.step(dec([0x66, 0x0F, 0x38, 0x03, 0xCA]))         # phaddsw xmm1, xmm2
        self.assertEqual(m.xmm[1], 0x001E0046006E0096FFFF7FFF000B000F)
        m.xmm[1] = 0x00000001FFFFFFFE0000000300000004
        m.regs[RAX] = HEAP
        m.memory.write(HEAP, 16, 0x0000000A000000140000001E00000028)
        m.step(dec([0x66, 0x0F, 0x38, 0x02, 0x08]))         # phaddd xmm1, [rax]
        self.assertEqual(m.xmm[1], 0x0000001E00000046FFFFFFFF00000007)

    def test_refusals(self):
        for raw in ([0x0F, 0x38, 0x01, 0xCA], [0xF2, 0x0F, 0x38, 0x01, 0xCA]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
