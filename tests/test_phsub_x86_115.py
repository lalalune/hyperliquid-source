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


class PhsubTests(unittest.TestCase):
    W = 0x0001FFFE753075300005000600070008
    W2 = 0x000A0014001E00280032003C00460050

    def test_decode_and_step(self):
        cases = (([0x66, 0x0F, 0x38, 0x05, 0xCA], "phsubw"),
                 ([0x66, 0x0F, 0x38, 0x06, 0x08], "phsubd"),
                 ([0x66, 0x0F, 0x38, 0x07, 0xCA], "phsubsw"))
        for raw, op in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, len(raw), 16), raw)
        m = x86_115.Machine(None)
        m.xmm[1] = self.W
        m.xmm[2] = self.W2
        m.step(dec([0x66, 0x0F, 0x38, 0x05, 0xCA]))         # phsubw xmm1, xmm2
        self.assertEqual(m.xmm[1], 0x000A000A000A000AFFFD000000010001)
        m.xmm[1] = self.W
        m.step(dec([0x66, 0x0F, 0x38, 0x07, 0xCA]))         # phsubsw xmm1, xmm2
        self.assertEqual(m.xmm[1], 0x000A000A000A000AFFFD000000010001)
        m.xmm[1] = 0x00000001FFFFFFFE0000000300000004
        m.regs[RAX] = HEAP
        m.memory.write(HEAP, 16, 0x0000000A000000140000001E00000028)
        m.step(dec([0x66, 0x0F, 0x38, 0x06, 0x08]))         # phsubd xmm1, [rax]
        self.assertEqual(m.xmm[1], 0x0000000A0000000AFFFFFFFD00000001)

    def test_refusals(self):
        for raw in ([0x0F, 0x38, 0x05, 0xCA], [0xF2, 0x0F, 0x38, 0x05, 0xCA]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
