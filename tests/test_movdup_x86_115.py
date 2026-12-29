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


class MovdupTests(unittest.TestCase):
    SRC = 0x112233445566778899AABBCCDDEEFF00

    def test_decode_and_step(self):
        cases = (([0xF3, 0x0F, 0x12, 0xCA], "movsldup"),
                 ([0xF3, 0x0F, 0x16, 0x08], "movshdup"),
                 ([0xF2, 0x0F, 0x12, 0xCA], "movddup"))
        for raw, op in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, 4, 16), raw)
        m = x86_115.Machine(None)
        m.xmm[2] = self.SRC
        m.step(dec([0xF3, 0x0F, 0x12, 0xCA]))              # movsldup xmm1, xmm2
        self.assertEqual(m.xmm[1], 0x5566778855667788DDEEFF00DDEEFF00)
        m.regs[RAX] = HEAP
        m.memory.write(HEAP, 16, self.SRC)
        m.step(dec([0xF3, 0x0F, 0x16, 0x08]))              # movshdup xmm1, [rax]
        self.assertEqual(m.xmm[1], 0x112233441122334499AABBCC99AABBCC)
        m.step(dec([0xF2, 0x0F, 0x12, 0xCA]))              # movddup xmm1, xmm2
        self.assertEqual(m.xmm[1], 0x99AABBCCDDEEFF0099AABBCCDDEEFF00)
        m.memory.write(HEAP, 8, 0x0123456789ABCDEF)
        m.step(dec([0xF2, 0x0F, 0x12, 0x08]))              # movddup xmm1, [rax]
        self.assertEqual(m.xmm[1], 0x0123456789ABCDEF0123456789ABCDEF)

    def test_refusals(self):
        for raw in ([0xF2, 0x0F, 0x16, 0xCA], [0x66, 0xF3, 0x0F, 0x12, 0xCA]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
