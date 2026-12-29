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


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class CvtpddqTests(unittest.TestCase):
    def test_decode_and_step(self):
        cases = (([0xF3, 0x0F, 0xE6, 0xCA], "cvtdq2pd"),
                 ([0xF2, 0x0F, 0xE6, 0xCA], "cvtpd2dq"),
                 ([0x66, 0x0F, 0xE6, 0x08], "cvttpd2dq"))
        for raw, op in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, len(raw), 16), raw)
        m = x86_115.Machine(None)
        m.xmm[2] = (0xFFFFFFFD << 32) | 7                  # low dwords 7, -3
        m.step(dec([0xF3, 0x0F, 0xE6, 0xCA]))              # cvtdq2pd xmm1, xmm2
        self.assertEqual(m.xmm[1], (f64(-3.0) << 64) | f64(7.0))
        m.regs[RAX] = HEAP
        m.memory.write(HEAP, 8, (0xFFFFFFFD << 32) | 7)
        m.step(dec([0xF3, 0x0F, 0xE6, 0x08]))              # cvtdq2pd xmm1, [rax]
        self.assertEqual(m.xmm[1], (f64(-3.0) << 64) | f64(7.0))
        m.xmm[2] = (f64(2.5) << 64) | f64(-2.5)
        m.step(dec([0xF2, 0x0F, 0xE6, 0xCA]))              # cvtpd2dq xmm1, xmm2
        self.assertEqual(m.xmm[1], (2 << 32) | 0xFFFFFFFE)  # upper half zero
        m.xmm[2] = (f64(1e20) << 64) | f64(-2.5)
        m.step(dec([0x66, 0x0F, 0xE6, 0xCA]))              # cvttpd2dq xmm1, xmm2
        self.assertEqual(m.xmm[1], (0x80000000 << 32) | 0xFFFFFFFE)

    def test_refusals(self):
        with self.assertRaises(x86_115.EvidenceError):
            dec([0x0F, 0xE6, 0xCA])


if __name__ == "__main__":
    unittest.main()
