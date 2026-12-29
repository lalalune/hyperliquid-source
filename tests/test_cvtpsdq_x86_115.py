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


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class CvtpsdqTests(unittest.TestCase):
    def test_decode_and_step(self):
        cases = (([0x0F, 0x5B, 0xCA], "cvtdq2ps"),
                 ([0x66, 0x0F, 0x5B, 0x08], "cvtps2dq"),
                 ([0xF3, 0x0F, 0x5B, 0xCA], "cvttps2dq"))
        for raw, op in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, len(raw), 16), raw)
        m = x86_115.Machine(None)
        # Lanes low to high: 1000000, 7, 0, -3.
        m.xmm[2] = (0xFFFFFFFD << 96) | (7 << 32) | 1000000
        m.step(dec([0x0F, 0x5B, 0xCA]))                    # cvtdq2ps xmm1, xmm2
        self.assertEqual(m.xmm[1], (f32(-3.0) << 96) | (f32(7.0) << 32) | f32(1000000.0))
        # Lanes low to high: 1e10, 0.5, -2.5, 2.5 (host-verified).
        m.xmm[2] = (f32(2.5) << 96) | (f32(-2.5) << 64) | (f32(0.5) << 32) | f32(1e10)
        m.step(dec([0xF3, 0x0F, 0x5B, 0xCA]))              # cvttps2dq xmm1, xmm2
        self.assertEqual(m.xmm[1], (2 << 96) | (0xFFFFFFFE << 64) | 0x80000000)
        m.regs[RAX] = HEAP
        m.memory.write(HEAP, 16, m.xmm[2])
        m.step(dec([0x66, 0x0F, 0x5B, 0x08]))              # cvtps2dq xmm1, [rax]
        self.assertEqual(m.xmm[1], (2 << 96) | (0xFFFFFFFE << 64) | 0x80000000)
        # Round-half-even and the indefinite value for NaN.
        m.xmm[2] = (f32(3.5) << 96) | (f32(2.5) << 64) | (f32(-0.5) << 32) | 0x7FC00000
        m.step(dec([0x66, 0x0F, 0x5B, 0xCA]))              # cvtps2dq xmm1, xmm2
        self.assertEqual(m.xmm[1], (4 << 96) | (2 << 64) | 0x80000000)

    def test_refusals(self):
        with self.assertRaises(x86_115.EvidenceError):
            dec([0xF2, 0x0F, 0x5B, 0xCA])


if __name__ == "__main__":
    unittest.main()
