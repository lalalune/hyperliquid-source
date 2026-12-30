import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

HEAP = x86_115.HEAP_BASE


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class VscalefTests(unittest.TestCase):
    def test_decode(self):
        # vscalefss xmm1, xmm2, xmm3 = 62 f2 6d 08 2d cb
        row = dec([0x62, 0xF2, 0x6D, 0x08, 0x2D, 0xCB])
        self.assertEqual((row.op, row.size, row.width), ("vscalefss", 6, 4))
        self.assertEqual((row.a, row.b, row.target), (("x", 1), ("x", 3), 2))
        # vscalefsd xmm9, xmm2, xmm3: EVEX.R inverted clears P0 bit 7
        row = dec([0x62, 0x72, 0xED, 0x08, 0x2D, 0xCB])
        self.assertEqual((row.op, row.width, row.a), ("vscalefsd", 8, ("x", 9)))

    def test_step_ss(self):
        # 1.5 * 2**floor(2.7) = 6.0; bits above the low float
        # come from the first source (xmm2), not the destination.
        m = x86_115.Machine(None)
        m.xmm[2] = (0xDEADBEEF << 32) | f32(1.5)
        m.xmm[3] = f32(2.7)
        m.step(dec([0x62, 0xF2, 0x6D, 0x08, 0x2D, 0xCB]))
        self.assertEqual(m.xmm[1], (0xDEADBEEF << 32) | f32(6.0))

    def test_step_sd_memory(self):
        # vscalefsd xmm1, xmm2, [rbx] = 62 f2 ed 08 2d 0b
        # 3.0 * 2**floor(-1.2) = 0.75; high qword from xmm2.
        m = x86_115.Machine(None)
        m.regs[3] = HEAP
        m.xmm[2] = (0x1234567890ABCDEF << 64) | x86_115.to_bits(3.0)
        m.memory.write(HEAP, 8, x86_115.to_bits(-1.2))
        m.step(dec([0x62, 0xF2, 0xED, 0x08, 0x2D, 0x0B]))
        self.assertEqual(m.xmm[1],
                         (0x1234567890ABCDEF << 64) | x86_115.to_bits(0.75))

    def test_other_forms_rejected(self):
        # Packed opcode 2C, L'L=01 (ymm), pp!=01, mm!=10, a mask
        # (aaa!=000) and EVEX.R'=0 (xmm16+ destination) are not
        # the scalar form modeled here.
        for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x2C, 0xCB],
                    [0x62, 0xF2, 0x6D, 0x28, 0x2D, 0xCB],
                    [0x62, 0xF2, 0x6C, 0x08, 0x2D, 0xCB],
                    [0x62, 0xF1, 0x6D, 0x08, 0x2D, 0xCB],
                    [0x62, 0xF2, 0x6D, 0x09, 0x2D, 0xCB],
                    [0x62, 0xE2, 0x6D, 0x08, 0x2D, 0xCB]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
