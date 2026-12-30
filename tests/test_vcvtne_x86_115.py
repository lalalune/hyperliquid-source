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


class VcvtneTests(unittest.TestCase):
    def test_decode(self):
        # vcvtneebf162ps xmm1, [rbx] = c4 e2 7a b0 0b (VEX.F3.0F38 B0)
        row = dec([0xC4, 0xE2, 0x7A, 0xB0, 0x0B])
        self.assertEqual((row.op, row.size, row.width),
                         ("vcvtneebf162ps", 5, 16))
        self.assertEqual(row.a, ("x", 1))
        self.assertEqual(row.b[0], "m")
        # vcvtneoph2ps xmm9, [rbx]: inverted VEX.R clears P0 bit 7
        row = dec([0xC4, 0x62, 0x78, 0xB0, 0x0B])
        self.assertEqual((row.op, row.a), ("vcvtneoph2ps", ("x", 9)))

    def test_step_bf16_even(self):
        # Even BF16 lanes 1.0, 2.5, -1.5, 0.5 (odd lanes ignored)
        # convert exactly to FP32 in the low-to-high dwords.
        m = x86_115.Machine(None)
        m.regs[3] = HEAP
        halves = [0x3F80, 0xFFFF, 0x4020, 0xFFFF,
                  0xBFC0, 0xFFFF, 0x3F00, 0xFFFF]
        m.memory.put_bytes(HEAP, struct.pack("<8H", *halves))
        m.step(dec([0xC4, 0xE2, 0x7A, 0xB0, 0x0B]))
        expect = [f32(1.0), f32(2.5), f32(-1.5), f32(0.5)]
        self.assertEqual(m.xmm[1],
                         sum(v << (32 * i) for i, v in enumerate(expect)))

    def test_step_fp16_odd(self):
        # vcvtneoph2ps xmm1, [rbx] = c4 e2 78 b0 0b: odd FP16 lanes
        # 1.0, -2.0, 0.5, +inf (even lanes ignored).
        m = x86_115.Machine(None)
        m.regs[3] = HEAP
        halves = [0xFFFF, 0x3C00, 0xFFFF, 0xC000,
                  0xFFFF, 0x3800, 0xFFFF, 0x7C00]
        m.memory.put_bytes(HEAP, struct.pack("<8H", *halves))
        m.step(dec([0xC4, 0xE2, 0x78, 0xB0, 0x0B]))
        expect = [f32(1.0), f32(-2.0), f32(0.5), 0x7F800000]
        self.assertEqual(m.xmm[1],
                         sum(v << (32 * i) for i, v in enumerate(expect)))

    def test_other_forms_rejected(self):
        # Register source (memory-only), L=1 (ymm), W=1,
        # VEX.vvvv != 1111, mm != 10 (not 0F38) and opcode B1
        # are not the 128-bit form modeled here.
        for raw in ([0xC4, 0xE2, 0x7A, 0xB0, 0xCB],
                    [0xC4, 0xE2, 0x7E, 0xB0, 0x0B],
                    [0xC4, 0xE2, 0xFA, 0xB0, 0x0B],
                    [0xC4, 0xE2, 0x02, 0xB0, 0x0B],
                    [0xC4, 0xE1, 0x7A, 0xB0, 0x0B],
                    [0xC4, 0xE2, 0x7A, 0xB1, 0x0B]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
