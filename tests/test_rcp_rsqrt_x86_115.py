import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def lanes(value):
    return [value >> shift & 0xFFFFFFFF for shift in (0, 32, 64, 96)]


def packed(values):
    return sum(bits << (32 * index) for index, bits in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class RcpRsqrtTests(unittest.TestCase):
    def step(self, raw, xmm0=0, xmm1=0):
        machine = x86_115.Machine(None)
        machine.xmm[0], machine.xmm[1] = xmm0, xmm1
        machine.step(x86_115.decode(window(raw), 0))
        return machine

    def test_decode_forms(self):
        cases = (([0x0F, 0x53, 0xC1], "rcpps"), ([0xF3, 0x0F, 0x53, 0xC1], "rcpss"),
                 ([0x0F, 0x52, 0xC1], "rsqrtps"), ([0xF3, 0x0F, 0x52, 0xC1], "rsqrtss"))
        for raw, op in cases:
            self.assertEqual(x86_115.decode(window(raw), 0).op, op)
        for raw in ([0x66, 0x0F, 0x53, 0xC1], [0xF2, 0x0F, 0x52, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)

    def test_packed(self):
        source = packed([f32(v) for v in (1.0, 2.0, 4.0, 0.25)])
        machine = self.step([0x0F, 0x53, 0xC1], xmm1=source)
        self.assertEqual(lanes(machine.xmm[0]),
                         [f32(v) for v in (1.0, 0.5, 0.25, 4.0)])
        machine = self.step([0x0F, 0x52, 0xC1], xmm1=source)
        self.assertEqual(lanes(machine.xmm[0]),
                         [f32(1.0), f32(1 / 2 ** 0.5), f32(0.5), f32(2.0)])

    def test_scalar_keeps_upper_lanes(self):
        machine = self.step([0xF3, 0x0F, 0x53, 0xC1],
                            xmm0=packed([0, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC]),
                            xmm1=f32(4.0))
        self.assertEqual(lanes(machine.xmm[0]),
                         [f32(0.25), 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC])

    def test_specials(self):
        machine = self.step([0xF3, 0x0F, 0x53, 0xC1], xmm1=f32(0.0))
        self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x7F800000)
        machine = self.step([0xF3, 0x0F, 0x52, 0xC1], xmm1=f32(-1.0))
        result = struct.unpack("<f", struct.pack("<I", machine.xmm[0] & 0xFFFFFFFF))[0]
        self.assertNotEqual(result, result)


if __name__ == "__main__":
    unittest.main()
