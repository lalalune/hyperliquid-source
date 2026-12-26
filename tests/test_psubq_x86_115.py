import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class PsubqTests(unittest.TestCase):
    def test_decode_66_0f_fb_is_psubq(self):
        row = x86_115.decode(window([0x66, 0x0F, 0xFB, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("psubq", 4, 16))
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xFB, 0xC1]), 0)

    def test_psubq_subtracts_each_qword_lane_with_wrap(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0x0000000000000005_0000000000000000
        machine.xmm[1] = 0x0000000000000001_0000000000000003
        machine.step(x86_115.decode(window([0x66, 0x0F, 0xFB, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & ((1 << 128) - 1),
                         0x0000000000000004_FFFFFFFFFFFFFFFD)

    def test_paddq_lanes_still_add(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 1
        machine.xmm[1] = 0xFFFFFFFFFFFFFFFF
        machine.step(x86_115.decode(window([0x66, 0x0F, 0xD4, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & ((1 << 128) - 1), 0)


if __name__ == "__main__":
    unittest.main()
