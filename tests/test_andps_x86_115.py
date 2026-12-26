import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class AndpsTests(unittest.TestCase):
    def test_decode_0f_54_without_prefix_is_andps(self):
        row = x86_115.decode(window([0x0F, 0x54, 0xC1]), 0)
        self.assertEqual((row.op, row.size, row.width), ("andps", 3, 16))
        self.assertEqual(x86_115.decode(window([0x66, 0x0F, 0x54, 0xC1]), 0).op, "andpd")

    def test_andps_masks_all_128_bits(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xF0F0F0F0F0F0F0F0_F0F0F0F0F0F0F0F0
        machine.xmm[1] = 0x0FF00FF00FF00FF0_00FF00FF00FF00FF
        machine.step(x86_115.decode(window([0x0F, 0x54, 0xC1]), 0))
        self.assertEqual(machine.xmm[0] & ((1 << 128) - 1),
                         0x00F000F000F000F0_00F000F000F000F0)

    def test_andps_with_a_memory_source(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xFF
        machine.memory = type("Mem", (), {"bytes_at": lambda self, addr, count: bytes([0x0F] * 16)})()
        machine.step(x86_115.decode(window([0x0F, 0x54, 0x01]), 0))
        self.assertEqual(machine.xmm[0] & ((1 << 128) - 1), 0x0F)


if __name__ == "__main__":
    unittest.main()
