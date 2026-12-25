import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class MovhlpsMovlhpsTests(unittest.TestCase):
    def machine(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBB
        machine.xmm[1] = 0x1111111111111111_2222222222222222
        return machine

    def test_register_forms_decode_as_movhlps_movlhps_not_movlps_movhps(self):
        self.assertEqual(x86_115.decode(window([0x0F, 0x12, 0xC1]), 0).op, "movhlps")
        self.assertEqual(x86_115.decode(window([0x0F, 0x16, 0xC1]), 0).op, "movlhps")

    def test_movhlps_moves_source_high_into_dest_low_preserving_dest_high(self):
        machine = self.machine()
        machine.step(x86_115.decode(window([0x0F, 0x12, 0xC1]), 0))
        self.assertEqual(machine.xmm[0], 0xAAAAAAAAAAAAAAAA_1111111111111111)
        self.assertEqual(machine.xmm[1], 0x1111111111111111_2222222222222222)

    def test_movlhps_moves_source_low_into_dest_high_preserving_dest_low(self):
        machine = self.machine()
        machine.step(x86_115.decode(window([0x0F, 0x16, 0xC1]), 0))
        self.assertEqual(machine.xmm[0], 0x2222222222222222_BBBBBBBBBBBBBBBB)
        self.assertEqual(machine.xmm[1], 0x1111111111111111_2222222222222222)

    def test_memory_forms_still_decode_as_movlps_movhps(self):
        self.assertEqual(x86_115.decode(window([0x0F, 0x12, 0x00]), 0).op, "movlps")
        self.assertEqual(x86_115.decode(window([0x0F, 0x16, 0x00]), 0).op, "movhps")


if __name__ == "__main__":
    unittest.main()
