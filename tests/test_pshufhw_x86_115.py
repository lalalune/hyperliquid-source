import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


SOURCE = 0x8888777766665555_4444333322221111


class PshufhwTests(unittest.TestCase):
    def step(self, raw, source=SOURCE):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBB
        machine.xmm[1] = source
        machine.step(x86_115.decode(window(raw), 0))
        return machine

    def test_decode_name_and_size(self):
        row = x86_115.decode(window([0xF3, 0x0F, 0x70, 0xC1, 0x1B]), 0)
        self.assertEqual((row.op, row.size), ("pshufhw", 5))

    def test_sibling_forms_still_decode(self):
        for raw, op in (([0xF2, 0x0F, 0x70, 0xC1, 0x1B], "pshuflw"),
                        ([0x66, 0x0F, 0x70, 0xC1, 0x1B], "pshufd")):
            self.assertEqual(x86_115.decode(window(raw), 0).op, op)

    def test_high_words_shuffled_low_qword_preserved(self):
        # imm 0x1B selects high words 3,2,1,0 into positions 0..3.
        machine = self.step([0xF3, 0x0F, 0x70, 0xC1, 0x1B])
        self.assertEqual(machine.xmm[0],
                         0x5555666677778888_4444333322221111)
        self.assertEqual(machine.xmm[1], SOURCE)

    def test_identity_and_broadcast_selectors(self):
        machine = self.step([0xF3, 0x0F, 0x70, 0xC1, 0xE4])
        self.assertEqual(machine.xmm[0], SOURCE)
        machine = self.step([0xF3, 0x0F, 0x70, 0xC1, 0x00])
        self.assertEqual(machine.xmm[0],
                         0x5555555555555555_4444333322221111)


if __name__ == "__main__":
    unittest.main()
