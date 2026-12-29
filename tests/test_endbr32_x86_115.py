import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class Endbr32Tests(unittest.TestCase):
    def test_endbr32_decodes_as_nop_like_endbr64(self):
        for raw in ([0xF3, 0x0F, 0x1E, 0xFA], [0xF3, 0x0F, 0x1E, 0xFB]):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), ("nop", 4), raw)
            machine = x86_115.Machine(None)
            machine.regs[0] = 0x1234
            self.assertEqual(machine.step(row), 4)
            self.assertEqual(machine.regs[0], 0x1234)

    def test_other_f3_0f1e_forms_stay_refused(self):
        # F3 0F 1E with other modrm bytes is CET rdssp/incssp territory,
        # not a landing pad; it stays undecodable here.
        for raw in ([0xF3, 0x0F, 0x1E, 0xC8], [0xF3, 0x0F, 0x1E, 0x00]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
