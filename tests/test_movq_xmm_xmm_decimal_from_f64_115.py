import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_from_f64_115 as target  # noqa: E402


class MovqXmmXmmTests(unittest.TestCase):
    def make_machine(self):
        class Img:
            data = b"\xf3\x0f\x7e\xc1" + b"\x90" * 16  # movq xmm0, xmm1
        m = target.Machine.__new__(target.Machine)
        m.image = Img()
        m.regs = [None] * 16
        m.known = [0] * 16
        m.xmm = [None] * 16
        m.get = lambda reg, bits, rex=1: 0xDEAD_0000 + reg  # any general-register read is visible
        return m, target.cpu.decode(Img.data, 0, 0x1000)

    def test_register_source_is_an_xmm_register(self):
        m, insn = self.make_machine()
        m.xmm[0], m.xmm[1] = b"\xff" * 16, bytes(range(0x10, 0x20))
        m.two_byte(insn, insn.key, 32, 0, 0x1000)
        self.assertEqual(m.xmm[0], bytes(range(0x10, 0x18)) + bytes(8))

    def test_unset_source_is_refused(self):
        m, insn = self.make_machine()
        with self.assertRaises(target.cpu.ToolError):
            m.two_byte(insn, insn.key, 32, 0, 0x1000)


if __name__ == "__main__":
    unittest.main()
