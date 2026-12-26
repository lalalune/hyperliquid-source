import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115  # noqa: E402
import book_peer_clear_115  # noqa: E402

TOOLS = (action_timed_router_115, book_peer_clear_115)


def machine(tool, rbx):
    m = tool.Machine(None)
    m.regs[tool.RAX] = 0xDEADBEEF
    m.regs[tool.RBX] = rbx
    m.cf = m.zf = m.sf = m.of = m.pf = True
    return m


def step(tool, m, op, width=4, cc=None):
    m.step(tool.Insn(0, 3, op, ("r", tool.RAX), ("r", tool.RBX),
                     width=width, cc=cc))


def setcc(tool, m, cc):
    m.regs[tool.RDX] = 0xFF
    m.step(tool.Insn(0, 3, "set", ("r", tool.RDX), width=1, cc=cc))
    return m.regs[tool.RDX] & 0xFF


class UndefinedFlagTests(unittest.TestCase):
    def test_bsf_poisons_undefined_but_zf_defined(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, 0b1000)
                step(tool, m, "bsf")
                self.assertEqual(m.regs[tool.RAX], 3)
                self.assertFalse(m.zf)
                self.assertEqual((m.cf, m.of, m.sf, m.pf),
                                 (None, None, None, None))
                self.assertEqual(setcc(tool, m, 4), 0)  # sete reads ZF
                with self.assertRaises(tool.Halt):
                    setcc(tool, m, 2)  # setb reads undefined CF
                with self.assertRaises(tool.Halt):
                    step(tool, m, "adc")

    def test_bsr_zero_keeps_destination_and_poisons(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, 0)
                step(tool, m, "bsr")
                self.assertEqual(m.regs[tool.RAX], 0xDEADBEEF)
                self.assertTrue(m.zf)
                with self.assertRaises(tool.Halt):
                    setcc(tool, m, 0)  # seto reads undefined OF

    def test_lzcnt_tzcnt_poison_of_sf_pf_only(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, 0x00F00000)
                step(tool, m, "lzcnt")
                self.assertEqual(m.regs[tool.RAX], 8)
                self.assertFalse(m.cf)
                self.assertFalse(m.zf)
                self.assertEqual((m.of, m.sf, m.pf), (None, None, None))
                self.assertEqual(setcc(tool, m, 2), 0)  # CF defined
                with self.assertRaises(tool.Halt):
                    setcc(tool, m, 10)  # setp reads undefined PF
                m = machine(tool, 0)
                step(tool, m, "tzcnt")
                self.assertEqual(m.regs[tool.RAX], 32)
                self.assertTrue(m.cf)
                self.assertEqual((m.of, m.sf, m.pf), (None, None, None))
                with self.assertRaises(tool.Halt):
                    setcc(tool, m, 8)  # sets reads undefined SF

    def test_defined_flag_control(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = machine(tool, 1)
                self.assertEqual(setcc(tool, m, 2), 1)


if __name__ == "__main__":
    unittest.main()
