import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402


def machine():
    m = mod.Machine([], None, {})
    m.pc = 0
    m.setreg(mod.RSP, mod.STACK_TOP)
    m.store(mod.STACK_TOP, 8, mod.RET_MAGIC)
    return m


class LibcStubUnsetArgsTests(unittest.TestCase):
    def test_memset_unset_count_is_not_guessed_as_zero(self):
        m = machine()
        m.setreg(mod.RDI, mod.BUFFER)
        m.setreg(mod.RSI, 0x41)
        # RDX never written: known == 0, regs == 0. The stub must refuse
        # rather than silently model memset(dst, val, 0).
        with self.assertRaises(mod.Unmodelled):
            m.memset()

    def test_memset_unset_destination_and_value_refused(self):
        m = machine()
        m.setreg(mod.RSI, 0x41)
        m.setreg(mod.RDX, 4)
        with self.assertRaises(mod.Unmodelled):
            m.memset()
        m = machine()
        m.setreg(mod.RDI, mod.BUFFER)
        m.setreg(mod.RDX, 4)
        with self.assertRaises(mod.Unmodelled):
            m.memset()

    def test_memcpy_unset_source_and_count_refused(self):
        m = machine()
        m.setreg(mod.RDI, mod.BUFFER)
        m.setreg(mod.RDX, 4)
        with self.assertRaises(mod.Unmodelled):
            m.memcpy()
        m = machine()
        m.setreg(mod.RDI, mod.BUFFER)
        m.setreg(mod.RSI, mod.BUFFER + 0x40)
        with self.assertRaises(mod.Unmodelled):
            m.memcpy()

    def test_fully_set_stubs_unchanged(self):
        m = machine()
        m.setreg(mod.RDI, mod.BUFFER)
        # Only the low byte of the memset value is consumed, so a value
        # known at byte width (mov sil, imm8) stays sufficient.
        m.wr(("r", mod.RSI, 1), 0x41)
        m.setreg(mod.RDX, 4)
        m.memset()
        self.assertEqual(m.load(mod.BUFFER, 4), 0x41414141)
        self.assertEqual(m.regs[mod.RAX], mod.BUFFER)
        self.assertEqual(m.pc, mod.RET_MAGIC)

        m = machine()
        m.store(mod.BUFFER + 0x40, 4, 0x11223344)
        m.setreg(mod.RDI, mod.BUFFER)
        m.setreg(mod.RSI, mod.BUFFER + 0x40)
        m.setreg(mod.RDX, 4)
        m.memcpy()
        self.assertEqual(m.load(mod.BUFFER, 4), 0x11223344)
        self.assertEqual(m.regs[mod.RAX], mod.BUFFER)
        self.assertEqual(m.pc, mod.RET_MAGIC)


if __name__ == "__main__":
    unittest.main()
