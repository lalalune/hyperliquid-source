"""A 32-bit shld/shrd with a masked count of 0 still clears the upper half of the register."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import order_host_checks_115 as mod  # noqa: E402


BASE = 0x1000


class FakeImage:
    """A flat code blob at BASE, decoded by the shared decoder."""

    def __init__(self, code):
        self.size = len(code)
        self.data = bytes(code) + bytes(32)
        self.slots, self.note_target, self.panic_targets = {}, None, set()

    def fetch(self, va):
        # Guard the offset: va < BASE would make va - BASE negative
        # and decode bytes from the end of the blob instead of
        # failing, silently feeding the decoder wrong bytes.
        if not BASE <= va < BASE + len(self.data):
            raise AssertionError(
                f"fetch outside image: va={va:#x} "
                f"image=[{BASE:#x}, {BASE + len(self.data):#x})")
        return mod.cpu.decode(self.data, va - BASE, va)

    def fde_of(self, va):
        return BASE, BASE + self.size

    def read_only(self, va):
        return None


START_RAX, RDX = 0xAAAAAAAA11223344, 5


class DoubleShiftCountZero(unittest.TestCase):
    def shift(self, code, count, flags=(True, False, True, False)):
        m = mod.Machine(FakeImage(bytes.fromhex(code)), {})
        m.set_reg(mod.RAX, START_RAX)
        m.set_reg(mod.RDX, RDX)
        m.set_reg(mod.RCX, count)
        m.flags = list(flags)
        m.pc = BASE
        m.step()
        return m.get(mod.RAX, 64), m.flags

    def test_32_bit_zero_count_zero_extends_and_keeps_flags(self):
        # shld eax,edx,cl ; shrd eax,edx,cl ; shld eax,edx,0 (values measured on the CPU)
        for code, count in (("0fa5d0", 0), ("0fa5d0", 32), ("0fadd0", 0), ("0fadd0", 32), ("0fa4d000", 7)):
            with self.subTest(code=code, count=count):
                self.assertEqual(self.shift(code, count), (0x11223344, [True, False, True, False]))

    def test_64_bit_zero_count_keeps_all_bits(self):
        self.assertEqual(self.shift("480fa5d0", 64), (START_RAX, [True, False, True, False]))

    def test_16_bit_zero_count_keeps_upper_bits(self):
        self.assertEqual(self.shift("660fa5d0", 0)[0], START_RAX)

    def test_nonzero_count_unchanged(self):
        # shld eax, edx, 4 with edx = 5: the top four bits of edx are zero
        value, flags = self.shift("0fa4d004", 0)
        self.assertEqual(value, 0x12233440)
        self.assertTrue(flags[0])


if __name__ == "__main__":
    unittest.main()
