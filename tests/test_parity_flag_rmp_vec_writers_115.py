import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import rmp_vec_writers_115 as target  # noqa: E402


def machine(cls=None):
    cls = cls or target.Machine
    m = cls.__new__(cls)
    data = bytearray(64)
    data[0] = 0xC1  # mod=3, reg=0, rm=1
    image = types.SimpleNamespace(
        data=bytes(data),
        fetch=lambda where: types.SimpleNamespace(size=5, va=where),
    )
    base = getattr(target, "cpu", None) or getattr(target, "core", None) or target.base
    base.Machine.__init__(m, image)
    m.flags = [False, False, False, False, True]  # PF=1 preset
    return m


class ParityFlagTests(unittest.TestCase):
    """PF slot in the shared [cf, zf, sf, of, pf] flags list.

    Regression: this subclass's overrides rewrote flags as a
    4-element list, dropping PF, so a following jp/jnp (condition
    10/11) read a truncated flag list.
    """

    def test_call_clears_all_five_flags(self):
        m = machine(target.RMachine)
        m.roles = {0x5000: "malloc"}
        m.env = types.SimpleNamespace(malloc=lambda mem, n: 0x9000)
        m.set_reg(target.core.RDI, 16)
        m.call(0x5000, 0x2000)
        self.assertEqual(m.flags, [None, None, None, None, None])

    def test_rotate_clears_all_five_flags(self):
        m = machine(target.RMachine)
        m.shift(0, 0x8000000000000001, 1, 64)  # rol
        self.assertEqual(m.flags, [None, None, None, None, None])

    def shld(self, dest, fill):
        m = machine(target.RMachine)
        data = bytearray(m.image.data)
        data[10] = 1  # imm8 count at off + size - 1
        m.image = types.SimpleNamespace(data=bytes(data), fetch=m.image.fetch)
        m.set_reg(1, dest)  # rm operand
        m.set_reg(0, fill)  # reg operand
        insn = types.SimpleNamespace(modrm=0, rex=0, rep=0, wide16=False, va=0x1000, size=3, off=8)
        m.two_byte(insn, (0x0F, 0xA4), 64, 0, 0x1000)
        return m

    def test_shld_sets_pf_from_result_parity(self):
        m = self.shld(0, 1 << 63)  # result 1: odd parity, PF=0
        self.assertEqual(m.flags, [False, False, False, False, False])
        self.assertTrue(m.condition(11))  # jnp
        m = self.shld(0, 0)  # result 0: even parity, PF=1
        self.assertEqual(m.flags, [False, True, False, False, True])
        self.assertTrue(m.condition(10))  # jp

if __name__ == "__main__":
    unittest.main()
