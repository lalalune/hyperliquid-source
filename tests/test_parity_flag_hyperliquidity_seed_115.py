import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hyperliquidity_seed_115 as target  # noqa: E402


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

    def ucomisd(self, left, right):
        m = machine()
        m.xmm[0] = struct.pack("<dd", left, 0.0)
        m.xmm[1] = struct.pack("<dd", right, 0.0)
        insn = types.SimpleNamespace(modrm=0, rex=0, rep=0, wide16=True, va=0x1000, size=4, off=0)
        m.two_byte(insn, (0x0F, 0x2E), 64, 0, 0x1000)
        return m

    def test_ucomisd_sets_pf_only_when_unordered(self):
        m = self.ucomisd(float("nan"), 1.0)
        self.assertEqual(m.flags, [True, True, False, False, True])
        self.assertTrue(m.condition(10))  # jp taken on unordered
        m = self.ucomisd(1.0, 2.0)
        self.assertEqual(m.flags, [True, False, False, False, False])
        self.assertTrue(m.condition(11))  # jnp taken when ordered

    def recorder(self):
        m = machine(target.Recorder)
        m.case, m.trace, m.targets, m.start = {}, [], {}, target.ENTRY
        return m

    def test_clobber_clears_all_five_flags(self):
        m = self.recorder()
        m.clobber(7)
        self.assertEqual(m.flags, [None, None, None, None, None])

    def test_libm_call_clears_all_five_flags(self):
        m = self.recorder()
        m.case = {"libm": 1.5}
        m.xmm[0] = struct.pack("<dd", 2.0, 0.0)
        m.call(0x5000, target.ENTRY + 0x476)  # libm call site
        self.assertEqual(m.flags, [None, None, None, None, None])

if __name__ == "__main__":
    unittest.main()
