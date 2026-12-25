import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import state_export_route115 as target  # noqa: E402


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
        m = machine(target.StubMachine)
        m.start, m.sites = 0, {0x10: "alloc"}
        m.fb, m.rep, m.trace = 0, {"alloc": 0x9000}, []
        m.set_reg(target.base.RDI, 16)
        m.call(0x5000, 0x10)
        self.assertEqual(m.flags, [None, None, None, None, None])

if __name__ == "__main__":
    unittest.main()
