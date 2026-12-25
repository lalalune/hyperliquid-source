import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import exchange_freeze_115 as target  # noqa: E402


def machine(cls=None):
    cls = cls or target.Machine
    m = cls.__new__(cls)
    data = bytearray(64)
    data[0] = 0xC1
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
    4-element list (or demanded one), dropping PF, so a following
    jp/jnp (condition 10/11) read a truncated flag list.
    """

    def test_ror_accepts_five_flags_and_preserves_pf(self):
        m = machine()
        result = m.shift(1, 1, 3, 64)  # selected ROR64 count
        self.assertEqual(result, 1 << 61)
        self.assertEqual(m.flags, [False, False, False, None, True])
        self.assertTrue(m.condition(10))  # jp still taken
        m = machine()
        m.shift(1, 1, 4, 64)
        self.assertEqual(m.flags, [False, False, False, None, True])

if __name__ == "__main__":
    unittest.main()
