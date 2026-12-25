import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hash_signature_record_115 as target  # noqa: E402


def machine(cls=None):
    m = (cls or target.Machine).__new__(cls or target.Machine)
    data = bytearray(64)
    data[0] = 0xC1  # mod=3, reg=0, rm=1
    image = types.SimpleNamespace(
        data=bytes(data),
        fetch=lambda where: types.SimpleNamespace(size=5, va=where),
    )
    target.cpu.Machine.__init__(m, image)
    m.flags = [False, False, False, False, True]  # PF=1 preset
    return m


class ParityFlagTests(unittest.TestCase):
    """PF slot in the shared [cf, zf, sf, of, pf] flags list.

    Regression: this subclass's overrides rewrote flags as a
    4-element list, dropping PF, so a following jp/jnp (condition
    10/11) read a truncated flag list.
    """

    def test_call_clears_all_five_flags(self):
        m = machine()
        m.case, m.roles, m.log = {}, {}, []
        m.by_target = {0x1000: "noop"}
        m.stub_noop = lambda a: None
        m.call(0x1000, 0x2000)
        self.assertEqual(m.flags, [None, None, None, None, None])
        self.assertIsNone(m.condition(10))  # jp: PF unknown after call


if __name__ == "__main__":
    unittest.main()
