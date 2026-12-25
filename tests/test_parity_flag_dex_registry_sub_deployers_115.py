import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_sub_deployers_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF (even parity of the low result byte) + JP/JNP per Intel SDM.

    Regression: flags() set ZF/SF/CF/OF but no PF and cond() hardcoded
    jp=False / jnp=True, so jp/jnp/setp/cmovp always took the
    not-parity arm regardless of the low result byte.
    Sibling #115 emulators already model PF exactly this way.
    """

    CASES = [
        # (op, a, b, pf) -- result low byte decides PF
        ("add", 1, 2, True),        # 3: two bits set
        ("add", 1, 1, False),       # 2: one bit set
        ("add", 0xFF00, 0, True),   # low byte 0x00
        ("add", 0x100, 1, False),   # low byte 0x01 (parity is low-byte only)
        ("sub", 5, 2, True),        # 3
        ("sub", 5, 3, False),       # 2
        ("cmp", 5, 2, True),
        ("cmp", 5, 3, False),
        ("xor", 3, 0, True),
        ("xor", 1, 0, False),
        ("and", 0xFF, 0x0F, True),  # 0x0F: four bits set
        ("or", 0x80, 0, False),
    ]

    def check(self, op, a, b, pf):
        m = target.Machine(None, None, {}, {}, set())
        m.pf = None  # stale/unmodelled: a defining op must overwrite it
        m.alu(op, a, b, 8)
        self.assertIs(m.pf, pf)
        self.assertIs(m.cond(10), pf)       # jp
        self.assertIs(m.cond(11), not pf)   # jnp

    def test_pf_from_defining_ops(self):
        for op, a, b, pf in self.CASES:
            with self.subTest(op=op, a=hex(a), b=hex(b)):
                self.check(op, a, b, pf)

    def test_test_op_init_and_undefined(self):
        m = target.Machine(None, None, {}, {}, set())
        self.assertIs(getattr(m, "pf", None), False)
        m.alu("test", 3, 3, 8)
        self.assertIs(m.pf, True)
        m.pf = None  # undefined after e.g. mul/tzcnt: jp must not guess
        with self.assertRaises(Exception):
            m.cond(10)


if __name__ == "__main__":
    unittest.main()
