import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_prior_key_wrapper_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF (even parity of the low result byte) + JP/JNP per Intel SDM.

    Regression: Machine.f had no parity entry, arith()/shift/inc never set
    one, and cond() raised Fail('parity condition not modelled'), so
    a real jp/jnp/setp/cmovp in the #115 replay faulted.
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
        m = target.Machine(None, {})
        m.f["p"] = None  # stale/unmodelled: a defining op must overwrite it
        m.arith(op, a, b, 8)
        self.assertEqual(m.f.get("p"), int(pf))
        self.assertIs(m.cond(10), pf)       # jp
        self.assertIs(m.cond(11), not pf)   # jnp

    def test_pf_from_defining_ops(self):
        for op, a, b, pf in self.CASES:
            with self.subTest(op=op, a=hex(a), b=hex(b)):
                self.check(op, a, b, pf)

    def test_test_op_and_init(self):
        m = target.Machine(None, {})
        self.assertEqual(m.f.get("p"), 0)
        m.arith("test", 3, 3, 8)
        self.assertEqual(m.f.get("p"), 1)
        self.assertIs(m.cond(10), True)


if __name__ == "__main__":
    unittest.main()
