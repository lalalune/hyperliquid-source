import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_blst_field_ops as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF (even parity of the low result byte) + JP/JNP per Intel SDM.

    Regression: Cpu never modelled PF (flags_logic/alu/shift/neg/inc set
    CF/ZF/SF/OF only) and cond() raised Fault for base 5, so a real
    jp/jnp/cmovp in the #115 replay faulted instead of branching.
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
        m = target.Cpu(None, None)
        m.pf = None  # stale/unmodelled: a defining op must overwrite it
        if op == "cmp":
            m.alu("cmp", a, b, 64)
        else:
            m.alu(op, a, b, 64)
        self.assertEqual(m.pf, int(pf))
        self.assertIs(m.cond(10), pf)       # jp
        self.assertIs(m.cond(11), not pf)   # jnp

    def test_pf_from_defining_ops(self):
        for op, a, b, pf in self.CASES:
            with self.subTest(op=op, a=hex(a), b=hex(b)):
                self.check(op, a, b, pf)

    def test_flags_logic_and_init(self):
        m = target.Cpu(None, None)
        self.assertEqual(getattr(m, "pf", None), 0)
        m.flags_logic(3, 64)                # test rax,rax with rax=3
        self.assertEqual(m.pf, 1)
        self.assertIs(m.cond(10), True)
        m.flags_logic(0x101, 32)
        self.assertEqual(m.pf, 0)


if __name__ == "__main__":
    unittest.main()
