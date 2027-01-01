import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3921-evm-precompile-set-spec-2a6b7a0/rebuild_match.py'
MARKER = 'sorted(table.items(), key=lambda t: (t[1], t[0]))'
ABSENT = 'sorted(table.items(), key=lambda t: t[1])'
class SymbolSortTest(unittest.TestCase):
    def test_fix_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_same_address_order_positive_control(self):
        # Positive control: aliases at one address keep discovery order
        # under an address-only key, but print identically under
        # (address, symbol) regardless of discovery order.
        a = {"zeta": 0x1000, "alpha": 0x1000, "mid": 0x900}
        b = {"alpha": 0x1000, "zeta": 0x1000, "mid": 0x900}
        self.assertNotEqual(sorted(a.items(), key=lambda t: t[1]),
                            sorted(b.items(), key=lambda t: t[1]))
        key = lambda t: (t[1], t[0])
        self.assertEqual(sorted(a.items(), key=key), sorted(b.items(), key=key))
        self.assertEqual([n for n, _ in sorted(a.items(), key=key)],
                         ["mid", "alpha", "zeta"])
if __name__ == "__main__":
    unittest.main()
