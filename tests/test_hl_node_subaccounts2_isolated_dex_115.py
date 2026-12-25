"""Standalone decision-table harness for hl-node subAccounts2 DEX inclusion.

Mirrors `info2_reply` in src/hl-node/src/sub_accounts.rs: the first DEX pair
is kept when the cross balance or a stored position is nonzero. A position
row is (size, isolated_balance); the store keeps every non-default row, so
size 0 with a nonzero isolated balance is a stored position.
"""
import unittest


def dex_used_old(cash, positions):
    return cash != 0 or any(size != 0 for size, _isolated in positions)


def dex_used_new(cash, positions):
    return cash != 0 or any(
        size != 0 or isolated != 0 for size, isolated in positions
    )


class SubAccounts2DexUsed(unittest.TestCase):
    def test_isolated_balance_without_size_keeps_dex(self):
        # $50 isolated balance, no cross cash, position size closed to 0.
        positions = [(0, 50_000_000)]
        self.assertFalse(dex_used_old(0, positions))
        self.assertTrue(dex_used_new(0, positions))

    def test_unchanged_cases(self):
        cases = [
            (1, [], True),
            (0, [(3, 0)], True),
            (0, [(0, 0)], False),
            (0, [], False),
            (-5, [(0, 0)], True),
        ]
        for cash, positions, want in cases:
            self.assertEqual(dex_used_old(cash, positions), want)
            self.assertEqual(dex_used_new(cash, positions), want)


if __name__ == "__main__":
    unittest.main()
