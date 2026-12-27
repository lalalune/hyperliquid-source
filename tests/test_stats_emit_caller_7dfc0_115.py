#!/usr/bin/env python3
import importlib.util, os, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("stats_emit_caller_7dfc0_115", os.path.join(ROOT, "tools", "stats_emit_caller_7dfc0_115.py"))
mod = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(mod)

class NextPrime(unittest.TestCase):
    def test_below_two_returns_zero(self):
        self.assertEqual(mod.next_prime_at_least(0), 0)
        self.assertEqual(mod.next_prime_at_least(1), 0)
    def test_at_and_above_two_unchanged(self):
        self.assertEqual([mod.next_prime_at_least(n) for n in (2, 3, 4, 5, 6, 100)],
                         [2, 3, 5, 5, 7, 103])
    def test_hash_table_growth_unchanged(self):
        h = mod.HashTable()
        for _ in range(4):
            self.assertTrue(h.insert(object()))
        self.assertEqual(h.bucket_count, 5)
if __name__ == "__main__":
    unittest.main()
