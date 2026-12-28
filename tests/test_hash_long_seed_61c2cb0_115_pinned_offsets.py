import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import hash_long_seed_61c2cb0_115 as mod
class Run683(unittest.TestCase):
    def test_rebound_offsets_refuse(self):
        secret = mod.custom_secret(7)
        acc = list(mod.ACC_INIT)
        orig = mod.SCRAMBLE_SECRET_OFFSET
        mod.SCRAMBLE_SECRET_OFFSET = 0
        try:
            with self.assertRaises(ValueError):
                mod.scramble_acc(acc, secret)
        finally:
            mod.SCRAMBLE_SECRET_OFFSET = orig
        class Env:
            def delegate(self, d, l):
                return ("delegate", d, l)
            def merge(self, acc, sec, start):
                return acc
        mem = bytes(range(256)) * 4
        orig = mod.LAST_STRIPE_SECRET_OFFSET
        mod.LAST_STRIPE_SECRET_OFFSET = 0
        try:
            with self.assertRaises(ValueError):
                mod.hash_long_seed(mem, 0, 300, 7, Env())
        finally:
            mod.LAST_STRIPE_SECRET_OFFSET = orig
    def test_well_formed_control(self):
        secret = mod.custom_secret(7)
        acc = list(mod.ACC_INIT)
        mod.scramble_acc(acc, secret)
        self.assertEqual(len(acc), 8)
if __name__ == "__main__":
    unittest.main()
