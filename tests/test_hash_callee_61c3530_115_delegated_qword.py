import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import hash_callee_61c3530_115 as mod
class Run686(unittest.TestCase):
    def test_wide_negative_spellings_agree(self):
        self.assertEqual(mod.delegate_target(2**64 + 200), mod.DELEGATE_MID)
        e = mod.DelegatedHash(2**64 + 200, mod.DELEGATE_MID)
        self.assertEqual((e.length, e.target), (200, mod.DELEGATE_MID))
        self.assertEqual(mod.delegate_target(-1), mod.DELEGATE_LONG)
        e = mod.DelegatedHash(-1, mod.DELEGATE_LONG)
        self.assertEqual((e.length, e.target), (2**64 - 1, mod.DELEGATE_LONG))
    def test_well_formed_control(self):
        e = mod.DelegatedHash(200, mod.DELEGATE_MID)
        self.assertEqual((e.length, e.target), (200, mod.DELEGATE_MID))
        with self.assertRaises(ValueError):
            mod.DelegatedHash(100, mod.DELEGATE_MID)
        with self.assertRaises(ValueError):
            mod.DelegatedHash(200, mod.DELEGATE_LONG)
if __name__ == "__main__":
    unittest.main()
