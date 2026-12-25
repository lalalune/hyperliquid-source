import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import shard_refresh_605e170_115 as m
class _I(int):
    def __and__(self, other): return 0
class SeedWord(unittest.TestCase):
    def test_malformed_seed_refused(self):
        for seed in ("seed", True, 1.0, _I(7), None):
            # Only the fallback arm loads the seed word (0x605e1de).
            with self.assertRaises(ValueError, msg=repr(seed)):
                m.refresh(0x1000, 3, -1, seed)
    def test_well_formed_preserved(self):
        self.assertEqual(m.refresh(0x1000, 3, 5, 7), (0x1000 + 5 * 64, 13, 7))
        # The fast arm (0x605e184..0x605e1c6) neither loads nor stores the seed.
        wide = (1 << 32) + 7
        self.assertEqual(m.refresh(0x1000, 3, 5, wide)[2], wide)
        self.assertEqual(m.refresh(0x1000, 3, -1, 7)[2], m.park_miller_step(7))
        # The fallback arm reads a wide seed at dword width (mov edx, [rax]).
        self.assertEqual(m.refresh(0x1000, 3, -1, wide), m.refresh(0x1000, 3, -1, 7))
if __name__ == "__main__": unittest.main()
