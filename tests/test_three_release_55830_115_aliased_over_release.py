import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import three_release_55830_115 as mod
class Run684(unittest.TestCase):
    def test_aliased_over_release_refuses(self):
        ref = mod.RefCounted("x", 1, 2)
        with self.assertRaises(ValueError):
            mod.teardown({"+0x28": ref, "+0x18": ref, "+0x08": None})
        self.assertEqual((ref.low, ref.high), (1, 2))
    def test_well_formed_control(self):
        ref = mod.RefCounted("y", 2, 2)
        out = mod.teardown({"+0x28": ref, "+0x18": ref, "+0x08": None})
        self.assertEqual(out, [("destructor", "y")])
        self.assertEqual((ref.low, ref.high), (0, 1))
if __name__ == "__main__":
    unittest.main()
