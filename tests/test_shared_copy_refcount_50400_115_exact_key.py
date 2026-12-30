import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import shared_copy_refcount_50400_115 as mod
class Run683(unittest.TestCase):
    def test_respelled_keys_refuse(self):
        class S(str):
            pass
        src = {S("base"): bytes(16), S("alt"): bytes(16),
               S("selector"): None}
        ctl = {S("count"): 5}
        with self.assertRaises(KeyError):
            mod.copy_shared(src, ctl, True)
        self.assertEqual(list(ctl.values()), [5])
    def test_well_formed_control(self):
        src = mod.make_source(bytes(16), bytes(16))
        ctl = {"count": 5, "extra": 1}
        dest, ops = mod.copy_shared(src, ctl, True)
        self.assertEqual(dest, bytes(16))
        self.assertEqual(ctl["count"], 6)
if __name__ == "__main__":
    unittest.main()
