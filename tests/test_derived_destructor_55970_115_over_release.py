import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import derived_destructor_55970_115 as mod
class Run683(unittest.TestCase):
    def test_aliased_over_release_refuses(self):
        ref = mod.Ref("r", strong=1, weak=1)
        obj = mod.Obj((True, [], 0), ptr28=ref, ptr38=ref)
        with self.assertRaises(ValueError):
            mod.complete_destroy(obj)
        self.assertEqual((ref.strong, ref.weak, obj.frees), (1, 1, []))
    def test_well_formed_control(self):
        ref = mod.Ref("r", strong=2, weak=1)
        obj = mod.Obj((True, [], 0), ptr28=ref, ptr38=ref)
        mod.complete_destroy(obj)
        self.assertEqual((ref.strong, ref.weak), (0, 0))
        self.assertIn(("destroy", "r"), obj.frees)
if __name__ == "__main__":
    unittest.main()
