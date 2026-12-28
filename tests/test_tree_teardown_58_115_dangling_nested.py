import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import tree_teardown_58_115 as mod
class Run683(unittest.TestCase):
    def test_dangling_nested_refuses(self):
        events = []
        with self.assertRaises(ValueError):
            mod.destroy(mod.Node58("a", nested=0x1234), events)
        self.assertEqual(events, [])
    def test_well_formed_control(self):
        root = object()
        self.assertEqual(
            mod.destroy(mod.Node58("a", nested=root)),
            [("nested", "a"), ("delete", "a", 88)])
        self.assertEqual(mod.destroy(mod.Node58("b", nested=1 << 64)),
                         [("delete", "b", 88)])
if __name__ == "__main__":
    unittest.main()
