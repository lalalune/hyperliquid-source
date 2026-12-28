import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import tree_assign_48_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_count_refuses(self):
        src = mod.Container(root=mod.Node("a"), count=1)
        respell(src, "count", 99)
        with self.assertRaises(ValueError):
            mod.assign(mod.Container(), src, [])
    def test_exact_control(self):
        src = mod.Container(root=mod.Node("a"), count=1)
        dst = mod.Container()
        mod.assign(dst, src, [])
        self.assertEqual(dst.count, 1)
if __name__ == "__main__":
    unittest.main()
