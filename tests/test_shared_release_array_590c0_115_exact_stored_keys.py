import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import shared_release_array_590c0_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_use_refuses(self):
        ctrl = mod.Control(2, 2)
        respell(ctrl, "use", 1)
        with self.assertRaises(ValueError):
            mod.release_control(ctrl)
    def test_exact_control(self):
        ctrl = mod.Control(2, 2)
        self.assertEqual(mod.release_control(ctrl), ["decrement"])
        self.assertEqual(ctrl.use, 1)
if __name__ == "__main__":
    unittest.main()
