import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import refresh_50a70_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    class Hooks:
        def __getattr__(self, name):
            return lambda *a: None
    def test_respelled_counter_refuses(self):
        source = mod.Source(counter=1)
        respell(source, "counter", 5)
        with self.assertRaises(ValueError):
            mod.refresh(mod.Dest(), source, self.Hooks())
    def test_exact_control(self):
        source = mod.Source(counter=1)
        mod.refresh(mod.Dest(), source, self.Hooks())
        self.assertEqual(source.counter, 2)
if __name__ == "__main__":
    unittest.main()
