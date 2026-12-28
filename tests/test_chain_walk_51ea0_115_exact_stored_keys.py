import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import chain_walk_51ea0_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def _run(self, temp):
        events = []
        source = {"field_0x418": 1, "field_0x420": 0, "field_0x330": None,
                  "head": mod.Node("n0", 0x1234)}
        return mod.chain_walk(bytearray(16), source, 0,
                              lambda a, b: None, lambda a, b: temp,
                              lambda d, n, t: None, events), events
    def test_respelled_inline_refuses(self):
        temp = mod.TempString(None, 7, True)
        respell(temp, "inline", False)
        with self.assertRaises(ValueError):
            self._run(temp)
    def test_exact_control(self):
        _result, events = self._run(mod.TempString(None, 7, True))
        self.assertIn("temp inline: no free", events)
if __name__ == "__main__":
    unittest.main()
