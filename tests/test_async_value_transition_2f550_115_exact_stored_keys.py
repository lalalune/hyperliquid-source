import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import async_value_transition_2f550_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_state_refuses(self):
        env = mod.Env(value=1.0, state=0)
        respell(env, "state", 1)
        with self.assertRaises(ValueError):
            mod.transition(env, lambda *a: 0, None, [])
    def test_exact_control(self):
        env = mod.Env(value=0.0, state=0)
        self.assertEqual(mod.transition(env, lambda *a: 0, None, []),
                         ("returned", 0))
if __name__ == "__main__":
    unittest.main()
