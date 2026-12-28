import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import ctr_rot13_provider_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_dtor_refuses(self):
        provider = mod.init_provider(mod.SharedPtr(None, None))
        respell(provider, "deleting_dtor", 0x1234)
        with self.assertRaises(ValueError):
            mod.destroy_provider(provider)
    def test_exact_control(self):
        provider = mod.init_provider(mod.SharedPtr(None, None))
        trace = mod.destroy_provider(provider)
        self.assertIn(("free_object", mod.PROVIDER_SIZE), trace)
if __name__ == "__main__":
    unittest.main()
