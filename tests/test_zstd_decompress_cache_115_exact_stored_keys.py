import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import zstd_decompress_cache_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_seed_refuses(self):
        state = mod.SeedState(123)
        respell(state, "seed", 999)
        with self.assertRaises(ValueError):
            state.advance()
    def test_exact_seed_control(self):
        self.assertEqual(mod.SeedState(123).advance(), mod.mersenne_step(123))
if __name__ == "__main__":
    unittest.main()
