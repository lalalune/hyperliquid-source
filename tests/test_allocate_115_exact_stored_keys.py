import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import allocate_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_field40_refuses(self):
        alloc = mod.Allocator(field40=0x100, shards=[mod.Shard(cursor=0x1000, remaining=0x100)])
        respell(alloc, "field40", 0x100)
        with self.assertRaises(ValueError):
            alloc.allocate(0x10, cpuid=1)
    def test_exact_control(self):
        alloc = mod.Allocator(field40=0x100, shards=[mod.Shard(cursor=0x1000, remaining=0x100)])
        self.assertEqual(alloc.allocate(0x10, cpuid=1), 0x1000)
if __name__ == "__main__":
    unittest.main()
