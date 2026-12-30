import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import shard_allocate_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_lock_refuses(self):
        alloc = mod.ShardAllocator()
        shard = mod.Shard(cursor=0x1000, remaining=0x100, locked=True)
        respell(shard, "locked", True)
        with self.assertRaises(ValueError):
            alloc.allocate_shard(shard, 0x10, 0)
    def test_exact_control(self):
        alloc = mod.ShardAllocator()
        shard = mod.Shard(cursor=0x1000, remaining=0x100, locked=True)
        self.assertEqual(alloc.allocate_shard(shard, 0x10, 0), 0x1000)
if __name__ == "__main__":
    unittest.main()
