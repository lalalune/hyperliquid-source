import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import dboptions_groups_115 as mod
class Run685(unittest.TestCase):
    def test_same_group_twice_refuses(self):
        vec = mod.GroupVector()
        group = vec.register("MutableDBOptions", 0x20, mod.MUTABLE_MAP, 19)
        vec.capacity = 2
        vec.groups.append(group)
        with self.assertRaises(ValueError):
            _ = vec.size
        with self.assertRaises(ValueError):
            vec.register("ImmutableDBOptions", 0x98, mod.IMMUTABLE_MAP, 81)
    def test_well_formed_control(self):
        vec = mod.build_dboptions_configurable()
        self.assertEqual([g.name for g in vec.groups],
                         ["MutableDBOptions", "ImmutableDBOptions"])
        self.assertEqual((vec.size, vec.capacity, vec.byte_size),
                         (2, 2, 96))
if __name__ == "__main__":
    unittest.main()
