import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import tombstone_cache_destruction_115 as m
class _I(int):
    def __and__(self, other): return 0
class _D(dict):
    def get(self, k, d=None): return 123
class ConcurrentArena(unittest.TestCase):
    def test_malformed_refused(self):
        for arena in ({}, {"blocks": False}, {"blocks": ""}, {"blocks": 1.0},
                      {"blocks": _I(5)}, {"blocks": 1, "bogus": 2},
                      [("blocks", 1)], "x", None, _D(blocks=None)):
            with self.assertRaises(ValueError, msg=repr(arena)):
                m.concurrent_arena_d1(arena)
    def test_well_formed_preserved(self):
        base = ["install_arena_vtable", "arena_dtor"]
        self.assertEqual(m.concurrent_arena_d1({"blocks": None}), base)
        self.assertEqual(m.concurrent_arena_d1({"blocks": 0}), base)
        self.assertEqual(m.concurrent_arena_d1({"blocks": 1 << 64}), base)
        self.assertEqual(m.concurrent_arena_d1({"blocks": 0x1234}),
                         base + ["delete_array_blocks"])
        self.assertEqual(m.concurrent_arena_d0({"blocks": 0x1234}),
                         base + ["delete_array_blocks", "delete_0x9b0"])
if __name__ == "__main__": unittest.main()
