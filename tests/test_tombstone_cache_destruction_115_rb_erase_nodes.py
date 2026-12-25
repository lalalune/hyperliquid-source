import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tombstone_cache_destruction_115 as m


class _D(dict):
    def get(self, key, default=None):
        if key in ("right", "left"):
            return {"id": "LIED"}
        return super().get(key, default)


class RbEraseNodes(unittest.TestCase):
    def test_malformed_refused(self):
        cycle = {"id": 1}
        cycle["right"] = cycle
        shared = {"id": 2}
        for nodes in (_D(id=1), {"right": {"id": 2}}, "x",
                      {"id": 1, "right": "x"}, cycle,
                      {"id": 1, "bogus": 2},
                      {"id": 1, "right": shared, "left": shared}):
            with self.assertRaises(ValueError, msg=repr(nodes)):
                m.rb_erase(nodes, 0x30)

    def test_well_formed_preserved(self):
        self.assertEqual(m.rb_erase(None, 0x30), [])
        self.assertEqual(
            m.rb_erase({"id": 1, "right": {"id": 2},
                        "left": {"id": 0}}, 0x60),
            [2, 1, 0])


if __name__ == "__main__":
    unittest.main()
