import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import string_list_teardown_5a720_115 as mod
class Run684(unittest.TestCase):
    def test_aliased_node_and_string_refuse(self):
        node = {"a": {"inline": False, "capacity": 10},
                "b": {"inline": True, "capacity": 0}}
        with self.assertRaises(ValueError):
            mod.destroy_holder([node, node], "heap", 1)
        shared = {"inline": False, "capacity": 10}
        with self.assertRaises(ValueError):
            mod.destroy_node({"a": shared, "b": shared})
    def test_well_formed_control(self):
        node = {"a": {"inline": False, "capacity": 10},
                "b": {"inline": True, "capacity": 0}}
        out = mod.destroy_holder([node], "heap", 1)
        self.assertEqual(out.count(("free_node", 104)), 1)
        inline = {"inline": True, "capacity": 0}
        self.assertEqual(mod.destroy_node({"a": inline, "b": inline}),
                         [("free_node", 104)])
if __name__ == "__main__":
    unittest.main()
