import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import tree_assign_115 as mod

class Run682(unittest.TestCase):
    def test_byte_length_not_characters(self):
        node = mod.Node("n", stra="\u00e9" * 8)
        self.assertFalse(node.stra_inline)
        node = mod.Node("n", stra="\u00e9" * 16)
        events = []
        mod._dispose(node, events)
        self.assertEqual(events, [("dispose", "n", "A", 33)])
        with self.assertRaises(ValueError):
            mod.Node("n", stra="\ud800" * 20)
    def test_ascii_control(self):
        self.assertTrue(mod.Node("n", stra="a" * 15).stra_inline)
        events = []
        mod._dispose(mod.Node("n", stra="a" * 16), events)
        self.assertEqual(events, [("dispose", "n", "A", 17)])
if __name__ == "__main__":
    unittest.main()
