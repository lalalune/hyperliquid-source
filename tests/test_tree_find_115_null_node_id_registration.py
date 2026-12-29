import importlib.util, os, pathlib, unittest
TOOL = "tree_find_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_null_node_id_refused(self):
        tree = m.Tree(0x1000)
        with self.assertRaises(ValueError):
            tree.add(0, m.Node(b"a"))
        with self.assertRaises(ValueError):
            tree.add(1 << 64, m.Node(b"a"))
    def test_control(self):
        tree = m.Tree(0x1000, root=0x2000)
        tree.add(0x2000, m.Node(b"key"))
        self.assertEqual(m.tree_find(tree, b"key"), 0x2000)
        self.assertEqual(m.tree_find(tree, b"miss"), 0x1008)

if __name__ == "__main__":
    unittest.main()
