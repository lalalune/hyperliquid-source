import importlib.util, os, pathlib, unittest
TOOL = "rb_insert_hint_4e260_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        tree = m.Tree(); tree.count = 1
        with self.assertRaises(ValueError):
            m.get_insert_hint_unique_pos(tree, tree.header, 5)
    def test_control(self):
        tree = m.Tree()
        self.assertEqual(m.get_insert_hint_unique_pos(tree, tree.header, 5), (None, tree.header))

if __name__ == "__main__":
    unittest.main()
