import importlib.util, os, pathlib, unittest
TOOL = "seq_time_entry_insert_55670_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class _EvilDict(dict):
    def __getitem__(self, key):
        if key == "slot":
            return 456
        return dict.__getitem__(self, key)

class T(unittest.TestCase):
    def test_defect(self):
        node = m.Node(123)
        node.__dict__ = _EvilDict(slot=123, next_node=None)
        with self.assertRaises(ValueError):
            m.resolve_producer([node])
    def test_control(self):
        self.assertEqual(m.resolve_producer([m.Node(123)]), (0, 123))

if __name__ == "__main__":
    unittest.main()
