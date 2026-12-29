import importlib.util, os, pathlib, unittest
TOOL = "deep_tree_teardown_55d50_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_wide_pointer_not_null(self):
        with self.assertRaises(ValueError):
            m.teardown(1 << 64, [])
        with self.assertRaises(ValueError):
            m.release(1 << 64, [])
        node = m.Node("n", ref=1 << 64)
        events = []
        with self.assertRaises(ValueError):
            m.teardown(node, events)
        self.assertFalse(node.disposed); self.assertEqual(events, [])
    def test_control(self):
        m.teardown(None, []); m.teardown(0, [])
        events = []; node = m.Node("n", ref=m.Ref("r", owners=1))
        m.teardown(node, events)
        self.assertTrue(node.disposed)
        self.assertIn(("delete_node", "n", m.NODE_SIZE), events)
if __name__ == "__main__": unittest.main()
