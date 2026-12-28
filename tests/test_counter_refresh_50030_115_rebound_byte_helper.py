import importlib.util, os, pathlib, unittest
TOOL = "counter_refresh_50030_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_byte_helper(self):
        orig = m._byte
        m._byte = lambda value, name: 0
        try:
            replaced = m.refresh(10, 1, 0, 0, 0, 0, 5)
            dispatched = m.refresh(10, 1, 1, 0, 0, 0, 5, waiter_byte=3)
        finally:
            m._byte = orig
        self.assertEqual(replaced[0], 5)
        self.assertEqual(replaced[1], "return")
        self.assertEqual(dispatched[0], 5)
        self.assertEqual(dispatched[1], "tail_dispatch")

    def test_well_formed_control(self):
        self.assertEqual(m.refresh(10, 1, 0, 0, 0, 0, 5)[0], 5)
        self.assertEqual(m.refresh(10, 0, 0, 0, 0, 0, 5)[0], 15)
        self.assertEqual(
            m.refresh(10, 1, 1, 0, 0, 0, 5, waiter_byte=3)[1],
            "tail_dispatch")
