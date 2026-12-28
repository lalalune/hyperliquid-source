import importlib.util, os, pathlib, unittest
TOOL = "indexed_call_loop_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_count_helper_extends_loop(self):
        calls = []
        orig = m._count
        m._count = lambda obj: 5
        try:
            m.indexed_call_loop({"count": 2}, None, None, None, 0,
                                lambda *args: calls.append(args[-1]))
        finally:
            m._count = orig
        self.assertEqual(calls, [0, 1])
    def test_well_formed_control(self):
        calls = []
        m.indexed_call_loop({"count": 3}, "a", "b", "c", 0x1FF,
                            lambda *args: calls.append(args))
        self.assertEqual([c[-1] for c in calls], [0, 1, 2])
        self.assertTrue(all(c[4] == 0xFF for c in calls))
