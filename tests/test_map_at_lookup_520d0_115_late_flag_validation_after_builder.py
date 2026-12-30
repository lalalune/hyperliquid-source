import importlib.util, os, pathlib, unittest
TOOL = "map_at_lookup_520d0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        calls = []
        def builder(tag, field):
            calls.append(("build", tag)); return m.Temp(flag=0, qword=123)
        with self.assertRaises(ValueError):
            m.map_at_lookup(1, "bad", m.Node(kind=0, field=7), builder,
                            lambda o, t: calls.append(("assign",)),
                            lambda p: calls.append(("delete", p)))
        self.assertEqual(calls, [])
    def test_control(self):
        out, events = m.map_at_lookup(
            0, 0, m.Node(kind=2, field=9),
            lambda tag, field: m.Temp(flag=0, dword=1, word=2, qword=3),
            lambda o, t: None, lambda p: None)
        self.assertEqual((out.dword, out.word, out.qword), (1, 2, 3))
        self.assertEqual(events, [("build", 2, 9)])

if __name__ == "__main__":
    unittest.main()
