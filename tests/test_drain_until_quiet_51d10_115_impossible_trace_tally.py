import importlib.util, os, pathlib, unittest
TOOL = "drain_until_quiet_51d10_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_a_control(self):
        obj = m.DrainObject(1, 0)
        def worker(arg):
            obj.pending_qword = 0
        trace = m.drain_until_quiet(obj, worker)
        self.assertEqual((trace.calls, trace.qword_reads, trace.dword_reads), (1, 2, 1))
        self.assertEqual(m.DrainTrace(0, 1, 1).calls, 0)
    def test_z_impossible_tally(self):
        with self.assertRaises(ValueError):
            m.DrainTrace(2, 1, 1)
        with self.assertRaises(ValueError):
            m.DrainTrace(0, 3, 1)
if __name__ == "__main__":
    unittest.main()
