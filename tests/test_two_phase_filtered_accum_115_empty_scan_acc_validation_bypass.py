import importlib.util, os, pathlib, unittest
TOOL = "two_phase_filtered_accum_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_defect(self):
        acc = dict(m.new_acc(), f98=True)
        with self.assertRaises(ValueError):
            m.scan([], lambda elt: True, lambda: 0, acc=acc)
    def test_control(self):
        calls = []
        out = m.scan([], lambda elt: calls.append(elt) or True,
                     lambda: 0, acc=m.new_acc())
        self.assertEqual(out["phase2"], "not-run")
        self.assertEqual(out["acc"], m.new_acc())
        self.assertEqual(calls, [])
if __name__ == "__main__":
    unittest.main()
