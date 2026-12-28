import importlib.util, os, pathlib, unittest
TOOL = "reversed_sum_threshold_532e0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_returned_list_aliases_holder(self):
        h = m.Holder([(0, 0x9000), (0, 0)], flag=1)
        els, flag, result = m.check(h)
        els.append((0, 0x9000))
        self.assertEqual(len(h.range_pair), 2)
    def test_control(self):
        h = m.Holder([(0, 0x9000), (0, 0)], flag=1)
        els, flag, result = m.check(h)
        self.assertEqual(els, [(0, 0), (0, 0x9000)])
        self.assertEqual((flag, result), (0, True))
        self.assertEqual(h.range_pair, [(0, 0), (0, 0x9000)])
if __name__ == "__main__": unittest.main()
