import importlib.util, os, pathlib, unittest
TOOL = "need_score_predicate_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_mask64_does_not_erase_need_sum(self):
        obj = {"needs": [(16, 0, 0)] * 5, "flag": 1, "count": 0,
               "scores": [0.0]}
        orig = m.MASK64
        try:
            m.MASK64 = 0
            self.assertEqual(m.predicate(obj), 1)
        finally:
            m.MASK64 = orig
    def test_well_formed_control(self):
        obj = {"needs": [(0, 0, 0)] * 5, "flag": 0, "count": 3,
               "scores": [0.0, 1.5]}
        self.assertEqual(m.predicate(obj), 1)
