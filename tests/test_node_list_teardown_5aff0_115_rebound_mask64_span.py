import importlib.util, os, pathlib, unittest
TOOL = "node_list_teardown_5aff0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _holder(self):
        return {"nodes": [None, None], "begin": 0x1000, "count": 2,
                "inline": False}
    def test_rebound_mask64_does_not_zero_span(self):
        orig = m.MASK64
        try:
            m.MASK64 = 0
            self.assertEqual(m.destroy(self._holder()),
                             [("free", 16), ("free", 16), ("zero", 16),
                              ("free_span", 16)])
        finally:
            m.MASK64 = orig
    def test_well_formed_control(self):
        self.assertEqual(m.destroy(self._holder()),
                         [("free", 16), ("free", 16), ("zero", 16),
                          ("free_span", 16)])
