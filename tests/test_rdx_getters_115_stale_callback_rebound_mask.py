import importlib.util, os, pathlib, unittest
TOOL = "rdx_getters_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_refresh_rebinding_mask64(self):
        old = m.MASK64
        def refresh(obj):
            m.MASK64 = 0
        try:
            self.assertEqual(m.leaf560({"head_first": None}, refresh), (1 << 64) - 1)
        finally:
            m.MASK64 = old
    def test_control_leaf560_payload(self):
        obj = {"head_first": {"payload": 0x1234}}
        self.assertEqual(m.leaf560(obj, lambda o: None), 0x1234)
