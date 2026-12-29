import importlib.util, os, pathlib, unittest
TOOL = "tracer_get115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        self.assertEqual(m.set_payload_map(-1, 2), ((1 << 64) - 1, False))
        self.assertEqual(m.set_payload_map((1 << 64) | 12, 2), (12, False))
    def test_control(self):
        self.assertEqual(m.set_payload_map(0, 2), (4, True))
        self.assertEqual(m.set_payload_map(12, 2), (12, False))

if __name__ == "__main__":
    unittest.main()
