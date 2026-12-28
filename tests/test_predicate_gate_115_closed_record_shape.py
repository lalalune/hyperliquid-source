import importlib.util, os, pathlib, unittest
TOOL = "predicate_gate_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_undocumented_record_key_refused(self):
        record = {"link_value": 5, "value": 5, "threshold": 0, "flag": 0, "extra": 1}
        with self.assertRaises(ValueError):
            m.gate(record)
    def test_control_gate(self):
        record = {"link_value": 5, "value": 5, "threshold": 0, "flag": 0}
        self.assertEqual(m.gate(record), 1)
