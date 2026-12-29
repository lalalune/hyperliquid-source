import importlib.util, os, pathlib, unittest
TOOL = "option_verification_gate_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_distribution_does_not_rewrite_counts(self):
        expected = m.verification_counts("dboptions")
        saved = m.DISTRIBUTION
        try:
            m.DISTRIBUTION = {"dboptions": {"counts": {0: 999}},
                              "cfoptions": {"counts": {}}}
            self.assertEqual(m.verification_counts("dboptions"), expected)
        finally:
            m.DISTRIBUTION = saved
    def test_well_formed_control(self):
        self.assertEqual(m.verification_counts("dboptions")[4], 14)
        self.assertEqual(m.serialize_outcome(4), "skip")
        self.assertEqual(m.apply_outcome(4, True, 0, "x")["status_code"], 0)
