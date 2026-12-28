import importlib.util, os, pathlib, unittest
TOOL = "foundation_fde_body_2d00810"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_json_module_accepts_malformed_evidence(self):
        class FakeJson:
            @staticmethod
            def loads(*args, **kwargs):
                return {"forged": 1}
        orig = m.json
        m.json = FakeJson
        try:
            self.assertIsNone(m.load_evidence_text("{not json"))
        finally:
            m.json = orig
    def test_well_formed_control(self):
        self.assertEqual(m.load_evidence_text('{"a": 1}'), {"a": 1})
        self.assertIsNone(m.load_evidence_text("{not json"))
