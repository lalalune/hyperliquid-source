import importlib.util, os, pathlib, unittest
TOOL = "node115_prior_corpus"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

PINNED = ("PRIOR_CORPUS "
          "46cf6bd20d074b66c54a76ebeeea3a8d0b80446ff233b13c1a0aa86d3bcee674"
          " 1211 records verified")

class T(unittest.TestCase):
    def test_rebound_marker(self):
        orig = m.MARKER
        m.MARKER = "PRIOR_CORPUS forged"
        try:
            self.assertFalse(m.report_verified("PRIOR_CORPUS forged"))
            self.assertTrue(m.report_verified(PINNED))
        finally:
            m.MARKER = orig

    def test_well_formed_control(self):
        self.assertTrue(m.report_verified("noise\n" + PINNED + "\n"))
        self.assertFalse(m.report_verified("not " + PINNED))
        self.assertFalse(m.report_verified(None))
