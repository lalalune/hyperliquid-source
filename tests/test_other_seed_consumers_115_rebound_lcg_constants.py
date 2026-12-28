import importlib.util, os, pathlib, unittest
TOOL = "other_seed_consumers_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_lcg_multiplier_does_not_change_step(self):
        orig = m.LCG_MULTIPLIER
        try:
            m.LCG_MULTIPLIER = 1
            self.assertEqual(m.mersenne_step(1), 0x41A7)
        finally:
            m.LCG_MULTIPLIER = orig
    def test_well_formed_control(self):
        self.assertEqual(m.mersenne_step(2), 2 * 0x41A7)
