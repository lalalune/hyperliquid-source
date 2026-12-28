import importlib.util, os, pathlib, unittest
TOOL = "hash_merge_accs_61c27f0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_fold64_helper_drops_lane_folds(self):
        acc = [11, 22, 33, 44, 55, 66, 77, 88]
        secret = bytes(range(64))
        expected = m.merge_accs(acc, secret, 12345)
        orig = m._fold64
        m._fold64 = lambda a, b: 0
        try:
            self.assertEqual(m.merge_accs(acc, secret, 12345), expected)
        finally:
            m._fold64 = orig
    def test_well_formed_control(self):
        acc = [11, 22, 33, 44, 55, 66, 77, 88]
        result = m.merge_accs(acc, bytes(range(64)), 12345)
        self.assertEqual(result, m.merge_accs(acc, bytes(range(64)), 12345))
        self.assertTrue(0 <= result < (1 << 64))
