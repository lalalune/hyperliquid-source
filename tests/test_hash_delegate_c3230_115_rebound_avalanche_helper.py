import importlib.util, os, pathlib, unittest
TOOL = "hash_delegate_c3230_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_avalanche_helper_forges_hash(self):
        data = bytes(range(200))
        expected = m.hash_delegate(data, 7)
        orig = m._avalanche
        m._avalanche = lambda x: 0
        try:
            self.assertEqual(m.hash_delegate(data, 7), expected)
        finally:
            m._avalanche = orig
    def test_well_formed_control(self):
        data = bytes(range(200))
        result = m.hash_delegate(data, 7)
        self.assertEqual(result, m.hash_delegate(data, 7))
        self.assertTrue(0 <= result < (1 << 64))
