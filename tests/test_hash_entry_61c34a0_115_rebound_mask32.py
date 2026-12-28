import importlib.util, os, pathlib, unittest
TOOL = "hash_entry_61c34a0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_mask32_does_not_rewrite_hash(self):
        expected = m.hash_entry(b"abcd", 1)
        saved = m.MASK32
        try:
            m.MASK32 = 0xFF
            self.assertEqual(m.hash_entry(b"abcd", 1), expected)
        finally:
            m.MASK32 = saved
    def test_well_formed_control(self):
        self.assertEqual(m.hash_entry(b"", 0x123), 0x123)
        self.assertEqual(m.hash_entry(b"abcd", 1), m.hash_entry(bytearray(b"abcd"), 1))
