import importlib.util, os, pathlib, unittest
TOOL = "hash64_61c38a0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_secret_does_not_rewrite_hash(self):
        expected = m.hash64(b"abcd")
        saved = m.SECRET
        try:
            m.SECRET = bytes(192)
            self.assertEqual(m.hash64(b"abcd"), expected)
        finally:
            m.SECRET = saved
    def test_well_formed_control(self):
        self.assertEqual(m.hash64(b""), 0x5342C3010FE1DD04)
        self.assertEqual(m.hash64(b"abc"), m.hash64(bytearray(b"abc")))
