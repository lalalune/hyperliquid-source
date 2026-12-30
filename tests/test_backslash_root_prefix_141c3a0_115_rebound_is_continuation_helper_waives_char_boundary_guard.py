import importlib.util, os, pathlib, unittest
TOOL = "backslash_root_prefix_141c3a0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_rebound_is_continuation_helper_waives_char_boundary_guard(self):
        # Byte 3 is a UTF-8 continuation byte, so the routine
        # returns False for this drive-root spelling; rebinding
        # the module-level _is_continuation helper must not
        # waive that guard.
        original = m._is_continuation
        m._is_continuation = lambda byte: False
        try:
            self.assertFalse(m.backslash_root_prefix(b"C:\\\x80"))
            self.assertFalse(m.backslash_root_prefix(b"C:\\\xbf"))
        finally:
            m._is_continuation = original
    def test_well_formed_control(self):
        self.assertTrue(m.backslash_root_prefix(b"C:\\x"))
        self.assertTrue(m.backslash_root_prefix(b"\\server"))
        self.assertFalse(m.backslash_root_prefix(b"C:\\\x80"))
        self.assertFalse(m.backslash_root_prefix(b"C:x"))
        self.assertFalse(m.backslash_root_prefix(b""))
