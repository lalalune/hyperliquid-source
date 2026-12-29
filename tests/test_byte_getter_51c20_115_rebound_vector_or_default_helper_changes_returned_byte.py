import importlib.util, os, pathlib, unittest
TOOL = "byte_getter_51c20_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_rebound_vector_or_default_helper_changes_returned_byte(self):
        # Both arms that fall back to the vector rule must return
        # the vector's first byte; rebinding the module-level
        # _vector_or_default helper must not substitute another
        # byte.
        flag_off = m.ByteSource(flag=0, selector=0, vector=b"\x07", default=9)
        negative_selector = m.ByteSource(flag=1, selector=-1, vector=b"\x07", default=9)
        original = m._vector_or_default
        m._vector_or_default = lambda source: 0xEE
        try:
            self.assertEqual(m.byte_getter(flag_off), 7)
            self.assertEqual(m.byte_getter(negative_selector), 7)
        finally:
            m._vector_or_default = original
    def test_well_formed_control(self):
        self.assertEqual(
            m.byte_getter(m.ByteSource(flag=0, selector=0, vector=b"\x07", default=9)), 7)
        self.assertEqual(
            m.byte_getter(m.ByteSource(flag=1, selector=0, vector=b"\x07", default=9)), 0)
        self.assertEqual(
            m.byte_getter(m.ByteSource(flag=1, selector=-1, vector=b"", default=9)), 9)
        self.assertEqual(
            m.byte_getter(m.ByteSource(flag=2, selector=0, vector=b"", default=9)), 9)
