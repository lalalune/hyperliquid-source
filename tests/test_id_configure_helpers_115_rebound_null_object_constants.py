import importlib.util, os, pathlib, unittest
TOOL = "id_configure_helpers_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_null_object_constants_forge_ok_status(self):
        orig_code, orig_msg = m.NULL_OBJECT_CODE, m.NULL_OBJECT_MESSAGE
        m.NULL_OBJECT_CODE = 0
        m.NULL_OBJECT_MESSAGE = ""
        try:
            status, forwarded = m.nullchecked_entry(True, False)
        finally:
            m.NULL_OBJECT_CODE, m.NULL_OBJECT_MESSAGE = orig_code, orig_msg
        self.assertEqual(status.code, 4)
        self.assertEqual(status.message, "Cannot configure null object ")
        self.assertFalse(forwarded)
    def test_well_formed_control(self):
        status, forwarded = m.nullchecked_entry(False, True)
        self.assertEqual(status.code, 0)
        self.assertTrue(forwarded)
        status, forwarded = m.nullchecked_entry(True, True)
        self.assertEqual(status.code, 0)
        self.assertFalse(forwarded)
