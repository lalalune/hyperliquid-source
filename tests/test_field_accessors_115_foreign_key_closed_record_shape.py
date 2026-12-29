import importlib.util, os, pathlib, unittest
TOOL = "field_accessors_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_foreign_str_key_rides_alongside_offset_fields(self):
        # The object is documented as a dict mapping byte offsets to
        # field values; a str key is not a byte offset and must not
        # be silently carried beside the accessed field.
        obj = {0x70: 5, 0x18: 9, "note": 1}
        with self.assertRaises(ValueError):
            m.get_field70(obj)
        with self.assertRaises(ValueError):
            m.raise_field70(obj, 7)
        self.assertEqual(obj[0x70], 5)
    def test_well_formed_control(self):
        obj = {0x70: 5, 0x18: 9}
        self.assertEqual(m.get_field70(obj), 5)
        self.assertEqual(m.get_field18(obj), 9)
        self.assertIsNone(m.raise_field70(obj, 7))
        self.assertEqual(obj[0x70], 7)
        self.assertIsNone(m.raise_field70(obj, 3))
        self.assertEqual(obj[0x70], 7)
