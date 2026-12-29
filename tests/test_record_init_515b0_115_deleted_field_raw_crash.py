import importlib.util, os, pathlib, unittest
TOOL = "record_init_515b0_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_deleted_base_or_mem_field_crashes_raw(self):
        rec = m.Record()
        del rec.mem
        with self.assertRaises(ValueError):
            rec.init()
        rec = m.Record()
        del rec.base
        with self.assertRaises(ValueError):
            rec.read(0, 4)
    def test_well_formed_control(self):
        rec = m.Record(base=0x100000)
        self.assertIsNone(rec.init())
        self.assertEqual(rec.read(0x08, 8), 0x100018)
        self.assertEqual(rec.read(0x00, 4), 0)
        self.assertTrue(rec.is_established(0x170))
