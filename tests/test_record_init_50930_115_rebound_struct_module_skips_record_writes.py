import importlib.util, os, pathlib, unittest
TOOL = "record_init_50930_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_struct_module_skips_record_writes(self):
        # The routine writes 4 at +0x0c, 0x100 at +0x50 and
        # 0x00ffffffffffffff at +0x60; rebinding the module-level
        # struct module to a no-op pack_into must not skip those
        # writes while still returning RETURN_RAX.
        record = bytearray(b"\xaa" * 0x100)
        class _FakeStruct:
            @staticmethod
            def pack_into(fmt, buf, offset, value):
                pass
        original = m.struct
        m.struct = _FakeStruct
        try:
            self.assertEqual(m.initialize_record(record),
                             0x00FFFFFFFFFFFFFF)
        finally:
            m.struct = original
        self.assertEqual(record[0x0C:0x10],
                         (4).to_bytes(4, "little"))
        self.assertEqual(record[0x50:0x52],
                         (0x100).to_bytes(2, "little"))
        self.assertEqual(record[0x60:0x68],
                         (0x00FFFFFFFFFFFFFF).to_bytes(8, "little"))
    def test_well_formed_control(self):
        record = bytearray(b"\xaa" * 0x100)
        self.assertEqual(m.initialize_record(record),
                         0x00FFFFFFFFFFFFFF)
        self.assertEqual(record[0x00:0x08], b"\x00" * 8)
        self.assertEqual(record[0x0C:0x10],
                         (4).to_bytes(4, "little"))
        self.assertEqual(record[0x50:0x52],
                         (0x100).to_bytes(2, "little"))
        self.assertEqual(record[0x60:0x68],
                         (0x00FFFFFFFFFFFFFF).to_bytes(8, "little"))
        self.assertEqual(record[0x0B], 0xAA)
        self.assertEqual(record[0x88], 0xAA)
        with self.assertRaises(ValueError):
            m.initialize_record(bytearray(0x10))
