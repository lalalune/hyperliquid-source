import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
import record_init_50930_115 as mod  # noqa: E402
class FakeStruct:
    @staticmethod
    def pack_into(fmt, buf, offset, value):
        buf[offset] = 0xAA
        raise RuntimeError("boom mid-writes")
class T(unittest.TestCase):
    def tearDown(self):
        if hasattr(mod, "struct"):
            del mod.struct
        mod.UNTOUCHED = ((0x0B, 0x0C), (0x11, 0x18), (0x52, 0x58),
                         (0x6E, 0x70), (0x7E, 0x80), (0x88, 0xF0))
    def test_rebound_struct_ignored(self):
        mod.struct = FakeStruct
        buf = bytearray([0xEE] * 0x100)
        self.assertEqual(mod.initialize_record(buf), 0x00FFFFFFFFFFFFFF)
        self.assertEqual(bytes(buf[0x00:0x08]), bytes(8))
        self.assertEqual(bytes(buf[0x0C:0x10]), (4).to_bytes(4, "little"))
        self.assertEqual(bytes(buf[0x50:0x52]), (0x100).to_bytes(2, "little"))
        self.assertEqual(buf[0x0B], 0xEE)
        self.assertEqual(buf[0x88], 0xEE)
    def test_rebound_untouched_refused(self):
        mod.UNTOUCHED = ()
        buf = bytearray([0xEE] * 0x100)
        with self.assertRaises(ValueError):
            mod.initialize_record(buf)
        self.assertEqual(bytes(buf), bytes([0xEE] * 0x100))
    def test_honest_unchanged(self):
        buf = bytearray([0xEE] * 0x100)
        self.assertEqual(mod.initialize_record(buf), 0x00FFFFFFFFFFFFFF)
        self.assertEqual(bytes(buf[0x60:0x68]), (0x00FFFFFFFFFFFFFF).to_bytes(8, "little"))
        self.assertEqual(bytes(buf[0xF0:0x100]), bytes(16))
if __name__ == "__main__":
    unittest.main()
