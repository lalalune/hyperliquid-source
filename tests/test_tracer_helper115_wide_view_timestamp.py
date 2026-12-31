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
import struct  # noqa: E402
import tracer_helper115 as mod  # noqa: E402
class T(unittest.TestCase):
    def _record(self):
        return struct.pack("<Q", 7) + bytes([1]) + struct.pack("<I", 3) + b"xyz"
    def test_wide_view_refused(self):
        rec = self._record()
        for fmt in ("H", "I", "Q"):
            with self.assertRaises(ValueError):
                mod.decode_trace(memoryview(bytearray(rec)).cast(fmt),
                                 mod.Trace())
        with self.assertRaises(ValueError):
            mod.Trace(0, 0, memoryview(bytearray(b"ab")).cast("H"))
    def test_byte_view_and_bytes_unchanged(self):
        rec = self._record()
        for data in (rec, memoryview(rec)):
            trace = mod.Trace()
            self.assertTrue(mod.decode_trace(data, trace).ok())
            self.assertEqual((trace.timestamp, trace.type, trace.payload),
                             (7, 1, b"xyz"))
    def test_timestamp_masked_u64(self):
        self.assertEqual(mod.Trace(1 << 64, 0), mod.Trace(0, 0))
        self.assertEqual(mod.Trace(-1, 0), mod.Trace((1 << 64) - 1, 0))
if __name__ == "__main__":
    unittest.main()
