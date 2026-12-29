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
import u64ts_comparator_wrapper115 as mod  # noqa: E402
TS = struct.pack("<Q", 1)
class T(unittest.TestCase):
    def test_models_refuse_short_timestamps(self):
        with self.assertRaises(ValueError):
            mod.compare_model(b"abc", b"a" + TS)
        with self.assertRaises(ValueError):
            mod.compare_timestamp_model(b"\x01", b"\x02")
        with self.assertRaises(ValueError):
            mod.compare_without_timestamp_model(b"abc", True, b"a", False)
    def test_model_refuses_non_bool_flag(self):
        with self.assertRaises(ValueError):
            mod.compare_without_timestamp_model(
                b"key12345678", "yes", b"key", 0)
    def test_models_agree_on_valid_inputs(self):
        a, b = b"key" + struct.pack("<Q", 2), b"key" + struct.pack("<Q", 1)
        self.assertEqual(mod.compare_model(a, b), mod.compare(a, b))
        self.assertEqual(mod.compare_timestamp_model(a[-8:], b[-8:]),
                         mod.compare_timestamp(a[-8:], b[-8:]))
        self.assertEqual(
            mod.compare_without_timestamp_model(a, True, b"key", False),
            mod.compare_without_timestamp(a, True, b"key", False))
if __name__ == "__main__":
    unittest.main()
