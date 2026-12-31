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
import buffer_grow_963a10_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_dict_and_bytes_results_refused(self):
        for ret in ({0: 1, 1: 0xdead, 2: 0xbeef}, b"\x00\x10\x00",
                    "abc", (0, 0x1000), (0, 0x1000, 0, 0)):
            buf = mod.Buffer(0, 0)
            with self.assertRaises(ValueError):
                mod.grow(buf, 0, 1, 1, 1, lambda *a, r=ret: r)
            self.assertEqual((buf.capacity, buf.data_ptr), (0, 0))
    def test_tuple_and_list_triples_unchanged(self):
        buf = mod.Buffer(0, 0)
        self.assertEqual(mod.grow(buf, 0, 1, 1, 1,
                                  lambda *a: (0, 0x1000, 0)), 8)
        self.assertEqual(buf.data_ptr, 0x1000)
        buf = mod.Buffer(0, 0)
        self.assertEqual(mod.grow(buf, 0, 1, 1, 1,
                                  lambda *a: [0, 0x2000, 0]), 8)
        with self.assertRaises(mod.AllocFailure):
            mod.grow(mod.Buffer(0, 0), 0, 1, 1, 1,
                     lambda *a: (1, 0xdead, 0xbeef))
if __name__ == "__main__":
    unittest.main()
