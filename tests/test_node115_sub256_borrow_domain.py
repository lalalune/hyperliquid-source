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
import node115_sub256_borrow as mod  # noqa: E402
ROWS = [{"mnemonic": "sub",
          "operands": [{"bits": 64, "offset": 0}]},
        {"mnemonic": "setb", "operands": []}]
SECS = [{"offset": 0, "address": 0x400000, "size": 0x1000,
          "type": 1, "flags": 2}]
class T(unittest.TestCase):
    def test_equation_domain_refused(self):
        for left, right in ((2 ** 256 + 3, 5), (True, 0), (3, 0.0),
                            (-1, 0)):
            with self.assertRaises(ValueError):
                mod.instruction_equations(ROWS, left, right)
    def test_file_offset_exact_ints(self):
        self.assertEqual(mod.file_offset(SECS, 0x400000, 16), 0)
        with self.assertRaises(ValueError):
            mod.file_offset(SECS, 4194304.0, 16)
        with self.assertRaises(ValueError):
            mod.file_offset(SECS, 0x400000, True)
    def test_valid_equations_unchanged(self):
        self.assertEqual(mod.instruction_equations(ROWS, 3, 5),
                         ((3 - 5) % (1 << 64), 1))
        self.assertEqual(mod.model(3, 5), ((3 - 5) % (1 << 256), 1))
if __name__ == "__main__":
    unittest.main()
