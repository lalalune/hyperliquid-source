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
import pathlib, types  # noqa: E402
from array import array  # noqa: E402
_mat = types.ModuleType("re16_state_materialize115")
class _E(Exception):
    pass
_mat.BINARY = pathlib.Path("x"); _mat.SHA256 = "y"; _mat.ToolError = _E
_mat.M64 = (1 << 64) - 1
def _fail(message):
    raise _E(message)
_mat.fail = _fail
sys.modules.setdefault("re16_state_materialize115", _mat)
import re19_json_u64_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_field_widths_refused(self):
        with self.assertRaises(_E):
            mod._exact_index(2 ** 64)
        with self.assertRaises(_E):
            mod._exact_pair("pn", (1 + 2 ** 64, 42))
        with self.assertRaises(_E):
            mod._exact_pair("pn", (1, 42 + 2 ** 64))
        with self.assertRaises(_E):
            mod._exact_pair("long", (256, 99))
        case = {"data": b"42,", "idx": 0, "positive": 2 ** 32,
                 "pn": (1, 42), "long": (0, 0)}
        with self.assertRaises(_E):
            mod.Env(case)
    def test_wide_view_refused(self):
        with self.assertRaises(_E):
            mod._exact_data(memoryview(array("Q", [0x2c3234])))
    def test_valid_fields_unchanged(self):
        self.assertEqual(mod._exact_index(0), 0)
        self.assertEqual(mod._exact_pair("pn", (1, 42)), (1, 42))
        self.assertEqual(mod._exact_pair("long", (0, 99)), (0, 99))
        self.assertEqual(mod._exact_data(b"42,"), b"42,")
        self.assertEqual(mod._exact_data(memoryview(b"42,")), b"42,")
if __name__ == "__main__":
    unittest.main()
