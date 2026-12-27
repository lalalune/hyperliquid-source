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
import types  # noqa: E402
_base = types.ModuleType("re16_state_materialize115")
class _E(Exception):
    pass
_base.BINARY = "x"; _base.SHA256 = "y"; _base.ToolError = _E
_base.Boundary = _E; _base.Image = object; _base.Stream = object
_base.M64 = (1 << 64) - 1
def _fail(message):
    raise _E(message)
_base.fail = _fail
sys.modules.setdefault("re16_state_materialize115", _base)
import re16_path_components115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_state_bytes_refused_outside_byte(self):
        with self.assertRaises(ValueError):
            mod.next_back(b"/a", 256, 2, 1)
        with self.assertRaises(ValueError):
            mod.next_back(b"a/b", 0, 258, 0)
        with self.assertRaises(ValueError):
            mod.as_path(b"./a", 258, 2, 0)
        with self.assertRaises(ValueError):
            mod.len_before_body(b"a", 0, 256)
        with self.assertRaises(ValueError):
            mod.len_before_body(b"./a", -1, 0)
    def test_valid_state_unchanged(self):
        self.assertEqual(mod.len_before_body(b"/a", 0, 1), 1)
        self.assertEqual(mod.len_before_body(b"a", 0, 0), 0)
        result = mod.next_back(b"/a", 0, 2, 1)
        self.assertIsNotNone(result[0])
if __name__ == "__main__":
    unittest.main()
