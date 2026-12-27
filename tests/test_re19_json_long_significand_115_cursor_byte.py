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
_calls = []
_tail = types.ModuleType("tools.re19_json_number_tail_115")
_tail.DEFAULT = 0
def _finish(coef, scale, pos, env, default, trace, ctx):
    _calls.append((coef, scale, pos))
    return (0, 123)
_tail.finish_model = _finish
_tools = types.ModuleType("tools")
_tools.re19_json_number_tail_115 = _tail
sys.modules.setdefault("tools", _tools)
sys.modules["tools.re19_json_number_tail_115"] = _tail
import re19_json_long_significand_115 as mod  # noqa: E402
ENV = {"table": [1.0] * 10, "scale": 10.0}
class T(unittest.TestCase):
    def test_after_dot_requires_dot_byte(self):
        for data in (b"15", b"x5"):
            with self.assertRaises(ValueError):
                mod.after_dot(data, 0, 1, 0, True, ENV)
    def test_after_dot_on_dot_unchanged(self):
        _calls.clear()
        result = mod.after_dot(b".5", 0, 1, 0, True, ENV)
        self.assertEqual(result.cursor, 2)
        self.assertEqual(_calls, [(15, -1, True)])
    def test_finish_long_fraction_requires_digit(self):
        for data, cursor in ((b".5", 0), (b"5", 1)):
            with self.assertRaises(ValueError):
                mod.finish_long_fraction(data, cursor, 1, 0, True, ENV)
        result = mod.finish_long_fraction(b"57", 0, 1, 0, True, ENV)
        self.assertEqual(result.cursor, 2)
if __name__ == "__main__":
    unittest.main()
