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
_bole = types.ModuleType("bole_rate115")
class _E(Exception):
    pass
_bole.EvidenceError = _E; _bole.Halt = _E; _bole.Panicked = _E
(_bole.RAX, _bole.RDI, _bole.RDX, _bole.RSI, _bole.RCX, _bole.R8) = \
    (0, 7, 2, 6, 1, 8)
_bole.HEAP_BASE = 0x600000000
_bole.MASK = {8: (1 << 64) - 1}
sys.modules.setdefault("bole_rate115", _bole)
import node_env_args_115 as mod  # noqa: E402
ELS = [(3, 0x1000, 3, b"abc"), (3, 0x2000, 3, b"xyz")]
class T(unittest.TestCase):
    def test_case_stream_honors_total(self):
        for total in (0, 1, 10, 185, 186, 200):
            self.assertEqual(len(list(mod.case_stream(total))), total)
    def test_argc_qword_cell(self):
        kind, log = mod.spec_run(mod.Case(mod.COLLECT, argv=[b"a"], argc=-1))
        self.assertEqual(kind, "panic")
        kind, vec, rows, log = mod.spec_run(
            mod.Case(mod.COLLECT, argv=[b"a"], argc=2 ** 64 + 1))
        self.assertEqual((kind, vec[2], len(rows)), ("ok", 1, 1))
        for argc in (True, 1.0):
            with self.assertRaises(ValueError):
                mod.spec_run(mod.Case(mod.COLLECT, argv=[b"a"], argc=argc))
    def test_argv_entry_spellings_refused(self):
        for entry in (b"a\x00b", "abc"):
            with self.assertRaises(ValueError):
                mod.spec_run(mod.Case(mod.COLLECT, argv=[entry], argc=1))
    def test_cursor_and_element_fields(self):
        with self.assertRaises(ValueError):
            mod.spec_run(mod.Case(mod.NEXT, elements=ELS, cursor=-1))
        with self.assertRaises(ValueError):
            mod.spec_run(mod.Case(mod.DROP, elements=ELS, cursor=-2))
        els = [(mod.NONE_TAG + 2 ** 64, 0x1000, 3, b"abc")]
        self.assertEqual(mod.spec_run(mod.Case(mod.NEXT, elements=els)),
                         ("none", 1))
        self.assertEqual(
            mod.spec_run(mod.Case(mod.NEXT, elements=ELS, cursor=0))[0],
            "some")
if __name__ == "__main__":
    unittest.main()
