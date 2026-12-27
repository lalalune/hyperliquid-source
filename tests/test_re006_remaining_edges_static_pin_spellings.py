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
_art = types.ModuleType("artifacts"); _art.ROOT = pathlib.Path("/tmp")
sys.modules.setdefault("artifacts", _art)
_gate = types.ModuleType("gate_callee_static")
for _n in ("_ALIASES", "_body_export", "_decode", "_digest", "_direct_calls",
           "_fde_index", "_last_writer", "_mem_reads", "_raw_slot_scan",
           "_rela_entries", "_section_bytes", "_slot_refs_all",
           "_slot_resolution", "_split_ops", "_stores"):
    setattr(_gate, _n, {} if _n == "_ALIASES" else (lambda *a, **k: None))
sys.modules.setdefault("gate_callee_static", _gate)
import re006_remaining_edges_static as mod  # noqa: E402
class T(unittest.TestCase):
    def test_pin_spellings_refused(self):
        for bad in ({"1_0": ["55", "push %rbp"]}, {1.9: ["55", "push %rbp"]},
                    {True: ["55", "x"]}, {"10": "ab"}, {" 10": ["55", "x"]},
                    {"010": ["55", "x"]}):
            with self.assertRaises(mod.PacketError, msg=repr(bad)):
                mod._pins(bad)
        self.assertEqual(mod._pins({"10": ["55", "push %rbp"]}),
                         {10: ("55", "push %rbp")})
    def test_row_key_spellings_refused(self):
        for rows in ({True: ("55", "x")}, {1.0: ("55", "x")}):
            with self.assertRaises(mod.PacketError):
                mod._check_rows(rows, {1: ("55", "x")}, "x")
        self.assertEqual(mod._check_rows({1: ("55", "x")}, {1: ("55", "x")}, "x"),
                         {1: ("55", "x")})
if __name__ == "__main__":
    unittest.main()
