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
_eng = types.ModuleType("evm_amount_scale")
_eng.BUFFER = 0x100000; _eng.STACK_TOP = 0x200000; _eng.RET_MAGIC = 0xdead
(_eng.RSP, _eng.RBX, _eng.RBP, _eng.R12, _eng.R13, _eng.R14, _eng.R15,
 _eng.RDI, _eng.RSI, _eng.RDX) = range(10)
_eng.MASK = (1 << 64) - 1
class _Unmodelled(Exception):
    pass
_eng.Unmodelled = _Unmodelled
sys.modules.setdefault("evm_amount_scale", _eng)
sys.modules.setdefault("numeric_selector_static",
                       types.ModuleType("numeric_selector_static"))
import numeric_selector115_rust as mod  # noqa: E402
class _Machine:
    def reset(self):
        self.regs = {}; self.known = {}; self.stores = []
    def setreg(self, r, v):
        self.regs[r] = v; self.known[r] = _eng.MASK
    def store(self, a, n, v):
        self.stores.append((a, n, v))
    def run(self, *a, **k):
        for r in (_eng.RBX, _eng.RBP, _eng.R12, _eng.R13, _eng.R14, _eng.R15):
            self.regs[r] = 0x1122334400000000 + r
            self.known[r] = _eng.MASK
        return _eng.RET_MAGIC
    def load(self, a, n):
        return 0
class T(unittest.TestCase):
    def test_bad_payload_and_offset_refused(self):
        for payload, offset in (([65, 66], 0), ("AB", 0), (b"AB", True),
                                (b"AB", 1.5), (b"AB", -1),
                                (b"AB", 1 << 70), (b"AB", 0xFFF)):
            with self.assertRaises(ValueError):
                mod.evaluate(_Machine(), payload, offset)
    def test_valid_evaluate_unchanged(self):
        m = _Machine()
        self.assertEqual(mod.evaluate(m, b"AB", 7), [0, 0, 0, 0])
        self.assertIn((_eng.BUFFER + 7, 2, 0x4241), m.stores)
if __name__ == "__main__":
    unittest.main()
