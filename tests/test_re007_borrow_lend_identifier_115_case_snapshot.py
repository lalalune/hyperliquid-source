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
_base = types.ModuleType("re007_margin_identifier_115")
class _Reject(Exception): pass
class _Case:
    def __init__(self, arm, tag, value=0, data=b"", cap=0, c2=0):
        self.arm, self.tag, self.value = arm, tag, value
        self.data, self.cap, self.c2 = data, cap, c2
    def label(self): return "%s:%s" % (self.arm, self.tag)
_base.Reject = _Reject; _base.Case = _Case
_base.Image = _base.Machine = _base.Recorder = object
_base.decode = lambda *a: None
_base.TARGET = pathlib.Path("/tmp/x"); _base.SHA115 = "0" * 64
_base.IN_BASE = 0x1000; _base.OUT_BASE = 0x2000
_base.DATA_BASE = 0x3000; _base.OWNED_BASE = 0x4000
_base.STACK_TOP = 0x8000; _base.NICHE_TAG = 0x7f; _base.FILL_BASE = 0x5000
_base.SENTINEL = {"invalid_value": 1, "invalid_type": 2, "unknown_variant": 3}
_base.fill_for = lambda r: bytes(32)
_base.fde_index = lambda i: {}; _base.linear = lambda *a: []
_base.load_case = lambda m, c: None; _base.c2_bytes = lambda c: bytes(32)
_base.jump_table = lambda *a: None; _base.check_arms = lambda *a: None
_base.gather_it_pool = lambda *a: 0
sys.modules.setdefault("re007_margin_identifier_115", _base)
import re007_borrow_lend_identifier_115 as mod  # noqa: E402
class EvilCase:
    def __init__(self): self.n = {}
    def _get(self, name, first, later):
        self.n[name] = self.n.get(name, 0) + 1
        return first if self.n[name] <= 2 else later
    @property
    def arm(self): return self._get("arm", "int8", "string")
    @property
    def tag(self): return self._get("tag", 1, 12)
    @property
    def value(self): return self._get("value", 0, 0)
    @property
    def data(self): return self._get("data", b"", "borrow")
    @property
    def cap(self): return self._get("cap", 0, 0)
    @property
    def c2(self): return self._get("c2", 0x7f, 0x7f)
class S(str):
    def encode(self, *a, **k): return b"ok"
class D(dict):
    def items(self): return []
class T(unittest.TestCase):
    def test_case_snapshot_modelled(self):
        honest = mod.recon(_Case("int8", 1, value=0, c2=0x7f))
        self.assertEqual(mod.recon(EvilCase()), honest)
    def test_surrogate_subclasses_refused(self):
        for bad in (S("\ud800"), D(x="\ud800"), [S("\ud800")], {"\ud800"}):
            with self.assertRaises(ValueError, msg=type(bad).__name__):
                mod._refuse_surrogate_text(bad)
        mod._refuse_surrogate_text({"a": ["ok", 1]})
if __name__ == "__main__":
    unittest.main()
