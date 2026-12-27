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
class _E(Exception):
    pass
_seq = types.ModuleType("re015_rmp_seq_newtype_115")
_seq.BINARY = "x"; _seq.SHA256 = "y"; _seq.M64 = (1 << 64) - 1
_seq.ToolError = _E; _seq.SMALL_N = []; _seq.EDGE_N = []
_seq.BODIES = {}
_seq.is_ext = lambda name, mut=frozenset(): False
_seq.iterations = lambda n, stride, mut=frozenset(): n
_seq.buffered = lambda n, mut=frozenset(): False
_seq.mp_array = lambda n, mut=frozenset(): bytes([0x90 + n]) if n < 16 else b""
_vd = types.ModuleType("re015_rmp_vecdeque_u64_115")
_vd.ToolError = _E; _vd.VALS = []; _vd.EXT_TAG = 1; _vd.ERR_TAG = 2
_vd.FAULT = (3, 4); _vd.BUF_CAP = 64; _vd.SER_AT = 0; _vd.STACK_TOP = 0
_vd.is_ext = lambda name, mut=frozenset(): False
class _VecSim:
    def __init__(self, cap, ln, ev):
        self.cap = cap; self.ln = ln; self.out = bytearray()
    def push(self, data):
        self.out += data; self.ln += len(data)
    def ensure(self, n):
        pass
_vd.VecSim = _VecSim
def _write_uint(vec, w, mut=frozenset()):
    vec.out += bytes([w]) if w < 256 else b"\xcc" + w.to_bytes(8, "little")
    vec.ln = len(vec.out)
_vd.write_uint = _write_uint
class _CaseMachine:
    pass
_vd.CaseMachine = _CaseMachine
sys.modules.setdefault("re015_rmp_seq_newtype_115", _seq)
sys.modules.setdefault("re015_rmp_vecdeque_u64_115", _vd)
import re015_rmp_seq_wide_115 as mod  # noqa: E402
def _case(**kw):
    case = {"name": "x", "n": 1, "words": [5], "prefix": b"",
             "room": 0, "fault": None, "oom": False, "cfg": 0}
    case.update(kw)
    return case
ROW = {"msg": (7, 8)}
class T(unittest.TestCase):
    def test_bad_word_and_fault_spellings_refused(self):
        for case in (_case(words=[True]), _case(words=[2 ** 64 + 5]),
                     _case(fault=True), _case(fault=1.0),
                     _case(fault=-1)):
            with self.assertRaises(_E):
                mod.model_b(case, ROW)
    def test_valid_case_unchanged(self):
        result = mod.model_b(_case(), ROW)
        self.assertIn(("wu", 5, "ser"), result["events"])
if __name__ == "__main__":
    unittest.main()
