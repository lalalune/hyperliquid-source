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
import re11_account_load115 as mod  # noqa: E402
def form(op, code):
    raw = bytes.fromhex(code)
    return {"op": op, "bytes": raw, "len": len(raw), "rex": 0}
class T(unittest.TestCase):
    def test_prefixed_jcc_candidates(self):
        decoded = {0x1000: [(0x1000, form(0x74, "2e7402")),
                            (0x1003, form(0x0f84, "2e0f8402000000")),
                            (0x100a, form(0x74, "7402")),
                            (0x100c, form(0x0f84, "0f8402000000"))]}
        cands = mod.code_candidates(None, decoded)
        self.assertEqual([(c[3], c[4]) for c in cands],
                         [(0x1001, 0x75), (0x1005, 0x85),
                          (0x100a, 0x75), (0x100d, 0x85)])
if __name__ == "__main__":
    unittest.main()
