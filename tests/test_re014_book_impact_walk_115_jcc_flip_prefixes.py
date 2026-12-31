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
import sys as _sys
_eng = types.ModuleType("mid_market_order_builder_115")
for _n in ("BINARY", "SHA256", "EvidenceError", "Halt", "Machine", "MASK",
           "Panicked", "decode_range", "direct_sites", "load_image",
           "operand_text", "RDI", "RSI", "RDX", "RCX", "R8", "R9",
           "HEAP_BASE", "MUTANT_STEP_LIMIT"):
    setattr(_eng, _n, 0)
_eng.MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}
_sys.modules.setdefault("mid_market_order_builder_115", _eng)
import re014_book_impact_walk_115 as mod  # noqa: E402
def row(va, size, imm_at):
    return types.SimpleNamespace(op="jcc", va=va, size=size, imm_at=imm_at, cc=4)
class T(unittest.TestCase):
    def test_prefixed_jcc_flip_offset(self):
        rows = [row(0x1000, 2, 1),    # 74 02
                row(0x1002, 3, 2),    # 2e 74 02
                row(0x1005, 4, 3),    # 2e 3e 74 02
                row(0x1009, 6, 2),    # 0f 84 rel32
                row(0x100f, 7, 3)]    # 2e 0f 84 rel32
        mod.FUNCTIONS = (("walk", 0x1000),)
        mod.decode_function = lambda image, start: rows
        got = [(va, at) for _n, _s, va, at, kind in mod.byte_mutants(None)
               if kind == "branch"]
        self.assertEqual(got, [(0x1000, 0), (0x1002, 1), (0x1005, 2),
                               (0x1009, 1), (0x100f, 2)])
if __name__ == "__main__":
    unittest.main()
