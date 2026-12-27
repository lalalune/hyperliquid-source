"""Regression: rayon 564b740 offline witness must be exactly the comparison census."""
import hashlib, importlib.util, sys, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-rayon-collect-with-consumer-564b740"
sys.modules.setdefault("byte_progress", types.SimpleNamespace(compare=lambda *a: {}))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda data: {}))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(fde_extents=lambda *a: {}))
spec = importlib.util.spec_from_file_location("rayon_564b740_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class CensusExact(unittest.TestCase):
    def test_tampered_comparison_refused(self):
        src = bytes(mod.TARGET_SIZE)
        mod.COMPILED_BODY_SHA256 = hashlib.sha256(src).hexdigest()
        relocs = [{"offset": o, "kind": k, "width": w, "addend": a, "symbol": ""}
                  for o, k, w, a, *_ in mod.RELOC_SPECS]
        cmp_res = {"bytes": 446, "raw_equal_bytes": 445, "relocation_bytes": 64,
                   "non_relocation_bytes": 382, "equal_non_relocation_bytes": 382,
                   "raw_equal": False, "relocation_qualified": True,
                   "raw_difference_offsets": [201], "non_relocation_difference_offsets": [], "extra": 1}
        with self.assertRaises(ValueError):
            mod.verify_offline_core(src, relocs, mod.TARGET_LSDA_PADDED_HEX,
                                    mod.TARGET_RODATA_CAP_HEX, mod.TARGET_RODATA_FMT_HEX, cmp_res)
if __name__ == "__main__":
    unittest.main()
