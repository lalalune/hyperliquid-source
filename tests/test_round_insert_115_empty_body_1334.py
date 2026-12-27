"""Regression: round-insert verify.py disasm() must refuse an empty/undecodable body cleanly."""
import importlib.util, sys, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-round-insert-115"
class _Cs:
    def __init__(self, *a): pass
    def disasm(self, body, addr): return []
sys.modules["capstone"] = types.SimpleNamespace(Cs=_Cs, CS_ARCH_X86=0, CS_MODE_64=0,
                                                x86=types.SimpleNamespace())
sys.modules["unwind_compare_115"] = types.SimpleNamespace(SHA256="0" * 64)
spec = importlib.util.spec_from_file_location("round_insert_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class EmptyBody(unittest.TestCase):
    def test_empty_body_refused(self):
        with self.assertRaises(ValueError):
            mod.disasm(b"")
if __name__ == "__main__":
    unittest.main()
