"""Regression: exchange-vote helper differing_overlap must count the non-overlapping tail."""
import importlib.util, sys, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-exchange-vote-115"
sys.modules.setdefault("capstone", types.SimpleNamespace(Cs=object, CS_ARCH_X86=0, CS_MODE_64=0))
sys.modules.setdefault("unwind_compare_115", types.SimpleNamespace())
spec = importlib.util.spec_from_file_location("exchange_vote_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class DifferingTail(unittest.TestCase):
    def test_tail_counted(self):
        pairs = ([(dst, "x" + role) for dst, (role, _) in mod.GOT.items()] +
                 [(0x63f0a50, "_Unwind_Resume")] +
                 [(0x100000 + 0x10 * i, f"helper{i}") for i in range(23)])
        node_calls = [(i, "direct", dst) for i, (dst, name) in enumerate(pairs)]
        calls = [(i, "direct", name) for i, (dst, name) in enumerate(pairs)]
        helpers = {f"helper{i}": ((b"\x01" * 10).hex(), []) for i in range(23)}
        image = types.SimpleNamespace(fdes={0x100000 + 0x10 * i: {"end": 0x100000 + 0x10 * i + 7} for i in range(23)},
                                      body=lambda dst, n: b"\x01" * n)
        old = mod.scan; mod.scan = lambda raw, refs=None: calls
        try:
            out = mod.compare(image, node_calls, {"body": "", "fields": [], "helpers": helpers})
        finally:
            mod.scan = old
        self.assertEqual(out["helpers"][hex(0x100000)]["differing_overlap"], 3)
if __name__ == "__main__":
    unittest.main()
