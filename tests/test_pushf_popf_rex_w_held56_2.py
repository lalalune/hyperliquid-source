import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
MODULES = ['ripemd160_precompile_115', 'risk_position_family115', 'risk_position_ratio115', 'staking_validator_nested_key115', 'staking_validator_reference115']

def widths(mod):
    out = []
    for code in ("9c", "669c", "489c", "66489c", "66489d"):
        raw = bytes.fromhex(code)
        row = mod.decode(lambda a, n, raw=raw: (raw + b"\x90" * 32)[:n], 0x1000)
        out.append(row.width)
    return out

class PushfPopfRexWTests(unittest.TestCase):
    def test_rex_w_wins_over_66(self):
        # Intel SDM PUSHF/POPF: 66 -> 16-bit, REX.W -> 64-bit and wins over 66.
        for name in MODULES:
            with self.subTest(module=name):
                self.assertEqual(widths(importlib.import_module(name)), [8, 2, 8, 8, 8])

if __name__ == "__main__":
    unittest.main()
