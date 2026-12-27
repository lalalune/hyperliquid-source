import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115",
           "re11_transient_storage115", "token_decimal_scaling_115",
           "hip3_subrecord_helpers_115", "funding_rate115", "x86_115"):
    sys.modules.setdefault(_n, _Stub(_n))
# IEEE 754 / Intel SDM: sqrt(-0.0) is -0.0 (sign of zero preserved);
# sqrt(+0.0) is +0.0. Python (-0.0) ** 0.5 == +0.0, so the lane helper
# must special-case zero instead of routing it through the power.
def run(mod, text, xmm2):
    code = bytes.fromhex(text)
    row = mod.decode(lambda va, n: code + b"\x90" * 48, 0x1000)
    mach = mod.Machine(None)
    mach.xmm[1] = 0
    mach.xmm[2] = xmm2
    mach.step(row)
    return mach.xmm[1]
class SqrtNegZeroTests(unittest.TestCase):
    def test_sqrtps_neg_zero(self):
        mod = importlib.import_module('transport_registry_map_115')
        src = 0x40800000400000003fc0000080000000  # 4.0, 2.0, 1.5, -0.0 lanes
        self.assertEqual(run(mod, '0f51ca', src) & 0xffffffff, 0x80000000)
    def test_sqrtsd_neg_zero(self):
        mod = importlib.import_module('transport_registry_map_115')
        src = 0x40000000000000008000000000000000  # 2.0, -0.0
        self.assertEqual(run(mod, 'f20f51ca', src) & ((1 << 64) - 1), 0x8000000000000000)
    def test_sqrt_pos_zero_and_positive(self):
        mod = importlib.import_module('transport_registry_map_115')
        self.assertEqual(run(mod, '0f51ca', 0x40800000) & 0xffffffff, 0x40000000)
        self.assertEqual(run(mod, '0f51ca', 0) & 0xffffffff, 0)
if __name__ == "__main__":
    unittest.main()
