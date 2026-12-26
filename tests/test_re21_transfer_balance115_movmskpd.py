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
# 66 0F 50 is MOVMSKPD (sign bits of the two packed doubles, bits 63/127);
# plain 0F 50 is MOVMSKPS (sign bits of the four packed singles).
XMM1 = 0xff017f80027f80ff01807fff017f8002
XMM2 = 0x80ff00807f01ff80807f01ff80017f80
class _Img:
    def __init__(self, code): self._code = code; self.relative = {}
    def code(self, va, n): return (self._code + b"\x90" * 48)[:n]
    def read(self, va, n): return (self._code + b"\x90" * 48)[:n]
    def section_of(self, at): return (None, None)
def run(mod, text):
    mach = mod.Machine(_Img(bytes.fromhex(text)))
    mach.xmm[1] = XMM1
    mach.xmm[2] = XMM2
    mach.regs[1] = 0xffffffffffffffff
    mach.step(0x1000)
    return mach.regs[1]
class MovmskpdTests(unittest.TestCase):
    def test_movmskpd_two_double_signs(self):
        mod = importlib.import_module('re21_transfer_balance115')
        self.assertEqual(run(mod, '660f50ca'), 3)   # xmm2 double signs 1,1
        self.assertEqual(run(mod, '660f50c9'), 2)   # xmm1 double signs 0,1
    def test_movmskps_unchanged(self):
        mod = importlib.import_module('re21_transfer_balance115')
        self.assertEqual(run(mod, '0f50ca'), 0xb)   # xmm2 single signs 1,1,0,1
        self.assertEqual(run(mod, '0f50c9'), 8)     # xmm1 single signs 0,0,0,1
if __name__ == "__main__":
    unittest.main()
