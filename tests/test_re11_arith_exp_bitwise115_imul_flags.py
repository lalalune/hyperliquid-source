import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           're11_transient_storage115', 'token_decimal_scaling_115',
           'hip3_subrecord_helpers_115', 'funding_rate115', 'x86_115'):
    if _n != 're11_arith_exp_bitwise115':
        sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import re11_arith_exp_bitwise115 as target  # noqa: E402

def _run(code, regs):
    class Img:
        relative = {}
        def code(self, va, n):
            off = va - 0x1000
            return (code + b"\x90" * 32)[off:off + n]
        def read(self, va, n):
            return bytes(n)
        def section_of(self, va):
            return (None, None)
    mach = target.Machine(Img())
    mach.regs = list(regs)
    mach.cf = mach.of = False
    mach.step(0x1000)
    return mach

class ImulFlagsTests(unittest.TestCase):
    def test_imul_r64_overflow_sets_cf_of(self):
        # 48 0f af c0: imul rax, rax with rax = 0x1122334455667721.
        # The signed product overflows 64 bits, so native x86-64 sets
        # CF=OF=1 (verified with a native oracle on this host).
        regs = [0x1122334455667721] + [0] * 15
        mach = _run(bytes.fromhex("480fafc0"), regs)
        self.assertTrue(mach.cf)
        self.assertTrue(mach.of)
    def test_imul_r32_overflow_sets_cf_of(self):
        # 0f af c0: imul eax, eax with eax = 0x55667721.
        regs = [0x1122334455667721] + [0] * 15
        mach = _run(bytes.fromhex("0fafc0"), regs)
        self.assertTrue(mach.cf)
        self.assertTrue(mach.of)
    def test_imul_no_overflow_clears_cf_of(self):
        # imul rax, rax with rax = 3 fits, so CF=OF=0.
        regs = [3] + [0] * 15
        mach = _run(bytes.fromhex("480fafc0"), regs)
        self.assertEqual(mach.regs[0], 9)
        self.assertFalse(mach.cf)
        self.assertFalse(mach.of)
    def test_imul_negative_fits(self):
        # imul rax, rcx with rax = -2, rcx = 3 gives -6, CF=OF=0.
        regs = [(1 << 64) - 2, 3] + [0] * 14
        mach = _run(bytes.fromhex("480fafc1"), regs)
        self.assertEqual(mach.regs[0], (1 << 64) - 6)
        self.assertFalse(mach.cf)
        self.assertFalse(mach.of)

if __name__ == "__main__":
    unittest.main()
