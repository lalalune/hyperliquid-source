import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           're11_transient_storage115', 'token_decimal_scaling_115',
           'hip3_subrecord_helpers_115', 'funding_rate115', 'x86_115'):
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
import re21_caller_deduct115 as target  # noqa: E402
VA = 0x1000
def _form(code):
    form = target.decode(code + b"\x90" * 32, VA)
    return form["rep"], form["f2"]
def _exec(code, rax=0x1234, rcx=0, r8=0x2222222222222222):
    code = bytes.fromhex(code)
    class Img:
        relative = {}
        def code(self, va, n):
            off = va - VA
            return (code + b"\x90" * 32)[off:off + n] if off >= 0 else bytes(n)
        def read(self, va, n):
            return bytes(n)
        def section_of(self, va):
            return (None, None)
    mach = target.Machine(Img())
    mach.add_region(0x600000100, 0x1000, bytes(0x1000))
    mach.regs = [0] * 16
    mach.regs[0], mach.regs[1], mach.regs[8] = rax, rcx, r8
    mach.step(VA)
    return mach.regs[0], mach.regs[8]

class XchgR8Rax90Tests(unittest.TestCase):
    def test_rex_b_90_swaps_r8_rax(self):
        rax0, r80 = 0x1122334455667721, 0x2222222222222222
        # 41 90: xchg eax, r8d (32-bit, zero-extends both)
        self.assertEqual(_exec("4190", rax=rax0, r8=r80), (0x22222222, 0x55667721))
        # 49 90: xchg rax, r8 (64-bit)
        self.assertEqual(_exec("4990", rax=rax0, r8=r80), (r80, rax0))
        # 66 41 90: xchg ax, r8w (16-bit, upper bits preserved)
        self.assertEqual(_exec("664190", rax=rax0, r8=r80),
                         (0x1122334455662222, 0x2222222222227721))
    def test_plain_90_still_nop(self):
        rax0, r80 = 0x1122334455667721, 0x2222222222222222
        self.assertEqual(_exec("90", rax=rax0, r8=r80), (rax0, r80))
        self.assertEqual(_exec("4890", rax=rax0, r8=r80), (rax0, r80))

if __name__ == "__main__":
    unittest.main()
