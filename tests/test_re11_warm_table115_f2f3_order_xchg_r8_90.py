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
import re11_warm_table115 as target  # noqa: E402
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

class F2F3OrderTests(unittest.TestCase):
    def test_last_mandatory_prefix_wins(self):
        # F3 F2 0F BD is BSR (rep cleared); F2 F3 0F BC is TZCNT (f2 cleared);
        # F3 F2 0F BC is BSF. The executor keys LZCNT/TZCNT vs BSR/BSF off rep:
        # with rep wrongly set, F3 F2 0F BD was rejected as unsupported LZCNT
        # and F3 F2 0F BC executed as TZCNT instead of BSF.
        self.assertEqual(_form(bytes.fromhex("f3f20fbdc0")), (False, True))
        self.assertEqual(_form(bytes.fromhex("f2f30fbcc0")), (True, False))
        self.assertEqual(_form(bytes.fromhex("f3f20fbcc0")), (False, True))
        self.assertEqual(_exec("f3f20fbdc1", rcx=3)[0], 1)   # BSR
        self.assertEqual(_exec("f2f30fbcc1", rcx=0)[0], 32)  # TZCNT
    def test_controls_unchanged(self):
        self.assertEqual(_form(bytes.fromhex("f30fbdc0")), (True, False))
        self.assertEqual(_form(bytes.fromhex("0fbdc0")), (False, False))
        self.assertEqual(_form(bytes.fromhex("f30fbcc0")), (True, False))
        self.assertEqual(_form(bytes.fromhex("0fbcc0")), (False, False))
        self.assertEqual(_exec("0fbdc1", rcx=3)[0], 1)     # BSR
        self.assertEqual(_exec("f30fbcc1", rcx=0)[0], 32)  # TZCNT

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
