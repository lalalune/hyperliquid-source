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
import rmp_newtype_forward_115 as target  # noqa: E402
VA = 0x1000
def _exec(code, rax=0x1234, rcx=0):
    code = bytes.fromhex(code)
    class Img:
        relative = {}
        def code(self, va, n):
            off = va - VA
            return (code + b"\x90" * 64)[off:off + n] if off >= 0 else bytes(n)
        def read(self, va, n):
            return bytes(n)
        def section_of(self, va):
            return (None, None)
    mach = target.Machine(Img())
    mach.regs[0], mach.regs[1] = rax, rcx
    mach.step(VA)
    return mach.regs[0], mach.zf
class F2F3OrderTests(unittest.TestCase):
    def test_last_mandatory_prefix_wins(self):
        # F3 F2 0F bd is bsr (last prefix F2); with rep wrongly still
        # set it executed as lzcnt (ecx=0: eax=32 instead of unchanged
        # with ZF set). F2 F3 0F bd is lzcnt.
        self.assertEqual(_exec("f3f20fbdc1", rcx=0), (0x1234, True))
        self.assertEqual(_exec("f2f30fbdc1", rcx=0)[0], 32)
    def test_controls_unchanged(self):
        self.assertEqual(_exec("f30fbdc1", rcx=0)[0], 32)
        self.assertEqual(_exec("0fbdc1", rcx=0), (0x1234, True))
if __name__ == "__main__":
    unittest.main()
