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
import quantities_dispatch115 as target  # noqa: E402
VA = 0x1000
def _op(code):
    code = bytes.fromhex(code)
    return target.decode(lambda va, n: (code + b"\x90" * 32)[:n], VA).op
def _exec(code, rax=0x1234, rcx=0):
    code = bytes.fromhex(code)
    mach = target.Machine(None)
    mach.regs = [0] * 16
    mach.regs[0], mach.regs[1] = rax, rcx
    row = target.decode(lambda va, n: (code + b"\x90" * 32)[:n], VA)
    mach.step(row)
    return mach.regs[0], mach.zf
class F2F3OrderTests(unittest.TestCase):
    def test_last_mandatory_prefix_wins(self):
        # F3 F2 0F BD is BSR (last prefix F2); with rep wrongly still set
        # it decoded/executed as LZCNT (ecx=0: eax=32 instead of
        # unchanged with ZF set). F2 F3 0F BD is LZCNT.
        self.assertEqual(_op("f3f20fbdc1"), "bsr")
        self.assertEqual(_op("f2f30fbdc1"), "lzcnt")
        self.assertEqual(_exec("f3f20fbdc1", rcx=0), (0x1234, True))
        self.assertEqual(_exec("f2f30fbdc1", rcx=0)[0], 32)
    def test_controls_unchanged(self):
        self.assertEqual(_op("f30fbdc1"), "lzcnt")
        self.assertEqual(_op("0fbdc1"), "bsr")
        self.assertEqual(_op("f30fbcc1"), "tzcnt")
        self.assertEqual(_op("0fbcc1"), "bsf")
if __name__ == "__main__":
    unittest.main()
