import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           're11_transient_storage115', 'token_decimal_scaling_115',
           'hip3_subrecord_helpers_115', 'funding_rate115'):
    if _n != 're11_storage_account_extcodecopy115':
        sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import re11_storage_account_extcodecopy115 as target  # noqa: E402

def _run(code):
    class _Img:
        relative = {}
        def code(self, va, n):
            return (code + b"\x90" * 32)[:n]
        def read(self, va, n):
            return bytes(n)
        def section_of(self, va):
            return (None, None)
    mach = target.Machine(_Img())
    st = getattr(target, 'STACK_TOP', 0x7ff000000)
    mach.add_region(0x600000000, 0x1000,
                    bytes(range(0x21, 0x61)) + bytes(0x1000 - 0x40))
    mach.regs = [0] * 16
    mach.xmm = [0] * 16
    mach.regs[0] = 0x1122334455667721
    mach.regs[3] = 0x600000000
    mach.regs[4] = st - 0x100
    mach.regs[5] = 0x600000080
    mach.store(st - 0x100, 8, 0x1122334455667788)
    pc = mach.step(0x1000)
    return pc, mach.regs[4] - (st - 0x100)

class Branch66Tests(unittest.TestCase):
    def test_66_indirect_branch_ret_truncate16(self):
        # 66 ff e0 = jmp *%ax; 66 ff d0 = call *%ax (push 2);
        # 66 c3 = retw (pop 2 bytes, RIP low 16)
        self.assertEqual(_run(bytes.fromhex("66ffe0")), (0x7721, 0))
        self.assertEqual(_run(bytes.fromhex("66ffd0")), (0x7721, -2))
        self.assertEqual(_run(bytes.fromhex("66c3")), (0x7788, 2))
    def test_controls_unchanged(self):
        self.assertEqual(_run(bytes.fromhex("ffe0")),
                         (0x1122334455667721, 0))
        self.assertEqual(_run(bytes.fromhex("ffd0")),
                         (0x1122334455667721, -8))
        self.assertEqual(_run(bytes.fromhex("c3")),
                         (0x1122334455667788, 8))

if __name__ == "__main__":
    unittest.main()
