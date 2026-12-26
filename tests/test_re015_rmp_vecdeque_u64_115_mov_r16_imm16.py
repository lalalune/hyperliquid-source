import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           're11_transient_storage115', 'token_decimal_scaling_115',
           'hip3_subrecord_helpers_115', 'funding_rate115', 'x86_115'):
    if _n != 're015_rmp_vecdeque_u64_115':
        sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import re015_rmp_vecdeque_u64_115 as target  # noqa: E402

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
    mach.step(0x1000)
    return mach.regs

class MovR16Imm16Tests(unittest.TestCase):
    def test_mov_ax_imm16_preserves_upper_bits(self):
        # 66 b8 ef be: mov ax, 0xbeef. Native x86-64 writes only the
        # low word; the upper 48 bits of rax survive.
        regs = [0x1122334455667721] + [0] * 15
        out = _run(bytes.fromhex("66b8efbe"), regs)
        self.assertEqual(out[0], 0x112233445566beef)
    def test_mov_r14w_imm16_preserves_upper_bits(self):
        # 66 41 be ef be: mov r14w, 0xbeef.
        regs = [0] * 14 + [0x4444444444444444, 0]
        out = _run(bytes.fromhex("6641beefbe"), regs)
        self.assertEqual(out[14], 0x444444444444beef)
    def test_mov_eax_imm32_zero_extends(self):
        regs = [0x1122334455667721] + [0] * 15
        out = _run(bytes.fromhex("b8efbeadde"), regs)
        self.assertEqual(out[0], 0xdeadbeef)
    def test_mov_rax_imm64(self):
        regs = [0] * 16
        out = _run(bytes.fromhex("48b8efbeadde00000000"), regs)
        self.assertEqual(out[0], 0xdeadbeef)

if __name__ == "__main__":
    unittest.main()
