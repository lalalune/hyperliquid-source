import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import prune_user_states_115 as target  # noqa: E402


class Imul1WidthFlagsTests(unittest.TestCase):
    def run_imul1(self, rax_init, rdx_init, rhs_val, width):
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[target.RAX] = rax_init
        m.regs[target.RDX] = rdx_init
        m.regs[1] = rhs_val
        m.cf = m.of = m.zf = m.sf = m.pf = None
        row = target.Insn(0, 3, "imul1", a=("r", 1), width=width)
        m.step(row)
        return m

    def test_byte_imul1_writes_ax_and_preserves_rdx_and_sets_flags(self):
        # AL = -2 (0xFE), src = 3 -> AX = -6 (0xFFFA), fits in int8 -> CF=OF=False
        m = self.run_imul1(0x11223344556600FE, 0xCAFEBABE12345678, 3, 1)
        self.assertEqual(m.regs[target.RAX], 0x112233445566FFFA)
        self.assertEqual(m.regs[target.RDX], 0xCAFEBABE12345678)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        # AL = -128 (0x80), src = -1 (0xFF) -> AX = +128 (0x0080), overflows int8 -> CF=OF=True
        m2 = self.run_imul1(0x1122334455660080, 0xCAFEBABE12345678, 0xFF, 1)
        self.assertEqual(m2.regs[target.RAX], 0x1122334455660080)
        self.assertEqual(m2.regs[target.RDX], 0xCAFEBABE12345678)
        self.assertIs(m2.cf, True)
        self.assertIs(m2.of, True)

    def test_16_32_64_imul1_width_and_cf_of(self):
        # 16-bit: -10 * 20 = -200 (fits in int16 -> CF=OF=False; preserves upper 48 bits of RAX/RDX)
        m16 = self.run_imul1(0xAAAA00000000FFF6, 0xBBBB000000001234, 20, 2)
        self.assertEqual(m16.regs[target.RAX], 0xAAAA00000000FF38)
        self.assertEqual(m16.regs[target.RDX], 0xBBBB00000000FFFF)
        self.assertIs(m16.cf, False)
        self.assertIs(m16.of, False)
        # 32-bit: 0x10000 * 0x10000 = 0x1_0000_0000 -> EAX=0, EDX=1, upper 32 zeroed, CF=OF=True
        m32 = self.run_imul1(0xDEADBEEF00010000, 0xCAFEBABE00000000, 0xDEADBEEF00010000, 4)
        self.assertEqual(m32.regs[target.RAX], 0)
        self.assertEqual(m32.regs[target.RDX], 1)
        self.assertIs(m32.cf, True)
        self.assertIs(m32.of, True)
        # 64-bit: -2 * 3 = -6 (fits in int64 -> CF=OF=False)
        m64 = self.run_imul1((1 << 64) - 2, 0, 3, 8)
        self.assertEqual(m64.regs[target.RAX], (1 << 64) - 6)
        self.assertEqual(m64.regs[target.RDX], (1 << 64) - 1)
        self.assertIs(m64.cf, False)
        self.assertIs(m64.of, False)
        # 64-bit overflow: -(2^63) * -1 = +2^63 -> overflows int64 -> CF=OF=True
        m64o = self.run_imul1(1 << 63, 0, (1 << 64) - 1, 8)
        self.assertEqual(m64o.regs[target.RAX], 1 << 63)
        self.assertEqual(m64o.regs[target.RDX], 0)
        self.assertIs(m64o.cf, True)
        self.assertIs(m64o.of, True)


if __name__ == "__main__":
    unittest.main()
