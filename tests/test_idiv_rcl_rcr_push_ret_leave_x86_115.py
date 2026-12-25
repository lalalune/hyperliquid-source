import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RAX, RCX, RDX, RSP, RBP = 0, 1, 2, 4, 5


class IdivRclRcrPushRetLeaveTests(unittest.TestCase):
    def machine(self, raw, regs=None, cf=False):
        machine = x86_115.Machine(None)
        for reg, value in (regs or {}).items():
            machine.regs[reg] = value
        machine.cf = cf
        return machine, x86_115.decode(window(raw), 0)

    def step(self, raw, regs=None, cf=False):
        machine, row = self.machine(raw, regs, cf)
        machine.step(row)
        return machine

    def test_decode_names_sizes_widths(self):
        cases = (
            ([0x48, 0xF7, 0xF9], "idiv", 3, 8),
            ([0xF7, 0xF9], "idiv", 2, 4),
            ([0x66, 0xF7, 0xF9], "idiv", 3, 2),
            ([0xF6, 0xF9], "idiv", 2, 1),
            ([0x48, 0xD1, 0xD1], "rcl", 3, 8),
            ([0x48, 0xD1, 0xD9], "rcr", 3, 8),
            ([0xC0, 0xD0, 0x09], "rcl", 3, 1),
            ([0x68, 0x78, 0x56, 0x34, 0x12], "pushi", 5, 8),
            ([0x66, 0x68, 0x34, 0x12], "pushi", 4, 2),
            ([0xC2, 0x10, 0x00], "ret", 3, 4),
            ([0xC9], "leave", 1, 4),
            # Siblings that already decoded keep decoding.
            ([0x48, 0xF7, 0xF1], "div", 3, 8),
            ([0x48, 0xD1, 0xC0], "rol", 3, 8),
            ([0x6A, 0x05], "pushi", 2, 8),
            ([0xC3], "ret", 1, 4),
        )
        for raw, op, size, width in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width), (op, size, width), raw)

    def test_idiv64_truncates_toward_zero(self):
        # RDX:RAX = -100, divisor rcx = 7: quotient -14, remainder -2.
        machine = self.step([0x48, 0xF7, 0xF9], {
            RAX: (-100) & ((1 << 64) - 1), RDX: (1 << 64) - 1, RCX: 7})
        self.assertEqual(machine.regs[RAX], (-14) & ((1 << 64) - 1))
        self.assertEqual(machine.regs[RDX], (-2) & ((1 << 64) - 1))

    def test_idiv32_and16_widths(self):
        # EDX:EAX = 100, divisor ecx = -7: quotient -14, remainder 2.
        machine = self.step([0xF7, 0xF9], {
            RAX: 0xAAAAAAAA00000064, RDX: 0xBBBBBBBB00000000, RCX: 0xFFFFFFF9})
        self.assertEqual(machine.regs[RAX], 0xFFFFFFF2)
        self.assertEqual(machine.regs[RDX], 2)
        # DX:AX = -1000, divisor cx = 7: quotient -142, remainder -6,
        # upper bits of RAX/RDX preserved at word width.
        machine = self.step([0x66, 0xF7, 0xF9], {
            RAX: 0x111111111111FC18, RDX: 0x222222222222FFFF, RCX: 7})
        self.assertEqual(machine.regs[RAX], 0x111111111111FF72)
        self.assertEqual(machine.regs[RDX], 0x222222222222FFFA)

    def test_idiv8_uses_ax_not_rdx(self):
        # AX = -100, divisor cl = 7: AL = -14, AH = -2, RDX untouched.
        machine = self.step([0xF6, 0xF9], {
            RAX: 0x112233445566FF9C, RDX: 0xDEADBEEF, RCX: 7})
        self.assertEqual(machine.regs[RAX], 0x112233445566FEF2)
        self.assertEqual(machine.regs[RDX], 0xDEADBEEF)

    def test_idiv_zero_and_overflow_halt(self):
        machine, row = self.machine([0x48, 0xF7, 0xF9], {RAX: 100, RDX: 0, RCX: 0})
        with self.assertRaises(x86_115.Halt):
            machine.step(row)
        # RDX:RAX = -2**63 divided by -1 overflows the 64-bit quotient.
        machine, row = self.machine([0x48, 0xF7, 0xF9], {
            RAX: 1 << 63, RDX: (1 << 64) - 1, RCX: (1 << 64) - 1})
        with self.assertRaises(x86_115.Halt):
            machine.step(row)

    def test_rcl_rcr_by_one_through_carry(self):
        # rcl rcx, 1: MSB rotates into CF, old CF (0) into the LSB.
        machine = self.step([0x48, 0xD1, 0xD1], {RCX: 1 << 63}, cf=False)
        self.assertEqual(machine.regs[RCX], 0)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)
        # rcr rax, 1: LSB rotates into CF, old CF (0) into the MSB.
        machine = self.step([0x48, 0xD1, 0xD8], {RAX: 1}, cf=False)
        self.assertEqual(machine.regs[RAX], 0)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.of)

    def test_rcl_rcr_by_cl(self):
        # rcl rax, cl (cl=1) with CF set: CF enters the LSB.
        machine = self.step([0x48, 0xD3, 0xD0], {RAX: 0, RCX: 1}, cf=True)
        self.assertEqual(machine.regs[RAX], 1)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.of)
        # rcr rax, cl (cl=1) with CF set: CF enters the MSB.
        machine = self.step([0x48, 0xD3, 0xD8], {RAX: 0, RCX: 1}, cf=True)
        self.assertEqual(machine.regs[RAX], 1 << 63)
        self.assertFalse(machine.cf)
        self.assertTrue(machine.of)

    def test_rcl_rcr_byte_count_modulo_nine(self):
        # rcl al, 9 is a full 9-bit ring rotation: value and CF unchanged,
        # OF undefined for a count above 1.
        machine = self.step([0xC0, 0xD0, 0x09],
                            {RAX: 0x1122334455667780}, cf=False)
        self.assertEqual(machine.regs[RAX], 0x1122334455667780)
        self.assertFalse(machine.cf)
        self.assertIn("of", machine.unsupported_flags)
        # rcr al, 2 with CF set: 0x01 -> 0xC0, CF clear.
        machine = self.step([0xC0, 0xD8, 0x02], {RAX: 0x01}, cf=True)
        self.assertEqual(machine.regs[RAX], 0xC0)
        self.assertFalse(machine.cf)

    def test_rcl_count_zero_preserves_value_and_cf(self):
        machine = self.step([0x48, 0xC1, 0xD0, 0x00], {RAX: 5}, cf=True)
        self.assertEqual(machine.regs[RAX], 5)
        self.assertTrue(machine.cf)

    def test_push_imm32_sign_extends_and_imm16(self):
        top = x86_115.STACK_TOP - 0x100
        machine = self.step([0x68, 0x78, 0x56, 0x34, 0x12], {RSP: top})
        self.assertEqual(machine.regs[RSP], top - 8)
        self.assertEqual(machine.memory.read(top - 8, 8), 0x12345678)
        machine = self.step([0x68, 0xFF, 0xFF, 0xFF, 0xFF], {RSP: top})
        self.assertEqual(machine.memory.read(top - 8, 8), (1 << 64) - 1)
        machine = self.step([0x66, 0x68, 0x34, 0x12], {RSP: top})
        self.assertEqual(machine.regs[RSP], top - 2)
        self.assertEqual(machine.memory.read(top - 2, 2), 0x1234)

    def test_ret_imm16_pops_arguments(self):
        top = x86_115.STACK_TOP - 0x100
        machine, row = self.machine([0xC2, 0x10, 0x00], {RSP: top})
        machine.memory.write(top, 8, 0x401000)
        self.assertEqual(machine.step(row), 0x401000)
        self.assertEqual(machine.regs[RSP], top + 8 + 16)
        machine, row = self.machine([0xC3], {RSP: top})
        machine.memory.write(top, 8, 0x401000)
        self.assertEqual(machine.step(row), 0x401000)
        self.assertEqual(machine.regs[RSP], top + 8)

    def test_leave_restores_rbp(self):
        frame = x86_115.STACK_TOP - 0x80
        machine = x86_115.Machine(None)
        machine.regs[RBP] = frame
        machine.regs[RSP] = frame - 0x40
        machine.memory.write(frame, 8, 0x7FF000)
        machine.step(x86_115.decode(window([0xC9]), 0))
        self.assertEqual(machine.regs[RBP], 0x7FF000)
        self.assertEqual(machine.regs[RSP], frame + 8)


if __name__ == "__main__":
    unittest.main()
