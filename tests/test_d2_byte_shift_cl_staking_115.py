import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_admission_gate115 as admission  # noqa: E402
import staking_listed_set115 as listed  # noqa: E402
import staking_membership_request115 as membership  # noqa: E402

TARGETS = (admission, listed, membership)

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make(target):
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class ByteShiftByClTests(unittest.TestCase):
    def test_shl_al_cl_preserves_upper_rax_and_sets_cf(self):
        for target in TARGETS:
            row = target.decode(window([0xD2, 0xE0]), 0x1000)  # shl al, cl
            self.assertEqual((row.op, row.width, row.size), ("shl", 1, 2))
            machine = make(target)
            machine.regs[target.RAX] = 0x123456789ABCDE81
            machine.regs[target.RCX] = 1
            machine.step(row)
            self.assertEqual(machine.regs[target.RAX], 0x123456789ABCDE02)
            self.assertTrue(machine.cf)

    def test_sar_and_shr_al_cl(self):
        for target in TARGETS:
            machine = make(target)
            machine.regs[target.RAX] = 0x80
            machine.regs[target.RCX] = 7
            machine.step(target.decode(window([0xD2, 0xF8]), 0x1000))  # sar al, cl
            self.assertEqual(machine.regs[target.RAX] & 0xFF, 0xFF)
            machine.regs[target.RAX] = 0x80
            machine.step(target.decode(window([0xD2, 0xE8]), 0x1000))  # shr al, cl
            self.assertEqual(machine.regs[target.RAX] & 0xFF, 0x01)

    def test_rol_ror_al_cl_and_count_masked_to_five_bits(self):
        for target in TARGETS:
            machine = make(target)
            machine.regs[target.RAX] = 0x81
            machine.regs[target.RCX] = 0x21  # 33 & 31 == 1
            machine.step(target.decode(window([0xD2, 0xC0]), 0x1000))  # rol al, cl
            self.assertEqual(machine.regs[target.RAX] & 0xFF, 0x03)
            self.assertTrue(machine.cf)
            machine.regs[target.RAX] = 0x81
            machine.regs[target.RCX] = 1
            machine.step(target.decode(window([0xD2, 0xC8]), 0x1000))  # ror al, cl
            self.assertEqual(machine.regs[target.RAX] & 0xFF, 0xC0)
            self.assertTrue(machine.cf)

    def test_zero_count_leaves_value_and_flags(self):
        for target in TARGETS:
            machine = make(target)
            machine.cf = True
            machine.regs[target.RAX] = 0x5A
            machine.regs[target.RCX] = 0x20  # masked count 0
            machine.step(target.decode(window([0xD2, 0xE0]), 0x1000))  # shl al, cl
            self.assertEqual(machine.regs[target.RAX] & 0xFF, 0x5A)
            self.assertTrue(machine.cf)

    def test_d3_sibling_still_decodes_at_operand_width(self):
        for target in TARGETS:
            row = target.decode(window([0xD3, 0xE0]), 0x1000)  # shl eax, cl
            self.assertEqual((row.op, row.width), ("shl", 4))

if __name__ == "__main__":
    unittest.main()
