import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def machine():
    m = x86_115.Machine(None)
    m.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
    return m


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class AuxiliaryCarryAddSubTests(unittest.TestCase):
    def test_add_sets_af_on_nibble_carry_and_lahf_reads_it(self):
        # ADD AL, 1 with AL = 0x0F carries out of bit 3, so AF = 1;
        # LAHF must then copy it into AH bit 4 instead of refusing.
        m = machine()
        m.regs[x86_115.RAX] = 0x0F
        step(m, [0x04, 0x01])  # add al, 1
        self.assertEqual(m.regs[x86_115.RAX] & 0xFF, 0x10)
        self.assertTrue(m.af)
        step(m, [0x9F])  # lahf
        self.assertEqual(m.regs[x86_115.RAX] >> 8 & 0xFF, 0x12)  # AF + reserved

    def test_add_without_nibble_carry_clears_af_and_pushf_reads_it(self):
        m = machine()
        m.regs[x86_115.RAX] = 0x0E
        m.af = True
        step(m, [0x04, 0x01])  # add al, 1 -> 0x0F, no bit-3 carry
        self.assertFalse(m.af)
        top = m.regs[x86_115.RSP]
        step(m, [0x9C])  # pushfq
        self.assertEqual(m.memory.read(top - 8, 8) & 0x10, 0)

    def test_sub_and_cmp_set_af_on_nibble_borrow(self):
        # SUB AL, 1 with AL = 0x10 borrows into bit 3, so AF = 1.
        m = machine()
        m.regs[x86_115.RAX] = 0x10
        step(m, [0x2C, 0x01])  # sub al, 1
        self.assertEqual(m.regs[x86_115.RAX] & 0xFF, 0x0F)
        self.assertTrue(m.af)
        # CMP AL, 1 with AL = 0x10 sets AF the same way, AL unchanged.
        m = machine()
        m.regs[x86_115.RAX] = 0x10
        step(m, [0x3C, 0x01])  # cmp al, 1
        self.assertEqual(m.regs[x86_115.RAX] & 0xFF, 0x10)
        self.assertTrue(m.af)

    def test_adc_sbb_inc_dec_neg_af(self):
        # ADC AL, 0 with AL = 0x0F and CF = 1 carries out of bit 3.
        m = machine()
        m.regs[x86_115.RAX] = 0x0F
        m.cf = True
        step(m, [0x14, 0x00])  # adc al, 0
        self.assertTrue(m.af)
        # SBB AL, 0 with AL = 0x10 and CF = 1 borrows into bit 3.
        m = machine()
        m.regs[x86_115.RAX] = 0x10
        m.cf = True
        step(m, [0x1C, 0x00])  # sbb al, 0
        self.assertTrue(m.af)
        # INC/DEC/NEG go through the same add/sub flag path.
        m = machine()
        m.regs[x86_115.RAX] = 0x0F
        step(m, [0xFE, 0xC0])  # inc al
        self.assertTrue(m.af)
        m = machine()
        m.regs[x86_115.RAX] = 0x10
        step(m, [0xFE, 0xC8])  # dec al
        self.assertTrue(m.af)
        m = machine()
        m.regs[x86_115.RAX] = 0x01
        step(m, [0xF6, 0xD8])  # neg al -> 0xFF, borrow into bit 3
        self.assertTrue(m.af)

    def test_logic_op_af_stays_undefined(self):
        # AND/OR/XOR/TEST leave AF undefined, so LAHF still refuses.
        m = machine()
        m.regs[x86_115.RAX] = 0x0F
        step(m, [0x24, 0xFF])  # and al, 0xff
        with self.assertRaises(x86_115.Halt):
            step(m, [0x9F])  # lahf


if __name__ == "__main__":
    unittest.main()
