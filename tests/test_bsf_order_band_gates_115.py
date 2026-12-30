import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import order_band_gates_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class BsfTests(unittest.TestCase):
    def test_bsf_r64_finds_lowest_set_bit(self):
        # 48 0F BC C3: bsf rax, rbx
        row = target.decode(window([0x48, 0x0F, 0xBC, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width, row.a, row.b),
                         ("bsf", 8, ("r", target.RAX), ("r", target.RBX)))
        machine = make()
        machine.regs[target.RBX] = (1 << 63) | (1 << 5)
        machine.zf = True
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 5)
        self.assertFalse(machine.zf)

    def test_bsf_zero_source_sets_zf_and_keeps_destination(self):
        # 48 0F BC C3: bsf rax, rbx with rbx = 0
        row = target.decode(window([0x48, 0x0F, 0xBC, 0xC3]), 0x1000)
        machine = make()
        machine.regs[target.RAX] = 0x1234
        machine.regs[target.RBX] = 0
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertEqual(machine.regs[target.RAX], 0x1234)

    def test_bsf_r32_ignores_bits_above_32(self):
        # 0F BC C3: bsf eax, ebx ; only bit 32 set in rbx reads as zero.
        row = target.decode(window([0x0F, 0xBC, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width), ("bsf", 4))
        machine = make()
        machine.regs[target.RAX] = 0x1234
        machine.regs[target.RBX] = 1 << 32
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertEqual(machine.regs[target.RAX], 0x1234)
        machine.regs[target.RBX] = (1 << 32) | (1 << 31)
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertEqual(machine.regs[target.RAX], 31)

    def test_f3_prefix_still_decodes_tzcnt_not_bsf(self):
        # F3 48 0F BC C3: tzcnt rax, rbx
        row = target.decode(window([0xF3, 0x48, 0x0F, 0xBC, 0xC3]), 0x1000)
        self.assertEqual(row.op, "tzcnt")

if __name__ == "__main__":
    unittest.main()
