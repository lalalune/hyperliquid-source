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

class BtTests(unittest.TestCase):
    def test_bt_r64_sets_cf_from_masked_index(self):
        # 48 0F A3 D8: bt rax, rbx
        row = target.decode(window([0x48, 0x0F, 0xA3, 0xD8]), 0x1000)
        self.assertEqual((row.op, row.width, row.a, row.b), ("bt", 8, ("r", target.RAX), ("r", target.RBX)))
        machine = make()
        machine.regs[target.RAX] = 1 << 63
        machine.regs[target.RBX] = 63
        machine.step(row)
        self.assertTrue(machine.cf)
        # Index is masked to the operand width: 64 + 63 selects bit 63 again.
        machine.regs[target.RBX] = 64 + 63
        machine.cf = False
        machine.step(row)
        self.assertTrue(machine.cf)
        machine.regs[target.RBX] = 62
        machine.step(row)
        self.assertFalse(machine.cf)

    def test_bt_r32_masks_index_to_32_bits(self):
        # 0F A3 D8: bt eax, ebx
        row = target.decode(window([0x0F, 0xA3, 0xD8]), 0x1000)
        self.assertEqual((row.op, row.width), ("bt", 4))
        machine = make()
        machine.regs[target.RAX] = (1 << 31) | (1 << 32)
        machine.regs[target.RBX] = 32 + 31
        machine.step(row)
        self.assertTrue(machine.cf)
        machine.regs[target.RAX] = 1 << 32
        machine.step(row)
        self.assertFalse(machine.cf)

    def test_bt_memory_uses_signed_unmasked_bit_offset(self):
        # 48 0F A3 18: bt [rax], rbx ; index 65 reads bit 1 of the next byte.
        row = target.decode(window([0x48, 0x0F, 0xA3, 0x18]), 0x1000)
        self.assertEqual(row.op, "bt")
        machine = make()
        cells = {0x2008: 0b10}
        class Memory:
            def read(self, addr, width):
                return cells.get(addr, 0)
        machine.memory = Memory()
        machine.regs[target.RAX] = 0x2000
        machine.regs[target.RBX] = 65
        machine.step(row)
        self.assertTrue(machine.cf)
        machine.regs[target.RBX] = 64
        machine.step(row)
        self.assertFalse(machine.cf)

if __name__ == "__main__":
    unittest.main()
