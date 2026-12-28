import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


BASE = x86_115.HEAP_BASE + 0x1000
# ModRM 08: reg=rcx (bit index), rm=[rax] (memory base).
MEM_FORMS = ((0xA3, "bt"), (0xAB, "btsr"), (0xB3, "btr"), (0xBB, "btc"))


class BtMemBitOffsetTests(unittest.TestCase):
    def machine(self, index):
        machine = x86_115.Machine(None)
        machine.regs[0] = BASE
        machine.regs[1] = index & ((1 << 64) - 1)
        for at in range(BASE - 16, BASE + 32):
            machine.memory.write(at, 1, 0)
        return machine

    def step(self, machine, opcode, rex=True):
        raw = ([0x48] if rex else []) + [0x0F, opcode, 0x08]
        machine.step(x86_115.decode(window(raw), 0))
        return machine

    def test_offset_beyond_operand_width_addresses_next_unit(self):
        # bts qword [rax], rcx with rcx=65 sets bit 1 of byte BASE+8.
        machine = self.step(self.machine(65), 0xAB)
        self.assertFalse(machine.cf)
        self.assertEqual(machine.memory.read(BASE + 8, 1), 0b10)
        self.assertEqual(machine.memory.read(BASE + 1, 1), 0)
        self.step(machine, 0xA3)  # bt reads the same bit back
        self.assertTrue(machine.cf)
        self.step(machine, 0xB3)  # btr clears it, CF keeps the old bit
        self.assertTrue(machine.cf)
        self.assertEqual(machine.memory.read(BASE + 8, 1), 0)
        self.step(machine, 0xBB)  # btc complements it
        self.assertFalse(machine.cf)
        self.assertEqual(machine.memory.read(BASE + 8, 1), 0b10)

    def test_negative_offset_addresses_before_base(self):
        machine = self.machine(-1)
        machine.memory.write(BASE - 1, 1, 0x80)
        self.step(machine, 0xA3)  # bt [rax], -1: bit 7 of byte BASE-1
        self.assertTrue(machine.cf)
        machine = self.step(self.machine(-9), 0xAB)
        self.assertEqual(machine.memory.read(BASE - 2, 1), 0x80)

    def test_32bit_index_is_signed_at_operand_width(self):
        machine = self.machine(33)
        self.step(machine, 0xAB, rex=False)  # bts dword [rax], ecx
        self.assertEqual(machine.memory.read(BASE + 4, 1), 0b10)

    def test_register_and_immediate_forms_stay_masked(self):
        machine = self.machine(65)
