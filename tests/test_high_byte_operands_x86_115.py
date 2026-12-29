import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class HighByteOperandTests(unittest.TestCase):
    def machine(self, raw, rax=0):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = rax
        return machine, x86_115.decode(window(raw), 0)

    def test_add_al_ah(self):
        # 00 C4: add ah, al
        machine, row = self.machine([0x00, 0xC4], rax=0x1234)
        machine.step(row)
        self.assertEqual(machine.regs[x86_115.RAX], 0x4634)

    def test_sete_ah(self):
        machine, row = self.machine([0x0F, 0x94, 0xC4], rax=0x1234)
        machine.zf = True
        machine.step(row)
        self.assertEqual(machine.regs[x86_115.RAX], 0x0134)

    def test_xchg_ah_al_and_inc_ah(self):
        machine, row = self.machine([0x86, 0xE0], rax=0x1234)
        machine.step(row)
        self.assertEqual(machine.regs[x86_115.RAX], 0x3412)
        machine, row = self.machine([0xFE, 0xC4], rax=0x12FF)
        machine.step(row)
        self.assertEqual(machine.regs[x86_115.RAX], 0x13FF)

    def test_group1_imm_and_shift_ah(self):
        # 80 C4 01: add ah, 1 ; D0 E4: shl ah, 1
        machine, row = self.machine([0x80, 0xC4, 0x01], rax=0x12FF)
        machine.step(row)
        self.assertEqual(machine.regs[x86_115.RAX], 0x13FF)
        machine, row = self.machine([0xD0, 0xE4], rax=0x4100)
        machine.step(row)
        self.assertEqual(machine.regs[x86_115.RAX], 0x8200)

    def test_rex_byte_register_unchanged(self):
        # 40 00 C4: add spl, al (REX present: no high-byte form)
        machine, row = self.machine([0x40, 0x00, 0xC4], rax=0x1234)
        machine.regs[x86_115.RSP] = 0x1000
        machine.step(row)
        self.assertEqual(machine.regs[x86_115.RSP] & 0xFF, 0x34)
        self.assertEqual(machine.regs[x86_115.RAX], 0x1234)


if __name__ == "__main__":
    unittest.main()
