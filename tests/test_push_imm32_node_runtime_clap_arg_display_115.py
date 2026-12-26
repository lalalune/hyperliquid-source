import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target

class Mem:
    def __init__(self):
        self.writes = []
    def write(self, addr, count, value):
        self.writes.append((addr, count, value & ((1 << (8 * count)) - 1)))

class T(unittest.TestCase):
    """PUSH imm32 (0x68, Intel SDM Vol. 2) sign-extends its imm32 to
    a 64-bit stack slot; 66h 0x68 pushes an imm16 in a 2-byte slot.
    This decoder only knew PUSH imm8 (0x6A) and refused 0x68 as an
    undecodable opcode."""
    def dec(self, code):
        data = bytes(code) + b"\x90" * 16
        return target.decode(lambda va, n: data[:n], 0x1000)
    def machine(self):
        m = object.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[getattr(target, "RSP", 4)] = 0x8000
        m.memory = Mem()
        return m
    def test_push_imm32_decodes_and_executes(self):
        ins = self.dec(b"\x68\x78\x56\x34\x12")  # push 0x12345678
        self.assertEqual(ins.op, "pushi")
        self.assertEqual(ins.size, 5)
        m = self.machine()
        m.step(ins)
        self.assertEqual(m.regs[getattr(target, "RSP", 4)], 0x7FF8)
        self.assertEqual(m.memory.writes, [(0x7FF8, 8, 0x12345678)])
    def test_push_imm32_sign_extends(self):
        ins = self.dec(b"\x68\x00\x00\x00\x80")  # push -2147483648
        m = self.machine()
        m.step(ins)
        self.assertEqual(m.memory.writes, [(0x7FF8, 8, 0xFFFFFFFF80000000)])
    def test_push_imm16_66h(self):
        ins = self.dec(b"\x66\x68\x34\x12")  # push word 0x1234
        self.assertEqual(ins.size, 4)
        m = self.machine()
        m.step(ins)
        self.assertEqual(m.regs[getattr(target, "RSP", 4)], 0x7FFE)
        self.assertEqual(m.memory.writes, [(0x7FFE, 2, 0x1234)])
    def test_push_imm8_still_works(self):
        ins = self.dec(b"\x6a\xff")  # push -1
        m = self.machine()
        m.step(ins)
        self.assertEqual(m.memory.writes, [(0x7FF8, 8, 0xFFFFFFFFFFFFFFFF)])

if __name__ == "__main__":
    unittest.main()
