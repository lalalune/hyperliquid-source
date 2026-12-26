import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target

class T(unittest.TestCase):
    """Group 3 (F6/F7) /7 is IDIV (Intel SDM Vol. 2): signed division,
    quotient truncated toward zero, remainder takes the dividend sign.
    This decoder accepted /0-/6 (test/not/neg/mul/imul/div) but refused
    /7 as an unsupported group 3 opcode, and the interpreter had no
    idiv step at all."""
    def dec(self, code):
        data = bytes(code) + b"\x90" * 16
        return target.decode(lambda va, n: data[:n], 0x1000)
    def machine(self):
        m = object.__new__(target.Machine)
        m.regs = [0] * 16
        return m
    def test_idiv64_decodes_and_executes(self):
        ins = self.dec(b"\x48\xf7\xf9")  # idiv rcx
        self.assertEqual(ins.op, "idiv")
        m = self.machine()
        m.regs[target.RDX] = (1 << 64) - 1
        m.regs[target.RAX] = (-100) & ((1 << 64) - 1)
        m.regs[target.RCX] = 7
        m.step(ins)
        self.assertEqual(m.regs[target.RAX], (-14) & ((1 << 64) - 1))
        self.assertEqual(m.regs[target.RDX], (-2) & ((1 << 64) - 1))
    def test_idiv8_decodes_and_executes(self):
        ins = self.dec(b"\xf6\xfb")  # idiv bl
        self.assertEqual(ins.op, "idiv")
        m = self.machine()
        m.regs[target.RAX] = (-100) & 0xFFFF
        m.regs[target.RBX] = 7
        m.step(ins)
        self.assertEqual(m.regs[target.RAX] & 0xFFFF, 0xFEF2)  # AH=-2, AL=-14
    def test_div_still_decodes(self):
        self.assertEqual(self.dec(b"\x48\xf7\xf1").op, "div")  # div rcx

if __name__ == "__main__":
    unittest.main()
