import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target

class Mem:
    def __init__(self):
        self.data = {}
        self.writes = []
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr + i, 0) for i in range(count)), "little")
    def write(self, addr, count, value):
        value &= (1 << (8 * count)) - 1
        self.writes.append((addr, count, value))
        for i in range(count):
            self.data[addr + i] = (value >> (8 * i)) & 0xFF

class T(unittest.TestCase):
    """XCHG r/m8, r8 (0x86, Intel SDM Vol. 2) exchanges a byte
    register with a byte r/m operand, preserving the upper bits
    of both registers. This decoder only knew the operand-size
    form 0x87 and refused 0x86 as an undecodable opcode."""
    def dec(self, code):
        data = bytes(code) + b"\x90" * 16
        return target.decode(lambda va, n: data[:n], 0x1000)
    def machine(self):
        m = object.__new__(target.Machine)
        m.regs = [0] * 16
        m.memory = Mem()
        return m
    def test_xchg_al_bl(self):
        ins = self.dec(b"\x86\xd8")  # xchg al, bl
        self.assertEqual(ins.op, "xchg")
        self.assertEqual(ins.width, 1)
        self.assertEqual(ins.size, 2)
        m = self.machine()
        m.regs[0] = 0x1122334455667711
        m.regs[3] = 0x99AABBCCDDEEFF22
        m.step(ins)
        self.assertEqual(m.regs[0], 0x1122334455667722)
        self.assertEqual(m.regs[3], 0x99AABBCCDDEEFF11)
    def test_xchg_byte_ptr_mem_al(self):
        ins = self.dec(b"\x86\x01")  # xchg byte ptr [rcx], al
        self.assertEqual(ins.width, 1)
        m = self.machine()
        m.regs[0] = 0x11223344556677AB
        m.regs[1] = 0x2000
        m.memory.data[0x2000] = 0xCD
        m.step(ins)
        self.assertEqual(m.regs[0], 0x11223344556677CD)
        self.assertEqual(m.memory.data[0x2000], 0xAB)
        self.assertEqual(m.memory.writes, [(0x2000, 1, 0xAB)])
    def test_xchg_al_r8b_rex(self):
        ins = self.dec(b"\x44\x86\xc0")  # xchg al, r8b
        self.assertEqual(ins.width, 1)
        m = self.machine()
        m.regs[0] = 0x11
        m.regs[8] = 0x2233
        m.step(ins)
        self.assertEqual(m.regs[0], 0x33)
        self.assertEqual(m.regs[8], 0x2211)
    def test_xchg_eax_ebx_still_works(self):
        ins = self.dec(b"\x87\xd8")  # xchg eax, ebx
        self.assertEqual(ins.width, 4)
        m = self.machine()
        m.regs[0] = 0xFFFFFFFF11111111
        m.regs[3] = 0xEEEEEEEE22222222
        m.step(ins)
        self.assertEqual(m.regs[0], 0x22222222)
        self.assertEqual(m.regs[3], 0x11111111)

if __name__ == "__main__":
    unittest.main()
