import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_hpack_encode_115 as target

class Mem:
    def __init__(self):
        self.data = {}; self.writes = []
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr + i, 0) for i in range(count)), "little")
    def write(self, addr, count, value):
        value &= (1 << (8 * count)) - 1
        self.writes.append((addr, count, value))
        for i in range(count):
            self.data[addr + i] = (value >> (8 * i)) & 0xFF

class T(unittest.TestCase):
    """LEAVE (0xC9, Intel SDM Vol. 2) copies RBP to RSP and pops
    RBP. This decoder did not know it."""
    def dec(self, code):
        data = bytes(code) + b"\x90" * 16
        return target.decode(lambda va, n: data[:n], 0x1000)
    def machine(self):
        m = object.__new__(target.Machine)
        m.regs = [0] * 16; m.memory = Mem()
        m.cf = m.zf = m.sf = m.of = m.pf = False
        return m
    def test_leave(self):
        ins = self.dec(b"\xc9")
        self.assertEqual(ins.op, "leave"); self.assertEqual(ins.size, 1)
        m = self.machine()
        m.regs[4] = 0x1F00; m.regs[5] = 0x2000
        m.memory.write(0x2000, 8, 0x3000)
        m.step(ins)
        self.assertEqual(m.regs[4], 0x2008); self.assertEqual(m.regs[5], 0x3000)
    def test_leave_ignores_old_rsp(self):
        m = self.machine()
        m.regs[4] = 0x9000; m.regs[5] = 0x4000
        m.memory.write(0x4000, 8, 0x5000)
        m.step(self.dec(b"\xc9"))
        self.assertEqual(m.regs[4], 0x4008); self.assertEqual(m.regs[5], 0x5000)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op, "int3")

if __name__ == "__main__":
    unittest.main()
