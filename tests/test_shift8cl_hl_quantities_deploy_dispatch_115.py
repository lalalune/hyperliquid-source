import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target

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
    """0xD2 is the byte form of the shift-by-CL group (Intel SDM
    Vol. 2): shl/shr/sar/rol/ror r/m8, CL. This decoder only knew
    the 0xD3 form and refused 0xD2."""
    def dec(self, code):
        data = bytes(code) + b"\x90" * 16
        return target.decode(lambda va, n: data[:n], 0x1000)
    def machine(self):
        m = object.__new__(target.Machine)
        m.regs = [0] * 16; m.memory = Mem()
        m.cf = m.zf = m.sf = m.of = m.pf = False
        return m
    def test_shl_bl_cl(self):
        ins = self.dec(b"\xd2\xe3")  # shl bl, cl
        self.assertEqual(ins.op, "shl"); self.assertEqual(ins.width, 1); self.assertEqual(ins.size, 2)
        m = self.machine(); m.regs[3] = 0x1122334455667741; m.regs[1] = 2
        m.step(ins)
        self.assertEqual(m.regs[3], 0x1122334455667704)
    def test_shr_al_cl(self):
        ins = self.dec(b"\xd2\xe8")  # shr al, cl
        self.assertEqual(ins.op, "shr"); self.assertEqual(ins.width, 1)
        m = self.machine(); m.regs[0] = 0xA5; m.regs[1] = 3
        m.step(ins)
        self.assertEqual(m.regs[0], 0x14)
    def test_sar_al_cl(self):
        ins = self.dec(b"\xd2\xf8")  # sar al, cl
        self.assertEqual(ins.op, "sar"); self.assertEqual(ins.width, 1)
        m = self.machine(); m.regs[0] = 0xA5; m.regs[1] = 2
        m.step(ins)
        self.assertEqual(m.regs[0], 0xE9)
    def test_rol_al_cl(self):
        ins = self.dec(b"\xd2\xc0")  # rol al, cl
        self.assertEqual(ins.op, "rol"); self.assertEqual(ins.width, 1)
        m = self.machine(); m.regs[0] = 0x81; m.regs[1] = 1
        m.step(ins)
        self.assertEqual(m.regs[0], 0x03)
    def test_d3_still_works(self):
        ins = self.dec(b"\xd3\xe0")  # shl eax, cl
        self.assertEqual(ins.op, "shl"); self.assertEqual(ins.width, 4)
        m = self.machine(); m.regs[0] = 0x41; m.regs[1] = 2
        m.step(ins)
        self.assertEqual(m.regs[0], 0x104)

if __name__ == "__main__":
    unittest.main()
