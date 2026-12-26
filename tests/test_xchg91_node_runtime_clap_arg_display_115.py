import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target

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
    """XCHG rAX, r (0x91-0x97, Intel SDM Vol. 2) exchanges the
    accumulator with the register in the low opcode bits. This
    decoder only knew 0x90 and refused 0x91-0x97."""
    def dec(self, code):
        data = bytes(code) + b"\x90" * 16
        return target.decode(lambda va, n: data[:n], 0x1000)
    def machine(self):
        m = object.__new__(target.Machine)
        m.regs = [0] * 16; m.memory = Mem()
        return m
    def test_xchg_eax_ebx(self):
        ins = self.dec(b"\x93")  # xchg eax, ebx
        self.assertEqual(ins.op, "xchg"); self.assertEqual(ins.width, 4); self.assertEqual(ins.size, 1)
        m = self.machine(); m.regs[0] = 0xFFFFFFFF11111111; m.regs[3] = 0xEEEEEEEE22222222
        m.step(ins)
        self.assertEqual(m.regs[0], 0x22222222); self.assertEqual(m.regs[3], 0x11111111)
    def test_xchg_rax_rbx_rexw(self):
        ins = self.dec(b"\x48\x93")  # xchg rax, rbx
        self.assertEqual(ins.width, 8)
        m = self.machine(); m.regs[0] = 0x1111111111111111; m.regs[3] = 0x2222222222222222
        m.step(ins)
        self.assertEqual(m.regs[0], 0x2222222222222222); self.assertEqual(m.regs[3], 0x1111111111111111)
    def test_xchg_rax_r11_rexwb(self):
        ins = self.dec(b"\x49\x93")  # xchg rax, r11
        self.assertEqual(ins.width, 8)
        m = self.machine(); m.regs[0] = 0xAAAA; m.regs[11] = 0xBBBB; m.regs[3] = 0xCCCC
        m.step(ins)
        self.assertEqual(m.regs[0], 0xBBBB); self.assertEqual(m.regs[11], 0xAAAA); self.assertEqual(m.regs[3], 0xCCCC)
    def test_xchg_ax_bx_opsize(self):
        ins = self.dec(b"\x66\x93")  # xchg ax, bx
        self.assertEqual(ins.width, 2)
        m = self.machine(); m.regs[0] = 0x1122334455667788; m.regs[3] = 0x99AABBCCDDEEFF00
        m.step(ins)
        self.assertEqual(m.regs[0], 0x112233445566FF00); self.assertEqual(m.regs[3], 0x99AABBCCDDEE7788)
    def test_nop_still_works(self):
        ins = self.dec(b"\x90")
        self.assertEqual(ins.op, "nop")

if __name__ == "__main__":
    unittest.main()
