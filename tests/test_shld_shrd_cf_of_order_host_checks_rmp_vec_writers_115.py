import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu
import order_host_checks_115 as host
import rmp_vec_writers_115 as rmp

class Image:
    def __init__(self, code):
        self.data = code + bytes(16)
        self.slots, self.note_target, self.panic_targets = {}, None, set()
    def fetch(self, va):
        return cpu.decode(self.data, 0, va)

def make(name, code):
    return host.Machine(Image(code), {}) if name == "host" else rmp.RMachine(Image(code), rmp.Env(()))

def run(name, prefix, opcode, a, b, count, via_cl):
    code = prefix + bytes([0x0F, opcode, 0xD0]) + (b"" if via_cl else bytes([count & 0xFF]))
    m = make(name, code)
    m.set_reg(cpu.RAX, a); m.set_reg(cpu.RDX, b); m.set_reg(cpu.RCX, count)
    m.flags = [True, True, True, True]
    m.pc = 0x1000
    m.step()
    return m

class ShldShrdFlags(unittest.TestCase):
    def check(self, name):
        for prefix, bits in ((b"\x48", 64), (b"", 32), (b"\x66", 16)):
            mask = (1 << bits) - 1
            for a in (0, 1, 1 << (bits - 1), mask, 0x0123456789ABCDEF & mask):
                for b in (0, 0xFEDCBA9876543210 & mask):
                    for count in (1, 2, bits - 1, min(31, bits + 5)):
                        for opcode, via_cl in ((0xA4, False), (0xA5, True)):
                            m = run(name, prefix, opcode, a, b, count, via_cl)
                            pair = (a << bits) | b
                            res = (pair << count >> bits) & mask
                            self.assertEqual(m.get(cpu.RAX, bits), res)
                            self.assertEqual(m.flags[0], bool(pair >> (2 * bits - count) & 1), (bits, hex(a), count, "shld cf"))
                            if count == 1:
                                self.assertEqual(m.flags[3], bool(a >> (bits - 1)) != bool(res >> (bits - 1)))
                            self.assertEqual(m.flags[1:3], [res == 0, bool(res >> (bits - 1))])
                        for opcode, via_cl in ((0xAC, False), (0xAD, True)):
                            m = run(name, prefix, opcode, a, b, count, via_cl)
                            pair = (b << bits) | a
                            res = (pair >> count) & mask
                            self.assertEqual(m.get(cpu.RAX, bits), res)
                            self.assertEqual(m.flags[0], bool(pair >> (count - 1) & 1), (bits, hex(a), count, "shrd cf"))
                            if count == 1:
                                self.assertEqual(m.flags[3], bool(a >> (bits - 1)) != bool(res >> (bits - 1)))
                            self.assertEqual(m.flags[1:3], [res == 0, bool(res >> (bits - 1))])
        for opcode, via_cl in ((0xA4, False), (0xAC, False), (0xA5, True), (0xAD, True)):
            m = run(name, b"\x48", opcode, 0x0123456789ABCDEF, 7, 64, via_cl)
            self.assertEqual(m.get(cpu.RAX, 64), 0x0123456789ABCDEF)
            self.assertEqual(m.flags, [True, True, True, True])
    def test_order_host_checks(self): self.check("host")
    def test_rmp_vec_writers(self): self.check("rmp")

if __name__ == "__main__":
    unittest.main()
