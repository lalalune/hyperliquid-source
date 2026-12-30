import hashlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import order_host_checks_115 as host
import order_value_lookups_115 as lookups

class ShiftUndefAf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = host.TARGET.read_bytes()
        assert hashlib.sha256(data).hexdigest() == host.SHA256 == lookups.SHA256
        cls.image = host.cpu.Image(data)
    def check(self, m):
        self.assertIs(m.af, False)
        m.alu(0, 0x0F, 0x01, 64); self.assertIs(m.af, True)    # add defines AF
        m.shift(4, 0x1234, 1, 64); self.assertIsNone(m.af)     # SHL poisons AF
        m.alu(5, 0x10, 0x01, 64); self.assertIs(m.af, True)    # sub defines AF
        m.shift(5, 0x1234, 2, 64); self.assertIsNone(m.af)     # SHR poisons AF
        m.flags[0] = True; m.alu(2, 0x0F, 0x00, 64); self.assertIs(m.af, True)   # adc carry-in
        m.shift(7, 0x1234, 1, 64); self.assertIsNone(m.af)     # SAR poisons AF
        m.flags[0] = True; m.alu(3, 0x10, 0x0F, 64); self.assertIs(m.af, True)   # sbb borrow-in
        m.shift(4, 0x1234, 0, 64); self.assertIs(m.af, True)   # zero count keeps flags
        m.alu(7, 0x10, 0x01, 64); self.assertIs(m.af, True)    # cmp defines AF
        for kind in (1, 4, 6):                                  # or/and/xor: AF undefined
            m.alu(0, 0x0F, 0x01, 64); self.assertIs(m.af, True)
            m.alu(kind, 0xFF, 0x0F, 64); self.assertIsNone(m.af, kind)
    def test_host(self):
        self.check(host.Machine(self.image, {}))
    def test_lookups(self):
        self.check(lookups.Machine(self.image, {}))

if __name__ == "__main__":
    unittest.main()
