import hashlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import decimal_from_f64_115 as dec
import order_gate_checks_115 as ogc

class ShiftUndefAf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = dec.TARGET.read_bytes()
        assert hashlib.sha256(data).hexdigest() == dec.SHA == ogc.SHA256
        cls.image = dec.cpu.Image(data)
    def check(self, m):
        self.assertIsNone(m.af)  # AF starts undefined, not a fabricated False
        m.alu(0, 0x0F, 0x01, 64); self.assertIs(m.af, True)    # add defines AF
        m.shift(4, 0x1234, 1, 64); self.assertIsNone(m.af)     # SHL poisons AF
        m.alu(5, 0x10, 0x01, 64); self.assertIs(m.af, True)    # sub defines AF
        m.shift(5, 0x1234, 2, 64); self.assertIsNone(m.af)     # SHR poisons AF
        m.flags[0] = True; m.alu(2, 0x0F, 0x00, 64); self.assertIs(m.af, True)   # adc carry-in
        m.shift(7, 0x1234, 1, 64); self.assertIsNone(m.af)     # SAR poisons AF
        m.flags[0] = True; m.alu(3, 0x10, 0x0F, 64); self.assertIs(m.af, True)   # sbb borrow-in
        m.shift(4, 0x1234, 0, 64); self.assertIs(m.af, True)   # zero count keeps flags
        m.alu(7, 0x10, 0x01, 64); self.assertIs(m.af, True)    # cmp defines AF
        m.alu(4, 0xFF, 0x0F, 64); self.assertIsNone(m.af)      # and: AF undefined
    def test_decimal_from_f64(self):
        self.check(dec.Machine(self.image))
    def test_order_gate_checks(self):
        self.check(ogc.Machine(self.image, {}))

if __name__ == "__main__":
    unittest.main()
