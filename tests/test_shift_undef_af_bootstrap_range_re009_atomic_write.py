import hashlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import bootstrap_range_115 as boot
import re009_atomic_write_115 as re009

class ShiftUndefAf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = re009.TARGET.read_bytes()
        assert hashlib.sha256(data).hexdigest() == re009.SHA256 == boot.SHA
        cls.image = boot.cpu.Image(data)
    def check(self, m):
        self.assertIsNone(m.af)  # undefined until a defining op
        m.alu(0, 0x0F, 0x01, 64); self.assertIs(m.af, True)    # add defines AF
        m.shift(4, 0x1234, 1, 64); self.assertIsNone(m.af)     # SHL poisons AF
        m.alu(5, 0x10, 0x01, 64); self.assertIs(m.af, True)    # sub defines AF
        m.shift(5, 0x1234, 2, 64); self.assertIsNone(m.af)     # SHR poisons AF
        m.flags[0] = True; m.alu(2, 0x0F, 0x00, 64); self.assertIs(m.af, True)   # adc carry-in
        m.shift(7, 0x1234, 1, 64); self.assertIsNone(m.af)     # SAR poisons AF
        m.flags[0] = True; m.alu(3, 0x10, 0x0F, 64); self.assertIs(m.af, True)   # sbb borrow-in
        m.shift(4, 0x1234, 0, 64); self.assertIs(m.af, True)   # zero count keeps flags
        m.alu(7, 0x10, 0x01, 64); self.assertIs(m.af, True)    # cmp defines AF
        for kind in (1, 4, 6):  # or/and/xor (TEST via kind 4): AF undefined
            m.alu(0, 0x0F, 0x01, 64); self.assertIs(m.af, True)
            m.alu(kind, 0xF0, 0x0F, 64); self.assertIsNone(m.af)
    def test_bootstrap(self):
        self.check(boot.Machine(self.image))
    def test_re009(self):
        self.check(re009.Machine(self.image, {}, {}))

if __name__ == "__main__":
    unittest.main()
