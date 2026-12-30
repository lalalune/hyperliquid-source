import hashlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import rmp_vec_writers_115 as rmp
import json_pretty_writers_115 as jpw

class ShiftUndefAf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = rmp.BINARY.read_bytes()
        assert hashlib.sha256(data).hexdigest() == rmp.SHA256 == jpw.DIGEST
        cls.image = rmp.core.Image(data)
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
    def test_rmp_vec_writers(self):
        self.check(rmp.RMachine(self.image, rmp.Env()))
    def test_json_pretty_writers(self):
        self.check(jpw.Emu(self.image, {}))

if __name__ == "__main__":
    unittest.main()
