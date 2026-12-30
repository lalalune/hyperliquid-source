import hashlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import abci_state_save_generic_115 as generic
import abci_state_save_timed_115 as timed

class ShiftUndefAf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = generic.TARGET.read_bytes()
        assert hashlib.sha256(data).hexdigest() == generic.SHA256 == timed.SHA256
        cls.image = generic.cpu.Image(data)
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
    def test_generic(self):
        self.check(generic.Machine(self.image, {}, generic.SAVE_A))
    def test_timed(self):
        self.check(timed.Machine(self.image, {}, timed.FULL))

if __name__ == "__main__":
    unittest.main()
